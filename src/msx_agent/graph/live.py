"""Live Microsoft Graph + Defender for Endpoint client behind ``GraphPort``.

The tenant's ``GraphPort``: every call is recorded in ``transcript`` (writes
also in ``write_calls``) and goes over HTTPS with a bearer token from an injected
provider. It is inert until something constructs it; deciding when msx may act
on the tenant (D7) and acquiring delegated tokens (D6) live outside this module.

Contract, per Microsoft Learn:

- Paging (https://learn.microsoft.com/graph/paging): a GET follows every
  ``@odata.nextLink`` *as given* and returns one merged ``{"value": [...]}``.
  A nextLink that leaves the request's origin is refused, so a bearer token
  never reaches another host.
- Throttling (https://learn.microsoft.com/graph/throttling,
  https://learn.microsoft.com/defender-endpoint/api/common-errors): Learn says
  to wait ``Retry-After`` and "retry the request until it succeeds", backing off
  exponentially when the header is absent. Reads do exactly that for 429, 503
  and 504, for as long as the caller's deadline allows (below); a wait that
  would end past it fails at once, naming the wait and the deadline. Writes
  retry 429 alone, the same way and under the same deadline: Graph "Returns
  HTTP status code 429 Too Many Requests and the requests fail", so a throttled
  write wasn't applied and may be sent again, while any other answer may have
  been. A wait that would end past the deadline is ``GraphWriteNotApplied``.
- Deadlines: every call, read or write, runs under the caller's real limit,
  declared with ``deadline()``: a portal request's is the sign-in proxy's
  timeout (``EDGE_REQUEST_TIMEOUT_S``). A call nobody declared one for (a
  scheduled run, the worker) gets the edge's, the shortest limit any msx caller
  has, for that one call. Work that outlives its request drops the request's
  deadline with ``outlives_its_request()``, so each of its calls gets that bound
  too: gate jobs, and every plan execution (``PlanExecutionCoordinator.execute``,
  whoever calls it), because a plan cut off mid-way leaves the tenant partly
  changed. Reads that only answer a request, Verify's re-check included, keep
  the request's deadline. That deadline is right only for work whose answer is
  worthless once the edge gives up: the edge cancels HTTP/1.1 requests, not
  HTTP/2 ones, and msx can't tell them apart (Traefik speaks HTTP/1.1 to it
  either way). Each socket operation gets only the time left, and a read that
  can't finish in time raises ``GraphDeadlineExceeded`` saying which deadline
  and why.
- Size: there is no row or page cap. Each response body is capped at
  ``max_response_bytes``; ``get()`` holds every row of a collection, and
  ``pages()`` hands a caller one page at a time, so a caller that only needs
  totals (machine x CVE rows, software inventory) folds rows as they arrive.
- Errors (https://learn.microsoft.com/graph/errors): a read's 404 raises
  ``GraphRouteError``; other non-2xx raise ``GraphRequestError`` carrying the
  machine-readable ``error.code`` only, never the free-text message.

Every failed write says whether it could have been applied, so the execution
ledger never has to guess:

- ``GraphWriteNotApplied``: refused before sending (``allow_writes`` off, no
  time left before the deadline, or the connection never opened), a 4xx
  answer, or throttling whose wait would end past the deadline. Nothing
  changed in the tenant.
- ``GraphWriteOutcomeUnknown``: any other non-2xx answer (5xx, or a 3xx such
  as 303-after-POST), a 2xx whose body can't be used, a transport failure after
  the request started, or the deadline passing mid-response. The tenant may
  have changed; never replay it.

A write gets the time left before its caller's deadline, as a read does (with
none declared, ``EDGE_REQUEST_TIMEOUT_S`` for that one call). The dispatch lock
is held across it, so that deadline also bounds how long the lock is held; a
wait for the lock takes its own caller's time left the same way
(``persistence.pg.wait_left``). httpx timeouts apply to each socket operation separately, so a peer
trickling its answer could otherwise run far past them; the default transport
(``deadline_transport``) therefore gives every socket operation of an attempt
(connect, TLS handshake, each send and each receive, response headers included)
only the time left. It also resolves the host itself and tries each address
with the time then left, because ``socket.create_connection`` would give every
address the whole connect timeout. No request byte is sent and no response byte
is awaited after the deadline: if it passes before the request went out the
write is ``GraphWriteNotApplied``, otherwise ``GraphWriteOutcomeUnknown``. Only
a call already in progress can run past it: name resolution (before anything is
sent), or a send the peer stalls mid-buffer (request bodies here are a few KB,
which the kernel takes at once). Every response body is capped at
``max_response_bytes``.

Writes (POST/PATCH/DELETE) are refused before any I/O unless the client was
built with ``allow_writes=True``. That gate sits on top of the verbs' own
dry-run default. Logs and error messages carry method, path and status only:
never bodies, tokens or query values; path segments holding a UPN are redacted
and control characters escaped.

Callers build URLs from raw strings (``users/{upn}``, ``$filter=... eq
'{upn}'``). Graph request URLs never carry a fragment, while guest UPNs always
contain ``#`` (``..._contoso.com#EXT#@...``), so ``#`` is sent percent-encoded
rather than letting httpx truncate the request at it. Origins are checked on
the same ``httpx.URL`` that is sent.
"""

from __future__ import annotations

import contextvars
import logging
import math
import socket
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import unquote

import httpcore
import httpx

from msx_agent import sources

# The caller's deadline lives in msx_agent.deadline, which database waits and
# notification sends share; these names stay importable from here.
from msx_agent.deadline import Deadline as Deadline
from msx_agent.deadline import bounded as _bounded
from msx_agent.deadline import current_deadline as current_deadline
from msx_agent.deadline import deadline as deadline
from msx_agent.deadline import default_deadline as _default_deadline
from msx_agent.deadline import outlives_its_request as outlives_its_request
from msx_agent.deadline import time_left as time_left
from msx_agent.graph.port import GraphRouteError, RecordedCall
from msx_agent.hosting import EDGE_DEADLINE_WHY as EDGE_DEADLINE_WHY
from msx_agent.hosting import EDGE_REQUEST_TIMEOUT_S as EDGE_REQUEST_TIMEOUT_S
from msx_agent.wording import plural

logger = logging.getLogger(__name__)

GRAPH_AUDIENCE = sources.GRAPH
DEFENDER_AUDIENCE = sources.MDE_API
AUDIENCES = frozenset({GRAPH_AUDIENCE, DEFENDER_AUDIENCE})
# Intune hands back a report export's file as a link to Azure blob storage, whose query
# is the credential (sources.INTUNE_REPORT_EXPORT); only links there are downloaded.
STORAGE_HOST_SUFFIX = ".blob.core.windows.net"


class _DropMicrosoftRequestLines(logging.Filter):
    """httpx logs each request's full URL (query included) at INFO. Query strings
    carry UPNs (``$filter=userPrincipalName eq '...'``), and a storage link's query is
    its credential, so drop httpx's line for the Microsoft origins and blob storage;
    ``LiveGraphClient`` logs its own redacted line instead. Other httpx users keep
    their request logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args if isinstance(record.args, tuple) else ()
        return not any(
            str(arg).startswith(tuple(AUDIENCES)) or f"{STORAGE_HOST_SUFFIX}/" in str(arg)
            for arg in args
        )


logging.getLogger("httpx").addFilter(_DropMicrosoftRequestLines())

TokenProvider = Callable[[str], str]
"""Return a bearer access token for an API origin (one of ``AUDIENCES``).

Called once per HTTP attempt, so a provider backed by a token cache can
refresh between retries. Mapping the origin to OAuth scopes is the provider's
job (PR-7). If it raises, nothing is sent and nothing is recorded."""

# One response body is buffered whole before it is parsed: this bounds the memory
# one Microsoft answer can take (well inside a 512 MiB container). Collections are
# paged well below it.
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
# Learn asks for exponential backoff when Retry-After is absent and names no
# starting delay; the caller's deadline, not this, ends the retries.
FIRST_BACKOFF_S = 1.0
# "JSON batch requests are currently limited to 20 individual requests"
# (sources.GRAPH_JSON_BATCHING).
BATCH_MAX_REQUESTS = 20

_READ_RETRYABLE = frozenset({429, 503, 504})
# Raised when the request provably never left this process.
_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.UnsupportedProtocol)


class GraphRequestError(RuntimeError):
    """A Graph/Defender call failed; ``status`` is None when no response arrived."""

    def __init__(self, method: str, path: str, status: int | None, code: str | None = None):
        self.method = method
        self.path = path
        self.status = status
        self.code = code
        answer = f"returned {status}" if status is not None else "failed"
        detail = f" ({code})" if code else ""
        super().__init__(f"{method} {path} {answer}{detail}")


class GraphDeadlineExceeded(GraphRequestError):
    """A read couldn't finish before its caller's deadline: no answer in time, or
    Microsoft asked for a wait (``retry_after``) that ends after it."""

    def __init__(
        self,
        method: str,
        path: str,
        status: int | None,
        code: str | None,
        due: Deadline,
        reason: str,
        *,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(method, path, status, code or "deadlineExceeded")
        self.deadline = due
        self.retry_after = retry_after
        self.args = (
            f"{method} {path}: {reason}; that is past this request's deadline "
            f"({due.seconds:g} s: {due.why})",
        )


class GraphWriteNotApplied(GraphRequestError):
    """A write that cannot have changed the tenant: refused, unsent, or rejected."""


class GraphWriteOutcomeUnknown(GraphRequestError):
    """A write that may have been applied upstream: it must never be re-sent."""


class LiveWritesDisabled(GraphWriteNotApplied):
    """A write was attempted on a client built without ``allow_writes=True``."""

    def __init__(self, method: str, path: str) -> None:
        super().__init__(method, path, None, "writesDisabled")
        self.args = (
            f"live {method} {path} refused: this client was built without allow_writes; "
            "no request was sent",
        )


class LiveGraphRouteError(GraphRouteError):
    """The live API answered 404 for the requested resource."""

    def __init__(self, method: str, path: str, code: str | None = None) -> None:
        self.method = method
        self.path = path
        self.code = code
        detail = f" ({code})" if code else ""
        super().__init__(f"{method} {path} returned 404{detail}")


class _NoTimeToSend(Exception):
    """The deadline left too little time to start an attempt, or passed before
    any request byte went out."""


class _DeadlinePassed(Exception):
    """The deadline passed after the request started."""


class _ResponseTooLarge(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


class _Budget:
    """The running attempt's deadline, and whether any request byte went out."""

    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.sent = False


_BUDGET: contextvars.ContextVar[_Budget | None] = contextvars.ContextVar(
    "msx_graph_attempt_budget", default=None
)


class _BudgetSpent(Exception):
    """A socket operation was due after the attempt's deadline; it was not started."""

    def __init__(self, sent: bool) -> None:
        self.sent = sent


def _clamp(timeout: float | None) -> float | None:
    budget = _BUDGET.get()
    if budget is None:
        return timeout  # anything outside a Microsoft call's attempt
    left = budget.deadline - time.monotonic()
    if left <= 0:
        raise _BudgetSpent(budget.sent)
    return left if timeout is None else min(timeout, left)


class _DeadlineStream(httpcore.NetworkStream):
    def __init__(self, inner: httpcore.NetworkStream) -> None:
        self._inner = inner

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, _clamp(timeout))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        timeout = _clamp(timeout)
        budget = _BUDGET.get()
        if budget is not None and buffer:
            budget.sent = True
        self._inner.write(buffer, timeout)

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self, ssl_context: Any, server_hostname: str | None = None, timeout: float | None = None
    ) -> httpcore.NetworkStream:
        try:
            timeout = _clamp(timeout)
        except _BudgetSpent:
            self._inner.close()  # httpcore never sees this stream, so it can't close it
            raise
        return _DeadlineStream(self._inner.start_tls(ssl_context, server_hostname, timeout))

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


Resolver = Callable[[str, int], list[str]]


def _resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class _DeadlineBackend(httpcore.NetworkBackend):
    def __init__(self, inner: httpcore.NetworkBackend, resolve: Resolver | None) -> None:
        self._inner = inner
        self._resolve = resolve

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        if _BUDGET.get() is None or self._resolve is None:
            stream = self._inner.connect_tcp(
                host, port, _clamp(timeout), local_address, socket_options
            )
            return _DeadlineStream(stream)
        # Own the address loop: each address not yet tried gets an equal share of
        # the time left, so an unreachable first address can't spend the time a
        # reachable later one needs. (TLS still verifies the origin's name: httpcore
        # passes it to start_tls.)
        try:
            addresses = self._resolve(host, port)
        except OSError as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        failure: Exception = httpcore.ConnectError("no address to connect to")
        for index, address in enumerate(addresses):
            left = _clamp(timeout)
            share = None if left is None else left / (len(addresses) - index)
            try:
                stream = self._inner.connect_tcp(
                    address, port, share, local_address, socket_options
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                failure = exc
                continue
            return _DeadlineStream(stream)
        raise failure

    def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> httpcore.NetworkStream:
        stream = self._inner.connect_unix_socket(path, _clamp(timeout), socket_options)
        return _DeadlineStream(stream)

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


def deadline_transport(
    network_backend: httpcore.NetworkBackend | None = None,
    *,
    resolve: Resolver | None = None,
) -> httpx.HTTPTransport:
    """The production transport: httpx's own, with the call's deadline on every socket call.

    ``network_backend`` and ``resolve`` replace the socket layer and DNS (tests
    use in-memory ones; an injected backend without ``resolve`` is handed the
    host name). httpx exposes no hook for the backend, so this reaches into its
    pool and fails closed if that layout ever changes rather than lose the
    bound. As with any explicit httpx transport, ``HTTPS_PROXY`` is not read:
    msx reaches Microsoft directly."""
    transport = httpx.HTTPTransport()
    pool = getattr(transport, "_pool", None)
    inner = getattr(pool, "_network_backend", None)
    if not isinstance(pool, httpcore.ConnectionPool) or not isinstance(
        inner, httpcore.NetworkBackend
    ):
        transport.close()
        raise RuntimeError("cannot enforce the Graph call deadline on this httpx version")
    if network_backend is None:
        network_backend, resolve = inner, resolve or _resolve
    pool._network_backend = _DeadlineBackend(network_backend, resolve)
    return transport


class LiveGraphClient:
    """``GraphPort`` over HTTPS for graph.microsoft.com and api.security.microsoft.com."""

    def __init__(
        self,
        token_provider: TokenProvider,
        *,
        allow_writes: bool = False,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        """``transport`` is owned: ``close()`` closes it, so don't share one.

        It defaults to ``deadline_transport()``; an injected transport (tests)
        gets only the per-chunk deadline check on the response body."""
        self._token_provider = token_provider
        self._allow_writes = allow_writes
        self._sleep = sleep
        self._max_response_bytes = max_response_bytes
        self._http = httpx.Client(
            transport=transport if transport is not None else deadline_transport(),
            follow_redirects=False,
            headers={"Accept": "application/json"},
        )
        self.transcript: list[RecordedCall] = []
        # One count per HTTP exchange, rather than per logical call. A read can
        # retry after throttling, follow nextLink pages, or fail after it was sent;
        # callers that report Microsoft read cost need all of those attempts.
        self.request_attempts = 0
        # One per client, as the Entra admin center sends one per browser session.
        self._session_id = uuid.uuid4().hex

    @property
    def allow_writes(self) -> bool:
        """Fixed at construction: only production live mode (D7) passes True."""
        return self._allow_writes

    @property
    def write_calls(self) -> list[RecordedCall]:
        return [c for c in self.transcript if c.method != "GET"]

    def warm(self, url: str) -> None:
        """Mint, or refresh, the token for ``url``'s API now.

        The coordinator calls this before ``dispatch_write`` marks the run, so a
        lapsed sign-in (or a slow refresh) happens before anything is held or
        sent; the write's own attempt then finds the token cached."""
        self._token_provider(_origin(_target(url)))

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> LiveGraphClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- GraphPort --------------------------------------------------------

    def get(self, url: str, purpose: str = "", *, _seen: set[str] | None = None) -> dict[str, Any]:
        """The resource, or every page of a collection merged into one ``value``.

        A collection is held whole: a caller that only needs totals reads
        ``pages()`` instead."""
        pages = self.pages(url, purpose, _seen=_seen)
        first = next(pages)
        rest = list(pages)
        if not rest:
            return first
        merged = dict(first)
        merged["value"] = [row for page in (first, *rest) for row in page["value"]]
        return merged

    def post_read(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        """POST a request that changes nothing in the tenant, sent and retried as a read:
        an Intune report export job (``reports/exportJobs``) only asks Intune to build a
        file, so a retried one at worst asks for a second file. It isn't on the
        transcript, whose entries other than GET are the writes (``write_calls``)."""
        target = _target(url)
        return self._send("POST", target, _log_path(target), payload, read=True)

    def download(self, url: str) -> bytes:
        """A report export's file, from the storage link Intune hands back.

        The link's query is its credential (docs/inventory-sync-design.md, INV-7): it
        goes only over HTTPS to blob storage, without msx's token, is never redirected,
        and only its path is logged. The file is capped as any answer is
        (``max_response_bytes``), gets the caller's deadline as any call does, and is
        asked for again on the answers a read is (``_READ_RETRYABLE``), within it."""
        target = _storage_target(url)
        path = _log_path(target)
        due = _default_deadline()
        backoff = FIRST_BACKOFF_S
        attempt = 0
        while True:
            attempt += 1
            started = time.monotonic()
            try:
                response = self._exchange("GET", target, None, {}, due)
            except (_NoTimeToSend, _DeadlinePassed) as exc:
                raise GraphDeadlineExceeded(
                    "GET", path, None, None, due, "the export's file hadn't finished arriving"
                ) from exc
            except _ResponseTooLarge as exc:
                raise GraphRequestError("GET", path, exc.status, "responseTooLarge") from exc
            status = response.status_code
            asked = None if status == 200 else _retry_after(response)
            logger.info(
                "download GET %s -> %s",
                path,
                status,
                extra={
                    "graph_method": "GET",
                    "graph_path": path,
                    "graph_status": status,
                    "graph_attempt": attempt,
                    "graph_ms": round((time.monotonic() - started) * 1000),
                    "graph_bytes": len(response.content),
                    "graph_retry_after_s": asked,
                },
            )
            if status == 200:
                return response.content
            if status not in _READ_RETRYABLE:
                raise GraphRequestError("GET", path, status)
            wait = asked
            if wait is None:
                wait, backoff = backoff, backoff * 2
            if time.monotonic() + wait >= due.at:
                raise GraphDeadlineExceeded(
                    "GET", path, status, None, due, f"storage answered {status}", retry_after=asked
                )
            self._sleep(wait)

    def batched_pages(self, url: str, purpose: str = "") -> Iterator[dict[str, Any]]:
        """``pages(url)``, each page asked for inside ``POST /{version}/$batch``, as the
        Entra admin center asks for sign-ins (``chassis.diagnosis.signin_list_url``)."""
        return self.pages(url, purpose, batched=True)

    def get_each(self, urls: Sequence[str], purpose: str = "") -> list[dict[str, Any]]:
        """Each of ``urls``, GETs on one Graph version, answered as ``get`` answers it and
        in the same order, sent ``BATCH_MAX_REQUESTS`` to a ``POST /{version}/$batch``.

        Learn's JSON batching (sources.GRAPH_JSON_BATCHING): the batch answers 200 even
        when requests inside it fail, and its answers come in any order, each under its
        request's ``id``. Those answered 429, 503 or 504 go again in a new batch after
        the longest ``Retry-After`` among them
        (https://learn.microsoft.com/graph/throttling#throttling-and-batching), or the
        backoff when none gives one, within the caller's deadline as any read's retries
        are; any other failed answer raises as ``get`` would for that URL. A linked next
        page is read to its end. Each URL goes on the transcript once, as the GET it is;
        the batch's POST changes nothing, so it doesn't (``write_calls``)."""
        if not urls:
            return []
        targets = [_target(url) for url in urls]
        first = targets[0]
        version = "/" + first.raw_path.decode("ascii").lstrip("/").partition("/")[0]
        base = f"{_origin(first)}{version}"
        if _origin(first) != GRAPH_AUDIENCE or not all(u.startswith(base + "/") for u in urls):
            raise GraphRequestError("GET", _log_path(first), None, "notBatchable")
        batch = _target(f"{base}/$batch")
        batch_path = _log_path(batch)
        declared = current_deadline() is not None
        due = _default_deadline()
        answers: list[dict[str, Any]] = [{} for _ in urls]
        for start in range(0, len(urls), BATCH_MAX_REQUESTS):
            # As pages(): a caller's deadline bounds every batch; with none, each is a call.
            chunk_due = due if declared else _default_deadline()
            waiting = list(range(start, min(start + BATCH_MAX_REQUESTS, len(urls))))
            record = [RecordedCall(method="GET", url=urls[i], purpose=purpose) for i in waiting]
            backoff = FIRST_BACKOFF_S
            while waiting:
                ids = {str(n): i for n, i in enumerate(waiting, 1)}
                requests = [
                    {"id": rid, "method": "GET", "url": urls[i][len(base) :]}
                    for rid, i in ids.items()
                ]
                body = self._send(
                    "POST",
                    batch,
                    batch_path,
                    {"requests": requests},
                    record=record,
                    due=chunk_due,
                    read=True,
                )
                record = []  # a request asked again is already on the transcript
                replies = body.get("responses")
                by_id = {
                    str(reply.get("id")): reply
                    for reply in (replies if isinstance(replies, list) else [])
                    if isinstance(reply, dict)
                }
                again: list[int] = []
                asked: list[float] = []
                throttled: tuple[str, int, str | None] | None = None
                for rid, i in ids.items():
                    path = _log_path(targets[i])
                    response = _batch_reply(by_id.get(rid), path)
                    status = response.status_code
                    logger.info(
                        "graph GET %s -> %s (in %s)",
                        path,
                        status,
                        batch_path,
                        extra={
                            "graph_method": "GET",
                            "graph_path": path,
                            "graph_status": status,
                            "graph_batch": batch_path,
                        },
                    )
                    if 200 <= status < 300:
                        page = _json_object(response, "GET", path)
                        answers[i] = self._rest_of(page, targets[i], path, purpose)
                        continue
                    code = _error_code(response)
                    if status == 404:
                        raise LiveGraphRouteError("GET", path, code)
                    if status not in _READ_RETRYABLE:
                        raise GraphRequestError("GET", path, status, code)
                    again.append(i)
                    wait = _retry_after(response)
                    if wait is not None:
                        asked.append(wait)
                    throttled = throttled or (path, status, code)
                if throttled is not None:
                    path, status, code = throttled
                    longest = max(asked) if asked else None
                    wait = longest
                    if wait is None:
                        wait, backoff = backoff, backoff * 2
                    if time.monotonic() + wait >= chunk_due.at:
                        reason = (
                            f"Microsoft answered {status} inside a batch and asked us to wait "
                            f"{wait:.0f} s"
                            if longest is not None
                            else f"Microsoft answered {status} inside a batch; the next retry "
                            f"is {wait:.0f} s away"
                        )
                        raise GraphDeadlineExceeded(
                            "GET", path, status, code, chunk_due, reason, retry_after=longest
                        )
                    self._sleep(wait)
                waiting = again
        return answers

    def _rest_of(
        self, page: dict[str, Any], target: httpx.URL, path: str, purpose: str
    ) -> dict[str, Any]:
        """A batched answer with every page it links merged into its ``value``, as
        ``get`` merges them; the pages after it are asked for alone (``pages``)."""
        next_link = page.pop("@odata.nextLink", None)
        if next_link is None:
            return page
        if not isinstance(page.get("value"), list):
            raise GraphRequestError("GET", path, 200, "nextLinkWithoutValue")
        page_target = _target(next_link, strict=False) if isinstance(next_link, str) else None
        if page_target is None or _origin(page_target) != _origin(target):
            raise GraphRequestError("GET", path, 200, "crossOriginNextLink")
        rest = self.get(next_link, purpose, _seen={str(target)})
        if not isinstance(rest.get("value"), list):
            raise GraphRequestError("GET", path, 200, "pageWithoutValue")
        page["value"] = [*page["value"], *rest["value"]]
        return page

    def pages(
        self,
        url: str,
        purpose: str = "",
        *,
        batched: bool = False,
        _seen: set[str] | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Each page as Microsoft sends it (``@odata.nextLink`` removed), in order.

        Every nextLink is followed *as given* until there is none: no page or row
        cap. A caller's deadline (``deadline()``) bounds every page together, so a
        collection too long to read in time fails saying how far it got. With none
        declared (a job, the worker), each page is its own call and gets
        ``default_deadline()``'s bound for that call: a filtered sign-in read on
        the pilot tenant came back as pages that together outlasted one call's 60 s
        (2026-10-16), and nothing but that one call's limit had stopped it."""
        declared = current_deadline() is not None
        due = _default_deadline()
        target = _target(url)
        path = _log_path(target)
        seen = set() if _seen is None else set(_seen)
        if str(target) in seen:
            raise GraphRequestError("GET", path, 200, "repeatedNextLink")
        seen.add(str(target))
        record = RecordedCall(method="GET", url=url, purpose=purpose)
        body = self._send(
            "GET", target, path, record=record, due=due, batched=url if batched else None
        )
        next_link = body.pop("@odata.nextLink", None)
        if next_link is not None and not isinstance(body.get("value"), list):
            raise GraphRequestError("GET", path, 200, "nextLinkWithoutValue")
        yield body
        pages, rows = 1, len(body["value"]) if next_link is not None else 0
        while next_link is not None:
            page_target = _target(next_link, strict=False) if isinstance(next_link, str) else None
            if page_target is None or _origin(page_target) != _origin(target):
                refused = GraphRequestError("GET", path, 200, "crossOriginNextLink")
                host = _host(next_link)
                if host:
                    # Its host only, so a failure says where Microsoft pointed: Learn's
                    # Defender changes example links to another host.
                    refused.args = (f"{refused.args[0]} to {host}",)
                raise refused
            if str(page_target) in seen:
                raise GraphRequestError("GET", path, 200, "repeatedNextLink")
            seen.add(str(page_target))
            try:
                page = self._send(
                    "GET",
                    page_target,
                    path,
                    due=due if declared else _default_deadline(),
                    batched=next_link if batched else None,
                )
            except GraphDeadlineExceeded as exc:
                exc.args = (
                    f"{exc.args[0]} (after {plural(pages, 'page')}, {plural(rows, 'row')})",
                )
                raise
            if not isinstance(page.get("value"), list):
                raise GraphRequestError("GET", path, 200, "pageWithoutValue")
            next_link = page.pop("@odata.nextLink", None)
            pages, rows = pages + 1, rows + len(page["value"])
            yield page

    def post(
        self, url: str, payload: dict[str, Any] | None = None, purpose: str = ""
    ) -> dict[str, Any]:
        return self._write("POST", url, payload, purpose)

    def patch(self, url: str, payload: dict[str, Any], purpose: str = "") -> dict[str, Any]:
        return self._write("PATCH", url, payload, purpose)

    def delete(self, url: str, purpose: str = "") -> dict[str, Any]:
        return self._write("DELETE", url, None, purpose)

    # -- plumbing ---------------------------------------------------------

    def _write(
        self, method: str, url: str, payload: dict[str, Any] | None, purpose: str
    ) -> dict[str, Any]:
        target = _target(url)
        path = _log_path(target)
        if not self._allow_writes:
            raise LiveWritesDisabled(method, path)
        record = RecordedCall(method=method, url=url, payload=payload, purpose=purpose)
        return self._send(method, target, path, payload, record=record)

    def _send(
        self,
        method: str,
        target: httpx.URL,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        record: RecordedCall | list[RecordedCall] | None = None,
        due: Deadline | None = None,
        batched: str | None = None,
        read: bool = False,
    ) -> dict[str, Any]:
        """``record``: what goes on the transcript once the request goes out (a batch's
        GETs, for ``get_each``). ``batched``: send this GET (the URL as the caller wrote
        it) inside a ``$batch`` and read its answer as if it had come alone
        (``_exchange_batched``).
        ``read``: a POST that changes nothing in the tenant, retried as a read is
        (``post_read``)."""
        write = method != "GET" and not read
        if due is None:
            due = _default_deadline()
        backoff = FIRST_BACKOFF_S
        attempt = 0
        # The last answer asking for a retry, so a retry that runs out of time says what
        # came before it: on the pilot tenant (2026-10-27) Microsoft answered a sign-in read
        # 429 after 60 s, and only the unfinished retry was named.
        throttled = ""
        while True:
            attempt += 1
            no_time = (
                f"{throttled}no time was left to ask again" if throttled else "no time left to ask"
            )
            if not write and time.monotonic() >= due.at:
                raise GraphDeadlineExceeded(method, path, None, None, due, no_time)
            try:
                with _bounded(due):  # Entra's token answer counts against the same deadline
                    token = self._token_provider(_origin(target))
            except GraphDeadlineExceeded as exc:
                if write:  # nothing was sent
                    raise GraphWriteNotApplied(method, path, None, "deadlineExceeded") from exc
                if throttled:
                    exc.args = (f"{method} {path}: {throttled}the retry's token: {exc.args[0]}",)
                raise
            headers = {"Authorization": f"Bearer {token}"}
            if record is not None and attempt == 1:
                # Recorded once the request is about to go out: a token failure
                # above means nothing was sent, so nothing is on the transcript.
                self.transcript.extend(record if isinstance(record, list) else [record])
            started = time.monotonic()
            try:
                if batched is not None:
                    response = self._exchange_batched(batched, target, headers, due)
                else:
                    response = self._exchange(method, target, payload, headers, due)
            except _NoTimeToSend as exc:
                if not write:
                    raise GraphDeadlineExceeded(method, path, None, None, due, no_time) from exc
                raise GraphWriteNotApplied(method, path, None, "deadlineExceeded") from exc
            except _DeadlinePassed as exc:
                if not write:
                    unfinished = (
                        f"{throttled}it hadn't finished answering the retry"
                        if throttled
                        else "Microsoft hadn't finished answering"
                    )
                    raise GraphDeadlineExceeded(method, path, None, None, due, unfinished) from exc
                raise GraphWriteOutcomeUnknown(method, path, None, "deadlineExceeded") from exc
            except _ResponseTooLarge as exc:
                kind = GraphWriteOutcomeUnknown if write else GraphRequestError
                raise kind(method, path, exc.status, "responseTooLarge") from exc
            except httpx.TransportError as exc:
                if not write:
                    raise
                unsent = isinstance(exc, _NOT_SENT)
                kind = GraphWriteNotApplied if unsent else GraphWriteOutcomeUnknown
                raise kind(method, path, None, type(exc).__name__) from exc
            status = response.status_code
            took = time.monotonic() - started
            asked = None if 200 <= status < 300 else _retry_after(response)
            logger.info(
                "graph %s %s -> %s",
                method,
                path,
                status,
                extra={
                    "graph_method": method,
                    "graph_path": path,
                    "graph_status": status,
                    "graph_attempt": attempt,
                    "graph_ms": round(took * 1000),
                    "graph_retry_after_s": asked,
                },
            )
            if 200 <= status < 300:
                try:
                    return _json_object(response, method, path)
                except GraphRequestError as exc:
                    if not write:
                        raise
                    # The tenant accepted the write; only its answer is unusable.
                    raise GraphWriteOutcomeUnknown(method, path, status, exc.code) from exc
            code = _error_code(response)
            if write and not 400 <= status < 500:
                raise GraphWriteOutcomeUnknown(method, path, status, code)
            if write and status != 429:
                raise GraphWriteNotApplied(method, path, status, code)
            if status == 404:
                raise LiveGraphRouteError(method, path, code)
            if not write and status not in _READ_RETRYABLE:
                raise GraphRequestError(method, path, status, code)
            wait = asked
            if wait is None:
                wait, backoff = backoff, backoff * 2
            if write and time.monotonic() + wait >= due.at:
                # Throttled, so not applied: Microsoft asked for a wait past the deadline.
                raise GraphWriteNotApplied(method, path, status, code)
            if time.monotonic() + wait >= due.at:
                reason = (
                    f"Microsoft answered {status} and asked us to wait {wait:.0f} s"
                    if asked is not None
                    else f"Microsoft answered {status}; the next retry is {wait:.0f} s away"
                )
                raise GraphDeadlineExceeded(
                    method, path, status, code, due, reason, retry_after=asked
                )
            throttled = f"Microsoft answered {status} after {took:.0f} s, and "
            self._sleep(wait)

    def _exchange_batched(
        self, url: str, target: httpx.URL, headers: dict[str, str], due: Deadline
    ) -> httpx.Response:
        """GET ``url`` inside ``POST /{version}/$batch``, answered as if sent alone: the
        inner status, headers and body, so ``_send`` retries and refuses it like any GET.

        Learn's JSON batching (sources.GRAPH_JSON_BATCHING): ``url`` is relative to the
        version, each request carries an ``id`` its answer echoes, and the batch can
        answer 200 while a request inside it fails. The Entra admin center sends its
        sign-in reads this way, with Graph's documented ``client-request-id``
        correlation header (and its ``x-ms-`` twins) on the batch and the request."""
        version = "/" + target.raw_path.decode("ascii").lstrip("/").partition("/")[0]
        base = f"{_origin(target)}{version}"
        if not url.startswith(base + "/"):
            raise GraphRequestError("GET", _log_path(target), None, "notBatchable")
        request_id = str(uuid.uuid4())
        correlation = {
            "client-request-id": request_id,
            "x-ms-client-request-id": request_id,
            "x-ms-client-session-id": self._session_id,
        }
        batch = {
            "requests": [
                {"id": request_id, "method": "GET", "url": url[len(base) :], "headers": correlation}
            ]
        }
        outer = self._exchange(
            "POST", _target(f"{base}/$batch"), batch, {**headers, **correlation}, due
        )
        if outer.status_code != 200:
            return outer
        try:
            answers = outer.json()["responses"]
            [answer] = [a for a in answers if isinstance(a, dict) and a.get("id") == request_id]
            status = int(answer["status"])
        except (ValueError, KeyError, TypeError):
            raise GraphRequestError("GET", _log_path(target), 200, "batchWithoutAnswer") from None
        inner_headers = answer.get("headers")
        return httpx.Response(
            status,
            headers=inner_headers if isinstance(inner_headers, dict) else {},
            json=answer.get("body"),
        )

    def _exchange(
        self,
        method: str,
        target: httpx.URL,
        payload: dict[str, Any] | None,
        headers: dict[str, str],
        due: Deadline,
    ) -> httpx.Response:
        left = due.at - time.monotonic()
        if left <= 0:
            raise _NoTimeToSend
        self.request_attempts += 1
        # Every socket operation is also clamped to the time left by the budget below.
        timeout = httpx.Timeout(left)
        budget = _Budget(due.at)
        token = _BUDGET.set(budget)
        try:
            response = self._stream(method, target, payload, headers, timeout, due.at)
        except _BudgetSpent as exc:
            raise _DeadlinePassed if exc.sent else _NoTimeToSend from exc
        except httpx.TimeoutException as exc:
            if time.monotonic() < due.at:
                raise  # an ordinary phase timeout: classified by its type
            raise _DeadlinePassed if budget.sent else _NoTimeToSend from exc
        finally:
            _BUDGET.reset(token)
        return response

    def _stream(
        self,
        method: str,
        target: httpx.URL,
        payload: dict[str, Any] | None,
        headers: dict[str, str],
        timeout: httpx.Timeout,
        deadline: float | None = None,
    ) -> httpx.Response:
        with self._http.stream(
            method, target, json=payload, headers=headers, timeout=timeout
        ) as response:
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > self._max_response_bytes:
                    raise _ResponseTooLarge(response.status_code)
                chunks.append(chunk)
                if deadline is not None and time.monotonic() > deadline:
                    raise _DeadlinePassed
        # iter_bytes() has already undone any Content-Encoding (Graph gzips when
        # asked), so the rebuilt response must not claim one: httpx would decode
        # the body a second time and fail.
        headers = response.headers.copy()
        for name in ("Content-Encoding", "Content-Length"):
            headers.pop(name, None)
        return httpx.Response(response.status_code, headers=headers, content=b"".join(chunks))


def _target(url: str, *, strict: bool = True) -> httpx.URL | None:
    """Parse once, with the parser that sends: refuse anything off the allow-list."""
    try:
        target = httpx.URL(url.replace("#", "%23"))
    except httpx.InvalidURL:
        target = None
    if (
        target is None
        or target.scheme != "https"
        or target.userinfo
        or target.port is not None
        or _origin(target) not in AUDIENCES
    ):
        if strict:
            raise ValueError("refusing a live call: not a valid URL on an allowed API origin")
        return None
    return target


def _origin(target: httpx.URL) -> str:
    return f"{target.scheme}://{target.host}"


def _host(url: object) -> str | None:
    """A link's host, for a failure to name; never its path or query."""
    try:
        return httpx.URL(str(url)).host or None
    except httpx.InvalidURL:
        return None


def _storage_target(url: str) -> httpx.URL:
    """A report export's storage link, or refused: HTTPS to blob storage only."""
    try:
        target = httpx.URL(url)
    except httpx.InvalidURL:
        target = None
    if (
        target is None
        or target.scheme != "https"
        or target.userinfo
        or target.port is not None
        or not target.host.endswith(STORAGE_HOST_SUFFIX)
    ):
        raise ValueError("refusing a download: not an HTTPS link to Azure blob storage")
    return target


def _log_path(target: httpx.URL) -> str:
    """The request path as sent, never the query, with UPN-bearing segments redacted.

    httpx percent-encodes the path, so a control character smuggled into an
    interpolated value (``%0A``) stays encoded and can't forge a log line."""
    segments = target.raw_path.decode("ascii").partition("?")[0].split("/")
    return "/".join("{upn}" if "@" in unquote(segment) else segment for segment in segments)


def _batch_reply(reply: dict[str, Any] | None, path: str) -> httpx.Response:
    """One answer from a ``$batch``'s ``responses``, as if it had come alone: its status,
    headers and body (sources.GRAPH_JSON_BATCHING)."""
    try:
        status = int(reply["status"]) if reply is not None else None
    except (TypeError, KeyError, ValueError):
        status = None
    if reply is None or status is None:
        raise GraphRequestError("GET", path, 200, "batchWithoutAnswer")
    headers = reply.get("headers")
    kept = {
        name: str(value)
        for name, value in (headers.items() if isinstance(headers, dict) else ())
        if isinstance(name, str) and isinstance(value, str | int | float)
    }
    if reply.get("body") is None:
        return httpx.Response(status, headers=kept)
    return httpx.Response(status, headers=kept, json=reply["body"])


def _json_object(response: httpx.Response, method: str, path: str) -> dict[str, Any]:
    if not response.content:
        return {}  # 202/204 actions: no body
    try:
        body = response.json()
    except ValueError as exc:
        raise GraphRequestError(method, path, response.status_code, "nonJsonBody") from exc
    if not isinstance(body, dict):
        raise GraphRequestError(method, path, response.status_code, "nonObjectBody")
    return body


def _error_code(response: httpx.Response) -> str | None:
    try:
        error = response.json().get("error")
    except (ValueError, AttributeError):
        return None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) and code else None


def _retry_after(response: httpx.Response) -> float | None:
    raw = response.headers.get("Retry-After")
    if raw is None:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        pass
    else:
        # RFC 9110 allows whole seconds or a date: "Infinity" or "NaN" is no answer, and
        # would make the log line that records the wait invalid JSON.
        return max(0.0, seconds) if math.isfinite(seconds) else None
    try:
        when = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - datetime.now(UTC)).total_seconds())
