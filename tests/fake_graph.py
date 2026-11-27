"""Fake Graph + Defender API server for ``LiveGraphClient`` tests.

An ``httpx.MockTransport`` handler that answers every request through a
``FakeTenantClient``, so responses come only from the fake tenant's Learn-shaped data
library and its tenant-state overlay (§9: no invented packets). What the
harness adds is HTTP plumbing documented on Learn, never tenant data:

- bearer-token checks per API origin;
- 404/400 error envelopes in the documented ``{"error": {"code", "message"}}``
  shape (https://learn.microsoft.com/graph/errors);
- optional server-side paging that splits a collection across
  ``@odata.nextLink`` pages (https://learn.microsoft.com/graph/paging);
- scripted faults (429/503/504 with or without ``Retry-After``), either
  instead of the real answer or *after* the fake tenant applied the
  request, to model a gateway that failed after the backend acted
  (https://learn.microsoft.com/graph/throttling).
- gzip-compressed bodies whenever the request accepts gzip, as Graph and the
  Defender API answer httpx's default ``Accept-Encoding`` (HTTP content
  coding, RFC 9110 §8.4).

It routes on what actually crossed the wire (``raw_path``), so a URL httpx
truncated, at a ``#`` for instance, reaches the fake tenant truncated too.

Nothing here opens a socket.
"""

from __future__ import annotations

import gzip
import json
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from fake_tenant.client import FakeRouteError, FakeTenantClient

from msx_agent.graph.live import DEFENDER_AUDIENCE, GRAPH_AUDIENCE

TOKENS = {GRAPH_AUDIENCE: "fake-graph-token", DEFENDER_AUDIENCE: "fake-defender-token"}
_SKIPTOKEN = re.compile(r"[?&]\$skiptoken=(\d+)$")


def token_provider(audience: str) -> str:
    """The provider a test hands ``LiveGraphClient``: one fake token per origin."""
    return TOKENS[audience]


# Documented error codes: Graph https://learn.microsoft.com/graph/errors (code
# table; 429 from https://learn.microsoft.com/graph/throttling), Defender
# https://learn.microsoft.com/defender-endpoint/api/common-errors.
_CODES = {
    (GRAPH_AUDIENCE, 400): "invalidRequest",
    (GRAPH_AUDIENCE, 401): "unauthenticated",
    (GRAPH_AUDIENCE, 404): "itemNotFound",
    (GRAPH_AUDIENCE, 429): "TooManyRequests",
    (GRAPH_AUDIENCE, 503): "serviceNotAvailable",
    (DEFENDER_AUDIENCE, 400): "BadRequest",
    (DEFENDER_AUDIENCE, 401): "Unauthorized",
    (DEFENDER_AUDIENCE, 404): "ResourceNotFound",
    (DEFENDER_AUDIENCE, 429): "TooManyRequests",
}


@dataclass
class Fault:
    status: int
    method: str | None = None  # None matches any method
    retry_after: str | None = None
    after: bool = False  # apply the request to the fake tenant, then fail


@dataclass
class FakeGraph:
    backend: FakeTenantClient
    page_size: int | None = None
    requests: list[httpx.Request] = field(default_factory=list)
    faults: deque[Fault] = field(default_factory=deque)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(unbatch(self.handle))

    def inject(
        self,
        status: int,
        *,
        method: str | None = None,
        retry_after: str | None = None,
        after: bool = False,
        times: int = 1,
    ) -> None:
        self.faults.extend(Fault(status, method, retry_after, after) for _ in range(times))

    def handle(self, request: httpx.Request) -> httpx.Response:
        response = self._answer(request)
        if not response.content or "gzip" not in request.headers.get("Accept-Encoding", ""):
            return response
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        headers["Content-Encoding"] = "gzip"
        return httpx.Response(
            response.status_code, headers=headers, content=gzip.compress(response.content)
        )

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        origin = f"{request.url.scheme}://{request.url.host}"
        if request.headers.get("Authorization") != f"Bearer {TOKENS.get(origin)}":
            return _error(401, _CODES[(origin, 401)])
        fault = None
        if self.faults and self.faults[0].method in (None, request.method):
            fault = self.faults.popleft()
            if not fault.after:
                return _fault(origin, fault)

        # Exactly what crossed the wire: the fake tenant decodes it once, as
        # Graph does, so a double-encoded value can't pass as a quote here.
        url = f"{origin}{request.url.raw_path.decode('ascii')}"
        page = 0
        if request.method == "GET" and (match := _SKIPTOKEN.search(url)):
            page = int(match.group(1))
            url = url[: match.start()]
        try:
            body = self._dispatch(request, url)
        except FakeRouteError as exc:
            return _error(404, _CODES[(origin, 404)], message=str(exc))
        except ValueError as exc:
            return _error(400, _CODES[(origin, 400)], message=str(exc))
        if fault is not None:
            return _fault(origin, fault)
        if request.method == "GET":
            return httpx.Response(200, json=self._page(url, body, page))
        if body == {}:
            return httpx.Response(204)
        return httpx.Response(201 if request.method == "POST" else 200, json=body)

    def _dispatch(self, request: httpx.Request, url: str) -> dict[str, Any]:
        payload = json.loads(request.content) if request.content else None
        if request.method == "GET":
            return self.backend.get(url, purpose="fake-graph")
        if request.method == "POST":
            return self.backend.post(url, payload, purpose="fake-graph")
        if request.method == "PATCH":
            return self.backend.patch(url, payload, purpose="fake-graph")
        if request.method == "DELETE":
            return self.backend.delete(url, purpose="fake-graph")
        raise ValueError(f"unsupported method {request.method}")

    def _page(self, url: str, body: dict[str, Any], page: int) -> dict[str, Any]:
        values = body.get("value")
        if self.page_size is None or not isinstance(values, list):
            return body
        start = page * self.page_size
        chunk = values[start : start + self.page_size]
        shaped = {k: v for k, v in body.items() if k != "value"} if page == 0 else {}
        shaped["value"] = chunk
        if start + self.page_size < len(values):
            joiner = "&" if "?" in url else "?"
            shaped["@odata.nextLink"] = f"{url}{joiner}$skiptoken={page + 1}"
        return shaped


def _fault(origin: str, fault: Fault) -> httpx.Response:
    headers = {"Retry-After": fault.retry_after} if fault.retry_after else {}
    if (origin, fault.status) in _CODES:
        return _error(fault.status, _CODES[(origin, fault.status)], headers=headers)
    return httpx.Response(fault.status, headers=headers)  # e.g. a gateway's bodiless 504


def _error(
    status: int,
    code: str,
    *,
    message: str = "fake-graph error",
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    return httpx.Response(
        status, json={"error": {"code": code, "message": message}}, headers=headers
    )


def unbatch(
    handle: Callable[[httpx.Request], httpx.Response],
) -> Callable[[httpx.Request], httpx.Response]:
    """``handle``, also answering ``POST /{version}/$batch`` as Learn's JSON batching
    documents it (https://learn.microsoft.com/graph/json-batching): each request goes to
    ``handle`` as if sent alone (its ``headers`` optional), its status, headers and body
    come back under its ``id``, and the batch itself answers 200."""

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or not request.url.path.endswith("/$batch"):
            return handle(request)
        version = request.url.path.removesuffix("/$batch")
        origin = f"{request.url.scheme}://{request.url.host}"
        responses = []
        for inner in json.loads(request.content)["requests"]:
            sent = httpx.Request(
                inner["method"],
                f"{origin}{version}{inner['url']}",
                headers={
                    "Authorization": request.headers["Authorization"],
                    **inner.get("headers", {}),
                },
            )
            got = handle(sent)
            responses.append(
                {
                    "id": inner["id"],
                    "status": got.status_code,
                    "headers": {
                        k: v for k, v in got.headers.items() if k.lower() in ("retry-after",)
                    },
                    "body": got.json() if got.content else None,
                }
            )
        return httpx.Response(200, json={"responses": responses})

    return answer
