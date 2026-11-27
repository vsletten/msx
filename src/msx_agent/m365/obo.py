"""On-behalf-of access tokens for ``LiveGraphClient``: an MCP caller acting as themself.

The hosted ``/mcp`` accepts an Entra access token issued to msx
(``mcp/entra.py`` validates it). To read or change the tenant as that person,
msx exchanges it at Entra's token endpoint for a Graph or Defender token, one
resource at a time with ``/.default``: the on-behalf-of flow
(https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow).
The caller's token goes nowhere but Entra, and the tokens Entra returns go
nowhere but their API. No new consent is involved: the exchange runs as msx's
own registration, whose Graph and Defender delegated permissions a tenant admin
has already granted.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError

from msx_agent.graph.live import GraphDeadlineExceeded, current_deadline, time_left
from msx_agent.m365.entra import SCOPES_FOR, OboAppFactory
from msx_agent.m365.settings import EntraSettings
from msx_agent.m365.tokens import (
    EXPIRED_CODES,
    ApiNotGranted,
    AuthorizationExpired,
    TokenUnavailable,
    not_granted_code,
)

MCP_REAUTH = "sign in to msx again in your MCP client"
# A cached token is handed out only while it has at least this long left, so a
# Graph call made with it doesn't meet an expired token on the way.
EXPIRY_SKEW_S = 120
# Callers' tokens last about an hour; this bounds the process's memory, not the
# number of people: a token evicted early is just exchanged again.
MAX_CACHED = 512


class McpSignInLapsed(AuthorizationExpired):
    """Entra won't exchange the MCP caller's token: they must sign in again in their client.

    ``claims`` is Entra's claims challenge when Conditional Access asks for more
    (for example multifactor authentication); the client presents it on its next
    sign-in. Nothing is stored for this caller, so no roles are unconfirmed."""

    def __init__(self, code: str, claims: str | None = None) -> None:
        self.connection_id = None
        self.code = code
        self.claims = claims
        self.next_step = MCP_REAUTH
        RuntimeError.__init__(
            self, f"Microsoft sign-in for this MCP session has lapsed ({code}). Next: {MCP_REAUTH}"
        )


class OboCache:
    """Exchanged tokens, keyed by a hash of the caller's token and the API.

    MSAL never reads its cache for on-behalf-of, and ``LiveGraphClient`` asks for
    a token on every HTTP attempt, so without this each Graph call would cost an
    Entra round trip. One per process; safe across threads."""

    def __init__(self, *, clock: Callable[[], float] = time.time, max_size: int = MAX_CACHED):
        self._clock = clock
        self._max = max_size
        self._tokens: OrderedDict[tuple[str, str], tuple[str, float]] = OrderedDict()
        self._inflight: dict[tuple[str, str], Future[str]] = {}
        self._lock = threading.Lock()

    def get(self, assertion: str, audience: str) -> str | None:
        key = (_digest(assertion), audience)
        with self._lock:
            return self._get_locked(key)

    def _get_locked(self, key: tuple[str, str]) -> str | None:
        entry = self._tokens.get(key)
        if entry is None:
            return None
        if entry[1] - EXPIRY_SKEW_S <= self._clock():
            del self._tokens[key]
            return None
        self._tokens.move_to_end(key)
        return entry[0]

    def put(self, assertion: str, audience: str, token: str, expires_in: object) -> None:
        try:
            lifetime = float(expires_in)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return  # no lifetime: don't guess one
        if lifetime <= EXPIRY_SKEW_S:
            return
        key, now = (_digest(assertion), audience), self._clock()
        with self._lock:
            self._tokens[key] = (token, now + lifetime)
            self._tokens.move_to_end(key)
            for key in [k for k, (_, due) in self._tokens.items() if due - EXPIRY_SKEW_S <= now]:
                del self._tokens[key]
            while len(self._tokens) > self._max:
                self._tokens.popitem(last=False)

    def get_or_create(
        self,
        assertion: str,
        audience: str,
        create: Callable[[], tuple[str, object]],
    ) -> str:
        """Return a cached token or share one in-flight exchange for this exact key."""
        key = (_digest(assertion), audience)
        with self._lock:
            cached = self._get_locked(key)
            if cached is not None:
                return cached
            future = self._inflight.get(key)
            leader = future is None
            if future is None:
                future = Future()
                self._inflight[key] = future
        if not leader:
            left, due = time_left(), current_deadline()
            try:
                return future.result(timeout=left)
            except FutureTimeoutError:
                # ``Future.result`` also re-raises a completed flight's own
                # ``TimeoutError``. Propagate that unchanged; only an unfinished
                # future means this caller's wait budget expired.
                if future.done():
                    return future.result()
                assert due is not None
                raise GraphDeadlineExceeded(
                    "POST",
                    "/oauth2/v2.0/token",
                    None,
                    None,
                    due,
                    "deadline passed while waiting for the caller's Entra exchange",
                ) from None
        try:
            # Cache lookup and flight publication are atomic under ``_lock``;
            # different keys still exchange independently.
            token, expires_in = create()
            self.put(assertion, audience, token, expires_in)
        except BaseException as exc:
            future.set_exception(exc)
            raise
        else:
            future.set_result(token)
            return token
        finally:
            with self._lock:
                if self._inflight.get(key) is future:
                    del self._inflight[key]

    def __len__(self) -> int:
        with self._lock:
            return len(self._tokens)


class OboTokens:
    """A ``TokenProvider``: one MCP caller's token for msx, exchanged per API.

    Errors match ``DelegatedTokens``: ``ApiNotGranted`` when the tenant hasn't
    granted the API, ``McpSignInLapsed`` (an ``AuthorizationExpired``) when the
    caller must sign in again, and ``TokenUnavailable`` when Entra didn't answer."""

    def __init__(
        self,
        assertion: str,
        settings: EntraSettings,
        app_factory: OboAppFactory,
        cache: OboCache,
    ) -> None:
        self._assertion = assertion
        self._settings = settings
        self._app_factory = app_factory
        self._cache = cache

    def __call__(self, audience: str) -> str:
        scopes = SCOPES_FOR.get(audience)
        if scopes is None:
            raise ValueError("no delegated scopes for this API origin")
        return self._cache.get_or_create(
            self._assertion, audience, lambda: self._exchange(audience, scopes)
        )

    def _exchange(self, audience: str, scopes: list[str]) -> tuple[str, object]:
        app = self._app_factory(self._settings)
        try:
            result = app.acquire_token_on_behalf_of(self._assertion, list(scopes))
        except Exception as exc:  # MSAL's HTTP layer: timeouts, resets, DNS
            raise TokenUnavailable(type(exc).__name__) from None
        if not result or "access_token" not in result:
            code = str((result or {}).get("error") or "noToken")
            not_granted = not_granted_code(result)
            if not_granted is not None:
                raise ApiNotGranted(audience, not_granted)
            if code in EXPIRED_CODES:
                claims = (result or {}).get("claims")
                raise McpSignInLapsed(code, claims if isinstance(claims, str) else None)
            raise TokenUnavailable(code)
        token = str(result["access_token"])
        return token, result.get("expires_in")


def _digest(assertion: str) -> str:
    # Only a hash of the caller's token is kept as a key, never the token itself.
    return hashlib.sha256(assertion.encode()).hexdigest()
