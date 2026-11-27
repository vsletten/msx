"""Live-mode wiring for one deployment: whose connection, which client, which role.

The portal installs one ``M365Runtime`` on its ``TenantStore`` when D7's
deployment conditions hold (``readiness().live_capable``). Without one there is
no tenant to act on, which is the laptop case.
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID

import httpx

from msx_agent.graph.live import LiveGraphClient, TokenProvider, deadline_transport
from msx_agent.m365.connections import ConnectionStore, M365Connection
from msx_agent.m365.entra import (
    GRAPH_SCOPES,
    AppFactory,
    CacheFactory,
    OboAppFactory,
    msal_app,
    msal_cache,
    msal_obo_app,
)
from msx_agent.m365.mode import Blocker, Readiness, mode_for, readiness
from msx_agent.m365.obo import OboCache, OboTokens
from msx_agent.m365.roles import role_for
from msx_agent.m365.tokens import AuthorizationExpired, DelegatedTokens
from msx_agent.m365.vault import VaultError, seal, unseal
from msx_agent.persistence.protocols import Backend
from msx_agent.portal.auth import Actor, Role

if TYPE_CHECKING:
    from msx_agent.store import TenantStore

FLOW_COOKIE = "__Host-msx-m365-flow"
PAUSE_COOKIE = "msx-m365-paused"
# How long the person has to finish signing in at Microsoft (password, MFA) before
# the sealed PKCE verifier and state are refused. Learn documents no limit on the
# authorize leg, only that the code it returns "typically expire[s] after about 1
# minute" (https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow),
# which the callback redeems at once; ten minutes is msx's choice for a person
# answering an MFA prompt, short enough that a stale tab can't replay the flow.
FLOW_MAX_AGE_S = 600
PAUSE_S = 600
# Page loads re-check roles silently (prompt=none) once they are this old: the
# roles claim comes from the ID token, which "is valid for one hour" by default
# (https://learn.microsoft.com/entra/identity-platform/id-tokens#token-lifetime).
ROLE_MAX_AGE = timedelta(hours=1)
_SILENT_FAILURES = frozenset({"interaction_required", "login_required", "consent_required"})


class SignInError(Exception):
    """A sign-in that can't complete; ``code`` is safe to show (no claims, no tokens)."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Redirect:
    url: str
    cookie: str


@dataclass(frozen=True)
class Connected:
    connection: M365Connection
    next_path: str


class _SharedTransport(httpx.BaseTransport):
    """One pool for every per-request client; a client's close() leaves it open."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(request)

    def close(self) -> None:
        pass


class M365Runtime:
    def __init__(
        self,
        ready: Readiness,
        backend: Backend,
        *,
        app_factory: AppFactory = msal_app,
        cache_factory: CacheFactory = msal_cache,
        obo_app_factory: OboAppFactory = msal_obo_app,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not ready.live_capable or ready.settings is None:
            raise ValueError("live mode needs production edge sign-in and Entra settings")
        self.ready = ready
        self.settings = ready.settings
        self.connections = ConnectionStore(
            backend.connections, backend.locks, self.settings.token_key
        )
        self._app_factory = app_factory
        self._cache_factory = cache_factory
        self._obo_app_factory = obo_app_factory
        self.obo_cache = OboCache()
        self._transport = transport if transport is not None else deadline_transport()

    def close(self) -> None:
        """Release the HTTP pool: a process that builds a runtime per store closes each."""
        self._transport.close()

    # -- who is acting -------------------------------------------------------

    def connection_for(self, actor: Actor) -> M365Connection | None:
        return self.connections.get(actor.id)

    def mode(self, connection: M365Connection | None) -> tuple[str, tuple[Blocker, ...]]:
        return mode_for(self.ready, connection)

    def live(self, connection: M365Connection | None) -> bool:
        return self.mode(connection)[0] == "live"

    def role(self, connection: M365Connection | None) -> Role:
        """Live authority comes only from the Entra roles claim; unconnected is a viewer."""
        if connection is None or not self.live(connection):
            return Role.viewer
        return role_for(connection.roles)

    def verified(
        self, connection: M365Connection | None, now: datetime | None = None
    ) -> M365Connection | None:
        """The connection with a roles claim at most ``ROLE_MAX_AGE`` old, or None.

        Older roles are re-read from a fresh ID token (a forced refresh, no
        browser). None means Entra wouldn't confirm them: they authorize nothing.
        ``TokenUnavailable`` means Entra didn't answer, and ``ApiNotGranted`` that the
        tenant hasn't granted Graph; either way nothing is decided and roles are kept."""
        if connection is None or not self.live(connection):
            return None
        if (now or datetime.now(UTC)) - connection.roles_checked_at <= ROLE_MAX_AGE:
            return connection
        tokens = DelegatedTokens(
            connection, self.connections, self.settings, self._app_factory, self._cache_factory
        )
        try:
            refreshed = tokens.reverify_roles()
        except AuthorizationExpired:
            return None  # TokenUnavailable and ApiNotGranted propagate: retry, or an admin acts
        if datetime.now(UTC) - refreshed.roles_checked_at > ROLE_MAX_AGE:
            return None  # the new ID token carried no roles claim for this tenant
        return refreshed

    def needs_sign_in(self, connection: M365Connection | None, now: datetime | None = None) -> bool:
        if connection is None or not self.live(connection):
            return True
        return (now or datetime.now(UTC)) - connection.roles_checked_at > ROLE_MAX_AGE

    def client(
        self,
        connection: M365Connection,
        *,
        allow_writes: bool,
        tokens: TokenProvider | None = None,
    ) -> LiveGraphClient:
        """A client acting as ``connection``'s person: by default with the tokens its
        stored sign-in mints, or with ``tokens`` (an MCP caller's, ``on_behalf_of``)."""
        if not self.live(connection):
            raise ValueError("this connection does not satisfy D7")
        if tokens is None:
            tokens = DelegatedTokens(
                connection, self.connections, self.settings, self._app_factory, self._cache_factory
            )
        return LiveGraphClient(
            tokens, allow_writes=allow_writes, transport=_SharedTransport(self._transport)
        )

    def on_behalf_of(self, assertion: str) -> OboTokens:
        """Tokens for an MCP caller: ``assertion`` is their Entra token for msx, which
        the hosted ``/mcp`` has already validated. Entra exchanges it per API."""
        return OboTokens(assertion, self.settings, self._obo_app_factory, self.obo_cache)

    # -- sign-in (auth code + PKCE, response_mode=query) -----------------------

    def start(
        self,
        actor: Actor,
        *,
        host: str,
        next_path: str = "/",
        interactive: bool = False,
    ) -> Redirect:
        prior = self.connections.get(actor.id)
        app = self._app_factory(self.settings, self._cache_factory())
        flow = app.initiate_auth_code_flow(
            GRAPH_SCOPES,
            redirect_uri=f"https://{host}/auth/m365/callback",
            state=secrets.token_urlsafe(24),
            prompt=None if interactive else "none",
            # Silent sign-in uses only the hinted account's Entra session, never
            # whichever account this browser happens to hold; a mismatch prompts.
            login_hint=prior.upn if prior is not None else actor.email,
            response_mode="query",
        )
        auth_uri = str(flow.pop("auth_uri"))
        state = {"flow": flow, "next": _safe_next(next_path), "interactive": interactive}
        blob = seal(
            self.settings.token_key, json.dumps(state).encode(), context=_flow_context(actor.id)
        )
        return Redirect(auth_uri, base64.urlsafe_b64encode(blob).decode())

    def finish(
        self, actor: Actor, *, cookie: str | None, params: dict[str, str], host: str
    ) -> Redirect | Connected:
        if not cookie:
            raise SignInError("signInExpired")
        try:
            blob = base64.urlsafe_b64decode(cookie.encode())
            state = json.loads(
                unseal(self.settings.token_key, blob, context=_flow_context(actor.id))
            )
        except (VaultError, ValueError):
            raise SignInError("signInMismatch") from None
        flow: dict[str, Any] = state["flow"]
        # The state check comes first: nothing else is trusted until it matches.
        if not secrets.compare_digest(str(params.get("state", "")), str(flow.get("state", ""))):
            raise SignInError("stateMismatch")
        error = params.get("error")
        if error in _SILENT_FAILURES and not state["interactive"]:
            return self.start(actor, host=host, next_path=state["next"], interactive=True)
        if error:
            raise SignInError(_code(error))
        cache = self._cache_factory()
        app = self._app_factory(self.settings, cache)
        result = app.acquire_token_by_auth_code_flow(flow, dict(params), scopes=GRAPH_SCOPES)
        if "error" in result or "id_token_claims" not in result:
            raise SignInError(_code(str(result.get("error", "noIdToken"))))
        claims = result["id_token_claims"]
        if claims.get("tid") != self.settings.tenant_id:
            raise SignInError("wrongTenant")
        try:
            oid = UUID(str(claims.get("oid")))
        except ValueError:
            raise SignInError("noObjectId") from None
        roles = claims.get("roles", [])
        connection = self.connections.connect(
            person_id=actor.id,
            person_email=actor.email,
            tenant_id=self.settings.tenant_id,
            oid=oid,
            upn=str(claims.get("preferred_username") or claims.get("upn") or ""),
            display_name=str(claims.get("name") or ""),
            roles=[str(role) for role in roles] if isinstance(roles, list) else [],
            cache=cache.serialize(),
        )
        return Connected(connection, state["next"])


def install_m365(store: TenantStore, ready: Readiness | None = None) -> M365Runtime | None:
    """Give every process that acts on the tenant the same live wiring (D7).

    The web app calls this, and so must any process that runs scheduled or
    recovered work: without it, grant work recorded against the tenant is refused."""
    ready = ready or readiness()
    if store.m365 is None and ready.live_capable:
        store.m365 = M365Runtime(ready, store.backend)
    return store.m365


def _flow_context(person_id: UUID) -> str:
    return f"msx:m365-flow:{person_id}"


def _safe_next(path: str) -> str:
    # Only same-app absolute paths: never another origin, never a scheme-relative URL.
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    return path


def _code(raw: str) -> str:
    return raw if raw.replace("_", "").isalnum() and len(raw) <= 64 else "signInFailed"
