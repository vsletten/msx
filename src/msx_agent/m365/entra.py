"""The MSAL surface msx uses, behind a protocol so tests never reach Microsoft.

Tokens are requested one resource at a time with ``/.default``: each carries
exactly the delegated permissions the tenant admin consented to on the app
registration (docs/hosting.md, "App registration", lists them). The authorize leg asks
for Graph; the refresh token then mints the Defender token, as Learn
documents for multi-resource apps
(https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow).
A caller of the hosted MCP brings an Entra token for msx instead, which the
on-behalf-of flow exchanges for the same per-resource tokens (``m365/obo.py``).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from msx_agent.graph.live import (
    DEFENDER_AUDIENCE,
    EDGE_REQUEST_TIMEOUT_S,
    GRAPH_AUDIENCE,
    GraphDeadlineExceeded,
    current_deadline,
    time_left,
)
from msx_agent.m365.settings import EntraSettings

GRAPH_SCOPES = [f"{GRAPH_AUDIENCE}/.default"]
# Learn: a Defender for Endpoint token whose audience isn't this resource is
# refused with 403 even on api.security.microsoft.com
# (https://learn.microsoft.com/defender-endpoint/api/exposed-apis-create-app-nativeapp).
DEFENDER_RESOURCE = "https://api.securitycenter.microsoft.com"
DEFENDER_SCOPES = [f"{DEFENDER_RESOURCE}/.default"]
SCOPES_FOR = {GRAPH_AUDIENCE: GRAPH_SCOPES, DEFENDER_AUDIENCE: DEFENDER_SCOPES}
# MSAL adds ``openid profile offline_access`` to every request. On-behalf-of
# must not combine ``.default`` with another delegated scope such as ``profile``
# (AADSTS70011), while ``openid`` with ``/.default`` is valid and MSAL won't drop
# it; no refresh token is wanted either, since the caller's token is the session
# (https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow).
OBO_EXCLUDED_SCOPES = ["offline_access", "profile"]


class TokenCache(Protocol):
    has_state_changed: bool

    def serialize(self) -> str: ...
    def deserialize(self, state: str | None) -> None: ...


class AuthApp(Protocol):
    def initiate_auth_code_flow(
        self,
        scopes: list[str],
        redirect_uri: str | None = None,
        state: str | None = None,
        prompt: str | None = None,
        login_hint: str | None = None,
        domain_hint: str | None = None,
        claims_challenge: str | None = None,
        max_age: int | None = None,
        response_mode: str | None = None,
    ) -> dict[str, Any]: ...

    def acquire_token_by_auth_code_flow(
        self,
        auth_code_flow: dict[str, Any],
        auth_response: dict[str, Any],
        scopes: list[str] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]: ...

    def get_accounts(self, username: str | None = None) -> list[dict[str, Any]]: ...

    def acquire_token_silent_with_error(
        self, scopes: list[str], account: dict[str, Any] | None, **kwargs: Any
    ) -> dict[str, Any] | None: ...

    def acquire_token_on_behalf_of(
        self,
        user_assertion: str,
        scopes: list[str],
        claims_challenge: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]: ...


AppFactory = Callable[[EntraSettings, TokenCache], AuthApp]
OboAppFactory = Callable[[EntraSettings], AuthApp]
CacheFactory = Callable[[], TokenCache]

# Tenant discovery documents, shared so each per-person app doesn't refetch them.
_DISCOVERY: dict[Any, Any] = {}


def msal_app(settings: EntraSettings, cache: TokenCache) -> AuthApp:
    """An MSAL app whose HTTP calls (discovery, redemption, refresh) end with the
    caller's deadline (``graph.live.deadline``): a page load, a scheduled run's
    lease, or a write's lock budget. Outside any, the sign-in proxy's timeout."""
    import msal

    return msal.ConfidentialClientApplication(
        settings.client_id,
        client_credential=settings.client_secret,
        authority=settings.authority,
        token_cache=cache,
        timeout=_timeout(),
        http_cache=_DISCOVERY,
    )


def msal_obo_app(settings: EntraSettings) -> AuthApp:
    """An MSAL app for on-behalf-of requests, bounded like ``msal_app``.

    It keeps no token cache of its own (MSAL never reads one for on-behalf-of);
    ``m365/obo.py`` caches the tokens it returns."""
    import msal

    return msal.ConfidentialClientApplication(
        settings.client_id,
        client_credential=settings.client_secret,
        authority=settings.authority,
        timeout=_timeout(),
        http_cache=_DISCOVERY,
        exclude_scopes=OBO_EXCLUDED_SCOPES,
    )


def _timeout() -> float:
    left, due = time_left(), current_deadline()
    if left is not None and due is not None and left <= 0:
        raise GraphDeadlineExceeded(
            "POST", "/oauth2/v2.0/token", None, None, due, "no time left to ask Entra"
        )
    return EDGE_REQUEST_TIMEOUT_S if left is None else left


def msal_cache() -> TokenCache:
    import msal

    return msal.SerializableTokenCache()
