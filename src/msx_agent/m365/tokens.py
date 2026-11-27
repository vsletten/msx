"""Delegated access tokens for ``LiveGraphClient``, minted from a stored connection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from msx_agent.graph.live import DEFENDER_AUDIENCE, GRAPH_AUDIENCE
from msx_agent.m365.connections import ConnectionStore, M365Connection
from msx_agent.m365.entra import SCOPES_FOR, AppFactory, CacheFactory
from msx_agent.m365.settings import EntraSettings
from msx_agent.m365.vault import VaultError

# MSAL answers that mean the sign-in can't mint tokens any more: only the
# person signing in again fixes them (in the app, or in their MCP client).
EXPIRED_CODES = frozenset(
    {"invalid_grant", "interaction_required", "consent_required", "login_required"}
)
# Entra STS codes (the token response's ``error_codes``, which MSAL passes through)
# meaning this tenant hasn't granted the API, or doesn't have it at all. They come
# as ``invalid_grant``, ``consent_required`` or ``invalid_resource``, but neither is a
# lapsed sign-in: signing in again redeems only Graph, and msx relies on the admin's
# consent, so only a tenant admin fixes them
# (https://learn.microsoft.com/entra/identity-platform/reference-error-codes).
_NOT_GRANTED = {
    65001: "AADSTS65001",  # DelegationDoesNotExist: no consent to this API
    500011: "AADSTS500011",  # InvalidResourceServicePrincipalNotFound: not in the tenant
}
_API_NAMES = {
    GRAPH_AUDIENCE: "Microsoft Graph",
    DEFENDER_AUDIENCE: "Microsoft Defender for Endpoint",
}
# "Last used" in Settings: a token handed out refreshes it at most this often,
# so a cached access token doesn't cost a database write per Graph call.
LAST_USED_EVERY = timedelta(minutes=5)


class AuthorizationExpired(RuntimeError):
    """The connection's Microsoft sign-in has lapsed; its person must sign in again."""

    def __init__(self, connection_id: str | None, code: str) -> None:
        self.connection_id = connection_id
        self.code = code
        super().__init__(f"Microsoft sign-in for connection {connection_id} has lapsed ({code})")


class TokenUnavailable(RuntimeError):
    """Entra couldn't issue a token right now; retrying later may work."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"Microsoft token request failed ({code})")


class ApiNotGranted(RuntimeError):
    """The tenant hasn't granted msx this API, or doesn't have it: only an admin fixes it.

    Not a lapsed sign-in (the connection and its roles are kept) and not worth a
    retry: work that needs the API fails closed with ``next_step``. The message
    carries the next step too, so a handler that only shows ``str(exc)`` still
    names the admin's fix."""

    def __init__(self, audience: str, code: str) -> None:
        self.audience = audience
        self.code = code
        api = _API_NAMES.get(audience, audience)
        missing = code == _NOT_GRANTED[500011]
        if missing:
            reason = f"{api} isn't set up in this Microsoft tenant ({code})"
        else:
            reason = f"{api} has no admin consent for msx in this Microsoft tenant ({code})"
        # 65001 means the API is there and only consent is missing.
        setup = (
            "sets up Microsoft Defender for Endpoint in the tenant, then "
            if missing and audience == DEFENDER_AUDIENCE
            else ""
        )
        self.reason = reason
        self.next_step = (
            f"a tenant admin {setup}adds the {api} delegated permissions to msx's app "
            "registration and grants admin consent"
        )
        super().__init__(f"{reason}. Next: {self.next_step}")


class DelegatedTokens:
    """A ``TokenProvider``: one person's connection, one resource per token.

    Every call reopens the sealed cache, lets MSAL return a cached token or
    refresh it (each HTTP call bounded by the caller's deadline), and stores the
    cache again when it changed. Roles refresh when a new ID token comes back."""

    def __init__(
        self,
        connection: M365Connection,
        store: ConnectionStore,
        settings: EntraSettings,
        app_factory: AppFactory,
        cache_factory: CacheFactory,
    ) -> None:
        self.connection = connection
        self._store = store
        self._settings = settings
        self._app_factory = app_factory
        self._cache_factory = cache_factory

    def __call__(self, audience: str) -> str:
        return self._mint(audience, force_refresh=False)

    def reverify_roles(self) -> M365Connection:
        """Redeem the refresh token now: the new ID token carries today's ``roles``.

        No browser is needed, so a removed app role or a disabled account is seen
        on the next check rather than on the person's next page load."""
        self._mint(GRAPH_AUDIENCE, force_refresh=True)
        return self.connection

    def _mint(self, audience: str, *, force_refresh: bool) -> str:
        scopes = SCOPES_FOR.get(audience)
        if scopes is None:
            raise ValueError("no delegated scopes for this API origin")
        connection = self.connection
        cache_id = str(connection.connection_id)
        if connection.revoked_at is not None:
            raise AuthorizationExpired(cache_id, "revoked")
        cache = self._cache_factory()
        try:
            cache.deserialize(self._store.open_cache(connection) or None)
        except (VaultError, ValueError):
            raise self._lapsed(cache_id, "cacheUnreadable") from None
        app = self._app_factory(self._settings, cache)
        account = next(
            (
                item
                for item in app.get_accounts()
                if str(item.get("local_account_id", "")).lower() == str(connection.oid)
            ),
            None,
        )
        if account is None:
            raise self._lapsed(cache_id, "noAccount")
        try:
            result = app.acquire_token_silent_with_error(
                scopes, account, force_refresh=force_refresh
            )
        except Exception as exc:  # MSAL's HTTP layer: timeouts, resets, DNS
            raise TokenUnavailable(type(exc).__name__) from None
        if not result or "access_token" not in result:
            code = str((result or {}).get("error") or "noToken")
            not_granted = not_granted_code(result)
            if not_granted is not None:
                raise ApiNotGranted(audience, not_granted)  # the sign-in itself is fine
            if code in EXPIRED_CODES or not result:
                raise self._lapsed(cache_id, code)
            raise TokenUnavailable(code)
        now = datetime.now(UTC)
        idle = connection.last_used_at is None or now - connection.last_used_at >= LAST_USED_EVERY
        if cache.has_state_changed or idle:
            self.connection = self._store.store_cache(
                connection, cache.serialize(), roles=_fresh_roles(result, self._settings), now=now
            )
        return str(result["access_token"])

    def _lapsed(self, cache_id: str, code: str) -> AuthorizationExpired:
        # The roles can't be confirmed any more: the next page load prompts, and
        # no change is authorized on them until the person signs in again.
        self.connection = self._store.unconfirm_roles(self.connection)
        return AuthorizationExpired(cache_id, code)


def not_granted_code(result: dict[str, Any] | None) -> str | None:
    codes = (result or {}).get("error_codes")
    if not isinstance(codes, list):
        return None
    for code in codes:
        try:
            label = _NOT_GRANTED.get(int(code))
        except (TypeError, ValueError, OverflowError):
            continue
        if label is not None:
            return label
    return None


def _fresh_roles(result: dict[str, Any], settings: EntraSettings) -> list[str] | None:
    claims = result.get("id_token_claims")
    if not isinstance(claims, dict) or claims.get("tid") != settings.tenant_id:
        return None
    roles = claims.get("roles", [])
    return [str(role) for role in roles] if isinstance(roles, list) else []
