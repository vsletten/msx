"""Entra access-token validation for the hosted ``/mcp``: msx as the MCP spec's resource server.

An MCP client signs its person in to Microsoft Entra and sends the access token Entra issued
for msx's API. msx accepts it only after the checks Learn lists for a web API
(https://learn.microsoft.com/entra/identity-platform/access-tokens, "Validate tokens"): the
signature, by the tenant key its ``kid`` names; the issuer, exactly the tenant's v2.0 issuer
("For applications that use a tenant-specific metadata endpoint ... this is all that is
needed"); the audience, msx's own client ID ("In v2.0 tokens, this value is always the client
ID of the API", access-token-claims-reference); and the token's dates. A token for any other
audience, Microsoft Graph's included, is refused: accepting one is the confused-deputy problem
Learn names.

The registration must ask for v2.0 tokens (``api.requestedAccessTokenVersion = 2``). A v1.0
token's issuer is ``sts.windows.net``, so it never matches and is refused.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import jwt
from mcp.server.auth.provider import AccessToken

from msx_agent.m365.settings import LOGIN, EntraSettings

FetchJson = Callable[[str], Awaitable[dict[str, Any]]]
LOGGER = logging.getLogger(__name__)

# Signing-key caching, as https://learn.microsoft.com/entra/identity-platform/signing-key-rollover
# sets it out: keys cached one by one under their kid for 24 hours, refreshed hourly, and
# refreshed at once for a token signed by a kid not yet known, but "no more frequently than
# 5 mins". A failed refresh keeps the last keys that worked.
KEY_TTL_S = 24 * 3600
REFRESH_EVERY_S = 3600
MIN_REFRESH_GAP_S = 300
# Entra signs with RS256 (access-tokens, "Validate the signature"); no other algorithm is accepted.
ALGORITHMS = ["RS256"]
_FETCH_TIMEOUT_S = 10.0


async def _fetch_json(url: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=_FETCH_TIMEOUT_S, follow_redirects=False) as client:
        response = await client.get(url)
        response.raise_for_status()
        body = response.json()
    if not isinstance(body, dict):
        raise ValueError("not a JSON object")
    return body


class EntraTokenVerifier:
    """The MCP SDK's ``TokenVerifier`` for access tokens Entra issued for msx's API."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        *,
        fetch_json: FetchJson = _fetch_json,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.tenant_id = tenant_id
        self.client_id = client_id
        # The tenant-specific v2.0 authority: its metadata's issuer is this exact value, which the
        # MCP spec requires the protected-resource metadata to name ("identical").
        self.issuer = f"{LOGIN}/{tenant_id}/v2.0"
        self.metadata_url = f"{self.issuer}/.well-known/openid-configuration"
        # A client asks for "<Application ID URI>/<scope>"; Entra puts the bare name in ``scp``.
        self.scope_prefix = f"api://{client_id}"
        self._fetch_json = fetch_json
        self._clock = clock
        self._keys: dict[str, tuple[jwt.PyJWK, float]] = {}
        self._last_refresh: float | None = None

    @classmethod
    def for_settings(cls, settings: EntraSettings) -> EntraTokenVerifier:
        return cls(settings.tenant_id, settings.client_id)

    def scope(self, name: str) -> str:
        """The full scope string a client requests, e.g. ``api://<client id>/msx.read``."""
        return f"{self.scope_prefix}/{name}"

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            return None
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            return None
        key = await self._key(kid)
        if key is None:
            return None
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=ALGORITHMS,
                audience=self.client_id,
                issuer=self.issuer,
                options={"require": ["exp", "aud", "iss", "sub"]},
            )
        except jwt.PyJWTError:
            return None
        # ``tid`` comes only with the ``profile`` scope (access-token-claims-reference); the
        # issuer has already pinned the tenant, so a tid that is present must agree with it.
        tid = claims.get("tid")
        if tid is not None and tid != self.tenant_id:
            return None
        # ``scp`` is "only included for user tokens": an app-only token acts for nobody, and
        # msx's MCP acts only as a person.
        scp = claims.get("scp")
        if not isinstance(scp, str) or not scp.strip():
            return None
        roles = claims.get("roles")
        roles = [r for r in roles if isinstance(r, str)] if isinstance(roles, list) else []
        oid = claims.get("oid")
        azp = claims.get("azp")
        return AccessToken(
            token=token,
            client_id=azp if isinstance(azp, str) else "",
            scopes=[self.scope(name) for name in scp.split()],
            expires_at=int(claims["exp"]),
            subject=str(oid or claims["sub"]),
            claims={
                "tenant_id": self.tenant_id,
                "iss": claims["iss"],
                "oid": oid if isinstance(oid, str) else None,
                "roles": roles,
                "azp": azp if isinstance(azp, str) else None,
                # Display only: Learn says it's mutable and never for authorization.
                "preferred_username": claims.get("preferred_username"),
                "auth_mode": "entra",
            },
        )

    async def _key(self, kid: str) -> jwt.PyJWK | None:
        now = self._clock()
        due = self._last_refresh is None or now - self._last_refresh >= REFRESH_EVERY_S
        cached = self._keys.get(kid)
        if due or cached is None:
            await self._refresh(now)
            cached = self._keys.get(kid)
        if cached is None or cached[1] <= now:
            return None
        return cached[0]

    async def _refresh(self, now: float) -> None:
        if self._last_refresh is not None and now - self._last_refresh < MIN_REFRESH_GAP_S:
            return
        # Mark an in-flight refresh so an unknown-kid burst does not make one request per token.
        # A failed or cancelled fetch restores the prior timestamp, making the next call retry.
        previous_refresh = self._last_refresh
        self._last_refresh = now
        try:
            metadata = await self._fetch_json(self.metadata_url)
            jwks_uri = metadata.get("jwks_uri")
            if not isinstance(jwks_uri, str) or not jwks_uri.startswith(f"{LOGIN}/"):
                self._last_refresh = previous_refresh
                LOGGER.warning("Entra signing-key refresh failed: invalid JWKS URI")
                return
            document = await self._fetch_json(jwks_uri)
        except asyncio.CancelledError:
            self._last_refresh = previous_refresh
            raise
        except (httpx.HTTPError, ValueError) as exc:
            self._last_refresh = previous_refresh
            LOGGER.warning("Entra signing-key refresh failed (%s)", type(exc).__name__)
            return  # keep the last keys that worked
        keys = document.get("keys")
        if not isinstance(keys, list):
            self._last_refresh = previous_refresh
            LOGGER.warning("Entra signing-key refresh failed: invalid JWKS document")
            return
        for entry in keys:
            if not isinstance(entry, dict) or not isinstance(entry.get("kid"), str):
                continue
            try:
                self._keys[entry["kid"]] = (jwt.PyJWK(entry), now + KEY_TTL_S)
            except jwt.PyJWTError:
                continue
        self._keys = {k: v for k, v in self._keys.items() if v[1] > now}
