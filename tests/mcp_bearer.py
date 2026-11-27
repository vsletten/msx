"""A fixed-bearer token verifier for MCP tests that don't exercise Entra sign-in.

Hosted msx validates Entra access tokens (``msx_agent.mcp.entra``); these tests only need
a request to carry a tenant claim, so a known string stands in for the token.
"""

from __future__ import annotations

import secrets

from mcp.server.auth.provider import AccessToken


class StaticBearerVerifier:
    def __init__(self, tokens_by_tenant: dict[str, str]):
        self._tokens_by_tenant = dict(tokens_by_tenant)

    async def verify_token(self, token: str) -> AccessToken | None:
        for tenant_id, expected in self._tokens_by_tenant.items():
            if secrets.compare_digest(token, expected):
                return AccessToken(
                    token=token,
                    client_id=f"tenant-bearer:{tenant_id}",
                    scopes=["msx.read", "msx.write"],
                    subject=f"tenant:{tenant_id}",
                    claims={"tenant_id": tenant_id, "auth_mode": "static-bearer"},
                )
        return None
