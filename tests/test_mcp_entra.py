"""Hosted /mcp as an Entra resource server: token validation, key refresh, discovery."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from msx_agent.m365.settings import EntraConfigError
from msx_agent.mcp.entra import MIN_REFRESH_GAP_S, EntraTokenVerifier
from msx_agent.mcp.server import RefuseEveryBearer, hosted_verifier
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore

TENANT = "11111111-2222-3333-4444-555555555555"
OTHER_TENANT = "99999999-8888-7777-6666-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
GRAPH = "00000003-0000-0000-c000-000000000000"
HOST = "https://msx.contoso.example"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "1"},
    },
}
ACCEPT = {"Accept": "application/json, text/event-stream"}


class FakeEntraKeys:
    """The tenant's OpenID configuration and keys document, served from memory."""

    def __init__(self) -> None:
        self.private = {kid: _rsa() for kid in ("k1", "k2")}
        self.published = ["k1"]
        self.fetches = 0
        self.down = False

    def jwk(self, kid: str) -> dict[str, Any]:
        public = jwt.algorithms.RSAAlgorithm.to_jwk(self.private[kid].public_key(), as_dict=True)
        return public | {"kid": kid, "use": "sig"}

    async def fetch(self, url: str) -> dict[str, Any]:
        if self.down:
            import httpx

            raise httpx.ConnectError("entra unreachable")
        if url == f"{ISSUER}/.well-known/openid-configuration":
            self.fetches += 1
            jwks = f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys"
            return {"issuer": ISSUER, "jwks_uri": jwks}
        return {"keys": [self.jwk(kid) for kid in self.published]}

    def token(self, kid: str = "k1", **overrides: Any) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "aud": CLIENT,
            "iss": ISSUER,
            "sub": "pairwise-subject",
            "oid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "tid": TENANT,
            "scp": "msx.read msx.write",
            "roles": ["MSX.Operator"],
            "azp": "client-app-id",
            "preferred_username": "operator@contoso.example",
            "ver": "2.0",
            "nbf": now - 5,
            "exp": now + 600,
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, self.private[kid], algorithm="RS256", headers={"kid": kid})


def _rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def entra() -> FakeEntraKeys:
    return FakeEntraKeys()


def _verifier(entra: FakeEntraKeys, clock=time.time) -> EntraTokenVerifier:
    return EntraTokenVerifier(TENANT, CLIENT, fetch_json=entra.fetch, clock=clock)


def _verify(verifier: EntraTokenVerifier, token: str):
    return asyncio.run(verifier.verify_token(token))


def test_a_token_entra_issued_for_msx_is_accepted_as_the_person(entra) -> None:
    access = _verify(_verifier(entra), entra.token())
    assert access is not None
    assert access.scopes == [f"api://{CLIENT}/msx.read", f"api://{CLIENT}/msx.write"]
    assert access.subject == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"  # oid, not the pairwise sub
    assert access.client_id == "client-app-id"
    assert access.claims["tenant_id"] == TENANT
    assert access.claims["roles"] == ["MSX.Operator"]


@pytest.mark.parametrize(
    ("why", "overrides"),
    [
        ("a token for another API (Microsoft Graph)", {"aud": GRAPH}),
        (
            "another tenant's issuer",
            {"iss": f"https://login.microsoftonline.com/{OTHER_TENANT}/v2.0"},
        ),
        ("a v1.0 issuer", {"iss": f"https://sts.windows.net/{TENANT}/"}),
        ("a tid that disagrees with the issuer", {"tid": OTHER_TENANT}),
        ("expired", {"exp": int(time.time()) - 60}),
        ("not valid yet", {"nbf": int(time.time()) + 600}),
        ("app-only: no scp", {"scp": None}),
        ("no audience", {"aud": None}),
    ],
)
def test_a_token_that_fails_learns_checks_is_refused(entra, why, overrides) -> None:
    assert _verify(_verifier(entra), entra.token(**overrides)) is None, why


def test_a_token_without_tid_or_oid_still_names_the_tenant_from_its_issuer(entra) -> None:
    # tid and oid come only with the profile scope (access-token-claims-reference).
    access = _verify(_verifier(entra), entra.token(tid=None, oid=None))
    assert access is not None
    assert access.claims["tenant_id"] == TENANT
    assert access.subject == "pairwise-subject"


def test_a_token_not_signed_by_the_tenants_key_is_refused(entra) -> None:
    forged = jwt.encode(
        {"aud": CLIENT, "iss": ISSUER, "sub": "x", "scp": "msx.read", "exp": int(time.time()) + 60},
        "a-shared-secret-anyone-could-hold-0123456789",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    assert _verify(_verifier(entra), forged) is None
    unsigned = jwt.encode({"aud": CLIENT}, None, algorithm="none", headers={"kid": "k1"})
    assert _verify(_verifier(entra), unsigned) is None
    assert _verify(_verifier(entra), "not-a-jwt") is None


def test_a_new_signing_key_is_fetched_once_and_no_more_than_every_five_minutes(entra) -> None:
    now = [1_000_000.0]
    verifier = _verifier(entra, clock=lambda: now[0])
    assert _verify(verifier, entra.token("k1")) is not None
    assert entra.fetches == 1
    # Entra rolls in k2 before msx has seen it: a token it signed is refused once, then the
    # refresh that token triggers waits for the 5-minute gap.
    entra.published = ["k1", "k2"]
    now[0] += 60
    assert _verify(verifier, entra.token("k2")) is None
    assert _verify(verifier, entra.token("k2")) is None
    assert entra.fetches == 1
    now[0] += MIN_REFRESH_GAP_S
    assert _verify(verifier, entra.token("k2")) is not None
    assert entra.fetches == 2


def test_an_unreachable_entra_keeps_the_keys_that_worked(entra) -> None:
    now = [1_000_000.0]
    verifier = _verifier(entra, clock=lambda: now[0])
    assert _verify(verifier, entra.token()) is not None
    entra.down = True
    now[0] += 2 * 3600  # past the hourly refresh
    assert _verify(verifier, entra.token()) is not None


def test_a_failed_initial_refresh_is_logged_and_can_retry_immediately(entra, caplog) -> None:
    verifier = _verifier(entra, clock=lambda: 1_000_000.0)
    caplog.set_level(logging.WARNING, logger="msx_agent.mcp.entra")

    entra.down = True
    assert _verify(verifier, entra.token()) is None
    entra.down = False

    assert _verify(verifier, entra.token()) is not None
    assert "Entra signing-key refresh failed" in caplog.text


def test_a_cancelled_initial_refresh_can_retry_immediately(entra) -> None:
    calls = 0

    async def cancel_once(url: str) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise asyncio.CancelledError
        return await entra.fetch(url)

    verifier = EntraTokenVerifier(
        TENANT,
        CLIENT,
        fetch_json=cancel_once,
        clock=lambda: 1_000_000.0,
    )
    with pytest.raises(asyncio.CancelledError):
        _verify(verifier, entra.token())
    assert _verify(verifier, entra.token()) is not None


def test_without_entra_settings_the_hosted_mcp_refuses_every_bearer(monkeypatch) -> None:
    for name in (
        "MSX_ENTRA_TENANT_ID",
        "MSX_ENTRA_CLIENT_ID",
        "MSX_ENTRA_CLIENT_SECRET",
        "MSX_TOKEN_ENC_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    verifier = hosted_verifier()
    assert isinstance(verifier, RefuseEveryBearer)
    assert asyncio.run(verifier.verify_token("anything")) is None


def test_invalid_entra_settings_fail_hosted_mcp_startup(monkeypatch) -> None:
    for name in (
        "MSX_ENTRA_TENANT_ID",
        "MSX_ENTRA_CLIENT_ID",
        "MSX_ENTRA_CLIENT_SECRET",
        "MSX_TOKEN_ENC_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("MSX_ENTRA_TENANT_ID", TENANT)

    with pytest.raises(EntraConfigError, match="MSX_ENTRA_CLIENT_ID"):
        hosted_verifier()


@pytest.fixture
def hosted_app(tmp_path, monkeypatch, entra):
    monkeypatch.setenv("MSX_AUTH_PROVIDER", "proxy")
    monkeypatch.setenv("MSX_PORTAL_URL", HOST)
    store = PortalStore(data_dir=tmp_path / "portal")
    return create_app(store, mcp_token_verifier=_verifier(entra))


def test_a_hosted_mcp_publishes_where_to_sign_in(hosted_app) -> None:
    with TestClient(hosted_app, base_url=HOST) as client:
        metadata = client.get("/.well-known/oauth-protected-resource/mcp")
        refused = client.post("/mcp", json=INITIALIZE, headers=ACCEPT)
    assert metadata.status_code == 200
    body = metadata.json()
    assert body["resource"] == f"{HOST}/mcp"
    assert body["authorization_servers"] == [ISSUER]
    assert body["scopes_supported"] == [f"api://{CLIENT}/msx.read"]
    # MCP spec discovery: the 401 points at that metadata. It is msx's own 401, not the
    # edge-identity refusal ("Sign in first."), so an MCP client can follow it.
    assert refused.status_code == 401
    challenge = refused.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert f'resource_metadata="{HOST}/.well-known/oauth-protected-resource/mcp"' in challenge
    assert "Sign in first." not in refused.text


def test_a_hosted_mcp_serves_a_valid_entra_token_without_edge_identity(hosted_app, entra) -> None:
    headers = ACCEPT | {"Authorization": f"Bearer {entra.token()}"}
    with TestClient(hosted_app, base_url=HOST) as client:
        served = client.post("/mcp", json=INITIALIZE, headers=headers)
        portal = client.get("/api/me", headers={"Authorization": f"Bearer {entra.token()}"})
    assert served.status_code == 200, served.text
    # An Entra bearer opens the MCP only: every portal route still needs the proxy's sign-in.
    assert portal.status_code == 401
    assert portal.json() == {"detail": "Sign in first."}


def test_a_token_without_msx_read_is_refused_for_scope(hosted_app, entra) -> None:
    headers = ACCEPT | {"Authorization": f"Bearer {entra.token(scp='msx.write')}"}
    with TestClient(hosted_app, base_url=HOST) as client:
        refused = client.post("/mcp", json=INITIALIZE, headers=headers)
    assert refused.status_code == 403
    assert 'error="insufficient_scope"' in refused.headers["www-authenticate"]


def test_identity_headers_on_the_mcp_path_are_not_trusted(hosted_app, monkeypatch) -> None:
    seen: list[str] = []
    monkeypatch.setattr(
        "msx_agent.portal.app.resolve_actor", lambda request: seen.append(request.url.path)
    )
    forged = ACCEPT | {
        "x-forwarded-email": "approver@contoso.example",
        "x-forwarded-preferred-username": "A",
    }
    with TestClient(hosted_app, base_url=HOST) as client:
        refused = client.post("/mcp", json=INITIALIZE, headers=forged)
    assert refused.status_code == 401
    assert seen == []  # the edge identity is never read on /mcp
