"""A stand-in for Microsoft Entra sign-in: MSAL's surface, with no network.

It mints the bearer tokens ``fake_graph.FakeGraph`` accepts, so a test can
sign a person in, then read and write the fake tenant as them. Nothing here
calls login.microsoftonline.com or any other Microsoft endpoint.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from fake_graph import TOKENS

from msx_agent.graph.live import DEFENDER_AUDIENCE, GRAPH_AUDIENCE
from msx_agent.m365.entra import DEFENDER_SCOPES, GRAPH_SCOPES

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"
OTHER_TENANT = "99999999-8888-7777-6666-555555555555"


# Learn's AADSTS descriptions, first sentence
# (https://learn.microsoft.com/entra/identity-platform/reference-error-codes).
AADSTS = {
    65001: "DelegationDoesNotExist - The user or administrator hasn't consented to use the "
    "application with ID X.",
    500011: "InvalidResourceServicePrincipalNotFound - The resource principal named {name} "
    "wasn't found in the tenant named {tenant}.",
    700082: "ExpiredOrRevokedGrantInactiveToken - The refresh token has expired due to inactivity.",
    50079: "UserStrongAuthEnrollmentRequired - Due to a configuration change made by the admin "
    "such as a Conditional Access policy, per-user enforcement, or because the user moved to a "
    "new location, the user is required to use multifactor authentication.",
    500133: "Assertion isn't within its valid time range.",
}


def entra_refusal(error: str, code: int) -> dict[str, Any]:
    """A refresh-token error body in the shape Learn documents, which MSAL hands back as is.

    Shape and placeholder ids: the refresh leg's error response at
    https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow;
    ``error`` is one of that page's token endpoint error codes."""
    trace = "0000aaaa-11bb-cccc-dd22-eeeeee333333"
    correlation = "aaaa0000-bb11-2222-33cc-444444dddddd"
    return {
        "error": error,
        "error_description": (
            f"AADSTS{code}: {AADSTS[code]}\r\nTrace ID: {trace}\r\nCorrelation ID: "
            f"{correlation}\r\nTimestamp: 2016-01-09 02:02:12Z"
        ),
        "error_codes": [code],
        "timestamp": "2016-01-09 02:02:12Z",
        "trace_id": trace,
        "correlation_id": correlation,
    }


class FakeCache:
    def __init__(self) -> None:
        self.state: dict[str, Any] = {}
        self.has_state_changed = False

    def serialize(self) -> str:
        return json.dumps(self.state)

    def deserialize(self, state: str | None) -> None:
        self.state = json.loads(state) if state else {}


@dataclass
class EntraAccount:
    upn: str
    oid: str = field(default_factory=lambda: str(uuid.uuid4()))
    tid: str = TENANT
    roles: list[str] = field(default_factory=list)
    name: str = "Test Admin"


@dataclass
class FakeEntra:
    """``account`` is who completes the next interactive sign-in."""

    account: EntraAccount
    silent_error: str | None = None  # what prompt=none answers, if not a code
    refresh_error: str | None = None  # what token refresh answers, if not a token
    # What token refresh answers for one API (audience), as a full error body.
    refresh_errors: dict[str, dict[str, Any]] = field(default_factory=dict)
    refresh_roles: list[str] | None = None  # roles in a refreshed ID token
    # What an on-behalf-of exchange answers for one API (audience), as a full error
    # body, and what it raises (MSAL's HTTP layer failing) for every API.
    obo_errors: dict[str, dict[str, Any]] = field(default_factory=dict)
    obo_raises: Exception | None = None
    obo_expires_in: Any = 3599  # Learn's example answers 3269 seconds
    flows: list[dict[str, Any]] = field(default_factory=list)
    redemptions: int = 0
    refreshes: list[list[str]] = field(default_factory=list)
    exchanges: list[tuple[str, list[str]]] = field(default_factory=list)  # (assertion, scopes)

    def factory(self, settings: Any, cache: FakeCache) -> FakeApp:
        assert settings.tenant_id == TENANT and settings.client_id == CLIENT
        return FakeApp(self, cache)

    def obo_factory(self, settings: Any) -> FakeApp:
        assert settings.tenant_id == TENANT and settings.client_id == CLIENT
        return FakeApp(self, FakeCache())

    def answer(self, flow_uri: str) -> dict[str, str]:
        """What Entra appends to the redirect URI for this authorize request."""
        flow = next(f for f in self.flows if f["auth_uri"] == flow_uri)
        if flow["prompt"] == "none" and self.silent_error:
            return {"error": self.silent_error, "state": flow["state"]}
        return {"code": f"code-{flow['state']}", "state": flow["state"]}


class FakeApp:
    def __init__(self, entra: FakeEntra, cache: FakeCache) -> None:
        self.entra = entra
        self.cache = cache

    def initiate_auth_code_flow(self, scopes, redirect_uri=None, state=None, prompt=None, **kw):
        auth_uri = "https://login.invalid/authorize?" + urlencode(
            {"state": state, "prompt": prompt or "", "redirect_uri": redirect_uri}
        )
        flow = {
            "state": state,
            "redirect_uri": redirect_uri,
            "scope": list(scopes),
            "code_verifier": "verifier",
            "nonce": "nonce",
            "auth_uri": auth_uri,
            "prompt": prompt,
            "login_hint": kw.get("login_hint"),
            "response_mode": kw.get("response_mode"),
        }
        self.entra.flows.append(dict(flow))
        return flow

    def acquire_token_by_auth_code_flow(self, auth_code_flow, auth_response, scopes=None, **kw):
        assert scopes == GRAPH_SCOPES  # one resource per token redemption
        if auth_response.get("state") != auth_code_flow["state"]:
            return {"error": "state_mismatch"}
        if auth_response.get("code") != f"code-{auth_code_flow['state']}":
            return {"error": "invalid_grant"}
        self.entra.redemptions += 1
        account = self.entra.account
        self.cache.state = {
            "account": {"local_account_id": account.oid, "username": account.upn},
            "refresh_token": "fake-refresh-token",
            "id_token": {"tid": account.tid, "roles": list(account.roles)},
        }
        self.cache.has_state_changed = True
        return {
            "access_token": TOKENS[GRAPH_AUDIENCE],
            "id_token_claims": {
                "tid": account.tid,
                "oid": account.oid,
                "preferred_username": account.upn,
                "name": account.name,
                "roles": list(account.roles),
            },
        }

    def get_accounts(self, username=None):
        account = self.cache.state.get("account")
        return [account] if account else []

    def acquire_token_silent_with_error(self, scopes, account, **kw):
        self.entra.refreshes.append(list(scopes))
        if self.entra.refresh_error:
            return {"error": self.entra.refresh_error}
        audience = GRAPH_AUDIENCE if scopes == GRAPH_SCOPES else None
        if scopes == DEFENDER_SCOPES:
            audience = DEFENDER_AUDIENCE
        assert audience is not None, scopes
        if audience in self.entra.refresh_errors:
            return dict(self.entra.refresh_errors[audience])
        self.cache.state["refreshed"] = self.cache.state.get("refreshed", 0) + 1
        self.cache.has_state_changed = True
        result: dict[str, Any] = {"access_token": TOKENS[audience]}
        id_token = dict(self.cache.state.get("id_token", {}))
        if self.entra.refresh_roles is not None:
            id_token["roles"] = list(self.entra.refresh_roles)
        # A refreshed ID token carries the account's roles as Entra has them now;
        # a plain silent call may come from cache and carry none.
        if self.entra.refresh_roles is not None or kw.get("force_refresh"):
            self.cache.state["id_token"] = id_token
            result["id_token_claims"] = id_token
        return result

    def acquire_token_on_behalf_of(self, user_assertion, scopes, claims_challenge=None, **kw):
        """The token endpoint's on-behalf-of answer, in the shape Learn documents
        (https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow)."""
        self.entra.exchanges.append((user_assertion, list(scopes)))
        if self.entra.obo_raises is not None:
            raise self.entra.obo_raises
        audience = {tuple(GRAPH_SCOPES): GRAPH_AUDIENCE, tuple(DEFENDER_SCOPES): DEFENDER_AUDIENCE}
        resource = audience.get(tuple(scopes))
        assert resource is not None, scopes  # one resource per exchange, with /.default
        if resource in self.entra.obo_errors:
            return dict(self.entra.obo_errors[resource])
        return {
            "token_type": "Bearer",
            "scope": scopes[0],
            "expires_in": self.entra.obo_expires_in,
            "ext_expires_in": 0,
            "access_token": TOKENS[resource],
        }
