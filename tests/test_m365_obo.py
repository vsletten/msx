"""PR-B: an MCP caller's Entra token for msx, exchanged on their behalf per API.

``FakeEntra`` answers the exchange as Learn documents it
(https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow);
one test drives the real MSAL app against a recorded wire, to pin the request
msx sends. Nothing here reaches Microsoft.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import cast

import pytest
from fake_entra import CLIENT, TENANT, EntraAccount, FakeCache, FakeEntra, entra_refusal
from fake_graph import TOKENS, FakeGraph
from fake_tenant.client import DATA_DIR, FakeTenantClient
from test_m365 import LIVE_ENV, _connection, _set_env

from msx_agent import sources
from msx_agent.graph.live import DEFENDER_AUDIENCE, GRAPH_AUDIENCE, GraphDeadlineExceeded, deadline
from msx_agent.m365.entra import DEFENDER_SCOPES, GRAPH_SCOPES, AuthApp
from msx_agent.m365.mode import readiness
from msx_agent.m365.obo import MCP_REAUTH, McpSignInLapsed, OboCache, OboTokens
from msx_agent.m365.runtime import M365Runtime
from msx_agent.m365.settings import entra_settings
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired, TokenUnavailable
from msx_agent.portal.store import PortalStore

CALLER = "caller-token-for-msx"  # what the hosted /mcp validated
# Learn's example claims challenge for a Conditional Access step-up.
CLAIMS = (
    '{"access_token":{"polids":{"essential":true,'
    '"values":["00aa00aa-bb11-cc22-dd33-44ee44ee44ee"]}}}'
)


@dataclass
class Obo:
    runtime: M365Runtime
    entra: FakeEntra
    graph: FakeGraph


@pytest.fixture
def obo(monkeypatch, tmp_path) -> Obo:
    _set_env(monkeypatch, LIVE_ENV)
    entra = FakeEntra(EntraAccount(upn="admin@contoso.example", roles=["MSX.Admin"]))
    graph = FakeGraph(FakeTenantClient(DATA_DIR, tmp_path / "live_tenant.json"))
    runtime = M365Runtime(
        readiness(),
        PortalStore(data_dir=tmp_path / "portal").backend,
        app_factory=entra.factory,
        cache_factory=FakeCache,
        obo_app_factory=entra.obo_factory,
        transport=graph.transport(),
    )
    return Obo(runtime, entra, graph)


def test_an_mcp_caller_reads_graph_and_defender_as_themself(obo: Obo) -> None:
    connection = _connection(obo.runtime.connections)
    tokens = obo.runtime.on_behalf_of(CALLER)

    with obo.runtime.client(connection, allow_writes=False, tokens=tokens) as client:
        assert client.get("https://graph.microsoft.com/v1.0/users")["value"]
        client.get(f"{sources.MDE_API}/api/machines")

    assert obo.entra.exchanges == [(CALLER, GRAPH_SCOPES), (CALLER, DEFENDER_SCOPES)]
    assert obo.entra.refreshes == []  # the stored sign-in minted nothing
    assert {r.headers["Authorization"] for r in obo.graph.requests} == {
        f"Bearer {TOKENS[GRAPH_AUDIENCE]}",
        f"Bearer {TOKENS[DEFENDER_AUDIENCE]}",
    }


def test_each_api_is_exchanged_once_per_caller_token(obo: Obo) -> None:
    first = obo.runtime.on_behalf_of(CALLER)
    for _ in range(3):
        assert first(GRAPH_AUDIENCE) == TOKENS[GRAPH_AUDIENCE]
    obo.runtime.on_behalf_of(CALLER)(GRAPH_AUDIENCE)  # the next tool call, same token
    assert first(DEFENDER_AUDIENCE) == TOKENS[DEFENDER_AUDIENCE]
    obo.runtime.on_behalf_of("another-caller-token")(GRAPH_AUDIENCE)

    assert obo.entra.exchanges == [
        (CALLER, GRAPH_SCOPES),
        (CALLER, DEFENDER_SCOPES),
        ("another-caller-token", GRAPH_SCOPES),
    ]


def test_concurrent_misses_for_one_caller_and_api_share_one_exchange() -> None:
    entered_twice = threading.Event()
    calls: list[tuple[str, tuple[str, ...]]] = []
    calls_lock = threading.Lock()

    class BlockingApp:
        def acquire_token_on_behalf_of(self, assertion, scopes):
            with calls_lock:
                calls.append((assertion, tuple(scopes)))
                if len(calls) == 2:
                    entered_twice.set()
            # A broken implementation lets the second exchange release the first;
            # single-flight waits for this bounded fallback instead.
            entered_twice.wait(timeout=1)
            return {"access_token": "one-token", "expires_in": 3599}

    settings = entra_settings(LIVE_ENV)
    assert settings is not None
    provider = OboTokens(CALLER, settings, lambda _: cast(AuthApp, BlockingApp()), OboCache())
    start = threading.Barrier(3)

    def ask() -> str:
        start.wait()
        return provider(GRAPH_AUDIENCE)

    with ThreadPoolExecutor(max_workers=2) as pool:
        answers = [pool.submit(ask), pool.submit(ask)]
        start.wait()
        assert [answer.result(timeout=2) for answer in answers] == ["one-token", "one-token"]

    assert calls == [(CALLER, tuple(GRAPH_SCOPES))]


def test_concurrent_misses_for_different_apis_exchange_independently() -> None:
    exchanges_meet = threading.Barrier(2)

    class ParallelApp:
        def acquire_token_on_behalf_of(self, assertion, scopes):
            exchanges_meet.wait(timeout=1)
            return {"access_token": scopes[0], "expires_in": 3599}

    settings = entra_settings(LIVE_ENV)
    assert settings is not None
    provider = OboTokens(CALLER, settings, lambda _: cast(AuthApp, ParallelApp()), OboCache())
    with ThreadPoolExecutor(max_workers=2) as pool:
        graph = pool.submit(provider, GRAPH_AUDIENCE)
        defender = pool.submit(provider, DEFENDER_AUDIENCE)

    assert graph.result() == GRAPH_SCOPES[0]
    assert defender.result() == DEFENDER_SCOPES[0]


def test_a_follower_doesnt_wait_past_its_own_deadline() -> None:
    entered = threading.Event()
    release = threading.Event()

    class BlockingApp:
        def acquire_token_on_behalf_of(self, assertion, scopes):
            entered.set()
            assert release.wait(timeout=2)
            return {"access_token": "one-token", "expires_in": 3599}

    settings = entra_settings(LIVE_ENV)
    assert settings is not None
    provider = OboTokens(CALLER, settings, lambda _: cast(AuthApp, BlockingApp()), OboCache())
    with ThreadPoolExecutor(max_workers=1) as pool:
        leader = pool.submit(provider, GRAPH_AUDIENCE)
        assert entered.wait(timeout=1)
        with deadline(0, "the follower's own limit"), pytest.raises(GraphDeadlineExceeded):
            provider(GRAPH_AUDIENCE)
        release.set()
        assert leader.result(timeout=1) == "one-token"


def test_the_cache_keeps_a_hash_of_the_callers_token_never_the_token(obo: Obo) -> None:
    obo.runtime.on_behalf_of(CALLER)(GRAPH_AUDIENCE)

    assert CALLER not in repr(obo.runtime.obo_cache._tokens)


def test_an_exchanged_token_is_handed_out_only_while_it_has_time_left() -> None:
    now = [1_000_000.0]
    cache = OboCache(clock=lambda: now[0])
    cache.put(CALLER, GRAPH_AUDIENCE, "graph-token", 3599)
    cache.put(CALLER, DEFENDER_AUDIENCE, "no-lifetime", None)  # never guessed
    cache.put(CALLER, "https://short.example", "too-short", 60)

    now[0] += 3599 - 121
    assert cache.get(CALLER, GRAPH_AUDIENCE) == "graph-token"
    assert cache.get(CALLER, DEFENDER_AUDIENCE) is None
    assert cache.get(CALLER, "https://short.example") is None
    now[0] += 1
    assert cache.get(CALLER, GRAPH_AUDIENCE) is None
    assert len(cache) == 0


def test_the_cache_is_bounded_and_drops_the_least_recently_used() -> None:
    cache = OboCache(max_size=2)
    cache.put("a", GRAPH_AUDIENCE, "token-a", 3599)
    cache.put("b", GRAPH_AUDIENCE, "token-b", 3599)
    assert cache.get("a", GRAPH_AUDIENCE) == "token-a"
    cache.put("c", GRAPH_AUDIENCE, "token-c", 3599)

    assert len(cache) == 2
    assert cache.get("b", GRAPH_AUDIENCE) is None
    assert cache.get("a", GRAPH_AUDIENCE) == "token-a"


@pytest.mark.parametrize(
    ("audience", "body", "message"),
    [
        (
            GRAPH_AUDIENCE,
            entra_refusal("invalid_grant", 65001),
            "Microsoft Graph has no admin consent for msx in this Microsoft tenant (AADSTS65001)",
        ),
        (
            DEFENDER_AUDIENCE,
            entra_refusal("invalid_resource", 500011),
            "Microsoft Defender for Endpoint isn't set up in this Microsoft tenant (AADSTS500011)",
        ),
    ],
    ids=["no-consent", "not-in-tenant"],
)
def test_an_api_the_tenant_hasnt_granted_names_the_admins_fix(
    obo: Obo, audience: str, body: dict, message: str
) -> None:
    obo.entra.obo_errors[audience] = body

    with pytest.raises(ApiNotGranted) as excinfo:
        obo.runtime.on_behalf_of(CALLER)(audience)

    assert str(excinfo.value).startswith(message)
    assert "grants admin consent" in excinfo.value.next_step


def test_a_conditional_access_step_up_hands_the_claims_back_for_the_client(obo: Obo) -> None:
    obo.entra.obo_errors[GRAPH_AUDIENCE] = entra_refusal("interaction_required", 50079) | {
        "claims": CLAIMS
    }

    with pytest.raises(McpSignInLapsed) as excinfo:
        obo.runtime.on_behalf_of(CALLER)(GRAPH_AUDIENCE)

    lapsed = excinfo.value
    assert isinstance(lapsed, AuthorizationExpired)
    assert (lapsed.code, lapsed.claims) == ("interaction_required", CLAIMS)
    assert lapsed.connection_id is None  # nothing stored to sign out
    assert json.loads(lapsed.claims)["access_token"]["polids"]["essential"] is True
    assert lapsed.next_step == MCP_REAUTH
    assert str(lapsed).endswith(f"Next: {MCP_REAUTH}")


def test_an_expired_caller_token_asks_for_a_new_sign_in_and_keeps_the_stored_one(
    obo: Obo,
) -> None:
    stored = _connection(obo.runtime.connections)
    obo.entra.obo_errors[GRAPH_AUDIENCE] = entra_refusal("invalid_grant", 500133)

    with pytest.raises(McpSignInLapsed) as excinfo:
        obo.runtime.on_behalf_of(CALLER)(GRAPH_AUDIENCE)

    assert excinfo.value.claims is None
    after = obo.runtime.connections.get(stored.person_id)
    assert after is not None and after.roles_checked_at == stored.roles_checked_at


@pytest.mark.parametrize(
    ("setup", "code"),
    [
        (
            lambda e: e.obo_errors.update({GRAPH_AUDIENCE: {"error": "temporarily_unavailable"}}),
            "temporarily_unavailable",
        ),
        (lambda e: e.obo_errors.update({GRAPH_AUDIENCE: {}}), "noToken"),
        (lambda e: setattr(e, "obo_raises", ConnectionError("reset")), "ConnectionError"),
    ],
    ids=["busy", "empty-answer", "network"],
)
def test_entra_not_answering_is_retryable_and_never_cached(obo: Obo, setup, code: str) -> None:
    setup(obo.entra)
    tokens = obo.runtime.on_behalf_of(CALLER)

    with pytest.raises(TokenUnavailable) as excinfo:
        tokens(GRAPH_AUDIENCE)
    assert excinfo.value.code == code

    obo.entra.obo_errors.clear()
    obo.entra.obo_raises = None
    assert tokens(GRAPH_AUDIENCE) == TOKENS[GRAPH_AUDIENCE]
    assert len(obo.entra.exchanges) == 2


def test_only_the_microsoft_apis_are_exchanged_for(obo: Obo) -> None:
    with pytest.raises(ValueError, match="no delegated scopes"):
        obo.runtime.on_behalf_of(CALLER)("https://example.com")

    assert obo.entra.exchanges == []


def test_entra_isnt_asked_once_the_callers_deadline_has_passed(monkeypatch) -> None:
    import msal

    from msx_agent.m365.entra import msal_obo_app

    built: list[dict] = []
    monkeypatch.setattr(msal, "ConfidentialClientApplication", lambda *a, **kw: built.append(kw))
    tokens = OboTokens(CALLER, entra_settings(LIVE_ENV), msal_obo_app, OboCache())

    with deadline(0, "the test's own limit"), pytest.raises(GraphDeadlineExceeded):
        tokens(GRAPH_AUDIENCE)
    assert built == []


class RecordedWire:
    """MSAL's ``http_client``: answers tenant discovery and the token endpoint, and
    records each POST. Shapes from Learn's OpenID configuration and on-behalf-of pages."""

    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, str]]] = []

    def get(self, url, params=None, headers=None, **kwargs):
        base = f"https://login.microsoftonline.com/{TENANT}"
        return _Answer(
            {
                "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                "token_endpoint": f"{base}/oauth2/v2.0/token",
                "issuer": f"{base}/v2.0",
            }
        )

    def post(self, url, params=None, data=None, headers=None, **kwargs):
        self.posts.append((url, dict(data or {})))
        return _Answer(
            {
                "token_type": "Bearer",
                "scope": "https://graph.microsoft.com/.default",
                "expires_in": 3269,
                "ext_expires_in": 0,
                "access_token": "wire-token",
            }
        )

    def close(self) -> None:
        pass


class _Answer:
    def __init__(self, body: dict) -> None:
        self.status_code = 200
        self.text = json.dumps(body)
        self.headers: dict[str, str] = {}

    def raise_for_status(self) -> None:
        pass


def test_the_exchange_msx_sends_is_the_one_learn_documents(monkeypatch) -> None:
    import msal

    from msx_agent.m365 import entra

    wire = RecordedWire()
    real = msal.ConfidentialClientApplication
    monkeypatch.setattr(
        msal, "ConfidentialClientApplication", lambda *a, **kw: real(*a, http_client=wire, **kw)
    )
    monkeypatch.setattr(entra, "_DISCOVERY", {})
    tokens = OboTokens(CALLER, entra_settings(LIVE_ENV), entra.msal_obo_app, OboCache())

    assert tokens(GRAPH_AUDIENCE) == "wire-token"

    [(url, form)] = wire.posts
    assert url == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
    assert form["requested_token_use"] == "on_behalf_of"
    assert form["assertion"] == CALLER
    assert form["client_id"] == CLIENT
    # .default with no other delegated scope: openid is the one MSAL always adds.
    assert set(form["scope"].split()) == {"openid", "https://graph.microsoft.com/.default"}
