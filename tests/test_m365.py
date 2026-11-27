"""PR-7: delegated Microsoft sign-in, the D7 live-write guard, and live wiring.

Every Microsoft endpoint is faked: ``FakeEntra`` stands in for sign-in and
``FakeGraph`` answers Graph and Defender from the Learn-cited fake tenant.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from fake_entra import (
    CLIENT,
    OTHER_TENANT,
    TENANT,
    EntraAccount,
    FakeCache,
    FakeEntra,
    entra_refusal,
)
from fake_graph import FakeGraph
from fake_tenant.client import DATA_DIR, FakeTenantClient
from fastapi.testclient import TestClient
from portal_jobs import fleet_result
from psycopg_pool import PoolTimeout
from test_compliance_rescue import _diagnosis

from msx_agent import worker as worker_loop
from msx_agent.graph.live import (
    DEFENDER_AUDIENCE,
    GRAPH_AUDIENCE,
    LiveGraphClient,
    LiveWritesDisabled,
)
from msx_agent.identity import person_id
from msx_agent.m365.connections import ConnectionStore
from msx_agent.m365.context import acting_connection
from msx_agent.m365.mode import Blocker, mode_for, readiness
from msx_agent.m365.runtime import FLOW_COOKIE, PAUSE_COOKIE, M365Runtime, install_m365
from msx_agent.m365.settings import EntraConfigError, entra_settings
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired, DelegatedTokens
from msx_agent.m365.vault import VaultError, seal, unseal
from msx_agent.mcp.execution import execute_plan as mcp_execute
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.persistence import FileBackend
from msx_agent.plan.execution import (
    EXECUTION_LEASE_S,
    ExecutionFailureKind,
    ExecutionRefused,
    ExecutionStatus,
    PlanExecutionCoordinator,
)
from msx_agent.plan.lifecycle import PlanLifecycleService, ScheduleOperation
from msx_agent.plan.policy import AutonomyLevel, GrantScope, class_key
from msx_agent.playbooks import compliance_rescue, remediation_dispatch, vra_expedite
from msx_agent.portal.app import BUSY_RETRY_AFTER, create_app
from msx_agent.portal.store import PortalStore
from msx_agent.schedule import ScheduleCreate, ScheduleService, ScheduleTimer
from msx_agent.store import MicrosoftNotConnected, TenantUnavailable

KEY = base64.b64encode(bytes(range(32))).decode()
LIVE_ENV = {
    "MSX_AUTH_PROVIDER": "proxy",
    "MSX_ENTRA_TENANT_ID": TENANT,
    "MSX_ENTRA_CLIENT_ID": CLIENT,
    "MSX_ENTRA_CLIENT_SECRET": "test-only-not-a-secret",
    "MSX_TOKEN_ENC_KEY": KEY,
}
CVE = "CVE-2026-0001"
ALEX = "alex@ops.example"


def _set_env(monkeypatch, env: dict[str, str | None]) -> None:
    for name in ("MSX_PROXY_EMAIL_HEADER", "MSX_PROXY_NAME_HEADER", *LIVE_ENV):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        if value is not None:
            monkeypatch.setenv(name, value)


@pytest.fixture
def live_env(monkeypatch):
    _set_env(monkeypatch, LIVE_ENV)


@dataclass
class Live:
    store: PortalStore
    entra: FakeEntra
    tenant: FakeTenantClient  # the tenant, behind FakeGraph
    graph: FakeGraph
    app: object

    def settle(self) -> None:
        """Wait for the run-now work the app hands off (its requests answer at once)."""
        self.app.state.schedule_timer.drain()

    def browser(self, email: str = ALEX) -> TestClient:
        client = TestClient(self.app, base_url="https://msx.test")
        client.headers.update(
            {"x-forwarded-email": email, "x-forwarded-preferred-username": email.split("@")[0]}
        )
        return client


def _live(tmp_path, entra: FakeEntra | None = None) -> Live:
    store = PortalStore(data_dir=tmp_path / "portal")
    tenant = FakeTenantClient(DATA_DIR, tmp_path / "live_tenant.json")
    graph = FakeGraph(tenant)
    entra = entra or FakeEntra(EntraAccount(upn="admin@contoso.example", roles=["MSX.Admin"]))
    store.m365 = M365Runtime(
        readiness(),
        store.backend,
        app_factory=entra.factory,
        cache_factory=FakeCache,
        transport=graph.transport(),
    )
    return Live(store, entra, tenant, graph, create_app(store))


@pytest.fixture
def live(live_env, tmp_path) -> Live:
    return _live(tmp_path)


def _sign_in(live: Live, browser: TestClient, *, next_path: str = "/"):
    start = browser.get("/auth/m365/start", params={"next": next_path}, follow_redirects=False)
    assert start.status_code == 303, start.text
    location = start.headers["location"]
    for _ in range(2):  # a silent attempt may hand over to an interactive one
        done = browser.get(
            "/auth/m365/callback", params=live.entra.answer(location), follow_redirects=False
        )
        location = done.headers.get("location", "")
        if not location.startswith("https://login.invalid/"):
            return done
    raise AssertionError("sign-in never finished")


def _approved_plan(browser: TestClient) -> dict:
    plan = browser.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1})
    assert plan.status_code == 200, plan.text
    approved = browser.post(f"/api/plans/{plan.json()['plan_id']}/approve", json={})
    assert approved.status_code == 200, approved.text
    return approved.json()


# -- settings and the vault ------------------------------------------------------


def test_entra_settings_are_all_or_nothing_and_never_echo_values() -> None:
    assert entra_settings({}) is None
    with pytest.raises(EntraConfigError, match="MSX_ENTRA_CLIENT_SECRET, MSX_TOKEN_ENC_KEY"):
        entra_settings({"MSX_ENTRA_TENANT_ID": TENANT, "MSX_ENTRA_CLIENT_ID": CLIENT})
    with pytest.raises(EntraConfigError, match="32 bytes") as short:
        entra_settings(LIVE_ENV | {"MSX_TOKEN_ENC_KEY": base64.b64encode(b"short").decode()})
    with pytest.raises(EntraConfigError, match="MSX_ENTRA_TENANT_ID must be a GUID") as bad:
        entra_settings(LIVE_ENV | {"MSX_ENTRA_TENANT_ID": "contoso"})
    settings = entra_settings(LIVE_ENV)
    assert settings is not None and settings.authority.endswith(f"/{TENANT}")
    assert "test-only-not-a-secret" not in repr(settings) and KEY not in repr(settings)
    assert "contoso" not in str(bad.value) and "short" not in str(short.value).lower().split()


def test_sealed_blobs_open_only_under_their_key_and_context() -> None:
    key = bytes(range(32))
    blob = seal(key, b"cache", context="person-a")
    assert unseal(key, blob, context="person-a") == b"cache"
    for wrong_key, context in ((key, "person-b"), (bytes(32), "person-a")):
        with pytest.raises(VaultError):
            unseal(wrong_key, blob, context=context)
    with pytest.raises(VaultError):
        unseal(key, blob[:-1] + bytes([blob[-1] ^ 1]), context="person-a")


# -- D7: each condition keeps msx off the tenant ------------------------------------


def _connection(store: ConnectionStore, email: str = ALEX, tenant: str = TENANT):
    return store.connect(
        person_id=person_id(email),
        person_email=email,
        tenant_id=tenant,
        oid=UUID("00000000-0000-0000-0000-00000000a11c"),
        upn="admin@contoso.example",
        display_name="Admin",
        roles=["MSX.Admin"],
        cache="{}",
    )


@pytest.mark.no_tenant
@pytest.mark.parametrize(
    ("change", "blocker"),
    [
        ({"MSX_AUTH_PROVIDER": "staging"}, Blocker.NO_EDGE),
        (dict.fromkeys(LIVE_ENV.keys() - {"MSX_AUTH_PROVIDER"}), Blocker.NO_TENANT_CONFIG),
        ({"MSX_AUTH_PROVIDER": None}, Blocker.NO_EDGE),
    ],
    ids=["not-proxy", "no-tenant-config", "no-auth-provider"],
)
def test_each_deployment_condition_makes_the_tenant_unavailable(
    monkeypatch, tmp_path, change, blocker
) -> None:
    # A stored connection exists (say, a copy of production data), yet nothing
    # may reach the tenant.
    _set_env(monkeypatch, LIVE_ENV)
    store = PortalStore(data_dir=tmp_path / "portal")
    connection = _connection(
        ConnectionStore(store.backend.connections, store.backend.locks, bytes(range(32)))
    )
    _set_env(monkeypatch, LIVE_ENV | change)

    ready = readiness()
    assert not ready.live_capable and blocker in ready.blockers
    assert mode_for(ready, connection)[0] == "unavailable"
    create_app(store)
    assert store.m365 is None
    token = acting_connection.set(connection)
    try:
        with pytest.raises(TenantUnavailable):
            store.client(writes=True)
    finally:
        acting_connection.reset(token)


@pytest.mark.no_tenant
def test_invalid_entra_configuration_fails_app_startup(monkeypatch, tmp_path) -> None:
    invalid_env = dict[str, str | None](LIVE_ENV)
    invalid_env["MSX_TOKEN_ENC_KEY"] = "not-base64!"
    _set_env(monkeypatch, invalid_env)

    with pytest.raises(EntraConfigError, match="MSX_TOKEN_ENC_KEY"):
        create_app(PortalStore(data_dir=tmp_path / "portal"))


def _offline_tenant(live: Live) -> FakeTenantClient:
    """The tenant's records read directly, with no Microsoft sign-in: the way a plan
    built without a tenant would have been made."""
    return FakeTenantClient(DATA_DIR, live.store.state_path)


def test_no_microsoft_sign_in_never_falls_back_to_demo_data(live: Live) -> None:
    browser = live.browser()
    status = browser.get("/api/status").json()
    assert status["mode"] == "signed_out"
    assert status["tenant"] is None
    assert status["live_blockers"] == ["you haven't signed in to Microsoft yet"]
    for method, path, body in [
        ("POST", "/api/plans", {"cve_id": CVE, "days_until_forced_reboot": 1}),
        ("POST", "/api/diagnose", {"upn": "someone@contoso.example"}),
        ("GET", "/api/scenarios/users?q=user", None),
        ("POST", "/api/scenarios/cves/jobs", {}),
        ("GET", "/api/patch-exposure/options", None),
    ]:
        # AUTH-TENANT-FIRST: without a live connection the tenant refusal (409)
        # wins over any role check (403).
        refused = browser.request(method, path, json=body)
        assert refused.status_code == 409, (path, refused.text)
        assert "Sign in to Microsoft" in refused.json()["detail"]
    assert live.store.list_plans() == []
    assert live.graph.requests == []  # nothing reached the tenant
    with pytest.raises(MicrosoftNotConnected):
        live.store.client(writes=True)


def test_without_a_live_connection_a_person_is_a_viewer(live: Live) -> None:
    browser = live.browser()  # signed in to the app, not to Microsoft
    assert browser.get("/api/me").json()["role"] == "viewer"
    refused_plan = browser.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1})
    assert refused_plan.status_code == 409 and "Sign in to Microsoft" in refused_plan.text
    assert live.store.approvals().list() == []
    for method, path in [
        ("POST", "/api/schedules"),
        ("POST", "/api/schedules/any/pause"),
        ("DELETE", "/api/schedules/any"),
        ("POST", "/api/schedules/any/runs/any/cancel"),
        ("POST", "/api/gates/sign"),
        ("POST", "/api/gates/discard"),
        ("PUT", "/api/notifications/config"),
    ]:
        # AUTH-TENANT-FIRST: the tenant refusal wins over the viewer's 403.
        refused = browser.request(method, path, json={})
        assert refused.status_code == 409, (method, path, refused.text)
        assert "Sign in to Microsoft" in refused.json()["detail"]
    assert live.store.schedules().list() == []


def test_a_person_without_a_live_connection_never_decides_a_plan(live: Live) -> None:
    alex = live.browser()
    _sign_in(live, alex)
    plan = alex.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1}).json()
    dana = live.browser("dana@ops.example")  # not signed in to Microsoft
    assert dana.get("/api/me").json()["role"] == "viewer"
    for path, body in [
        (f"/api/plans/{plan['plan_id']}/approve", {}),
        (f"/api/plans/{plan['plan_id']}/reject", {"reason": "not mine to decide"}),
        (f"/api/plans/{plan['plan_id']}/steps/0/approve", {}),
    ]:
        refused = dana.post(path, json=body)  # AUTH-TENANT-FIRST
        assert refused.status_code == 409, path
        assert "Sign in to Microsoft" in refused.json()["detail"]
    assert live.store.load(plan["plan_id"]).status.value == "dry_run"


@pytest.mark.parametrize("who", ["never-signed-in", "lapsed"])
def test_a_person_without_live_authority_never_runs_a_plan(live: Live, who) -> None:
    alex = live.browser()
    _sign_in(live, alex)
    plan = alex.post("/api/remediation-dispatch/plans", json=SCHEDULE["params"]).json()
    granted = alex.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "autonomy": "approve_class",
            "granted_scope": DISPATCH_SCOPE,
            "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    )
    assert granted.status_code == 200, granted.text  # runs as Alex, whoever clicks
    other = live.browser("carol@ops.example")
    if who == "lapsed":  # a live viewer whose Entra refresh was then refused
        live.entra.account = EntraAccount(upn="carol@contoso.example", roles=["MSX.Viewer"])
        _sign_in(live, other)
        carol = live.store.m365.connections.get(person_id("carol@ops.example"))
        live.store.m365.connections.unconfirm_roles(carol)
    assert other.get("/api/me").json()["role"] == "viewer"  # roles only from Entra
    before = len(live.graph.requests)
    for action in ["execute", "verify"]:
        refused = other.post(f"/api/plans/{plan['plan_id']}/{action}", json={})
        # AUTH-TENANT-FIRST: never signed in, or roles unconfirmed: no live connection.
        assert refused.status_code == 409, refused.text
    assert live.graph.requests[before:] == []  # nothing reached the tenant
    assert live.store.load(plan["plan_id"]).status.value == "approved"
    assert live.store.execution().store.find_by_plan(plan["plan_id"]) is None


def test_a_person_without_a_live_connection_never_replaces_shared_records(live: Live) -> None:
    alex = live.browser()
    _sign_in(live, alex)
    fleet_result(alex, alex.post("/api/fleet/snapshot", json={}))
    baseline = live.store.load_fleet_snapshot()
    live_user1 = alex.post("/api/diagnose", json={"upn": "user1@contoso.example"}).json()
    dana = live.browser("dana@ops.example")  # not signed in to Microsoft
    refused = dana.post("/api/fleet/snapshot", json={})  # AUTH-TENANT-FIRST
    assert refused.status_code == 409 and "Sign in to Microsoft" in refused.json()["detail"]
    assert live.store.load_fleet_snapshot() == baseline
    for path in ["/api/fleet/runs", "/api/watchdog/runs", "/api/patch-exposure/runs"]:
        assert dana.post(path, json={}).status_code == 409, path
    # Without a Microsoft sign-in there is no tenant to read: never demo data.
    refused_diagnosis = dana.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert refused_diagnosis.status_code == 409, refused_diagnosis.text
    assert alex.get("/api/diagnose/latest").json() == live_user1
    assert dana.get("/api/diagnose/latest").json() is None
    provisioning = dana.post("/api/provisioning/diagnose", json={"device": "missing"})
    assert provisioning.status_code == 409


def test_each_live_approval_records_its_microsoft_account(live: Live) -> None:
    alex = live.browser()
    _sign_in(live, alex)
    token = acting_connection.set(live.store.m365.connections.get(person_id(ALEX)))
    try:
        plan = compliance_rescue.build_plan(_diagnosis("pending_reboot"))
        compliance_rescue.run_dry_run(live.store.client(), plan)
        live.store.save(plan)  # stamped with the tenant
    finally:
        acting_connection.reset(token)
    assert plan.tenant_id == TENANT and plan.steps[0].approval_required
    approved = alex.post(f"/api/plans/{plan.plan_id}/approve", json={})
    assert approved.status_code == 200, approved.text
    dana = live.browser("dana@ops.example")
    live.entra.account = EntraAccount(upn="user2@contoso.example", roles=["MSX.Approver"])
    _sign_in(live, dana)
    step = dana.post(f"/api/plans/{plan.plan_id}/steps/0/approve", json={})
    assert step.status_code == 200, step.text
    recorded = live.store.load(plan.plan_id)
    assert recorded.approved_as.upn == "admin@contoso.example"
    assert recorded.steps[0].approved_by == "dana@ops.example"
    assert recorded.steps[0].approved_as.upn == "user2@contoso.example"
    assert recorded.steps[0].approved_as.connection_id != recorded.approved_as.connection_id


def test_live_only_when_every_condition_holds(live: Live) -> None:
    browser = live.browser()
    assert _sign_in(live, browser).status_code == 303
    status = browser.get("/api/status").json()
    assert (status["mode"], status["tenant"], status["live_blockers"]) == (
        "live",
        "contoso.example",
        [],
    )
    me = browser.get("/api/me").json()
    assert me["microsoft"]["upn"] == "admin@contoso.example" and me["role"] == "admin"
    connection = live.store.m365.connections.get(person_id(ALEX))
    token = acting_connection.set(connection)
    try:
        reader = live.store.client()
        assert isinstance(reader, LiveGraphClient) and not reader.allow_writes
        assert live.store.client(writes=True).allow_writes
    finally:
        acting_connection.reset(token)


def test_a_connection_in_another_tenant_is_not_live(live: Live) -> None:
    connection = _connection(live.store.m365.connections, tenant=OTHER_TENANT)
    assert live.store.m365.mode(connection)[0] == "signed_out"


# -- sign-in -------------------------------------------------------------------------


def test_first_page_load_redirects_to_a_silent_microsoft_sign_in(live: Live) -> None:
    browser = live.browser()
    page = browser.get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert (page.status_code, page.headers["location"]) == (303, "/auth/m365/start?next=/")
    start = browser.get(page.headers["location"], follow_redirects=False)
    flow = live.entra.flows[-1]
    assert start.headers["location"] == flow["auth_uri"]
    assert (flow["prompt"], flow["response_mode"]) == ("none", "query")
    assert flow["redirect_uri"] == "https://msx.test/auth/m365/callback"
    cookie = start.headers["set-cookie"]
    assert cookie.startswith(f"{FLOW_COOKIE}=")
    for attribute in ("Secure", "HttpOnly", "SameSite=lax", "Path=/"):
        assert attribute.lower() in cookie.lower()
    # API calls are never redirected; they say why they can't reach the tenant.
    assert browser.get("/api/status", follow_redirects=False).status_code == 200


def test_silent_sign_in_only_ever_uses_the_persons_own_account(live: Live) -> None:
    browser = live.browser()
    browser.get("/auth/m365/start", follow_redirects=False)
    assert live.entra.flows[-1]["prompt"] == "none" and live.entra.flows[-1]["login_hint"] == ALEX
    _sign_in(live, browser)
    browser.get("/auth/m365/start", follow_redirects=False)
    assert live.entra.flows[-1]["login_hint"] == "admin@contoso.example"


def test_silent_sign_in_falls_back_to_interactive_once(live: Live) -> None:
    live.entra.silent_error = "interaction_required"
    browser = live.browser()
    done = _sign_in(live, browser, next_path="/#/plans")
    assert [f["prompt"] for f in live.entra.flows] == ["none", None]
    assert (done.status_code, done.headers["location"]) == (303, "/#/plans")
    assert live.store.m365.connections.get(person_id(ALEX)) is not None


def test_state_is_checked_before_anything_else(live: Live) -> None:
    browser = live.browser()
    browser.get("/auth/m365/start", follow_redirects=False)
    forged = browser.get("/auth/m365/callback", params={"code": "x", "state": "forged"})
    assert forged.status_code == 400 and "stateMismatch" in forged.text
    assert live.entra.redemptions == 0
    assert live.store.m365.connections.list() == []
    assert PAUSE_COOKIE in forged.headers["set-cookie"]  # no redirect loop after a refusal
    page = browser.get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 200


def test_another_persons_sign_in_cookie_is_refused(live: Live) -> None:
    dana, mallory = live.browser("dana@ops.example"), live.browser("mallory@x.example")
    start = dana.get("/auth/m365/start", follow_redirects=False)
    mallory.cookies.set(FLOW_COOKIE, dana.cookies[FLOW_COOKIE], domain="msx.test")
    stolen = mallory.get("/auth/m365/callback", params=live.entra.answer(start.headers["location"]))
    assert stolen.status_code == 400 and "signInMismatch" in stolen.text
    assert live.store.m365.connections.list() == []


def test_a_token_from_another_tenant_is_refused(live_env, tmp_path) -> None:
    live = _live(tmp_path, FakeEntra(EntraAccount(upn="guest@fabrikam.example", tid=OTHER_TENANT)))
    done = _sign_in(live, live.browser())
    assert done.status_code == 400 and "wrongTenant" in done.text
    assert live.store.m365.connections.list() == []


def test_sign_in_never_redirects_off_the_app(live: Live) -> None:
    for next_path in ("https://evil.example/", "//evil.example/", "/\\evil.example"):
        done = _sign_in(live, live.browser(), next_path=next_path)
        assert done.headers["location"] == "/"


def test_both_identities_are_recorded_and_reconnecting_keeps_the_connection(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    first = live.store.m365.connections.get(person_id(ALEX))
    assert (first.person_email, first.upn, first.roles) == (
        ALEX,
        "admin@contoso.example",
        ["MSX.Admin"],
    )
    stored = live.store.backend.connections.get(str(person_id(ALEX)))
    assert "fake-refresh-token" not in str(stored)  # the cache is sealed at rest
    _sign_in(live, browser)
    assert live.store.m365.connections.get(person_id(ALEX)).connection_id == first.connection_id
    live.entra.account = EntraAccount(upn="other@contoso.example", roles=["MSX.Admin"])
    _sign_in(live, live.browser())
    assert live.store.m365.connections.get(person_id(ALEX)).connection_id != first.connection_id


def test_a_sealed_cache_cannot_be_moved_to_another_person(live: Live) -> None:
    _sign_in(live, live.browser())
    alex = live.store.backend.connections.get(str(person_id(ALEX)))
    dana_id = str(person_id("dana@ops.example"))
    # Postgres refuses a second row with Alex's connection id, so the forged
    # copy takes a fresh one; either way the sealed cache is bound to Alex.
    stolen = alex | {
        "person_id": dana_id,
        "person_email": "dana@ops.example",
        "connection_id": str(uuid4()),
    }
    live.store.backend.connections.put(dana_id, stolen)
    dana = live.store.m365.connections.get(UUID(dana_id))
    with pytest.raises(VaultError):
        live.store.m365.connections.open_cache(dana)


# -- roles come only from the Entra roles claim ------------------------------------


@pytest.mark.parametrize(
    ("roles", "role", "can_plan", "can_approve"),
    [
        ([], "viewer", False, False),
        (["MSX.Operator"], "operator", True, False),
        (["MSX.Approver"], "approver", True, True),
        (["MSX.Admin", "Unrelated"], "admin", True, True),
    ],
)
def test_live_role_comes_only_from_the_roles_claim(
    live_env, tmp_path, roles, role, can_plan, can_approve
) -> None:
    live = _live(tmp_path, FakeEntra(EntraAccount(upn="op@contoso.example", roles=roles)))
    browser = live.browser("approver@checks.invalid")  # an email never grants a role
    _sign_in(live, browser)
    assert browser.get("/api/me").json()["role"] == role
    plan = browser.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1})
    assert (plan.status_code == 200) is can_plan
    if can_plan:
        approve = browser.post(f"/api/plans/{plan.json()['plan_id']}/approve", json={})
        assert (approve.status_code == 200) is can_approve


def test_refreshed_roles_replace_stored_ones(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    live.entra.refresh_roles = ["MSX.Operator"]
    browser.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert browser.get("/api/me").json()["role"] == "operator"


def test_stale_roles_trigger_a_silent_recheck_on_page_load(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    connections = live.store.m365.connections
    current = connections.get(person_id(ALEX))
    current.roles_checked_at = datetime.now(UTC) - timedelta(hours=2)
    live.store.backend.connections.put(str(current.person_id), current.model_dump(mode="json"))
    page = browser.get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 303 and page.headers["location"].startswith("/auth/m365/start")


def _age_roles(live: Live, email: str = ALEX, hours: int = 2) -> None:
    current = live.store.m365.connections.get(person_id(email))
    current.roles_checked_at = datetime.now(UTC) - timedelta(hours=hours)
    live.store.backend.connections.put(str(current.person_id), current.model_dump(mode="json"))


@pytest.mark.parametrize(
    ("entra_now", "status", "detail"),
    [
        ({}, 200, None),
        ({"refresh_roles": ["MSX.Operator"]}, 403, "Your role cannot perform this action."),
        ({"refresh_error": "invalid_grant"}, 403, "Microsoft didn't confirm your app role"),
        (  # HOST-24: the tenant withdrew msx's Graph consent; signing in again can't help
            {"refresh_errors": {GRAPH_AUDIENCE: entra_refusal("invalid_grant", 65001)}},
            409,
            "grants admin consent",
        ),
    ],
    ids=["still-approver", "demoted", "account-disabled", "graph-not-granted"],
)
def test_a_change_rests_on_roles_entra_confirmed_within_the_hour(
    live: Live, entra_now, status, detail
) -> None:
    dana = live.browser("dana@ops.example")
    live.entra.account = EntraAccount(upn="user2@contoso.example", roles=["MSX.Operator"])
    _sign_in(live, dana)
    plan = dana.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1}).json()
    alex = live.browser()
    live.entra.account = EntraAccount(upn="admin@contoso.example", roles=["MSX.Approver"])
    _sign_in(live, alex)
    _age_roles(live, hours=30 * 24)
    for name, value in entra_now.items():
        setattr(live.entra, name, value)
    refreshes = len(live.entra.refreshes)
    assert alex.get("/api/plans").status_code == 200  # reads don't ask Entra
    assert len(live.entra.refreshes) == refreshes
    approve = alex.post(f"/api/plans/{plan['plan_id']}/approve", json={})
    assert approve.status_code == status, approve.text
    if detail is not None:
        assert detail in approve.json()["detail"]
    else:
        assert live.store.load(plan["plan_id"]).approved_as.upn == "admin@contoso.example"


def test_a_lapsed_sign_in_says_so_and_the_next_page_load_prompts(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    live.entra.refresh_error = "invalid_grant"
    read = browser.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert read.status_code == 409 and "sign in again" in read.json()["detail"]
    page = browser.get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 303 and page.headers["location"].startswith("/auth/m365/start")


def test_entra_not_answering_is_retryable_not_a_lapsed_sign_in(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = browser.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1}).json()
    _age_roles(live)
    live.entra.refresh_error = "temporarily_unavailable"
    approve = browser.post(f"/api/plans/{plan['plan_id']}/approve", json={})
    assert approve.status_code == 503 and "Retry-After" not in approve.headers
    assert not live.store.m365.connections.get(person_id(ALEX)).lapsed
    live.entra.refresh_error = None
    assert browser.post(f"/api/plans/{plan['plan_id']}/approve", json={}).status_code == 200


def test_a_lapsed_sign_in_is_signed_out_until_the_person_signs_in_again(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    live.entra.refresh_error = "invalid_grant"
    browser.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    me = browser.get("/api/me").json()
    assert me["mode"] == "signed_out"
    assert browser.post("/api/diagnose", json={"upn": "user1@contoso.example"}).status_code == 409
    assert me["live_blockers"] == ["your Microsoft sign-in has lapsed"]
    [listed] = browser.get("/api/m365/connections").json()["connections"]
    assert listed["lapsed"] is True
    live.entra.refresh_error = None
    _sign_in(live, browser)
    me = browser.get("/api/me").json()
    assert me["mode"] == "live" and me["role"] == "admin" and me["live_blockers"] == []


def test_a_stale_lapse_never_clobbers_a_newer_confirmation(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    connections = live.store.m365.connections
    before = connections.get(person_id(ALEX))
    _sign_in(live, browser)  # signed in again while an older refresh was in flight
    assert not connections.unconfirm_roles(before).lapsed
    assert not connections.get(person_id(ALEX)).lapsed


def test_the_connection_is_read_once_per_request_off_the_event_loop(
    live: Live, monkeypatch
) -> None:
    runtime = live.store.m365
    read = runtime.connection_for
    on_loop: list[bool] = []

    def spy(actor):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            on_loop.append(False)
        else:
            on_loop.append(True)
        return read(actor)

    monkeypatch.setattr(runtime, "connection_for", spy)
    page = live.browser().get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 303
    assert on_loop == [False]  # a store read never stalls every other request


# -- live reads and writes through the fake tenant -----------------------------------


def test_diagnosis_reads_the_tenant_as_the_signed_in_person(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    diagnosis = browser.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert diagnosis.status_code == 200, diagnosis.text
    assert diagnosis.json()["subject"] == "user1@contoso.example"
    assert diagnosis.json()["findings"]
    assert live.graph.requests and {r.method for r in live.graph.requests} == {"GET"}
    assert live.entra.refreshes  # tokens came from the stored connection


def test_live_execution_records_both_identities_and_writes_only_the_tenant(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = _approved_plan(browser)
    assert plan["tenant_id"] == TENANT
    assert plan["approved_as"]["upn"] == "admin@contoso.example"
    assert plan["approved_by"] == ALEX

    run = browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    assert run.status_code == 200, run.text
    executed = live.store.load(plan["plan_id"])
    assert executed.executed_as is not None and executed.executed_as.upn == "admin@contoso.example"
    writes = [r for r in live.graph.requests if r.method != "GET"]
    assert writes and len(writes) == len(live.tenant.write_calls)  # every write crossed the wire
    assert live.tenant._state["groups"], "the expedite ring was created in the live tenant"
    with pytest.raises(MicrosoftNotConnected):
        live.store.client()  # no acting connection outside a request: no fallback
    assert not _offline_tenant(live)._state["groups"]


def test_read_paths_get_a_read_only_client(live: Live) -> None:
    _sign_in(live, live.browser())
    token = acting_connection.set(live.store.m365.connections.get(person_id(ALEX)))
    try:
        reader = live.store.client()
        with pytest.raises(LiveWritesDisabled):
            reader.post("https://graph.microsoft.com/v1.0/groups", {})
    finally:
        acting_connection.reset(token)


def test_lapsed_sign_in_fails_closed_before_any_write(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    _notify_by_webhook(live.store)
    plan = _approved_plan(browser)
    live.entra.refresh_error = "invalid_grant"
    browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    run = live.store.execution().store.find_by_plan(plan["plan_id"])
    assert run.status is ExecutionStatus.FAILED
    assert run.failure_kind is ExecutionFailureKind.AUTHORIZATION_EXPIRED
    assert run.first_write_at is None
    assert run.legal_next_step == "sign in to Microsoft again (the app prompts on your next visit)"
    assert not FakeTenantClient(DATA_DIR, live.tenant.state_path)._state["groups"]
    outbox = [entry.event for entry in live.store.notifier().outbox()]
    assert any("Microsoft sign-in has lapsed" in event for event in outbox)


def test_a_lapsed_run_is_failed_even_when_its_notice_cannot_be_written(
    live: Live, monkeypatch
) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = _approved_plan(browser)
    live.entra.refresh_error = "invalid_grant"

    class OutboxDown:
        def notify(self, *_args, **_kwargs):
            raise RuntimeError("outbox unavailable")

    monkeypatch.setattr(live.store, "notifier", lambda *_args, **_kwargs: OutboxDown())
    response = browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    assert response.status_code == 409 and "outbox unavailable" in response.text
    run = live.store.execution().store.find_by_plan(plan["plan_id"])
    assert run.status is ExecutionStatus.FAILED
    assert run.failure_kind is ExecutionFailureKind.AUTHORIZATION_EXPIRED


def test_a_restart_mid_run_fails_the_live_run_closed_and_still_boots(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = _approved_plan(browser)
    execution = live.store.execution()
    run = execution.store.get_or_create(live.store.load(plan["plan_id"]), "portal", None)
    execution.store.claim(run.run_id)  # the process dies after the claim, before any write
    if live.store.backend.uses_postgres:
        # On Postgres the worker recovers, once the dead owner's lease lapses.
        later = datetime.now(UTC) + timedelta(seconds=EXECUTION_LEASE_S + 1)
        PlanExecutionCoordinator(live.store, now=lambda: later).recover()
    else:
        with TestClient(create_app(live.store), base_url="https://msx.test"):
            pass  # startup recovery runs with nobody signed in
    run = execution.store.get(run.run_id)
    assert run.status is ExecutionStatus.FAILED and run.first_write_at is None
    assert run.failure_kind is ExecutionFailureKind.REFUSED
    assert not any(r.method != "GET" for r in live.graph.requests)


def test_sign_in_lapsing_after_a_write_is_uncertain_not_failed(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = _approved_plan(browser)
    post = live.tenant.post

    def post_then_lapse(*args, **kwargs):
        result = post(*args, **kwargs)
        live.entra.refresh_error = "invalid_grant"  # Entra revokes mid-run
        return result

    live.tenant.post = post_then_lapse
    browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    run = live.store.execution().store.find_by_plan(plan["plan_id"])
    assert run.status is ExecutionStatus.UNCERTAIN
    assert run.first_write_at is not None
    assert run.legal_next_step == "reconcile tenant state against the plan before any retry"


def test_the_mcp_never_approves_tenant_work(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = browser.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1}).json()
    with pytest.raises(PermissionError, match="approve it in the app"):
        PlanLifecycleService(live.store).approve(plan["plan_id"])
    assert live.store.load(plan["plan_id"]).approved_by is None


def test_the_mcp_never_runs_or_schedules_tenant_work(live: Live) -> None:
    grantor = live.browser()
    _sign_in(live, grantor)
    plan = grantor.post("/api/remediation-dispatch/plans", json=SCHEDULE["params"]).json()
    approved = grantor.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "autonomy": "approve_class",
            "granted_scope": DISPATCH_SCOPE,
            "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    )
    assert approved.status_code == 200, approved.text
    with pytest.raises(ExecutionRefused, match="the MCP has no Microsoft sign-in"):
        mcp_execute(live.store, plan["plan_id"])  # a grant never stands in for a sign-in
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))
    request = ScheduleCreate(**SCHEDULE, binding=key, created_by="anyone@example.invalid")
    with pytest.raises(PermissionError, match="create and change schedules in the app"):
        PlanLifecycleService(live.store).manage_schedules(
            ScheduleOperation.CREATE,
            request=request,
            schedule_id=None,
            enabled=False,
            now=datetime.now(UTC),
        )
    assert not any(r.method != "GET" for r in live.graph.requests)


def test_no_grant_approves_a_plan_built_without_a_tenant(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    alex = live.store.m365.connections.get(person_id(ALEX))
    _schedule_grant(live, str(alex.connection_id))
    client = _offline_tenant(live)
    plan = remediation_dispatch.build_plan(**SCHEDULE["params"], now=datetime.now(UTC))
    remediation_dispatch.run_dry_run(client, plan)
    live.store.save(plan)
    assert plan.tenant_id is None
    with pytest.raises(PermissionError, match="built without a tenant"):
        PlanLifecycleService(live.store).approve(plan.plan_id)


def test_a_plan_built_without_a_tenant_never_runs(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    # A plan saved without the tenant it was built in.
    client = _offline_tenant(live)
    plan = vra_expedite.build_plan(client, CVE, days_until_forced_reboot=1)
    vra_expedite.run_dry_run(client, plan)
    plan.approve(ALEX)
    live.store.save(plan)
    assert plan.tenant_id is None
    refused = browser.post(f"/api/plans/{plan.plan_id}/execute", json={})
    assert refused.status_code == 409 and "built without a tenant" in refused.text


def test_a_live_plan_never_runs_without_its_tenant_connection(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = _approved_plan(browser)
    with pytest.raises(ExecutionRefused, match=f"tenant {TENANT}"):
        live.store.execution().execute(plan["plan_id"], source="cli")  # no acting connection


# -- standing grants run as the grantor -----------------------------------------------


def test_standing_grants_record_and_run_as_the_grantors_connection(live: Live) -> None:
    grantor = live.browser()
    _sign_in(live, grantor)
    plan = grantor.post("/api/remediation-dispatch/plans", json=SCHEDULE["params"]).json()
    approved = grantor.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "autonomy": "approve_class",
            "granted_scope": DISPATCH_SCOPE,
            "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    )
    assert approved.status_code == 200, approved.text
    grant = live.store.approvals().find(approved.json()["approval_basis"]["class_key"])
    alex = live.store.m365.connections.get(person_id(ALEX))
    assert grant.m365_connection_id == str(alex.connection_id)

    # Someone else's session runs it: it still acts as the grantor.
    other = live.browser("dana@ops.example")
    live.entra.account = EntraAccount(upn="user2@contoso.example", roles=["MSX.Admin"])
    _sign_in(live, other)
    run = other.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    assert run.status_code == 200, run.text
    assert live.store.load(plan["plan_id"]).executed_as.upn == "admin@contoso.example"


def test_grantor_without_a_connection_fails_closed_and_is_never_replaced(live: Live) -> None:
    grantor = live.browser()
    _sign_in(live, grantor)
    plan = grantor.post("/api/remediation-dispatch/plans", json=SCHEDULE["params"]).json()
    approved = grantor.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "autonomy": "approve_class",
            "granted_scope": DISPATCH_SCOPE,
            "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    ).json()
    alex = live.store.m365.connections.get(person_id(ALEX))
    alex.revoked_at = datetime.now(UTC)
    live.store.backend.connections.put(str(alex.person_id), alex.model_dump(mode="json"))

    other = live.browser("dana@ops.example")
    live.entra.account = EntraAccount(upn="user2@contoso.example", roles=["MSX.Admin"])
    _sign_in(live, other)
    other.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    run = live.store.execution().store.find_by_plan(plan["plan_id"])
    assert run.failure_kind is ExecutionFailureKind.AUTHORIZATION_EXPIRED
    assert run.legal_next_step == (
        "the grantor signs in to Microsoft again (the app prompts on their next visit)"
    )
    assert run.first_write_at is None and approved["approval_basis"]["kind"] == "grant"


DEVICE_ID = "705c034c-034c-705c-4c03-5c704c035c70"
SCHEDULE = {
    "scenario_id": "remediation-dispatch",
    "params": {
        "symptom": "Win32 app install is stuck in Company Portal",
        "pack_id": "win32-grs-reset",
        "device_id": DEVICE_ID,
        # A live tenant's GRS reset names its Win32 app; it has no placeholder app.
        "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        "preconditions": {
            "windows_enterprise_or_education_e3": True,
            "intune_management_extension": True,
            "device_online": True,
        },
    },
    "cadence": "45 6 * * *",
    "timezone": "UTC",
    "notify": "per_event",
    "run_now": True,
}


def _notify_by_webhook(store) -> None:
    store.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )


# A standing grant needs a plan that can take one: vulnerability plans are approve-each.
DISPATCH_SCOPE = {"max_targets_per_run": 1, "max_targets_per_day": 5}


def _schedule_grant(live: Live, connection_id: str | None) -> str:
    template = remediation_dispatch.build_plan(**SCHEDULE["params"], now=datetime.now(UTC))
    key = class_key(template)
    live.store.approvals().grant(
        key,
        ALEX,
        now=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
        m365_connection_id=connection_id,
    )
    return key


def test_a_scheduled_run_acts_as_its_grantor(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    assert created.status_code == 200, created.text
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "verified", run
    plan = live.store.load(run["plan_id"])
    assert plan.tenant_id == TENANT and plan.executed_as.upn == "admin@contoso.example"
    # The grant's approval records the grantor's Entra account as confirmed then (D6).
    assert plan.approval_basis.kind == "grant"
    assert plan.approved_as == plan.executed_as
    assert plan.approved_as.connection_id == str(alex.connection_id)
    assert any(r.method == "POST" for r in live.graph.requests)


@pytest.mark.parametrize("grantor", ["revoked", "never-recorded"])
def test_a_scheduled_run_without_its_grantor_fails_closed(live: Live, grantor) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    _notify_by_webhook(live.store)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id) if grantor == "revoked" else None)
    if grantor == "revoked":
        alex.revoked_at = datetime.now(UTC)
        live.store.backend.connections.put(str(alex.person_id), alex.model_dump(mode="json"))
        dana = live.browser("dana@ops.example")
        live.entra.account = EntraAccount(upn="user2@contoso.example", roles=["MSX.Admin"])
        _sign_in(live, dana)
        browser = dana  # someone else, signed in, creates the schedule
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    assert created.status_code == 200, created.text
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "failed"
    assert run["note"].startswith("authorization_expired: the grantor signs in")
    assert not any(r.method != "GET" for r in live.graph.requests)
    outbox = [entry.event for entry in live.store.notifier().outbox()]
    assert any(f"Scheduled run {run['id']} did not run" in event for event in outbox)


def test_a_standing_grant_stops_when_its_grantor_is_no_longer_an_approver(live: Live) -> None:
    grantor = live.browser()
    _sign_in(live, grantor)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))
    dana = live.browser("dana@ops.example")
    live.entra.account = EntraAccount(upn="user2@contoso.example", roles=["MSX.Operator"])
    _sign_in(live, dana)
    live.entra.refresh_roles = []  # an Entra admin removed MSX.Approver from Alex
    _age_roles(live)
    created = dana.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    assert created.status_code == 200, created.text
    [run] = dana.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "proposed", run  # parked for a person, dry run kept
    assert "no longer holds an approver app role" in run["note"]
    [execution] = live.store.execution().store.list()
    assert execution.failure_kind is ExecutionFailureKind.REFUSED
    # Refused before anything happened in the grantor's name.
    assert live.store.load(run["plan_id"]).status.value == "dry_run"
    assert not execution.capacity_reserved
    assert not any(r.method != "GET" for r in live.graph.requests)


def test_a_lapsed_grantor_fails_a_scheduled_run_with_the_sign_in_step(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    _notify_by_webhook(live.store)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))
    live.entra.refresh_error = "invalid_grant"  # found by the dry run's first read
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    assert created.status_code == 200, created.text
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "failed"
    assert run["note"].startswith("authorization_expired: the grantor signs in")
    outbox = [entry.event for entry in live.store.notifier().outbox()]
    assert any(f"Scheduled run {run['id']} did not run" in event for event in outbox)
    assert not any(r.method != "GET" for r in live.graph.requests)


def test_a_store_error_fails_the_scheduled_run_not_the_scheduler(live: Live, monkeypatch) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))

    def unavailable(_self, _run):
        raise RuntimeError("connection store unavailable")

    monkeypatch.setattr(ScheduleService, "_scheduled_connection", unavailable)
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    assert created.status_code == 200, created.text
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "failed" and "connection store unavailable" in run["note"]


@pytest.mark.no_tenant
def test_a_process_without_live_wiring_never_runs_tenant_grant_work(live: Live) -> None:
    grantor = live.browser()
    _sign_in(live, grantor)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))
    # The same database seen by a process that skipped install_m365 (a worker).
    bare = PortalStore(data_dir=live.store.data_dir, backend=live.store.backend)
    assert bare.m365 is None
    request = ScheduleCreate(**SCHEDULE, binding=key, created_by=ALEX)
    bare.schedules().add(request, now=datetime.now(UTC))
    [run] = ScheduleService(bare).tick()
    assert run.status.value in {"proposed", "failed"}, run.note  # never executed
    with pytest.raises(TenantUnavailable):
        bare.client()  # no tenant to run on
    assert not any(r.method != "GET" for r in live.graph.requests)


def test_every_process_gets_the_same_live_wiring(live_env, tmp_path) -> None:
    worker = PortalStore(data_dir=tmp_path / "worker")
    runtime = install_m365(worker)
    assert runtime is not None and worker.m365 is runtime
    assert runtime.settings.tenant_id == TENANT and install_m365(worker) is runtime
    runtime.close()  # a per-tick worker releases its HTTP pool with its store


def test_each_worker_tick_gets_the_live_wiring_and_releases_it(
    live_env, tmp_path, monkeypatch
) -> None:
    seen, closed = [], []

    def tick(store, _worker, _stop):
        seen.append(store.m365)
        return 0.1

    monkeypatch.setattr(worker_loop, "tick", tick)
    monkeypatch.setattr(M365Runtime, "close", lambda runtime: closed.append(runtime))
    worker_loop.run(once=True, store_factory=lambda: PortalStore(data_dir=tmp_path / "w"))
    [runtime] = seen
    assert runtime is not None and runtime.settings.tenant_id == TENANT
    assert closed == [runtime]


def test_a_busy_database_during_the_grantor_check_retries_the_scheduled_run(
    live: Live, monkeypatch
) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))
    real = ScheduleService._scheduled_connection
    calls = []

    def busy_once(service, run):
        calls.append(run.id)
        if len(calls) == 1:
            raise PoolTimeout("all connections are in use")
        return real(service, run)

    monkeypatch.setattr(ScheduleService, "_scheduled_connection", busy_once)
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] != "failed", run  # released for the next tick
    ScheduleService(live.store).tick()
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "verified", run


def test_entra_not_answering_mid_execute_requeues_the_run(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = _approved_plan(browser)
    live.entra.refresh_error = "temporarily_unavailable"
    busy = browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    # Entra gives no figure for when it answers again, so msx claims none.
    assert busy.status_code == 503 and "Retry-After" not in busy.headers
    run = live.store.execution().store.find_by_plan(plan["plan_id"])
    assert run.status is ExecutionStatus.QUEUED and run.first_write_at is None
    live.entra.refresh_error = None
    done = browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "executed"


def test_entra_not_answering_retries_the_scheduled_run(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    alex = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(alex.connection_id))
    live.entra.refresh_error = "temporarily_unavailable"  # retryable, not a lapse
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] != "failed", run
    assert not any(r.method != "GET" for r in live.graph.requests)
    live.entra.refresh_error = None
    ScheduleService(live.store).tick()
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "verified", run


def test_a_busy_database_during_the_identity_check_is_retryable(live: Live, monkeypatch) -> None:
    browser = live.browser()
    _sign_in(live, browser)

    def busy(_actor):
        raise PoolTimeout("all connections are in use")

    monkeypatch.setattr(live.store.m365, "connection_for", busy)
    response = browser.get("/api/me")
    assert response.status_code == 503 and response.headers["Retry-After"] == BUSY_RETRY_AFTER


# -- an API the tenant hasn't granted (HOST-24, HOST-25) ------------------------------

# Entra's refusals when the tenant hasn't consented to an API (AADSTS65001) or doesn't
# have it at all (AADSTS500011, e.g. Defender for Endpoint not set up yet). Learn doesn't
# pair the AADSTS codes with an ``error``, so each one a refresh could carry is covered.
NOT_GRANTED = [
    pytest.param("invalid_grant", 65001, id="65001-invalid_grant"),
    pytest.param("consent_required", 65001, id="65001-consent_required"),
    pytest.param("invalid_resource", 500011, id="500011-invalid_resource"),
]


def _tokens(live: Live, connection) -> DelegatedTokens:
    runtime = live.store.m365
    return DelegatedTokens(
        connection, runtime.connections, runtime.settings, live.entra.factory, FakeCache
    )


def _assert_kept(live: Live, before) -> None:
    after = live.store.m365.connections.get(person_id(ALEX))
    assert not after.lapsed and after.roles == before.roles
    assert after.roles_checked_at == before.roles_checked_at


@pytest.mark.parametrize(("error", "code"), NOT_GRANTED)
def test_host24_defender_without_a_grant_is_not_a_lapsed_sign_in(live: Live, error, code) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    before = live.store.m365.connections.get(person_id(ALEX))
    live.entra.refresh_errors[DEFENDER_AUDIENCE] = entra_refusal(error, code)

    with pytest.raises(ApiNotGranted) as refused:
        _tokens(live, before)(DEFENDER_AUDIENCE)
    assert refused.value.audience == DEFENDER_AUDIENCE and refused.value.code == f"AADSTS{code}"
    # Handlers that show only str(exc) still name the admin's fix.
    assert refused.value.next_step in str(refused.value)
    setup = "sets up Microsoft Defender for Endpoint in the tenant, then " if code == 500011 else ""
    assert refused.value.next_step == (
        f"a tenant admin {setup}adds the Microsoft Defender for Endpoint delegated permissions "
        "to msx's app registration and grants admin consent"
    )
    _assert_kept(live, before)

    # Building a CVE plan reads Defender: refused with the admin's fix, not "sign in again".
    plan = browser.post("/api/plans", json={"cve_id": CVE, "days_until_forced_reboot": 1})
    assert plan.status_code == 409, plan.text
    detail = plan.json()["detail"]
    assert f"AADSTS{code}" in detail and refused.value.next_step in detail
    assert "sign in" not in detail.lower()
    _assert_kept(live, before)
    me = browser.get("/api/me").json()
    assert me["mode"] == "live" and me["role"] == "admin" and me["live_blockers"] == []
    page = browser.get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code != 303  # no loop back to a Microsoft sign-in that can't help
    # Graph is granted, so everything that needs only Graph keeps working.
    diagnosis = browser.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert diagnosis.status_code == 200, diagnosis.text
    assert not any(r.method != "GET" for r in live.graph.requests)


@pytest.mark.parametrize(("error", "code"), NOT_GRANTED)
def test_host25_a_run_needing_an_ungranted_api_fails_closed_and_is_not_requeued(
    live: Live, error, code
) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    _notify_by_webhook(live.store)
    plan = _approved_plan(browser)
    before = live.store.m365.connections.get(person_id(ALEX))
    # No run step calls Defender yet (the CVE plan reads it when it's built), so the run
    # meets the refusal on Graph: tokens and runs treat every API the same way.
    live.entra.refresh_errors[GRAPH_AUDIENCE] = entra_refusal(error, code)

    executed = browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    assert executed.status_code == 409, executed.text
    run = live.store.execution().store.find_by_plan(plan["plan_id"])
    assert run.status is ExecutionStatus.FAILED and run.first_write_at is None
    assert run.failure_kind is ExecutionFailureKind.REFUSED
    assert run.legal_next_step == (
        "a tenant admin adds the Microsoft Graph delegated permissions to msx's app "
        "registration and grants admin consent, then create a new plan"
    )
    assert f"AADSTS{code}" in executed.json()["detail"]
    assert run.legal_next_step in executed.json()["detail"]
    _assert_kept(live, before)
    assert not any(r.method != "GET" for r in live.graph.requests)
    outbox = [entry.event for entry in live.store.notifier().outbox()]
    assert any(
        f"Plan {plan['plan_id']} did not run" in e and run.legal_next_step in e for e in outbox
    )

    refreshes = len(live.entra.refreshes)
    assert run.run_id not in {r.run_id for r in PlanExecutionCoordinator(live.store).recover()}
    again = browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    assert again.status_code == 409
    assert len(live.entra.refreshes) == refreshes  # never asked Entra again
    assert live.store.execution().store.get(run.run_id).status is ExecutionStatus.FAILED


@pytest.mark.parametrize(("error", "code"), NOT_GRANTED)
def test_host25_a_scheduled_run_needing_an_ungranted_api_fails_closed_and_is_not_retried(
    live: Live, error, code
) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    _notify_by_webhook(live.store)
    before = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(before.connection_id))
    live.entra.refresh_errors[GRAPH_AUDIENCE] = entra_refusal(error, code)  # the dry run's read
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    assert created.status_code == 200, created.text
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert run["status"] == "failed", run
    assert run["note"].startswith("api_not_granted: Microsoft Graph ")
    assert f"AADSTS{code}" in run["note"] and "grants admin consent" in run["note"]
    _assert_kept(live, before)
    outbox = [entry.event for entry in live.store.notifier().outbox()]
    assert any(f"Scheduled run {run['id']} did not run: api_not_granted" in e for e in outbox)

    refreshes = len(live.entra.refreshes)
    ScheduleService(live.store).tick()  # the next tick doesn't pick it up again
    assert len(live.entra.refreshes) == refreshes
    [again] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    assert again["status"] == "failed" and again["note"] == run["note"]
    assert not any(r.method != "GET" for r in live.graph.requests)


def test_host25_consent_withdrawn_after_a_write_is_uncertain_not_failed(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    plan = _approved_plan(browser)
    before = live.store.m365.connections.get(person_id(ALEX))
    post = live.tenant.post

    def post_then_withdraw(*args, **kwargs):
        result = post(*args, **kwargs)
        live.entra.refresh_errors[GRAPH_AUDIENCE] = entra_refusal("invalid_grant", 65001)
        return result

    live.tenant.post = post_then_withdraw
    browser.post(f"/api/plans/{plan['plan_id']}/execute", json={})
    run = live.store.execution().store.find_by_plan(plan["plan_id"])
    assert run.status is ExecutionStatus.UNCERTAIN and run.first_write_at is not None
    assert run.legal_next_step == "reconcile tenant state against the plan before any retry"
    _assert_kept(live, before)


def test_host25_consent_withdrawn_before_a_scheduled_write_fails_the_run_closed(
    live: Live, monkeypatch
) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    before = live.store.m365.connections.get(person_id(ALEX))
    key = _schedule_grant(live, str(before.connection_id))
    covering = ScheduleService._covering_grant

    def then_withdraw(service, *args, **kwargs):
        grant = covering(service, *args, **kwargs)  # the dry run read Graph as the grantor
        live.entra.refresh_errors[GRAPH_AUDIENCE] = entra_refusal("invalid_grant", 65001)
        return grant

    monkeypatch.setattr(ScheduleService, "_covering_grant", then_withdraw)
    created = browser.post("/api/schedules", json=SCHEDULE | {"binding": key})
    live.settle()
    assert created.status_code == 200, created.text
    [run] = browser.get(f"/api/schedules/{created.json()['id']}/runs").json()
    # Refused during execution, before writes: parked for review like any such refusal.
    assert run["status"] == "proposed", run
    assert "was refused before writes: Microsoft Graph has no admin consent" in run["note"]
    [execution] = live.store.execution().store.list()
    assert execution.failure_kind is ExecutionFailureKind.REFUSED
    assert execution.first_write_at is None and execution.legal_next_step in run["note"]
    _assert_kept(live, before)
    assert not any(r.method != "GET" for r in live.graph.requests)


def test_host25_persisted_failure_kinds_are_ones_every_deployed_reader_knows() -> None:
    # Every running version (web, worker, a rollback target) validates the whole
    # ledger with extra="forbid" and this enum: one unknown value makes the ledger
    # unreadable to it. Add a kind only after every deployed reader accepts it.
    assert {kind.value for kind in ExecutionFailureKind} == {
        "refused",
        "execution_error",
        "uncertain_write",
        "verification_failed",
        "authorization_expired",
    }


def test_host24_an_expired_grant_with_any_other_code_still_lapses(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    live.entra.refresh_errors[GRAPH_AUDIENCE] = entra_refusal("invalid_grant", 700082)
    read = browser.post("/api/diagnose", json={"upn": "user1@contoso.example"})
    assert read.status_code == 409 and "sign in again" in read.json()["detail"]
    _sign_in(live, browser)  # signed in again: live, until the next refusal
    connection = live.store.m365.connections.get(person_id(ALEX))
    live.entra.refresh_errors[GRAPH_AUDIENCE] = entra_refusal("invalid_grant", 700082)
    with pytest.raises(AuthorizationExpired) as lapsed:
        _tokens(live, connection)(GRAPH_AUDIENCE)
    assert lapsed.value.code == "invalid_grant"
    assert live.store.m365.connections.get(person_id(ALEX)).lapsed
    assert browser.get("/api/me").json()["live_blockers"] == ["your Microsoft sign-in has lapsed"]
    page = browser.get("/", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 303 and page.headers["location"].startswith("/auth/m365/start")


def test_the_laptop_scheduler_outlives_a_failed_tick() -> None:
    class Down:
        def tick(self):
            raise RuntimeError("store unavailable")

        def stopping_with(self, _should_stop):
            return self

    ScheduleTimer(Down(), interval_seconds=60)._tick()  # logged, not raised


def test_connections_list_never_carries_a_cache(live: Live) -> None:
    browser = live.browser()
    _sign_in(live, browser)
    listing = browser.get("/api/m365/connections").json()
    assert listing["tenant_id"] == TENANT
    [entry] = listing["connections"]
    assert entry["person_email"] == ALEX and "cache" not in entry


def test_file_backend_keeps_connections_beside_the_other_state(tmp_path) -> None:
    backend = FileBackend(tmp_path, tmp_path / "tenant_state.json")
    store = ConnectionStore(backend.connections, backend.locks, bytes(range(32)))
    connection = _connection(store)
    assert (tmp_path / "m365_connections.json").exists()
    assert store.by_id(connection.connection_id) == connection
    backend.connections.put(str(person_id("masked@x.example")), {})  # a masked row
    assert store.get(person_id("masked@x.example")) is None


# -- Entra's own calls end with the caller's deadline --------------------------


def _msal_timeouts(monkeypatch) -> list[float]:
    import msal

    seen: list[float] = []

    class Recorder:
        def __init__(self, *args, **kwargs):
            seen.append(kwargs["timeout"])

    monkeypatch.setattr(msal, "ConfidentialClientApplication", Recorder)
    return seen


def test_entra_calls_get_the_time_left_before_the_callers_deadline(monkeypatch) -> None:
    from msx_agent.graph.live import EDGE_REQUEST_TIMEOUT_S, deadline
    from msx_agent.m365.entra import msal_app

    seen = _msal_timeouts(monkeypatch)
    settings = entra_settings(LIVE_ENV)

    with deadline(20, "the test's own limit"):
        msal_app(settings, object())
    msal_app(settings, object())  # no caller deadline: the proxy's limit

    assert 19 < seen[0] <= 20
    assert seen[1] == EDGE_REQUEST_TIMEOUT_S


def test_entra_isnt_asked_once_the_deadline_has_passed(monkeypatch) -> None:
    from msx_agent.graph.live import GraphDeadlineExceeded, deadline
    from msx_agent.m365.entra import msal_app

    seen = _msal_timeouts(monkeypatch)

    with deadline(0, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        msal_app(entra_settings(LIVE_ENV), object())

    assert seen == []
    assert "no time left to ask Entra" in str(excinfo.value)
