"""Hosted races, promoted-column invariants and ID-only replay lifecycles."""

import json
import tomllib
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
from fake_entra import FakeCache
from fastapi.testclient import TestClient
from live_harness import ADMIN, HOST, LIVE_ENV, make_live

from msx_agent.m365.context import acting_connection
from msx_agent.m365.mode import readiness
from msx_agent.m365.runtime import M365Runtime
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.plan.execution import (
    EXECUTION_LEASE_S,
    ExecutionFailureKind,
    ExecutionStatus,
    PlanExecutionCoordinator,
)
from msx_agent.plan.policy import AutonomyLevel, GrantScope, NotifyWindow, class_key
from msx_agent.playbooks import remediation_dispatch
from msx_agent.schedule import (
    NotifyMode,
    ScheduleCreate,
    ScheduleRunStatus,
    ScheduleService,
    ScheduleStore,
)
from msx_agent.store import TenantStore
from msx_agent.workflow import emit, workflow_events

CHECKS = tomllib.loads((Path(__file__).parents[1] / "release-checks.toml").read_text())
NOW = datetime(2026, 8, 5, 2, 0, tzinfo=UTC)
# A managed device and the Win32 app (its Intune id) in the fake tenant.
PARAMS = {
    "symptom": "Win32 app install is stuck",
    "pack_id": "win32-grs-reset",
    "device_id": "705c034c-034c-705c-4c03-5c704c035c70",
    "app_id": "4b3f1d2e-8a6c-4f1b-9e2d-7c5a3b1e0f01",
    "preconditions": {
        "windows_enterprise_or_education_e3": True,
        "intune_management_extension": True,
        "device_online": True,
    },
}


def _plan(store: TenantStore, *, human: bool = False):
    plan = remediation_dispatch.build_plan(**PARAMS, now=NOW)
    remediation_dispatch.run_dry_run(store.client(), plan)
    if human:
        plan.approve("alex")
    store.save(plan)
    return plan


def _grant(store: TenantStore, level: AutonomyLevel) -> str:
    if level is AutonomyLevel.NOTIFY_WINDOW:  # its promise needs a channel that delivers
        store.notifier().save_config(
            NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/x")
        )
    key = class_key(remediation_dispatch.build_plan(**PARAMS, now=NOW))
    store.approvals().grant(
        key,
        by=ADMIN,  # the grantor, signed in to the tenant; the grant runs as them
        now=NOW,
        expires_at=NOW + timedelta(days=30),
        autonomy=level,
        m365_connection_id=str(acting_connection.get().connection_id),
        granted_scope=GrantScope(scope_tag="0", max_targets_per_run=1, max_targets_per_day=5),
        notify_window=NotifyWindow(minutes=15)
        if level is AutonomyLevel.NOTIFY_WINDOW
        else None,  # the test's chosen cancel window
    )
    return key


def _add_due(store: ScheduleStore, *, binding: str | None) -> str:
    return store.add(
        ScheduleCreate(
            scenario_id="remediation-dispatch",
            params=PARAMS,
            cadence="0 2 * * *",
            timezone="UTC",
            binding=binding,
            notify=NotifyMode.PER_EVENT,
            created_by=ADMIN,
            run_now=True,
        ),
        now=NOW,
    ).id


@pytest.fixture
def tenant_store(live):
    """The deployment's store, acting as a person signed in to the fake tenant."""
    with live.acting():
        yield live.store


def events(capsys):
    return [
        json.loads(line)
        for line in capsys.readouterr().out.splitlines()
        if line.startswith('{"msx":')
    ]


def assert_invariants(store):
    if store.backend.uses_postgres:
        with psycopg.connect(store.backend.url) as conn:
            for check in CHECKS["invariant"]:
                assert conn.execute(check["sql"]).fetchall() == [], check["name"]


def test_twenty_execute_clicks_preserve_one_approved_lifecycle(live, capsys):
    store = live.store
    unsigned = TestClient(live.app, base_url=f"https://{HOST}")
    assert unsigned.post("/api/plans/unknown/execute", json={}).status_code == 401
    portal = live.signed_in("person@checks.invalid")
    plan = portal.post(
        "/api/plans",
        json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1, "judgment": "rules"},
    ).json()
    route = f"/api/plans/{plan['plan_id']}"
    approval = portal.post(route + "/approve", json={"autonomy": "approve_each", "by": "forged"})
    assert approval.status_code == 200 and approval.json()["approved_by"] == "person@checks.invalid"
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda _: portal.post(route + "/execute", json={}), range(20)))
    assert all(r.status_code in {200, 409} for r in results)
    assert portal.post(route + "/verify", json={}).json()["status"] == "verified"
    assert len(store.execution().store.list()) == 1
    assert_invariants(store)
    recorded = events(capsys)
    names = [item["name"] for item in recorded]
    for name in (
        "plan.proposed",
        "plan.dry_run",
        "plan.approved",
        "run.claimed",
        "plan.executed",
        "plan.verified",
    ):
        assert names.count(name) == 1, names
    assert "run.write_dispatched" in names and "run.checkpointed" in names
    for item in recorded:
        assert item["entity"] == f"plan:{plan['plan_id']}"
        assert item["attrs"] == {} and "@" not in json.dumps(item)
        assert any(ref.startswith("run:") for ref in item["related"])
    emit("plan.proposed", "outside-service")
    assert capsys.readouterr().out == ""


def test_twenty_run_now_schedules_cannot_exceed_five_daily_targets(live, capsys):
    store = live.store
    portal = live.signed_in()
    plan = portal.post(
        "/api/remediation-dispatch/plans", json={**PARAMS, "judgment": "rules"}
    ).json()
    approval = portal.post(
        f"/api/plans/{plan['plan_id']}/approve",
        json={
            "autonomy": "approve_class",
            "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
            "granted_scope": {"scope_tag": "0", "max_targets_per_run": 1, "max_targets_per_day": 5},
        },
    )
    assert approval.status_code == 200
    payload = {
        "params": PARAMS,
        "binding": approval.json()["approval_basis"]["class_key"],
        "cadence": "0 0 1 1 *",
        "timezone": "UTC",
        "run_now": True,
    }
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda _: portal.post("/api/schedules", json=payload), range(20)))
    assert sum(r.status_code == 200 for r in results) == 5
    assert sum(r.status_code == 409 for r in results) == 15
    live.settle()
    assert all(
        store.schedules().get(r.json()["id"]).last_outcome.value == "verified"
        for r in results
        if r.status_code == 200
    )
    runs = store.execution().store.list()
    assert sum(r.reserved_targets for r in runs if r.capacity_reserved) == 5
    assert sum(r.status is ExecutionStatus.VERIFIED for r in runs) == 5, [
        (r.status.value, r.error) for r in runs if r.capacity_reserved
    ]
    assert len(store.schedules().list()) == 5
    assert len(store.schedules().list_runs()) == 5
    assert_invariants(store)
    recorded = events(capsys)
    assert sum(item["name"] == "schedule.fired" for item in recorded) == 5
    assert any(any(ref.startswith("grant:") for ref in item["related"]) for item in recorded)
    assert all("@" not in json.dumps(item) and item["attrs"] == {} for item in recorded)


def test_notify_window_events_link_firing_waiting_and_cancellation(tenant_store, capsys):
    store = tenant_store
    key = _grant(store, AutonomyLevel.NOTIFY_WINDOW)
    schedule = _add_due(store.schedules(), binding=key)
    service = ScheduleService(store, now=lambda: NOW)
    with workflow_events():
        service.tick(now=NOW)
        run = store.schedules().list_runs()[0]
        assert service.cancel_pending(
            schedule, run.id, by="person@checks.invalid", now=NOW + timedelta(minutes=1)
        )
        assert not service.cancel_pending(
            schedule, run.id, by="person@checks.invalid", now=NOW + timedelta(minutes=2)
        )
    recorded = events(capsys)
    for name in ("schedule.fired", "schedule.waiting", "schedule.canceled"):
        assert sum(item["name"] == name for item in recorded) == 1
    assert len({item["entity"] for item in recorded}) == 1
    assert all("@" not in json.dumps(item) for item in recorded)


def test_explicit_run_now_does_not_fire_an_unrelated_due_schedule(live, tenant_store):
    store = tenant_store
    key = _grant(store, AutonomyLevel.APPROVE_CLASS)
    unrelated = _add_due(store.schedules(), binding=key)
    portal = live.signed_in()
    response = portal.post(
        "/api/schedules",
        json={
            "params": PARAMS,
            "binding": key,
            "cadence": "0 0 1 1 *",
            "timezone": "UTC",
            "run_now": True,
        },
    )
    assert response.status_code == 200
    live.settle()
    assert store.schedules().list_runs(unrelated) == []
    own = store.schedules().list_runs(response.json()["id"])
    assert len(own) == 1


def test_recovery_events_show_uncertainty_without_a_second_dispatch(tenant_store, capsys):
    store = tenant_store
    plan = _plan(store, human=True)
    clock = [NOW]
    coordinator = PlanExecutionCoordinator(store, now=lambda: clock[0])
    run = coordinator.submit(plan.plan_id, "portal")
    _, token = coordinator.store.claim(run.run_id)
    coordinator.store.mark_first_write(
        run.run_id, token, 0, plan, tenant_timezone="UTC", observed_scope_tags=set()
    )
    clock[0] += timedelta(seconds=EXECUTION_LEASE_S + 1)
    with workflow_events():
        coordinator.recover()
        coordinator.recover()
    recorded = events(capsys)
    assert [item["name"] for item in recorded] == ["run.uncertain", "run.recovered"]
    assert all(item["status"] == "failed" for item in recorded)


@pytest.mark.parametrize("action", ["reject", "fail_verification"])
def test_portal_terminal_plan_events_report_rejection_and_failed_verification(live, capsys, action):
    store = live.store
    portal = live.signed_in("person@checks.invalid")
    plan = portal.post(
        "/api/plans", json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1}
    ).json()
    route = f"/api/plans/{plan['plan_id']}"
    if action == "fail_verification":
        assert portal.post(route + "/approve", json={}).status_code == 200
        assert portal.post(route + "/execute", json={}).status_code == 200
        # The tenant drifts: someone removes the expedite profile's audience.
        live.tenant._state["assignments"].clear()
        live.tenant._save_state()
    capsys.readouterr()
    response = portal.post(
        route + ("/reject" if action == "reject" else "/verify"),
        json={"reason": "private reason: person@checks.invalid"} if action == "reject" else {},
    )
    status = "rejected" if action == "reject" else "failed"
    assert response.status_code == 200 and response.json()["status"] == status
    with workflow_events():
        store.save(store.load(plan["plan_id"]))  # unchanged persistence is not another event
    recorded = events(capsys)
    assert sum(item["name"] == f"plan.{status}" for item in recorded) == 1
    if action == "fail_verification":
        assert sum(item["name"] == "run.failed" for item in recorded) == 1
    assert all(item["entity"] == f"plan:{plan['plan_id']}" for item in recorded)
    assert all(item["status"] == ("failed" if status == "failed" else "ok") for item in recorded)
    assert all(item["attrs"] == {} and "@" not in json.dumps(item) for item in recorded)


@pytest.mark.parametrize("kind", list(ExecutionFailureKind))
def test_every_execution_failure_emits_one_failed_id_only_event(tenant_store, capsys, kind):
    store = tenant_store
    plan = _plan(store, human=True)
    ledger = PlanExecutionCoordinator(store, now=lambda: NOW).store
    run = ledger.get_or_create(plan, "portal", None)
    ledger.claim(run.run_id)
    with workflow_events():
        ledger.mark_failed(run.run_id, kind, "private error person@checks.invalid", "private next")
        ledger.mark_failed(run.run_id, kind, "same failure again", "private next")
    [recorded] = events(capsys)
    name = "run.uncertain" if kind is ExecutionFailureKind.UNCERTAIN_WRITE else "run.failed"
    assert recorded == {
        "msx": "event",
        "name": name,
        "entity": f"plan:{plan.plan_id}",
        "related": [f"run:{run.run_id}"],
        "status": "failed",
        "attrs": {},
    }


@pytest.mark.parametrize("outcome", ["parked", "failed", "verified", "skipped"])
def test_scheduled_terminal_outcomes_emit_once_after_persistence(
    tenant_store, monkeypatch, capsys, outcome
):
    store = tenant_store
    key = _grant(store, AutonomyLevel.APPROVE_CLASS) if outcome == "verified" else None
    schedule_id = _add_due(store.schedules(), binding=key)
    service = ScheduleService(store, now=lambda: NOW)
    if outcome == "failed":

        def fail(*_args):
            raise RuntimeError("private failure person@checks.invalid")

        monkeypatch.setattr(service, "_load_or_create_plan", fail)
    # A run is skipped once the next one is due too: here, tomorrow's.
    now = NOW + timedelta(days=1, minutes=1) if outcome == "skipped" else NOW
    with workflow_events():
        service.tick(now=now)
        [run] = [r for r in store.schedules().list_runs(schedule_id) if r.scheduled_for == NOW]
        store.schedules().update_run(run, now=now)
    expected = ScheduleRunStatus.PROPOSED if outcome == "parked" else ScheduleRunStatus(outcome)
    assert store.schedules().get_run(run.id).status is expected
    recorded = [item for item in events(capsys) if item["name"] == f"schedule.{outcome}"]
    assert len(recorded) == 1
    assert recorded[0]["status"] == ("failed" if outcome == "failed" else "ok")
    assert all(item["attrs"] == {} and "@" not in json.dumps(item) for item in recorded)


@pytest.mark.parametrize("status", ["failed", "rejected", "verified"])
def test_manual_reconciliation_reports_each_scheduled_terminal_outcome_once(
    tenant_store, capsys, status
):
    store = tenant_store
    schedule_id = _add_due(store.schedules(), binding=None)
    ScheduleService(store, now=lambda: NOW).tick(now=NOW)
    [run] = store.schedules().list_runs(schedule_id)
    capsys.readouterr()
    with workflow_events():
        store.schedules().reconcile_plan(run.plan_id, status, now=NOW)
        store.schedules().reconcile_plan(run.plan_id, status, now=NOW)
    [recorded] = events(capsys)
    outcome = "canceled" if status == "rejected" else status
    assert recorded["name"] == f"schedule.{outcome}"
    assert recorded["status"] == ("failed" if status == "failed" else "ok")
    assert recorded["entity"] == f"plan:{run.plan_id}"
    assert recorded["attrs"] == {} and "@" not in json.dumps(recorded)


def test_invariants_detect_corruption_using_only_promoted_columns(
    pg_backend_factory, live_env, tmp_path
):
    live = make_live(tmp_path)
    store = TenantStore(data_dir=tmp_path / "pg", backend=pg_backend_factory("invariants"))
    store.m365 = M365Runtime(
        readiness(LIVE_ENV),
        store.backend,
        app_factory=live.entra.factory,
        cache_factory=FakeCache,
        transport=live.graph.transport(),
    )
    live.store = store
    with live.acting():
        _corrupt_and_detect(store)


def _corrupt_and_detect(store: TenantStore) -> None:
    plan = _plan(store, human=True)
    coordinator = PlanExecutionCoordinator(store)
    run = coordinator.execute(plan.plan_id, source="portal")
    assert run.status is ExecutionStatus.EXECUTED
    checks = CHECKS["invariant"]
    with psycopg.connect(store.backend.url, autocommit=True) as conn:
        approved_at = conn.execute("SELECT approved_at FROM plans").fetchone()[0]
        conn.execute("UPDATE plans SET approved_at=NULL, doc='{}'")
        assert conn.execute(checks[0]["sql"]).fetchall()
        assert conn.execute(checks[1]["sql"]).fetchall()
        conn.execute("UPDATE plans SET approved_at=%s", (approved_at,))
        conn.execute(
            "UPDATE execution_runs SET first_write_at=%s - interval '1 second', doc='{}'",
            (approved_at,),
        )
        assert conn.execute(checks[1]["sql"]).fetchall()
        with pytest.raises(psycopg.errors.UniqueViolation):
            conn.execute(
                "INSERT INTO execution_runs SELECT 'duplicate', plan_id, status, revision, "
                "worker_token, lease_expires_at, first_write_at, completed_at, grant_id, "
                "grant_version, source, '{}' FROM execution_runs"
            )
        assert conn.execute(checks[2]["sql"]).fetchall() == []
    key = _grant(store, AutonomyLevel.APPROVE_CLASS)
    grant = store.approvals().find(key)
    with psycopg.connect(store.backend.url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO grant_reservations VALUES "
            "('execution','over-cap',%s,%s,current_date,6,'{}')",
            (grant.grant_id, grant.version),
        )
        assert conn.execute(checks[3]["sql"]).fetchall()


def test_release_checks_have_tenant_free_smoke_flows_and_all_four_invariants():
    # Checks run on a deployment with no connected tenant, so they never browse tenant data.
    smoke = CHECKS["smoke"]
    assert {flow["name"] for flow in smoke} == {
        "unsigned callers are refused",
        "a signed-in person without a tenant gets a clear refusal",
        # Each page's last run is kept per tenant (msx_agent.last_runs): with no tenant
        # connected there is none to read, so the flow reads back null, never tenant data.
        "every scenario page can read back its last run",
    }
    writes = [step for flow in smoke for step in flow["steps"] if step.startswith("POST ")]
    assert writes
    assert all(step.endswith(("-> 401", "-> 409")) for step in writes), writes

    invariants = CHECKS["invariant"]
    assert {check["name"] for check in invariants} == {
        "every executed plan was approved by a person or a standing grant",
        "approval precedes every first tenant write",
        "a plan has only one canonical execution run",
        "standing grants never exceed their daily cap",
    }
    for check in invariants:
        assert "doc" not in check["sql"].lower()
