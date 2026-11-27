"""Acceptance tests for the shared durable plan execution coordinator."""

from __future__ import annotations

import multiprocessing
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fake_tenant.client import FakeTenantClient
from fastapi.testclient import TestClient
from mcp_bearer import StaticBearerVerifier

from msx_agent.plan.artifact import PlanStatus
from msx_agent.plan.execution import (
    EXECUTION_LEASE_S,
    ExecutionFailureKind,
    ExecutionRefused,
    ExecutionStatus,
    PlanExecutionCoordinator,
)
from msx_agent.plan.policy import (
    AutonomyLevel,
    GrantScope,
    TrustPolicy,
    approve_via_policy,
    class_key,
)
from msx_agent.playbooks import remediation_dispatch
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore
from msx_agent.schedule import ScheduleCreate

# A laptop's MCP answers only loopback Host names (DNS-rebinding protection).
LAPTOP = "http://127.0.0.1:8700"

NOW = datetime(2026, 8, 5, 2, 0, tzinfo=UTC)
DEVICE_ID = "705c034c-034c-705c-4c03-5c704c035c70"
PARAMS = {
    "symptom": "Win32 app install is stuck",
    "pack_id": "win32-grs-reset",
    "device_id": DEVICE_ID,
    "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
    "preconditions": {
        "windows_enterprise_or_education_e3": True,
        "intune_management_extension": True,
        "device_online": True,
    },
}
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Authorization": "Bearer guarded-test-bearer",
}


def _replace_grant_in_process(
    data_dir: str,
    key: str,
    ready: Any,
    attempt: Any,
    finished: Any,
) -> None:
    ready.set()
    if not attempt.wait(timeout=10):
        return
    PortalStore(data_dir=Path(data_dir)).approvals().grant(
        key,
        by="replacement-reviewer",
        now=NOW,
        expires_at=NOW + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(
            scope_tag="0",
            max_targets_per_run=1,
            max_targets_per_day=5,
        ),
    )
    finished.set()


def _plan(portal: PortalStore, *, now: datetime = NOW, human: bool = False):
    plan = remediation_dispatch.build_plan(**PARAMS, now=now)
    remediation_dispatch.run_dry_run(portal.client(), plan)
    if human:
        plan.approve("alex")
    portal.save(plan)
    return plan


def _grant(
    portal: PortalStore,
    plan,
    *,
    now: datetime = NOW,
    daily: int = 5,
    change_window: str | None = None,
):
    return portal.approvals().grant(
        class_key(plan),
        by="alex",
        now=now,
        expires_at=now + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(
            scope_tag="0",
            max_targets_per_run=1,
            max_targets_per_day=daily,
            change_window=change_window,
        ),
    )


def _approve_with_grant(portal: PortalStore, plan, *, now: datetime = NOW) -> None:
    approve_via_policy(
        plan,
        TrustPolicy(default_level=AutonomyLevel.APPROVE_CLASS),
        portal.approvals(),
        now=now,
    )
    portal.save(plan)


def _rpc(client: TestClient, method: str, params: dict[str, Any]) -> dict[str, Any]:
    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
    )
    assert response.status_code == 200, response.text
    return response.json()["result"]


def _mcp_call(client: TestClient, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return _rpc(client, "tools/call", {"name": name, "arguments": arguments})


def _structured(result: dict[str, Any]) -> dict[str, Any]:
    assert result["isError"] is False, result
    return result["structuredContent"]


def test_concurrent_adapter_attempts_share_one_run_and_one_write_set(tmp_path, monkeypatch) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal, human=True)
    calls: list[str] = []
    calls_lock = threading.Lock()

    for method in ("post", "patch", "delete"):
        original = getattr(FakeTenantClient, method)

        def counted(self, *args, _method=method, _original=original, **kwargs):
            with calls_lock:
                calls.append(_method)
            return _original(self, *args, **kwargs)

        monkeypatch.setattr(FakeTenantClient, method, counted)

    sources = ["portal", "cli", "scheduler"] * 4
    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        runs = list(
            pool.map(
                lambda source: (
                    PortalStore(data_dir=portal.data_dir)
                    .execution()
                    .execute(plan.plan_id, source=source)
                ),
                sources,
            )
        )

    canonical = portal.execution().find_by_plan(plan.plan_id)
    assert canonical is not None
    assert {run.run_id for run in runs} == {canonical.run_id}
    assert canonical.status is ExecutionStatus.EXECUTED
    assert set(canonical.sources) == set(sources)
    persisted = portal.load(plan.plan_id)
    expected_writes = sum(len(step.execution.executed_writes) for step in persisted.steps)
    assert len(calls) == expected_writes


def test_submit_freezes_grant_binding_and_queued_restart_resumes(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal)
    grant = _grant(portal, plan)

    submitted = PlanExecutionCoordinator(portal, now=lambda: NOW).submit(
        plan.plan_id,
        "scheduler",
        grant.class_key,
    )
    assert submitted.status is ExecutionStatus.QUEUED
    assert (submitted.grant_id, submitted.grant_version) == (grant.grant_id, grant.version)

    restarted = PlanExecutionCoordinator(
        PortalStore(data_dir=portal.data_dir),
        now=lambda: NOW,
    )
    recovered = restarted.recover()
    assert [run.run_id for run in recovered] == [submitted.run_id]
    assert recovered[0].status is ExecutionStatus.EXECUTED
    assert portal.load(plan.plan_id).status is PlanStatus.EXECUTED


# A dead owner's run is recoverable once its lease has lapsed.
AFTER_LEASE = NOW + timedelta(seconds=EXECUTION_LEASE_S + 1)


def test_no_single_microsoft_call_may_outlast_the_execution_lease() -> None:
    # The lease is renewed around every call, so no call, read or write, may wait past it.
    import httpx
    from fake_graph import token_provider

    from msx_agent import sources
    from msx_agent.graph.live import GraphDeadlineExceeded, GraphWriteNotApplied, LiveGraphClient

    def throttled(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            headers={"Retry-After": str(EXECUTION_LEASE_S + 1)},
            json={"error": {"code": "TooManyRequests", "message": "slow down"}},
        )

    waited: list[float] = []
    live = LiveGraphClient(
        token_provider,
        allow_writes=True,
        transport=httpx.MockTransport(throttled),
        sleep=waited.append,
    )
    with pytest.raises(GraphDeadlineExceeded) as read:
        live.get(f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices")
    with pytest.raises(GraphWriteNotApplied):
        live.post(f"{sources.GRAPH}/v1.0/groups", {"displayName": "probe"})

    assert read.value.deadline.seconds <= EXECUTION_LEASE_S
    assert waited == []


def test_pre_write_running_claim_recovers_but_post_write_uncertainty_is_terminal(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal, human=True)
    coordinator = PlanExecutionCoordinator(portal, now=lambda: NOW)
    submitted = coordinator.submit(plan.plan_id, "cli")
    claimed, token = coordinator.store.claim(submitted.run_id)
    assert token and claimed.status is ExecutionStatus.RUNNING
    assert claimed.first_write_at is None

    recovered = PlanExecutionCoordinator(portal, now=lambda: AFTER_LEASE).recover()[0]
    assert recovered.status is ExecutionStatus.EXECUTED

    # A write intent without a checkpoint is never replayed automatically.
    other = _plan(portal, human=True)
    second = coordinator.submit(other.plan_id, "cli")
    _, token = coordinator.store.claim(second.run_id)
    assert token
    coordinator.store.mark_first_write(
        second.run_id,
        token,
        0,
        other,
        tenant_timezone="UTC",
        observed_scope_tags=set(),
    )
    uncertain = PlanExecutionCoordinator(portal, now=lambda: AFTER_LEASE).recover()[0]
    assert uncertain.status is ExecutionStatus.UNCERTAIN
    assert uncertain.failure_kind is ExecutionFailureKind.UNCERTAIN_WRITE


def test_grant_approval_is_structured_and_replacement_never_rebinds(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal)
    first = _grant(portal, plan)
    _approve_with_grant(portal, plan)
    submitted = PlanExecutionCoordinator(portal, now=lambda: NOW).submit(plan.plan_id, "mcp")

    assert plan.approval_basis is not None
    assert plan.approval_basis.kind == "grant"
    assert plan.approval_basis.grant_id == first.grant_id
    replacement = _grant(portal, plan)
    assert replacement.version == first.version + 1

    refused = PlanExecutionCoordinator(portal, now=lambda: NOW).execute(
        plan.plan_id,
        source="scheduler",
    )
    assert refused.run_id == submitted.run_id
    assert refused.status is ExecutionStatus.FAILED
    assert refused.failure_kind is ExecutionFailureKind.REFUSED
    assert "changed after submission" in refused.error
    assert refused.first_write_at is None
    assert portal.client().write_calls == []


def test_grant_replacement_waits_until_authorized_mutation_finishes(tmp_path, monkeypatch) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal)
    first = _grant(portal, plan)
    _approve_with_grant(portal, plan)
    mutation_started = threading.Event()
    allow_mutation = threading.Event()
    write_effects: list[str] = []
    original_post = FakeTenantClient.post

    def blocked_post(self, *args, **kwargs):
        mutation_started.set()
        assert allow_mutation.wait(timeout=5), "test did not release the authorized mutation"
        result = original_post(self, *args, **kwargs)
        write_effects.append("post")
        return result

    monkeypatch.setattr(FakeTenantClient, "post", blocked_post)
    coordinator = PlanExecutionCoordinator(portal, now=lambda: NOW)
    if url := getattr(portal.backend, "url", None):
        monkeypatch.setenv("DATABASE_URL", url)
    context = multiprocessing.get_context("spawn")
    replacement_ready = context.Event()
    attempt_replacement = context.Event()
    replacement_finished = context.Event()
    replacement = context.Process(
        target=_replace_grant_in_process,
        args=(
            str(portal.data_dir),
            class_key(plan),
            replacement_ready,
            attempt_replacement,
            replacement_finished,
        ),
    )
    replacement.start()
    assert replacement_ready.wait(timeout=5)
    with ThreadPoolExecutor(max_workers=1) as pool:
        execution = pool.submit(coordinator.execute, plan.plan_id, source="scheduler")
        assert mutation_started.wait(timeout=5)
        attempt_replacement.set()
        replacement_crossed_boundary = replacement_finished.wait(timeout=1)
        allow_mutation.set()
        run = execution.result(timeout=5)
        replacement.join(timeout=5)

    assert not replacement_crossed_boundary, (
        "grant replacement crossed the authorization-to-mutation boundary"
    )
    assert replacement.exitcode == 0
    assert run.status in {ExecutionStatus.EXECUTED, ExecutionStatus.UNCERTAIN}
    if run.status is ExecutionStatus.UNCERTAIN:
        assert run.failure_kind is ExecutionFailureKind.UNCERTAIN_WRITE
    assert write_effects
    replaced = portal.approvals().find(class_key(plan))
    assert replaced is not None
    assert replaced.version == first.version + 1
    assert replacement_finished.is_set()


def test_execution_refusal_after_write_effect_is_uncertain_and_reconciliation_only(
    tmp_path, monkeypatch
) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal, human=True)
    original_post = FakeTenantClient.post

    def write_then_refuse(self, *args, **kwargs):
        original_post(self, *args, **kwargs)
        raise ExecutionRefused("authorization changed after the tenant accepted the write")

    monkeypatch.setattr(FakeTenantClient, "post", write_then_refuse)
    run = PlanExecutionCoordinator(portal, now=lambda: NOW).execute(
        plan.plan_id, source="scheduler"
    )

    assert run.status is ExecutionStatus.UNCERTAIN
    assert run.failure_kind is ExecutionFailureKind.UNCERTAIN_WRITE
    assert run.first_write_at is not None
    assert "reconcile tenant state" in run.legal_next_step
    assert "approval" not in run.legal_next_step


@pytest.mark.parametrize("drift", ["expiry", "scope", "window", "caps"])
def test_every_write_marker_rechecks_full_grant_contract(tmp_path, monkeypatch, drift) -> None:
    portal = PortalStore(data_dir=tmp_path / drift)
    plan = _plan(portal)
    _grant(portal, plan, daily=2)
    _approve_with_grant(portal, plan)
    coordinator = PlanExecutionCoordinator(portal, now=lambda: NOW)
    original = coordinator.store.authorize_and_reserve

    def drift_after_reservation(*args, **kwargs):
        grant = original(*args, **kwargs)
        approvals = portal.backend.grants.read()
        scope = approvals[grant.class_key]["granted_scope"]
        if drift == "expiry":
            approvals[grant.class_key]["expires_at"] = "2026-08-05T01:59:00Z"
        elif drift == "scope":
            scope["scope_tag"] = "different-tag"
        elif drift == "window":
            scope["change_window"] = "03:00-04:00"
        else:
            scope["max_targets_per_day"] = 1
            ledger = portal.backend.executions.read()
            ledger["legacy_schedule_reservations"] = [
                {
                    "reservation_id": "schedule:prior",
                    "grant_class_key": grant.class_key,
                    "reserved_targets": 1,
                    "policy_local_date": NOW.date().isoformat(),
                    "origin": "legacy-scheduler",
                }
            ]
            portal.backend.executions.write(ledger)
        portal.backend.grants.write(approvals)
        return grant

    monkeypatch.setattr(coordinator.store, "authorize_and_reserve", drift_after_reservation)
    refused = coordinator.execute(plan.plan_id, source="scheduler")

    assert refused.status is ExecutionStatus.FAILED
    assert refused.failure_kind is ExecutionFailureKind.REFUSED
    assert refused.first_write_at is None
    assert portal.client().write_calls == []


def test_legacy_schedule_reservations_are_migrated_and_counted(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal)
    grant = _grant(portal, plan, daily=1)
    _approve_with_grant(portal, plan)

    schedules = portal.schedules()
    schedule = schedules.add(
        ScheduleCreate(
            timezone="UTC",
            params=PARAMS,
            cadence="0 2 * * *",
            binding=grant.class_key,
            created_by="legacy",
            run_now=True,
        ),
        now=NOW,
    )
    legacy_run = schedules.claim_due(now=NOW)[0]
    assert schedules.reserve_grant_capacity(
        legacy_run.id,
        class_key=grant.class_key,
        targets=1,
        local_date=NOW.date().isoformat(),
        max_targets_per_day=1,
    )

    refused = PlanExecutionCoordinator(portal, now=lambda: NOW).execute(
        plan.plan_id,
        source="scheduler",
    )
    assert refused.failure_kind is ExecutionFailureKind.REFUSED
    assert "daily cap" in refused.error
    ledger = portal.backend.executions.read()
    assert ledger["legacy_schedule_reservations"][0]["reservation_id"] == (
        f"schedule:{legacy_run.id}"
    )
    assert schedules.get(schedule.id).id == schedule.id


def test_real_mcp_never_executes_a_tenant_plan(tmp_path, monkeypatch) -> None:
    # The MCP has no Microsoft sign-in, and a standing grant never stands in for one.
    observed = datetime.now(UTC).replace(second=0, microsecond=0)
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal, now=observed)
    _grant(portal, plan, now=observed, daily=1)
    _approve_with_grant(portal, plan, now=observed)
    monkeypatch.setattr("msx_agent.portal.app.ScheduleTimer.start", lambda _self: None)
    app = create_app(
        portal,
        mcp_token_verifier=StaticBearerVerifier(
            {"contoso": MCP_HEADERS["Authorization"].removeprefix("Bearer ")}
        ),
        mcp_mode="guarded",
    )

    with TestClient(app, base_url=LAPTOP) as client:
        result = _mcp_call(client, "msx_execute_plan", {"plan_id": plan.plan_id})

    assert result["isError"] is True
    assert "no Microsoft sign-in" in result["content"][0]["text"]
    assert portal.load(plan.plan_id).status.value == "approved"


def test_real_mcp_maps_coordinator_refusal_to_legal_tool_error(tmp_path, monkeypatch) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal)
    monkeypatch.setattr("msx_agent.portal.app.ScheduleTimer.start", lambda _self: None)
    app = create_app(
        portal,
        mcp_token_verifier=StaticBearerVerifier(
            {"contoso": MCP_HEADERS["Authorization"].removeprefix("Bearer ")}
        ),
        mcp_mode="guarded",
    )

    with TestClient(app, base_url=LAPTOP) as client:
        result = _mcp_call(client, "msx_execute_plan", {"plan_id": plan.plan_id})

    assert result["isError"] is True
    assert "cannot execute" in result["content"][0]["text"]
    assert "Legal next step" in result["content"][0]["text"]
    assert "request fresh approval" in result["content"][0]["text"]


def test_plan_save_rejects_equal_status_stale_overwrite(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    plan = _plan(portal)
    first = portal.load(plan.plan_id)
    stale = portal.load(plan.plan_id)
    first.rationale = "newer same-status evidence"
    portal.save(first)
    stale.rationale = "stale overwrite"

    with pytest.raises(ValueError, match="stale plan revision"):
        portal.save(stale)
    assert portal.load(plan.plan_id).rationale == "newer same-status evidence"


def test_daily_ledger_uses_tenant_local_civil_date(tmp_path) -> None:
    first_now = datetime(2026, 8, 6, 6, 30, tzinfo=UTC)  # Aug 5, 23:30 PDT
    second_now = datetime(2026, 8, 6, 7, 30, tzinfo=UTC)  # Aug 6, 00:30 PDT
    portal = PortalStore(
        data_dir=tmp_path / "portal",
        tenant_timezone="America/Los_Angeles",
    )
    first = _plan(portal, now=first_now)
    _grant(portal, first, now=first_now, daily=1)
    _approve_with_grant(portal, first, now=first_now)
    first_run = PlanExecutionCoordinator(portal, now=lambda: first_now).execute(
        first.plan_id,
        source="scheduler",
    )

    second = _plan(portal, now=second_now)
    _approve_with_grant(portal, second, now=second_now)
    second_run = PlanExecutionCoordinator(portal, now=lambda: second_now).execute(
        second.plan_id,
        source="scheduler",
    )

    assert first_run.status is ExecutionStatus.EXECUTED
    assert second_run.status is ExecutionStatus.EXECUTED
    assert (first_run.policy_local_date, second_run.policy_local_date) == (
        "2026-08-05",
        "2026-08-06",
    )
