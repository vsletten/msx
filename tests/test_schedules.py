"""Restart-safe scheduled runs reuse the guarded plan lifecycle."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fake_entra import EntraAccount, FakeCache, FakeEntra
from fake_graph import FakeGraph
from fake_tenant.client import DATA_DIR, FakeTenantClient
from live_harness import ADMIN, LIVE_ENV, Live

from msx_agent.identity import person_id
from msx_agent.m365.context import acting_connection
from msx_agent.m365.mode import readiness
from msx_agent.m365.runtime import M365Runtime
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.plan.policy import AutonomyLevel, GrantScope, NotifyWindow, class_key
from msx_agent.playbooks.remediation_dispatch import build_plan
from msx_agent.portal.store import PortalStore
from msx_agent.schedule import (
    NotifyMode,
    ScheduleCreate,
    ScheduleRunStatus,
    ScheduleService,
    ScheduleStore,
)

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


@pytest.fixture(autouse=True)
def connected_deployment(live_env, tmp_path, monkeypatch):
    """Every store here is the deployment connected to one fake tenant, with ADMIN
    signed in: scheduled runs act as the grantor's (or creator's) own connection."""
    entra = FakeEntra(EntraAccount(upn="admin@contoso.example", roles=["MSX.Admin"]))
    tenant = FakeTenantClient(DATA_DIR, tmp_path / "fake_tenant_state.json")
    graph = FakeGraph(tenant)
    real_init = PortalStore.__init__

    def init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        self.m365 = M365Runtime(
            readiness(LIVE_ENV),
            self.backend,
            app_factory=entra.factory,
            cache_factory=FakeCache,
            transport=graph.transport(),
        )
        if self.m365.connections.get(person_id(ADMIN)) is None:
            Live(self, entra, tenant, graph).connect(ADMIN)

    monkeypatch.setattr(PortalStore, "__init__", init)
    return tenant


def _schedule_store(tmp_path) -> ScheduleStore:
    return PortalStore(data_dir=tmp_path / "portal").schedules()


def _add_due(store: ScheduleStore, *, binding: str | None) -> str:
    schedule = store.add(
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
    )
    return schedule.id


def _notify_by_webhook(portal: PortalStore) -> None:
    """A channel that delivers: a notify window's promise is that someone is told."""
    portal.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )


def _grant(portal: PortalStore, level: AutonomyLevel, *, now: datetime = NOW) -> str:
    if level is AutonomyLevel.NOTIFY_WINDOW:
        _notify_by_webhook(portal)
    template = build_plan(**PARAMS, now=now)
    key = class_key(template)
    portal.approvals().grant(
        key,
        by=ADMIN,
        m365_connection_id=str(portal.m365.connections.get(person_id(ADMIN)).connection_id),
        now=now,
        expires_at=now + timedelta(days=30),
        autonomy=level,
        granted_scope=GrantScope(scope_tag="0", max_targets_per_run=1, max_targets_per_day=5),
        notify_window=NotifyWindow(minutes=15)
        if level is AutonomyLevel.NOTIFY_WINDOW
        else None,  # the test's chosen cancel window
    )
    return key


def test_covered_grant_auto_approves_executes_verifies_and_duplicate_tick_is_noop(
    tmp_path,
) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)

    fired = service.tick(now=NOW)
    assert len(fired) == 1
    run = schedules.list_runs(schedule_id)[0]
    assert run.status is ScheduleRunStatus.VERIFIED
    plan = portal.load(run.plan_id)
    assert plan.status.value == "verified"
    assert plan.provenance == f"schedule:{schedule_id}"
    assert ADMIN in (plan.approved_by or "")
    assert service.tick(now=NOW) == []
    assert len(schedules.list_runs(schedule_id)) == 1

    # A fresh service process sees the claimed/advanced durable store and does not refire.
    restarted = ScheduleService(PortalStore(data_dir=portal.data_dir), now=lambda: NOW)
    assert restarted.tick(now=NOW) == []
    assert len(portal.schedules().list_runs(schedule_id)) == 1


def test_a_capped_grant_writes_nothing_while_the_tenant_zone_is_unset(
    tmp_path, monkeypatch, connected_deployment
) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)  # five a day, on the tenant's clock
    monkeypatch.delenv("MSX_TENANT_TIMEZONE")  # then the zone is removed
    schedule_id = _add_due(portal.schedules(), binding=key)

    ScheduleService(portal, now=lambda: NOW).tick(now=NOW)
    run = portal.schedules().list_runs(schedule_id)[0]
    assert run.status is ScheduleRunStatus.FAILED
    assert "MSX_TENANT_TIMEZONE" in run.note
    assert connected_deployment.write_calls == []


def test_a_claimed_run_is_leased_for_the_platform_recipes_minute(tmp_path) -> None:
    store = _schedule_store(tmp_path)
    _add_due(store, binding=None)
    due = store.claim_due(now=NOW)[0]
    claimed = store.claim_processing(due.id, now=NOW)
    assert claimed.lease_until == NOW + timedelta(seconds=60)


def test_overlapping_run_now_schedules_verify_before_the_next_dispatch(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from fake_tenant.client import FakeTenantClient

    from msx_agent.plan.execution import ExecutionStatus, PlanExecutionCoordinator

    store = PortalStore(data_dir=tmp_path)
    key = _grant(store, AutonomyLevel.APPROVE_CLASS)
    for _ in range(2):
        _add_due(store.schedules(), binding=key)
    service = ScheduleService(store, now=lambda: NOW)
    prepared = []
    acting = acting_connection.set(store.m365.connections.get(person_id(ADMIN)))
    try:
        for due in service.store.claim_due(now=NOW):
            claimed = service.store.claim_processing(due.id, now=NOW)
            schedule = service.store.get(claimed.schedule_id)
            prepared.append((claimed, service._load_or_create_plan(schedule, claimed, NOW)))
    finally:
        acting_connection.reset(acting)
    assert len(prepared) == 2
    verifying = Event()
    release = Event()
    overlapping_write = Event()
    second_dispatch_attempt = Event()
    original_verify = PlanExecutionCoordinator.verify
    original_post = FakeTenantClient.post
    original_execute = ScheduleService._execute

    def observed_execute(service, *args, **kwargs):
        if verifying.is_set() and not release.is_set():
            second_dispatch_attempt.set()
        return original_execute(service, *args, **kwargs)

    def held_verify(coordinator, *args, **kwargs):
        if not verifying.is_set():
            verifying.set()
            assert release.wait(5)
        return original_verify(coordinator, *args, **kwargs)

    def observed_post(client, *args, **kwargs):
        if verifying.is_set() and not release.is_set():
            overlapping_write.set()
        return original_post(client, *args, **kwargs)

    monkeypatch.setattr(PlanExecutionCoordinator, "verify", held_verify)
    monkeypatch.setattr(FakeTenantClient, "post", observed_post)
    monkeypatch.setattr(ScheduleService, "_execute", observed_execute)
    admin = store.m365.connections.get(person_id(ADMIN))

    def execute_as_admin(*args, **kwargs):
        # A worker thread acts as the grantor's connection, as the scheduler does.
        acting_connection.set(admin)
        return service._execute(*args, **kwargs)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(execute_as_admin, *prepared[0], NOW, approval_actor="fixture")
        try:
            assert verifying.wait(5)
            # Prepare both plans before dispatch: fixture reads also take the
            # dispatch lock and would otherwise obscure this specific barrier.
            second = pool.submit(execute_as_admin, *prepared[1], NOW, approval_actor="fixture")
            assert second_dispatch_attempt.wait(5)
            assert not overlapping_write.wait(0.2)
        finally:
            release.set()
        first.result(timeout=10)
        second.result(timeout=10)
    runs = store.execution().store.list()
    assert len(runs) == 2 and all(run.status is ExecutionStatus.VERIFIED for run in runs)


def test_notify_window_waits_is_cancelable_and_never_executes_canceled_plan(
    tmp_path, connected_deployment
) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.NOTIFY_WINDOW)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)

    service.tick(now=NOW)
    waiting = schedules.list_runs(schedule_id)[0]
    assert waiting.status is ScheduleRunStatus.WAITING
    assert waiting.execute_after == NOW + timedelta(minutes=15)
    assert portal.load(waiting.plan_id).status.value == "dry_run"

    assert service.cancel_pending(
        schedule_id, waiting.id, by="alex", now=NOW + timedelta(minutes=5)
    )
    service.tick(now=NOW + timedelta(minutes=20))
    canceled = schedules.get_run(waiting.id)
    assert canceled.status is ScheduleRunStatus.CANCELED
    assert portal.load(waiting.plan_id).status.value == "rejected"
    assert connected_deployment.write_calls == []


def test_a_notify_window_run_parks_when_no_channel_would_tell_anyone(
    tmp_path, connected_deployment
) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.NOTIFY_WINDOW)
    portal.notifier().save_config(NotificationConfig())  # an admin removed every channel
    schedule_id = _add_due(portal.schedules(), binding=key)

    ScheduleService(portal, now=lambda: NOW).tick(now=NOW)
    run = portal.schedules().list_runs(schedule_id)[0]
    assert run.status is ScheduleRunStatus.PROPOSED
    assert "no notification channel is set up" in run.note
    assert connected_deployment.write_calls == []


def test_notify_window_proceeds_after_deadline(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.NOTIFY_WINDOW)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)

    service.tick(now=NOW)
    service.tick(now=NOW + timedelta(minutes=14, seconds=59))
    assert schedules.list_runs(schedule_id)[0].status is ScheduleRunStatus.WAITING
    service.tick(now=NOW + timedelta(minutes=15))
    assert schedules.list_runs(schedule_id)[0].status is ScheduleRunStatus.VERIFIED


def test_a_notify_window_run_executes_only_if_its_warning_reached_someone(
    tmp_path, connected_deployment
) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.NOTIFY_WINDOW)
    # The webhook is set up, and refuses every send: nobody hears of the change.
    portal.notify_transport = httpx.MockTransport(lambda _: httpx.Response(400))
    schedule_id = _add_due(portal.schedules(), binding=key)
    service = ScheduleService(portal, now=lambda: NOW)

    service.tick(now=NOW)
    assert portal.schedules().list_runs(schedule_id)[0].status is ScheduleRunStatus.WAITING
    service.tick(now=NOW + timedelta(minutes=15))
    run = portal.schedules().list_runs(schedule_id)[0]
    assert run.status is ScheduleRunStatus.PROPOSED
    assert "none of its notifications reached anyone (webhook failed (HTTP 400)" in run.note
    assert connected_deployment.write_calls == []


def test_notifications_go_out_once_the_tick_has_released_dispatch(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    _notify_by_webhook(portal)
    _add_due(portal.schedules(), binding=None)  # uncovered: parks, and says so
    free: list[bool] = []

    def slow_channel(request: httpx.Request) -> httpx.Response:
        # While this send is on the wire, an approval or execute can take dispatch.
        taken = threading.Event()

        def take() -> None:
            with portal.backend.locks.mutex("dispatch"):
                taken.set()

        threading.Thread(target=take, daemon=True).start()
        free.append(taken.wait(2))
        return httpx.Response(202)

    portal.notify_transport = httpx.MockTransport(slow_channel)
    ScheduleService(portal, now=lambda: NOW).tick(now=NOW)
    assert free and all(free)
    assert {entry.status for entry in portal.notifier().outbox()} == {"delivered"}


def test_uncovered_schedule_parks_as_proposed_outcome_and_notifies(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    _notify_by_webhook(portal)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=None)

    ScheduleService(portal, now=lambda: NOW).tick(now=NOW)
    run = schedules.list_runs(schedule_id)[0]
    assert run.status is ScheduleRunStatus.PROPOSED
    plan = portal.load(run.plan_id)
    assert plan.status.value == "dry_run"
    assert plan.approved_by is None
    outbox = portal.notifier().outbox()
    events = "\n".join(entry.event for entry in outbox)
    assert "needs your approval" in events
    assert "DRY-RUN manifest" in events
    assert {entry.status for entry in outbox} == {"delivered"}


def _daily(store: ScheduleStore, *, timezone: str = "UTC") -> str:
    """A 02:00 daily schedule created just before NOW, so its first run is NOW."""
    return store.add(
        ScheduleCreate(
            timezone=timezone,
            scenario_id="remediation-dispatch",
            params=PARAMS,
            cadence="0 2 * * *",
            created_by=ADMIN,
        ),
        now=NOW - timedelta(minutes=2),
    ).id


def test_a_missed_run_still_fires_until_the_next_one_is_due(tmp_path) -> None:
    store = _schedule_store(tmp_path)
    schedule_id = _daily(store)
    # msx was down for twenty hours: tomorrow's run isn't due yet, so today's runs late.
    late = NOW + timedelta(hours=20)
    due = store.claim_due(now=late)
    assert [run.scheduled_for for run in due] == [NOW]
    assert store.claim_due(now=late) == []
    assert [run.status for run in store.list_runs(schedule_id)] == [ScheduleRunStatus.CLAIMED]
    assert store.get(schedule_id).last_skipped_at is None


def test_a_run_superseded_by_the_next_is_skipped_visibly_on_its_schedule(tmp_path) -> None:
    store = _schedule_store(tmp_path)
    schedule_id = _daily(store)
    # Down through tomorrow's 02:00 as well: only the latest due run goes ahead.
    due = store.claim_due(now=NOW + timedelta(days=1, hours=1))
    assert [run.scheduled_for for run in due] == [NOW + timedelta(days=1)]
    skipped = [
        run for run in store.list_runs(schedule_id) if run.status is ScheduleRunStatus.SKIPPED
    ]
    assert [run.scheduled_for for run in skipped] == [NOW]
    assert "was missed" in skipped[0].note and "Skipped without writes" in skipped[0].note
    # What msx knows, not a guess at why: no tick claimed it in time.
    assert "no msx tick claimed it before the next run came due" in skipped[0].note
    assert "wasn't running" not in skipped[0].note
    schedule = store.get(schedule_id)
    assert schedule.last_skipped_at == NOW
    assert schedule.last_skipped_note == skipped[0].note
    assert schedule.next_run == NOW + timedelta(days=2)


def test_a_resumed_schedule_starts_at_its_next_occurrence_and_misses_nothing(tmp_path) -> None:
    store = _schedule_store(tmp_path)
    schedule_id = _daily(store)
    store.pause(schedule_id, now=NOW - timedelta(minutes=1))
    resumed = NOW + timedelta(days=3, hours=1)
    store.pause(schedule_id, now=resumed, enabled=True)
    # Paused runs weren't missed: nothing is skipped, and nothing runs until 02:00.
    assert store.claim_due(now=resumed) == []
    assert store.list_runs(schedule_id) == []
    assert store.get(schedule_id).next_run == NOW + timedelta(days=4)


FALL_BACK = datetime(2026, 11, 1, 9, 30, tzinfo=UTC)  # 01:30 PST, the hour's second pass


def _at_quarter_to_two(store: ScheduleStore, *, run_now: bool) -> str:
    return store.add(
        ScheduleCreate(
            timezone="America/Los_Angeles",
            scenario_id="remediation-dispatch",
            params=PARAMS,
            cadence="45 1 * * *",
            created_by=ADMIN,
            run_now=run_now,
        ),
        now=FALL_BACK,
    ).id


def test_a_schedule_made_in_the_repeated_hour_runs_next_at_its_next_occurrence(tmp_path) -> None:
    # 01:45 PDT (08:45Z) was today's 01:45, already past: the next is tomorrow's.
    store = _schedule_store(tmp_path)
    schedule_id = _at_quarter_to_two(store, run_now=False)
    assert store.get(schedule_id).next_run == datetime(2026, 11, 2, 9, 45, tzinfo=UTC)
    assert store.claim_due(now=FALL_BACK) == []


def test_run_now_in_the_repeated_hour_runs_and_skips_nothing(tmp_path) -> None:
    store = _schedule_store(tmp_path)
    schedule_id = _at_quarter_to_two(store, run_now=True)
    [run] = store.claim_due(now=FALL_BACK)
    assert run.scheduled_for == FALL_BACK and run.status is ScheduleRunStatus.CLAIMED
    assert [item.status for item in store.list_runs(schedule_id)] == [ScheduleRunStatus.CLAIMED]
    assert store.get(schedule_id).next_run == datetime(2026, 11, 2, 9, 45, tzinfo=UTC)


def test_a_schedule_msx_cannot_evaluate_is_paused_and_the_others_still_run(tmp_path) -> None:
    store = _schedule_store(tmp_path)
    healthy = _daily(store)
    broken = _daily(store)
    # A stored zone this machine's tz database no longer knows.
    with store._locked():
        schedules, runs = store._read()
        next(item for item in schedules if item.id == broken).timezone = "Gone/Zone"
        store._write(schedules, runs)
    due = store.claim_due(now=NOW + timedelta(days=1, hours=1))
    assert [run.schedule_id for run in due] == [healthy]
    paused = store.get(broken)
    assert paused.enabled is False
    assert paused.last_outcome is ScheduleRunStatus.FAILED
    assert "can't work out when this schedule runs next" in paused.last_note


def test_schedule_pause_remove_and_atomic_reload(tmp_path) -> None:
    store = _schedule_store(tmp_path)
    schedule_id = _add_due(store, binding=None)
    paused = store.pause(schedule_id, now=NOW)
    assert paused.enabled is False
    assert _schedule_store(tmp_path).get(schedule_id).enabled is False
    store.remove(schedule_id)
    assert _schedule_store(tmp_path).list() == []


def test_stale_execution_lease_fails_closed_instead_of_dispatching_twice(
    tmp_path, monkeypatch
) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)

    def crash_after_durable_intent(*_args, **_kwargs):
        raise SystemExit("simulated process death before execution receipt persisted")

    monkeypatch.setattr("fake_tenant.client.FakeTenantClient.post", crash_after_durable_intent)
    with pytest.raises(SystemExit):
        service.tick(now=NOW)
    stranded = schedules.list_runs(schedule_id)[0]
    assert stranded.status is ScheduleRunStatus.PROCESSING
    assert stranded.execution_started_at == NOW

    repeated = 0

    def count_repeat(*_args, **_kwargs):
        nonlocal repeated
        repeated += 1

    monkeypatch.setattr("fake_tenant.client.FakeTenantClient.post", count_repeat)
    # Recovery runs on the test's clock, so the grant chosen above is still in force.
    later = NOW + timedelta(minutes=6)
    ScheduleService(PortalStore(data_dir=portal.data_dir), now=lambda: later).tick(now=later)
    recovered = schedules.get_run(stranded.id)
    assert recovered.status is ScheduleRunStatus.FAILED
    assert "refusing to dispatch it twice" in recovered.note
    assert repeated == 0


def test_cancel_loses_cleanly_after_processor_claims_waiting_run(tmp_path) -> None:
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.NOTIFY_WINDOW)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)
    service.tick(now=NOW)
    waiting = schedules.list_runs(schedule_id)[0]
    assert schedules.claim_processing(waiting.id, now=NOW + timedelta(minutes=15)) is not None

    assert not service.cancel_pending(
        schedule_id, waiting.id, by="alex", now=NOW + timedelta(minutes=15)
    )
    assert schedules.get_run(waiting.id).status is ScheduleRunStatus.PROCESSING


def test_a_run_whose_calls_together_outlast_one_lease_completes(tmp_path, monkeypatch) -> None:
    # The heartbeat renews the lease, so a healthy run may take longer than one lease:
    # no deadline spans the run; each Microsoft call gets graph.live's own bound.
    import time

    lease = 0.3
    real_schedules = PortalStore.schedules
    real_exchange = httpx.MockTransport.handle_request
    calls: list[str] = []

    def short_lease(self):
        store = real_schedules(self)
        store.lease_seconds = lease
        return store

    def slow(self, request):
        calls.append(request.method)
        time.sleep(0.1)  # Microsoft answers each call well inside any bound
        return real_exchange(self, request)

    monkeypatch.setattr(PortalStore, "schedules", short_lease)
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    monkeypatch.setattr(httpx.MockTransport, "handle_request", slow)

    started = time.monotonic()
    ScheduleService(portal, now=lambda: NOW).tick(now=NOW)

    assert time.monotonic() - started > lease
    assert len(calls) * 0.1 > lease
    [run] = schedules.list_runs(schedule_id)
    assert run.status is ScheduleRunStatus.VERIFIED


def _dispatches(tenant: FakeTenantClient) -> list:
    return [
        call
        for call in tenant.write_calls
        if call.url.endswith("/initiateOnDemandProactiveRemediation")
    ]


def test_a_dispatch_the_device_has_not_reported_waits_for_its_result_on_later_ticks(
    tmp_path, connected_deployment, capsys
) -> None:
    # Regression: the run failed as UNCERTAIN_WRITE seconds after Intune accepted the
    # dispatch, because the device hadn't run the fix pack yet.
    from msx_agent.plan.execution import ExecutionStatus
    from msx_agent.workflow import workflow_events

    tenant = connected_deployment
    tenant.hold_remediation_reports()
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)
    capsys.readouterr()

    with workflow_events():
        service.tick(now=NOW)
        waiting = schedules.list_runs(schedule_id)[0]
        assert waiting.status is ScheduleRunStatus.CLAIMED
        assert "no result reported yet" in waiting.note
        assert portal.load(waiting.plan_id).status.value == "executed"
        [execution] = portal.execution().store.list()
        assert execution.status is ExecutionStatus.EXECUTED
        assert len(_dispatches(tenant)) == 1

        service.tick(now=waiting.verify_after)
        assert schedules.get_run(waiting.id).status is ScheduleRunStatus.CLAIMED
        assert len(_dispatches(tenant)) == 1  # read again, never dispatched again

        policy_id = portal.load(waiting.plan_id).steps[1].execution.output["script_policy_id"]
        tenant.report_remediation(policy_id, DEVICE_ID)
        service.tick(now=schedules.get_run(waiting.id).verify_after)
    verified = schedules.get_run(waiting.id)
    assert verified.status is ScheduleRunStatus.VERIFIED
    assert portal.load(waiting.plan_id).status.value == "verified"
    assert len(_dispatches(tenant)) == 1
    names = [
        item["name"]
        for item in (
            json.loads(line)
            for line in capsys.readouterr().out.splitlines()
            if line.startswith('{"msx":')
        )
    ]
    assert names.count("schedule.fired") == 1
    assert names.count("schedule.verified") == 1


def test_removing_a_schedule_while_its_result_is_awaited_says_the_plan_executed(
    tmp_path, connected_deployment
) -> None:
    connected_deployment.hold_remediation_reports()
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    ScheduleService(portal, now=lambda: NOW).tick(now=NOW)
    waiting = schedules.list_runs(schedule_id)[0]

    schedules.remove(schedule_id, now=NOW + timedelta(minutes=1))

    removed = schedules.get_run(waiting.id)
    assert removed.status is ScheduleRunStatus.CANCELED
    assert "no writes executed" not in removed.note
    assert f"plan {waiting.plan_id}" in removed.note
    assert portal.load(waiting.plan_id).status.value == "executed"


def test_a_dispatch_unreported_past_the_tenants_checkin_threshold_ends_not_reported(
    tmp_path, connected_deployment, capsys
) -> None:
    # Regression: an unreported run was read on every tick forever.
    from msx_agent.plan.execution import ExecutionStatus
    from msx_agent.schedule.runner import IME_CHECKIN
    from msx_agent.workflow import workflow_events

    tenant = connected_deployment
    tenant.hold_remediation_reports()
    tenant.set_checkin_threshold_days(2)
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)
    service.tick(now=NOW)
    waiting = schedules.list_runs(schedule_id)[0]
    assert waiting.status is ScheduleRunStatus.CLAIMED
    # Three days without a report, past the tenant's two-day threshold.
    plan = portal.load(waiting.plan_id)
    plan.steps[1].execution.output["dispatched_at"] = (
        datetime.now(UTC) - timedelta(days=3)
    ).isoformat()
    portal.save(plan)
    capsys.readouterr()

    with workflow_events():
        service.tick(now=waiting.verify_after)
    ended = schedules.get_run(waiting.id)
    assert ended.status is ScheduleRunStatus.NOT_REPORTED
    assert "not reported: no result in the 2 days" in ended.note
    assert "deviceComplianceCheckinThresholdDays" in ended.note
    assert portal.load(waiting.plan_id).status.value == "executed"
    [execution] = portal.execution().store.list()
    assert execution.status is ExecutionStatus.EXECUTED
    recorded = [
        json.loads(line)
        for line in capsys.readouterr().out.splitlines()
        if line.startswith('{"msx":')
    ]
    assert [(item["name"], item["status"]) for item in recorded] == [
        ("schedule.not_reported", "ok")
    ]

    # Ended: later ticks neither read it again nor dispatch it again.
    reads = len(tenant.transcript)
    service.tick(now=waiting.verify_after + IME_CHECKIN)
    assert schedules.get_run(waiting.id).status is ScheduleRunStatus.NOT_REPORTED
    assert len(tenant.transcript) == reads
    assert len(_dispatches(tenant)) == 1
    # The durable store reads the new status back.
    assert _schedule_store(tmp_path).get_run(waiting.id).status is ScheduleRunStatus.NOT_REPORTED


def _result_reads(tenant: FakeTenantClient) -> list:
    return [call for call in tenant.transcript if "/deviceRunStates" in call.url]


def _awaiting(tmp_path, tenant: FakeTenantClient):
    """A scheduled fix pack Intune accepted, whose device hasn't reported its result."""
    tenant.hold_remediation_reports()
    portal = PortalStore(data_dir=tmp_path / "portal")
    key = _grant(portal, AutonomyLevel.APPROVE_CLASS)
    schedules = portal.schedules()
    schedule_id = _add_due(schedules, binding=key)
    service = ScheduleService(portal, now=lambda: NOW)
    service.tick(now=NOW)
    [waiting] = schedules.list_runs(schedule_id)
    assert waiting.status is ScheduleRunStatus.CLAIMED
    assert portal.load(waiting.plan_id).status.value == "executed"
    return portal, service, waiting


def test_an_awaited_result_is_next_read_one_ime_checkin_after_the_last_read(
    tmp_path, connected_deployment
) -> None:
    from msx_agent.schedule.runner import IME_CHECKIN

    _, _, waiting = _awaiting(tmp_path, connected_deployment)

    assert waiting.verify_after == NOW + IME_CHECKIN
    assert f"reads it again at {waiting.verify_after.isoformat()}" in waiting.note


def test_a_tick_before_an_awaited_results_next_read_calls_nothing_and_changes_nothing(
    tmp_path, connected_deployment
) -> None:
    # Regression: the run went back to claimed, so the worker counted it due now and every
    # tick (one each 0.1 s) read deviceRunStates and the tenant's settings again.
    tenant = connected_deployment
    portal, service, waiting = _awaiting(tmp_path, tenant)
    calls = len(tenant.transcript)

    assert service.tick(now=NOW + timedelta(seconds=1)) == []
    assert len(tenant.transcript) == calls
    assert portal.schedules().get_run(waiting.id) == waiting

    assert service.tick(now=waiting.verify_after - timedelta(seconds=1)) == []
    assert len(tenant.transcript) == calls
    assert portal.schedules().get_run(waiting.id) == waiting


def test_a_tick_at_an_awaited_results_next_read_reads_it_once(
    tmp_path, connected_deployment
) -> None:
    from msx_agent.schedule.runner import IME_CHECKIN

    tenant = connected_deployment
    portal, service, waiting = _awaiting(tmp_path, tenant)
    reads = len(_result_reads(tenant))

    service.tick(now=waiting.verify_after)
    service.tick(now=waiting.verify_after + timedelta(seconds=1))

    assert len(_result_reads(tenant)) == reads + 1
    read = portal.schedules().get_run(waiting.id)
    assert read.status is ScheduleRunStatus.CLAIMED
    assert read.verify_after == waiting.verify_after + IME_CHECKIN
    assert len(_dispatches(tenant)) == 1


def test_a_result_reported_while_awaited_verifies_the_run_at_its_next_read(
    tmp_path, connected_deployment
) -> None:
    tenant = connected_deployment
    portal, service, waiting = _awaiting(tmp_path, tenant)
    policy_id = portal.load(waiting.plan_id).steps[1].execution.output["script_policy_id"]
    tenant.report_remediation(policy_id, DEVICE_ID)

    service.tick(now=waiting.verify_after - timedelta(seconds=1))
    assert portal.schedules().get_run(waiting.id).status is ScheduleRunStatus.CLAIMED

    service.tick(now=waiting.verify_after)
    assert portal.schedules().get_run(waiting.id).status is ScheduleRunStatus.VERIFIED
    assert portal.load(waiting.plan_id).status.value == "verified"
    assert len(_dispatches(tenant)) == 1
