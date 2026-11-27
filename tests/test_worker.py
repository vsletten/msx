"""Worker lease ownership, idle suspension and graceful step boundaries."""

import os
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import copy_context
from datetime import timedelta
from threading import Event, current_thread

import httpx
import psycopg
import pytest
from fake_tenant.client import FakeTenantClient
from fastapi.testclient import TestClient
from live_harness import ADMIN, LIVE_ENV, make_live, set_env
from psycopg_pool import PoolTimeout
from test_plan_execution import NOW, _plan
from test_schedules import PARAMS

from msx_agent import worker
from msx_agent.graph.live import LiveGraphClient, deadline
from msx_agent.hosting import SHUTDOWN_S
from msx_agent.monitor.notify import NotificationConfig, Notifier
from msx_agent.persistence.file import FileBackend
from msx_agent.plan.execution import (
    EXECUTION_LEASE_S,
    ExecutionRefused,
    ExecutionRun,
    ExecutionStatus,
    ExecutionStore,
    PlanExecutionCoordinator,
    _ObservedClient,
)
from msx_agent.plan.policy import ApprovalStore, AutonomyLevel, class_key
from msx_agent.playbooks.remediation_dispatch import build_plan
from msx_agent.portal.app import create_app
from msx_agent.schedule import ScheduleCreate, ScheduleRunStatus, ScheduleService, ScheduleTimer
from msx_agent.schedule import runner as schedule_runner
from msx_agent.store import TenantStore

# How long a running execution's lease lasts after each renewal.
LEASE = timedelta(seconds=EXECUTION_LEASE_S)


@pytest.fixture
def pg_store(pg_backend_factory, tmp_path, monkeypatch):
    """A worker store wired to the tenant, acting as a person signed in to Microsoft.

    Recovery and schedules act as a recorded Microsoft connection, never as nobody."""
    store = TenantStore(data_dir=tmp_path, backend=pg_backend_factory("worker"))
    set_env(monkeypatch, LIVE_ENV)
    live = make_live(tmp_path, store=store)
    with live.acting() as connection:
        # A grant made in the portal records its grantor's Microsoft connection.
        grant = ApprovalStore.grant

        def recorded(self, *args, m365_connection_id=None, **kwargs):
            connection_id = m365_connection_id or str(connection.connection_id)
            return grant(self, *args, m365_connection_id=connection_id, **kwargs)

        monkeypatch.setattr(ApprovalStore, "grant", recorded)
        store.live = live  # for tests that act through a signed-in browser
        yield store


def test_running_lease_cannot_be_recovered_until_expiry_and_heartbeat_extends_it(pg_store):
    plan = _plan(pg_store, human=True)
    clock = [NOW]
    execution = PlanExecutionCoordinator(pg_store, now=lambda: clock[0])
    run = execution.submit(plan.plan_id, "portal")
    claimed, token = execution.store.claim(run.run_id)
    assert claimed.lease_expires_at == NOW + LEASE
    assert execution.store.claim(run.run_id, recover=True)[1] is None
    assert execution.recover() == []
    clock[0] += timedelta(seconds=30)
    execution.store.heartbeat(run.run_id, token)
    clock[0] = NOW + LEASE + timedelta(seconds=1)
    assert execution.recover() == []
    clock[0] = NOW + LEASE + timedelta(seconds=31)
    recovered = execution.recover()
    assert len(recovered) == 1 and recovered[0].status is ExecutionStatus.EXECUTED
    assert recovered[0].worker_token != token


def test_lease_renewal_commits_and_invalidates_held_snapshot_without_changing_other_evidence(
    pg_store,
):
    plan = _plan(pg_store, human=True)
    clock = [NOW]
    execution = PlanExecutionCoordinator(pg_store, now=lambda: clock[0])
    run = execution.submit(plan.plan_id, "portal")
    claimed, token = execution.store.claim(run.run_id)
    with pg_store.backend.locks.mutex("execution"):
        assert execution.store.get(run.run_id) == claimed
        clock[0] += timedelta(seconds=30)
        execution.store.heartbeat(run.run_id, token)
        renewed = execution.store.get(run.run_id)
        assert renewed.revision == claimed.revision + 1
        assert renewed.lease_expires_at == clock[0] + LEASE
        assert renewed.status is ExecutionStatus.RUNNING
        assert renewed.first_write_at is None and renewed.worker_token == token
        with psycopg.connect(pg_store.backend.url) as observer:
            persisted = observer.execute("SELECT doc FROM execution_runs").fetchone()[0]
            assert ExecutionRun.model_validate(persisted) == renewed
        with pytest.raises(ExecutionRefused, match="ownership changed"):
            execution.store.heartbeat(run.run_id, "stale-token")
        assert execution.store.get(run.run_id) == renewed
    execution.store.mark_executed(run.run_id, token, plan)
    with pytest.raises(ExecutionRefused, match="ownership changed"):
        execution.store.heartbeat(run.run_id, token)


def test_reads_after_a_write_and_checkpoints_renew_the_execution_lease(pg_store, monkeypatch):
    plan = _plan(pg_store, human=True)
    clock = [NOW]
    original = LiveGraphClient.get  # the tenant client a signed-in run reads through
    original_observed_get = _ObservedClient.get
    execution = PlanExecutionCoordinator(pg_store, now=lambda: clock[0])
    original_checkpoint = execution.store.checkpoint
    polling, release = Event(), Event()
    poll_completed = Event()
    checked_checkpoints = []
    reads = []
    device_reads = []

    def advancing(observed, *args, **kwargs):
        # Time passes between polls, before the production wrapper can renew.
        clock[0] += timedelta(seconds=20)
        return original_observed_get(observed, *args, **kwargs)

    def held_poll(client, *args, **kwargs):
        # The run step reads its device again before it dispatches: after the publish
        # step's write, so this read must renew the lease.
        if kwargs.get("purpose", "").startswith("read the device's user"):
            device_reads.append(clock[0])
        is_poll = len(device_reads) == 2 and kwargs.get("purpose", "").startswith(
            "read the device's user"
        )
        if is_poll:
            polling.set()
            assert release.wait(5)
            clock[0] += timedelta(seconds=20)
        result = original(client, *args, **kwargs)
        reads.append(clock[0])
        if is_poll:
            poll_completed.set()
        return result

    def checkpoint(*args, **kwargs):
        if poll_completed.is_set():
            # Inspect the post-read renewal before checkpoint itself can renew.
            with psycopg.connect(pg_store.backend.url) as conn:
                lease = conn.execute("SELECT lease_expires_at FROM execution_runs").fetchone()[0]
            assert lease == clock[0] + LEASE
            checked_checkpoints.append(lease)
            poll_completed.clear()
        clock[0] += timedelta(seconds=20)
        result = original_checkpoint(*args, **kwargs)
        with psycopg.connect(pg_store.backend.url) as conn:
            lease = conn.execute("SELECT lease_expires_at FROM execution_runs").fetchone()[0]
        assert lease == clock[0] + LEASE
        return result

    monkeypatch.setattr(_ObservedClient, "get", advancing)
    monkeypatch.setattr(LiveGraphClient, "get", held_poll)
    monkeypatch.setattr(execution.store, "checkpoint", checkpoint)
    with ThreadPoolExecutor(max_workers=1) as pool:
        # The signed-in person acts in the worker thread too.
        future = pool.submit(copy_context().run, execution.execute, plan.plan_id, source="portal")
        try:
            assert polling.wait(5)
            with psycopg.connect(pg_store.backend.url) as conn:
                lease, first_write = conn.execute(
                    "SELECT lease_expires_at, first_write_at FROM execution_runs"
                ).fetchone()
            assert first_write is not None
            assert lease == clock[0] + LEASE
        finally:
            release.set()
        run = future.result(timeout=10)
    assert run.status is ExecutionStatus.EXECUTED
    assert checked_checkpoints
    assert reads and run.lease_expires_at == clock[0] + LEASE
    with psycopg.connect(pg_store.backend.url) as conn:
        promoted = conn.execute("SELECT lease_expires_at FROM execution_runs").fetchone()[0]
    assert promoted == run.lease_expires_at


def test_schedule_lease_heartbeat_fences_a_stale_processor(pg_store):
    schedules = pg_store.schedules()
    schedule = schedules.add(
        ScheduleCreate(
            timezone="UTC", params={}, cadence="* * * * *", created_by=ADMIN, run_now=True
        ),
        now=NOW,
    )
    due = schedules.claim_due(now=NOW)[0]
    old = schedules.claim_processing(due.id, now=NOW)
    assert old.lease_until == NOW + timedelta(seconds=60)
    schedules.heartbeat(old.id, old.processing_token, now=NOW + timedelta(seconds=30))
    assert schedules.claim_processing(due.id, now=NOW + timedelta(seconds=61)) is None
    current = schedules.claim_processing(due.id, now=NOW + timedelta(seconds=91))
    assert current.processing_token != old.processing_token
    with pytest.raises(ValueError, match="ownership changed"):
        schedules.update_run(old, now=NOW + timedelta(seconds=92))
    with pytest.raises(ValueError, match="ownership changed"):
        schedules.heartbeat(old.id, old.processing_token, now=NOW + timedelta(seconds=92))
    with pytest.raises(ValueError, match="ownership changed"):
        schedules.release_processing(old.id, old.processing_token, now=NOW + timedelta(seconds=92))
    retained = schedules.get_run(current.id)
    assert retained.status is ScheduleRunStatus.PROCESSING
    assert retained.processing_token == current.processing_token
    current.status = ScheduleRunStatus.FAILED
    schedules.update_run(current, now=NOW + timedelta(seconds=93))
    with pytest.raises(ValueError, match="ownership changed"):
        schedules.update_run(old, now=NOW + timedelta(seconds=94))
    assert schedules.get(schedule.id).id == schedule.id


def test_schedule_service_renews_lease_while_processing_and_stops_heartbeat(pg_store, monkeypatch):
    service = ScheduleService(pg_store, now=lambda: NOW + timedelta(seconds=30))
    service.store.add(
        ScheduleCreate(
            timezone="UTC", params={}, cadence="* * * * *", created_by=ADMIN, run_now=True
        ),
        now=NOW,
    )
    due = service.store.claim_due(now=NOW)[0]
    claimed = service.store.claim_processing(due.id, now=NOW)
    renewed = Event()
    original = service.store.heartbeat
    calls = []

    def heartbeat(*args, **kwargs):
        original(*args, **kwargs)
        calls.append(kwargs["now"])
        renewed.set()

    def process(run, now):
        assert renewed.wait(2)
        retained = service.store.get_run(run.id)
        assert retained.lease_until > NOW + timedelta(seconds=60)
        assert retained.processing_token == run.processing_token
        return run

    monkeypatch.setattr(schedule_runner, "HEARTBEAT_SECONDS", 0.01)
    monkeypatch.setattr(service.store, "heartbeat", heartbeat)
    monkeypatch.setattr(service, "_process_claimed", process)
    service._process(claimed, NOW)
    after = len(calls)
    time.sleep(0.03)
    assert len(calls) == after


def test_grant_expiring_during_plan_preparation_refuses_every_write(tmp_path, monkeypatch):
    store = TenantStore(data_dir=tmp_path)
    set_env(monkeypatch, LIVE_ENV)
    grantor = make_live(tmp_path, store=store).connect()
    clock = [NOW]
    key = class_key(build_plan(**PARAMS, now=NOW))
    store.approvals().grant(
        key,
        by=ADMIN,
        now=NOW,
        expires_at=NOW + timedelta(seconds=1),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        m365_connection_id=str(grantor.connection_id),
    )
    store.schedules().add(
        ScheduleCreate(
            timezone="UTC",
            params=PARAMS,
            binding=key,
            cadence="* * * * *",
            created_by=ADMIN,
            run_now=True,
        ),
        now=NOW,
    )
    service = ScheduleService(store, now=lambda: clock[0])
    original = service._load_or_create_plan
    writes = []

    def prepare(*args):
        plan = original(*args)
        clock[0] += timedelta(seconds=2)
        return plan

    def write(*args, **kwargs):
        writes.append(args)
        raise AssertionError("expired grant dispatched a write")

    monkeypatch.setattr(service, "_load_or_create_plan", prepare)
    monkeypatch.setattr(FakeTenantClient, "post", write)
    result = service.tick()
    assert not writes
    assert result[0].status is ScheduleRunStatus.PROPOSED
    assert all(
        run.status is ExecutionStatus.FAILED and run.first_write_at is None
        for run in store.execution().store.list()
    )


def test_rejected_queued_plan_does_not_starve_other_recovery_or_schedules(pg_store):
    store = pg_store
    rejected = _plan(store, human=True)
    stranded = store.execution().submit(rejected.plan_id, "portal")
    # The web is already running when a worker crashes; do not run startup
    # recovery before exercising the queued-plan rejection endpoint.
    portal = store.live.signed_in()
    assert (
        portal.post(
            f"/api/plans/{rejected.plan_id}/reject", json={"reason": "cancel queued work"}
        ).status_code
        == 200
    )
    other = _plan(store, human=True)
    store.execution().submit(other.plan_id, "portal")
    store.schedules().add(
        # Real clock: a cadence that can't come due mid-test, so only run-now fires.
        ScheduleCreate(
            timezone="UTC", params=PARAMS, cadence="0 0 1 1 *", created_by=ADMIN, run_now=True
        ),
        now=store.execution().store._now(),
    )
    for _ in range(3):
        worker.tick(store, "test-worker", Event())
    assert store.execution().store.get(stranded.run_id).status is ExecutionStatus.FAILED
    assert store.execution().find_by_plan(other.plan_id).status is ExecutionStatus.EXECUTED
    scheduled = store.schedules().list_runs()
    assert len(scheduled) == 1
    assert scheduled[0].status is ScheduleRunStatus.PROPOSED
    assert store.load(scheduled[0].plan_id).status.value == "dry_run"


def test_masked_plan_recovery_fails_closed_without_starving_schedules(pg_store):
    plan = _plan(pg_store, human=True)
    run = pg_store.execution().submit(plan.plan_id, "portal")
    with psycopg.connect(pg_store.backend.url, autocommit=True) as conn:
        conn.execute("UPDATE plans SET doc='{}' WHERE plan_id=%s", (plan.plan_id,))
    pg_store.schedules().add(
        # Real clock: a cadence that can't come due mid-test, so only run-now fires.
        ScheduleCreate(
            timezone="UTC", params=PARAMS, cadence="0 0 1 1 *", created_by=ADMIN, run_now=True
        ),
        now=pg_store.execution().store._now(),
    )
    worker.tick(pg_store, "test-worker", Event())
    retained = pg_store.execution().store.get(run.run_id)
    assert retained.status is ExecutionStatus.FAILED and retained.first_write_at is None
    assert len(pg_store.schedules().list_runs()) == 1


def test_recovery_snapshot_cannot_fail_a_run_completed_by_a_competitor(pg_store, monkeypatch):
    plan = _plan(pg_store, human=True)
    coordinator = PlanExecutionCoordinator(pg_store)
    run = coordinator.submit(plan.plan_id, "portal")
    original = coordinator.execute

    def competing(*args, **kwargs):
        PlanExecutionCoordinator(pg_store).execute(plan.plan_id, source="portal")
        return original(*args, **kwargs)

    monkeypatch.setattr(coordinator, "execute", competing)
    coordinator.recover()
    assert coordinator.store.get(run.run_id).status is ExecutionStatus.EXECUTED


def test_later_schedule_gets_a_fresh_lease_after_long_previous_work(pg_store, monkeypatch):
    clock = [NOW]
    service = ScheduleService(pg_store, now=lambda: clock[0])
    for _ in range(2):
        service.store.add(
            ScheduleCreate(
                timezone="UTC", params=PARAMS, cadence="* * * * *", created_by=ADMIN, run_now=True
            ),
            now=NOW,
        )
    processed = []

    def process(run, now):
        processed.append(run)
        if len(processed) == 1:
            clock[0] += timedelta(seconds=61)
        else:
            assert run.lease_until == clock[0] + timedelta(seconds=60)
            assert service.store.claim_processing(run.id, now=clock[0]) is None
        return run

    monkeypatch.setattr(service, "_process", process)
    service.tick()
    assert len(processed) == 2


@pytest.mark.parametrize("postgres", [False, True])
def test_web_lifespan_keeps_timer_and_recovery_only_for_files(
    pg_store, tmp_path, monkeypatch, postgres
):
    if not postgres:
        pg_store = TenantStore(data_dir=tmp_path, backend=FileBackend(tmp_path, tmp_path / "state"))
    calls = []
    monkeypatch.setattr(PlanExecutionCoordinator, "recover", lambda _: calls.append("recover"))
    monkeypatch.setattr(ScheduleTimer, "start", lambda _: calls.append("start"))
    monkeypatch.setattr(ScheduleTimer, "close", lambda _, timeout: calls.append(("close", timeout)))
    with TestClient(create_app(pg_store)) as portal:
        assert portal.get("/api/health").status_code == 200
    # Both backends hand runs off requests (run-now), so both drain them on shutdown.
    closed = [("close", SHUTDOWN_S)]
    assert calls == (closed if postgres else ["recover", "start", *closed])


def test_worker_recovers_queued_run_records_tick_and_closes_pool_before_idle(pg_store):
    plan = _plan(pg_store, human=True)
    run = pg_store.execution().submit(plan.plan_id, "portal")
    waits = []

    class StopAfterIdle(Event):
        def wait(self, timeout=None):
            assert pg_store.backend.pool.closed
            waits.append(timeout)
            self.set()
            return True

    worker.run(store_factory=lambda: pg_store, stop=StopAfterIdle())
    assert waits == [worker.IDLE_CEILING]
    with psycopg.connect(pg_store.backend.url) as conn:
        assert (
            conn.execute(
                "SELECT status FROM execution_runs WHERE run_id=%s", (run.run_id,)
            ).fetchone()[0]
            == "executed"
        )
        assert conn.execute("SELECT count(*) FROM worker_heartbeat").fetchone()[0] == 1


def test_stop_after_first_write_finishes_plan_instead_of_stranding_checkpoint(
    pg_store, monkeypatch
):
    plan = _plan(pg_store, human=True)
    stop = Event()
    original = FakeTenantClient.post
    effects = []

    def stop_after_write(client, *args, **kwargs):
        result = original(client, *args, **kwargs)
        effects.append(args[0])
        stop.set()
        return result

    monkeypatch.setattr(FakeTenantClient, "post", stop_after_write)
    run = PlanExecutionCoordinator(pg_store, should_stop=stop.is_set).execute(
        plan.plan_id, source="portal"
    )
    assert run.status is ExecutionStatus.EXECUTED
    assert len(effects) > 1 and run.checkpoint_step == len(plan.steps) - 1
    retained = pg_store.load(plan.plan_id)
    assert all(step.execution is not None for step in retained.steps)
    assert PlanExecutionCoordinator(pg_store).recover() == []


def test_stop_before_first_write_retains_a_safely_resumable_run(pg_store):
    plan = _plan(pg_store, human=True)
    clock = [NOW]
    execution = PlanExecutionCoordinator(pg_store, now=lambda: clock[0], should_stop=lambda: True)
    paused = execution.execute(plan.plan_id, source="portal")
    assert paused.status is ExecutionStatus.RUNNING and paused.first_write_at is None
    assert all(step.execution is None for step in pg_store.load(plan.plan_id).steps)
    clock[0] += LEASE + timedelta(seconds=1)
    [resumed] = PlanExecutionCoordinator(pg_store, now=lambda: clock[0]).recover()
    assert resumed.status is ExecutionStatus.EXECUTED


def test_post_write_recovery_waits_for_dispatch_and_rereads_owner_result(pg_store, monkeypatch):
    plan = _plan(pg_store, human=True)
    clock = [NOW]
    owner = PlanExecutionCoordinator(pg_store, now=lambda: clock[0])
    recovery = PlanExecutionCoordinator(pg_store, now=lambda: clock[0])
    reading, release, attempted = Event(), Event(), Event()
    original_get = FakeTenantClient.get
    original_lock = pg_store.backend.locks.mutex

    def blocked_read(client, *args, **kwargs):
        current = owner.find_by_plan(plan.plan_id)
        if current.first_write_at is not None and not reading.is_set():
            # The owner remains alive holding dispatch inside a long live read.
            clock[0] += LEASE + timedelta(seconds=1)
            reading.set()
            assert release.wait(5)
        return original_get(client, *args, **kwargs)

    @contextmanager
    def observe_lock(name):
        if name == "dispatch" and current_thread().name.startswith("recovery"):
            attempted.set()
        with original_lock(name):
            yield

    monkeypatch.setattr(FakeTenantClient, "get", blocked_read)
    monkeypatch.setattr(pg_store.backend.locks, "mutex", observe_lock)
    with (
        ThreadPoolExecutor(max_workers=1) as owners,
        ThreadPoolExecutor(max_workers=1, thread_name_prefix="recovery") as rescuers,
    ):
        running = owners.submit(copy_context().run, owner.execute, plan.plan_id, source="portal")
        try:
            assert reading.wait(5)
            stale = owner.find_by_plan(plan.plan_id)
            assert stale.lease_expires_at <= clock[0] and stale.first_write_at is not None
            recovering = rescuers.submit(recovery.recover)
            assert attempted.wait(2)
            assert not recovering.done()
            assert owner.find_by_plan(plan.plan_id).status is ExecutionStatus.RUNNING
        finally:
            release.set()
        assert running.result(timeout=5).status is ExecutionStatus.EXECUTED
        assert recovering.result(timeout=5) == []
    assert owner.find_by_plan(plan.plan_id).status is ExecutionStatus.EXECUTED


def test_a_failing_worker_backs_off_doubling_to_the_recipe_ceiling_and_resets(
    pg_store, monkeypatch
):
    # The worker recipe: 10 s, doubling after each failed poll, at most 10 min.
    outcomes = iter([RuntimeError("database unavailable")] * 8 + [None])

    def flaky_tick(store, worker_id, stop):
        outcome = next(outcomes)
        if outcome is not None:
            raise outcome
        return 42.0

    monkeypatch.setattr(worker, "tick", flaky_tick)
    waits = []

    class StopAfterRecovery(Event):
        def wait(self, timeout=None):
            waits.append(timeout)
            if len(waits) == 9:
                self.set()
            return self.is_set()

    worker.run(store_factory=lambda: pg_store, stop=StopAfterRecovery())
    assert waits == [10, 20, 40, 80, 160, 320, 600, 600, 42.0]


@pytest.mark.file_backend
def test_a_tick_sends_pending_notifications_before_it_runs_schedules(pg_store, monkeypatch):
    order = []
    monkeypatch.setattr(PlanExecutionCoordinator, "recover", lambda _: order.append("recover"))
    monkeypatch.setattr(Notifier, "deliver_pending", lambda _: order.append("notifications") or [])
    monkeypatch.setattr(ScheduleService, "tick", lambda _: order.append("schedules") or [])
    worker.tick(pg_store, "worker-test", Event())
    # A warning goes out before the change it warns of.
    assert order == ["recover", "notifications", "schedules"]


def test_the_worker_wakes_when_a_notification_is_due_again(pg_store):
    pg_store.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )
    pg_store.notify_transport = httpx.MockTransport(lambda _: httpx.Response(503))
    with deadline(0.5, "time for one attempt, then pending"):
        (entry,) = pg_store.notifier().notify(["Device failed: X"])
    assert entry.status == "pending"
    delay = worker.next_delay(pg_store, now=entry.next_attempt_at - timedelta(seconds=7))
    assert delay == pytest.approx(7.0)


def test_worker_requires_postgres_before_ticking_or_retrying_files(tmp_path):
    backend = FileBackend(tmp_path, tmp_path / "state.json")
    store = TenantStore(data_dir=tmp_path, backend=backend)
    plan = _plan(store, human=True)
    queued = store.execution().submit(plan.plan_id, "portal")
    with pytest.raises(ValueError, match="requires.*Postgres"):
        worker.tick(store, "invalid-file-worker", Event())
    with pytest.raises(ValueError, match="requires.*Postgres"):
        worker.run(store_factory=lambda: store)
    assert store.execution().store.get(queued.run_id).status is ExecutionStatus.QUEUED


@pytest.mark.parametrize("prior", [ScheduleRunStatus.CLAIMED, ScheduleRunStatus.WAITING])
@pytest.mark.parametrize("busy", ["dispatch", "pool", "claimed-execution"])
def test_busy_scheduled_dispatch_releases_claim_and_retries_same_run(
    pg_store, monkeypatch, prior, busy
):
    from test_schedules import _add_due, _grant, _notify_by_webhook

    key = _grant(pg_store, AutonomyLevel.APPROVE_CLASS, now=NOW)
    service = ScheduleService(pg_store, now=lambda: NOW)
    schedule_id = _add_due(service.store, binding=key)
    due = service.store.claim_due(now=NOW)[0]
    if prior is ScheduleRunStatus.WAITING:
        # An expired notify window must retain its deadline across admission failure.
        from msx_agent.plan.policy import NotifyWindow

        pg_store.approvals().grant(
            key,
            "alex",
            now=NOW,
            expires_at=NOW + timedelta(days=30),
            autonomy=AutonomyLevel.NOTIFY_WINDOW,
            granted_scope=pg_store.approvals().find(key).granted_scope,
            notify_window=NotifyWindow(minutes=1),
        )
        due.status = prior
        due.execute_after = NOW
        # Its warning reached someone: the window's end executes it.
        _notify_by_webhook(pg_store)
        told = pg_store.notifier().notify(["Cancel before NOW"], scenario=f"schedule:{schedule_id}")
        due.notice_keys = [entry.dedup_key for entry in told]
        service.store.update_run(due, now=NOW)
    original_connection = pg_store.backend.connection

    @contextmanager
    def short_timeout():
        with original_connection() as conn:
            conn.execute("SET lock_timeout = '100ms'")
            yield conn

    monkeypatch.setattr(pg_store.backend, "connection", short_timeout)
    original_execute = service._execute
    original_authorize = ExecutionStore.authorize_and_reserve
    with psycopg.connect(pg_store.backend.url, autocommit=True) as remote:
        if busy == "dispatch":
            remote.execute("SELECT pg_advisory_lock(hashtext('msx:dispatch'))")
        elif busy == "pool":

            def pool_unavailable(*_args, **_kwargs):
                raise PoolTimeout("temporary pool contention")

            monkeypatch.setattr(service, "_execute", pool_unavailable)
        else:

            def claim_pool_unavailable(*_args, **_kwargs):
                raise PoolTimeout("temporary pool contention after execution claim")

            monkeypatch.setattr(ExecutionStore, "authorize_and_reserve", claim_pool_unavailable)
        if busy == "dispatch":
            # Dispatch now fences the claim itself. Contention leaves the due
            # run untouched and reports a retry before any processor owns it.
            # A caller's deadline bounds the lock wait; a short one keeps the test quick.
            with deadline(0.2, "the test's wait"), pytest.raises(psycopg.errors.LockNotAvailable):
                service.tick()
        else:
            [deferred] = service.tick()
            assert deferred.id == due.id and deferred.status is prior
        retained = service.store.get_run(due.id)
        assert retained.processing_token is None and retained.lease_until is None
        assert retained.processing_started_at is None and retained.processing_from is None
        assert retained.completed_at is None
        assert retained.execute_after == due.execute_after
        canonical = pg_store.execution().store.list()
        if busy == "claimed-execution":
            assert len(canonical) == 1 and canonical[0].status is ExecutionStatus.QUEUED
            assert canonical[0].first_write_at is None
        else:
            assert canonical == []
    monkeypatch.setattr(service, "_execute", original_execute)
    monkeypatch.setattr(ExecutionStore, "authorize_and_reserve", original_authorize)
    [finished] = service.tick()
    assert finished.id == due.id and finished.status is ScheduleRunStatus.VERIFIED
    assert len(service.store.list_runs(schedule_id)) == 1
    assert len(pg_store.execution().store.list()) == 1
    assert service.tick() == []


def test_transient_schedule_heartbeat_failure_does_not_end_renewals(pg_store, monkeypatch):
    service = ScheduleService(pg_store, now=lambda: NOW + timedelta(seconds=30))
    service.store.add(
        ScheduleCreate(
            timezone="UTC", params={}, cadence="* * * * *", created_by=ADMIN, run_now=True
        ),
        now=NOW,
    )
    due = service.store.claim_due(now=NOW)[0]
    claimed = service.store.claim_processing(due.id, now=NOW)
    renewed = Event()
    original = service.store.heartbeat
    attempts = []

    def heartbeat(*args, **kwargs):
        attempts.append(kwargs["now"])
        if len(attempts) == 1:
            raise PoolTimeout("transient renewal outage")
        original(*args, **kwargs)
        renewed.set()

    def process(run, _now):
        assert renewed.wait(2)
        assert service.store.get_run(run.id).lease_until == NOW + timedelta(seconds=90)
        return run

    monkeypatch.setattr(schedule_runner, "HEARTBEAT_SECONDS", 0.01)
    monkeypatch.setattr(service.store, "heartbeat", heartbeat)
    monkeypatch.setattr(service, "_process_claimed", process)
    service._process(claimed, NOW)
    assert len(attempts) >= 2


def test_busy_verification_never_releases_post_write_run_to_competing_schedule(
    pg_store, monkeypatch
):
    from test_schedules import _add_due, _grant

    key = _grant(pg_store, AutonomyLevel.APPROVE_CLASS, now=NOW)
    service = ScheduleService(pg_store, now=lambda: NOW)
    schedule_id = _add_due(service.store, binding=key)
    _add_due(service.store, binding=key)
    original_verify = PlanExecutionCoordinator.verify
    original_post = FakeTenantClient.post
    attempts, writes = [], []

    def verify(execution, *args, **kwargs):
        attempts.append(args)
        if len(attempts) == 1:
            raise PoolTimeout("temporary verification contention")
        return original_verify(execution, *args, **kwargs)

    def post(client, *args, **kwargs):
        writes.append(args[0])
        return original_post(client, *args, **kwargs)

    monkeypatch.setattr(PlanExecutionCoordinator, "verify", verify)
    monkeypatch.setattr(FakeTenantClient, "post", post)
    deferred, finished = service.tick()
    assert deferred.status is ScheduleRunStatus.FAILED
    assert "PoolTimeout" in deferred.note
    assert (
        pg_store.execution().store.get(deferred.execution_run_id).status is ExecutionStatus.EXECUTED
    )
    sent = list(writes)
    assert sent
    assert finished.id != deferred.id and finished.status is ScheduleRunStatus.VERIFIED
    assert service.tick() == []
    assert writes == sent and len(attempts) == 2
    assert len(service.store.list_runs(schedule_id)) == 1


def test_repeated_stop_signals_do_not_extend_drain_budget(monkeypatch):
    armed = []

    def send_signals(**_kwargs):
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        signal.getsignal(signal.SIGINT)(signal.SIGINT, None)

    monkeypatch.setattr(worker, "run", send_signals)
    monkeypatch.setattr(signal, "setitimer", lambda _which, seconds: armed.append(seconds))
    worker.main()
    assert armed == [50, 0]


@pytest.mark.parametrize("pending", ["cron", "waiting", "schedule_lease", "execution_lease"])
def test_next_delay_wakes_for_due_cron_wait_and_lease(pg_store, pending):
    schedules = pg_store.schedules()
    assert worker.next_delay(pg_store, now=NOW) == worker.IDLE_CEILING
    if pending == "execution_lease":
        plan = _plan(pg_store, human=True)
        execution = PlanExecutionCoordinator(pg_store, now=lambda: NOW)
        run = execution.submit(plan.plan_id, "portal")
        assert worker.next_delay(pg_store, now=NOW) == 0.1
        execution.store.claim(run.run_id)
        # The worker wakes as the lease lapses, to recover a run whose owner died.
        lapsing = NOW + LEASE - timedelta(seconds=20)
        assert worker.next_delay(pg_store, now=lapsing) == 20
        return
    else:
        schedules.add(
            ScheduleCreate(
                timezone="UTC",
                params={},
                cadence="* * * * *",
                created_by=ADMIN,
                run_now=pending != "cron",
            ),
            now=NOW,
        )
        if pending != "cron":
            due = schedules.claim_due(now=NOW)[0]
            claimed = schedules.claim_processing(due.id, now=NOW)
            if pending == "waiting":
                claimed.status = ScheduleRunStatus.WAITING
                claimed.execute_after = NOW + timedelta(seconds=50)
                schedules.update_run(claimed, now=NOW)
    assert worker.next_delay(pg_store, now=NOW + timedelta(seconds=40)) == (
        10 if pending == "waiting" else 20
    )


def test_next_delay_with_only_an_awaited_result_is_the_time_until_its_next_read(pg_store):
    # Regression: an executed run awaiting its device's report counted as due now, so the
    # worker slept 0.1 s between ticks that each read Microsoft again.
    from test_schedules import _add_due, _grant

    pg_store.live.tenant.hold_remediation_reports()
    key = _grant(pg_store, AutonomyLevel.APPROVE_CLASS, now=NOW)
    service = ScheduleService(pg_store, now=lambda: NOW)
    _add_due(service.store, binding=key)
    [awaiting] = service.tick(now=NOW)
    assert awaiting.status is ScheduleRunStatus.CLAIMED

    assert worker.next_delay(pg_store, now=NOW + timedelta(seconds=1)) == worker.IDLE_CEILING
    assert worker.next_delay(pg_store, now=awaiting.verify_after - timedelta(seconds=30)) == 30


def test_sigterm_process_finishes_its_step_checkpoints_and_exits(pg_store, tmp_path):
    plan = _plan(pg_store, human=True)
    run = pg_store.execution().submit(plan.plan_id, "portal")
    barrier = tmp_path / "first-write"
    # The worker process acts on the fake tenant behind the same seam as conftest's.
    code = """
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from fake_entra import TENANT
from fake_tenant.client import DATA_DIR, FakeTenantClient
from msx_agent.store import TenantStore
import msx_agent.worker as worker
from msx_agent.worker import main
worker.install_m365 = lambda store: None  # no Microsoft wiring: the fake tenant only
TenantStore.client = lambda self, *, writes=False: FakeTenantClient(
    DATA_DIR, self.data_dir / "fake_tenant_state.json"
)
TenantStore.acting_tenant = lambda self: TENANT
TenantStore.tenant_live = lambda self, connection: True
original = FakeTenantClient.post
def post(client, *args, **kwargs):
    result = original(client, *args, **kwargs)
    Path(sys.argv[1]).touch()
    time.sleep(0.5)
    return result
FakeTenantClient.post = post
main()
"""
    env = {**os.environ, "DATABASE_URL": pg_store.backend.url, "MSX_PORTAL_DATA": str(tmp_path)}
    process = subprocess.Popen(
        [sys.executable, "-c", code, str(barrier), os.path.dirname(__file__)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 15
        while not barrier.exists():
            assert process.poll() is None, process.communicate()
            if time.monotonic() >= deadline:
                process.kill()
                raise AssertionError(process.communicate(timeout=5))
            time.sleep(0.01)
        started = time.monotonic()
        process.send_signal(signal.SIGTERM)
        output = process.communicate(timeout=10)
        assert process.returncode == 0, output
        assert time.monotonic() - started < 10
        retained = pg_store.execution().store.get(run.run_id)
        assert retained.status is ExecutionStatus.EXECUTED
        assert retained.checkpoint_step == len(plan.steps) - 1
        assert all(step.execution is not None for step in pg_store.load(plan.plan_id).steps)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)


def test_once_tick_failure_is_visible_and_owned_pool_is_closed(pg_store, monkeypatch):
    def fail(*_args):
        raise RuntimeError("fixture database unavailable")

    monkeypatch.setattr(pg_store.backend, "tick_worker", fail)
    with pytest.raises(RuntimeError, match="unavailable"):
        worker.run(once=True, store_factory=lambda: pg_store)
    assert pg_store.backend.pool.closed
