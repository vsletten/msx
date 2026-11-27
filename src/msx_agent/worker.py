"""Lease recovery and scheduling, with no database connection during idle sleep."""

from __future__ import annotations

import logging
import signal
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from msx_agent.fleet import inventory, signin_history
from msx_agent.hosting import IDLE_CEILING, POD_GRACE_SECONDS, POLL_SECONDS
from msx_agent.m365.runtime import install_m365
from msx_agent.plan.execution import ExecutionStatus, PlanExecutionCoordinator
from msx_agent.schedule import ScheduleRunStatus, ScheduleService
from msx_agent.store import TenantStore
from msx_agent.workflow import workflow_events

LOGGER = logging.getLogger(__name__)


def next_delay(store: TenantStore, *, now: datetime | None = None) -> float:
    now = now or datetime.now(UTC)
    due = [s.next_run for s in store.schedules().list() if s.enabled]
    for run in store.schedules().list_runs():
        if run.status is ScheduleRunStatus.WAITING and run.execute_after is not None:
            due.append(run.execute_after)
        elif run.status is ScheduleRunStatus.PROCESSING:
            due.append(
                run.lease_until
                or (
                    run.processing_started_at + timedelta(seconds=store.schedules().lease_seconds)
                    if run.processing_started_at
                    else now
                )
            )
        elif run.status is ScheduleRunStatus.CLAIMED:
            # An executed run awaiting its device's result is due at its next read.
            due.append(run.verify_after or now)
    for run in store.execution().store.list():
        if run.status is ExecutionStatus.QUEUED:
            due.append(now)
        elif run.status is ExecutionStatus.RUNNING:
            due.append(run.lease_expires_at or now)
    # A notification still to send, or one whose sender's claim lapses.
    notification = store.notifier().next_due()
    if notification is not None:
        due.append(notification)
    # A small floor avoids spinning on equal clocks and retryable refusals.
    return max(0.1, min([IDLE_CEILING, *((at - now).total_seconds() for at in due)]))


def tick(store: TenantStore, worker: str, stop: threading.Event) -> float:
    if not store.backend.uses_postgres:
        raise ValueError("msx worker requires Postgres; configure DATABASE_URL")
    store.backend.tick_worker(worker)
    PlanExecutionCoordinator(store, should_stop=stop.is_set).recover()
    if not stop.is_set():
        # Notifications still to send, before the schedules: a warning goes out
        # before the change it warns of.
        store.notifier().deliver_pending()
    if not stop.is_set():
        ScheduleService(store, should_stop=stop.is_set).tick()
    store.backend.tick_worker(worker)
    return next_delay(store)


def failure_delay(failures: int) -> float:
    """The wait after ``failures`` consecutive failed ticks: doubling from a poll."""
    return min(IDLE_CEILING, POLL_SECONDS * 2 ** max(0, failures - 1))


def run(
    *,
    once: bool = False,
    store_factory: Callable[[], TenantStore] = TenantStore,
    stop: threading.Event | None = None,
    read_in_background: bool = False,
) -> None:
    stop = stop or threading.Event()
    worker = f"worker-{uuid.uuid4().hex}"
    failures = 0
    if read_in_background and not once:
        # Its own loop, stores and database pool: a long day's read never holds up this
        # loop's sends, and neither loop closes the other's pool.
        threading.Thread(
            target=signin_history.run,
            args=(signin_history.own_store, stop),
            name="msx-signin-history",
            daemon=True,
        ).start()
        # The inventory sync's own loop too: a pass waits on Intune's export until it's built.
        threading.Thread(
            target=inventory.run,
            args=(inventory.own_store, stop),
            name="msx-inventory",
            daemon=True,
        ).start()
    while not stop.is_set():
        store = store_factory()
        delay = IDLE_CEILING
        try:
            # The web app's live wiring (D7): grant and scheduled tenant work
            # runs as its grantor here too, or fails closed without it.
            install_m365(store)
            with workflow_events():
                delay = tick(store, worker, stop)
            failures = 0
        except Exception:
            if once or not store.backend.uses_postgres:
                raise
            failures += 1
            delay = failure_delay(failures)
            LOGGER.exception("worker tick failed; retrying in %.0f s", delay)
        finally:
            # A fresh store/pool is selected next tick. No socket remains to
            # prevent database suspension while the worker waits.
            if store.m365 is not None:
                store.m365.close()
            store.backend.close()
        if once:
            return
        stop.wait(delay)


def main(*, once: bool = False) -> None:
    stop = threading.Event()

    def terminate(_signal, _frame):
        if stop.is_set():
            return
        stop.set()
        # Before writes, stop at the next step; after writes, finish the plan.
        # A blocked external call is still bounded by the platform drain budget;
        # durable intent plus the expired lease makes a forced exit recoverable.
        # Exit ten seconds before the platform's SIGKILL, so the exit is ours.
        signal.setitimer(signal.ITIMER_REAL, POD_GRACE_SECONDS - 10)

    previous = {sig: signal.signal(sig, terminate) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        run(once=once, stop=stop, read_in_background=True)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
