"""Restart-safe schedule execution through the existing plan lifecycle."""

from __future__ import annotations

import contextvars
import json
import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID
from zoneinfo import ZoneInfo

from psycopg.errors import LockNotAvailable
from psycopg_pool import PoolTimeout

from msx_agent.hosting import LEASE_SECONDS
from msx_agent.m365.context import acting_connection
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired, TokenUnavailable
from msx_agent.monitor.notify import NO_DELIVERING_CHANNEL, OutboxEntry, delivered_after
from msx_agent.plan.artifact import PlanArtifact, PlanStatus
from msx_agent.plan.execution import (
    CREATOR_REAUTH,
    GRANTOR_REAUTH,
    ExecutionFailureKind,
    ExecutionRun,
    ExecutionStatus,
    PlanExecutionCoordinator,
)
from msx_agent.plan.policy import AutonomyLevel, class_key
from msx_agent.plan.runner import ResultNotReported, VerificationPending
from msx_agent.playbooks import remediation_dispatch
from msx_agent.schedule.model import (
    NotifyMode,
    Schedule,
    ScheduleRun,
    ScheduleRunStatus,
    plan_id_for_run,
)
from msx_agent.store import TenantStore
from msx_agent.verbs.intune_actions import read_scope_tag_ids
from msx_agent.workflow import workflow_events

Clock = Callable[[], datetime]
# Renew at a quarter of the lease, so three renewals can fail before it lapses.
HEARTBEAT_SECONDS = LEASE_SECONDS / 4
# The laptop timer (no worker) checks twice per cron minute, so each minute's
# occurrence is seen within it.
TIMER_INTERVAL_SECONDS = 30.0
# An executed run whose device hasn't reported is read again one Intune Management Extension
# check-in later, not on every tick. Learn gives no time for the on-demand run itself: "When a
# script is set to run once, the results are reported after the script runs", and the client
# retrieves Remediation policy "Once every 8 hours", besides after a restart or a sign-in
# (https://learn.microsoft.com/intune/device-management/tools/deploy-remediations). "The IME
# checks for new or updated installations with Intune services every 8 hours."
# (https://learn.microsoft.com/intune/device-management/tools/management-extension-windows)
IME_CHECKIN = timedelta(hours=8)


class ScheduleService:
    """Claims durable ticks, creates deterministic plans, and resumes after restart."""

    def __init__(
        self,
        portal: TenantStore,
        *,
        now: Clock | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> None:
        self.portal = portal
        self.store = portal.schedules()
        self._clock = now or (lambda: datetime.now(UTC))
        self.should_stop = should_stop or (lambda: False)

    def _current_time(self, floor: datetime) -> datetime:
        # An explicit future tick remains a valid test/replay clock. Production
        # always advances past its earlier due-time snapshot as work proceeds.
        return max(floor, _aware(self._clock()))

    def tick(
        self, *, now: datetime | None = None, schedule_id: str | None = None
    ) -> list[ScheduleRun]:
        # Claim under the same boundary as run-now admission. A background
        # worker must not lease a newly created run and then wait on the HTTP
        # caller's dispatch lock while that caller reports unfinished work.
        # Notifications go out once dispatch is released: a slow channel never holds it.
        with delivered_after(), self.portal.backend.locks.mutex("dispatch"):
            return self._tick_locked(now=now, schedule_id=schedule_id)

    def stopping_with(self, should_stop: Callable[[], bool]) -> ScheduleService:
        """This service on the same store and clock, stopping when ``should_stop`` says."""
        return ScheduleService(self.portal, now=self._clock, should_stop=should_stop)

    def _tick_locked(self, *, now: datetime | None, schedule_id: str | None) -> list[ScheduleRun]:
        observed = _aware(now or self._clock())
        processed: list[ScheduleRun] = []
        # Resume durable claims and expired notify windows before claiming new ticks.
        for run in self.store.list_runs():
            if schedule_id is not None and run.schedule_id != schedule_id:
                continue
            if self.should_stop():
                return processed
            current = self._current_time(observed)
            if run.status is ScheduleRunStatus.WAITING and (
                run.execute_after is None or current < run.execute_after
            ):
                continue
            if run.status is ScheduleRunStatus.CLAIMED and (
                run.verify_after is not None and current < run.verify_after
            ):
                continue  # awaiting its device's result: not read again before then
            if run.status in {
                ScheduleRunStatus.CLAIMED,
                ScheduleRunStatus.WAITING,
                ScheduleRunStatus.PROCESSING,
            }:
                claimed = self.store.claim_processing(run.id, now=current)
                if claimed is not None:
                    processed.append(self._process(claimed, current))
        existing = {run.id for run in processed}
        for run in self.store.claim_due(now=self._current_time(observed), schedule_id=schedule_id):
            if self.should_stop():
                break
            if run.id not in existing:
                current = self._current_time(observed)
                claimed = self.store.claim_processing(run.id, now=current)
                if claimed is not None:
                    processed.append(self._process(claimed, current))
        return processed

    def cancel_pending(
        self,
        schedule_id: str,
        run_id: str,
        *,
        by: str,
        now: datetime | None = None,
    ) -> bool:
        observed = _aware(now or self._clock())
        canceled = self.store.cancel(schedule_id, run_id, by=by, now=observed)
        if canceled.status is not ScheduleRunStatus.CANCELED or canceled.canceled_at != observed:
            return False
        if canceled.plan_id:
            plan = self.portal.load(canceled.plan_id)
            if plan.status in {PlanStatus.PROPOSED, PlanStatus.DRY_RUN, PlanStatus.APPROVED}:
                plan.reject(by, f"scheduled run {run_id} canceled during notify window")
                self.portal.save(plan)
        self._notify(
            [f"Canceled schedule {schedule_id} run {run_id} by {by}; no writes executed"],
            schedule_id,
        )
        return True

    def _process(self, run: ScheduleRun, now: datetime) -> ScheduleRun:
        if not self.portal.backend.uses_postgres:
            return self._process_acting(run, now)
        stop = threading.Event()
        token = run.processing_token

        def renew():
            while not stop.wait(HEARTBEAT_SECONDS):
                try:
                    self.store.heartbeat(run.id, token, now=self._current_time(now))
                except ValueError:
                    logging.getLogger(__name__).warning("schedule heartbeat lost ownership")
                    return
                except Exception:
                    logging.getLogger(__name__).exception("schedule heartbeat failed; retrying")

        heartbeat = threading.Thread(target=renew, name="msx-schedule-heartbeat", daemon=True)
        heartbeat.start()
        try:
            return self._process_acting(run, now)
        finally:
            stop.set()
            heartbeat.join(timeout=3)

    def _process_acting(self, run: ScheduleRun, now: datetime) -> ScheduleRun:
        """Act as the schedule's Microsoft connection; fail closed without one."""

        runtime = self.portal.m365
        if runtime is None:
            # No Microsoft tenant here (e.g. a laptop): nothing to act on.
            from msx_agent.store import TenantUnavailable

            return self._failed(run, now, str(TenantUnavailable()))
        try:
            connection = self._scheduled_connection(run)
            if connection is None or not runtime.live(connection):
                return self._authorization_failed(run, now)
        except Exception as exc:  # fail or release this run, never leave it claimed
            return self._lifecycle_failed(run, now, exc)
        token = acting_connection.set(connection)
        try:
            # No deadline spans the run: the heartbeat renews the lease, so a healthy
            # run may take longer than one lease. Each Microsoft call gets graph.live's
            # own bound (EDGE_REQUEST_TIMEOUT_S, when no caller declared one), so a call
            # that never answers can't hold the run for good.
            return self._process_claimed(run, now)
        finally:
            acting_connection.reset(token)

    def _scheduled_connection(self, run: ScheduleRun):
        """The grantor's recorded connection; with no standing grant, the schedule's creator."""

        runtime = self.portal.m365
        assert runtime is not None
        schedule = self.store.get(run.schedule_id)
        if schedule.binding is not None:
            grant = self.portal.approvals().find(schedule.binding)
            if grant is not None:
                if not grant.m365_connection_id:
                    return None
                return runtime.connections.by_id(grant.m365_connection_id)
        if schedule.created_by_id is None:
            return None
        return runtime.connections.get(UUID(schedule.created_by_id))

    def _process_claimed(self, run: ScheduleRun, now: datetime) -> ScheduleRun:
        try:
            schedule = self.store.get(run.schedule_id)
            plan = self._load_or_create_plan(schedule, run, now)
            now = self._current_time(now)
            if plan.status is PlanStatus.EXECUTED:
                # Dispatched on an earlier tick and not yet reported: read the result
                # again. Its writes are done, so no grant is rechecked or reserved.
                return self._verify_dispatched(run, plan, now)
            if run.processing_from is ScheduleRunStatus.WAITING:
                if run.execute_after is None or now < run.execute_after:
                    return run
                grant = self._covering_grant(schedule, run, plan, now)
                if grant is None or grant.autonomy is not AutonomyLevel.NOTIFY_WINDOW:
                    return self._park(
                        run,
                        plan,
                        now,
                        "notify-window grant expired or no longer covers the plan",
                    )
                notifier = self.portal.notifier()
                if not notifier.told(run.notice_keys):
                    # The window's promise is that people heard first: no send landed.
                    return self._park(run, plan, now, _nobody_told(notifier, run.notice_keys))
                return self._execute(
                    run,
                    plan,
                    now,
                    approval_actor=(
                        f"policy:notify-window grant={grant.class_key} human={grant.granted_by}"
                    ),
                )

            grant = self._covering_grant(schedule, run, plan, now)
            now = self._current_time(now)
            if grant is None or grant.autonomy is AutonomyLevel.APPROVE_EACH:
                return self._park(run, plan, now, "needs your approval")
            if grant.autonomy is AutonomyLevel.NOTIFY_WINDOW:
                if grant.notify_window is None:  # no cancel window was chosen
                    return self._park(run, plan, now, "needs your approval")
                if not self.portal.notifier().ready_channels():
                    # Nobody would hear of the change before it runs.
                    return self._park(run, plan, now, NO_DELIVERING_CHANNEL)
                run.status = ScheduleRunStatus.WAITING
                run.processing_from = None
                run.processing_started_at = None
                run.execute_after = now + grant.notify_window.duration
                run.note = (
                    f"DRY-RUN manifest notified; cancel before {run.execute_after.isoformat()}"
                )
                self.store.update_run(run, now=now)
                notices = self._notify(
                    [
                        self._manifest(plan),
                        (
                            f"Cancel link: /api/schedules/{schedule.id}/runs/{run.id}/cancel "
                            f"(before {run.execute_after.isoformat()})"
                        ),
                    ],
                    schedule.id,
                )
                if not notices:
                    return self._park(run, plan, now, NO_DELIVERING_CHANNEL)
                # Waiting with no keys recorded (a crash just here) parks at the window's
                # end: nobody is shown to have been told.
                run.notice_keys = [entry.dedup_key for entry in notices]
                return self.store.update_run(run, now=now)
            if grant.autonomy in {AutonomyLevel.APPROVE_CLASS, AutonomyLevel.AUTONOMOUS}:
                return self._execute(
                    run,
                    plan,
                    now,
                    approval_actor=(
                        f"policy:{grant.autonomy.value} grant={grant.class_key} "
                        f"human={grant.granted_by}"
                    ),
                )
            return self._park(run, plan, now, "unsupported grant rung")
        except AuthorizationExpired:
            # Usually the dry run's first read: the same shape as no connection.
            return self._authorization_failed(run, now)
        except ApiNotGranted as exc:
            # Not retryable: every tick would meet the same refusal until an admin acts.
            return self._api_not_granted(run, now, exc)
        except Exception as exc:
            return self._lifecycle_failed(run, now, exc)

    def _lifecycle_failed(self, run: ScheduleRun, now: datetime, exc: Exception) -> ScheduleRun:
        if isinstance(exc, (LockNotAvailable, PoolTimeout, TokenUnavailable)):
            unwritten = run.execution_started_at is None
            if run.execution_run_id is not None:
                canonical = self.portal.execution().store.get(run.execution_run_id)
                unwritten = canonical.first_write_at is None and canonical.status in {
                    ExecutionStatus.QUEUED,
                    ExecutionStatus.RUNNING,
                }
            if unwritten:
                return self.store.release_processing(
                    run.id, run.processing_token, now=self._current_time(now)
                )
            # Releasing after effects would reopen the execute/verify
            # evidence race. Keep the explicit failure for inspection;
            # the canonical executed record is never replayed here.
        return self._failed(run, now, f"scheduled lifecycle failed: {type(exc).__name__}: {exc}")

    def _authorization_failed(self, run: ScheduleRun, now: datetime) -> ScheduleRun:
        step = GRANTOR_REAUTH if self.store.get(run.schedule_id).binding else CREATOR_REAUTH
        note = f"{ExecutionFailureKind.AUTHORIZATION_EXPIRED.value}: {step}"
        return self._failed(run, now, note, notice=f"Scheduled run {run.id} did not run: {note}")

    def _api_not_granted(self, run: ScheduleRun, now: datetime, exc: ApiNotGranted) -> ScheduleRun:
        note = f"api_not_granted: {exc.reason}; next: {exc.next_step}"
        return self._failed(run, now, note, notice=f"Scheduled run {run.id} did not run: {note}")

    def _failed(
        self, run: ScheduleRun, now: datetime, note: str, *, notice: str | None = None
    ) -> ScheduleRun:
        run.status = ScheduleRunStatus.FAILED
        run.completed_at = now
        run.processing_from = None
        run.processing_started_at = None
        run.note = note
        self.store.update_run(run, now=self._current_time(now))
        self._notify([notice or note], run.schedule_id)
        return run

    def _load_or_create_plan(
        self, schedule: Schedule, run: ScheduleRun, now: datetime
    ) -> PlanArtifact:
        plan_id = plan_id_for_run(run.id)
        try:
            plan = self.portal.load(plan_id)
        except KeyError as exc:
            if schedule.scenario_id != "remediation-dispatch":
                raise ValueError(
                    f"unsupported scheduled scenario {schedule.scenario_id!r}"
                ) from exc
            plan = remediation_dispatch.build_plan(
                **schedule.params,
                now=run.scheduled_for,
                plan_id=plan_id,
                provenance=f"schedule:{schedule.id}",
                client=self.portal.client(),
            )
            self.portal.save(plan)
        if plan.status is PlanStatus.PROPOSED:
            remediation_dispatch.run_dry_run(self.portal.client(), plan)
            self.portal.save(plan)
        run.plan_id = plan.plan_id
        self.store.update_run(run, now=now)
        return plan

    def _covering_grant(
        self,
        schedule: Schedule,
        run: ScheduleRun,
        plan: PlanArtifact,
        now: datetime,
    ):
        if schedule.binding is None or schedule.binding != class_key(plan):
            return None
        grant = self.portal.approvals().find(schedule.binding)
        if grant is None:
            return None
        scope = grant.granted_scope
        if scope is not None and scope.scope_tag is not None:
            device_id = plan.subject_device_id
            if device_id is None:
                return None
            tags = read_scope_tag_ids(
                self.portal.client(), device_id, purpose="evaluate standing-grant device scope tag"
            )
            if scope.scope_tag not in tags:
                return None
        local_now = self._current_time(now).astimezone(ZoneInfo(self.portal.grant_timezone(grant)))
        if not grant.covers(plan, local_now, targets_used_today=0):
            return None
        return grant

    def _execute(
        self,
        run: ScheduleRun,
        plan: PlanArtifact,
        now: datetime,
        *,
        approval_actor: str,
    ) -> ScheduleRun:
        # deviceRunStates is a latest-result view. Keep another remediation
        # from replacing this run's evidence between execute and verify.
        with self.portal.backend.locks.mutex("dispatch"):
            return self._execute_and_verify(run, plan, now, approval_actor=approval_actor)

    def _execute_and_verify(
        self,
        run: ScheduleRun,
        plan: PlanArtifact,
        now: datetime,
        *,
        approval_actor: str,
    ) -> ScheduleRun:
        del approval_actor  # Structured grant provenance is recorded by the coordinator.
        now = self._current_time(now)
        run.execution_started_at = run.execution_started_at or now
        execution = PlanExecutionCoordinator(
            self.portal,
            should_stop=self.should_stop,
            now=lambda: self._current_time(now),
        )
        schedule = self.store.get(run.schedule_id)
        submitted = execution.submit(
            plan.plan_id,
            source="scheduler",
            grant_class_key=schedule.binding,
        )
        run.execution_run_id = submitted.run_id
        run.grant_class_key = submitted.grant_class_key
        run.grant_id = submitted.grant_id
        run.grant_version = submitted.grant_version
        self.store.update_run(run, now=now)
        canonical = execution.execute(
            plan.plan_id,
            source="scheduler",
            grant_class_key=schedule.binding,
            recover=submitted.status is ExecutionStatus.RUNNING,
        )
        run.execution_run_id = canonical.run_id
        run.grant_class_key = canonical.grant_class_key
        run.grant_id = canonical.grant_id
        run.grant_version = canonical.grant_version
        run.reserved_targets = canonical.reserved_targets
        run.policy_local_date = canonical.policy_local_date
        if canonical.status is ExecutionStatus.EXECUTED:
            try:
                canonical = execution.verify(plan.plan_id, source="scheduler")
            except ResultNotReported as unreported:
                return self._not_reported(run, plan, now, str(unreported))
            except VerificationPending as pending:
                return self._await_result(run, plan, now, str(pending), notify=True)
        plan = self.portal.load(plan.plan_id)
        if canonical.status in {ExecutionStatus.QUEUED, ExecutionStatus.RUNNING}:
            run.status = ScheduleRunStatus.PROCESSING
            run.note = f"canonical execution {canonical.run_id} remains {canonical.status.value}"
            self.store.update_run(run, now=now)
            return run
        if (
            canonical.status is ExecutionStatus.FAILED
            and canonical.failure_kind is ExecutionFailureKind.REFUSED
            and canonical.first_write_at is None
        ):
            return self._park(
                run,
                plan,
                now,
                f"was refused before writes: {canonical.error}; next: {canonical.legal_next_step}",
            )
        return self._finish(run, plan, canonical, now)

    def _verify_dispatched(
        self, run: ScheduleRun, plan: PlanArtifact, now: datetime
    ) -> ScheduleRun:
        """Read the outcome of a run whose writes went out on an earlier tick."""
        execution = PlanExecutionCoordinator(
            self.portal,
            should_stop=self.should_stop,
            now=lambda: self._current_time(now),
        )
        try:
            canonical = execution.verify(plan.plan_id, source="scheduler")
        except ResultNotReported as unreported:
            return self._not_reported(run, plan, now, str(unreported))
        except VerificationPending as pending:
            return self._await_result(run, plan, now, str(pending), notify=False)
        return self._finish(run, self.portal.load(plan.plan_id), canonical, now)

    def _not_reported(
        self, run: ScheduleRun, plan: PlanArtifact, now: datetime, reason: str
    ) -> ScheduleRun:
        """Executed, and never reported within the tenant's bound: stop reading it.

        Not failed: the plan stays executed, and verifying it later still records the
        device's result."""
        run.status = ScheduleRunStatus.NOT_REPORTED
        run.completed_at = now
        run.processing_from = None
        run.processing_started_at = None
        run.note = f"Plan {plan.plan_id} executed. {reason}"
        self.store.update_run(run, now=now)
        self._notify(
            [f"Schedule {run.schedule_id} run {run.id}: {run.note}", self._manifest(plan)],
            run.schedule_id,
        )
        return run

    def _await_result(
        self, run: ScheduleRun, plan: PlanArtifact, now: datetime, reason: str, *, notify: bool
    ) -> ScheduleRun:
        """Executed, outcome not yet reported: back to claimed, read again at verify_after.

        Neither failed nor uncertain: the plan stays executed and verifiable, and verifying
        it from the plan reads it at any time."""
        now = self._current_time(now)
        run.status = ScheduleRunStatus.CLAIMED
        run.processing_from = None
        run.processing_started_at = None
        run.verify_after = now + IME_CHECKIN
        run.note = (
            f"Plan {plan.plan_id} executed. {reason} The scheduler reads it again at "
            f"{run.verify_after.isoformat()}, one Intune Management Extension check-in later."
        )
        self.store.update_run(run, now=now)
        if notify:
            self._notify(
                [f"Schedule {run.schedule_id} run {run.id}: {run.note}", self._manifest(plan)],
                run.schedule_id,
            )
        return run

    def _finish(
        self,
        run: ScheduleRun,
        plan: PlanArtifact,
        canonical: ExecutionRun,
        now: datetime,
    ) -> ScheduleRun:
        run.status = (
            ScheduleRunStatus.VERIFIED
            if canonical.status is ExecutionStatus.VERIFIED
            else ScheduleRunStatus.FAILED
        )
        run.completed_at = now
        if canonical.status is ExecutionStatus.UNCERTAIN:
            run.note = (
                f"canonical run {canonical.run_id} has an uncertain external outcome; "
                f"{canonical.error}; refusing to dispatch it twice. "
                f"Next: {canonical.legal_next_step}"
            )
        else:
            run.note = (
                f"plan {plan.plan_id} finished as {plan.status.value} "
                f"via canonical run {canonical.run_id}"
            )
        run.processing_from = None
        run.processing_started_at = None
        self.store.update_run(run, now=now)
        self._notify(
            [
                f"Schedule {run.schedule_id} run {run.id}: {run.note}",
                self._manifest(plan),
            ],
            run.schedule_id,
        )
        return run

    def _park(
        self,
        run: ScheduleRun,
        plan: PlanArtifact,
        now: datetime,
        reason: str,
    ) -> ScheduleRun:
        run.status = ScheduleRunStatus.PROPOSED
        run.note = f"Plan {plan.plan_id} {reason}; dry-run is preserved for human review"
        run.processing_from = None
        run.processing_started_at = None
        self.store.update_run(run, now=now)
        self._notify([run.note, self._manifest(plan)], run.schedule_id)
        return run

    @staticmethod
    def _manifest(plan: PlanArtifact) -> str:
        writes = [
            json.loads(request.model_dump_json())
            for step in plan.steps
            if step.dry_run is not None
            for request in step.dry_run.planned_writes
        ]
        return "DRY-RUN manifest: " + json.dumps(
            {"plan_id": plan.plan_id, "provenance": plan.provenance, "writes": writes},
            sort_keys=True,
            separators=(",", ":"),
        )

    def _notify(self, events: list[str], schedule_id: str) -> list[OutboxEntry]:
        try:
            mode = self.store.get(schedule_id).notify
        except KeyError:
            mode = NotifyMode.PER_EVENT
        payloads = ["\n\n".join(events)] if mode is NotifyMode.DIGEST else events
        return self.portal.notifier().notify(payloads, scenario=f"schedule:{schedule_id}")


def _nobody_told(notifier, keys: list[str]) -> str:
    """Why a notify window ended with nobody told, from what each send met."""
    met = "; ".join(
        f"{entry.channel} {entry.status}" + (f" ({entry.result})" if entry.result else "")
        for entry in notifier.outcomes(keys)
    )
    return (
        "was not executed: its notify window ended and none of its notifications reached "
        f"anyone ({met or 'none were recorded'})"
    )


class ScheduleTimer:
    """Small daemon timer owned by ``msx serve`` lifespan, and its run-now hand-off."""

    def __init__(
        self, service: ScheduleService, *, interval_seconds: float = TIMER_INTERVAL_SECONDS
    ) -> None:
        self.service = service
        self.interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._soon: set[threading.Thread] = set()
        self._soon_lock = threading.Lock()
        # Set when the portal shuts down: a tick under way pauses before its next write.
        self._closing = threading.Event()
        self._stoppable = service.stopping_with(self._closing.is_set)

    def run_soon(self, schedule_id: str) -> None:
        """Process one schedule's due run off the request, which returns at once.

        The run is claimed with a lease like any other: if this process stops
        mid-run, the worker (or the next timer tick) takes it over."""

        def run() -> None:
            try:
                with workflow_events():
                    self._stoppable.tick(schedule_id=schedule_id)
            except Exception:  # the worker or next tick retries; never kill the process
                logging.getLogger(__name__).exception("run-now tick failed")
            finally:
                with self._soon_lock:
                    self._soon.discard(threading.current_thread())

        # A fresh context: the request's deadline and identity don't follow the run,
        # so each of its calls and waits gets the per-call bound (deadline.default_deadline).
        thread = threading.Thread(
            target=contextvars.Context().run, args=(run,), name="msx-run-now", daemon=True
        )
        with self._soon_lock:
            if self._closing.is_set():
                return  # shutting down: the run stays due for the worker or next start
            self._soon.add(thread)
        thread.start()

    def drain(self, timeout: float | None = None) -> None:
        """Wait for handed-off runs (tests)."""
        with self._soon_lock:
            pending = list(self._soon)
        for thread in pending:
            thread.join(timeout)

    def close(self, timeout: float) -> None:
        """Shutdown: start nothing new, let a tick or run-now under way pause before
        its next write (a write already sent finishes), and wait for them within
        ``timeout`` in all."""
        deadline = time.monotonic() + timeout
        self._closing.set()
        self._stop.set()
        with self._soon_lock:
            pending = [*self._soon, *([self._thread] if self._thread is not None else [])]
        for thread in pending:
            thread.join(max(0.0, deadline - time.monotonic()))
        self._thread = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="msx-schedule-timer", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        with workflow_events():
            self._tick()
            while not self._stop.wait(self.interval_seconds):
                self._tick()

    def _tick(self) -> None:
        try:
            self._stoppable.tick()
        except Exception:  # a store outage must not end scheduling until restart
            logging.getLogger(__name__).exception("schedule tick failed")

    def stop(self, timeout: float | None = None) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(
                timeout=timeout if timeout is not None else max(1.0, self.interval_seconds + 1.0)
            )
            self._thread = None


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("schedule clock must be timezone-aware")
    return value.astimezone(UTC)


__all__ = ["ScheduleService", "ScheduleTimer"]
