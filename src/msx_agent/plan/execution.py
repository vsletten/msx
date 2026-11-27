"""One durable execution owner for every plan adapter.

The coordinator provides at-most-one dispatch inside this process/file-backed store
and fails closed when a crash leaves an external write outcome uncertain. It does
not claim impossible exactly-once semantics from Microsoft Graph.
"""

from __future__ import annotations

import hashlib
import math
import uuid
from collections.abc import Callable
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from psycopg.errors import LockNotAvailable
from psycopg_pool import PoolTimeout
from pydantic import BaseModel, ConfigDict, Field

from msx_agent.graph.live import EDGE_REQUEST_TIMEOUT_S, outlives_its_request
from msx_agent.graph.port import GraphPort
from msx_agent.m365.context import acting_connection
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired, TokenUnavailable
from msx_agent.monitor.notify import delivered_after
from msx_agent.persistence.file import FileJsonRepo, FileLocks
from msx_agent.persistence.protocols import (
    ExecutionLedger,
    GrantRepo,
    Locks,
    MaskedDocument,
    ScheduleRepo,
)
from msx_agent.plan import runner as plan_runner
from msx_agent.plan.artifact import ApprovalBasis, MicrosoftIdentity, PlanArtifact, PlanStatus
from msx_agent.plan.policy import AutonomyLevel, ClassApproval, class_key, plan_target_count
from msx_agent.portal.auth import Role
from msx_agent.verbs.intune_actions import read_scope_tag_ids
from msx_agent.workflow import emit

if TYPE_CHECKING:
    from msx_agent.m365.connections import M365Connection

Clock = Callable[[], datetime]

# A running execution renews its lease before and after every tenant read and as it
# dispatches each write (_ObservedClient, dispatch_write), so the lease must outlast the
# longest single bounded Graph call between renewals. Every Microsoft call, read or
# write, ends by its caller's deadline, retries and token acquisition included
# (graph.live). The only deadline msx declares is the portal request's,
# EDGE_REQUEST_TIMEOUT_S, which execute() drops; a call made with none declared gets
# that same bound for itself, so no single call is bounded more loosely.
# graph.live's transport gives each socket operation only the time left, so only DNS
# resolution or a send the peer stalls mid-buffer can run past it: an expired lease
# only makes a run a recovery candidate, and recovery takes the dispatch lock the live
# worker holds before it reclaims anything.
EXECUTION_LEASE_S = math.ceil(EDGE_REQUEST_TIMEOUT_S)


class ExecutionStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    EXECUTED = "executed"
    VERIFIED = "verified"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class ExecutionFailureKind(StrEnum):
    REFUSED = "refused"
    EXECUTION_ERROR = "execution_error"
    UNCERTAIN_WRITE = "uncertain_write"
    VERIFICATION_FAILED = "verification_failed"
    AUTHORIZATION_EXPIRED = "authorization_expired"
    # Persisted in the shared ledger, which every running version validates
    # (extra="forbid", strict enum): a new kind can only be added once no deployed
    # or rollback-target version would read it.


GRANTOR_REAUTH = "the grantor signs in to Microsoft again (the app prompts on their next visit)"
PERSON_REAUTH = "sign in to Microsoft again (the app prompts on your next visit)"
CREATOR_REAUTH = (
    "the schedule's creator signs in to Microsoft again (the app prompts on their next visit)"
)


class ExecutionTransition(BaseModel):
    from_status: ExecutionStatus
    to_status: ExecutionStatus
    at: datetime
    note: str = ""


class ExecutionRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    plan_id: str
    sources: list[str] = Field(default_factory=list)
    status: ExecutionStatus = ExecutionStatus.QUEUED
    created_at: datetime
    updated_at: datetime
    worker_token: str | None = None
    lease_expires_at: datetime | None = None
    started_at: datetime | None = None
    first_write_at: datetime | None = None
    first_write_step: int | None = None
    completed_at: datetime | None = None
    checkpoint_step: int | None = None
    plan_status: PlanStatus | None = None
    grant_class_key: str | None = None
    grant_id: str | None = None
    grant_version: int | None = None
    capacity_reserved: bool = False
    reserved_targets: int = 0
    policy_local_date: str | None = None
    failure_kind: ExecutionFailureKind | None = None
    error: str = ""
    legal_next_step: str = ""
    revision: int = 0
    transitions: list[ExecutionTransition] = Field(default_factory=list)

    def event(self, name: str, *, failed: bool = False) -> None:
        related = [f"run:{self.run_id}"]
        if self.grant_id:
            related.append(f"grant:{self.grant_id}")
        emit(name, self.plan_id, related=related, failed=failed)


class ExecutionRefused(RuntimeError):
    """A coordinator guard refused further progress."""


class GrantReservation(BaseModel):
    """A migrated reservation from the pre-coordinator scheduler ledger."""

    reservation_id: str
    grant_class_key: str
    grant_id: str | None = None
    grant_version: int | None = None
    reserved_targets: int = Field(ge=0)
    policy_local_date: str
    origin: str = "legacy-scheduler"


_TERMINAL = {
    ExecutionStatus.VERIFIED,
    ExecutionStatus.FAILED,
    ExecutionStatus.UNCERTAIN,
}
_ALLOWED_RUN_TRANSITIONS = {
    ExecutionStatus.QUEUED: {ExecutionStatus.RUNNING, ExecutionStatus.FAILED},
    ExecutionStatus.RUNNING: {
        ExecutionStatus.QUEUED,
        ExecutionStatus.EXECUTED,
        ExecutionStatus.FAILED,
        ExecutionStatus.UNCERTAIN,
    },
    ExecutionStatus.EXECUTED: {ExecutionStatus.VERIFIED, ExecutionStatus.FAILED},
    ExecutionStatus.VERIFIED: set(),
    ExecutionStatus.FAILED: set(),
    ExecutionStatus.UNCERTAIN: set(),
}


class ExecutionStore:
    """Operation-specific CAS mutations over one tenant-local execution ledger."""

    def __init__(
        self,
        path: Path,
        lock_path: Path,
        approvals_path: Path,
        schedules_path: Path | None = None,
        *,
        now: Clock | None = None,
        repo: ExecutionLedger | None = None,
        grants: GrantRepo | None = None,
        schedules: ScheduleRepo | None = None,
        locks: Locks | None = None,
        lease_seconds: int | None = None,
    ) -> None:
        self.path = Path(path)
        self.lock_path = Path(lock_path)
        self.approvals_path = Path(approvals_path)
        self.schedules_path = Path(schedules_path) if schedules_path is not None else None
        self.repo = repo or FileJsonRepo(self.path)
        self.grants = grants or FileJsonRepo(self.approvals_path)
        self.schedules = schedules or (
            FileJsonRepo(self.schedules_path) if self.schedules_path is not None else None
        )
        self.locks = locks or FileLocks({"execution": self.lock_path})
        self._clock = now or (lambda: datetime.now(UTC))
        self.lease_seconds = lease_seconds

    def _renew(self, run: ExecutionRun) -> None:
        if self.lease_seconds is not None:
            run.lease_expires_at = self._now() + timedelta(seconds=self.lease_seconds)

    def heartbeat(self, run_id: str, worker_token: str) -> None:
        if self.lease_seconds is None:
            return
        now = self._now()
        renewed = self.repo.renew_lease(
            run_id, worker_token, at=now, expires_at=now + timedelta(seconds=self.lease_seconds)
        )
        if renewed is not None:
            if not renewed:
                raise ExecutionRefused("execution ownership changed; stale worker may not dispatch")
            return
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            self._require_owner(run, worker_token)
            self._renew(run)
            run.updated_at = self._now()
            run.revision += 1
            self._write_unlocked(runs)

    def _now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("execution clock must be timezone-aware")
        return value.astimezone(UTC)

    def _read_unlocked(self) -> list[ExecutionRun]:
        payload = self.repo.read()
        return [ExecutionRun.model_validate(item) for item in payload.get("runs", [])]

    def _read_reservations_unlocked(self) -> list[GrantReservation]:
        payload = self.repo.read()
        return [
            GrantReservation.model_validate(item)
            for item in payload.get("legacy_schedule_reservations", [])
        ]

    def _write_unlocked(
        self,
        runs: list[ExecutionRun],
        reservations: list[GrantReservation] | None = None,
    ) -> None:
        if reservations is None:
            reservations = self._read_reservations_unlocked()
        self.repo.write(
            {
                "runs": [item.model_dump(mode="json") for item in runs],
                "legacy_schedule_reservations": [
                    item.model_dump(mode="json") for item in reservations
                ],
            },
        )

    def _migrate_legacy_reservations_unlocked(
        self, reservations: list[GrantReservation], *, schedule_payload: dict | None = None
    ) -> bool:
        """Copy old schedule-only reservations into the shared atomic ledger once."""

        if self.schedules is None and schedule_payload is None:
            return False
        payload = schedule_payload if schedule_payload is not None else self.schedules.read()
        known = {item.reservation_id for item in reservations}
        changed = False
        for raw in payload.get("runs", []):
            reservation_id = f"schedule:{raw.get('id', '')}"
            if (
                reservation_id in known
                or raw.get("execution_run_id")
                or not raw.get("grant_class_key")
                or not raw.get("policy_local_date")
                or int(raw.get("reserved_targets") or 0) <= 0
            ):
                continue
            reservations.append(
                GrantReservation(
                    reservation_id=reservation_id,
                    grant_class_key=raw["grant_class_key"],
                    grant_id=raw.get("grant_id"),
                    grant_version=raw.get("grant_version"),
                    reserved_targets=int(raw["reserved_targets"]),
                    policy_local_date=raw["policy_local_date"],
                )
            )
            known.add(reservation_id)
            changed = True
        return changed

    @staticmethod
    def _index(runs: list[ExecutionRun], run_id: str) -> int:
        index = next((i for i, item in enumerate(runs) if item.run_id == run_id), None)
        if index is None:
            raise KeyError(run_id)
        return index

    def get(self, run_id: str) -> ExecutionRun:
        with self.locks.read("execution"):
            runs = self._read_unlocked()
            try:
                return runs[self._index(runs, run_id)].model_copy(deep=True)
            except KeyError:
                self.repo.check_visible("run", run_id)
                raise

    def find_by_plan(self, plan_id: str) -> ExecutionRun | None:
        with self.locks.read("execution"):
            found = next((item for item in self._read_unlocked() if item.plan_id == plan_id), None)
            if found is None:
                self.repo.check_visible("plan", plan_id)
            return found.model_copy(deep=True) if found is not None else None

    def list(self) -> list[ExecutionRun]:
        with self.locks.read("execution"):
            return [item.model_copy(deep=True) for item in self._read_unlocked()]

    def get_or_create(
        self,
        plan: PlanArtifact,
        source: str,
        grant_class_key: str | None = None,
    ) -> ExecutionRun:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            existing = next((item for item in runs if item.plan_id == plan.plan_id), None)
            if existing is not None:
                if grant_class_key is not None and existing.grant_class_key != grant_class_key:
                    raise ExecutionRefused("canonical run is bound to a different standing grant")
                if source not in existing.sources:
                    existing.sources.append(source)
                    existing.updated_at = self._now()
                    existing.revision += 1
                    self._write_unlocked(runs)
                return existing.model_copy(deep=True)
            self.repo.check_visible("plan", plan.plan_id)
            observed = self._now()
            status = {
                PlanStatus.EXECUTED: ExecutionStatus.EXECUTED,
                PlanStatus.VERIFIED: ExecutionStatus.VERIFIED,
                PlanStatus.FAILED: ExecutionStatus.FAILED,
            }.get(plan.status, ExecutionStatus.QUEUED)
            basis = plan.approval_basis
            binding = grant_class_key
            grant_id: str | None = None
            grant_version: int | None = None
            if basis is not None and basis.kind == "grant":
                if binding is not None and binding != basis.class_key:
                    raise ExecutionRefused("requested grant differs from the plan approval binding")
                binding = basis.class_key
                grant_id = basis.grant_id
                grant_version = basis.grant_version
            elif binding is not None:
                current = self._read_approvals_unlocked().get(binding)
                if current is None:
                    raise ExecutionRefused(f"no standing grant for '{binding}'")
                grant_id = current.grant_id
                grant_version = current.version
            run = ExecutionRun(
                run_id=run_id_for_plan(plan.plan_id),
                plan_id=plan.plan_id,
                sources=[source],
                status=status,
                plan_status=plan.status,
                grant_class_key=binding,
                grant_id=grant_id,
                grant_version=grant_version,
                created_at=observed,
                updated_at=observed,
                completed_at=observed if status in _TERMINAL else None,
            )
            runs.append(run)
            self._write_unlocked(runs)
            return run.model_copy(deep=True)

    def claim(self, run_id: str, *, recover: bool = False) -> tuple[ExecutionRun, str | None]:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            if run.status is ExecutionStatus.RUNNING:
                if not recover:
                    return run.model_copy(deep=True), None
                if run.lease_expires_at is not None and run.lease_expires_at > self._now():
                    return run.model_copy(deep=True), None
                if run.first_write_at is not None:
                    self._transition(
                        run,
                        ExecutionStatus.UNCERTAIN,
                        "restart found a dispatched write without a durable completion checkpoint",
                    )
                    run.failure_kind = ExecutionFailureKind.UNCERTAIN_WRITE
                    run.error = "external write outcome is uncertain; automatic replay refused"
                    run.legal_next_step = "reconcile tenant state against the plan before retrying"
                    run.completed_at = self._now()
                    self._write_unlocked(runs)
                    run.event("run.uncertain", failed=True)
                    return run.model_copy(deep=True), None
            elif run.status is not ExecutionStatus.QUEUED:
                return run.model_copy(deep=True), None
            token = uuid.uuid4().hex
            if run.status is ExecutionStatus.QUEUED:
                self._transition(run, ExecutionStatus.RUNNING, "execution worker claimed")
            else:
                run.updated_at = self._now()
                run.revision += 1
            run.worker_token = token
            self._renew(run)
            run.started_at = run.started_at or self._now()
            self._write_unlocked(runs)
            run.event("run.claimed")
            return run.model_copy(deep=True), token

    def release_unwritten(self, run_id: str, worker_token: str) -> bool:
        """Return a contended claim to its queue only before any write intent."""
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            self._require_owner(run, worker_token)
            if run.first_write_at is not None:
                return False
            self._transition(run, ExecutionStatus.QUEUED, "database busy before dispatch; retry")
            run.worker_token = None
            run.lease_expires_at = None
            self._write_unlocked(runs)
            return True

    @staticmethod
    def _targets_used(
        runs: list[ExecutionRun],
        reservations: list[GrantReservation],
        grant_class_key: str,
        local_date: str,
        *,
        exclude_run: str | None = None,
    ) -> int:
        return sum(
            item.reserved_targets
            for item in runs
            if item.run_id != exclude_run
            and item.capacity_reserved
            and item.grant_class_key == grant_class_key
            and item.policy_local_date == local_date
        ) + sum(
            item.reserved_targets
            for item in reservations
            if item.grant_class_key == grant_class_key and item.policy_local_date == local_date
        )

    def daily_capacity_exhausted(
        self,
        plan: PlanArtifact,
        grant_class_key: str,
        *,
        tenant_timezone: str,
        pending_targets: int = 0,
    ) -> bool:
        """Reject an impossible immediate admission; execution still authorizes and reserves.

        The caller holds dispatch through admission and inline completion. This
        does not reserve capacity, approve a plan, or replace the write-time guard.
        Future ticks and notify windows retain their normal lifecycle.
        """
        snapshot = self.repo.admission_snapshot(grant_class_key)
        with self.locks.mutex("execution") if snapshot is None else nullcontext():
            grant = (
                self._read_approvals_unlocked().get(grant_class_key)
                if snapshot is None
                else ClassApproval.model_validate(snapshot["grant"])
                if snapshot["grant"] is not None
                else None
            )
            now = self._now().astimezone(_zone(tenant_timezone))
            if (
                grant is None
                or grant.class_key != class_key(plan)
                or not grant.is_active(now)
                or grant.autonomy not in {AutonomyLevel.APPROVE_CLASS, AutonomyLevel.AUTONOMOUS}
                or grant.granted_scope is None
                or grant.granted_scope.max_targets_per_day is None
            ):
                return False
            runs = (
                self._read_unlocked()
                if snapshot is None
                else [ExecutionRun.model_validate(raw) for raw in snapshot["runs"]]
            )
            reservations = (
                self._read_reservations_unlocked()
                if snapshot is None
                else [GrantReservation.model_validate(raw) for raw in snapshot["reservations"]]
            )
            # Include pre-coordinator reservations using the same idempotent
            # projection as authorize_and_reserve, without persisting on refusal.
            self._migrate_legacy_reservations_unlocked(
                reservations,
                schedule_payload={"runs": snapshot["schedule_runs"]}
                if snapshot is not None
                else None,
            )
            used = self._targets_used(runs, reservations, grant_class_key, now.date().isoformat())
            # pending_targets: admitted work not yet reserved (a run-now still queued).
            return (
                used + pending_targets + plan_target_count(plan)
                > grant.granted_scope.max_targets_per_day
            )

    def authorize_and_reserve(
        self,
        run_id: str,
        worker_token: str,
        plan: PlanArtifact,
        grant_class_key: str,
        *,
        tenant_timezone: str,
        observed_scope_tags: set[str],
    ) -> ClassApproval:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            self._require_owner(run, worker_token)
            approvals = self._read_approvals_unlocked()
            grant = approvals.get(grant_class_key)
            local_now = self._now().astimezone(_zone(tenant_timezone))
            if grant is None:
                raise ExecutionRefused(
                    f"no standing grant for '{grant_class_key}'; request human approval"
                )
            if (
                run.grant_class_key != grant.class_key
                or run.grant_id != grant.grant_id
                or run.grant_version != grant.version
            ):
                raise ExecutionRefused(
                    "standing grant changed after submission; request approval under "
                    "the current grant"
                )
            if grant.class_key != class_key(plan):
                raise ExecutionRefused("standing grant class no longer matches the plan")
            basis = plan.approval_basis
            if basis is not None and (
                basis.kind != "grant"
                or basis.class_key != grant.class_key
                or basis.grant_id != grant.grant_id
                or basis.grant_version != grant.version
            ):
                raise ExecutionRefused(
                    "plan approval is not bound to this exact standing grant; "
                    "request fresh approval"
                )
            scope = grant.granted_scope
            if scope is not None and scope.scope_tag is not None:
                if scope.scope_tag not in observed_scope_tags:
                    raise ExecutionRefused("plan target no longer satisfies the grant scope tag")
            targets = plan_target_count(plan)
            local_date = local_now.date().isoformat()
            reservations = self._read_reservations_unlocked()
            migrated = self._migrate_legacy_reservations_unlocked(reservations)
            if migrated:
                self._write_unlocked(runs, reservations)
            already_reserved = run.capacity_reserved
            used = self._targets_used(
                runs, reservations, grant.class_key, local_date, exclude_run=run.run_id
            )
            if not grant.covers(plan, local_now, targets_used_today=used):
                raise ExecutionRefused(
                    "grant expired or dispatch exceeds scope, per-run cap, daily cap, "
                    "or change window"
                )
            if already_reserved and (
                run.reserved_targets != targets or run.policy_local_date != local_date
            ):
                raise ExecutionRefused("durable grant reservation conflicts with the current grant")
            if not already_reserved:
                run.capacity_reserved = True
                run.reserved_targets = targets
                run.policy_local_date = local_date
                run.updated_at = self._now()
                run.revision += 1
                self._write_unlocked(runs, reservations)
            return grant.model_copy(deep=True)

    def mark_first_write(
        self,
        run_id: str,
        worker_token: str,
        step: int,
        plan: PlanArtifact,
        *,
        tenant_timezone: str,
        observed_scope_tags: set[str],
    ) -> ExecutionRun:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = self._mark_first_write_unlocked(
                runs,
                run_id,
                worker_token,
                step,
                plan,
                tenant_timezone=tenant_timezone,
                observed_scope_tags=observed_scope_tags,
            )
            return run.model_copy(deep=True)

    def dispatch_write(
        self,
        run_id: str,
        worker_token: str,
        step: int,
        plan: PlanArtifact,
        mutation: Callable[[], Any],
        *,
        tenant_timezone: str,
        observed_scope_tags: set[str],
    ) -> Any:
        """Authorize, persist intent, and mutate while grant replacement is excluded."""

        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            self._mark_first_write_unlocked(
                runs,
                run_id,
                worker_token,
                step,
                plan,
                tenant_timezone=tenant_timezone,
                observed_scope_tags=observed_scope_tags,
            )
            # ApprovalStore.grant shares this lock. Keep it held through the
            # client mutation so a replacement cannot invalidate authorization
            # in the check-to-write gap. The client callback must not re-enter
            # plan/grant persistence; checkpoints happen after this returns.
            return mutation()

    def _mark_first_write_unlocked(
        self,
        runs: list[ExecutionRun],
        run_id: str,
        worker_token: str,
        step: int,
        plan: PlanArtifact,
        *,
        tenant_timezone: str,
        observed_scope_tags: set[str],
    ) -> ExecutionRun:
        run = runs[self._index(runs, run_id)]
        self._require_owner(run, worker_token)
        if run.grant_id is not None:
            current = self._read_approvals_unlocked().get(run.grant_class_key or "")
            if (
                current is None
                or current.grant_id != run.grant_id
                or current.version != run.grant_version
            ):
                raise ExecutionRefused(
                    "standing grant changed immediately before dispatch; no write was sent"
                )
            local_now = self._now().astimezone(_zone(tenant_timezone))
            local_date = local_now.date().isoformat()
            scope = current.granted_scope
            if scope is not None and scope.scope_tag is not None:
                if scope.scope_tag not in observed_scope_tags:
                    raise ExecutionRefused(
                        "plan target left the standing grant scope immediately before dispatch"
                    )
            reservations = self._read_reservations_unlocked()
            migrated = self._migrate_legacy_reservations_unlocked(reservations)
            used = sum(
                item.reserved_targets
                for item in runs
                if item.run_id != run.run_id
                and item.capacity_reserved
                and item.grant_class_key == current.class_key
                and item.policy_local_date == local_date
            ) + sum(
                item.reserved_targets
                for item in reservations
                if item.grant_class_key == current.class_key
                and item.policy_local_date == local_date
            )
            if (
                not run.capacity_reserved
                or run.policy_local_date != local_date
                or run.reserved_targets != plan_target_count(plan)
                or current.class_key != class_key(plan)
                or not current.covers(plan, local_now, targets_used_today=used)
            ):
                raise ExecutionRefused(
                    "standing grant expiry, scope, window, or caps changed immediately "
                    "before dispatch; no write was sent"
                )
            if migrated:
                self._write_unlocked(runs, reservations)
        if run.first_write_at is None:
            run.first_write_at = self._now()
            run.first_write_step = step
        self._renew(run)
        run.updated_at = self._now()
        run.revision += 1
        self._write_unlocked(runs)
        run.event("run.write_dispatched")
        return run

    def checkpoint(self, run_id: str, worker_token: str, step: int, plan: PlanArtifact) -> None:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            self._require_owner(run, worker_token)
            run.checkpoint_step = max(step, run.checkpoint_step or -1)
            self._renew(run)
            run.plan_status = plan.status
            run.updated_at = self._now()
            run.revision += 1
            self._write_unlocked(runs)
            run.event("run.checkpointed")

    def mark_executed(self, run_id: str, worker_token: str, plan: PlanArtifact) -> ExecutionRun:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            if run.status is ExecutionStatus.VERIFIED:
                return run.model_copy(deep=True)
            self._require_owner(run, worker_token)
            if run.status is ExecutionStatus.RUNNING:
                self._transition(run, ExecutionStatus.EXECUTED, "all plan steps checkpointed")
                run.completed_at = self._now()
            run.plan_status = plan.status
            self._write_unlocked(runs)
            return run.model_copy(deep=True)

    def mark_verified(self, run_id: str, plan: PlanArtifact) -> ExecutionRun:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            if run.status is ExecutionStatus.VERIFIED:
                return run.model_copy(deep=True)
            if run.status is not ExecutionStatus.EXECUTED:
                raise ExecutionRefused(
                    f"run is {run.status.value}; verification requires execution"
                )
            self._transition(run, ExecutionStatus.VERIFIED, "plan verification passed")
            run.plan_status = plan.status
            run.completed_at = self._now()
            self._write_unlocked(runs)
            return run.model_copy(deep=True)

    def mark_failed(
        self,
        run_id: str,
        kind: ExecutionFailureKind,
        error: str,
        legal_next_step: str,
    ) -> ExecutionRun:
        with self.locks.mutex("execution"):
            runs = self._read_unlocked()
            run = runs[self._index(runs, run_id)]
            if run.status in _TERMINAL:
                return run.model_copy(deep=True)
            target = (
                ExecutionStatus.UNCERTAIN
                if kind is ExecutionFailureKind.UNCERTAIN_WRITE
                else ExecutionStatus.FAILED
            )
            self._transition(run, target, error)
            run.failure_kind = kind
            run.error = error
            run.legal_next_step = legal_next_step
            run.completed_at = self._now()
            self._write_unlocked(runs)
            run.event(f"run.{target.value}", failed=True)
            return run.model_copy(deep=True)

    def _read_approvals_unlocked(self) -> dict[str, ClassApproval]:
        raw = self.grants.read()
        return {key: ClassApproval.from_persisted(key, value) for key, value in raw.items()}

    def _require_owner(self, run: ExecutionRun, worker_token: str) -> None:
        if run.status is not ExecutionStatus.RUNNING or run.worker_token != worker_token:
            raise ExecutionRefused("execution ownership changed; stale worker may not dispatch")

    def _transition(
        self,
        run: ExecutionRun,
        to_status: ExecutionStatus,
        note: str,
    ) -> None:
        if to_status not in _ALLOWED_RUN_TRANSITIONS[run.status]:
            if run.status is to_status:
                return
            raise ExecutionRefused(
                f"execution transition {run.status.value} -> {to_status.value} is not allowed"
            )
        observed = self._now()
        run.transitions.append(
            ExecutionTransition(
                from_status=run.status,
                to_status=to_status,
                at=observed,
                note=note,
            )
        )
        run.status = to_status
        run.updated_at = observed
        run.revision += 1


class _ObservedClient:
    """Forward reads; persist the dispatch marker before every write method."""

    def __init__(
        self,
        client: GraphPort,
        store: ExecutionStore,
        run_id: str,
        worker_token: str,
        plan: PlanArtifact,
        tenant_timezone: str,
        scope_tags: Callable[[PlanArtifact], set[str]],
    ) -> None:
        self._client = client
        self._store = store
        self._run_id = run_id
        self._worker_token = worker_token
        self._plan = plan
        self._tenant_timezone = tenant_timezone
        self._scope_tags = scope_tags
        self.step_index = 0

    @property
    def write_calls(self):
        return self._client.write_calls

    @property
    def transcript(self):
        return self._client.transcript

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    def heartbeat(self) -> None:
        self._store.heartbeat(self._run_id, self._worker_token)

    def get(self, *args: Any, **kwargs: Any) -> Any:
        # Every long-verb poll is a read through this wrapper. Renew before and
        # after the bounded call, without keeping a transaction open across it.
        self.heartbeat()
        result = self._client.get(*args, **kwargs)
        self.heartbeat()
        return result

    def _write(self, method: str, *args: Any, **kwargs: Any) -> Any:
        # Refuse, and mint the token, before dispatch_write marks first_write_at:
        # a read-only client or a lapsed sign-in must not leave a run UNCERTAIN.
        if not getattr(self._client, "allow_writes", True):
            raise ExecutionRefused("this run's tenant client is read-only; nothing was sent")
        warm = getattr(self._client, "warm", None)
        if callable(warm) and args:
            warm(args[0])
        return self._store.dispatch_write(
            self._run_id,
            self._worker_token,
            self.step_index,
            self._plan,
            lambda: getattr(self._client, method)(*args, **kwargs),
            tenant_timezone=self._tenant_timezone,
            observed_scope_tags=self._scope_tags(self._plan),
        )

    def post(self, *args: Any, **kwargs: Any) -> Any:
        return self._write("post", *args, **kwargs)

    def patch(self, *args: Any, **kwargs: Any) -> Any:
        return self._write("patch", *args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> Any:
        return self._write("delete", *args, **kwargs)


class PlanExecutionCoordinator:
    """Domain-level claim, dispatch, verification, and restart recovery."""

    def __init__(
        self,
        portal: Any,
        *,
        now: Clock | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> None:
        self.portal = portal
        self.should_stop = should_stop
        self._clock = now or (lambda: datetime.now(UTC))
        self.store = ExecutionStore(
            portal.execution_runs_path,
            portal.execution_lock_path,
            portal.approvals_path,
            portal.schedules_path,
            now=self._clock,
            repo=portal.backend.executions,
            grants=portal.backend.grants,
            schedules=portal.backend.schedules,
            locks=portal.backend.locks,
            lease_seconds=EXECUTION_LEASE_S if portal.backend.uses_postgres else None,
        )

    def submit(
        self,
        plan_id: str,
        source: str,
        grant_class_key: str | None = None,
    ) -> ExecutionRun:
        return self.store.get_or_create(
            self.portal.load(plan_id),
            source,
            grant_class_key,
        )

    def find_by_plan(self, plan_id: str) -> ExecutionRun | None:
        return self.store.find_by_plan(plan_id)

    def execute(
        self,
        plan_id: str,
        *,
        source: str,
        grant_class_key: str | None = None,
        recover: bool = False,
    ) -> ExecutionRun:
        """Claim, dispatch and record the plan, whoever asked.

        It changes the tenant, so it outlives any request that started it: cut off
        mid-plan, early writes would stand and later ones wouldn't, leaving the tenant
        partly changed. Each Microsoft call gets graph.live's per-call bound instead of
        what is left of the request's (graph.live.outlives_its_request). Waiting for
        the dispatch lock still answers within the request's time: only the plan's own
        work outlives it."""
        # Notifications go out once dispatch is released: a slow channel never holds it.
        with (
            delivered_after(),
            self.portal.backend.locks.mutex("dispatch"),
            outlives_its_request(),
        ):
            return self._execute_locked(
                plan_id,
                source=source,
                grant_class_key=grant_class_key,
                recover=recover,
            )

    def _execute_locked(
        self,
        plan_id: str,
        *,
        source: str,
        grant_class_key: str | None,
        recover: bool,
    ) -> ExecutionRun:
        plan = self.portal.load(plan_id)
        if plan.tenant_id is None:
            raise ExecutionRefused(_tenant_refusal(None, False))
        if source == "mcp":
            # The MCP has no Microsoft sign-in, and a grant never stands in for one.
            raise ExecutionRefused(
                f"plan {plan_id} acts on Microsoft tenant {plan.tenant_id}; run it in the app "
                "while signed in to Microsoft, since the MCP has no Microsoft sign-in yet"
            )
        basis = plan.approval_basis
        binding = grant_class_key or (
            basis.class_key if basis is not None and basis.kind == "grant" else None
        )
        existing = self.store.find_by_plan(plan_id)
        if existing is not None and not recover and existing.status is not ExecutionStatus.QUEUED:
            return self.store.get_or_create(plan, source, binding)
        if plan.status is not PlanStatus.APPROVED and binding is None:
            raise ExecutionRefused(
                f"plan is '{plan.status.value}', not approved; approve the plan before execute"
            )
        unapproved = [
            index
            for index, step in enumerate(plan.steps)
            if step.approval_required and not step.approved_by
        ]
        if unapproved:
            raise ExecutionRefused(
                "independent approval required for "
                + ("plan step " if len(unapproved) == 1 else "plan steps ")
                + ", ".join(str(index) for index in unapproved)
            )
        if binding is None and not recover:
            # Interactive work acts as the signed-in person: refuse up front.
            # Recovery has no person; its claimed run fails closed below instead.
            self._bind_connection(plan, None)
        run = self.store.get_or_create(plan, source, binding)
        claimed, token = self.store.claim(run.run_id, recover=recover)
        if token is None:
            return claimed
        acting = None
        try:
            grant = None
            connection = None
            if run.grant_class_key is not None:
                # The grantor's standing comes first: nothing is reserved or
                # approved in their name, and scope tags are read as them,
                # unless they still hold it in this plan's tenant.
                standing = self.portal.approvals().find(run.grant_class_key)
                if standing is not None:
                    connection = self._bind_connection(plan, standing)
                    acting = acting_connection.set(connection)
                observed_scope_tags = self._scope_tags(plan)
                grant = self.store.authorize_and_reserve(
                    run.run_id,
                    token,
                    plan,
                    run.grant_class_key,
                    tenant_timezone=self.portal.grant_timezone(standing),
                    observed_scope_tags=observed_scope_tags,
                )
                grant_basis = ApprovalBasis(
                    kind="grant",
                    grant_id=grant.grant_id,
                    grant_version=grant.version,
                    class_key=grant.class_key,
                )
                if plan.status is PlanStatus.DRY_RUN:
                    plan.approve(
                        f"policy:{grant.autonomy.value} grant={grant.class_key} "
                        f"human={grant.granted_by}",
                        basis=grant_basis,
                    )
                    # The grantor's Entra account as confirmed just now (D6): the
                    # grant's connection reference can change on a later sign-in.
                    plan.approved_as = _identity(connection) if connection is not None else None
                    self.portal.save(plan)
                elif plan.approval_basis != grant_basis:
                    raise ExecutionRefused(
                        "plan approval is not bound to the submitted standing grant"
                    )
            if grant is None:
                connection = self._bind_connection(plan, None)
                acting = acting_connection.set(connection)
            elif grant.m365_connection_id != standing.m365_connection_id:
                raise ExecutionRefused("the standing grant changed during dispatch; run it again")
            if connection is not None:
                plan.executed_as = _identity(connection)
            client = _ObservedClient(
                self.portal.client(writes=True),
                self.store,
                run.run_id,
                token,
                plan,
                self.portal.grant_timezone(grant),
                self._scope_tags,
            )

            def checkpoint(current: PlanArtifact, step: int) -> None:
                client.step_index = step + 1
                self.portal.save(current)
                self.store.checkpoint(run.run_id, token, step, current)

            def pause_before_write() -> bool:
                # A clean drain may pause safely only before dispatch intent.
                # Once a write starts, finish within the worker's fixed drain
                # budget; a forced exit still uses the uncertain-write rule.
                return (
                    self.should_stop is not None
                    and self.should_stop()
                    and self.store.get(run.run_id).first_write_at is None
                )

            plan_runner.execute(
                cast(GraphPort, client),
                plan,
                checkpoint=checkpoint,
                should_stop=pause_before_write,
            )
            self.portal.save(plan)
            return self.store.mark_executed(run.run_id, token, plan)
        except plan_runner.ExecutionPaused:
            return self.store.get(run.run_id)
        except AuthorizationExpired as exc:
            current = self.store.get(run.run_id)
            if current.first_write_at is not None:
                return self.store.mark_failed(
                    run.run_id,
                    ExecutionFailureKind.UNCERTAIN_WRITE,
                    f"{type(exc).__name__}: {exc}",
                    "reconcile tenant state against the plan before any retry",
                )
            step = GRANTOR_REAUTH if run.grant_class_key is not None else PERSON_REAUTH
            # Fail the run first: a notifier error must not leave it claimed.
            failed = self.store.mark_failed(
                run.run_id, ExecutionFailureKind.AUTHORIZATION_EXPIRED, str(exc), step
            )
            self.portal.notifier().notify(
                [
                    f"Plan {plan.plan_id} did not run: its Microsoft sign-in has lapsed. "
                    f"Next: {step}."
                ],
                scenario="m365-authorization",
            )
            return failed
        except ApiNotGranted as exc:
            # The sign-in is fine; the tenant hasn't granted an API this run needs.
            # Requeueing can't help: only a tenant admin can, so fail it closed, as a
            # refusal before writes (a kind every deployed version can read).
            current = self.store.get(run.run_id)
            if current.first_write_at is not None:
                return self.store.mark_failed(
                    run.run_id,
                    ExecutionFailureKind.UNCERTAIN_WRITE,
                    f"{type(exc).__name__}: {exc}",
                    "reconcile tenant state against the plan before any retry",
                )
            # A failed run is final for its plan: once the admin acts, it takes a new one.
            step = f"{exc.next_step}, then create a new plan"
            failed = self.store.mark_failed(
                run.run_id, ExecutionFailureKind.REFUSED, exc.reason, step
            )
            self.portal.notifier().notify(
                [f"Plan {plan.plan_id} did not run: {exc.reason}. Next: {step}."],
                scenario="m365-authorization",
            )
            return failed
        except ExecutionRefused as exc:
            current = self.store.get(run.run_id)
            uncertain = current.first_write_at is not None
            return self.store.mark_failed(
                run.run_id,
                (
                    ExecutionFailureKind.UNCERTAIN_WRITE
                    if uncertain
                    else ExecutionFailureKind.REFUSED
                ),
                str(exc),
                (
                    "reconcile tenant state against the plan before any retry"
                    if uncertain
                    else (
                        "request fresh approval or a current standing grant, then create a new plan"
                    )
                ),
            )
        except (LockNotAvailable, PoolTimeout, TokenUnavailable) as exc:
            # Retryable (a busy database, or Entra not answering): requeue the
            # claim unless a write already went out. execute() runs the plan outside
            # its request's deadline, so the requeue's waits get their own per-call
            # bound: the time this attempt spent can't strand the claim.
            released = self.store.release_unwritten(run.run_id, token)
            if released:
                raise
            return self.store.mark_failed(
                run.run_id,
                ExecutionFailureKind.UNCERTAIN_WRITE,
                f"{type(exc).__name__}: {exc}",
                "reconcile tenant state against the plan before any retry",
            )
        except Exception as exc:
            current = self.store.get(run.run_id)
            uncertain = current.first_write_at is not None
            return self.store.mark_failed(
                run.run_id,
                (
                    ExecutionFailureKind.UNCERTAIN_WRITE
                    if uncertain
                    else ExecutionFailureKind.EXECUTION_ERROR
                ),
                f"{type(exc).__name__}: {exc}",
                (
                    "reconcile tenant state against the plan before any retry"
                    if uncertain
                    else "correct the refusal/error and submit a new plan"
                ),
            )
        finally:
            if acting is not None:
                acting_connection.reset(acting)

    def _bind_connection(
        self, plan: PlanArtifact, grant: ClassApproval | None
    ) -> M365Connection | None:
        """The Microsoft connection this work acts as, held to the plan's tenant.

        Standing-grant work acts as the grantor's recorded connection, never
        as whoever is signed in; interactive work as the signed-in person's.
        None when there is no live connection, which no plan runs without."""
        runtime = getattr(self.portal, "m365", None)
        connection = acting_connection.get()
        if grant is not None:
            connection = None
            if runtime is None and grant.m365_connection_id:
                # Granted against the tenant: never run it in a process without
                # live wiring (install_m365).
                raise ExecutionRefused(
                    "this standing grant acts on a Microsoft tenant, and this process "
                    "isn't connected to one"
                )
            if runtime is not None and grant.m365_connection_id:
                connection = runtime.connections.by_id(grant.m365_connection_id)
                if connection is None or not runtime.live(connection):
                    raise AuthorizationExpired(grant.m365_connection_id, "grantorNotConnected")
                # A grant's authority is its grantor's: still an approver in Entra.
                connection = runtime.verified(connection)
                if connection is None:
                    raise AuthorizationExpired(grant.m365_connection_id, "grantorRolesUnconfirmed")
                if runtime.role(connection) < Role.approver:
                    raise ExecutionRefused(
                        "the standing grant's grantor no longer holds an approver app role "
                        "(MSX.Approver or MSX.Admin) in Microsoft Entra"
                    )
        if runtime is None or connection is None or not runtime.live(connection):
            connection = None
        if connection is not None:
            tenant = connection.tenant_id
        elif runtime is None:
            tenant = self.portal.acting_tenant()  # None: this process has no tenant
        else:
            tenant = None
        if plan.tenant_id is None or plan.tenant_id != tenant:
            raise ExecutionRefused(_tenant_refusal(plan.tenant_id, grant is not None))
        return connection

    def verify(self, plan_id: str, *, source: str) -> ExecutionRun:
        with delivered_after(), self.portal.backend.locks.mutex("dispatch"):
            return self._verify_locked(plan_id, source=source)

    def _verify_locked(self, plan_id: str, *, source: str) -> ExecutionRun:
        plan = self.portal.load(plan_id)
        run = self.store.get_or_create(plan, source)
        if plan.status is PlanStatus.VERIFIED:
            return self.store.mark_verified(run.run_id, plan)
        if plan.status is not PlanStatus.EXECUTED:
            raise ExecutionRefused(
                f"plan is '{plan.status.value}'; execute successfully before verification"
            )
        self._bind_connection(plan, None)
        try:
            _verify_plan(self.portal.client(), plan)
            self.portal.save(plan)
            if plan.status is PlanStatus.VERIFIED:
                return self.store.mark_verified(run.run_id, plan)
            if plan.status is PlanStatus.EXECUTED:
                return run  # its evidence isn't in yet: the run stays verifiable
            return self.store.mark_failed(
                run.run_id,
                ExecutionFailureKind.VERIFICATION_FAILED,
                f"plan verification finished as {plan.status.value}",
                "inspect verification receipts and create a corrective plan",
            )
        except (
            LockNotAvailable,
            PoolTimeout,
            TokenUnavailable,
            AuthorizationExpired,
            ApiNotGranted,
            plan_runner.VerificationPending,
        ):
            # Retry, sign in again, grant the API, or wait for the tenant to report the
            # outcome: the executed run stays verifiable.
            raise
        except Exception as exc:
            return self.store.mark_failed(
                run.run_id,
                ExecutionFailureKind.VERIFICATION_FAILED,
                f"{type(exc).__name__}: {exc}",
                "inspect verification evidence and reconcile the tenant state",
            )

    def recover(self) -> list[ExecutionRun]:
        with delivered_after():
            return self._recover()

    def _recover(self) -> list[ExecutionRun]:
        recovered: list[ExecutionRun] = []
        for run in self.store.list():
            if self.should_stop is not None and self.should_stop():
                break
            if (
                run.status is ExecutionStatus.RUNNING
                and run.lease_expires_at is not None
                and run.lease_expires_at > self.store._now()
            ):
                continue
            if run.status is ExecutionStatus.QUEUED or (
                run.status is ExecutionStatus.RUNNING and run.first_write_at is None
            ):
                # Rejection and a masked/missing plan can refuse before claim.
                # Keep that refusal atomic with dispatch and terminalize only
                # the still-unclaimed/expired run, so it cannot poison every tick.
                with self.portal.backend.locks.mutex("dispatch"):
                    try:
                        result = self.execute(
                            run.plan_id,
                            source="recovery",
                            grant_class_key=run.grant_class_key,
                            recover=True,
                        )
                    except (ExecutionRefused, KeyError, MaskedDocument) as exc:
                        try:
                            current = self.store.get(run.run_id)
                        except (KeyError, MaskedDocument):
                            continue
                        if current.status not in {ExecutionStatus.QUEUED, ExecutionStatus.RUNNING}:
                            continue
                        if current.status is ExecutionStatus.RUNNING and (
                            current.lease_expires_at is not None
                            and current.lease_expires_at > self.store._now()
                        ):
                            continue
                        result = self.store.mark_failed(
                            run.run_id,
                            (
                                ExecutionFailureKind.UNCERTAIN_WRITE
                                if current.first_write_at
                                else ExecutionFailureKind.REFUSED
                            ),
                            f"recovery refused: {exc}",
                            "create a new plan with current approval",
                        )
                    recovered.append(result)
                    result.event(
                        "run.recovered",
                        failed=result.status in _TERMINAL
                        and result.status is not ExecutionStatus.VERIFIED,
                    )
            elif run.status is ExecutionStatus.RUNNING:
                # An expired lease is only a candidate: a live owner can be
                # inside a long external read while still holding dispatch.
                with self.portal.backend.locks.mutex("dispatch"):
                    current = self.store.get(run.run_id)
                    if current.status is not ExecutionStatus.RUNNING or (
                        current.lease_expires_at is not None
                        and current.lease_expires_at > self.store._now()
                    ):
                        continue
                    self.store.claim(run.run_id, recover=True)
                    current = self.store.get(run.run_id)
                    recovered.append(current)
                    if current.status is ExecutionStatus.UNCERTAIN:
                        current.event("run.recovered", failed=True)
        return recovered

    def _scope_tags(self, plan: PlanArtifact) -> set[str]:
        if plan.subject_device_id is None:
            return set()
        return read_scope_tag_ids(
            self.portal.client(),
            plan.subject_device_id,
            purpose="dispatch-time standing-grant scope recheck",
        )


def _identity(connection: M365Connection) -> MicrosoftIdentity:
    return MicrosoftIdentity(
        connection_id=str(connection.connection_id),
        tenant_id=connection.tenant_id,
        oid=str(connection.oid),
        upn=connection.upn,
    )


def _tenant_refusal(planned: str | None, standing: bool) -> str:
    if planned is None:
        return "this plan was built without a tenant; build it again while signed in to Microsoft"
    if standing:
        return (
            f"this plan was built against Microsoft tenant {planned}, but its standing grant "
            "has no Microsoft connection; grant again while signed in to Microsoft"
        )
    return (
        f"this plan was built against Microsoft tenant {planned}; sign in to Microsoft "
        "as an account in that tenant to run it"
    )


def _verify_plan(client: GraphPort, plan: PlanArtifact) -> None:
    from msx_agent.playbooks import (
        compliance_rescue,
        remediation_dispatch,
        vra_expedite,
    )

    verifiers = {
        "compliance-rescue": compliance_rescue.verify,
        "remediation-dispatch": remediation_dispatch.verify,
        "vuln-remediation": vra_expedite.verify,
    }
    try:
        verifier = verifiers[plan.scenario_id]
    except KeyError as exc:
        raise RuntimeError(f"unknown scenario '{plan.scenario_id}'") from exc
    verifier(client, plan)


def _zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"unknown IANA tenant timezone {name!r}") from exc


def run_id_for_plan(plan_id: str) -> str:
    digest = hashlib.sha256(plan_id.encode()).hexdigest()[:20]
    return f"execution-{digest}"


__all__ = [
    "ExecutionFailureKind",
    "ExecutionRefused",
    "ExecutionRun",
    "ExecutionStatus",
    "ExecutionStore",
    "PlanExecutionCoordinator",
]
