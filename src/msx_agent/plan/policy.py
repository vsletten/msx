"""Graduated autonomy — bounded standing grants and deterministic policy.

The trust ladder is ordered from most restrictive to least restrictive:
``approve_each → approve_class → notify_window → autonomous``. A plan runs at
its most restrictive verb rung. Every automated rung still enters the existing
plan lifecycle; policy never bypasses dry-run, approval, execution, or audit.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime, time, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from msx_agent.identity import audit_actor_id
from msx_agent.persistence.file import FileJsonRepo, FileLocks
from msx_agent.persistence.protocols import GrantRepo, Locks
from msx_agent.plan.artifact import ApprovalBasis, PlanArtifact


class AutonomyLevel(StrEnum):
    APPROVE_EACH = "approve_each"
    APPROVE_CLASS = "approve_class"
    NOTIFY_WINDOW = "notify_window"
    AUTONOMOUS = "autonomous"

    @classmethod
    def _missing_(cls, value: object) -> AutonomyLevel | None:
        # Persisted policies used this value before the rung was renamed. Keep
        # wire compatibility without an enum alias, which would duplicate the
        # ``autonomous`` value in generated OpenAPI schemas and CLI choices.
        if value == "notify_only":
            return cls.AUTONOMOUS
        return None


_RESTRICTIVENESS = {
    AutonomyLevel.APPROVE_EACH: 0,
    AutonomyLevel.APPROVE_CLASS: 1,
    AutonomyLevel.NOTIFY_WINDOW: 2,
    AutonomyLevel.AUTONOMOUS: 3,
}

_TARGET_LIST_KEYS = {"target_ids", "device_ids", "group_ids", "user_ids"}
_CHANGE_WINDOW = re.compile(
    r"^(?P<start_hour>[01]\d|2[0-3]):(?P<start_minute>[0-5]\d)-"
    r"(?P<end_hour>[01]\d|2[0-3]):(?P<end_minute>[0-5]\d)$"
)


class HumanApprovalRequired(RuntimeError):
    """Policy resolution: a named human must approve this plan."""


class NotifyWindowAction(StrEnum):
    PROCEED = "proceed"
    WAIT = "wait"
    PARK = "park"


class NotifyWindow(BaseModel):
    """How long a notify-window grant waits for a cancel: the grantor's choice."""

    minutes: int = Field(ge=1, le=24 * 60)

    @property
    def duration(self) -> timedelta:
        return timedelta(minutes=self.minutes)


class NotifyWindowDecision(BaseModel):
    action: NotifyWindowAction
    until: datetime | None = None
    reason: str


class GrantScope(BaseModel):
    """Known grant bounds plus opaque caller-owned scope predicates.

    Extra keys are retained so callers can evaluate product-specific predicates
    such as device filters without teaching the policy layer Graph semantics.
    ``change_window`` uses ``HH:MM-HH:MM`` in the timezone of the injected
    ``now``; overnight windows such as ``20:00-06:00`` are supported.
    """

    model_config = ConfigDict(extra="allow")

    scope_tag: str | None = None
    max_targets_per_run: int | None = Field(default=None, ge=1)
    max_targets_per_day: int | None = Field(default=None, ge=1)
    change_window: str | None = None

    @field_validator("change_window")
    @classmethod
    def validate_change_window(cls, value: str | None) -> str | None:
        if value is not None and _CHANGE_WINDOW.fullmatch(value) is None:
            raise ValueError("change_window must use HH:MM-HH:MM (tenant-local time)")
        return value

    def allows_time(self, now: datetime) -> bool:
        if self.change_window is None:
            return True
        match = _CHANGE_WINDOW.fullmatch(self.change_window)
        if match is None:  # Defensive: validation should make this unreachable.
            return False
        start = time(int(match["start_hour"]), int(match["start_minute"]))
        end = time(int(match["end_hour"]), int(match["end_minute"]))
        current = now.timetz().replace(tzinfo=None)
        if start == end:
            return True
        if start < end:
            return start <= current < end
        return current >= start or current < end


class TrustPolicy(BaseModel):
    default_level: AutonomyLevel = AutonomyLevel.APPROVE_EACH
    per_verb: dict[str, AutonomyLevel] = Field(default_factory=dict)

    def level_for(self, verb: str) -> AutonomyLevel:
        return self.per_verb.get(verb, self.default_level)

    @staticmethod
    def gate_disposition(plan: PlanArtifact) -> str | None:
        results = plan.gate_results
        if results is None:
            return None
        if isinstance(results, dict):
            value = results.get("disposition")
        else:
            value = results.disposition
        return value if value in {"approve_each", "confirm", "act"} else None

    def confirmation_basis(self, plan: PlanArtifact) -> str | None:
        if self.gate_disposition(plan) == "confirm":
            return "gate disposition confirm: operator confirmation is flagged"
        return None

    def confidence_basis(self, plan: PlanArtifact) -> str | None:
        disposition = self.gate_disposition(plan)
        if disposition == "approve_each":
            return "gate disposition approve_each from the snapshotted scenario policy"
        if plan.policy_hash is not None and disposition in {"confirm", "act"}:
            # The scenario policy's own thresholds already judged this confidence.
            return None
        if plan.confidence is None:
            return None  # rules judgment: no confidence to fall short
        threshold = plan.confidence_threshold
        if threshold is None:
            # Built before plans recorded their threshold: nothing says it was enough.
            return f"confidence {plan.confidence:.2f} has no recorded threshold"
        if plan.confidence >= threshold:
            return None
        return f"confidence {plan.confidence:.2f} below the {threshold:.2f} it was judged against"

    def plan_level(self, plan: PlanArtifact) -> AutonomyLevel:
        if self.confidence_basis(plan) is not None:
            return AutonomyLevel.APPROVE_EACH
        levels = [self.level_for(step.verb) for step in plan.steps] or [self.default_level]
        return min(levels, key=lambda level: _RESTRICTIVENESS[level])


def grant_refusal(plan: PlanArtifact) -> str | None:
    """Why no standing grant may approve ``plan``, or None when one may.

    The portal refuses a grant with this sentence, and plans expose it as
    ``grantable``, so the operator is offered a grant exactly when the server
    accepts one."""

    if plan.requires_approve_each:
        return f"{plan.scenario_id} plans require approve-each"
    basis = TrustPolicy().confidence_basis(plan)
    if basis is not None:
        return f"{basis}; approve-each is required"
    return None


def plan_target_count(plan: PlanArtifact) -> int:
    """Count distinct explicitly-declared plan targets.

    Policy recognizes the established plural target parameters only. Other
    scope predicates remain opaque and must be evaluated by the caller before
    invoking the policy decision.
    """

    targets: set[tuple[str, str]] = set()
    declared_counts: list[int] = []
    for step in plan.steps:
        explicit_count = step.params.get("target_count")
        if isinstance(explicit_count, int) and not isinstance(explicit_count, bool):
            if explicit_count < 0:
                raise ValueError("target_count cannot be negative")
            declared_counts.append(explicit_count)
        for key in _TARGET_LIST_KEYS:
            values = step.params.get(key)
            if values is None:
                continue
            if not isinstance(values, (list, tuple, set)):
                raise ValueError(f"{key} must be a collection")
            targets.update((key, str(value)) for value in values)
    return max([len(targets), *declared_counts], default=0)


class ClassApproval(BaseModel):
    class_key: str
    grant_id: str = ""
    version: int = Field(default=1, ge=1)
    granted_by: str
    granted_by_id: str | None = None
    granted_at: datetime
    autonomy: AutonomyLevel = AutonomyLevel.APPROVE_CLASS
    # Chosen by the grantor; msx has no default. None only on grants stored before
    # bounded grants, which never expire (from_persisted).
    expires_at: datetime | None
    granted_scope: GrantScope | None = None
    # Only a notify-window grant has one, as its grantor chose it. Grants stored
    # before this may carry a window they never use.
    notify_window: NotifyWindow | None = None
    note: str = ""
    # Live mode: the grantor's Microsoft connection, which scheduled and
    # standing-grant work runs as. None: a grant made without a Microsoft sign-in,
    # which approves no plan built in a tenant.
    m365_connection_id: str | None = None

    @model_validator(mode="after")
    def default_identity(self) -> Self:
        if "granted_by_id" not in self.model_fields_set:
            self.granted_by_id = audit_actor_id(self.granted_by)
        if not self.grant_id:
            digest = hashlib.sha256(
                f"{self.class_key}|{self.granted_at.isoformat()}".encode()
            ).hexdigest()[:20]
            self.grant_id = f"grant-{digest}"
        return self

    @classmethod
    def from_persisted(cls, class_key: str, value: dict[str, Any]) -> ClassApproval:
        data = dict(value)
        data.setdefault("class_key", class_key)
        data.setdefault("expires_at", None)
        data.setdefault("granted_scope", None)
        data.setdefault("version", 1)
        return cls.model_validate(data)

    def is_active(self, now: datetime) -> bool:
        if self.expires_at is None:
            return True
        return _as_utc(now) < _as_utc(self.expires_at)

    def covers(
        self,
        plan: PlanArtifact,
        now: datetime,
        *,
        targets_used_today: int = 0,
    ) -> bool:
        if targets_used_today < 0:
            raise ValueError("targets_used_today cannot be negative")
        if not self.is_active(now):
            return False
        scope = self.granted_scope
        if scope is None:
            return True
        target_count = plan_target_count(plan)
        if scope.max_targets_per_run is not None and target_count > scope.max_targets_per_run:
            return False
        if (
            scope.max_targets_per_day is not None
            and targets_used_today + target_count > scope.max_targets_per_day
        ):
            return False
        return scope.allows_time(now)


class ApprovalStore:
    """Atomic standing-grant store sharing the execution coordinator's lock."""

    def __init__(
        self,
        path: Path,
        lock_path: Path | None = None,
        *,
        repo: GrantRepo | None = None,
        locks: Locks | None = None,
    ):
        self.path = Path(path)
        self.lock_path = Path(lock_path or self.path.with_suffix(self.path.suffix + ".lock"))
        self.repo = repo or FileJsonRepo(self.path)
        self.locks = locks or FileLocks({"execution": self.lock_path})

    def _read_unlocked(self) -> dict[str, ClassApproval]:
        raw = self.repo.read()
        return {key: ClassApproval.from_persisted(key, value) for key, value in raw.items()}

    def _write_unlocked(self, approvals: dict[str, ClassApproval]) -> None:
        self.repo.write({key: value.model_dump(mode="json") for key, value in approvals.items()})

    def grant(
        self,
        class_key: str,
        by: str,
        *,
        now: datetime,
        expires_at: datetime,
        autonomy: AutonomyLevel = AutonomyLevel.APPROVE_CLASS,
        note: str = "",
        granted_scope: GrantScope | dict[str, Any] | None = None,
        notify_window: NotifyWindow | None = None,
        m365_connection_id: str | None = None,
    ) -> ClassApproval:
        if not by:
            raise ValueError("a standing class approval requires a named grantor")
        if _as_utc(expires_at) <= _as_utc(now):
            raise ValueError("a standing grant's expiry must be in the future")
        if autonomy is AutonomyLevel.NOTIFY_WINDOW and notify_window is None:
            raise ValueError("a notify-window grant needs the cancel window its grantor chose")
        scope = (
            GrantScope.model_validate(granted_scope)
            if isinstance(granted_scope, dict)
            else granted_scope
        )
        with self.locks.mutex("execution"):
            approvals = self._read_unlocked()
            prior = approvals.get(class_key)
            approval = ClassApproval(
                class_key=class_key,
                grant_id=f"grant-{uuid.uuid4().hex[:20]}",
                version=(prior.version + 1 if prior is not None else 1),
                granted_by=by,
                granted_at=now,
                autonomy=autonomy,
                expires_at=expires_at,
                granted_scope=scope,
                notify_window=(notify_window if autonomy is AutonomyLevel.NOTIFY_WINDOW else None),
                note=note,
                m365_connection_id=m365_connection_id,
            )
            approvals[class_key] = approval
            self._write_unlocked(approvals)
            return approval.model_copy(deep=True)

    def list(self) -> list[ClassApproval]:
        with self.locks.read("execution"):
            approvals = self._read_unlocked()
        return sorted(approvals.values(), key=lambda item: item.granted_at, reverse=True)

    def find(self, class_key: str) -> ClassApproval | None:
        """Return a grant regardless of expiry for audit and renewal views."""
        with self.locks.read("execution"):
            found = self._read_unlocked().get(class_key)
            if found is None:
                self.repo.check_visible("grant", class_key)
        return found.model_copy(deep=True) if found is not None else None

    def find_active(self, class_key: str, *, now: datetime) -> ClassApproval | None:
        approval = self.find(class_key)
        if approval is None or not approval.is_active(now):
            return None
        return approval


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        # Old stores predate timezone enforcement; interpret them as UTC.
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def class_key(plan: PlanArtifact) -> str:
    """The plan class: decision kind + the set of verbs it composes."""
    return f"{plan.decision}:" + "+".join(sorted({step.verb for step in plan.steps}))


def notify_window_decision(
    plan: PlanArtifact,
    grant: ClassApproval,
    now: datetime,
    *,
    targets_used_today: int = 0,
) -> NotifyWindowDecision:
    """Decide whether a notified plan proceeds, waits, or parks.

    The plan creation timestamp is the notification instant for this policy-only
    slice. TASK-126 will persist the actual notification/cancellation state in
    the scheduler without changing these deterministic states.
    """

    if grant.class_key != class_key(plan):
        return NotifyWindowDecision(action=NotifyWindowAction.PARK, reason="grant class mismatch")
    if not grant.covers(plan, now, targets_used_today=targets_used_today):
        return NotifyWindowDecision(
            action=NotifyWindowAction.PARK,
            reason="grant expired or plan exceeds its scope, caps, or change window",
        )
    if grant.notify_window is None:
        return NotifyWindowDecision(
            action=NotifyWindowAction.PARK, reason="the grant records no cancel window"
        )
    until = _as_utc(plan.created_at) + grant.notify_window.duration
    if _as_utc(now) < until:
        return NotifyWindowDecision(
            action=NotifyWindowAction.WAIT,
            until=until,
            reason="notification window remains open",
        )
    return NotifyWindowDecision(
        action=NotifyWindowAction.PROCEED,
        reason="notification window elapsed",
    )


def approve_via_policy(
    plan: PlanArtifact,
    policy: TrustPolicy,
    store: ApprovalStore,
    *,
    now: datetime,
) -> str:
    """Approve a plan under policy, or require the appropriate guarded path."""

    confidence_basis = policy.confidence_basis(plan)
    confirmation_basis = policy.confirmation_basis(plan)
    level = policy.plan_level(plan)
    if level is AutonomyLevel.APPROVE_EACH:
        recorded_basis = confidence_basis or confirmation_basis
        if recorded_basis is not None:
            plan.approval_basis = ApprovalBasis(kind="human", reason=recorded_basis)
        raise HumanApprovalRequired(
            f"{confidence_basis or 'policy rung is approve-each'}: a named person must "
            "approve it in the app, signed in to Microsoft"
        )
    if level is AutonomyLevel.NOTIFY_WINDOW:
        raise HumanApprovalRequired(
            "policy rung is notify-window: notify and evaluate "
            "notify_window_decision before approval"
        )
    standing: ClassApproval | None = None
    if level is AutonomyLevel.APPROVE_CLASS:
        key = class_key(plan)
        standing = store.find_active(key, now=now)
        if standing is None or not standing.covers(plan, now):
            raise HumanApprovalRequired(
                f"no active standing approval covers class '{key}': grant or renew one when "
                "approving a plan of that class in the app, signed in to Microsoft"
            )
        actor = (
            f"policy:approve-class (standing approval by {standing.granted_by} "
            f"on {standing.granted_at:%Y-%m-%d})"
        )
    else:
        actor = "policy:autonomous (auto-approved; notification still required)"
    if confirmation_basis is not None:
        actor = f"{actor} ({confirmation_basis})"
    basis = None
    if level is AutonomyLevel.APPROVE_CLASS:
        assert standing is not None  # established by the covering-grant branch above
        basis = ApprovalBasis(
            kind="grant",
            grant_id=standing.grant_id,
            grant_version=standing.version,
            class_key=standing.class_key,
            reason=confirmation_basis,
        )
    plan.approve(actor, basis=basis)
    return actor
