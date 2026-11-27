"""The plan artifact IS the audit record (design decision §4.4).

Lifecycle: proposed → dry_run → approved → executed → verified, with rejected
reachable from any pre-executed state and failed from execution/verification.
Transitions are guarded — a plan cannot be executed without a recorded dry-run
and an explicit approval (approve-each: the founding trust-ladder rung). Every
transition is appended to the artifact with actor and timestamp; compensating
actions of executed steps form the undo plan.

The pattern: the agent proposes, the verb executes, the record remembers.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, Field, computed_field, model_validator

from msx_agent.catalog import scenario_requires_approve_each
from msx_agent.chassis.receipts import Receipt
from msx_agent.gates.models import GateDecision
from msx_agent.identity import audit_actor_id
from msx_agent.verbs.base import CompensatingAction, VerbResult
from msx_agent.wording import plural


class PlanStatus(StrEnum):
    PROPOSED = "proposed"
    DRY_RUN = "dry_run"
    APPROVED = "approved"
    EXECUTED = "executed"
    VERIFIED = "verified"
    REJECTED = "rejected"
    FAILED = "failed"


_ALLOWED_TRANSITIONS: dict[PlanStatus, set[PlanStatus]] = {
    PlanStatus.PROPOSED: {PlanStatus.DRY_RUN, PlanStatus.REJECTED},
    PlanStatus.DRY_RUN: {PlanStatus.APPROVED, PlanStatus.REJECTED},
    PlanStatus.APPROVED: {PlanStatus.EXECUTED, PlanStatus.REJECTED, PlanStatus.FAILED},
    PlanStatus.EXECUTED: {PlanStatus.VERIFIED, PlanStatus.FAILED},
    PlanStatus.VERIFIED: set(),
    PlanStatus.REJECTED: set(),
    PlanStatus.FAILED: set(),
}


class IllegalTransition(RuntimeError):
    pass


class Transition(BaseModel):
    from_status: PlanStatus
    to_status: PlanStatus
    at: datetime
    actor: str
    actor_id: str | None = None
    note: str = ""


class MicrosoftIdentity(BaseModel):
    """The Entra account a live approval or write ran as, recorded beside the person (D6)."""

    connection_id: str
    tenant_id: str
    oid: str
    upn: str


class PlanStep(BaseModel):
    verb: str
    params: dict[str, Any]
    expected_effect: str
    approval_required: bool = False
    approved_by: str | None = None
    approved_by_id: str | None = None
    approved_as: MicrosoftIdentity | None = None
    dry_run: VerbResult | None = None
    execution: VerbResult | None = None


class VerificationCheck(BaseModel):
    description: str
    passed: bool
    # Not judged yet: what decides it doesn't exist yet (no sign-in since a rescue ran,
    # say). A pending check never passes, and leaves the plan executed to verify again.
    pending: bool = False
    receipts: list[Receipt] = Field(default_factory=list)

    @model_validator(mode="after")
    def _pending_never_passes(self) -> Self:
        if self.pending and self.passed:
            raise ValueError("a pending verification check cannot have passed")
        return self


class ApprovalBasis(BaseModel):
    """Structured approval provenance; display prose is never parsed as authority."""

    kind: Literal["human", "grant"]
    grant_id: str | None = None
    grant_version: int | None = None
    class_key: str | None = None
    reason: str | None = None


class PlanArtifact(BaseModel):
    plan_id: str = Field(default_factory=lambda: f"plan-{uuid.uuid4().hex[:12]}")
    revision: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scenario_id: str = "vuln-remediation"
    subject_device_id: str | None = None
    provenance: str = "interactive"
    trigger: str
    decision: str
    rationale: str
    judgment_source: str = "rules"
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    # The threshold ``confidence`` was judged against when the plan was built: the
    # dispatcher's minimum, or the scenario policy's confirm threshold. None: no
    # threshold was recorded, so the confidence can't stand in for a person.
    confidence_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    signals: dict[str, float] = Field(default_factory=dict)
    policy_hash: str | None = None
    gate_results: GateDecision | dict[str, Any] | None = None
    receipts: list[Receipt] = Field(default_factory=list)
    steps: list[PlanStep] = Field(default_factory=list)
    status: PlanStatus = PlanStatus.PROPOSED
    approved_by: str | None = None
    approved_by_id: str | None = None
    approval_basis: ApprovalBasis | None = None
    # The Microsoft tenant the plan's dry run read. A plan without one was built
    # without a tenant and never runs; execution and verification refuse any other.
    tenant_id: str | None = None
    approved_as: MicrosoftIdentity | None = None
    executed_as: MicrosoftIdentity | None = None
    transitions: list[Transition] = Field(default_factory=list)
    verification: list[VerificationCheck] = Field(default_factory=list)

    @computed_field
    @property
    def requires_approve_each(self) -> bool:
        """Expose the catalog's fixed trust policy to every operator surface."""

        return scenario_requires_approve_each(self.scenario_id)

    @computed_field
    @property
    def grantable(self) -> bool:
        """Whether a standing grant may approve this plan: the server's own rule."""

        from msx_agent.plan.policy import grant_refusal

        return grant_refusal(self) is None

    # -- lifecycle ---------------------------------------------------------

    def _advance(self, to: PlanStatus, actor: str, note: str = "") -> None:
        if to not in _ALLOWED_TRANSITIONS[self.status]:
            raise IllegalTransition(f"{self.status.value} → {to.value} is not allowed")
        self.transitions.append(
            Transition(
                from_status=self.status,
                to_status=to,
                at=datetime.now(UTC),
                actor=actor,
                actor_id=audit_actor_id(actor),
                note=note,
            )
        )
        self.status = to

    def record_dry_run(self, results: list[VerbResult], actor: str = "agent") -> None:
        if len(results) != len(self.steps):
            raise ValueError("one dry-run result per step required")
        for step, result in zip(self.steps, results, strict=True):
            step.dry_run = result
        self._advance(PlanStatus.DRY_RUN, actor, "write payloads rendered, nothing POSTed")

    def approve(self, by: str, *, basis: ApprovalBasis | None = None) -> None:
        if not by:
            raise ValueError("approval requires a named approver")
        self.approved_by = by
        self.approved_by_id = audit_actor_id(by)
        self.approval_basis = basis or self.approval_basis or ApprovalBasis(kind="human")
        self._advance(PlanStatus.APPROVED, by, "approve-each")

    def approve_step(
        self, index: int, by: str, *, approved_as: MicrosoftIdentity | None = None
    ) -> None:
        """Record independent consent for a disruptive step, and its Entra account when live."""
        if self.status not in {PlanStatus.DRY_RUN, PlanStatus.APPROVED}:
            raise IllegalTransition(
                f"step approval is not allowed while plan is '{self.status.value}'"
            )
        if not by:
            raise ValueError("step approval requires a named approver")
        if index < 0:
            raise ValueError(f"no plan step {index}")
        try:
            step = self.steps[index]
        except IndexError as exc:
            raise ValueError(f"no plan step {index}") from exc
        if not step.approval_required:
            raise ValueError(f"plan step {index} does not require independent approval")
        step.approved_by = by
        step.approved_by_id = audit_actor_id(by)
        step.approved_as = approved_as

    def reject(self, by: str, reason: str) -> None:
        self._advance(PlanStatus.REJECTED, by, reason)

    def record_execution(self, results: list[VerbResult], actor: str = "agent") -> None:
        if len(results) != len(self.steps):
            raise ValueError("one execution result per step required")
        for step, result in zip(self.steps, results, strict=True):
            step.execution = result
        self._advance(PlanStatus.EXECUTED, actor, f"approved by {self.approved_by}")

    def record_verification(self, checks: list[VerificationCheck], actor: str = "agent") -> None:
        failed = [c.description for c in checks if not c.passed and not c.pending]
        if not failed and any(c.pending for c in checks):
            if self.status is not PlanStatus.EXECUTED:
                raise IllegalTransition(f"{self.status.value} plans are not awaiting verification")
            self.verification = checks  # awaiting evidence: still executed, verify again
            return
        self.verification = checks
        if not failed:
            self._advance(PlanStatus.VERIFIED, actor, f"{plural(len(checks), 'check')} passed")
        else:
            self._advance(PlanStatus.FAILED, actor, f"verification failed: {failed}")

    def mark_failed(self, actor: str, note: str) -> None:
        self._advance(PlanStatus.FAILED, actor, note)

    # -- audit views ---------------------------------------------------------

    @property
    def undo_plan(self) -> list[CompensatingAction]:
        """Compensating actions of executed steps, in reverse order."""
        return [
            step.execution.compensating_action
            for step in reversed(self.steps)
            if step.execution and step.execution.changed and step.execution.compensating_action
        ]

    # -- persistence ---------------------------------------------------------

    def save(self, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.plan_id}.json"
        path.write_text(self.model_dump_json(indent=2))
        return path

    @classmethod
    def load(cls, path: Path) -> PlanArtifact:
        return cls.model_validate(json.loads(Path(path).read_text()))
