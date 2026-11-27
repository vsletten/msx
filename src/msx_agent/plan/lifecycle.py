"""Domain plan-lifecycle facade shared by transport adapters.

This module mints typed scenario plans, records guarded approvals, exposes standing
approval inventory, and manages schedules. Tenant execution and verification stay
owned by :mod:`msx_agent.plan.execution`; adapters must never create their own run
ledger.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from pydantic import BaseModel, Field

from msx_agent.chassis.diagnosis import diagnose_blocked_user
from msx_agent.plan import runner as plan_runner
from msx_agent.plan.artifact import PlanArtifact, PlanStatus
from msx_agent.plan.policy import (
    AutonomyLevel,
    ClassApproval,
    TrustPolicy,
    class_key,
    grant_refusal,
    plan_target_count,
)
from msx_agent.playbooks import compliance_rescue, remediation_dispatch, vra_expedite
from msx_agent.schedule import ScheduleCreate, ScheduleService
from msx_agent.schedule.model import Schedule
from msx_agent.verbs.base import PlannedRequest
from msx_agent.verbs.intune_actions import read_scope_tag_ids
from msx_agent.wording import plural

if TYPE_CHECKING:
    from msx_agent.graph.port import GraphPort
    from msx_agent.persistence import Backend
    from msx_agent.store import TenantStore


class ScheduleOperation(StrEnum):
    LIST = "list"
    CREATE = "create"
    PAUSE = "pause"


class PlanCreated(BaseModel):
    plan_id: str
    scenario_id: str
    status: PlanStatus
    trust_requirement: str
    verb_trust_requirements: dict[str, str]
    class_key: str
    blast_radius_targets: int
    blast_radius_summary: str
    payload_preview: list[PlannedRequest] = Field(default_factory=list)


class ApprovalRequest(BaseModel):
    plan_id: str
    status: PlanStatus
    approval_url: str
    expires_at: datetime


class ApprovalResult(BaseModel):
    plan_id: str
    status: PlanStatus
    approved_by: str


class StandingApprovalsResult(BaseModel):
    approvals: list[ClassApproval]


class SchedulesResult(BaseModel):
    operation: ScheduleOperation
    schedules: list[Schedule]


class PlanLifecycleService:
    """Scenario-neutral guarded lifecycle operations over one tenant store."""

    def __init__(self, store: TenantStore) -> None:
        self.store = store
        self.schedules = ScheduleService(store)

    def create_plan(
        self,
        scenario: str,
        params: dict[str, Any],
        *,
        provenance: str,
    ) -> PlanCreated:
        client = self.store.client()
        plan = _build_scenario_plan(
            scenario,
            params,
            client=client,
            provenance=provenance,
            state_path=self.store.state_path,
            backend=self.store.backend,
        )
        if plan.steps:
            plan_runner.run_dry_run(client, plan)
        if client.write_calls:
            raise AssertionError("plan creation dry-run attempted a tenant write")
        self.store.save(plan)
        targets = plan_target_count(plan)
        requirement = self._trust_requirement(plan, datetime.now(UTC))
        return PlanCreated(
            plan_id=plan.plan_id,
            scenario_id=plan.scenario_id,
            status=plan.status,
            trust_requirement=requirement.value,
            # A disruptive step takes its own named approval whatever covers the plan.
            verb_trust_requirements={
                step.verb: (
                    AutonomyLevel.APPROVE_EACH.value
                    if step.approval_required
                    else requirement.value
                )
                for step in plan.steps
            },
            class_key=class_key(plan),
            blast_radius_targets=targets,
            blast_radius_summary=(
                f"{plural(targets, 'explicit target')} across {plural(len(plan.steps), 'verb')}"
            ),
            payload_preview=_payload_preview(plan),
        )

    def request_approval(
        self,
        plan_id: str,
        *,
        now: datetime | None = None,
    ) -> ApprovalRequest:
        plan = self.store.load(plan_id)
        if plan.status not in {PlanStatus.DRY_RUN, PlanStatus.APPROVED}:
            raise ValueError(
                f"plan {plan_id} is {plan.status.value}; approval can be requested only "
                "for a dry-run or already-approved plan"
            )
        observed = _aware(now or datetime.now(UTC))
        # How long a relayed approval link stays good: a link found in a channel later
        # must not approve a request nobody is waiting on. The portal refuses an
        # approval made through an expired link (portal _refuse_expired_link).
        try:
            ttl_minutes = int(os.environ.get("MSX_APPROVAL_URL_TTL_MINUTES", "60"))
        except ValueError as exc:
            raise ValueError("MSX_APPROVAL_URL_TTL_MINUTES must be an integer") from exc
        if not 1 <= ttl_minutes <= 1440:
            raise ValueError("MSX_APPROVAL_URL_TTL_MINUTES must be between 1 and 1440")
        expires_at = observed + timedelta(minutes=ttl_minutes)
        return ApprovalRequest(
            plan_id=plan_id,
            status=plan.status,
            approval_url=approval_link(portal_base_url(), plan_id, expires_at),
            expires_at=expires_at,
        )

    def approve(self, plan_id: str) -> ApprovalResult:
        """Report an approved plan; refuse every other one.

        A plan is approved in the app by a person signed in to Microsoft (D7). Neither
        an OBO identity nor a standing grant stands in for that sign-in, and a plan
        built without a tenant is never approved."""
        plan = self.store.load(plan_id)
        if plan.status in {PlanStatus.APPROVED, PlanStatus.EXECUTED, PlanStatus.VERIFIED}:
            return ApprovalResult(
                plan_id=plan_id,
                status=plan.status,
                approved_by=plan.approved_by or "unknown",
            )
        if plan.status is not PlanStatus.DRY_RUN:
            raise ValueError(f"plan {plan_id} is {plan.status.value}, not ready for approval")
        if plan.tenant_id is None:
            raise PermissionError(
                f"plan {plan_id} was built without a tenant; build it again while signed in "
                "to Microsoft"
            )
        raise PermissionError(
            f"plan {plan_id} acts on Microsoft tenant {plan.tenant_id}; approve it in "
            "the app while signed in to Microsoft"
        )

    def standing_approvals(self) -> StandingApprovalsResult:
        return StandingApprovalsResult(approvals=self.store.approvals().list())

    def manage_schedules(
        self,
        operation: ScheduleOperation,
        *,
        request: ScheduleCreate | None,
        schedule_id: str | None,
        enabled: bool,
        now: datetime,
    ) -> SchedulesResult:
        observed = _aware(now)
        if operation is ScheduleOperation.LIST:
            return SchedulesResult(operation=operation, schedules=self.schedules.store.list())
        if self.store.live_capable:
            # Schedules run as their grantor's Microsoft connection, so they are
            # created and changed by a signed-in person in the app, never here.
            raise PermissionError(
                "this deployment acts on a Microsoft tenant; create and change schedules "
                "in the app while signed in to Microsoft"
            )
        if operation is ScheduleOperation.CREATE:
            if request is None:
                raise ValueError("schedule create requires request")
            template = _schedule_template(
                request.scenario_id,
                request.params,
                client=self.store.client(),
            )
            self._require_schedule_grant(
                request.binding,
                template,
                observed,
                require_active=True,
            )
            schedule = self.schedules.store.add(request, now=observed)
            if request.run_now:
                self.schedules.tick(now=observed)
                schedule = self.schedules.store.get(schedule.id)
            return SchedulesResult(operation=operation, schedules=[schedule])
        if schedule_id is None:
            raise ValueError("schedule pause requires schedule_id")
        schedule = self.schedules.store.get(schedule_id)
        template = _schedule_template(
            schedule.scenario_id,
            schedule.params,
            client=self.store.client(),
        )
        self._require_schedule_grant(
            schedule.binding,
            template,
            observed,
            require_active=enabled,
        )
        updated = self.schedules.store.pause(schedule_id, now=observed, enabled=enabled)
        return SchedulesResult(operation=operation, schedules=[updated])

    def _require_schedule_grant(
        self,
        binding: str | None,
        plan: PlanArtifact,
        now: datetime,
        *,
        require_active: bool,
    ) -> ClassApproval:
        expected = class_key(plan)
        if binding is None:
            raise PermissionError("schedule mutation requires an existing standing grant binding")
        if binding != expected:
            raise PermissionError("schedule binding does not match the scenario plan class")
        grant = (
            self._covering_grant(plan, now)
            if require_active
            else self.store.approvals().find(binding)
        )
        if grant is None:
            qualifier = "active and covering " if require_active else "existing "
            raise PermissionError(f"schedule mutation requires an {qualifier}standing grant")
        return grant

    def _trust_requirement(self, plan: PlanArtifact, now: datetime) -> AutonomyLevel:
        """What approves this plan now: a named person, or the grant that covers it."""
        if grant_refusal(plan) is None:
            grant = self._covering_grant(plan, now)
            if grant is not None:
                return grant.autonomy
        return TrustPolicy().plan_level(plan)

    def _covering_grant(self, plan: PlanArtifact, now: datetime) -> ClassApproval | None:
        grant = self.store.approvals().find_active(class_key(plan), now=now)
        if grant is None or grant.autonomy not in {
            AutonomyLevel.APPROVE_CLASS,
            AutonomyLevel.AUTONOMOUS,
        }:
            return None
        if not grant.covers(plan, now):
            return None
        if grant.m365_connection_id and plan.tenant_id is None:
            return None  # a tenant grant covers only plans built in a tenant
        scope = grant.granted_scope
        if scope is not None and scope.scope_tag is not None:
            if plan.subject_device_id is None:
                return None
            tags = read_scope_tag_ids(
                self.store.client(),
                plan.subject_device_id,
                purpose="evaluate standing-grant device scope tag",
            )
            if scope.scope_tag not in tags:
                return None
        return grant


def portal_base_url() -> str:
    """The portal origin a person opens: the request's own, or the configured one.

    A laptop's portal is ``msx serve`` on its default address; a hosted deployment
    has no such default and must be told (MSX_PORTAL_URL)."""
    from msx_agent.portal.auth import hosted, portal_origin

    base = portal_origin.get() or os.environ.get("MSX_PORTAL_URL")
    if base:
        return base.rstrip("/")
    if hosted():
        raise ValueError(
            "no portal address for the approval link: call msx over the portal's own /mcp, "
            "or set MSX_PORTAL_URL to the portal's public URL"
        )
    from msx_agent.cli import SERVE_HOST, SERVE_PORT

    return f"http://{SERVE_HOST}:{SERVE_PORT}"


def approval_link(base: str, plan_id: str, expires_at: datetime) -> str:
    """The plan's page, carrying when the request for approval lapses.

    The link grants nothing: approving still takes a signed-in approver. It only
    lets the portal refuse an approval made through a stale request."""
    stamp = expires_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{base}/#/plans/{quote(plan_id, safe='')}/approval/{stamp}"


def _payload_preview(plan: PlanArtifact) -> list[PlannedRequest]:
    return [
        request
        for step in plan.steps
        if step.dry_run is not None
        for request in step.dry_run.planned_writes
    ]


_SUPPORTED_SCENARIOS = (
    "remediation-dispatch",
    "vuln-remediation",
    "compliance-rescue",
)
_SCHEDULABLE_SCENARIOS = frozenset({"remediation-dispatch"})


def _build_scenario_plan(
    scenario: str,
    params: dict[str, Any],
    *,
    client: GraphPort,
    provenance: str,
    state_path: Path | None = None,
    backend: Backend | None = None,
) -> PlanArtifact:
    if scenario == "remediation-dispatch":
        return remediation_dispatch.build_plan(**params, provenance=provenance, client=client)
    if scenario == "vuln-remediation":
        normalized = dict(params)
        if "release" in normalized and "quality_update_release" not in normalized:
            normalized["quality_update_release"] = normalized.pop("release")
        from msx_agent.gates.storage import load_effective_policy

        plan = vra_expedite.build_plan(
            client,
            **normalized,
            state_path=state_path,
            effective_policy=load_effective_policy("vuln-remediation", state_path, backend=backend),
        )
    elif scenario == "compliance-rescue":
        normalized = dict(params)
        try:
            upn = str(normalized.pop("upn"))
        except KeyError as exc:
            raise ValueError("compliance-rescue requires params.upn") from exc
        diagnosis = diagnose_blocked_user(client, upn)
        plan = compliance_rescue.build_plan(diagnosis, **normalized, client=client)
    else:
        choices = ", ".join(_SUPPORTED_SCENARIOS)
        raise ValueError(f"unsupported scenario; choose {choices}")
    plan.provenance = provenance
    return plan


def _schedule_template(
    scenario_id: str,
    params: dict[str, Any],
    *,
    client: GraphPort,
) -> PlanArtifact:
    if scenario_id not in _SCHEDULABLE_SCENARIOS:
        choices = ", ".join(sorted(_SCHEDULABLE_SCENARIOS))
        raise ValueError(f"unsupported scheduled scenario; choose {choices}")
    return _build_scenario_plan(
        scenario_id,
        params,
        client=client,
        provenance="mcp:schedule-template",
        state_path=None,
    )


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("lifecycle clock must be timezone-aware")
    return value.astimezone(UTC)


__all__ = [
    "ApprovalRequest",
    "approval_link",
    "portal_base_url",
    "ApprovalResult",
    "PlanCreated",
    "PlanLifecycleService",
    "ScheduleOperation",
    "SchedulesResult",
    "StandingApprovalsResult",
]
