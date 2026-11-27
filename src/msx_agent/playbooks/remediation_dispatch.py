"""Symptom-to-curated-pack remediation dispatch playbook.

The operator names the fix pack, or Jev maps the observed symptom to one. msx never
picks a pack from the words in a symptom: without either choice it refuses.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from msx_agent import sources
from msx_agent.chassis.checkin import checkin_threshold_days
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort, GraphRouteError
from msx_agent.judgment.backends import JudgmentError
from msx_agent.judgment.typesafe import ChoiceAnswer, TypeSafeClientProtocol
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired, TokenUnavailable
from msx_agent.plan.artifact import PlanArtifact, PlanStep, VerificationCheck
from msx_agent.plan.runner import (
    ResultNotReported,
    VerificationPending,
    execute,
    probe_idempotency,
    run_dry_run,
)
from msx_agent.verbs.remediation import (
    FIX_PACKS,
    FixPack,
    FixPackPreconditions,
    bind_pack,
    run_outcome,
    state_updated_at,
)
from msx_agent.wording import plural

NONE_OF_THESE = "none_of_these"
# The confidence Jev's choice must reach before it dispatches; below it the operator
# chooses the pack. Uncalibrated: nothing has measured Jev's confidence against
# operator outcomes yet. MSX_DISPATCH_MIN_CONFIDENCE overrides it, and the portal shows
# the value in force, and its basis, beside Jev's confidence.
DEFAULT_DISPATCH_MIN_CONFIDENCE = 0.8
_MIN_CONFIDENCE_ENV = "MSX_DISPATCH_MIN_CONFIDENCE"
_CHOOSE_PACK = "choose the fix pack yourself (pack_id) to dispatch one"


class RemediationDecision(BaseModel):
    pack_id: str
    symptom_class: str
    rationale: str
    judgment_source: str = "operator"
    evidence: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    # The minimum ``confidence`` was judged against (dispatch_min_confidence).
    confidence_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    probabilities: dict[str, float] = Field(default_factory=dict)


def dispatch_choice_question(
    fix_packs: Mapping[str, FixPack] = FIX_PACKS,
) -> dict[str, Any]:
    """Build the Jev Choice from the live curated catalog, never a parallel list."""

    # Criteria describe observable symptoms only. Script mechanics and execution
    # preconditions are enforced by code (attestations, verbs), and putting them here
    # made Jev hedge toward none_of_these on ordinary operator wording.
    criteria: dict[str, str] = {
        pack_id: (f"{pack.observed_symptoms} Symptom classes: {', '.join(pack.symptom_classes)}.")
        for pack_id, pack in fix_packs.items()
    }
    criteria[NONE_OF_THESE] = (
        "The symptom is unrelated to every fix pack above, explicitly negates it, or "
        "reports problems belonging to more than one fix pack. Never invent a fix class."
    )
    return {
        "type": "choice",
        "instructions": (
            "Choose the curated fix pack whose observed symptoms match the operator's "
            "report in `state.symptom`; `state.device` identifies the affected device. "
            "Choose none_of_these when the report is unrelated, negated, or spans "
            "several fix packs."
        ),
        "criteria": criteria,
    }


def dispatch_min_confidence() -> float:
    raw = os.environ.get(_MIN_CONFIDENCE_ENV, str(DEFAULT_DISPATCH_MIN_CONFIDENCE))
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{_MIN_CONFIDENCE_ENV} must be a number within [0, 1]") from exc
    if not 0.0 <= value <= 1.0:
        raise ValueError(f"{_MIN_CONFIDENCE_ENV} must be within [0, 1]")
    return value


def dispatch_min_confidence_basis() -> str:
    """Where ``dispatch_min_confidence()`` comes from, to be shown beside it."""
    if _MIN_CONFIDENCE_ENV in os.environ:
        return f"set by this deployment's {_MIN_CONFIDENCE_ENV}"
    return (
        f"uncalibrated: msx has no outcome data yet to set it from; {_MIN_CONFIDENCE_ENV} sets it"
    )


def _ranked_candidates(probabilities: Mapping[str, float]) -> list[tuple[str, float]]:
    return sorted(probabilities.items(), key=lambda item: (-item[1], item[0]))


def _refusal(top_two: list[tuple[str, float]], confidence: float, threshold: float) -> ValueError:
    candidates = ", ".join(f"{name}={probability:.2f}" for name, probability in top_two)
    return ValueError(
        "symptom does not map to a curated fix pack; "
        f"top candidates: {candidates}; confidence {confidence:.2f}; threshold {threshold:.2f}; "
        f"{_CHOOSE_PACK}"
    )


def decide(
    symptom: str,
    judgment: TypeSafeClientProtocol | None = None,
    *,
    device_facts: Mapping[str, Any] | None = None,
    pack_id: str | None = None,
) -> RemediationDecision:
    """The one reviewed fix pack for this symptom: the operator's choice, else Jev's.

    This is deliberately the only judgment seam. It returns a typed pack id;
    scripts and Graph payloads remain inaccessible to judgment. With neither a
    named pack nor a confident Jev answer it refuses, and says why.
    """

    if pack_id is not None:
        if pack_id not in FIX_PACKS:
            raise ValueError(
                f"unknown curated fix pack {pack_id!r}; choose one of: {', '.join(FIX_PACKS)}"
            )
        pack = FIX_PACKS[pack_id]
        return RemediationDecision(
            pack_id=pack.id,
            symptom_class=pack.symptom_classes[0],
            rationale=f"The operator chose curated fix pack {pack.id} for this symptom.",
            judgment_source="operator",
            evidence=[f"symptom: {symptom}"],
        )

    # === LLM JUDGMENT SEAM ===
    if judgment is None:
        raise ValueError(f"msx doesn't map symptom text to a fix pack without Jev; {_CHOOSE_PACK}")
    try:
        response = judgment.system_one(
            state={"symptom": symptom, "device": dict(device_facts or {})},
            questions={"fix_pack": dispatch_choice_question()},
        )
        answer = response.answers["fix_pack"]
        if not isinstance(answer, ChoiceAnswer):
            raise JudgmentError("TypeSafe fix_pack answer was not a Choice")
    except (JudgmentError, KeyError) as exc:
        raise ValueError(f"Jev could not map the symptom ({exc}); {_CHOOSE_PACK}") from exc

    ranked = _ranked_candidates(answer.probabilities)
    threshold = dispatch_min_confidence()
    top_id = ranked[0][0]
    if top_id == NONE_OF_THESE or top_id not in FIX_PACKS or answer.confidence < threshold:
        raise _refusal(ranked[:2], answer.confidence, threshold)

    runner_up = ranked[1]
    pack = FIX_PACKS[top_id]
    return RemediationDecision(
        pack_id=top_id,
        symptom_class=pack.symptom_classes[0],
        rationale=(
            f"Selected curated fix pack {top_id} at confidence {answer.confidence:.2f} "
            f"(threshold {threshold:.2f}); runner-up {runner_up[0]}={runner_up[1]:.2f}."
        ),
        judgment_source=f"jev:{response.model}",
        evidence=[f"symptom: {symptom}"]
        + [f"device.{key}: {value}" for key, value in sorted((device_facts or {}).items())],
        confidence=answer.confidence,
        confidence_threshold=threshold,
        probabilities=answer.probabilities,
    )
    # === /LLM JUDGMENT SEAM ===


def build_plan(
    symptom: str,
    device_id: str,
    *,
    pack_id: str | None = None,
    judgment: TypeSafeClientProtocol | None = None,
    device_facts: Mapping[str, Any] | None = None,
    preconditions: FixPackPreconditions | dict[str, bool] | None = None,
    pack_parameters: Mapping[str, Mapping[str, Any]] | None = None,
    now: datetime | None = None,
    plan_id: str | None = None,
    provenance: str = "interactive",
    app_id: str | None = None,
    escalate_to_required: bool = False,
    target_group_id: str | None = None,
    client: GraphPort | None = None,
) -> PlanArtifact:
    """The dry-run-ready dispatch plan.

    ``pack_id`` is the operator's chosen pack; without it ``judgment`` (Jev) maps the
    symptom. ``pack_parameters`` holds the operator's settings per pack id, for
    whichever pack is chosen. ``app_id`` is the Intune mobileApp id of the Win32 app an
    app-scoped pack acts on. ``escalate_to_required`` is the operator's explicit choice
    to also assign that app as required to the Entra group ``target_group_id``. Ids are
    GUIDs in the tenant the plan is for."""
    del client  # the tenant is the acting one; the verbs' dry runs read it
    app_id = app_id or None
    target_group_id = target_group_id or None
    if app_id is not None:
        app_id = odata.guid(app_id, "app_id (the Win32 app's Intune id)")
    if target_group_id is not None:
        target_group_id = odata.guid(target_group_id, "target_group_id (the Entra group id)")
    if target_group_id is not None and not escalate_to_required:
        raise ValueError(
            "target_group_id is the group for the required-assignment escalation; turn the "
            "escalation on (escalate_to_required) or leave the group out"
        )
    settings = dict(pack_parameters or {})
    unknown_packs = sorted(set(settings) - set(FIX_PACKS))
    if unknown_packs:
        named = "an unknown fix pack" if len(unknown_packs) == 1 else "unknown fix packs"
        raise ValueError(f"settings name {named}: {', '.join(unknown_packs)}")
    decision = decide(symptom, judgment, device_facts=device_facts, pack_id=pack_id)
    pack = FIX_PACKS[decision.pack_id]
    # Refuse a missing app, a script-unsafe id or a bad setting now, before any read.
    bound = bind_pack(pack, app_id if pack.acts_on_app else None, settings.get(pack.id))
    publish_params: dict[str, Any] = {"pack_id": decision.pack_id, "device_id": device_id}
    if pack.acts_on_app:
        publish_params["app_id"] = app_id
    if pack.parameters:
        publish_params["parameters"] = bound.settings
    observed = FixPackPreconditions.model_validate(preconditions or {})
    precondition_values = observed.model_dump(mode="json")
    publish_params["preconditions"] = precondition_values
    steps = [
        PlanStep(
            verb="publish_fix_pack",
            params=publish_params,
            expected_effect="Reuse or publish the exact reviewed detection/remediation package",
        ),
        PlanStep(
            verb="run_fix_pack",
            params={
                "device_id": device_id,
                "device_ids": [device_id],
                "script_policy_id": "$ref:script_policy_id",
                "preconditions": precondition_values,
            },
            expected_effect=(
                "Intune accepts one on-demand run; verification reads the device's result "
                "once it reports"
            ),
        ),
    ]
    if escalate_to_required:
        if not pack.acts_on_app:
            raise ValueError(
                f"fix pack {pack.id} acts on the device, not an app: there is no app to "
                "escalate to a required assignment"
            )
        if target_group_id is None:
            raise ValueError(
                "the required-assignment escalation needs the Entra group to assign the app "
                "to (target_group_id)"
            )
        steps.append(
            PlanStep(
                verb="set_app_assignment",
                params={
                    "app_id": app_id,
                    "target_group_id": target_group_id,
                    "group_ids": [target_group_id],
                    "device_ids": [device_id],
                    "install_intent": "required",
                },
                expected_effect=("Assign the Win32 app as required to the operator's chosen group"),
            )
        )
    payload = {
        "created_at": now or datetime.now(UTC),
        "scenario_id": "remediation-dispatch",
        "subject_device_id": device_id,
        "provenance": provenance,
        "trigger": f"Device symptom: {symptom}",
        "decision": decision.pack_id,
        "rationale": decision.rationale,
        "judgment_source": decision.judgment_source,
        "confidence": decision.confidence,
        "confidence_threshold": decision.confidence_threshold,
        "signals": decision.probabilities,
        "receipts": [
            Receipt(
                claim=(
                    "The operator's attestations for the remediation requirements the tenant "
                    "can't answer"
                ),
                call=ApiCall(method="PRECONDITION", url="msx://remediation-dispatch/preconditions"),
                evidence=precondition_values,
                source=sources.DEPLOY_REMEDIATIONS,
            )
        ],
        "steps": steps,
    }
    if plan_id is not None:
        payload["plan_id"] = plan_id
    return PlanArtifact.model_validate(payload)


def _now() -> datetime:
    return datetime.now(UTC)


def _unreported(
    client: GraphPort, policy_id: str, device_id: str, dispatched_at: datetime
) -> VerificationPending:
    """Still pending, or, once the tenant's own check-in threshold has passed since the
    dispatch, not reported: a device that quiet is one Intune itself counts as gone."""
    accepted = (
        f"Intune accepted fix pack {policy_id} for device {device_id} at "
        f"{dispatched_at.isoformat()}"
    )
    try:
        threshold = checkin_threshold_days(client)
    except (AuthorizationExpired, TokenUnavailable, ApiNotGranted):
        raise  # sign in again or grant the API, as for any other read
    except (GraphRouteError, RuntimeError, ValueError) as exc:
        return VerificationPending(
            f"{accepted}; no result reported yet. The tenant's compliance check-in threshold "
            f"couldn't be read ({exc}), so msx keeps waiting; verify again later."
        )
    deadline = dispatched_at + timedelta(days=threshold.days)
    if _now() < deadline:
        return VerificationPending(
            f"{accepted}; no result reported yet. The device runs it once the push reaches it "
            f"and reports afterwards; verify again later. msx waits until "
            f"{deadline.isoformat()}, the tenant's {threshold.days}-day compliance check-in "
            "threshold."
        )
    return ResultNotReported(
        f"{accepted}; not reported: no result in the {plural(threshold.days, 'day')} "
        "the tenant allows "
        "a device to go without checking in (Intune's compliance check-in threshold, "
        f"deviceComplianceCheckinThresholdDays, {sources.DEVICE_MANAGEMENT_SETTINGS}). "
        "Not a failure: the device never reported. Verify the plan again if it does."
    )


def verify(client: GraphPort, plan: PlanArtifact) -> list[VerificationCheck]:
    """Read the device's run result, and record a verdict only once the device reports it.

    deviceRunStates holds each device's latest result (sources.DEVICE_HEALTH_SCRIPT_DEVICE_STATE),
    so only this device's entry, updated at or after the dispatch, is this run's.
    Until it is reported the plan stays executed: this raises VerificationPending, and
    a later verify (the operator's, or the scheduler's next read) reads it again. Once the
    tenant's compliance check-in threshold has passed since the dispatch, it raises
    ResultNotReported instead: still not a failure, and the plan stays verifiable."""

    run_step = next((step for step in plan.steps if step.verb == "run_fix_pack"), None)
    if run_step is None or run_step.execution is None:
        raise RuntimeError("remediation verification requires an executed run_fix_pack step")
    policy_id = str(run_step.execution.output["script_policy_id"])
    device_id = str(run_step.execution.output["device_id"])
    dispatched_at = datetime.fromisoformat(str(run_step.execution.output["dispatched_at"]))
    url = (
        f"{sources.GRAPH}/beta/deviceManagement/deviceHealthScripts/{odata.segment(policy_id)}/"
        "deviceRunStates?$expand=managedDevice"
    )
    states = client.get(url, purpose="verify remediation dispatch outcome")["value"]
    observed = next(
        (
            item
            for item in states
            if item.get("managedDevice", {}).get("id") == device_id
            and state_updated_at(item) >= dispatched_at
        ),
        None,
    )
    outcome = run_outcome(observed)
    if outcome == "not_reported":
        raise _unreported(client, policy_id, device_id, dispatched_at)
    check = VerificationCheck(
        description=(
            f"Fix pack run on {device_id} reported "
            f"remediation {observed.get('remediationState') if observed else None}, "
            f"detection {observed.get('detectionState') if observed else None}"
        ),
        passed=outcome == "passed",
        receipts=[
            Receipt(
                claim=f"On-demand remediation state re-read for managed device {device_id}",
                call=ApiCall(method="GET", url=url),
                evidence=observed or {},
                source=sources.DEVICE_HEALTH_SCRIPT_RUN_STATES,
            )
        ],
    )
    checks = [check]
    assignment_step = next((step for step in plan.steps if step.verb == "set_app_assignment"), None)
    if assignment_step is not None:
        app_id = str(assignment_step.params["app_id"])
        group_id = str(assignment_step.params["target_group_id"])
        assignment_url = (
            f"{sources.GRAPH}/v1.0/deviceAppManagement/mobileApps/{odata.segment(app_id)}"
            "/assignments"
        )
        assignments = client.get(
            assignment_url,
            purpose="verify required app assignment escalation",
        )["value"]
        matching = next(
            (
                item
                for item in assignments
                if item.get("intent") == "required"
                and item.get("target", {}).get("groupId") == group_id
            ),
            None,
        )
        checks.append(
            VerificationCheck(
                description=f"Required app assignment targets group {group_id}",
                passed=matching is not None,
                receipts=[
                    Receipt(
                        claim="Required Win32 app assignment re-read after escalation",
                        call=ApiCall(method="GET", url=assignment_url),
                        evidence=matching or {"group_id": group_id, "state": "missing"},
                        source=sources.MOBILE_APP_ASSIGNMENTS,
                    )
                ],
            )
        )
    plan.record_verification(checks)
    return checks


__all__ = [
    "RemediationDecision",
    "ResultNotReported",
    "VerificationPending",
    "build_plan",
    "decide",
    "execute",
    "probe_idempotency",
    "run_dry_run",
    "verify",
]


def standing_class_key(pack_id: str) -> str:
    """The class a standing grant for this pack's dispatch plans names."""
    from msx_agent.plan.policy import class_key

    return class_key(
        PlanArtifact(
            scenario_id="remediation-dispatch",
            trigger="standing grant class",
            decision=pack_id,
            rationale="",
            steps=[
                PlanStep(verb="publish_fix_pack", params={}, expected_effect=""),
                PlanStep(verb="run_fix_pack", params={}, expected_effect=""),
            ],
        )
    )
