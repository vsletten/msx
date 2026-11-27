"""Plan-artifact lifecycle guards: the audit record cannot skip states."""

import json

import pytest

from msx_agent.plan.artifact import IllegalTransition, PlanArtifact, PlanStatus, PlanStep
from msx_agent.verbs.base import VerbResult


def _plan() -> PlanArtifact:
    return PlanArtifact(
        trigger="CVE trigger: CVE-2026-0001",
        decision="expedite",
        rationale="test",
        steps=[PlanStep(verb="create_entra_group", params={}, expected_effect="group exists")],
    )


def _result(mode: str = "dry_run") -> VerbResult:
    return VerbResult(verb="create_entra_group", mode=mode, changed=False, summary="test")


def test_happy_path_transitions_are_recorded_with_actors() -> None:
    plan = _plan()
    plan.record_dry_run([_result()])
    plan.approve("alex")
    plan.record_execution([_result("execute")])
    plan.record_verification([])
    assert plan.status == PlanStatus.VERIFIED
    assert plan.approved_by == "alex"
    trail = [(t.from_status.value, t.to_status.value, t.actor) for t in plan.transitions]
    assert trail == [
        ("proposed", "dry_run", "agent"),
        ("dry_run", "approved", "alex"),
        ("approved", "executed", "agent"),
        ("executed", "verified", "agent"),
    ]


def test_cannot_approve_without_dry_run() -> None:
    with pytest.raises(IllegalTransition):
        _plan().approve("alex")


def test_cannot_execute_without_approval() -> None:
    plan = _plan()
    plan.record_dry_run([_result()])
    with pytest.raises(IllegalTransition):
        plan.record_execution([_result("execute")])


def test_approval_requires_a_named_approver() -> None:
    plan = _plan()
    plan.record_dry_run([_result()])
    with pytest.raises(ValueError):
        plan.approve("")


def test_rejected_is_terminal() -> None:
    plan = _plan()
    plan.reject("alex", "not this week")
    assert plan.status == PlanStatus.REJECTED
    with pytest.raises(IllegalTransition):
        plan.record_dry_run([_result()])


def test_failed_verification_fails_the_plan() -> None:
    from msx_agent.plan.artifact import VerificationCheck

    plan = _plan()
    plan.record_dry_run([_result()])
    plan.approve("alex")
    plan.record_execution([_result("execute")])
    plan.record_verification([VerificationCheck(description="nope", passed=False)])
    assert plan.status == PlanStatus.FAILED


def test_verification_awaiting_evidence_leaves_the_plan_executed_to_verify_again() -> None:
    from msx_agent.plan.artifact import VerificationCheck

    plan = _plan()
    plan.record_dry_run([_result()])
    plan.approve("alex")
    plan.record_execution([_result("execute")])
    waiting = [
        VerificationCheck(description="re-evaluated", passed=True),
        VerificationCheck(description="no sign-in since", passed=False, pending=True),
    ]
    plan.record_verification(waiting)
    assert plan.status == PlanStatus.EXECUTED
    assert plan.verification == waiting
    plan.record_verification([VerificationCheck(description="signed in", passed=True)])
    assert plan.status == PlanStatus.VERIFIED


def test_a_failed_check_fails_the_plan_even_beside_one_still_waiting() -> None:
    from msx_agent.plan.artifact import VerificationCheck

    plan = _plan()
    plan.record_dry_run([_result()])
    plan.approve("alex")
    plan.record_execution([_result("execute")])
    plan.record_verification(
        [
            VerificationCheck(description="still noncompliant", passed=False),
            VerificationCheck(description="no sign-in since", passed=False, pending=True),
        ]
    )
    assert plan.status == PlanStatus.FAILED


def test_a_check_still_waiting_never_counts_as_passed() -> None:
    from pydantic import ValidationError

    from msx_agent.plan.artifact import VerificationCheck

    with pytest.raises(ValidationError, match="pending"):
        VerificationCheck(description="both", passed=True, pending=True)


def test_artifact_round_trips_through_disk(tmp_path) -> None:
    plan = _plan()
    plan.confidence = 0.86
    plan.signals = {"exploit_active": 0.99}
    plan.record_dry_run([_result()])
    path = plan.save(tmp_path)
    loaded = PlanArtifact.load(path)
    assert loaded.plan_id == plan.plan_id
    assert loaded.status == PlanStatus.DRY_RUN
    assert loaded.steps[0].verb == "create_entra_group"
    assert loaded.confidence == 0.86
    assert loaded.signals == {"exploit_active": 0.99}


def test_legacy_artifact_defaults_to_vulnerability_remediation(tmp_path) -> None:
    plan = PlanArtifact(trigger="legacy", decision="wait", rationale="legacy")
    payload = plan.model_dump(mode="json")
    payload.pop("scenario_id")
    payload.pop("confidence")
    payload.pop("signals")
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(payload, default=str))
    loaded = PlanArtifact.load(path)
    assert loaded.scenario_id == "vuln-remediation"
    assert loaded.confidence is None
    assert loaded.signals == {}
