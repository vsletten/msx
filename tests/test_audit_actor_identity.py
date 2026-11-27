"""Person UUIDs must not turn delegated or automated actors into new people."""

from datetime import UTC, datetime

import pytest

from msx_agent.identity import person_id
from msx_agent.plan.artifact import ApprovalBasis, PlanArtifact, PlanStep
from msx_agent.schedule.model import ScheduleCreate
from msx_agent.store import TenantStore


def plan() -> PlanArtifact:
    return PlanArtifact(
        trigger="audit identity regression",
        decision="test",
        rationale="identity attribution",
    )


@pytest.mark.parametrize(
    "by",
    [
        "operator@example.test",
        "obo:operator@example.test",
        "obo:Operator@Example.Test",
        "OBO:Operator@Example.Test",
    ],
)
def test_person_approval_uses_canonical_id(by):
    artifact = plan()
    artifact.steps = [
        PlanStep(verb="test", params={}, expected_effect="test", approval_required=True)
    ]
    # Step approval is permitted in dry-run state, without needing verb execution.
    from msx_agent.plan.artifact import PlanStatus

    artifact.status = PlanStatus.DRY_RUN
    artifact.approve_step(0, by)
    artifact.approve(by)
    expected = str(person_id("operator@example.test"))
    assert artifact.approved_by == by
    assert artifact.approved_by_id == expected
    assert artifact.steps[0].approved_by_id == expected
    assert artifact.transitions[-1].actor == by
    assert artifact.transitions[-1].actor_id == expected


def test_automated_lifecycle_preserves_actor_without_person_id():
    artifact = plan()
    artifact.record_dry_run([])
    artifact.approve("operator@example.test")
    artifact.record_execution([])
    artifact.record_verification([])
    for transition in artifact.transitions:
        if transition.actor == "agent":
            assert transition.actor_id is None
    assert artifact.transitions[1].actor_id == str(person_id("operator@example.test"))


@pytest.mark.parametrize(
    "actor",
    [
        "policy:autonomous (auto-approved)",
        "policy:approve-class grant=test human=operator@example.test",
    ],
)
def test_policy_approval_is_not_a_person(actor):
    artifact = plan()
    artifact.record_dry_run([])
    artifact.approve(actor, basis=ApprovalBasis(kind="grant"))
    assert artifact.approved_by == actor
    assert artifact.approved_by_id is None
    assert artifact.transitions[-1].actor_id is None


@pytest.mark.parametrize("by", [None, "operator@example.test", "obo:operator@example.test"])
def test_schedule_removal_retains_service_or_canonical_person(tmp_path, by):
    now = datetime(2026, 1, 1, tzinfo=UTC)
    store = TenantStore(data_dir=tmp_path).schedules()
    schedule = store.add(
        ScheduleCreate(
            timezone="UTC",
            params={},
            cadence="* * * * *",
            created_by="operator@example.test",
            run_now=True,
        ),
        now=now,
    )
    run = store.claim_due(now=now)[0]
    if by is None:
        store.remove(schedule.id, now=now)
    else:
        store.remove(schedule.id, now=now, by=by)
    retained = store.get_run(run.id)
    assert retained.canceled_by == (by or "schedule removal")
    assert retained.canceled_by_id == (str(person_id("operator@example.test")) if by else None)


def test_named_local_person_retains_stable_id():
    artifact = plan()
    artifact.record_dry_run([])
    artifact.approve("local-operator")
    assert artifact.approved_by_id == str(person_id("local-operator"))


def test_legacy_transition_without_id_still_loads():
    artifact = plan()
    artifact.record_dry_run([])
    payload = artifact.model_dump()
    del payload["transitions"][0]["actor_id"]
    assert PlanArtifact.model_validate(payload).transitions[0].actor_id is None
