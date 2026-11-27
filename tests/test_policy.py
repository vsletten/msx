"""Trust ladder (§4.6): bounded grants and guarded autonomy decisions."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import TypeAdapter

from msx_agent.plan.artifact import PlanArtifact, PlanStatus, PlanStep
from msx_agent.plan.policy import (
    ApprovalStore,
    AutonomyLevel,
    ClassApproval,
    GrantScope,
    HumanApprovalRequired,
    NotifyWindow,
    NotifyWindowAction,
    TrustPolicy,
    approve_via_policy,
    class_key,
    notify_window_decision,
)
from msx_agent.store import TenantStore
from msx_agent.verbs.base import VerbResult

NOW = datetime(2026, 8, 3, 21, 0, tzinfo=UTC)


def _plan(
    *, created_at: datetime | None = None, target_ids: list[str] | None = None
) -> PlanArtifact:
    plan = PlanArtifact(
        created_at=created_at or NOW,
        trigger="CVE trigger: CVE-2026-0001",
        decision="expedite",
        rationale="test",
        steps=[
            PlanStep(verb="create_entra_group", params={}, expected_effect="e"),
            PlanStep(
                verb="set_deployment_audience",
                params={"group_ids": target_ids or []},
                expected_effect="e",
            ),
        ],
    )
    plan.record_dry_run(
        [
            VerbResult(verb=step.verb, mode="dry_run", changed=False, summary="s")
            for step in plan.steps
        ]
    )
    return plan


def _store(tmp_path) -> ApprovalStore:
    return TenantStore(data_dir=tmp_path).approvals()


def test_most_restrictive_rung_wins() -> None:
    policy = TrustPolicy(
        default_level=AutonomyLevel.NOTIFY_WINDOW,
        per_verb={
            "create_entra_group": AutonomyLevel.APPROVE_EACH,
            "set_deployment_audience": AutonomyLevel.NOTIFY_WINDOW,
        },
    )
    assert policy.plan_level(_plan()) is AutonomyLevel.APPROVE_EACH


def test_approve_each_requires_a_human(tmp_path) -> None:
    with pytest.raises(HumanApprovalRequired):
        approve_via_policy(_plan(), TrustPolicy(), _store(tmp_path), now=NOW)


def test_low_judgment_confidence_forces_approve_each_and_records_basis(tmp_path) -> None:
    plan = _plan()
    plan.confidence = 0.60
    plan.confidence_threshold = 0.8  # what the judgment was held to when it was made
    policy = TrustPolicy(default_level=AutonomyLevel.AUTONOMOUS)

    assert policy.plan_level(plan) is AutonomyLevel.APPROVE_EACH
    reason = "confidence 0.60 below the 0.80 it was judged against"
    with pytest.raises(HumanApprovalRequired, match=reason):
        approve_via_policy(plan, policy, _store(tmp_path), now=NOW)
    assert plan.approval_basis is not None
    assert plan.approval_basis.reason == reason

    plan.approve("alex")
    assert plan.approval_basis.reason == reason


def test_confidence_is_judged_against_the_plans_own_threshold_not_a_fixed_one() -> None:
    plan = _plan()
    plan.confidence = 0.78
    policy = TrustPolicy(default_level=AutonomyLevel.AUTONOMOUS)
    plan.confidence_threshold = 0.8
    assert policy.plan_level(plan) is AutonomyLevel.APPROVE_EACH
    plan.confidence_threshold = 0.7
    assert policy.plan_level(plan) is AutonomyLevel.AUTONOMOUS
    assert "min_confidence" not in TrustPolicy.model_fields


def test_confidence_without_a_recorded_threshold_needs_a_person() -> None:
    plan = _plan()
    plan.confidence = 0.99
    assert TrustPolicy().confidence_basis(plan) == "confidence 0.99 has no recorded threshold"


def test_a_plan_says_whether_a_standing_grant_may_approve_it() -> None:
    # The portal offers a grant from this field, so it must be the server's own rule.
    plan = _plan()
    plan.scenario_id = "remediation-dispatch"
    assert plan.model_dump(mode="json")["grantable"] is True
    plan.confidence = 0.60
    plan.confidence_threshold = 0.8
    assert plan.model_dump(mode="json")["grantable"] is False
    for fixed in ("compliance-rescue", "vuln-remediation"):  # catalog trust is fixed
        pinned = _plan()
        pinned.scenario_id = fixed
        assert pinned.grantable is False


def test_plan_without_confidence_is_unaffected_by_confidence_gate() -> None:
    plan = _plan()
    policy = TrustPolicy(default_level=AutonomyLevel.AUTONOMOUS)
    assert plan.confidence is None
    assert policy.plan_level(plan) is AutonomyLevel.AUTONOMOUS


def test_approve_class_without_standing_grant_refuses(tmp_path) -> None:
    policy = TrustPolicy(default_level=AutonomyLevel.APPROVE_CLASS)
    with pytest.raises(HumanApprovalRequired, match="no active standing approval"):
        approve_via_policy(_plan(), policy, _store(tmp_path), now=NOW)


def test_approve_class_with_standing_grant_records_provenance(tmp_path) -> None:
    plan = _plan()
    policy = TrustPolicy(default_level=AutonomyLevel.APPROVE_CLASS)
    store = _store(tmp_path)
    store.grant(
        class_key(plan),
        by="alex",
        note="weekly expedites are fine",
        now=NOW,
        expires_at=NOW + timedelta(days=30),
    )

    actor = approve_via_policy(plan, policy, store, now=NOW)
    assert plan.status is PlanStatus.APPROVED
    assert "alex" in actor
    assert plan.approved_by == actor
    assert plan.transitions[-1].to_status is PlanStatus.APPROVED


def test_standing_grants_survive_reload(tmp_path) -> None:
    plan = _plan()
    _store(tmp_path).grant(class_key(plan), by="alex", now=NOW, expires_at=NOW + timedelta(days=30))
    reloaded = _store(tmp_path)
    assert reloaded.find_active(class_key(plan), now=NOW).granted_by == "alex"


def test_autonomous_auto_approves_with_notification_actor(tmp_path) -> None:
    plan = _plan()
    policy = TrustPolicy(default_level=AutonomyLevel.AUTONOMOUS)
    actor = approve_via_policy(plan, policy, _store(tmp_path), now=NOW)
    assert plan.status is PlanStatus.APPROVED
    assert "autonomous" in actor


def test_persisted_notify_only_value_loads_as_autonomous() -> None:
    policy = TrustPolicy.model_validate({"default_level": "notify_only"})
    assert policy.default_level is AutonomyLevel.AUTONOMOUS


def test_autonomy_schema_has_unique_current_rungs() -> None:
    assert TypeAdapter(AutonomyLevel).json_schema()["enum"] == [
        "approve_each",
        "approve_class",
        "notify_window",
        "autonomous",
    ]


def test_policy_cannot_bypass_the_lifecycle(tmp_path) -> None:
    # A proposed plan (no dry-run yet) must not be approvable even at rung 3.
    plan = PlanArtifact(
        trigger="t",
        decision="expedite",
        rationale="r",
        steps=[PlanStep(verb="create_entra_group", params={}, expected_effect="e")],
    )
    policy = TrustPolicy(default_level=AutonomyLevel.AUTONOMOUS)
    from msx_agent.plan.artifact import IllegalTransition

    with pytest.raises(IllegalTransition):
        approve_via_policy(plan, policy, _store(tmp_path), now=NOW)


def test_class_key_is_decision_plus_verb_set() -> None:
    assert class_key(_plan()) == "expedite:create_entra_group+set_deployment_audience"


def test_expired_grant_behaves_as_no_grant(tmp_path) -> None:
    plan = _plan()
    store = _store(tmp_path)
    store.grant(
        class_key(plan),
        by="alex",
        now=NOW - timedelta(days=91),
        expires_at=NOW - timedelta(seconds=1),
    )
    assert store.find_active(class_key(plan), now=NOW) is None
    with pytest.raises(HumanApprovalRequired, match="no active standing approval"):
        approve_via_policy(
            plan,
            TrustPolicy(default_level=AutonomyLevel.APPROVE_CLASS),
            store,
            now=NOW,
        )


def test_a_grant_has_no_expiry_msx_chose(tmp_path) -> None:
    with pytest.raises(TypeError, match="expires_at"):
        _store(tmp_path).grant("example", by="alex", now=NOW)  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="expires_at"):
        ClassApproval(class_key="example", granted_by="alex", granted_at=NOW)
    with pytest.raises(ValueError, match="in the future"):
        _store(tmp_path).grant("example", by="alex", now=NOW, expires_at=NOW)
    chosen = NOW + timedelta(days=7, hours=3)
    grant = _store(tmp_path).grant("example", by="alex", now=NOW, expires_at=chosen)
    assert grant.expires_at == chosen


def test_only_a_notify_window_grant_has_a_cancel_window_and_its_grantor_chose_it(
    tmp_path,
) -> None:
    store = _store(tmp_path)
    expires = NOW + timedelta(days=1)
    plain = store.grant("plain", by="alex", now=NOW, expires_at=expires)
    assert plain.notify_window is None  # no number nobody chose
    passed = store.grant(
        "plain", by="alex", now=NOW, expires_at=expires, notify_window=NotifyWindow(minutes=9)
    )
    assert passed.notify_window is None  # an approve-class grant never waits
    with pytest.raises(ValueError, match="cancel window"):
        store.grant(
            "notify", by="alex", now=NOW, expires_at=expires, autonomy=AutonomyLevel.NOTIFY_WINDOW
        )
    with pytest.raises(ValueError, match="minutes"):
        NotifyWindow()  # type: ignore[call-arg]
    chosen = store.grant(
        "notify",
        by="alex",
        now=NOW,
        expires_at=expires,
        autonomy=AutonomyLevel.NOTIFY_WINDOW,
        notify_window=NotifyWindow(minutes=9),
    )
    assert chosen.notify_window == NotifyWindow(minutes=9)


def test_a_notify_window_grant_without_a_cancel_window_parks() -> None:
    plan = _plan(created_at=NOW)
    grant = ClassApproval(
        class_key=class_key(plan),
        granted_by="alex",
        granted_at=NOW,
        expires_at=None,
        autonomy=AutonomyLevel.NOTIFY_WINDOW,
    )
    decision = notify_window_decision(plan, grant, now=NOW + timedelta(days=1))
    assert decision.action is NotifyWindowAction.PARK


def test_plan_exceeding_per_run_cap_is_not_covered() -> None:
    grant = ClassApproval(
        class_key="example",
        granted_by="alex",
        granted_at=NOW,
        expires_at=None,
        granted_scope=GrantScope(max_targets_per_run=2),
    )
    assert not grant.covers(_plan(target_ids=["a", "b", "c"]), now=NOW)


def test_daily_cap_includes_targets_already_used() -> None:
    grant = ClassApproval(
        class_key="example",
        granted_by="alex",
        granted_at=NOW,
        expires_at=None,
        granted_scope=GrantScope(max_targets_per_day=4),
    )
    assert grant.covers(_plan(target_ids=["a", "b"]), now=NOW, targets_used_today=2)
    assert not grant.covers(_plan(target_ids=["a", "b"]), now=NOW, targets_used_today=3)


def test_change_window_boundary_proceeds_inside_and_parks_outside() -> None:
    plan = _plan(created_at=NOW.replace(hour=0))
    grant = ClassApproval(
        class_key=class_key(plan),
        granted_by="alex",
        notify_window=NotifyWindow(minutes=15),
        granted_at=NOW,
        expires_at=None,
        granted_scope=GrantScope(change_window="20:00-06:00"),
    )
    assert (
        notify_window_decision(plan, grant, now=NOW.replace(hour=20, minute=0)).action
        is NotifyWindowAction.PROCEED
    )
    assert grant.covers(plan, now=NOW.replace(hour=5, minute=59))
    assert (
        notify_window_decision(plan, grant, now=NOW.replace(hour=6, minute=0)).action
        is NotifyWindowAction.PARK
    )


@pytest.mark.file_backend  # Legacy on-disk JSON predates SQL row metadata.
def test_old_format_grant_loads_as_unexpired_and_unscoped(tmp_path) -> None:
    store = TenantStore(data_dir=tmp_path)
    store.backend.grants.write(
        {
            "legacy": {
                "class_key": "legacy",
                "granted_by": "alex",
                "granted_at": "2025-01-01T00:00:00Z",
                "note": "pre-bounded-grants",
            }
        }
    )
    grant = store.approvals().find_active("legacy", now=NOW)
    assert grant is not None
    assert grant.expires_at is None
    assert grant.granted_scope is None


def test_notify_window_waits_then_proceeds_and_uncovered_plan_parks() -> None:
    plan = _plan(created_at=NOW)
    grant = ClassApproval(
        class_key=class_key(plan),
        granted_by="alex",
        notify_window=NotifyWindow(minutes=15),
        granted_at=NOW,
        expires_at=None,
        granted_scope=GrantScope(max_targets_per_run=2),
    )

    waiting = notify_window_decision(plan, grant, now=NOW + timedelta(minutes=14))
    assert waiting.action is NotifyWindowAction.WAIT
    assert waiting.until == NOW + timedelta(minutes=15)
    assert (
        notify_window_decision(plan, grant, now=NOW + timedelta(minutes=15)).action
        is NotifyWindowAction.PROCEED
    )

    over_cap = _plan(created_at=NOW, target_ids=["a", "b", "c"])
    assert notify_window_decision(over_cap, grant, now=NOW).action is NotifyWindowAction.PARK


def test_notify_window_normalizes_legacy_naive_plan_timestamp() -> None:
    plan = _plan(created_at=NOW.replace(tzinfo=None))
    grant = ClassApproval(
        class_key=class_key(plan),
        granted_by="alex",
        notify_window=NotifyWindow(minutes=15),
        granted_at=NOW,
        expires_at=None,
    )
    decision = notify_window_decision(plan, grant, now=NOW + timedelta(minutes=15))
    assert decision.action is NotifyWindowAction.PROCEED
