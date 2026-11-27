"""Compliance rescue: diagnosis grows a governed, verified write loop."""

import getpass
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from live_harness import ADMIN

from msx_agent import sources
from msx_agent.chassis.diagnosis import Diagnosis, Finding, diagnose_blocked_user
from msx_agent.plan import runner as plan_runner
from msx_agent.plan.artifact import PlanStatus
from msx_agent.playbooks import compliance_rescue
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore
from msx_agent.verbs.compliance_rescue import (
    RebootDevice,
    UpdateDefenderSignatures,
)
from msx_agent.verbs.intune_actions import SyncDevice

USER1_DEVICE_ID = "705c034c-034c-705c-4c03-5c704c035c70"


def _diagnosis(*codes: str, device_id: str = USER1_DEVICE_ID) -> Diagnosis:
    return Diagnosis(
        question="Why is this user blocked?",
        subject="user1@contoso.example",
        subject_device_id=device_id,
        subject_device_name="DEVICE-01",
        subject_aad_device_id="3a1f9e42-77c1-4a55-9e6e-0d3f41c30b01",
        verdict="The device is noncompliant.",
        findings=[Finding(kind="cause", code=code, summary=code, receipts=[]) for code in codes],
        generated_at=datetime(2026, 8, 4, tzinfo=UTC),
    )


def test_sync_is_bodyless_dry_run_and_idempotent(client) -> None:
    verb = SyncDevice()

    dry = verb.run(client, mode="dry_run", device_id=USER1_DEVICE_ID)
    assert dry.changed is False
    assert [(w.method, w.payload) for w in dry.planned_writes] == [("POST", None)]
    assert dry.planned_writes[0].url.endswith(f"/{USER1_DEVICE_ID}/syncDevice")
    assert client.write_calls == []

    first = verb.run(client, mode="execute", device_id=USER1_DEVICE_ID)
    assert first.changed is True
    assert first.executed_writes[0].payload is None
    assert (
        client.get(
            f"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/{USER1_DEVICE_ID}"
        )["complianceState"]
        == "compliant"
    )

    before = len(client.write_calls)
    second = verb.run(client, mode="execute", device_id=USER1_DEVICE_ID)
    assert second.changed is False
    assert len(client.write_calls) == before


def test_reboot_states_intunes_documented_restart_not_a_deferral_contract(client) -> None:
    dry = RebootDevice().run(client, mode="dry_run", device_id=USER1_DEVICE_ID)
    assert dry.planned_writes[0].url.endswith("/rebootNow")
    assert dry.planned_writes[0].payload is None  # rebootNow takes no options at all
    impact = dry.output["end_user_impact"]
    assert set(impact) == {"notice", "source"}  # no deferral budget, no deadline
    assert "usually within 5 minutes" in impact["notice"]
    assert "might not see a warning" in impact["notice"]
    assert impact["source"] == sources.INTUNE_RESTART_ACTION
    assert client.write_calls == []


def test_reboot_impact_is_intunes_whatever_a_plan_claims(client) -> None:
    claimed = {"notice": "Warned first.", "defer_budget": 2, "deadline": "24 hours"}
    dry = RebootDevice().run(
        client, mode="dry_run", device_id=USER1_DEVICE_ID, end_user_impact=claimed
    )
    assert "defer_budget" not in dry.output["end_user_impact"]
    assert dry.output["end_user_impact"]["source"] == sources.INTUNE_RESTART_ACTION


def test_signature_update_is_bodyless_and_dry_run_safe(client) -> None:
    dry = UpdateDefenderSignatures().run(client, mode="dry_run", device_id=USER1_DEVICE_ID)
    assert dry.planned_writes[0].url.endswith("/windowsDefenderUpdateSignatures")
    assert dry.planned_writes[0].payload is None
    assert client.write_calls == []


def test_pending_reboot_proposes_reboot_then_sync() -> None:
    plan = compliance_rescue.build_plan(_diagnosis("pending_reboot"))
    assert plan.scenario_id == "compliance-rescue"
    assert plan.subject_device_id == USER1_DEVICE_ID
    assert [step.verb for step in plan.steps] == ["reboot_device", "sync_device"]
    assert plan.steps[0].approval_required is True


def test_reboot_plan_shows_the_approver_the_documented_restart_not_invented_terms() -> None:
    plan = compliance_rescue.build_plan(_diagnosis("pending_reboot"))
    reboot = plan.steps[0]
    assert set(reboot.params["end_user_impact"]) == {"notice", "source"}
    assert reboot.params["end_user_impact"]["source"] == sources.INTUNE_RESTART_ACTION
    assert "deferral" not in reboot.expected_effect and "deadline" not in reboot.expected_effect
    assert "usually within 5 minutes" in reboot.expected_effect
    assert "warn" not in plan.rationale  # msx sends no warning of its own


def test_least_disruptive_cause_wins_sync_before_reboot() -> None:
    both = _diagnosis("device_noncompliant", "pending_reboot", "stale_check_in")
    assert compliance_rescue.decide(both).cause == "stale_check_in"
    assert [s.verb for s in compliance_rescue.build_plan(both).steps] == ["sync_device"]
    signatures_or_reboot = _diagnosis("pending_reboot", "av_signature_age")
    assert compliance_rescue.decide(signatures_or_reboot).cause == "av_signature_age"
    reboot_or_expedite = _diagnosis("patch_age", "pending_reboot")
    assert compliance_rescue.decide(reboot_or_expedite).cause == "pending_reboot"
    # The unnarrowed cause decides only when nothing narrower is proven.
    narrowed = _diagnosis("device_noncompliant", "pending_reboot")
    assert compliance_rescue.decide(narrowed).cause == "pending_reboot"
    assert compliance_rescue.decide(_diagnosis("device_noncompliant")).cause == (
        "device_noncompliant"
    )


def test_pending_reboot_requires_separate_step_approval(client) -> None:
    plan = compliance_rescue.build_plan(_diagnosis("pending_reboot"))
    compliance_rescue.run_dry_run(client, plan)
    plan.approve("alex")

    with pytest.raises(RuntimeError, match="requires separate approval"):
        compliance_rescue.execute(client, plan)

    plan.approve_step(0, "alex")
    compliance_rescue.execute(client, plan)
    assert plan.status == PlanStatus.EXECUTED


def test_execution_reference_resolution_fails_closed() -> None:
    params = {"profile_id": "$ref:profile_id"}
    assert plan_runner._resolve(params, {}, allow_placeholders=True) == {
        "profile_id": "<profile_id (created earlier in this plan)>"
    }
    with pytest.raises(RuntimeError, match="missing output reference 'profile_id'"):
        plan_runner._resolve(params, {}, allow_placeholders=False)


def test_patch_age_proposes_existing_expedite_chain() -> None:
    plan = compliance_rescue.build_plan(
        _diagnosis("patch_age"),
        quality_update_release="2026-07-14T00:00:00Z",
        days_until_forced_reboot=1,
    )
    assert [step.verb for step in plan.steps] == [
        "create_entra_group",
        "create_expedited_deployment",
        "set_deployment_audience",
        "sync_device",
    ]
    assert plan.steps[1].params["days_until_forced_reboot"] == 1


@pytest.mark.parametrize("days", [None, -1, 3, 1.5, True, "2"])
def test_patch_age_rescue_takes_the_operators_forced_reboot_days_within_intunes_range(
    days,
) -> None:
    # Intune's expedite forces a restart after zero to two days and has no default.
    with pytest.raises(ValueError, match="days_until_forced_reboot"):
        compliance_rescue.build_plan(
            _diagnosis("patch_age"),
            quality_update_release="2026-07-14T00:00:00Z",
            days_until_forced_reboot=days,
        )


def test_forced_reboot_days_matter_only_to_a_rescue_that_expedites() -> None:
    assert compliance_rescue.build_plan(_diagnosis("stale_check_in")).steps[0].verb == (
        "sync_device"
    )
    with pytest.raises(ValueError, match="days_until_forced_reboot"):
        compliance_rescue.build_plan(_diagnosis("stale_check_in"), days_until_forced_reboot=5)


def test_rescue_group_names_the_whole_device_so_devices_never_share_one() -> None:
    first = "705c034c-034c-705c-4c03-5c704c035c70"
    second = "705c034c-1111-4222-8333-944455556666"  # the same first 8 characters
    nicknames = {
        compliance_rescue.build_plan(
            _diagnosis("patch_age", device_id=device),
            quality_update_release="2026-07-14T00:00:00Z",
            days_until_forced_reboot=0,
        )
        .steps[0]
        .params["mail_nickname"]
        for device in (first, second)
    }
    assert nicknames == {f"msx-rescue-{first}", f"msx-rescue-{second}"}
    assert all(len(nickname) <= 64 for nickname in nicknames)


@pytest.mark.parametrize("device_id", ["x" * 54, "id with space", "id@host", "idé"])
def test_rescue_group_refuses_a_device_id_mailnickname_cannot_hold(device_id) -> None:
    with pytest.raises(ValueError, match="mailNickname"):
        compliance_rescue.rescue_mail_nickname(device_id)


def test_live_fixture_diagnosis_maps_stale_checkin_to_sync_and_verifies_green(client) -> None:
    diagnosis = diagnose_blocked_user(client, "user1@contoso.example")
    assert any(f.code == "stale_check_in" for f in diagnosis.findings)

    plan = compliance_rescue.build_plan(diagnosis)
    assert [step.verb for step in plan.steps] == ["sync_device"]
    compliance_rescue.run_dry_run(client, plan)
    assert plan.status == PlanStatus.DRY_RUN
    assert client.write_calls == []

    plan.approve("alex")
    compliance_rescue.execute(client, plan)
    _ran_before_the_recorded_sign_in(plan)
    plan.steps[0].params["device_id"] = "wrong-device-id"
    checks = compliance_rescue.verify(client, plan)
    assert plan.status == PlanStatus.VERIFIED
    assert len(checks) == 2
    assert all(check.passed and check.receipts for check in checks)


def test_portal_records_separate_disruptive_step_approval(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    plan = compliance_rescue.build_plan(_diagnosis("pending_reboot"))
    compliance_rescue.run_dry_run(store.client(), plan)
    store.save(plan)
    portal = TestClient(create_app(store))

    approved = portal.post(
        f"/api/plans/{plan.plan_id}/steps/0/approve",
        json={"by": "alex", "autonomy": "approve_each"},
    )

    assert approved.status_code == 200
    assert approved.json()["steps"][0]["approved_by"] == getpass.getuser()


def test_verify_waits_while_intune_has_not_re_evaluated_the_device(client) -> None:
    client._state["persistent_noncompliance"].append(USER1_DEVICE_ID)  # no check-in lands
    plan = compliance_rescue.build_plan(diagnose_blocked_user(client, "user1@contoso.example"))
    compliance_rescue.run_dry_run(client, plan)
    plan.approve("alex")
    compliance_rescue.execute(client, plan)

    checks = compliance_rescue.verify(client, plan)
    assert plan.status == PlanStatus.EXECUTED  # awaiting evidence, not failed
    assert all(check.pending and not check.passed for check in checks)
    assert checks[0].description.startswith("Not verified yet: DEVICE-01 hasn't checked in")
    assert all(check.receipts for check in checks)
    assert plan.verification == checks


def test_portal_runs_one_audited_approve_each_rescue_lifecycle(live) -> None:
    portal = live.signed_in()

    proposed = portal.post("/api/compliance-rescue/plans", json={"upn": "user1@contoso.example"})
    assert proposed.status_code == 200
    plan = proposed.json()
    assert plan["scenario_id"] == "compliance-rescue"
    assert plan["requires_approve_each"] is True
    assert plan["status"] == "dry_run"
    assert [step["verb"] for step in plan["steps"]] == ["sync_device"]
    assert plan["steps"][0]["dry_run"]["planned_writes"][0]["payload"] is None

    plan_id = plan["plan_id"]
    refused = portal.post(
        f"/api/plans/{plan_id}/approve",
        json={"by": "alex", "autonomy": "approve_class"},
    )
    assert refused.status_code == 409
    assert "approve-each" in refused.json()["detail"]

    approved = portal.post(
        f"/api/plans/{plan_id}/approve",
        json={"by": "alex", "autonomy": "approve_each"},
    )
    assert approved.json()["status"] == "approved"
    executed = portal.post(f"/api/plans/{plan_id}/execute", json={})
    assert executed.json().get("status") == "executed", executed.text
    stored = live.store.load(plan_id)
    _ran_before_the_recorded_sign_in(stored)
    live.store.save(stored)
    verified = portal.post(f"/api/plans/{plan_id}/verify", json={})
    assert verified.status_code == 200
    assert verified.json()["status"] == "verified"
    assert verified.json()["run"]["status"] == "verified"

    summaries = portal.get("/api/plans").json()
    assert summaries[0]["scenario_id"] == "compliance-rescue"
    assert portal.get(f"/api/plans/{plan_id}").json()["approved_by"] == ADMIN


def test_portal_verify_before_the_user_signs_in_again_leaves_the_plan_verifiable(live) -> None:
    portal = live.signed_in()
    plan_id = portal.post(
        "/api/compliance-rescue/plans", json={"upn": "user1@contoso.example"}
    ).json()["plan_id"]
    portal.post(f"/api/plans/{plan_id}/approve", json={"autonomy": "approve_each"})
    assert portal.post(f"/api/plans/{plan_id}/execute", json={}).json()["status"] == "executed"

    # Executed just now: the fake tenant's next sign-in predates it, so none follows.
    early = portal.post(f"/api/plans/{plan_id}/verify", json={})
    assert early.status_code == 200, early.text
    assert early.json()["status"] == "executed"
    assert early.json()["run"]["status"] == "executed"
    assert any(check["pending"] for check in early.json()["verification"])

    stored = live.store.load(plan_id)
    _ran_before_the_recorded_sign_in(stored)
    live.store.save(stored)
    later = portal.post(f"/api/plans/{plan_id}/verify", json={})
    assert later.json()["status"] == "verified", later.text
    assert later.json()["run"]["status"] == "verified"


def test_portal_takes_forced_reboot_days_only_within_intunes_range(live) -> None:
    portal = live.signed_in()
    for days, status in ((3, 409), (True, 422), ("1", 422)):
        refused = portal.post(
            "/api/compliance-rescue/plans",
            json={"upn": "user1@contoso.example", "days_until_forced_reboot": days},
        )
        assert refused.status_code == status, refused.text
    accepted = portal.post(
        "/api/compliance-rescue/plans",
        json={"upn": "user1@contoso.example", "days_until_forced_reboot": 0},
    )
    assert accepted.status_code == 200, accepted.text


def test_portal_refuses_rescue_without_a_proven_compliance_cause(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    portal = TestClient(create_app(store))
    response = portal.post("/api/compliance-rescue/plans", json={"upn": "user2@contoso.example"})
    assert response.status_code == 409


def _ran_before_the_recorded_sign_in(plan) -> None:
    """user1's next fake sign-in is 2026-08-04T14:01Z: date the rescue before it."""
    for transition in plan.transitions:
        if transition.to_status is PlanStatus.EXECUTED:
            transition.at = datetime(2026, 8, 4, 12, 0, tzinfo=UTC)
