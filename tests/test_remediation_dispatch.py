"""Remediation dispatch: curated packs stay dry-run-first and deterministic."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Lock

import pytest

from msx_agent.judgment.backends import JudgmentError
from msx_agent.judgment.typesafe import SystemOneResponse
from msx_agent.playbooks import remediation_dispatch
from msx_agent.verbs.remediation import (
    FIX_PACKS,
    PublishFixPack,
    RunFixPack,
    SetAppAssignment,
)

DEVICE_ID = "705c034c-034c-705c-4c03-5c704c035c70"
APP_ID = "4b3f1d2e-8a6c-4f1b-9e2d-7c5a3b1e0f01"
GROUP_ID = "9a1c2e3d-4b5f-4a6e-8d7c-0b1a2c3d4e02"
PRECONDITIONS = {
    "windows_enterprise_or_education_e3": True,
    "intune_management_extension": True,
    "device_online": True,
}


class FakeTypeSafe:
    model = "jev-test"

    def __init__(self, probabilities: dict[str, float], confidence: float = 0.9) -> None:
        self.probabilities = probabilities
        self.confidence = confidence
        self.states: list[dict[str, object]] = []
        self.questions: list[dict[str, object]] = []

    def system_one(self, *, state, questions):
        self.states.append(state)
        self.questions.append(questions)
        top = max(self.probabilities, key=lambda key: self.probabilities[key])
        return SystemOneResponse.model_validate(
            {
                "model": self.model,
                "answers": {
                    "fix_pack": {
                        "type": "choice",
                        "choice": top,
                        "probabilities": self.probabilities,
                        "confidence": self.confidence,
                    }
                },
            }
        )


def distribution(*, disk: float = 0.05, grs: float = 0.05, none: float = 0.90) -> dict[str, float]:
    return {
        "disk-cleanup": disk,
        "win32-grs-reset": grs,
        "none_of_these": none,
    }


def test_dispatch_choice_options_are_derived_from_catalog() -> None:
    added = FIX_PACKS["disk-cleanup"].model_copy(
        update={"id": "extra-reviewed-pack", "symptom_classes": ("extra-symptom",)}
    )
    question = remediation_dispatch.dispatch_choice_question(FIX_PACKS | {added.id: added})

    assert set(question["criteria"]) == set(FIX_PACKS) | {added.id, "none_of_these"}
    assert "extra-symptom" in question["criteria"][added.id]


def test_dispatch_criteria_describe_observed_symptoms_not_mechanics() -> None:
    # Regression: script mechanics ("only for the reviewed app identifier")
    # and execution preconditions in the criteria made live Jev refuse the default
    # symptom "Win32 app install is stuck in Company Portal" (p=0.78, confidence 0.67).
    criteria = remediation_dispatch.dispatch_choice_question()["criteria"]

    for pack_id, pack in FIX_PACKS.items():
        assert pack.observed_symptoms in criteria[pack_id]
        assert pack.description not in criteria[pack_id]
        assert "precondition" not in criteria[pack_id].casefold()
    assert "Company Portal" in criteria["win32-grs-reset"]
    assert "4b3f1d2e-8a6c-4f1b-9e2d-7c5a3b1e0f01" not in criteria["win32-grs-reset"]


def test_jev_confident_real_pack_dispatches_with_full_distribution() -> None:
    fake = FakeTypeSafe(distribution(disk=0.93, grs=0.04, none=0.03), confidence=0.91)

    decision = remediation_dispatch.decide(
        "Windows reports only 600 MB free on C:",
        fake,
        device_facts={"operating_system": "Windows"},
    )

    assert decision.pack_id == "disk-cleanup"
    assert decision.confidence == 0.91
    assert decision.probabilities == fake.probabilities
    assert decision.judgment_source == "jev:jev-test"
    assert fake.states[0]["device"] == {"operating_system": "Windows"}


def test_jev_none_of_these_refuses_and_names_candidates() -> None:
    fake = FakeTypeSafe(distribution(disk=0.06, grs=0.04, none=0.90), confidence=0.94)

    with pytest.raises(ValueError) as error:
        remediation_dispatch.decide("VPN certificate expired", fake)

    message = str(error.value)
    assert "none_of_these=0.90" in message
    assert "disk-cleanup=0.06" in message
    assert "threshold 0.80" in message


def test_jev_below_threshold_refuses_and_names_top_two(monkeypatch) -> None:
    monkeypatch.setenv("MSX_DISPATCH_MIN_CONFIDENCE", "0.80")
    fake = FakeTypeSafe(distribution(disk=0.52, grs=0.43, none=0.05), confidence=0.72)

    with pytest.raises(ValueError) as error:
        remediation_dispatch.decide("Disk pressure and a stuck Win32 install", fake)

    message = str(error.value)
    assert "disk-cleanup=0.52" in message
    assert "win32-grs-reset=0.43" in message
    assert "confidence 0.72" in message
    assert "threshold 0.80" in message


def test_jev_distribution_not_keywords_controls_adversarial_phrase() -> None:
    fake = FakeTypeSafe(distribution(disk=0.02, grs=0.95, none=0.03), confidence=0.92)

    decision = remediation_dispatch.decide(
        "Disk is fine but the Win32 install is stuck",
        fake,
    )

    assert decision.pack_id == "win32-grs-reset"


def test_without_a_named_pack_or_jev_dispatch_refuses_instead_of_matching_words() -> None:
    # Regression: keyword lists ("stuck", "storage", "retry"...) picked a pack from the
    # symptom's words when no judgment backend was configured.
    with pytest.raises(ValueError, match=r"choose the fix pack yourself \(pack_id\)"):
        remediation_dispatch.decide("Device reports low disk space")
    with pytest.raises(ValueError, match="choose the fix pack yourself"):
        remediation_dispatch.build_plan("Win32 install is stuck", DEVICE_ID, app_id=APP_ID)


def test_jev_outage_refuses_with_the_reason_instead_of_matching_words() -> None:
    class FailedTypeSafe:
        model = "jev-test"

        def system_one(self, *, state, questions):
            raise JudgmentError("synthetic outage")

    with pytest.raises(ValueError) as error:
        remediation_dispatch.decide("Win32 install is stuck", FailedTypeSafe())
    assert "synthetic outage" in str(error.value)
    assert "choose the fix pack yourself" in str(error.value)


def test_jev_below_threshold_refusal_asks_the_operator_to_choose(monkeypatch) -> None:
    monkeypatch.setenv("MSX_DISPATCH_MIN_CONFIDENCE", "0.80")
    fake = FakeTypeSafe(distribution(disk=0.70, grs=0.25, none=0.05), confidence=0.72)

    with pytest.raises(ValueError) as error:
        remediation_dispatch.decide("Disk pressure", fake)
    assert "confidence 0.72; threshold 0.80" in str(error.value)
    assert "choose the fix pack yourself" in str(error.value)


def test_the_operators_named_pack_is_used_as_named() -> None:
    fake = FakeTypeSafe(distribution(disk=0.95, grs=0.03, none=0.02), confidence=0.94)

    decision = remediation_dispatch.decide(
        "Device reports low disk space", fake, pack_id="win32-grs-reset"
    )

    assert decision.pack_id == "win32-grs-reset"
    assert decision.judgment_source == "operator"
    assert fake.states == []  # Jev is not asked to second-guess the operator
    with pytest.raises(ValueError, match="unknown curated fix pack"):
        remediation_dispatch.decide("anything", pack_id="reimage-device")


def test_build_plan_steps_remain_identical_for_the_same_pack() -> None:
    named = remediation_dispatch.build_plan(
        "Device reports low disk space", DEVICE_ID, pack_id="disk-cleanup"
    )
    fake = FakeTypeSafe(distribution(disk=0.95, grs=0.03, none=0.02), confidence=0.94)
    judged = remediation_dispatch.build_plan(
        "Only 600 MB is available on the system drive",
        DEVICE_ID,
        judgment=fake,
    )

    assert judged.decision == named.decision == "disk-cleanup"
    assert [step.model_dump() for step in judged.steps] == [
        step.model_dump() for step in named.steps
    ]


def test_a_judged_plan_records_the_threshold_its_confidence_was_held_to(monkeypatch) -> None:
    monkeypatch.setenv("MSX_DISPATCH_MIN_CONFIDENCE", "0.9")
    fake = FakeTypeSafe(distribution(disk=0.95, grs=0.03, none=0.02), confidence=0.94)
    judged = remediation_dispatch.build_plan(
        "Only 600 MB is available on the system drive", DEVICE_ID, judgment=fake
    )
    assert (judged.confidence, judged.confidence_threshold) == (0.94, 0.9)
    assert judged.grantable is True
    named = remediation_dispatch.build_plan(
        "Device reports low disk space", DEVICE_ID, pack_id="disk-cleanup"
    )
    assert named.confidence is None and named.confidence_threshold is None


def test_every_pack_names_the_learn_requirements_and_who_answers_each() -> None:
    from msx_agent.verbs.remediation import REMEDIATION_PRECONDITIONS

    assert set(FIX_PACKS) == {"win32-grs-reset", "disk-cleanup"}
    for pack in FIX_PACKS.values():
        assert pack.preconditions == REMEDIATION_PRECONDITIONS
        assert pack.detection_script.strip()
        assert pack.remediation_script.strip()
    checks = {item.key: item for item in REMEDIATION_PRECONDITIONS}
    # The licence is read from the tenant; Graph answers neither of the others.
    assert checks["windows_enterprise_or_education_e3"].check == "tenant"
    assert checks["windows_enterprise_or_education_e3"].attest_without_primary_user
    assert checks["intune_management_extension"].check == "attestation"
    assert checks["device_online"].check == "attestation"
    assert all(
        item.reason and item.source_url.startswith("https://learn.") for item in checks.values()
    )


def test_publish_fix_pack_dry_run_exact_payload_and_idempotent_hash(client) -> None:
    verb = PublishFixPack()
    dry = verb.run(client, pack_id="win32-grs-reset", app_id=APP_ID)

    assert client.write_calls == []
    assert dry.changed is False
    assert len(dry.planned_writes) == 1
    request = dry.planned_writes[0]
    assert request.method == "POST"
    assert request.url.endswith("/beta/deviceManagement/deviceHealthScripts")
    assert request.payload == FIX_PACKS["win32-grs-reset"].with_app_id(APP_ID).graph_payload()

    first = verb.run(
        client,
        mode="execute",
        pack_id="win32-grs-reset",
        app_id=APP_ID,
        preconditions=PRECONDITIONS,
    )
    second = verb.run(
        client,
        mode="execute",
        pack_id="win32-grs-reset",
        app_id=APP_ID,
        preconditions=PRECONDITIONS,
    )
    assert first.changed is True
    assert second.changed is False
    assert second.output["script_policy_id"] == first.output["script_policy_id"]
    assert first.compensating_action is not None
    assert first.compensating_action.requests[0].method == "DELETE"


def test_run_fix_pack_returns_once_intune_accepts_and_serializes_per_device(
    client, monkeypatch
) -> None:
    published = PublishFixPack().run(
        client, mode="execute", pack_id="disk-cleanup", preconditions=PRECONDITIONS
    )
    policy_id = published.output["script_policy_id"]
    active = 0
    peak = 0
    guard = Lock()
    original = client.post

    def observed_post(url, payload=None, purpose=""):
        nonlocal active, peak
        if url.endswith("/initiateOnDemandProactiveRemediation"):
            with guard:
                active += 1
                peak = max(peak, active)
            try:
                return original(url, payload, purpose)
            finally:
                with guard:
                    active -= 1
        return original(url, payload, purpose)

    monkeypatch.setattr(client, "post", observed_post)
    verb = RunFixPack()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda _: verb.run(
                    client,
                    mode="execute",
                    device_id=DEVICE_ID,
                    script_policy_id=policy_id,
                    preconditions=PRECONDITIONS,
                ),
                range(2),
            )
        )

    assert peak == 1
    for result in results:
        assert result.changed is True
        assert "remediation_state" not in result.output
        assert result.receipts[-1].call.method == "POST"
        assert "no result reported yet" in result.summary
    # The write never reads the result: that's verification's job.
    assert not any("/deviceRunStates" in call.url for call in client.transcript)


def test_run_fix_pack_succeeds_when_the_device_has_not_reported(client) -> None:
    # Regression: three instant re-reads raised "no fresh terminal deviceRunStates
    # result", failing every live dispatch right after Intune accepted it.
    client.hold_remediation_reports()
    published = PublishFixPack().run(
        client, mode="execute", pack_id="disk-cleanup", preconditions=PRECONDITIONS
    )

    result = RunFixPack().run(
        client,
        mode="execute",
        device_id=DEVICE_ID,
        script_policy_id=published.output["script_policy_id"],
        preconditions=PRECONDITIONS,
    )

    assert result.changed is True
    assert result.output["dispatched_at"]
    assert [call.method for call in client.write_calls][-1] == "POST"


def test_run_fix_pack_dry_run_posts_nothing_and_renders_exact_action(client) -> None:
    result = RunFixPack().run(
        client,
        device_id=DEVICE_ID,
        script_policy_id="fixture-policy-id",
    )
    assert client.write_calls == []
    assert result.planned_writes[0].payload == {"scriptPolicyId": "fixture-policy-id"}
    assert result.planned_writes[0].url.endswith(
        f"/managedDevices/{DEVICE_ID}/initiateOnDemandProactiveRemediation"
    )


def test_app_assignment_uninstall_is_reversible_and_syncs_only_on_change(client) -> None:
    verb = SetAppAssignment()
    dry = verb.run(
        client,
        app_id=APP_ID,
        target_group_id=GROUP_ID,
        install_intent="uninstall",
        device_ids=[DEVICE_ID],
    )
    assert client.write_calls == []
    assign = dry.planned_writes[0]
    assert assign.url.endswith(f"/v1.0/deviceAppManagement/mobileApps/{APP_ID}/assign")
    assert assign.payload["mobileAppAssignments"][0]["intent"] == "uninstall"

    executed = verb.run(
        client,
        mode="execute",
        app_id=APP_ID,
        target_group_id=GROUP_ID,
        install_intent="uninstall",
        device_ids=[DEVICE_ID],
    )
    assert executed.changed is True
    assert executed.compensating_action is not None
    undo = executed.compensating_action.requests[0].payload
    assert undo["mobileAppAssignments"][0]["intent"] == "required"
    assert any(write.url.endswith(f"/{DEVICE_ID}/syncDevice") for write in executed.executed_writes)

    again = verb.run(
        client,
        mode="execute",
        app_id=APP_ID,
        target_group_id=GROUP_ID,
        install_intent="uninstall",
        device_ids=[DEVICE_ID],
    )
    assert again.changed is False
    assert again.executed_writes == []


def test_playbook_dispatches_the_named_pack_and_verifies(client) -> None:
    plan = remediation_dispatch.build_plan(
        symptom="Company Portal install is stuck waiting 24 hours",
        device_id=DEVICE_ID,
        pack_id="win32-grs-reset",
        app_id=APP_ID,
        preconditions=PRECONDITIONS,
    )
    assert plan.scenario_id == "remediation-dispatch"
    assert plan.judgment_source == "operator"
    assert [step.verb for step in plan.steps] == ["publish_fix_pack", "run_fix_pack"]
    remediation_dispatch.run_dry_run(client, plan)
    assert client.write_calls == []
    plan.approve("alex")
    remediation_dispatch.execute(client, plan)
    remediation_dispatch.verify(client, plan)
    assert plan.status.value == "verified"


def _executed(client, pack_id: str = "disk-cleanup"):
    plan = remediation_dispatch.build_plan(
        "Device reports low disk space", DEVICE_ID, pack_id=pack_id, preconditions=PRECONDITIONS
    )
    remediation_dispatch.run_dry_run(client, plan)
    plan.approve("alex")
    remediation_dispatch.execute(client, plan)
    return plan


def test_verify_keeps_the_plan_executed_until_the_device_reports(client) -> None:
    from msx_agent.plan.runner import VerificationPending

    client.hold_remediation_reports()
    plan = _executed(client)
    assert plan.status.value == "executed"

    with pytest.raises(VerificationPending, match="no result reported yet"):
        remediation_dispatch.verify(client, plan)
    assert plan.status.value == "executed"
    assert plan.verification == []

    policy_id = plan.steps[1].execution.output["script_policy_id"]
    client.report_remediation(policy_id, DEVICE_ID)
    remediation_dispatch.verify(client, plan)
    assert plan.status.value == "verified"


@pytest.mark.parametrize(
    ("remediation", "detection", "status"),
    [
        ("success", "success", "verified"),
        ("skipped", "success", "verified"),  # detection ran and found nothing to fix
        ("remediationFailed", "success", "failed"),
        ("scriptError", "success", "failed"),
        ("skipped", "scriptError", "failed"),  # the detection itself failed
        ("skipped", "notApplicable", "failed"),
    ],
)
def test_verify_fails_only_when_the_run_state_reports_failure(
    client, remediation, detection, status
) -> None:
    client.hold_remediation_reports()
    plan = _executed(client)
    policy_id = plan.steps[1].execution.output["script_policy_id"]
    client.report_remediation(
        policy_id, DEVICE_ID, remediation_state=remediation, detection_state=detection
    )

    remediation_dispatch.verify(client, plan)

    assert plan.status.value == status


@pytest.mark.parametrize(
    ("remediation", "detection"),
    [("unknown", "unknown"), ("unknown", "pending"), ("skipped", "pending"), (None, None)],
)
def test_an_unreported_run_state_is_never_a_failure(client, remediation, detection) -> None:
    from msx_agent.plan.runner import VerificationPending

    client.hold_remediation_reports()
    plan = _executed(client)
    policy_id = plan.steps[1].execution.output["script_policy_id"]
    client.report_remediation(
        policy_id, DEVICE_ID, remediation_state=remediation, detection_state=detection
    )

    with pytest.raises(VerificationPending):
        remediation_dispatch.verify(client, plan)
    assert plan.status.value == "executed"


def test_a_run_state_from_before_the_dispatch_is_not_this_runs_result(client) -> None:
    from msx_agent.plan.runner import VerificationPending

    published = PublishFixPack().run(
        client, mode="execute", pack_id="disk-cleanup", preconditions=PRECONDITIONS
    )
    # The device's earlier result for the same package (deviceRunStates keeps the latest).
    client.report_remediation(published.output["script_policy_id"], DEVICE_ID)
    client.hold_remediation_reports()
    plan = _executed(client)

    with pytest.raises(VerificationPending):
        remediation_dispatch.verify(client, plan)


# -- how long to wait: the tenant's own compliance check-in threshold -----------------


def _dispatched_days_ago(plan, days: float) -> None:
    """Move the recorded dispatch back in time, as if the device had been silent that long."""
    from datetime import UTC, datetime, timedelta

    output = plan.steps[1].execution.output
    output["dispatched_at"] = (datetime.now(UTC) - timedelta(days=days)).isoformat()


def test_the_checkin_threshold_is_read_from_the_tenant(client) -> None:
    from msx_agent import sources
    from msx_agent.chassis.checkin import checkin_threshold_days

    client.set_checkin_threshold_days(45)

    threshold = checkin_threshold_days(client)

    assert threshold.days == 45
    assert threshold.receipt.call.url.endswith("/v1.0/deviceManagement?$select=settings")
    assert threshold.receipt.source == sources.DEVICE_MANAGEMENT_SETTINGS
    client.set_checkin_threshold_days(None)
    with pytest.raises(ValueError, match="not a number of days"):
        checkin_threshold_days(client)


def test_a_run_unreported_past_the_tenants_checkin_threshold_is_not_reported_not_failed(
    client,
) -> None:
    from msx_agent.plan.runner import ResultNotReported

    client.hold_remediation_reports()
    client.set_checkin_threshold_days(2)
    plan = _executed(client)
    _dispatched_days_ago(plan, 3)

    with pytest.raises(ResultNotReported) as unreported:
        remediation_dispatch.verify(client, plan)

    message = str(unreported.value)
    assert "not reported: no result in the 2 days" in message
    assert "deviceComplianceCheckinThresholdDays" in message
    assert "intune-deviceconfig-devicemanagementsettings" in message
    assert "Not a failure" in message
    assert plan.status.value == "executed"
    assert plan.verification == []


def test_within_the_checkin_threshold_an_unreported_run_stays_pending(client) -> None:
    from msx_agent.plan.runner import ResultNotReported, VerificationPending

    client.hold_remediation_reports()
    client.set_checkin_threshold_days(2)
    plan = _executed(client)
    _dispatched_days_ago(plan, 1)

    with pytest.raises(VerificationPending) as pending:
        remediation_dispatch.verify(client, plan)

    assert not isinstance(pending.value, ResultNotReported)
    assert "no result reported yet" in str(pending.value)
    assert "2-day compliance check-in threshold" in str(pending.value)


def test_an_unreadable_checkin_threshold_keeps_waiting_and_never_fails(client) -> None:
    from msx_agent.plan.runner import ResultNotReported, VerificationPending

    client.hold_remediation_reports()
    client.set_checkin_threshold_days(None)
    plan = _executed(client)
    _dispatched_days_ago(plan, 365)

    with pytest.raises(VerificationPending) as pending:
        remediation_dispatch.verify(client, plan)

    assert not isinstance(pending.value, ResultNotReported)
    assert "couldn't be read" in str(pending.value)
    assert plan.status.value == "executed"


# -- requirements: read from the tenant where Graph answers ---------------------------

# DEVICE-02: its user holds no licence in the fake tenant.
UNLICENSED_DEVICE_ID = "816d145d-145d-816d-5d14-6d815d146d81"
ATTESTED_ONLY = {"intune_management_extension": True, "device_online": True}


def test_the_licence_is_read_from_the_device_user_not_attested(client) -> None:
    # DEVICE-01's user holds Microsoft 365 E3 (WIN10_PRO_ENT_SUB): no licence attestation.
    plan = remediation_dispatch.build_plan(
        "Device reports low disk space",
        DEVICE_ID,
        pack_id="disk-cleanup",
        preconditions=ATTESTED_ONLY,
    )
    remediation_dispatch.run_dry_run(client, plan)
    checked = {item["key"]: item for item in plan.steps[0].dry_run.output["preconditions"]}
    assert checked["windows_enterprise_or_education_e3"]["answered_by"] == "tenant"
    assert checked["windows_enterprise_or_education_e3"]["satisfied"] is True
    assert "WIN10_PRO_ENT_SUB" in checked["windows_enterprise_or_education_e3"]["detail"]
    assert "last check-in 2026-07-09T22:14:49" in checked["device_online"]["detail"]
    plan.approve("alex")
    remediation_dispatch.execute(client, plan)
    assert plan.status.value == "executed"


def test_a_device_whose_user_holds_no_windows_licence_is_refused_before_any_write(client) -> None:
    plan = remediation_dispatch.build_plan(
        "Device reports low disk space",
        UNLICENSED_DEVICE_ID,
        pack_id="disk-cleanup",
        # Attesting the licence doesn't override what the tenant says.
        preconditions=PRECONDITIONS,
    )

    with pytest.raises(ValueError, match="no provisioned Windows Enterprise/Education E3"):
        remediation_dispatch.run_dry_run(client, plan)
    assert client.write_calls == []


def test_a_device_without_a_primary_user_needs_the_licence_attested(client, monkeypatch) -> None:
    original = client.get

    def userless(url, *args, **kwargs):
        body = original(url, *args, **kwargs)
        if url.endswith(f"/managedDevices/{DEVICE_ID}"):
            return {**body, "userId": "", "userPrincipalName": ""}
        return body

    monkeypatch.setattr(client, "get", userless)
    unattested = remediation_dispatch.build_plan(
        "Device reports low disk space",
        DEVICE_ID,
        pack_id="disk-cleanup",
        preconditions=ATTESTED_ONLY,
    )
    remediation_dispatch.run_dry_run(client, unattested)
    unattested.approve("alex")
    with pytest.raises(RuntimeError, match="windows_enterprise_or_education_e3"):
        remediation_dispatch.execute(client, unattested)
    assert client.write_calls == []

    attested = remediation_dispatch.build_plan(
        "Device reports low disk space",
        DEVICE_ID,
        pack_id="disk-cleanup",
        preconditions=PRECONDITIONS,
    )
    remediation_dispatch.run_dry_run(client, attested)
    licence = attested.steps[0].dry_run.output["preconditions"][0]
    assert licence["answered_by"] == "attestation" and licence["satisfied"] is True


def test_an_unattested_requirement_graph_cant_answer_refuses_execution(client) -> None:
    plan = remediation_dispatch.build_plan(
        "Device reports low disk space",
        DEVICE_ID,
        pack_id="disk-cleanup",
        preconditions={"intune_management_extension": True},
    )
    remediation_dispatch.run_dry_run(client, plan)
    plan.approve("alex")
    with pytest.raises(RuntimeError, match="device_online"):
        remediation_dispatch.execute(client, plan)
    assert client.write_calls == []


# -- pack settings: the operator sees and sets them -----------------------------------


def _scripts(request) -> str:
    import base64

    payload = request.payload
    return "\n".join(
        base64.b64decode(payload[key]).decode()
        for key in ("detectionScriptContent", "remediationScriptContent")
    )


def test_disk_cleanup_renders_the_operators_trigger_and_age(client) -> None:
    chosen = PublishFixPack().run(
        client, pack_id="disk-cleanup", parameters={"min_free_gb": 20, "min_age_days": 30}
    )
    default = PublishFixPack().run(client, pack_id="disk-cleanup")

    scripts = _scripts(chosen.planned_writes[0])
    assert "$minFreeGB = 20" in scripts and "$minAgeDays = 30" in scripts
    assert "__MSX_" not in scripts
    assert chosen.output["parameters"] == {"min_free_gb": 20, "min_age_days": 30}
    assert (
        "Settings: min_free_gb=20, min_age_days=30"
        in chosen.planned_writes[0].payload["description"]
    )
    # Left unset, each takes the pack's stated default.
    assert default.output["parameters"] == {"min_free_gb": 5, "min_age_days": 7}
    assert "$minFreeGB = 5" in _scripts(default.planned_writes[0])
    assert chosen.output["content_hash"] != default.output["content_hash"]


@pytest.mark.parametrize(
    ("parameters", "message"),
    [
        ({"min_free_gb": 0}, "at least 1 GB"),
        ({"min_age_days": "7; Remove-Item C:\\"}, "whole number of days"),
        ({"min_age_days": True}, "whole number of days"),
        ({"min_free_gb": 2.5}, "whole number of GB"),
        ({"max_files": 10}, "has no setting max_files"),
    ],
)
def test_pack_settings_are_whole_numbers_the_pack_declares(client, parameters, message) -> None:
    with pytest.raises(ValueError, match=message):
        PublishFixPack().run(client, pack_id="disk-cleanup", parameters=parameters)
    with pytest.raises(ValueError, match="has no setting"):
        PublishFixPack().run(
            client, pack_id="win32-grs-reset", app_id=APP_ID, parameters={"min_free_gb": 5}
        )


def test_build_plan_applies_the_chosen_packs_settings(client) -> None:
    plan = remediation_dispatch.build_plan(
        "Device reports low disk space",
        DEVICE_ID,
        pack_id="disk-cleanup",
        pack_parameters={"disk-cleanup": {"min_free_gb": 12}},
        preconditions=PRECONDITIONS,
    )
    remediation_dispatch.run_dry_run(client, plan)

    assert plan.steps[0].params["parameters"] == {"min_free_gb": 12, "min_age_days": 7}
    assert "$minFreeGB = 12" in _scripts(plan.steps[0].dry_run.planned_writes[0])
    with pytest.raises(ValueError, match="unknown fix pack"):
        remediation_dispatch.build_plan(
            "Device reports low disk space",
            DEVICE_ID,
            pack_id="disk-cleanup",
            pack_parameters={"disk-clean": {"min_free_gb": 12}},
        )
