"""Core ScenarioPolicy validation, evaluation, storage, and integration."""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import ValidationError

from msx_agent.gates import (
    Composition,
    EffectivePolicy,
    GateDecision,
    HardGate,
    JudgmentGate,
    PolicyLoadError,
    PolicyProvenance,
    PolicyThresholds,
    ScenarioPolicy,
    disposition_for,
    evaluate,
    evidence_schema,
    gates_root,
    load_default_policy,
    load_effective_policy,
    save_customer_policy,
    vulnerability_evidence,
)
from msx_agent.judgment.backends import JudgmentError
from msx_agent.judgment.typesafe import ScoreAnswer, SystemOneResponse
from msx_agent.plan.artifact import PlanArtifact
from msx_agent.plan.policy import AutonomyLevel, TrustPolicy
from msx_agent.playbooks.vra_expedite import PolicyExecutionError, build_plan, decide
from msx_agent.verbs.vra import VERBS


class FakeTypeSafe:
    model = "jev-test"

    def __init__(self, response=None):
        self.response: Any = response
        self.calls: list[tuple[object, object]] = []

    def system_one(self, *, state: object, questions: object) -> SystemOneResponse:
        self.calls.append((state, questions))
        if callable(self.response):
            return cast(SystemOneResponse, self.response(state, questions))
        return cast(SystemOneResponse, self.response)


def _noul_policy(
    *,
    composition: Composition | None = None,
    hard_gates: list[HardGate] | None = None,
    judgments: list[JudgmentGate] | None = None,
    thresholds: PolicyThresholds | None = None,
) -> ScenarioPolicy:
    return ScenarioPolicy(
        scenario_id="vuln-remediation",
        version=1,
        status="active",
        hard_gates=hard_gates or [],
        judgments=judgments
        or [
            JudgmentGate(
                id="risk",
                primitive="noul",
                instructions="Does the vulnerability present material operational risk?",
                criteria={"true": "Material risk", "false": "No material risk"},
                state_paths=["vulnerability.severity"],
            )
        ],
        composition=composition or Composition(kind="all_of", threshold=0.5),
        thresholds=thresholds or PolicyThresholds(act=0.9, confirm=0.75),
    )


def _noul_response(**scores: float) -> SystemOneResponse:
    return SystemOneResponse.model_validate(
        {
            "model": "jev-test",
            "answers": {
                gate_id: {"type": "noul", "noul": probability}
                for gate_id, probability in scores.items()
            },
        }
    )


def test_evidence_registry_publishes_strict_nested_paths(client) -> None:
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    evidence = vulnerability_evidence("CVE-2026-0001", impact)
    assert evidence["devices"]["count"] == 3
    assert evidence["cve"]["id"] == "CVE-2026-0001"
    assert evidence["vulnerability"]["cvss_v3"] == 9.8
    assert evidence_schema("vuln-remediation")["devices.count"] == "integer"


def _action_response(choice: str, *, confidence: float = 0.92) -> SystemOneResponse:
    expedite = choice == "expedite"
    return SystemOneResponse.model_validate(
        {
            "model": "jev-test",
            "answers": {
                "action": {
                    "type": "choice",
                    "choice": choice,
                    "probabilities": (
                        {"expedite": 0.96, "wait": 0.04}
                        if expedite
                        else {"expedite": 0.04, "wait": 0.96}
                    ),
                    "confidence": confidence,
                }
            },
        }
    )


def test_packaged_default_expedites_severity_and_exploit_activity_by_hard_gates(client) -> None:
    policy = load_default_policy("vuln-remediation")
    assert {gate.effect for gate in policy.hard_gates} == {"force_expedite"}
    assert [gate.id for gate in policy.judgments] == ["action"]
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    evidence = vulnerability_evidence("CVE-2026-0001", impact)
    backend = FakeTypeSafe(_action_response("wait"))

    decision = evaluate(policy, evidence, backend)

    # Critical with a public, verified exploit: decided in code, Jev never asked.
    assert backend.calls == []
    assert decision.outcome == "expedite"
    assert decision.fired_gate_ids == [
        "severity-critical-or-high",
        "public-exploit",
        "exploit-verified",
    ]


@pytest.mark.parametrize(
    ("severity", "exploit", "fired"),
    [
        ("High", None, "severity-critical-or-high"),
        ("Low", "public_exploit", "public-exploit"),
        ("Medium", "exploit_verified", "exploit-verified"),
        ("Low", "exploit_in_kit", "exploit-in-kit"),
    ],
)
def test_packaged_default_hard_gates_cover_each_deterministic_clause(
    severity, exploit, fired
) -> None:
    evidence = {
        "cve": {"id": "CVE-0000-0000"},
        "vulnerability": {
            "severity": severity,
            "cvss_v3": 5.0,
            "public_exploit": exploit == "public_exploit",
            "exploit_verified": exploit == "exploit_verified",
            "exploit_in_kit": exploit == "exploit_in_kit",
            "exposed_machines_global": 1,
        },
        "devices": {"count": 1, "names": ["device.contoso.example"]},
    }
    decision = evaluate(load_default_policy("vuln-remediation"), evidence, None)
    assert decision.outcome == "expedite"
    assert decision.fired_gate_ids == [fired]


def test_packaged_default_asks_jev_only_about_exposure_in_the_middle_case(client) -> None:
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0002")
    backend = FakeTypeSafe(_action_response("wait"))

    decision = evaluate(
        load_default_policy("vuln-remediation"),
        vulnerability_evidence("CVE-2026-0002", impact),
        backend,
    )

    assert decision.outcome == "wait"
    [(state, questions)] = backend.calls
    assert list(questions) == ["action"]
    assert state["vulnerability"]["severity"] == "Medium"
    assert {"count", "names"} <= set(state["devices"])


def test_hard_block_and_force_wait_short_circuit_before_typesafe(client) -> None:
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    evidence = vulnerability_evidence("CVE-2026-0001", impact)
    backend = FakeTypeSafe()
    for effect, expected in (("block", "block"), ("force_wait", "wait")):
        policy = _noul_policy(
            hard_gates=[
                HardGate(
                    id=f"critical-{effect}",
                    field="vulnerability.severity",
                    op="eq",
                    value="Critical",
                    effect=effect,
                    message="critical path stopped",
                )
            ]
        )
        decision = evaluate(policy, evidence, backend)
        assert decision.outcome == expected
        assert f"critical-{effect}" in decision.rationale
    assert backend.calls == []


def test_require_approval_records_match_but_continues(client) -> None:
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    policy = _noul_policy(
        hard_gates=[
            HardGate(
                id="critical-review",
                field="vulnerability.severity",
                op="eq",
                value="Critical",
                effect="require_approval",
                message="human review required",
            )
        ]
    )
    backend = FakeTypeSafe(_noul_response(risk=0.99))
    decision = evaluate(policy, vulnerability_evidence("CVE-2026-0001", impact), backend)
    assert decision.outcome == "expedite"
    assert decision.disposition == "approve_each"
    assert decision.hard_gate_results[0].matched is True
    assert len(backend.calls) == 1


def test_all_of_weighted_and_any_serious_compositions(client) -> None:
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    evidence = vulnerability_evidence("CVE-2026-0001", impact)
    gates = [
        JudgmentGate(
            id="one",
            primitive="noul",
            instructions="Is the first semantic concern present?",
            criteria={"true": "Present", "false": "Absent"},
            state_paths=["vulnerability.severity"],
            weight=1,
            serious=True,
        ),
        JudgmentGate(
            id="two",
            primitive="noul",
            instructions="Is the second semantic concern present?",
            criteria={"true": "Present", "false": "Absent"},
            state_paths=["devices.names"],
            weight=3,
        ),
    ]
    response = _noul_response(one=0.2, two=0.8)
    all_of = evaluate(_noul_policy(judgments=gates), evidence, FakeTypeSafe(response))
    weighted = evaluate(
        _noul_policy(
            judgments=gates,
            composition=Composition(kind="weighted", threshold=0.6),
        ),
        evidence,
        FakeTypeSafe(response),
    )
    serious = evaluate(
        _noul_policy(
            judgments=gates,
            composition=Composition(kind="any_serious", threshold=0.5),
        ),
        evidence,
        FakeTypeSafe(response),
    )
    assert all_of.composition_score == pytest.approx(0.2)
    assert all_of.outcome == "wait"
    assert weighted.composition_score == pytest.approx(0.65)
    assert weighted.outcome == "expedite"
    assert serious.composition_score == pytest.approx(0.2)
    assert serious.outcome == "wait"


def test_score_answers_are_validated_normalized_and_preserved(client) -> None:
    score = ScoreAnswer.model_validate(
        {
            "type": "score",
            "score": 1.6,
            "legend": {"0": "low", "1": "medium", "2": "high"},
            "probabilities": {"0": 0.05, "1": 0.3, "2": 0.65},
            "confidence": 0.78,
        }
    )
    response = SystemOneResponse(model="jev-test", answers={"risk": score})
    policy = _noul_policy(
        judgments=[
            JudgmentGate(
                id="risk",
                primitive="score",
                instructions="How serious is the operational consequence?",
                criteria=["low", "medium", "high"],
                state_paths=["vulnerability.severity"],
            )
        ]
    )
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    decision = evaluate(
        policy,
        vulnerability_evidence("CVE-2026-0001", impact),
        FakeTypeSafe(response),
    )
    assert decision.composition_score == pytest.approx(0.8)
    assert decision.judgment_results[0].raw_answer["probabilities"] == {
        "0": 0.05,
        "1": 0.3,
        "2": 0.65,
    }


def test_threshold_boundaries_and_require_approval_override() -> None:
    thresholds = PolicyThresholds(confirm=0.75, act=0.9)
    assert disposition_for(0.7499, thresholds) == "approve_each"
    assert disposition_for(0.75, thresholds) == "confirm"
    assert disposition_for(0.8999, thresholds) == "confirm"
    assert disposition_for(0.9, thresholds) == "act"


def _risk_gate() -> JudgmentGate:
    return JudgmentGate(
        id="risk",
        primitive="noul",
        instructions="Does the vulnerability present material operational risk?",
        criteria={"true": "Material risk", "false": "No material risk"},
        state_paths=["vulnerability.severity"],
    )


def test_thresholds_have_no_silent_defaults_and_active_judgment_policies_need_them() -> None:
    with pytest.raises(ValidationError, match="act"):
        PolicyThresholds.model_validate({})
    draft = ScenarioPolicy(
        scenario_id="vuln-remediation",
        status="draft",
        judgments=[_risk_gate()],
        composition=Composition(kind="all_of", threshold=0.5),
    )
    assert draft.thresholds is None
    with pytest.raises(ValidationError, match="requires thresholds.act and thresholds.confirm"):
        ScenarioPolicy.model_validate(
            draft.model_dump(mode="json", exclude={"policy_hash"}) | {"status": "active"}
        )
    hard_only = ScenarioPolicy(scenario_id="vuln-remediation", status="active")
    assert hard_only.thresholds is None


def test_composition_without_decision_gate_must_declare_its_threshold() -> None:
    with pytest.raises(ValidationError, match="must declare composition.threshold"):
        ScenarioPolicy(
            scenario_id="vuln-remediation",
            status="draft",
            judgments=[_risk_gate()],
            composition=Composition(kind="all_of"),
        )


def test_decision_gate_fires_on_its_target_and_signals_never_fire(client) -> None:
    policy = _noul_policy(
        judgments=[
            JudgmentGate(
                id="action",
                primitive="choice",
                instructions="Choose an update path.",
                criteria={"expedite": "Expedite", "wait": "Wait"},
                target_choice="expedite",
                state_paths=["vulnerability.severity"],
            ),
            _risk_gate(),
        ],
        composition=Composition(decision_gate="action"),
    )
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0002")
    response = SystemOneResponse.model_validate(
        {
            "model": "jev-test",
            "answers": {
                "action": _action_response("wait").answers["action"].model_dump(),
                "risk": {"type": "noul", "noul": 0.9},
            },
        }
    )
    decision = evaluate(
        policy, vulnerability_evidence("CVE-2026-0002", impact), FakeTypeSafe(response)
    )
    assert decision.outcome == "wait"
    assert decision.fired_gate_ids == []
    assert decision.judgment_results[1].normalized_score == pytest.approx(0.9)


def test_validator_rejects_unknown_paths_numeric_judgments_and_bad_composition() -> None:
    with pytest.raises(ValidationError, match="unknown evidence path 'devices.missing'"):
        _noul_policy(
            judgments=[
                JudgmentGate(
                    id="unknown",
                    primitive="noul",
                    instructions="Is exposure broad?",
                    criteria={"true": "Broad", "false": "Narrow"},
                    state_paths=["devices.missing"],
                )
            ]
        )
    with pytest.raises(ValidationError, match="belongs in a hard gate"):
        JudgmentGate(
            id="numeric",
            primitive="noul",
            instructions="Is devices.count >= 5?",
            criteria={"true": "Yes", "false": "No"},
            state_paths=["devices.count"],
        )
    with pytest.raises(ValidationError, match="requires at least one serious"):
        _noul_policy(composition=Composition(kind="any_serious"))


def test_policy_hash_ignores_status_and_provenance_but_changes_with_gate() -> None:
    original = _noul_policy()
    resigned = original.model_copy(
        update={
            "status": "draft",
            "provenance": PolicyProvenance(reviewed_by="someone else"),
        }
    )
    changed = original.model_copy(deep=True)
    changed.judgments[0].weight = 2
    assert original.policy_hash == resigned.policy_hash
    assert original.policy_hash != changed.policy_hash


def test_storage_default_customer_and_fail_closed_draft(tmp_path: Path) -> None:
    state = tmp_path / "tenant_state.json"
    default = load_effective_policy("vuln-remediation", state)
    assert default.origin == "default"
    customer = default.policy.model_copy(deep=True)
    customer.version = 2
    save_customer_policy(customer, state)
    loaded = load_effective_policy("vuln-remediation", state)
    assert loaded.origin == "customer"
    assert loaded.policy.version == 2

    customer.status = "draft"
    save_customer_policy(customer, state)
    with pytest.raises(PolicyLoadError, match="only active policies"):
        load_effective_policy("vuln-remediation", state)


def test_artifact_roundtrip_and_trust_uses_snapshotted_gate_disposition(
    client, tmp_path, monkeypatch
) -> None:
    state = tmp_path / "tenant_state.json"
    monkeypatch.setenv("MSX_STATE", str(state))
    backend = FakeTypeSafe(_action_response("expedite", confidence=0.8))
    # A policy with no hard gates leaves even the Critical CVE-2026-0001 to Jev; Defender
    # names its fixing KB, so the plan expedites the release that carries it.
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    customer.hard_gates = []
    save_customer_policy(customer, state)
    plan = build_plan(
        client,
        "CVE-2026-0001",
        days_until_forced_reboot=1,
        judgment=backend,
        state_path=state,
    )
    assert plan.decision == "expedite"
    loaded = PlanArtifact.model_validate_json(plan.model_dump_json())
    assert loaded.policy_hash == plan.policy_hash
    assert loaded.gate_results is not None
    assert loaded.gate_results.disposition == "confirm"

    # The plan records the threshold the scenario policy held its confidence to.
    assert loaded.confidence_threshold == load_default_policy("vuln-remediation").thresholds.confirm
    trust = TrustPolicy(default_level=AutonomyLevel.AUTONOMOUS)
    assert trust.plan_level(loaded) is AutonomyLevel.AUTONOMOUS
    assert trust.confirmation_basis(loaded) is not None

    gate_dict = loaded.gate_results.model_dump(mode="json")
    gate_dict["disposition"] = "approve_each"
    loaded.gate_results = gate_dict
    assert trust.plan_level(loaded) is AutonomyLevel.APPROVE_EACH


def test_rules_path_cannot_bypass_customer_terminal_hard_gate(client, tmp_path) -> None:
    state = tmp_path / "tenant_state.json"
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    customer.hard_gates = [
        HardGate(
            id="critical-must-wait",
            field="vulnerability.severity",
            op="eq",
            value="Critical",
            effect="force_wait",
            message="customer change control requires a wait",
        )
    ]
    save_customer_policy(customer, state)

    plan = build_plan(client, "CVE-2026-0001", days_until_forced_reboot=1, state_path=state)

    assert plan.decision == "wait"
    assert plan.steps == []
    assert plan.policy_hash == customer.policy_hash
    assert plan.gate_results is not None
    gate_results = GateDecision.model_validate(plan.gate_results)
    assert gate_results.outcome == "wait"
    assert gate_results.fired_gate_ids == ["critical-must-wait"]


def test_customer_semantic_policy_without_typesafe_fails_closed(client, tmp_path) -> None:
    state = tmp_path / "tenant_state.json"
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    save_customer_policy(customer, state)

    with pytest.raises(PolicyExecutionError, match="requires a TypeSafe client"):
        build_plan(client, "CVE-2026-0002", days_until_forced_reboot=1, state_path=state)


def test_customer_typesafe_failure_does_not_fall_back_to_rules(client, tmp_path) -> None:
    state = tmp_path / "tenant_state.json"
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    save_customer_policy(customer, state)

    def fail(_state, _questions):
        raise RuntimeError("Jev unavailable")

    with pytest.raises(
        PolicyExecutionError,
        match="customer policy.*TypeSafe backend failed: Jev unavailable",
    ):
        build_plan(
            client,
            "CVE-2026-0002",
            judgment=FakeTypeSafe(fail),
            state_path=state,
        )


def test_packaged_default_jev_failure_falls_back_with_policy_hash(client, tmp_path) -> None:
    def fail(_state, _questions):
        raise JudgmentError("Jev unavailable")

    plan = build_plan(
        client,
        "CVE-2026-0002",
        days_until_forced_reboot=1,
        judgment=FakeTypeSafe(fail),
        state_path=tmp_path / "tenant_state.json",
    )

    assert plan.decision == "wait"
    assert plan.policy_hash == load_default_policy("vuln-remediation").policy_hash
    assert plan.judgment_source == "rules (Jev fallback — Jev unavailable)"


@pytest.mark.parametrize("judgment", ["rules", "jev-failure"])
def test_without_jev_only_the_policys_own_hard_gates_decide_never_a_severity_rule(
    client, judgment
) -> None:
    # A default-origin policy that states no severity gate: a Critical CVE with a
    # verified exploit must not expedite on a rule the policy doesn't state.
    policy = load_default_policy("vuln-remediation").model_copy(update={"hard_gates": []})
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")

    def fail(_state, _questions):
        raise JudgmentError("Jev unavailable")

    decision = decide(
        "CVE-2026-0001",
        impact,
        None if judgment == "rules" else FakeTypeSafe(fail),
        effective_policy=EffectivePolicy(policy, "default"),
    )

    assert decision.action == "wait"
    assert "no hard gate decided and judgment was unavailable" in decision.rationale
    assert decision.policy_hash == policy.policy_hash
    assert GateDecision.model_validate(decision.gate_results).outcome == "wait"


def _default_response(*, choice: str = "expedite") -> SystemOneResponse:
    expedite = choice == "expedite"
    return SystemOneResponse.model_validate(
        {
            "model": "jev-target-test",
            "answers": {
                "action": {
                    "type": "choice",
                    "choice": choice,
                    "probabilities": {
                        "expedite": 0.9 if expedite else 0.1,
                        "wait": 0.1 if expedite else 0.9,
                    },
                    "confidence": 0.9,
                },
            },
        }
    )


def test_choice_target_is_explicit_order_independent_and_hashed(client) -> None:
    policy = load_default_policy("vuln-remediation")
    reordered = policy.model_copy(deep=True)
    action = next(gate for gate in reordered.judgments if gate.id == "action")
    assert isinstance(action.criteria, dict)
    action.criteria = {
        "wait": action.criteria["wait"],
        "expedite": action.criteria["expedite"],
    }
    retargeted = reordered.model_copy(deep=True)
    next(gate for gate in retargeted.judgments if gate.id == "action").target_choice = "wait"
    composed = policy.model_copy(deep=True)
    composed.composition.decision_gate = None
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0002")
    evidence = vulnerability_evidence("CVE-2026-0002", impact)

    original = evaluate(policy, evidence, FakeTypeSafe(_default_response()))
    after_reorder = evaluate(reordered, evidence, FakeTypeSafe(_default_response()))
    after_retarget = evaluate(retargeted, evidence, FakeTypeSafe(_default_response()))

    assert policy.policy_hash == reordered.policy_hash
    assert composed.policy_hash != policy.policy_hash
    assert original.outcome == after_reorder.outcome == "expedite"
    assert original.judgment_results[0].normalized_score == pytest.approx(0.9)
    assert after_reorder.judgment_results[0].normalized_score == pytest.approx(0.9)
    assert retargeted.policy_hash != policy.policy_hash
    assert after_retarget.outcome == "wait"
    assert after_retarget.judgment_results[0].normalized_score == pytest.approx(0.1)


def test_choice_target_and_decision_gate_validation() -> None:
    with pytest.raises(ValidationError, match="requires a non-empty target_choice"):
        JudgmentGate(
            id="action",
            primitive="choice",
            instructions="Choose an update path.",
            criteria={"expedite": "Expedite", "wait": "Wait"},
            state_paths=["vulnerability.severity"],
        )
    with pytest.raises(ValidationError, match="must not define target_choice"):
        JudgmentGate(
            id="risk",
            primitive="noul",
            instructions="Is risk material?",
            criteria={"true": "Yes", "false": "No"},
            target_choice="true",
            state_paths=["vulnerability.severity"],
        )
    with pytest.raises(ValidationError, match="must name a choice judgment gate"):
        _noul_policy(composition=Composition(decision_gate="risk"))


def test_weighted_customer_composition_controls_result_despite_action(client) -> None:
    path = (
        Path(__file__).parents[1] / "docs" / "examples" / "gates" / "vuln-remediation-strict.json"
    )
    policy = ScenarioPolicy.model_validate_json(path.read_text())
    assert policy.composition.decision_gate is None
    response = SystemOneResponse.model_validate(
        {
            "model": "jev-composition-test",
            "answers": {
                "action": {
                    "type": "choice",
                    "choice": "expedite",
                    "probabilities": {"expedite": 0.95, "wait": 0.05},
                    "confidence": 0.99,
                },
                "exploit_active": {"type": "noul", "noul": 0.1},
                "severity_warrants_expedite": {"type": "noul", "noul": 0.1},
                "exposure_broad": {"type": "noul", "noul": 0.1},
                "customer_facing_systems": {"type": "noul", "noul": 0.1},
            },
        }
    )
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0002")

    decision = evaluate(
        policy,
        vulnerability_evidence("CVE-2026-0002", impact),
        FakeTypeSafe(response),
    )

    assert decision.composition_score == pytest.approx(1.45 / 6)
    assert decision.outcome == "wait"
    assert decision.confidence == pytest.approx(decision.composition_score)
    assert decision.disposition == "approve_each"


@pytest.mark.parametrize(
    ("field", "op", "value"),
    [
        ("devices.count", "gt", "2"),
        ("devices.count", "eq", True),
        ("vulnerability.public_exploit", "eq", 1),
        ("devices.names", "contains", 1),
    ],
)
def test_hard_gate_validation_rejects_schema_operator_value_mismatches(field, op, value) -> None:
    gate_id = "typed-gate"
    with pytest.raises(ValidationError, match=f"hard gate '{gate_id}'.*field '{field}'"):
        ScenarioPolicy(
            scenario_id="vuln-remediation",
            status="active",
            hard_gates=[
                HardGate(
                    id=gate_id,
                    field=field,
                    op=op,
                    value=value,
                    effect="require_approval",
                    message="type-safe predicate",
                )
            ],
        )


def test_hard_gate_validation_accepts_typed_list_contains_and_in(client) -> None:
    impact = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    evidence = vulnerability_evidence("CVE-2026-0001", impact)
    policy = ScenarioPolicy(
        scenario_id="vuln-remediation",
        status="active",
        hard_gates=[
            HardGate(
                id="severity-in",
                field="vulnerability.severity",
                op="in",
                value=["Critical", "High"],
                effect="require_approval",
                message="review severe vulnerabilities",
            ),
            HardGate(
                id="names-contain",
                field="devices.names",
                op="contains",
                value=evidence["devices"]["names"][0],
                effect="require_approval",
                message="review named device",
            ),
            HardGate(
                id="names-equal",
                field="devices.names",
                op="eq",
                value=evidence["devices"]["names"],
                effect="require_approval",
                message="review exact cohort",
            ),
        ],
    )

    decision = evaluate(policy, evidence, None)

    assert [result.matched for result in decision.hard_gate_results] == [True, True, True]
    assert decision.disposition == "approve_each"


def test_relative_msx_state_override_falls_back_to_xdg_gates_root(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    monkeypatch.setenv("MSX_STATE", "relative-state/tenant_state.json")

    root = gates_root()

    assert root == tmp_path / "xdg-state" / "msx-agent" / "gates"
    assert not (Path.cwd() / "relative-state").exists()


@pytest.mark.no_tenant
@pytest.mark.parametrize("path", ["replay", "compile"])
def test_gates_replay_and_compile_need_the_connected_tenant(path, tmp_path, monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from msx_agent.portal.app import create_app
    from msx_agent.store import TenantStore

    for key in ("TYPESAFE_API_KEY", "ANTHROPIC_API_KEY", "OLLAMA_API_KEY"):
        monkeypatch.setenv(key, "test-key-not-real")
    portal = TestClient(create_app(TenantStore(data_dir=tmp_path / "portal")))
    body = {"prose": "Expedite critical CVEs.", "backend": "anthropic"}
    response = portal.post(f"/api/gates/vuln-remediation/{path}", json=body)
    assert response.status_code == 409
    assert "Microsoft tenant" in response.text
