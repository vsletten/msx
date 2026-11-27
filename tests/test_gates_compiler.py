"""Compile-time policy drafting, replay bundle, and signing ceremony."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from msx_agent.gates import PolicyThresholds, ScenarioPolicy, evaluate, load_effective_policy
from msx_agent.gates.compiler import (
    CompileError,
    compile_policy,
    create_review_bundle,
    sign_draft,
)
from msx_agent.judgment.typesafe import SystemOneResponse
from msx_agent.persistence.file import FileBackend, backend_for_state

_PROSE = "Never expedite more than 50 devices in one ring. Customer-facing systems require review."
# The reviewer's choice at signing; tests sign with explicit values.
_REVIEWED = PolicyThresholds(act=0.9, confirm=0.75)


def _compiled_payload(*, path: str = "devices.count", source_clause: str | None = None) -> str:
    return json.dumps(
        {
            "scenario_id": "ignored-by-caller",
            "version": 1,
            "status": "active",
            "hard_gates": [
                {
                    "id": "ring-cap",
                    "field": path,
                    "op": "gt",
                    "value": 50,
                    "effect": "force_wait",
                    "message": "The ring cap requires the regular rollout.",
                    "source_clause": "Never expedite more than 50 devices in one ring.",
                }
            ],
            "judgments": [
                {
                    "id": "customer-facing",
                    "primitive": "noul",
                    "instructions": "Do the device names identify customer-facing systems?",
                    "criteria": {
                        "true": "The names clearly identify customer-facing systems.",
                        "false": "The names do not establish customer-facing use.",
                    },
                    "state_paths": ["devices.names"],
                    "source_clause": source_clause or "Customer-facing systems require review.",
                }
            ],
            "composition": {"kind": "all_of", "threshold": 0.5},
            "thresholds": {"act": 0.9, "confirm": 0.75},
            "provenance": {},
        }
    )


class FakeCompiler:
    name = "fake/compiler"

    def __init__(self, *responses: str):
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        return self.responses.pop(0)


class FakeReplay:
    model = "jev-compiler-test"

    def system_one(self, *, state, questions):
        severe = state.get("vulnerability", {}).get("severity") in {"Critical", "High"}
        answers = {}
        for gate_id, question in questions.items():
            if question["type"] == "choice":
                choice = "expedite" if severe else "wait"
                answers[gate_id] = {
                    "type": "choice",
                    "choice": choice,
                    "probabilities": {
                        "expedite": 0.95 if severe else 0.05,
                        "wait": 0.05 if severe else 0.95,
                    },
                    "confidence": 0.95,
                }
            elif question["type"] == "score":
                answers[gate_id] = {
                    "type": "score",
                    "score": 0,
                    "legend": {"0": "low", "1": "high"},
                    "probabilities": {"0": 0.9, "1": 0.1},
                    "confidence": 0.9,
                }
            else:
                answers[gate_id] = {"type": "noul", "noul": 0.1}
        return SystemOneResponse.model_validate({"model": self.model, "answers": answers})


def test_compiled_draft_carries_no_thresholds_even_when_the_model_proposes_them() -> None:
    proposed = json.loads(_compiled_payload())
    assert proposed["thresholds"] == {"act": 0.9, "confirm": 0.75}
    omitted = {key: value for key, value in proposed.items() if key != "thresholds"}

    for payload in (proposed, omitted):
        policy = compile_policy(_PROSE, "vuln-remediation", FakeCompiler(json.dumps(payload)))
        assert policy.thresholds is None


def test_a_policy_of_hard_rules_only_compiles_whatever_composition_the_model_names() -> None:
    # Live on 2026-10-16: prose with only deterministic clauses compiled to hard gates
    # and no judgments, and the model named any_serious, failing twice on validation.
    payload = json.loads(_compiled_payload())
    payload["judgments"] = []
    payload["composition"] = {"kind": "any_serious", "threshold": None}
    backend = FakeCompiler(json.dumps(payload))

    policy = compile_policy(_PROSE, "vuln-remediation", backend)

    assert len(backend.calls) == 1
    assert policy.judgments == [] and policy.composition.kind == "all_of"
    assert [gate.id for gate in policy.hard_gates] == ["ring-cap"]
    assert "when there are none, omit composition" in backend.calls[0][0]


def test_compile_prompt_leaves_thresholds_to_the_reviewer() -> None:
    backend = FakeCompiler(_compiled_payload())
    compile_policy(_PROSE, "vuln-remediation", backend)
    system = backend.calls[0][0]
    assert "Do not include thresholds" in system
    assert "Preserve uncertainty by choosing thresholds" not in system


def test_compile_retries_once_with_validator_message_and_forces_draft_provenance() -> None:
    backend = FakeCompiler(
        _compiled_payload(path="devices.missing"),
        _compiled_payload(),
    )

    policy = compile_policy(_PROSE, "vuln-remediation", backend)

    assert len(backend.calls) == 2
    assert "unknown evidence path 'devices.missing'" in backend.calls[1][1]
    assert policy.status == "draft"
    assert policy.scenario_id == "vuln-remediation"
    assert policy.provenance.source_prose == _PROSE
    assert policy.provenance.compiled_by == backend.name
    assert {gate.source_clause for gate in [*policy.hard_gates, *policy.judgments]} <= {
        "Never expedite more than 50 devices in one ring.",
        "Customer-facing systems require review.",
    }


def test_compile_rejects_numeric_judgment_and_non_substring_source_clause() -> None:
    numeric = json.loads(_compiled_payload())
    numeric["judgments"][0]["source_clause"] = "More than 10 devices need review."
    numeric_prose = _PROSE + " More than 10 devices need review."
    backend = FakeCompiler(json.dumps(numeric), json.dumps(numeric))
    with pytest.raises(CompileError, match="belongs in a hard gate"):
        compile_policy(numeric_prose, "vuln-remediation", backend)

    invalid_source = FakeCompiler(
        _compiled_payload(source_clause="Not customer prose."),
        _compiled_payload(source_clause="Still not customer prose."),
    )
    with pytest.raises(CompileError, match="exact substring"):
        compile_policy(_PROSE, "vuln-remediation", invalid_source)


def test_compile_rejects_exact_lookup_disguised_as_judgment() -> None:
    payload = json.loads(_compiled_payload())
    payload["judgments"][0]["source_clause"] = "We expedite anything Critical."
    payload["judgments"][0]["instructions"] = "Is severity Critical?"
    prose = _PROSE + " We expedite anything Critical."
    backend = FakeCompiler(json.dumps(payload), json.dumps(payload))

    with pytest.raises(CompileError, match="exact evidence lookup belongs in a hard gate"):
        compile_policy(prose, "vuln-remediation", backend)


def test_composite_hard_gate_can_force_expedite_without_runtime_model() -> None:
    policy = ScenarioPolicy.model_validate(
        {
            "scenario_id": "vuln-remediation",
            "status": "active",
            "hard_gates": [
                {
                    "id": "high-broad-exposure",
                    "all_of": [
                        {
                            "field": "vulnerability.severity",
                            "op": "eq",
                            "value": "High",
                        },
                        {"field": "devices.count", "op": "gt", "value": 10},
                    ],
                    "effect": "force_expedite",
                    "message": "High severity with broad exposure is expedited.",
                }
            ],
            "judgments": [],
        }
    )
    evidence = {
        "vulnerability": {"severity": "High"},
        "devices": {"count": 11},
    }

    decision = evaluate(policy, evidence, None)

    assert decision.outcome == "expedite"
    assert decision.confidence == 1.0
    assert decision.fired_gate_ids == ["high-broad-exposure"]


def test_review_bundle_keeps_unsigned_draft_out_of_runtime_and_signs_with_archive(
    client,
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "tenant_state.json"
    before = load_effective_policy("vuln-remediation", state_path)
    bundle = create_review_bundle(
        _PROSE,
        "vuln-remediation",
        FakeCompiler(_compiled_payload()),
        FakeReplay(),
        tenant=client,
        state_path=state_path,
    )

    backend = backend_for_state(state_path)
    assert backend.docs.get("gate_drafts", bundle.draft_id) is not None
    assert bundle.draft.status == "draft"
    assert bundle.replayed_policy_hash == bundle.draft.policy_hash
    assert bundle.diff_vs_active
    assert any(row.diff == "expedite -> wait" for row in bundle.diff_vs_active)
    assert load_effective_policy("vuln-remediation", state_path).origin == "default"
    with pytest.raises(ValueError, match="not active"):
        evaluate(bundle.draft, {}, None)

    with pytest.raises(ValueError, match="set the act and confirm thresholds"):
        sign_draft(bundle.draft_id, "Ada Admin", thresholds=None, state_path=state_path)
    assert load_effective_policy("vuln-remediation", state_path).origin == "default"

    reviewed = PolicyThresholds(act=0.97, confirm=0.6)
    signed = sign_draft(bundle.draft_id, "Ada Admin", thresholds=reviewed, state_path=state_path)
    active = load_effective_policy("vuln-remediation", state_path)
    assert signed.policy.thresholds == reviewed
    assert active.policy.thresholds == reviewed
    assert signed.policy.status == "active"
    assert signed.policy.provenance.reviewed_by == "Ada Admin"
    assert signed.policy.provenance.reviewed_at is not None
    assert active.origin == "customer"
    # The signed policy is the replayed draft plus the reviewer's thresholds.
    assert active.policy.policy_hash == signed.policy.policy_hash
    assert (
        active.policy.model_copy(update={"thresholds": None}).policy_hash
        == bundle.draft.policy_hash
    )
    history_key = backend.docs.key("gate_history", signed.history_path)
    assert backend.docs.get("gate_history", history_key) is not None
    assert before.policy.policy_hash in history_key

    with pytest.raises(ValueError, match="active policy changed after replay"):
        sign_draft(bundle.draft_id, "Second Reviewer", thresholds=_REVIEWED, state_path=state_path)


@pytest.mark.parametrize("backend_kind", ["file", "pg"])
def test_signed_policy_and_review_records_persist_on_each_backend(
    backend_kind, request, client, tmp_path
):
    data_dir = tmp_path / "portal"
    state_path = tmp_path / "tenant_state.json"
    backend = (
        FileBackend(data_dir, state_path)
        if backend_kind == "file"
        else request.getfixturevalue("pg_backend_factory")(state_path)
    )
    bundle = create_review_bundle(
        _PROSE,
        "vuln-remediation",
        FakeCompiler(_compiled_payload()),
        FakeReplay(),
        tenant=client,
        state_path=state_path,
        backend=backend,
    )
    signed = sign_draft(bundle.draft_id, "Ada Admin", thresholds=_REVIEWED, backend=backend)
    retained = {
        collection: backend.docs.list(collection)
        for collection in ("gate_policies", "gate_drafts", "gate_history", "replay")
    }
    assert all(retained.values())
    effective = load_effective_policy("vuln-remediation", backend=backend)
    assert effective.origin == "customer"
    assert effective.policy == signed.policy


def test_sign_refuses_draft_whose_replay_hash_is_stale(client, tmp_path: Path) -> None:
    state_path = tmp_path / "tenant_state.json"
    bundle = create_review_bundle(
        _PROSE,
        "vuln-remediation",
        FakeCompiler(_compiled_payload()),
        FakeReplay(),
        tenant=client,
        state_path=state_path,
    )
    backend = backend_for_state(state_path)
    payload = backend.docs.get("gate_drafts", bundle.draft_id)
    payload["draft"]["hard_gates"][0]["value"] = 49
    backend.docs.put("gate_drafts", bundle.draft_id, payload)

    with pytest.raises(ValueError, match="replay is stale"):
        sign_draft(bundle.draft_id, "Ada Admin", thresholds=_REVIEWED, state_path=state_path)


def test_runtime_modules_do_not_import_the_compile_time_text_model() -> None:
    package = Path(__file__).parents[1] / "src" / "msx_agent"
    runtime_roots = [package / name for name in ("playbooks", "chassis", "plan")]
    runtime_files = [
        *(path for root in runtime_roots for path in root.glob("*.py")),
        package / "gates" / "evaluator.py",
    ]
    for path in runtime_files:
        text = path.read_text()
        assert "gates.compiler" not in text, path
        assert "compile_policy" not in text, path
        assert "OllamaBackend" not in text, path
        assert "AnthropicBackend" not in text, path


def test_a_draft_that_asks_no_judgment_signs_without_thresholds(client, tmp_path: Path) -> None:
    state_path = tmp_path / "tenant_state.json"
    payload = json.loads(_compiled_payload())
    payload["judgments"] = []
    payload.pop("composition")
    bundle = create_review_bundle(
        _PROSE,
        "vuln-remediation",
        FakeCompiler(json.dumps(payload)),
        FakeReplay(),
        tenant=client,
        state_path=state_path,
    )

    with pytest.raises(ValueError, match="asks no judgment"):
        sign_draft(bundle.draft_id, "Ada Admin", thresholds=_REVIEWED, state_path=state_path)
    signed = sign_draft(bundle.draft_id, "Ada Admin", thresholds=None, state_path=state_path)
    assert signed.policy.thresholds is None
    assert signed.policy.status == "active"
