"""Human-readable, shared presentation for scenario-policy gates."""

from __future__ import annotations

import json
from typing import Any, Literal

from msx_agent.gates.evaluator import NO_DECISION_OUTCOME
from msx_agent.gates.models import HardGate, JudgmentGate, ScenarioPolicy

_OPERATOR_WORDS = {
    "eq": "equals",
    "ne": "does not equal",
    "gt": "is greater than",
    "ge": "is at least",
    "lt": "is less than",
    "le": "is at most",
    "in": "is one of",
    "not_in": "is not one of",
    "contains": "contains",
}
_EFFECT_WORDS = {
    "block": "block the plan",
    "force_wait": "force wait",
    "force_expedite": "force expedite",
    "require_approval": "require approve-each",
}


def _value(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _text(value: str) -> str:
    return " ".join(value.split())


def _clause(value: str) -> str:
    return _text(value).rstrip(" .;")


def hard_gate_line(gate: HardGate) -> str:
    """Render one deterministic predicate without hiding its effect."""

    predicates = gate.predicates()
    condition = " and ".join(
        f"{_text(predicate.field)} {_OPERATOR_WORDS[predicate.op]} {_value(predicate.value)}"
        for predicate in predicates
    )
    return (
        f"{_text(gate.id)}: when {condition}, {_EFFECT_WORDS[gate.effect]} — {_text(gate.message)}"
    )


def judgment_gate_line(gate: JudgmentGate) -> str:
    """Render one semantic question and the evidence Jev may inspect."""

    if isinstance(gate.criteria, dict):
        criteria = "; ".join(
            f"{_text(name)}: {_clause(description or name)}"
            for name, description in gate.criteria.items()
        )
    else:
        criteria = "; ".join(_clause(item) for item in gate.criteria)
    serious = "; serious" if gate.serious else ""
    target = f"; target choice: {_text(gate.target_choice)}" if gate.target_choice else ""
    return (
        f"{_text(gate.id)}: {gate.primitive} — {_text(gate.instructions)} "
        f"Criteria: {criteria}. Evidence: {', '.join(_text(path) for path in gate.state_paths)}. "
        f"Weight: {gate.weight:g}{serious}{target}"
    )


def policy_decision_line(policy: ScenarioPolicy) -> str:
    """Describe which declared policy mechanism owns outcome and confidence."""

    no_decision = (
        f"When no hard gate decides and judgment is unavailable, the outcome is "
        f"{NO_DECISION_OUTCOME}."
    )
    if not policy.judgments:
        return f"Hard gates alone decide; when none decides, the outcome is {NO_DECISION_OUTCOME}."
    decision_gate = policy.composition.decision_gate
    if decision_gate is not None:
        signals = (
            "; other judgment gates are informational audit signals"
            if len(policy.judgments) > 1
            else ""
        )
        return (
            f"Direct decision gate '{decision_gate}' controls outcome and confidence"
            f"{signals}. {no_decision}"
        )
    return (
        f"{policy.composition.kind} composition controls outcome at "
        f"{policy.composition.threshold:g} and its composition score controls confidence "
        f"and disposition. {no_decision}"
    )


def thresholds_basis(policy: ScenarioPolicy, origin: Literal["default", "customer"]) -> str | None:
    """Where the policy's act and confirm thresholds come from, to be shown beside them."""

    if policy.thresholds is None:
        return None
    if origin == "default":
        return "uncalibrated: packaged with msx, which has no outcome data yet to set them from"
    return "set by the reviewer at signing"


def policy_gate_lines(policy: ScenarioPolicy) -> list[dict[str, str]]:
    """Return ordered gate lines suitable for CLI and API/UI surfaces."""

    return [
        *(
            {
                "kind": "hard",
                "id": gate.id,
                "line": hard_gate_line(gate),
                "source_clause": gate.source_clause or "",
            }
            for gate in policy.hard_gates
        ),
        *(
            {
                "kind": "judgment",
                "id": gate.id,
                "line": judgment_gate_line(gate),
                "source_clause": gate.source_clause or "",
            }
            for gate in policy.judgments
        ),
    ]


__all__ = [
    "hard_gate_line",
    "judgment_gate_line",
    "policy_decision_line",
    "policy_gate_lines",
    "thresholds_basis",
]
