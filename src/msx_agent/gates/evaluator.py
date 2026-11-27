"""Code-owned hard-gate evaluation and TypeSafe judgment composition."""

from __future__ import annotations

import json
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any, Literal

from msx_agent.gates.evidence import project_evidence, value_at_path
from msx_agent.gates.models import (
    GateDecision,
    HardGateResult,
    HardPredicate,
    JudgmentGate,
    JudgmentGateResult,
    ScenarioPolicy,
    disposition_for,
)
from msx_agent.judgment.backends import JudgmentError
from msx_agent.judgment.typesafe import (
    ChoiceAnswer,
    NoulAnswer,
    ScoreAnswer,
    SystemOneResponse,
    TypeSafeClientProtocol,
)


def _predicate(predicate: HardPredicate, actual: Any) -> bool:
    expected = predicate.value
    try:
        if predicate.op == "eq":
            return actual == expected
        if predicate.op == "ne":
            return actual != expected
        if predicate.op == "gt":
            return actual > expected
        if predicate.op == "ge":
            return actual >= expected
        if predicate.op == "lt":
            return actual < expected
        if predicate.op == "le":
            return actual <= expected
        if predicate.op in {"in", "not_in"}:
            if not isinstance(expected, Collection) or isinstance(expected, bytes):
                raise TypeError("expected value must be a collection")
            matched = actual in expected
            return matched if predicate.op == "in" else not matched
        if predicate.op == "contains":
            if not isinstance(actual, Collection) or isinstance(actual, bytes):
                raise TypeError("evidence value must be a collection")
            return expected in actual
    except TypeError as exc:
        raise ValueError(
            f"hard predicate cannot apply '{predicate.op}' to {actual!r} and {expected!r}"
        ) from exc
    raise AssertionError(f"unhandled hard-gate operator {predicate.op}")


def _answer_score(gate: JudgmentGate, answer: Any) -> float:
    if gate.primitive == "choice":
        if not isinstance(answer, ChoiceAnswer) or not isinstance(gate.criteria, dict):
            raise JudgmentError(f"answer '{gate.id}' was not a Choice")
        assert gate.target_choice is not None  # validated by JudgmentGate
        try:
            return answer.probabilities[gate.target_choice]
        except KeyError as exc:
            raise JudgmentError(
                f"answer '{gate.id}' omitted target choice criterion '{gate.target_choice}'"
            ) from exc
    if gate.primitive == "noul":
        if not isinstance(answer, NoulAnswer):
            raise JudgmentError(f"answer '{gate.id}' was not a Noul")
        return answer.probability
    if not isinstance(answer, ScoreAnswer) or not isinstance(gate.criteria, list):
        raise JudgmentError(f"answer '{gate.id}' was not a Score")
    return answer.score / (len(gate.criteria) - 1)


def _composition_score(policy: ScenarioPolicy, results: list[JudgmentGateResult]) -> float:
    scores = {result.gate_id: result.normalized_score for result in results}
    if policy.composition.kind == "all_of":
        return min(scores.values())
    if policy.composition.kind == "weighted":
        total_weight = sum(gate.weight for gate in policy.judgments)
        return sum(scores[gate.id] * gate.weight for gate in policy.judgments) / total_weight
    serious = [scores[gate.id] for gate in policy.judgments if gate.serious]
    return max(serious)


def _stable_value(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _terminal_decision(
    policy: ScenarioPolicy,
    result: HardGateResult,
    results: list[HardGateResult],
    *,
    require_approval: bool,
) -> GateDecision:
    outcome: Literal["expedite", "wait", "block"]
    if result.effect == "block":
        outcome = "block"
    elif result.effect == "force_wait":
        outcome = "wait"
    elif result.effect == "force_expedite":
        outcome = "expedite"
    else:  # pragma: no cover - caller filters require_approval
        raise AssertionError(f"non-terminal hard-gate effect {result.effect}")
    disposition = "approve_each" if require_approval and outcome == "expedite" else "act"
    rationale = (
        f"Policy {policy.policy_hash}: hard gate '{result.gate_id}' matched "
        f"{result.field}={_stable_value(result.actual)} ({result.op} "
        f"{_stable_value(result.expected)}); effect={result.effect}; "
        f"message={result.message}; outcome={outcome}."
    )
    return GateDecision(
        outcome=outcome,
        confidence=1.0,
        disposition=disposition,
        hard_gate_results=results,
        composition_score=None,
        policy_hash=policy.policy_hash,
        rationale=rationale,
        fired_gate_ids=[item.gate_id for item in results if item.matched],
    )


@dataclass(frozen=True)
class HardGateEvaluation:
    results: list[HardGateResult]
    require_approval: bool
    terminal: GateDecision | None


# Every policy's stated no-decision behaviour: when no hard gate decides and no
# judgment decides (the policy asks none, or judgment was unavailable), wait. A wait
# writes nothing, so it is the only outcome code may reach without a decision.
NO_DECISION_OUTCOME: Literal["wait"] = "wait"


def no_decision(policy: ScenarioPolicy, hard: HardGateEvaluation, reason: str) -> GateDecision:
    """The policy's no-decision outcome, recorded with why nothing decided."""

    matched = [result for result in hard.results if result.matched]
    approval_clause = (
        "; matched hard gates="
        + ",".join(
            f"{result.gate_id}({result.field}={_stable_value(result.actual)})" for result in matched
        )
        if matched
        else ""
    )
    return GateDecision(
        outcome=NO_DECISION_OUTCOME,
        # Like a hard gate's, this outcome is the policy's rule, not a judged guess.
        confidence=1.0,
        disposition="approve_each" if hard.require_approval else "act",
        hard_gate_results=hard.results,
        composition_score=None,
        policy_hash=policy.policy_hash,
        rationale=(
            f"Policy {policy.policy_hash}: {reason}; outcome={NO_DECISION_OUTCOME}"
            f"{approval_clause}."
        ),
        fired_gate_ids=[result.gate_id for result in matched],
    )


def evaluate_hard_gates(
    policy: ScenarioPolicy,
    evidence: dict[str, Any],
) -> HardGateEvaluation:
    """Evaluate deterministic gates before any semantic backend is considered."""

    if policy.status != "active":
        raise ValueError(f"policy '{policy.scenario_id}' is {policy.status}, not active")

    results: list[HardGateResult] = []
    require_approval = False
    for gate in policy.hard_gates:
        predicates = gate.predicates()
        actual_values = {
            predicate.field: value_at_path(evidence, predicate.field) for predicate in predicates
        }
        matches = [
            _predicate(predicate, actual_values[predicate.field]) for predicate in predicates
        ]
        matched = all(matches)
        single = len(predicates) == 1
        result = HardGateResult(
            gate_id=gate.id,
            field=predicates[0].field if single else " && ".join(actual_values),
            op=predicates[0].op if single else "all_of",
            expected=(
                predicates[0].value
                if single
                else [predicate.model_dump(mode="json") for predicate in predicates]
            ),
            actual=(actual_values[predicates[0].field] if single else actual_values),
            matched=matched,
            effect=gate.effect,
            message=gate.message,
        )
        results.append(result)
        require_approval = require_approval or (matched and gate.effect == "require_approval")

    matched_by_effect = {
        effect: next(
            (item for item in results if item.matched and item.effect == effect),
            None,
        )
        for effect in ("block", "force_wait", "force_expedite")
    }
    terminal = next((item for item in matched_by_effect.values() if item is not None), None)
    if terminal is not None:
        return HardGateEvaluation(
            results=results,
            require_approval=require_approval,
            terminal=_terminal_decision(
                policy,
                terminal,
                results,
                require_approval=require_approval,
            ),
        )
    return HardGateEvaluation(
        results=results,
        require_approval=require_approval,
        terminal=None,
    )


def evaluate(
    policy: ScenarioPolicy,
    evidence: dict[str, Any],
    client: TypeSafeClientProtocol | None,
) -> GateDecision:
    """Evaluate one active policy without exposing policy mechanics to TypeSafe."""

    hard_evaluation = evaluate_hard_gates(policy, evidence)
    if hard_evaluation.terminal is not None:
        return hard_evaluation.terminal
    if not policy.judgments:
        return no_decision(
            policy, hard_evaluation, "no hard gate decided and the policy asks no judgment"
        )
    hard_results = hard_evaluation.results
    require_approval = hard_evaluation.require_approval

    if client is None:
        raise JudgmentError("an active policy with judgment gates requires a TypeSafe client")
    paths = list(dict.fromkeys(path for gate in policy.judgments for path in gate.state_paths))
    state = project_evidence(evidence, paths)
    questions = {gate.id: gate.question() for gate in policy.judgments}
    try:
        response: SystemOneResponse = client.system_one(state=state, questions=questions)
    except JudgmentError:
        raise
    except Exception as exc:
        raise JudgmentError(f"TypeSafe backend failed: {exc}") from exc
    expected_ids = set(questions)
    if set(response.answers) != expected_ids:
        raise JudgmentError(
            "TypeSafe answers differ from policy judgments "
            f"(missing={sorted(expected_ids - set(response.answers))}, "
            f"unexpected={sorted(set(response.answers) - expected_ids)})"
        )
    model = response.model
    judgment_results: list[JudgmentGateResult] = []
    for gate in policy.judgments:
        answer = response.answers[gate.id]
        if isinstance(answer, ChoiceAnswer) and isinstance(gate.criteria, dict):
            if answer.choice not in gate.criteria or set(answer.probabilities) != set(
                gate.criteria
            ):
                raise JudgmentError(f"answer '{gate.id}' choices do not match policy criteria")
        judgment_results.append(
            JudgmentGateResult(
                gate_id=gate.id,
                primitive=gate.primitive,
                normalized_score=_answer_score(gate, answer),
                answer=answer,
            )
        )

    composition_score = _composition_score(policy, judgment_results)
    if policy.composition.decision_gate is not None:
        decision_gate = next(
            gate for gate in policy.judgments if gate.id == policy.composition.decision_gate
        )
        decision_result = next(
            result
            for result in judgment_results
            if result.gate_id == policy.composition.decision_gate
        )
        decision_answer = decision_result.answer
        assert isinstance(decision_answer, ChoiceAnswer)
        outcome = "expedite" if decision_answer.choice == decision_gate.target_choice else "wait"
        confidence = decision_answer.confidence
        # The decision gate fires when it chooses its target; the other judgments are
        # audit signals, recorded with their scores but never "fired".
        fired_judgments = [decision_gate.id] if outcome == "expedite" else []
        mode_clause = f"decision_gate={decision_gate.id}"
    else:
        # Declared by every policy that composes (ScenarioPolicy validation).
        threshold = policy.composition.threshold
        assert threshold is not None
        outcome = "expedite" if composition_score >= threshold else "wait"
        confidence = composition_score
        fired_judgments = [
            result.gate_id for result in judgment_results if result.normalized_score >= threshold
        ]
        mode_clause = f"composition_threshold={threshold:.3f}"

    # A replayed draft has no thresholds until its reviewer sets them at signing.
    disposition = (
        disposition_for(confidence, policy.thresholds) if policy.thresholds is not None else None
    )
    if require_approval:
        disposition = "approve_each"
    values = (
        ", ".join(f"{result.gate_id}={result.normalized_score:.3f}" for result in judgment_results)
        or "none"
    )
    matched_hard_results = [result for result in hard_results if result.matched]
    matched_hard = [result.gate_id for result in matched_hard_results]
    approval_clause = (
        "; matched hard gates="
        + ",".join(
            f"{result.gate_id}({result.field}={_stable_value(result.actual)})"
            for result in matched_hard_results
        )
        if matched_hard
        else ""
    )
    compatibility_labels = {
        "exploit_active": "exploit activity",
        "severity_warrants_expedite": "severity warrants expedite",
        "exposure_broad": "broad tenant exposure",
    }
    signal_clause = "; ".join(
        f"{compatibility_labels[result.gate_id]} {result.normalized_score:.2f}"
        for result in judgment_results
        if result.gate_id in compatibility_labels
    )
    signal_clause = f" Signals: {signal_clause}." if signal_clause else ""
    rationale = (
        f"Policy {policy.policy_hash}: judgment gates {values}; "
        f"{policy.composition.kind} composition={composition_score:.3f}; "
        f"{mode_clause}; outcome={outcome}; confidence={confidence:.3f}; "
        f"disposition={disposition or 'unset (draft has no thresholds)'}"
        f"{approval_clause}.{signal_clause}"
    )
    fired = matched_hard + fired_judgments
    return GateDecision(
        outcome=outcome,
        confidence=confidence,
        disposition=disposition,
        hard_gate_results=hard_results,
        judgment_results=judgment_results,
        composition_score=composition_score,
        policy_hash=policy.policy_hash,
        rationale=rationale,
        model=model,
        fired_gate_ids=fired,
    )


__all__ = [
    "NO_DECISION_OUTCOME",
    "HardGateEvaluation",
    "evaluate",
    "evaluate_hard_gates",
    "no_decision",
]
