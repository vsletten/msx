"""Typed scenario-policy documents and their evaluation results."""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator

from msx_agent.judgment.typesafe import TypedAnswer

_NUMERIC_COMPARISON = re.compile(
    r"(?:>=|<=|(?<![<>=])>|<)\s*[-+]?\d+(?:\.\d+)?"
    r"|(?:at\s+least|more\s+than|less\s+than)\s+[-+]?\d+(?:\.\d+)?",
    re.IGNORECASE,
)
_EXACT_LOOKUP = re.compile(
    r"\b(?:is|equals?|anything)\s+(?:critical|high|medium|low|true|false)\b"
    r"|\bpublic\s+exploit\b",
    re.IGNORECASE,
)


class PolicyProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_prose: str | None = None
    compiled_by: str | None = None
    reviewed_by: str | None = None
    reviewed_by_id: str | None = None
    reviewed_at: datetime | None = None


HardOperator = Literal["eq", "ne", "gt", "ge", "lt", "le", "in", "not_in", "contains"]


class HardPredicate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1)
    op: HardOperator
    value: Any


class HardGate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    field: str | None = None
    op: HardOperator | None = None
    value: Any = None
    all_of: list[HardPredicate] = Field(default_factory=list)
    effect: Literal["block", "force_wait", "force_expedite", "require_approval"]
    message: str = Field(min_length=1)
    source_clause: str | None = None

    @model_validator(mode="after")
    def validate_predicate_shape(self) -> Self:
        single = self.field is not None or self.op is not None
        if self.all_of and single:
            raise ValueError("hard gate must use either field/op/value or all_of, not both")
        if self.all_of:
            return self
        if self.field is None or self.op is None:
            raise ValueError("hard gate requires field and op when all_of is absent")
        return self

    def predicates(self) -> list[HardPredicate]:
        if self.all_of:
            return self.all_of
        assert self.field is not None and self.op is not None
        return [HardPredicate(field=self.field, op=self.op, value=self.value)]


Criteria = dict[str, str | None] | list[str]


class JudgmentGate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    primitive: Literal["choice", "noul", "score"]
    instructions: str = Field(min_length=1)
    criteria: Criteria
    target_choice: str | None = None
    state_paths: list[str] = Field(min_length=1)
    weight: float = Field(default=1.0, gt=0.0, allow_inf_nan=False)
    serious: bool = False
    source_clause: str | None = None

    @field_validator("state_paths")
    @classmethod
    def unique_state_paths(cls, value: list[str]) -> list[str]:
        if any(not path for path in value):
            raise ValueError("state_paths cannot contain an empty path")
        if len(value) != len(set(value)):
            raise ValueError("state_paths must be unique")
        return value

    @model_validator(mode="after")
    def validate_criteria(self) -> Self:
        if self.primitive == "choice":
            if not isinstance(self.criteria, dict) or len(self.criteria) < 2:
                raise ValueError("choice criteria must contain at least two named options")
            if not self.target_choice:
                raise ValueError("choice judgment gate requires a non-empty target_choice")
            if self.target_choice not in self.criteria:
                raise ValueError(
                    f"choice target_choice '{self.target_choice}' is not present in criteria"
                )
        elif self.primitive == "noul":
            if self.target_choice is not None:
                raise ValueError("non-choice judgment gate must not define target_choice")
            if not isinstance(self.criteria, dict) or set(self.criteria) != {"true", "false"}:
                raise ValueError("noul criteria must define exactly 'true' and 'false'")
        else:
            if self.target_choice is not None:
                raise ValueError("non-choice judgment gate must not define target_choice")
            if not isinstance(self.criteria, list) or len(self.criteria) < 2:
                raise ValueError("score criteria must contain at least two ordered levels")

        text = [self.instructions]
        if self.source_clause:
            text.append(self.source_clause)
        if isinstance(self.criteria, dict):
            text.extend(item for item in self.criteria.values() if item is not None)
        else:
            text.extend(self.criteria)
        if any(_NUMERIC_COMPARISON.search(item) for item in text):
            raise ValueError("numeric comparison belongs in a hard gate")
        if self.source_clause and _EXACT_LOOKUP.search(self.source_clause):
            raise ValueError("exact evidence lookup belongs in a hard gate")
        return self

    def question(self) -> dict[str, Any]:
        """Return only the TypeSafe question contract, never policy mechanics."""

        return {
            "type": self.primitive,
            "instructions": self.instructions,
            "criteria": self.criteria,
        }


class Composition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["all_of", "weighted", "any_serious"] = "all_of"
    threshold: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    decision_gate: str | None = None


class PolicyThresholds(BaseModel):
    """Where judged confidence becomes a disposition: no defaults, by design.

    TypeSafe: "The correct threshold values depend on your domain and the performance of
    the model for your use case"; test with your own data and adjust
    (https://docs.typesafe.ai/confidence.md). So a compiled draft carries none, and the
    reviewer sets both when signing, against the draft's replay on the tenant's CVEs.
    """

    model_config = ConfigDict(extra="forbid")

    act: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    confirm: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def validate_order(self) -> Self:
        if self.confirm > self.act:
            raise ValueError("threshold confirm must be less than or equal to act")
        return self


def _compatible_value(schema_type: str, value: Any) -> bool:
    if schema_type == "boolean":
        return isinstance(value, bool)
    if schema_type == "integer":
        return type(value) is int
    if schema_type == "number":
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
        )
    if schema_type == "string":
        return isinstance(value, str)
    if schema_type == "null":
        return value is None
    if schema_type == "object":
        return isinstance(value, dict)
    if schema_type == "array":
        return isinstance(value, list)
    if schema_type.startswith("array[") and schema_type.endswith("]"):
        item_type = schema_type.removeprefix("array[").removesuffix("]")
        return isinstance(value, list) and all(_compatible_value(item_type, item) for item in value)
    return False


def _hard_gate_mismatch(
    gate_id: str,
    predicate: HardPredicate,
    schema_type: str,
    detail: str,
) -> ValueError:
    return ValueError(
        f"hard gate '{gate_id}' field '{predicate.field}' type '{schema_type}' "
        f"is incompatible with operator '{predicate.op}': {detail}"
    )


def _validate_hard_predicate_type(
    gate_id: str,
    predicate: HardPredicate,
    schema_type: str,
) -> None:
    if predicate.op in {"gt", "ge", "lt", "le"}:
        if schema_type not in {"integer", "number"}:
            raise _hard_gate_mismatch(
                gate_id, predicate, schema_type, "numeric comparison requires a number"
            )
        if (
            not isinstance(predicate.value, (int, float))
            or isinstance(predicate.value, bool)
            or not math.isfinite(predicate.value)
        ):
            raise _hard_gate_mismatch(
                gate_id,
                predicate,
                schema_type,
                f"expected a finite non-boolean numeric value, got {predicate.value!r}",
            )
        return

    if predicate.op in {"eq", "ne"}:
        if not _compatible_value(schema_type, predicate.value):
            raise _hard_gate_mismatch(
                gate_id,
                predicate,
                schema_type,
                f"value {predicate.value!r} has an incompatible JSON type",
            )
        return

    if predicate.op in {"in", "not_in"}:
        if not isinstance(predicate.value, list):
            raise _hard_gate_mismatch(
                gate_id, predicate, schema_type, "expected value must be a list"
            )
        if not all(_compatible_value(schema_type, item) for item in predicate.value):
            raise _hard_gate_mismatch(
                gate_id,
                predicate,
                schema_type,
                f"list {predicate.value!r} contains an incompatible value",
            )
        return

    if predicate.op == "contains":
        if schema_type == "string":
            compatible = isinstance(predicate.value, str)
        elif schema_type.startswith("array[") and schema_type.endswith("]"):
            item_type = schema_type.removeprefix("array[").removesuffix("]")
            compatible = _compatible_value(item_type, predicate.value)
        else:
            compatible = False
        if not compatible:
            raise _hard_gate_mismatch(
                gate_id,
                predicate,
                schema_type,
                f"contains value {predicate.value!r} must match the string or array item type",
            )


class ScenarioPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(min_length=1)
    version: int = Field(default=1, ge=1)
    status: Literal["draft", "active"] = "draft"
    hard_gates: list[HardGate] = Field(default_factory=list)
    judgments: list[JudgmentGate] = Field(default_factory=list)
    composition: Composition = Field(default_factory=Composition)
    thresholds: PolicyThresholds | None = None
    provenance: PolicyProvenance = Field(default_factory=PolicyProvenance)

    @model_validator(mode="after")
    def validate_policy(self) -> Self:
        ids = [gate.id for gate in self.hard_gates] + [gate.id for gate in self.judgments]
        if len(ids) != len(set(ids)):
            raise ValueError("gate ids must be unique")
        if self.composition.kind == "any_serious" and not any(
            gate.serious for gate in self.judgments
        ):
            raise ValueError("any_serious composition requires at least one serious judgment gate")
        if (
            self.judgments
            and self.composition.decision_gate is None
            and self.composition.threshold is None
        ):
            raise ValueError(
                f"{self.composition.kind} composition has no decision_gate, so it must declare "
                "composition.threshold: the composition score at or above which the outcome "
                "is expedite"
            )
        if self.status == "active" and self.judgments and self.thresholds is None:
            raise ValueError(
                "an active policy with judgment gates requires thresholds.act and "
                "thresholds.confirm, set by its reviewer at signing"
            )
        if self.composition.decision_gate is not None:
            decision_gate = next(
                (gate for gate in self.judgments if gate.id == self.composition.decision_gate),
                None,
            )
            if decision_gate is None:
                raise ValueError(
                    f"composition decision_gate '{self.composition.decision_gate}' "
                    "does not name a judgment gate"
                )
            if decision_gate.primitive != "choice":
                raise ValueError(
                    f"composition decision_gate '{self.composition.decision_gate}' "
                    "must name a choice judgment gate"
                )

        from msx_agent.gates.evidence import evidence_schema

        schema = evidence_schema(self.scenario_id)
        for gate in self.hard_gates:
            for predicate in gate.predicates():
                if predicate.field not in schema:
                    raise ValueError(
                        f"gate '{gate.id}' references unknown evidence path '{predicate.field}'"
                    )
                _validate_hard_predicate_type(
                    gate.id,
                    predicate,
                    schema[predicate.field],
                )
        for gate in self.judgments:
            for path in gate.state_paths:
                if path not in schema:
                    raise ValueError(f"gate '{gate.id}' references unknown evidence path '{path}'")
        source_prose = self.provenance.source_prose
        if self.status == "draft" and source_prose is not None:
            for gate in [*self.hard_gates, *self.judgments]:
                if not gate.source_clause:
                    raise ValueError(f"gate '{gate.id}' is missing source_clause")
                if gate.source_clause not in source_prose:
                    raise ValueError(
                        f"gate '{gate.id}' source_clause is not an exact substring of source prose"
                    )
        return self

    def canonical_payload(self) -> dict[str, Any]:
        """Return the signed policy substance used by ``policy_hash``."""

        return self.model_dump(
            mode="json",
            exclude={"provenance", "status", "policy_hash"},
            round_trip=True,
        )

    @computed_field
    @property
    def policy_hash(self) -> str:
        canonical = json.dumps(
            self.canonical_payload(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode()).hexdigest()


class HardGateResult(BaseModel):
    gate_id: str
    field: str
    op: str
    expected: Any
    actual: Any
    matched: bool
    effect: Literal["block", "force_wait", "force_expedite", "require_approval"]
    message: str

    @computed_field
    @property
    def fired(self) -> bool:
        return self.matched

    @computed_field
    @property
    def field_value(self) -> Any:
        return self.actual


class JudgmentGateResult(BaseModel):
    gate_id: str
    primitive: Literal["choice", "noul", "score"]
    normalized_score: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    answer: TypedAnswer

    @computed_field
    @property
    def raw_answer(self) -> dict[str, Any]:
        return self.answer.model_dump(mode="json", by_alias=True)


class GateDisposition(str):
    """String constants retained as a JSON-friendly, comparison-safe API."""

    APPROVE_EACH = "approve_each"
    CONFIRM = "confirm"
    ACT = "act"


Disposition = Literal["approve_each", "confirm", "act"]


class GateDecision(BaseModel):
    outcome: Literal["expedite", "wait", "block"]
    confidence: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    # None only when replay evaluates a draft whose reviewer has not set thresholds
    # yet; an active policy with judgment gates always has them.
    disposition: Disposition | None
    hard_gate_results: list[HardGateResult] = Field(default_factory=list)
    judgment_results: list[JudgmentGateResult] = Field(default_factory=list)
    composition_score: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    policy_hash: str
    rationale: str
    model: str | None = None
    fired_gate_ids: list[str] = Field(default_factory=list)

    @computed_field
    @property
    def threshold_disposition(self) -> Disposition | None:
        return self.disposition


def disposition_for(confidence: float, thresholds: PolicyThresholds) -> Disposition:
    if not math.isfinite(confidence):
        raise ValueError("confidence must be finite")
    if confidence < thresholds.confirm:
        return "approve_each"
    if confidence < thresholds.act:
        return "confirm"
    return "act"


Thresholds = PolicyThresholds
Provenance = PolicyProvenance
GateComposition = Composition


__all__ = [
    "Composition",
    "Disposition",
    "GateDecision",
    "GateComposition",
    "GateDisposition",
    "HardGate",
    "HardGateResult",
    "JudgmentGate",
    "JudgmentGateResult",
    "PolicyProvenance",
    "PolicyThresholds",
    "Provenance",
    "ScenarioPolicy",
    "Thresholds",
    "disposition_for",
]
