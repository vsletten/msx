"""Verb layer contract — the deterministic half of the two-layer architecture.

The six enterprise properties (design decision §4) are enforced here, not
promised in prose:

1. Repeatability  — verbs are code; running one twice yields the same state
                    (``changed`` is False on the second run).
2. Predictability — ``mode="dry_run"`` is the default. Graph has no dry-run, so
                    the verb layer implements it: perform all reads, render the
                    exact write payloads and predicted effects, POST nothing.
3. Security       — verbs speak delegated-auth Graph surfaces only (the
                    documented delegated scopes, docs/m365-permissions.md).
4. Auditability   — every result carries planned/executed requests + receipts;
                    the plan artifact (plan/artifact.py) is the audit record.
5. Reversibility  — reversible writes ship a compensating action; disruptive,
                    irreversible writes explicitly record that none exists.
6. Graduated autonomy — execution is gated by the plan lifecycle (approve-each
                    is the founding policy; the ladder is per-verb policy later).
"""

from __future__ import annotations

import abc
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, Field

from msx_agent.chassis.receipts import Receipt
from msx_agent.graph.port import GraphPort

Mode = Literal["dry_run", "execute"]
_PLANNED_SUFFIX = " (created earlier in this plan)>"


def planned_placeholder(key: str) -> str:
    """What a dry run passes for a value a write earlier in the same plan creates."""
    return f"<{key}{_PLANNED_SUFFIX}"


def is_planned_placeholder(value: Any) -> bool:
    """True for a dry run's stand-in for an object this plan hasn't created yet."""
    return isinstance(value, str) and value.startswith("<") and value.endswith(_PLANNED_SUFFIX)


class PlannedRequest(BaseModel):
    method: str
    url: str
    payload: dict[str, Any] | None = None


class CompensatingAction(BaseModel):
    description: str
    requests: list[PlannedRequest] = Field(default_factory=list)


class VerbResult(BaseModel):
    verb: str
    mode: Mode
    changed: bool
    summary: str
    predicted_effect: str = ""
    planned_writes: list[PlannedRequest] = Field(default_factory=list)
    executed_writes: list[PlannedRequest] = Field(default_factory=list)
    receipts: list[Receipt] = Field(default_factory=list)
    compensating_action: CompensatingAction | None = None
    output: dict[str, Any] = Field(default_factory=dict)


class StepIncomplete(Exception):
    """A step that changed the tenant and then stopped: ``result`` records what it did
    (its writes, receipts and undo), so the plan keeps them; ``cause`` is why it stopped,
    and is what the runner raises once the record is saved."""

    def __init__(self, result: VerbResult, cause: Exception) -> None:
        super().__init__(str(cause))
        self.result = result
        self.cause = cause


class Verb(abc.ABC):
    """A deterministic, idempotent, dry-run-by-default operation.

    The judgment layer proposes verbs with parameters inside a typed plan; it
    never composes Graph writes itself. Verbs perform their own reads (including
    the lookup that makes them idempotent) and, only in execute mode, their writes.
    """

    name: ClassVar[str]

    @abc.abstractmethod
    def run(self, client: GraphPort, *, mode: Mode = "dry_run", **params: Any) -> VerbResult: ...
