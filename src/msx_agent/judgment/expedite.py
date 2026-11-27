"""The typed expedite-vs-wait decision the vulnerability remediation playbook records.

The effective scenario policy produces it (``msx_agent.gates``): Jev answers only the
policy's judgment gates; code owns the rationale and receipts.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from msx_agent.chassis.receipts import Receipt


class ExpediteDecision(BaseModel):
    action: Literal["expedite", "wait", "block"]
    rationale: str
    receipts: list[Receipt] = Field(default_factory=list)
    judgment_source: str = "rules"
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    signals: dict[str, float] = Field(default_factory=dict)
    policy_hash: str | None = None
    gate_results: dict[str, Any] | None = None
