"""Receipts: every claim the agent makes is provenance-linked to the API call
that proves it and to the Microsoft Learn page documenting that surface."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel


class ApiCall(BaseModel):
    method: str
    url: str


class KeptSource(BaseModel):
    """A dataset msx's inventory sync kept, which a claim rests on instead of a call made
    now (docs/inventory-sync-design.md INV-13): which, when msx asked Microsoft for it and
    when it read it (INV-11)."""

    dataset: str
    produced_at: datetime
    produced: str
    read_at: datetime


class Receipt(BaseModel):
    claim: str
    # The request that returned the evidence: made now, or, with ``kept``, by the sync.
    call: ApiCall
    evidence: Any
    source: str  # Microsoft Learn URL documenting the surface/semantics
    kept: KeptSource | None = None

    def render(self) -> str:
        kept = (
            f"\n      kept by msx: {self.kept.dataset}, asked {self.kept.produced_at.isoformat()}, "
            f"read {self.kept.read_at.isoformat()}"
            if self.kept
            else ""
        )
        return (
            f"  - {self.claim}\n"
            f"      {self.call.method} {self.call.url}{kept}\n"
            f"      evidence: {self.evidence}\n"
            f"      docs: {self.source}"
        )
