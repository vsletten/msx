"""Compact typed context for callers that need facts, not a raw Graph surface."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from msx_agent.chassis.diagnosis import diagnose_blocked_user
from msx_agent.graph.port import GraphPort


class ContextFinding(BaseModel):
    kind: Literal["cause", "contributing", "exonerated"]
    code: str | None = None
    summary: str


class DeviceContext(BaseModel):
    name: str
    managed_device_id: str
    aad_device_id: str


class ContextDossier(BaseModel):
    tenant_id: str
    upn: str
    verdict: str
    device: DeviceContext | None = None
    findings: list[ContextFinding] = Field(default_factory=list)
    receipt_sources: list[str] = Field(default_factory=list)
    generated_at: datetime


def get_context(
    client: GraphPort,
    upn: str,
    *,
    tenant_id: str,
) -> ContextDossier:
    """Build a compact dossier from the access diagnosis the portal shows."""
    diagnosis = diagnose_blocked_user(client, upn)
    device = None
    if (
        diagnosis.subject_device_name
        and diagnosis.subject_device_id
        and diagnosis.subject_aad_device_id
    ):
        device = DeviceContext(
            name=diagnosis.subject_device_name,
            managed_device_id=diagnosis.subject_device_id,
            aad_device_id=diagnosis.subject_aad_device_id,
        )
    sources = sorted(
        {receipt.source for finding in diagnosis.findings for receipt in finding.receipts}
    )
    return ContextDossier(
        tenant_id=tenant_id,
        upn=upn,
        verdict=diagnosis.verdict,
        device=device,
        findings=[
            ContextFinding(kind=finding.kind, code=finding.code, summary=finding.summary)
            for finding in diagnosis.findings
        ],
        receipt_sources=sources,
        generated_at=diagnosis.generated_at,
    )
