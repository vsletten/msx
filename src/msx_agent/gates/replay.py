"""Replay scenario policies over the acting tenant's own CVEs, caching raw answers."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from msx_agent.chassis.cve_fix import no_quality_update_fixes
from msx_agent.chassis.subjects import exposed_cves
from msx_agent.gates.evaluator import evaluate
from msx_agent.gates.evidence import vulnerability_evidence
from msx_agent.gates.models import GateDecision, ScenarioPolicy
from msx_agent.gates.storage import load_effective_policy
from msx_agent.graph.port import GraphPort
from msx_agent.judgment.typesafe import SystemOneResponse, TypeSafeClientProtocol
from msx_agent.persistence import Backend
from msx_agent.persistence.file import backend_for_state
from msx_agent.persistence.protocols import DocRepo
from msx_agent.verbs.vra import VERBS
from msx_agent.wording import plural

# A replay reads every exposed CVE's evidence through identify_impacted_devices, which
# joins each exposed device to Entra with one Get machine by ID call. That is the only
# call in a replay with a documented limit: "100 calls per minute and 1500 calls per
# hour" (https://learn.microsoft.com/defender-endpoint/api/get-machine-by-id). Get
# vulnerability by ID and List devices by vulnerability document none
# (https://learn.microsoft.com/defender-endpoint/api/get-vulnerability-by-id,
# https://learn.microsoft.com/defender-endpoint/api/get-machines-by-vulnerability).
# A replay sends its calls back to back, so it budgets to the per-minute figure.
MACHINE_LOOKUPS_PER_MINUTE = 100


class ReplayRow(BaseModel):
    cve: str
    # The policy's decision, as the policy makes it.
    outcome: str
    confidence: float = Field(ge=0.0, le=1.0)
    fired_gates: list[str] = Field(default_factory=list)
    diff: str
    policy_hash: str
    # False when Defender names no fixing KB for the CVE: no Windows quality update fixes
    # it, so msx carries out neither an expedite nor a wait for the update ring, and
    # fix_basis names the software to update. Retained replays predate it: True.
    fixable_by_quality_update: bool = True
    fix_basis: str | None = None


class ReplayReport(BaseModel):
    rows: list[ReplayRow]
    table: str
    # Every CVE Defender reports on the tenant's devices; rows cover all of them unless
    # coverage_note says why not.
    exposed_cves: int
    coverage_note: str | None = None


class TenantEvidence(BaseModel):
    """The replayed CVEs' evidence, and how much of the tenant's exposure it covers."""

    evidence: list[tuple[str, dict[str, Any]]]
    exposed_cves: int
    coverage_note: str | None = None
    # Replayed CVEs no Windows quality update fixes, each with why (its software).
    not_fixable: dict[str, str] = Field(default_factory=dict)


class _CachedClient:
    def __init__(
        self,
        client: TypeSafeClientProtocol,
        *,
        cve: str,
        evidence: dict[str, Any],
        policy_hash: str,
        docs: DocRepo,
    ) -> None:
        self._client = client
        self.cve = cve
        self.evidence = evidence
        self.policy_hash = policy_hash
        self.docs = docs
        self.model = client.model

    def system_one(
        self,
        *,
        state: str | dict[str, Any] | list[Any],
        questions: dict[str, dict[str, Any]],
    ) -> SystemOneResponse:
        key_payload = {
            "cve": self.cve,
            "evidence": self.evidence,
            "state": state,
            "questions": questions,
            "model": self.model,
            "policy_hash": self.policy_hash,
        }
        digest = hashlib.sha256(
            json.dumps(
                key_payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode()
        ).hexdigest()
        key = f"{self.cve}-{digest}"
        cached = self.docs.get("replay", key)
        if cached is not None:
            return SystemOneResponse.model_validate(cached)
        response = self._client.system_one(state=state, questions=questions)
        self.docs.put("replay", key, response.model_dump(mode="json", by_alias=True))
        return response


def tenant_evidence(tenant: GraphPort) -> TenantEvidence:
    """Evidence for every CVE on the tenant's devices, read from Defender through ``tenant``.

    When the device lookups for all of them would exceed Defender's documented per-minute
    limit, the replay covers the worst and widest CVEs whose lookups fit, in the order
    ``exposed_cves`` ranks them, and says so."""

    ranked = exposed_cves(tenant)
    if not ranked:
        raise ValueError(
            "Defender reports no CVEs on this tenant's devices, so there is nothing to replay."
        )
    needed = sum(cve.exposed_machines for cve in ranked)
    chosen = ranked
    note = None
    if needed > MACHINE_LOOKUPS_PER_MINUTE:
        chosen, budget = [], MACHINE_LOOKUPS_PER_MINUTE
        for cve in ranked:
            if cve.exposed_machines <= budget:
                chosen.append(cve)
                budget -= cve.exposed_machines
        note = (
            f"Replayed {len(chosen)} of {plural(len(ranked), 'exposed CVE')}: all of them need "
            f"{plural(needed, 'device lookup')}, and Defender allows "
            f"{MACHINE_LOOKUPS_PER_MINUTE} a "
            "minute (Get machine by ID). These are the worst and widest that fit."
        )
    evidence: list[tuple[str, dict[str, Any]]] = []
    not_fixable: dict[str, str] = {}
    for cve in chosen:
        impact = VERBS["identify_impacted_devices"].run(tenant, cve_id=cve.id)
        evidence.append((cve.id, vulnerability_evidence(cve.id, impact)))
        if not cve.fixing_kbs:
            not_fixable[cve.id] = no_quality_update_fixes(cve.id, cve.unfixed_products)
    if not evidence:
        raise ValueError(
            f"Every CVE on this tenant's devices needs more than {MACHINE_LOOKUPS_PER_MINUTE} "
            "device lookups, Defender's per-minute limit (Get machine by ID), so none can "
            "be replayed."
        )
    return TenantEvidence(
        evidence=evidence,
        exposed_cves=len(ranked),
        coverage_note=note,
        not_fixable=not_fixable,
    )


def _evaluate_cached(
    policy: ScenarioPolicy,
    cve: str,
    evidence: dict[str, Any],
    client: TypeSafeClientProtocol,
    docs: DocRepo,
) -> GateDecision:
    runnable = (
        policy if policy.status == "active" else policy.model_copy(update={"status": "active"})
    )
    cached = _CachedClient(
        client,
        cve=cve,
        evidence=evidence,
        policy_hash=policy.policy_hash,
        docs=docs,
    )
    return evaluate(runnable, evidence, cached)


def render_replay_table(rows: list[ReplayRow]) -> str:
    headers = ("cve", "outcome", "confidence", "fired gates", "diff vs active")
    values = [
        (
            row.cve,
            row.outcome
            + ("" if row.fixable_by_quality_update else " (no quality update fixes it)"),
            f"{row.confidence:.3f}",
            ",".join(row.fired_gates) or "-",
            row.diff,
        )
        for row in rows
    ]
    widths = [
        max([len(headers[index]), *(len(row[index]) for row in values)])
        for index in range(len(headers))
    ]

    def line(items: tuple[str, ...]) -> str:
        return " | ".join(item.ljust(widths[index]) for index, item in enumerate(items))

    divider = "-+-".join("-" * width for width in widths)
    return "\n".join([line(headers), divider, *(line(row) for row in values)])


def replay(
    policy: ScenarioPolicy,
    client: TypeSafeClientProtocol,
    *,
    tenant: GraphPort,
    state_path: Path | None = None,
    active_policy: ScenarioPolicy | None = None,
    backend: Backend | None = None,
) -> ReplayReport:
    """Replay a candidate over the tenant's exposed CVEs and diff it against the active policy."""

    backend = backend or backend_for_state(state_path)
    active = (
        active_policy
        or load_effective_policy(policy.scenario_id, state_path, backend=backend).policy
    )
    rows: list[ReplayRow] = []
    read = tenant_evidence(tenant)
    for cve, evidence in read.evidence:
        candidate = _evaluate_cached(policy, cve, evidence, client, backend.docs)
        if policy.policy_hash == active.policy_hash:
            active_decision = candidate
        else:
            active_decision = _evaluate_cached(active, cve, evidence, client, backend.docs)
        diff = (
            "same"
            if candidate.outcome == active_decision.outcome
            else f"{active_decision.outcome} -> {candidate.outcome}"
        )
        rows.append(
            ReplayRow(
                cve=cve,
                outcome=candidate.outcome,
                confidence=candidate.confidence,
                fired_gates=candidate.fired_gate_ids,
                diff=diff,
                policy_hash=candidate.policy_hash,
                fixable_by_quality_update=cve not in read.not_fixable,
                fix_basis=read.not_fixable.get(cve),
            )
        )
    return ReplayReport(
        rows=rows,
        table=render_replay_table(rows),
        exposed_cves=read.exposed_cves,
        coverage_note=read.coverage_note,
    )


replay_policy = replay


__all__ = [
    "MACHINE_LOOKUPS_PER_MINUTE",
    "ReplayReport",
    "ReplayRow",
    "TenantEvidence",
    "render_replay_table",
    "replay",
    "replay_policy",
    "tenant_evidence",
]
