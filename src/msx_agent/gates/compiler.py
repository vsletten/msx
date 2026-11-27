"""Compile customer prose into replayed, human-signable scenario policy drafts."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from msx_agent.gates.evidence import evidence_schema
from msx_agent.gates.models import PolicyProvenance, PolicyThresholds, ScenarioPolicy
from msx_agent.gates.replay import ReplayReport, ReplayRow, replay
from msx_agent.gates.storage import (
    load_effective_policy,
)
from msx_agent.graph.port import GraphPort
from msx_agent.identity import audit_actor_id
from msx_agent.judgment.backends import LLMBackend, clean_json
from msx_agent.judgment.typesafe import TypeSafeClientProtocol
from msx_agent.persistence import Backend
from msx_agent.persistence.file import backend_for_state


class CompileError(RuntimeError):
    """The compiler failed to produce a valid ScenarioPolicy after one repair."""

    def __init__(self, messages: list[str]):
        self.messages = messages
        detail = "\n".join(f"- {item}" for item in messages)
        super().__init__(f"Policy compilation failed:\n{detail}")


class DraftBundle(BaseModel):
    """The exact draft, replay evidence, and active-policy comparison shown for consent."""

    draft_path: str
    draft_id: str = ""
    draft: ScenarioPolicy
    source_prose: str
    replay_table: str
    replay_rows: list[ReplayRow]
    # How many CVEs Defender reports on the tenant, and why fewer were replayed (if so);
    # None on bundles retained from before replay reported its coverage.
    replay_exposed_cves: int | None = None
    replay_coverage_note: str | None = None
    diff_vs_active: list[ReplayRow]
    replayed_policy_hash: str
    active_policy_hash: str
    created_at: datetime


class SignResult(BaseModel):
    policy: ScenarioPolicy
    active_path: str
    history_path: str


def _validation_messages(exc: Exception) -> list[str]:
    if isinstance(exc, ValidationError):
        return [
            f"{'.'.join(str(part) for part in item['loc'])}: {item['msg']}"
            for item in exc.errors(include_url=False)
        ]
    if isinstance(exc, json.JSONDecodeError):
        return [f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"]
    return [str(exc)]


def _compiler_system_prompt(scenario_id: str) -> str:
    schema = ScenarioPolicy.model_json_schema(mode="validation")
    return (
        "You compile customer policy prose into one ScenarioPolicy JSON object. "
        "Return JSON only; do not use markdown. The caller forces scenario_id and draft status. "
        "Every hard_gates and judgments item MUST include source_clause copied verbatim as one "
        "exact substring of the customer's prose. Numeric comparisons and exact lookups over a "
        "named evidence field are hard gates. Deterministic expedite clauses MUST use "
        "effect=force_expedite, never a judgment gate. Use all_of for clauses whose exact "
        "effect requires multiple evidence predicates. Only semantic clauses that cannot be "
        "decided by exact evidence lookups are judgment gates. Judgment instructions and "
        "criteria must not contain numeric comparisons or exact lookup rules. Use only evidence "
        "paths in the supplied registry; never invent an evidence field. A composition combines "
        "judgment gates: when there are none, omit composition. any_serious needs at least one "
        "judgment gate marked serious. A composition without decision_gate must declare its "
        "threshold. Do not include thresholds: the reviewer sets "
        "act and confirm when signing, against the draft's replay. Do not include policy_hash."
        "\n\n"
        f"Scenario: {scenario_id}\n"
        f"Evidence registry: {json.dumps(evidence_schema(scenario_id), sort_keys=True)}\n"
        f"ScenarioPolicy JSON schema: {json.dumps(schema, sort_keys=True)}"
    )


def _candidate_payload(
    content: str,
    prose: str,
    scenario_id: str,
    backend: LLMBackend,
) -> dict[str, Any]:
    payload = json.loads(clean_json(content))
    if not isinstance(payload, dict):
        raise ValueError("compiler output must be one JSON object")
    payload.pop("policy_hash", None)
    # A draft carries no thresholds: its reviewer sets them at signing (PolicyThresholds).
    payload.pop("thresholds", None)
    if not payload.get("judgments"):
        # A composition combines judgment gates; with none it decides nothing, so a
        # composition the model chose for them can't make a hard-rules policy invalid.
        payload.pop("composition", None)
    payload["scenario_id"] = scenario_id
    payload["status"] = "draft"
    provenance = payload.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {}
    provenance.update(
        {
            "source_prose": prose,
            "compiled_by": backend.name,
            "reviewed_by": None,
            "reviewed_at": None,
        }
    )
    payload["provenance"] = provenance
    return payload


def compile_policy(prose: str, scenario_id: str, backend: LLMBackend) -> ScenarioPolicy:
    """Compile prose into a validated unsigned draft, retrying one validation failure."""

    prose = prose.strip()
    if not prose:
        raise CompileError(["source prose must not be empty"])
    system = _compiler_system_prompt(scenario_id)
    user = f"Customer policy prose:\n{prose}"
    last_messages: list[str] = []
    for attempt in range(2):
        if attempt:
            user += (
                "\n\nYour previous JSON failed validation. Correct every error and return "
                "JSON only:\n" + "\n".join(f"- {message}" for message in last_messages)
            )
        try:
            content = backend.complete(system, user)
            payload = _candidate_payload(content, prose, scenario_id, backend)
            return ScenarioPolicy.model_validate(payload)
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            last_messages = _validation_messages(exc)
    raise CompileError(last_messages)


def _bundle_payload(bundle: DraftBundle) -> dict[str, Any]:
    payload = bundle.model_dump(mode="json")
    payload["draft"].pop("policy_hash", None)
    return payload


def _load_bundle(key: str, backend: Backend) -> DraftBundle:
    try:
        payload = backend.docs.get("gate_drafts", key)
        if payload is None:
            raise ValueError("draft not found")
        if isinstance(payload.get("draft"), dict):
            payload["draft"].pop("policy_hash", None)
        return DraftBundle.model_validate(payload)
    except (OSError, json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise ValueError(f"draft bundle '{key}' is invalid: {exc}") from exc


def create_review_bundle(
    prose: str,
    scenario_id: str,
    compiler_backend: LLMBackend,
    replay_client: TypeSafeClientProtocol,
    *,
    tenant: GraphPort,
    state_path: Path | None = None,
    backend: Backend | None = None,
) -> DraftBundle:
    """Compile, replay, compare, and atomically persist one reviewable draft bundle."""

    backend = backend or backend_for_state(state_path)
    effective = load_effective_policy(scenario_id, state_path, backend=backend)
    compiled = compile_policy(prose, scenario_id, compiler_backend)
    draft_payload = compiled.model_dump(mode="json", exclude={"policy_hash"}, round_trip=True)
    draft_payload["version"] = effective.policy.version + 1
    draft = ScenarioPolicy.model_validate(draft_payload)
    report: ReplayReport = replay(
        draft,
        replay_client,
        tenant=tenant,
        state_path=state_path,
        active_policy=effective.policy,
        backend=backend,
    )
    key = f"{scenario_id}-{draft.policy_hash}"
    reference = backend.docs.reference("gate_drafts", key)
    bundle = DraftBundle(
        draft_path=reference,
        draft_id=key,
        draft=draft,
        source_prose=prose.strip(),
        replay_table=report.table,
        replay_rows=report.rows,
        replay_exposed_cves=report.exposed_cves,
        replay_coverage_note=report.coverage_note,
        diff_vs_active=[row for row in report.rows if row.diff != "same"],
        replayed_policy_hash=draft.policy_hash,
        active_policy_hash=effective.policy.policy_hash,
        created_at=datetime.now(UTC),
    )
    backend.docs.put("gate_drafts", key, _bundle_payload(bundle))
    return bundle


def sign_draft(
    path: str | Path,
    reviewed_by: str,
    *,
    thresholds: PolicyThresholds | None,
    state_path: Path | None = None,
    backend: Backend | None = None,
) -> SignResult:
    """Activate a replay-current draft and archive the previous effective policy.

    The reviewer's ``thresholds`` become part of the signed policy. A draft with judgment
    gates needs them; one without asks no judgment, so it has no confidence to map. The
    replay covers everything thresholds don't change (outcome, confidence, fired gates),
    which is what the reviewer sets them against."""

    reviewer = reviewed_by.strip()
    if not reviewer:
        raise ValueError("reviewer name is required")
    backend = backend or backend_for_state(state_path)
    key = backend.docs.key("gate_drafts", str(path))
    bundle = _load_bundle(key, backend)
    retained_key = bundle.draft_id or backend.docs.key("gate_drafts", bundle.draft_path)
    if retained_key != key:
        raise ValueError("draft bundle path does not match the file being signed")
    if bundle.draft.status != "draft":
        raise ValueError("only an unsigned draft can be signed")
    if bundle.replayed_policy_hash != bundle.draft.policy_hash:
        raise ValueError("draft replay is stale: replay hash does not match draft hash")
    if not bundle.replay_rows or any(
        row.policy_hash != bundle.draft.policy_hash for row in bundle.replay_rows
    ):
        raise ValueError("draft replay is missing or stale for the draft hash")
    if bundle.draft.judgments and thresholds is None:
        raise ValueError(
            "set the act and confirm thresholds against the draft's replay before signing"
        )
    if not bundle.draft.judgments and thresholds is not None:
        raise ValueError("this draft asks no judgment, so it has no confidence thresholds to set")

    with backend.locks.mutex("policy_sign"):
        effective = load_effective_policy(bundle.draft.scenario_id, state_path, backend=backend)
        if effective.policy.policy_hash != bundle.active_policy_hash:
            raise ValueError("draft replay is stale: the active policy changed after replay")
        now = datetime.now(UTC)
        provenance = PolicyProvenance(
            source_prose=bundle.source_prose,
            compiled_by=bundle.draft.provenance.compiled_by,
            reviewed_by=reviewer,
            reviewed_by_id=audit_actor_id(reviewer),
            reviewed_at=now,
        )
        active_payload = bundle.draft.model_dump(
            mode="json", exclude={"policy_hash"}, round_trip=True
        )
        active_payload.update(
            {
                "status": "active",
                "thresholds": thresholds.model_dump(mode="json") if thresholds else None,
                "provenance": provenance.model_dump(mode="json"),
            }
        )
        active = ScenarioPolicy.model_validate(active_payload)
        stamp = now.strftime("%Y%m%dT%H%M%S.%fZ")
        history_key = f"{active.scenario_id}-{stamp}-{effective.policy.policy_hash}"
        previous_payload = effective.policy.model_dump(
            mode="json", exclude={"policy_hash"}, round_trip=True
        )
        backend.docs.put("gate_history", history_key, previous_payload)
        backend.docs.put(
            "gate_policies",
            active.scenario_id,
            active.model_dump(mode="json", exclude={"policy_hash"}, round_trip=True),
        )
    return SignResult(
        policy=active,
        active_path=backend.docs.reference("gate_policies", active.scenario_id),
        history_path=backend.docs.reference("gate_history", history_key),
    )


def discard_draft(
    path: str | Path, *, state_path: Path | None = None, backend: Backend | None = None
) -> Path:
    """Remove one unsigned draft bundle without touching the active policy."""

    backend = backend or backend_for_state(state_path)
    key = backend.docs.key("gate_drafts", str(path))
    bundle = _load_bundle(key, backend)
    if bundle.draft.status != "draft":
        raise ValueError("only an unsigned draft can be discarded")
    backend.docs.delete("gate_drafts", key)
    return Path(backend.docs.reference("gate_drafts", key))


compile = compile_policy


__all__ = [
    "CompileError",
    "DraftBundle",
    "SignResult",
    "compile",
    "compile_policy",
    "create_review_bundle",
    "discard_draft",
    "sign_draft",
]
