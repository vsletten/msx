"""ScenarioPolicy gates: typed policy, evidence, evaluation, storage, and replay."""

from importlib import import_module
from typing import Any

from msx_agent.gates.evaluator import HardGateEvaluation, evaluate, evaluate_hard_gates
from msx_agent.gates.evidence import (
    build_evidence,
    evidence_example,
    evidence_schema,
    project_evidence,
    value_at_path,
    vulnerability_evidence,
)
from msx_agent.gates.models import (
    Composition,
    GateComposition,
    GateDecision,
    GateDisposition,
    HardGate,
    HardGateResult,
    JudgmentGate,
    JudgmentGateResult,
    PolicyProvenance,
    PolicyThresholds,
    Provenance,
    ScenarioPolicy,
    Thresholds,
    disposition_for,
)
from msx_agent.gates.replay import (
    ReplayReport,
    ReplayRow,
    render_replay_table,
    replay,
    replay_policy,
    tenant_evidence,
)
from msx_agent.gates.storage import (
    EffectivePolicy,
    PolicyLoadError,
    customer_policy_path,
    gates_root,
    load_default_policy,
    load_effective_policy,
    load_policy,
    save_customer_policy,
    save_policy,
    write_policy,
)

_COMPILER_EXPORTS = {
    "CompileError",
    "DraftBundle",
    "SignResult",
    "compile",
    "compile_policy",
    "create_review_bundle",
    "discard_draft",
    "sign_draft",
    "tenant_evidence",
}


def __getattr__(name: str) -> Any:
    """Load compile-time text-model code only when a compiler symbol is requested."""

    if name in _COMPILER_EXPORTS:
        return getattr(import_module("msx_agent.gates.compiler"), name)
    raise AttributeError(name)


__all__ = [
    "CompileError",
    "Composition",
    "DraftBundle",
    "EffectivePolicy",
    "GateDecision",
    "GateComposition",
    "GateDisposition",
    "HardGateEvaluation",
    "HardGate",
    "HardGateResult",
    "JudgmentGate",
    "JudgmentGateResult",
    "PolicyLoadError",
    "PolicyProvenance",
    "PolicyThresholds",
    "Provenance",
    "ReplayReport",
    "ReplayRow",
    "ScenarioPolicy",
    "SignResult",
    "Thresholds",
    "build_evidence",
    "compile",
    "compile_policy",
    "create_review_bundle",
    "customer_policy_path",
    "disposition_for",
    "discard_draft",
    "evaluate",
    "evaluate_hard_gates",
    "evidence_example",
    "evidence_schema",
    "gates_root",
    "load_default_policy",
    "load_effective_policy",
    "load_policy",
    "project_evidence",
    "render_replay_table",
    "replay",
    "replay_policy",
    "save_customer_policy",
    "save_policy",
    "sign_draft",
    "tenant_evidence",
    "value_at_path",
    "vulnerability_evidence",
    "write_policy",
]
