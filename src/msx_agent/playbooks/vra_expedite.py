"""The vulnerability remediation playbook — the write-bearing flagship.

Composition of the four founding verbs into the expedite chain:
identify_impacted_devices → create_entra_group → create_expedited_deployment →
set_deployment_audience, wrapped in the plan-artifact lifecycle
(proposed → dry_run → approved → executed → verified).

The judgment layer decides expedite-vs-wait from the MDE evidence and emits a
typed plan; the verb library does everything else. The effective scenario policy
decides: its hard gates first, then typed Jev for its judgment gates. Without Jev
(the "rules" backend, or a packaged-default Jev failure) only the hard gates decide.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from msx_agent import sources
from msx_agent.chassis.cve_fix import (
    CveFix,
    NoQualityUpdateFixes,
    cve_fix,
    offered,
    quality_catalog,
)
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.chassis.subjects import CATALOG_URL, QualityRelease
from msx_agent.gates import (
    EffectivePolicy,
    GateDecision,
    evaluate,
    evaluate_hard_gates,
    load_effective_policy,
    vulnerability_evidence,
)
from msx_agent.gates.evaluator import no_decision
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort
from msx_agent.judgment.backends import JudgmentError
from msx_agent.judgment.expedite import ExpediteDecision
from msx_agent.judgment.typesafe import TypeSafeClientProtocol
from msx_agent.plan.artifact import PlanArtifact, PlanStatus, PlanStep, VerificationCheck
from msx_agent.verbs.base import VerbResult, planned_placeholder
from msx_agent.verbs.vra import VERBS, forced_reboot_days
from msx_agent.wording import plural

JudgmentBackend = TypeSafeClientProtocol

# The no-decision reason when no hard gate decided and Jev did not answer.
NO_JUDGMENT = "no hard gate decided and judgment was unavailable"


class PolicyExecutionError(JudgmentError):
    """The effective customer policy cannot be evaluated safely."""


# Symbolic references resolved at execution time from prior step outputs.
REF_GROUP = "$ref:group_id"
REF_PROFILE = "$ref:profile_id"


def assess(
    client: GraphPort,
    cve_id: str,
    judgment: JudgmentBackend | None = None,
    *,
    state_path: Path | None = None,
    effective_policy: EffectivePolicy | None = None,
) -> tuple[ExpediteDecision, VerbResult]:
    """Gather MDE evidence (read-only verb) and decide expedite-vs-wait."""
    effective = effective_policy or load_effective_policy("vuln-remediation", state_path)
    impact = VERBS["identify_impacted_devices"].run(client, mode="dry_run", cve_id=cve_id)
    return (
        decide(
            cve_id,
            impact,
            judgment,
            state_path=state_path,
            effective_policy=effective,
        ),
        impact,
    )


def _gate_decision(
    decision: GateDecision,
    impact: VerbResult,
    judgment_source: str,
) -> ExpediteDecision:
    return ExpediteDecision(
        action=decision.outcome,
        rationale=decision.rationale,
        receipts=impact.receipts,
        judgment_source=judgment_source,
        confidence=decision.confidence,
        signals={
            result.gate_id: result.normalized_score
            for result in decision.judgment_results
            if result.gate_id != "action"
        },
        policy_hash=decision.policy_hash,
        gate_results=decision.model_dump(mode="json", by_alias=True),
    )


def decide(
    cve_id: str,
    impact: VerbResult,
    judgment: JudgmentBackend | None = None,
    *,
    state_path: Path | None = None,
    effective_policy: EffectivePolicy | None = None,
) -> ExpediteDecision:
    """Evaluate the effective policy, failing closed for customer semantics.

    Without Jev, only the policy's hard gates decide; when none does, the outcome is
    the policy's no-decision outcome (wait), never a severity rule kept in code."""

    # === LLM JUDGMENT SEAM (filled 2026-07-11) ===
    # Hard gates are code; typed Jev answers the policy's judgment gates.
    effective = effective_policy or load_effective_policy("vuln-remediation", state_path)
    if effective.policy.scenario_id != "vuln-remediation":
        raise PolicyExecutionError(
            f"effective policy scenario '{effective.policy.scenario_id}' is not vuln-remediation"
        )
    evidence = vulnerability_evidence(cve_id, impact)
    hard = evaluate_hard_gates(effective.policy, evidence)
    if hard.terminal is not None:
        return _gate_decision(hard.terminal, impact, "policy:hard-gate")

    if isinstance(judgment, TypeSafeClientProtocol):
        try:
            decision = evaluate(effective.policy, evidence, judgment)
        except JudgmentError as exc:
            if effective.origin == "customer":
                raise PolicyExecutionError(
                    f"customer policy '{effective.policy.policy_hash}' evaluation failed: {exc}"
                ) from exc
            return _gate_decision(
                no_decision(effective.policy, hard, f"{NO_JUDGMENT} ({exc})"),
                impact,
                f"rules (Jev fallback — {exc})",
            )
        return _gate_decision(
            decision,
            impact,
            f"jev:{decision.model or judgment.model}",
        )

    if effective.origin == "customer" and effective.policy.judgments:
        raise PolicyExecutionError(
            f"customer policy '{effective.policy.policy_hash}' has semantic judgment gates "
            "and requires a TypeSafe client"
        )

    # Runtime text-model judgment is compile-time only (iron rule 2, TASK-340):
    # no Ollama/Anthropic transport ever runs in the operating loop.
    decision = (
        no_decision(effective.policy, hard, NO_JUDGMENT)
        if effective.policy.judgments
        else evaluate(effective.policy, evidence, None)
    )
    return _gate_decision(decision, impact, "rules")


def resolve_release(client: GraphPort, requested: str | None = None) -> str:
    """The release a CVE-less expedite names: ``requested``, or the newest security one."""
    return resolve_quality_release(client, requested)[0]


def resolve_quality_release(client: GraphPort, requested: str | None = None) -> tuple[str, str]:
    """``(release, name)`` for an expedite with no CVE to fix: ``requested``, or the newest
    expeditable security release in Intune's catalog.

    An expedite can only name a release the catalog marks expeditable
    (``qualityUpdateRelease`` is the catalog item's release date:
    https://learn.microsoft.com/graph/api/resources/intune-softwareupdate-expeditedwindowsqualityupdatesettings?view=graph-rest-beta),
    and only a security release reaches Windows 10 as well as Windows 11
    (https://learn.microsoft.com/intune/device-updates/windows/configure-expedite-policy)."""
    releases = offered(quality_catalog(client))
    if not releases:
        raise ValueError(
            "Intune's quality update catalog has no expeditable security release to target."
        )
    chosen = _pick(releases, requested, "in this tenant's Intune catalog")
    return chosen.release, chosen.name


def expedite_release(
    client: GraphPort, cve_id: str, requested: str | None = None
) -> tuple[QualityRelease, CveFix, Receipt]:
    """The release an expedite for ``cve_id`` names, the evidence for it, and the record of
    who chose it: ``requested`` when ``cve_fix`` offers it, else ``cve_fix``'s target, the
    release that fixes the CVE. When Defender and Intune can't show which release fixes
    it, there is no target: only a release the operator picks explicitly is planned.

    When Defender names no fixing KB for the CVE, no Windows quality update fixes it, so
    no release is planned, not even the operator's: ``NoQualityUpdateFixes`` says which
    software to update instead."""
    fix = cve_fix(client, cve_id)
    if not fix.fixable_by_quality_update:
        raise NoQualityUpdateFixes(fix)
    if not fix.releases:
        since = f" on or after {fix.fixing_release}" if fix.fixing_release else ""
        raise ValueError(
            f"Intune's quality update catalog has no expeditable security release{since} "
            f"to target for {cve_id}. {fix.basis}"
        )
    if requested is None and fix.target is None:
        dates = ", ".join(release.release for release in fix.releases[:5])
        raise ValueError(
            f"msx could not confirm a Windows quality update fixes {cve_id}: {fix.basis} "
            f"Pick a release explicitly to expedite one anyway (offered: {dates})."
        )
    chosen = _pick(fix.releases, requested or fix.target, f"for {cve_id}", fix.basis)
    return chosen, fix, _choice(chosen, fix, chosen_by="operator" if requested else "msx")


def _choice(chosen: QualityRelease, fix: CveFix, *, chosen_by: str) -> Receipt:
    """The plan's record of the release it names: who chose it, and whether it's the fix."""
    if not fix.confirmed:
        claim = (
            f"The operator chose {chosen.name} ({chosen.release}): msx could not confirm "
            f"a Windows quality update fixes {fix.cve_id}"
        )
    elif chosen.release == fix.fixing_release:
        claim = f"{chosen.name} ({chosen.release}) is the release that fixes {fix.cve_id}"
    else:
        claim = (
            f"{chosen.name} ({chosen.release}) is a security release after the one that "
            f"fixes {fix.cve_id} ({fix.fixing_release}), chosen by {chosen_by}"
        )
    evidence: dict[str, Any] = {
        "release": chosen.release,
        "chosen_by": chosen_by,
        "fix_confirmed": fix.confirmed,
        "fixing_release": fix.fixing_release,
        "fixing_kbs": fix.fixing_kbs,
    }
    if fix.unfixed_note:
        # What the release doesn't fix: the software Defender names no fixing KB for.
        claim = f"{claim}. {fix.unfixed_note}"
        evidence["unfixed_products"] = [item.model_dump() for item in fix.unfixed_products]
        evidence["unfixed_machines"] = fix.unfixed_machines
    return Receipt(
        claim=claim,
        call=ApiCall(method="GET", url=CATALOG_URL),
        evidence=evidence,
        # An expedite installs its release "or a newer applicable update":
        source=sources.EXPEDITE_POLICY_GUIDE,
    )


def _pick(
    releases: list[QualityRelease], requested: str | None, where: str, why: str = ""
) -> QualityRelease:
    for release in releases:
        if requested is None or release.release == requested:
            return release
    dates = ", ".join(release.release for release in releases[:5])
    raise ValueError(
        f"Release {requested!r} is not an expeditable quality update offered {where} "
        f"(offered: {dates}).{' ' + why if why else ''}"
    )


def build_plan(
    client: GraphPort,
    cve_id: str,
    quality_update_release: str | None = None,
    days_until_forced_reboot: int | None = None,
    judgment: JudgmentBackend | None = None,
    *,
    state_path: Path | None = None,
    effective_policy: EffectivePolicy | None = None,
) -> PlanArtifact:
    """Assess the CVE and emit the typed plan (status: proposed).

    ``quality_update_release`` None targets the release that fixes the CVE (``cve_fix``);
    one that doesn't fix it is refused. When msx can't confirm which release fixes it, the
    plan needs ``quality_update_release``, and records it as the operator's choice. When
    no quality update fixes it (Defender names no fixing KB), an expedite is refused
    (``NoQualityUpdateFixes``), and devices exposed only through such software are left out
    of the ring. An expedite needs ``days_until_forced_reboot``, the operator's choice
    within Intune's range; a wait plan doesn't."""
    if days_until_forced_reboot is not None:
        forced_reboot_days(days_until_forced_reboot)
    effective = effective_policy or load_effective_policy("vuln-remediation", state_path)
    decision, impact = assess(
        client,
        cve_id,
        judgment,
        state_path=state_path,
        effective_policy=effective,
    )
    devices: list[dict[str, Any]] = impact.output["devices"]
    # Below the policy's confirm threshold a judgment needs each approval (disposition_for).
    threshold = effective.policy.thresholds.confirm if decision.confidence is not None else None

    if decision.action != "expedite":
        return PlanArtifact(
            trigger=f"CVE trigger: {cve_id}",
            decision=decision.action,
            rationale=decision.rationale,
            judgment_source=decision.judgment_source,
            confidence=decision.confidence,
            confidence_threshold=threshold,
            signals=decision.signals,
            policy_hash=decision.policy_hash,
            gate_results=decision.gate_results,
            receipts=decision.receipts,
            steps=[],
        )

    # Whether any quality update fixes the CVE comes first: then the restart deadline.
    chosen, fix, choice = expedite_release(client, cve_id, quality_update_release)
    reboot_days = forced_reboot_days(days_until_forced_reboot)
    release, release_name = chosen.release, chosen.name
    unconfirmed = "" if fix.confirmed else "; the operator's choice, with no confirmed fix"
    unfixed = f". {fix.unfixed_note}" if fix.unfixed_note else ""
    # A device whose every Defender row names no fixing KB gains nothing from the expedite
    # but its forced restart, so it stays out of the ring.
    exposed = len(devices)
    devices = [d for d in devices if d["mde_machine_id"] not in set(fix.unfixed_machines)]
    left_out = exposed - len(devices)
    slug = cve_id.lower()
    steps = [
        PlanStep(
            verb="create_entra_group",
            params={
                "display_name": f"MSX VRA {cve_id} expedite ring",
                "mail_nickname": f"msx-vra-{slug}",
                "description": (
                    f"Devices exposed to {cve_id}; created by the msx-agent VRA playbook."
                ),
                # Two Defender machines can carry one Entra device; the group holds it once.
                "member_device_ids": list(dict.fromkeys(d["aad_device_id"] for d in devices)),
            },
            expected_effect=(
                f"Security group containing the {plural(len(devices), 'exposed device')} exists"
                + (
                    f", without the {left_out} on which Defender names no fixing KB"
                    if left_out
                    else ""
                )
            ),
        ),
        PlanStep(
            verb="create_expedited_deployment",
            params={
                "display_name": f"MSX VRA {cve_id} expedite ({release})",
                "quality_update_release": release,
                "release_name": release_name,
                "days_until_forced_reboot": reboot_days,
                "description": f"Expedited security update for {cve_id}.",
            },
            expected_effect=(
                f"Expedite quality-update profile targeting '{release_name}' ({release}) "
                f"exists{unconfirmed}{unfixed}"
            ),
        ),
        PlanStep(
            verb="set_deployment_audience",
            params={"profile_id": REF_PROFILE, "group_ids": [REF_GROUP]},
            expected_effect="Expedite profile audience is exactly the exposed-device group",
        ),
    ]
    return PlanArtifact(
        trigger=f"CVE trigger: {cve_id}",
        decision="expedite",
        rationale=decision.rationale,
        judgment_source=decision.judgment_source,
        confidence=decision.confidence,
        confidence_threshold=threshold,
        signals=decision.signals,
        policy_hash=decision.policy_hash,
        gate_results=decision.gate_results,
        receipts=[*decision.receipts, *fix.receipts, choice],
        steps=steps,
    )


def _resolve(params: dict[str, Any], ctx: dict[str, str]) -> dict[str, Any]:
    def sub(value: Any) -> Any:
        if isinstance(value, str) and value.startswith("$ref:"):
            key = value.removeprefix("$ref:")
            return ctx.get(key, planned_placeholder(key))
        if isinstance(value, list):
            return [sub(v) for v in value]
        return value

    return {k: sub(v) for k, v in params.items()}


def run_dry_run(client: GraphPort, plan: PlanArtifact) -> list[VerbResult]:
    """Render every write payload; POST nothing. Advances proposed → dry_run."""
    results = [
        VERBS[step.verb].run(client, mode="dry_run", **_resolve(step.params, {}))
        for step in plan.steps
    ]
    plan.record_dry_run(results)
    return results


def execute(client: GraphPort, plan: PlanArtifact) -> list[VerbResult]:
    """Run the verbs for real. Requires an approved plan (guarded by the artifact).

    Resolved parameters overwrite the symbolic ones in the artifact — the audit
    record keeps the values that were actually used.
    """
    if plan.status != PlanStatus.APPROVED:
        raise RuntimeError(f"plan is '{plan.status.value}', not approved — refusing to execute")
    ctx: dict[str, str] = {}
    results: list[VerbResult] = []
    for step in plan.steps:
        resolved = _resolve(step.params, ctx)
        step.params = resolved
        result = VERBS[step.verb].run(client, mode="execute", **resolved)
        results.append(result)
        for key in ("group_id", "profile_id"):
            if result.output.get(key):
                ctx[key] = result.output[key]
    plan.record_execution(results)
    return results


def verify(client: GraphPort, plan: PlanArtifact) -> list[VerificationCheck]:
    """Post-verify by re-reading state; advances executed → verified (or failed)."""
    checks: list[VerificationCheck] = []
    outputs: dict[str, Any] = {}
    for step in plan.steps:
        if step.execution:
            outputs.update(step.execution.output)

    group_id = outputs.get("group_id")
    expected_members = next(
        (
            len(dict.fromkeys(step.params["member_device_ids"]))
            for step in plan.steps
            if step.verb == "create_entra_group"
        ),
        0,
    )
    if group_id:
        group_url = f"{sources.GRAPH}/v1.0/groups/{odata.segment(group_id)}"
        group = client.get(group_url, purpose="verify: group exists")
        members = client.get(f"{group_url}/members", purpose="verify: group membership")
        checks.append(
            VerificationCheck(
                description=(
                    f"Expedite ring group exists with {plural(expected_members, 'device member')}"
                ),
                passed=len(members["value"]) == expected_members,
                receipts=[
                    Receipt(
                        claim=(
                            f"Group '{group['displayName']}' has "
                            f"{plural(len(members['value']), 'member')}"
                        ),
                        call=ApiCall(method="GET", url=f"{group_url}/members"),
                        evidence=members["value"],
                        source=sources.GROUP_LIST_MEMBERS,
                    )
                ],
            )
        )

    profile_id = outputs.get("profile_id")
    release = next(
        (
            step.params["quality_update_release"]
            for step in plan.steps
            if step.verb == "create_expedited_deployment"
        ),
        None,
    )
    if profile_id:
        profile_url = (
            f"{sources.GRAPH}/beta/deviceManagement/windowsQualityUpdateProfiles/"
            f"{odata.segment(profile_id)}"
        )
        profile = client.get(profile_url, purpose="verify: expedite profile")
        checks.append(
            VerificationCheck(
                description=f"Expedite profile targets release '{release}'",
                passed=profile["expeditedUpdateSettings"]["qualityUpdateRelease"] == release,
                receipts=[
                    Receipt(
                        claim=f"Profile '{profile['displayName']}' settings verified",
                        call=ApiCall(method="GET", url=profile_url),
                        evidence=profile["expeditedUpdateSettings"],
                        source=sources.WQUP_CREATE,
                    )
                ],
            )
        )

        assignments = client.get(f"{profile_url}/assignments", purpose="verify: audience")
        assigned_groups = {
            a["target"]["groupId"] for a in assignments["value"] if a["target"].get("groupId")
        }
        checks.append(
            VerificationCheck(
                description="Profile audience is exactly the expedite ring group",
                passed=assigned_groups == ({group_id} if group_id else set()),
                receipts=[
                    Receipt(
                        claim=f"Profile audience: {sorted(assigned_groups)}",
                        call=ApiCall(method="GET", url=f"{profile_url}/assignments"),
                        evidence=assignments["value"],
                        source=sources.GROUP_ASSIGNMENT_TARGET,
                    )
                ],
            )
        )

    plan.record_verification(checks)
    return checks


def probe_idempotency(client: GraphPort, plan: PlanArtifact) -> list[VerbResult]:
    """Re-run the executed steps with the recorded (resolved) params.

    Property #1 made observable: every verb must report ``changed=False`` and
    leave state untouched. Does not alter the artifact.
    """
    if plan.status != PlanStatus.VERIFIED:
        raise RuntimeError("idempotency probe expects a verified plan")
    return [VERBS[step.verb].run(client, mode="execute", **step.params) for step in plan.steps]
