import type { PlanArtifact, PlanStatus, PlanTransition, VerbResult } from "../types";

const dryRun: VerbResult = {
  verb: "create_entra_group",
  mode: "dry_run",
  changed: false,
  summary: "Would create group",
  predicted_effect: "Group exists",
  planned_writes: [{
    method: "POST",
    url: "https://graph.microsoft.com/v1.0/groups",
    payload: { displayName: "Expedite ring" },
  }],
  executed_writes: [],
  receipts: [],
  compensating_action: {
    description: "Delete the created group",
    requests: [{ method: "DELETE", url: "https://graph.microsoft.com/v1.0/groups/group-1", payload: null }],
  },
  output: {},
};

const execution: VerbResult = {
  ...dryRun,
  mode: "execute",
  changed: true,
  summary: "Created group Expedite ring",
  executed_writes: dryRun.planned_writes,
  output: { group_id: "group-1" },
};

const progression: PlanStatus[] = ["dry_run", "approved", "executed", "verified"];

function transitionsFor(status: PlanStatus): PlanTransition[] {
  const result: PlanTransition[] = [];
  let from: PlanStatus = "proposed";
  for (const to of progression) {
    if (status === "rejected") {
      result.push({ from_status: "dry_run", to_status: "rejected", at: "2026-10-01T10:03:00Z", actor: "Ada Admin", note: "cohort is in a change freeze" });
      break;
    }
    if (status === "failed" && to === "verified") {
      result.push({ from_status: "executed", to_status: "failed", at: "2026-10-01T10:05:00Z", actor: "agent", note: "verification failed: audience drifted" });
      break;
    }
    result.push({
      from_status: from,
      to_status: to,
      at: `2026-10-01T10:0${(result.length + 1).toString()}:00Z`,
      actor: to === "approved" ? "Ada Admin" : "agent",
      note: to === "dry_run" ? "write payloads rendered, nothing POSTed" : to === "approved" ? "approve-each" : "recorded",
    });
    from = to;
    if (to === status) break;
  }
  return status === "proposed" ? [] : result;
}

export function testPlan(status: PlanStatus = "dry_run", overrides: Partial<PlanArtifact> = {}): PlanArtifact {
  const executed = ["executed", "verified", "failed"].includes(status);
  const verified = ["verified", "failed"].includes(status);
  return {
    plan_id: `plan-${status}`,
    revision: 6,
    created_at: "2026-10-01T10:00:00Z",
    scenario_id: "vuln-remediation",
    subject_device_id: null,
    provenance: "interactive",
    // As the server reports a vulnerability plan: its catalog trust is fixed at approve-each.
    requires_approve_each: true,
    trigger: "CVE trigger: CVE-2026-0001",
    decision: "expedite",
    rationale: "A public exploit affects the selected cohort.",
    judgment_source: "jev:jev-1.13.0",
    confidence: 0.88,
    confidence_threshold: 0.7,
    grantable: false,
    signals: { exploit_active: 0.99 },
    policy_hash: "230a52c50000000000000000000000000000000000000000000000000008b42e",
    gate_results: {
      outcome: "expedite",
      confidence: 0.88,
      disposition: "approve_each",
      hard_gate_results: [{
        gate_id: "public-exploit",
        field: "vulnerability.publicExploit",
        op: "eq",
        expected: true,
        actual: true,
        matched: true,
        effect: "require_approval",
        message: "Public exploit present → require named approval",
      }],
      judgment_results: [{
        gate_id: "action",
        primitive: "choice",
        normalized_score: 0.88,
        answer: { type: "choice", choice: "expedite", probabilities: { expedite: 0.88, wait: 0.1, block: 0.02 }, confidence: 0.88 },
      }],
      composition_score: 0.88,
      policy_hash: "230a52c50000000000000000000000000000000000000000000000000008b42e",
      rationale: "Expedite with approval.",
      model: "jev-1.13.0",
      fired_gate_ids: ["public-exploit", "action"],
    },
    receipts: [{
      claim: "CVE-2026-0001 affects 3 devices",
      call: { method: "GET", url: "https://api.security.microsoft.com/api/vulnerabilities/CVE-2026-0001" },
      evidence: { exposedMachines: 3 },
      source: "https://learn.microsoft.com/defender-endpoint/api/get-vulnerability-by-id",
    }],
    steps: [{
      verb: "create_entra_group",
      params: {
        display_name: "Expedite ring",
        member_device_ids: ["device-1", "device-2", "device-3"],
        end_user_impact: { notice: "Users are warned", source: "https://learn.microsoft.com/intune/device-management/actions/restart" },
      },
      expected_effect: "Security group containing the 3 exposed devices exists",
      approval_required: false,
      approved_by: null,
      dry_run: status === "proposed" ? null : dryRun,
      execution: executed ? execution : null,
    }],
    status,
    approved_by: ["approved", "executed", "verified", "failed"].includes(status) ? "Ada Admin" : null,
    approval_basis: ["approved", "executed", "verified", "failed"].includes(status)
      ? { kind: "human", grant_id: null, grant_version: null, class_key: null, reason: null }
      : null,
    transitions: transitionsFor(status),
    verification: verified ? [{ description: "Ring membership matches the planned cohort", passed: status === "verified", pending: false, receipts: [] }] : [],
    ...overrides,
  };
}
