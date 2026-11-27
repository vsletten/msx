import type { PlanArtifact, PlanSummary, StandingGrant } from "./types";

export type ScenarioView =
  | "diagnose"
  | "remediate"
  | "fix-packs"
  | "monitor"
  | "provision"
  | "fleet"
  | "leaver"
  | "watchdog"
  | "patch-intelligence";

export type NeedsYouView = "approvals" | "verification-failed" | "grants-expiring";
export type RecordView = "plans" | "schedules" | "grants" | "gates" | "outbox" | "catalog" | "connections" | "inventory";

export type PortalRoute =
  | { kind: "needs-you"; view: NeedsYouView; hash: string }
  | { kind: "scenario"; view: ScenarioView; hash: string }
  | { kind: "record"; view: RecordView; hash: string }
  /** `approvalLinkExpiresAt`: the plan was opened from an approval link that lapses then. */
  | { kind: "plan"; planId: string; hash: string; approvalLinkExpiresAt?: string };

export const DEFAULT_HASH = "#/needs-you/approvals";

const scenarioViews = new Set<ScenarioView>([
  "diagnose",
  "remediate",
  "fix-packs",
  "monitor",
  "provision",
  "fleet",
  "leaver",
  "watchdog",
  "patch-intelligence",
]);
const needsYouViews = new Set<NeedsYouView>([
  "approvals",
  "verification-failed",
  "grants-expiring",
]);
const recordViews = new Set<RecordView>(["plans", "schedules", "grants", "gates", "outbox", "catalog", "connections", "inventory"]);

export function parseHash(hash: string): { route: PortalRoute; recognized: boolean } {
  const needsMatch = /^#\/needs-you\/([^/]+)$/.exec(hash);
  if (needsMatch && needsYouViews.has(needsMatch[1] as NeedsYouView)) {
    return {
      route: { kind: "needs-you", view: needsMatch[1] as NeedsYouView, hash },
      recognized: true,
    };
  }

  const scenarioMatch = /^#\/scenarios\/([^/]+)$/.exec(hash);
  if (scenarioMatch && scenarioViews.has(scenarioMatch[1] as ScenarioView)) {
    return {
      route: { kind: "scenario", view: scenarioMatch[1] as ScenarioView, hash },
      recognized: true,
    };
  }

  const planMatch = /^#\/plans\/([^/]+)$/.exec(hash);
  const encodedPlanId = planMatch?.[1];
  if (encodedPlanId) {
    try {
      const planId = decodeURIComponent(encodedPlanId);
      return { route: { kind: "plan", planId, hash: `#/plans/${encodeURIComponent(planId)}` }, recognized: true };
    } catch {
      // Malformed percent escapes are unknown routes.
    }
  }

  // An approval link msx_request_approval relayed: the plan, and when the request lapses.
  const approvalMatch = /^#\/plans\/([^/]+)\/approval\/([^/]+)$/.exec(hash);
  if (approvalMatch?.[1] && approvalMatch[2]) {
    try {
      const planId = decodeURIComponent(approvalMatch[1]);
      const expiresAt = decodeURIComponent(approvalMatch[2]);
      if (!Number.isNaN(Date.parse(expiresAt)) && /(Z|[+-]\d{2}:\d{2})$/.test(expiresAt)) {
        return {
          route: {
            kind: "plan",
            planId,
            hash: `#/plans/${encodeURIComponent(planId)}/approval/${approvalMatch[2]}`,
            approvalLinkExpiresAt: expiresAt,
          },
          recognized: true,
        };
      }
    } catch {
      // Malformed percent escapes are unknown routes.
    }
  }

  const recordMatch = /^#\/([^/]+)$/.exec(hash);
  if (recordMatch && recordViews.has(recordMatch[1] as RecordView)) {
    return {
      route: { kind: "record", view: recordMatch[1] as RecordView, hash },
      recognized: true,
    };
  }

  return {
    route: { kind: "needs-you", view: "approvals", hash: DEFAULT_HASH },
    recognized: false,
  };
}

export function navigate(hash: string): void {
  if (typeof window === "undefined") return;
  if (window.location.hash === hash) {
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  } else {
    window.location.hash = hash;
  }
}

export function isAwaitingApproval(
  summary: PlanSummary,
  detail: PlanArtifact | undefined,
): boolean {
  if (summary.status === "dry_run") return true;
  if (summary.status !== "approved" || !detail) return false;
  return detail.steps.some((step) => step.approval_required && step.approved_by === null);
}

export function grantExpiresWithin(grant: StandingGrant, now: Date, days: number): boolean {
  if (!grant.expires_at) return false;
  const expiry = new Date(grant.expires_at).getTime();
  if (!Number.isFinite(expiry)) return false;
  const start = now.getTime();
  return expiry >= start && expiry <= start + days * 24 * 60 * 60 * 1000;
}
