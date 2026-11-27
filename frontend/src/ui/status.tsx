import type { FindingKind, PlanStatus } from "../types";
import { Badge, type BadgeVariant } from "./Badge";

/**
 * Status copy: every state is a sentence-case label on a badge, never colour
 * alone.
 */
export const planStatusPresentation: Record<PlanStatus, { variant: BadgeVariant; label: string }> =
  {
    proposed: { variant: "neutral", label: "Proposed" },
    dry_run: { variant: "warning", label: "Awaiting approval" },
    approved: { variant: "info", label: "Approved, not executed" },
    executed: { variant: "info", label: "Executed, verify pending" },
    verified: { variant: "success", label: "Verified" },
    failed: { variant: "error", label: "Verification failed" },
    rejected: { variant: "error", label: "Rejected" },
  };

export function PlanStatusBadge({ status }: { status: PlanStatus }) {
  const { variant, label } = planStatusPresentation[status];
  return <Badge variant={variant}>{label}</Badge>;
}

const decisionPresentation: Record<string, { variant: BadgeVariant; label: string }> = {
  expedite: { variant: "recommended", label: "Recommended: expedite" },
  wait: { variant: "neutral", label: "Recommended: wait" },
  block: { variant: "warning", label: "Blocked by policy" },
};

export function decisionBadgePresentation(decision: string): {
  variant: BadgeVariant;
  label: string;
} {
  return decisionPresentation[decision] ?? { variant: "neutral", label: `Decision: ${decision}` };
}

export function DecisionBadge({ decision }: { decision: string }) {
  const { variant, label } = decisionBadgePresentation(decision);
  return <Badge variant={variant}>{label}</Badge>;
}

export const findingPresentation: Record<FindingKind, { variant: BadgeVariant; label: string }> = {
  cause: { variant: "error", label: "Cause" },
  contributing: { variant: "warning", label: "Contributing" },
  exonerated: { variant: "success", label: "Ruled out" },
};

export function FindingBadge({ kind }: { kind: FindingKind }) {
  const { variant, label } = findingPresentation[kind];
  return <Badge variant={variant}>{label}</Badge>;
}
