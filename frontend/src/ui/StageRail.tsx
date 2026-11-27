import type { PlanStatus, PlanTransition } from "../types";
import { formatTime } from "./format";

export const lifecycleStages = [
  "proposed",
  "dry_run",
  "approved",
  "executed",
  "verified",
] as const;

export type LifecycleStage = (typeof lifecycleStages)[number];

const stageLabels: Record<LifecycleStage, string> = {
  proposed: "Proposed",
  dry_run: "Dry run",
  approved: "Approved",
  executed: "Executed",
  verified: "Verified",
};

/** Shown under the stage the plan is waiting on. */
const currentHints: Record<LifecycleStage, string> = {
  proposed: "being assembled",
  dry_run: "rendering write payloads",
  approved: "waiting for a named human",
  executed: "ready to execute",
  verified: "waiting for verification",
};

/** Shown under stages that have not been reached yet. */
const pendingHints: Record<LifecycleStage, string> = {
  proposed: "not started",
  dry_run: "not started",
  approved: "not started",
  executed: "not started",
  verified: "re-reads tenant after execute",
};

function lastTransitionTo(
  transitions: PlanTransition[],
  status: PlanStatus,
): PlanTransition | undefined {
  for (let index = transitions.length - 1; index >= 0; index -= 1) {
    const transition = transitions[index];
    if (transition?.to_status === status) return transition;
  }
  return undefined;
}

function isStage(status: PlanStatus): status is LifecycleStage {
  return (lifecycleStages as readonly string[]).includes(status);
}

/**
 * Index of the last stage the plan reached. A terminal plan (rejected, failed)
 * is frozen at the stage it left, read from its transitions; without
 * transitions nothing is claimed.
 */
export function reachedStageIndex(status: PlanStatus, transitions: PlanTransition[] = []): number {
  if (isStage(status)) return lifecycleStages.indexOf(status);
  const exit = lastTransitionTo(transitions, status);
  if (!exit || !isStage(exit.from_status)) return -1;
  return lifecycleStages.indexOf(exit.from_status);
}

export interface StageRailProps {
  status: PlanStatus;
  transitions?: PlanTransition[];
  /** Plan creation time, shown under "Proposed" (creation is not a transition). */
  createdAt?: string;
  "aria-label"?: string;
}

/**
 * The five-stage lifecycle: done / current / pending, with actor and time under
 * each reached stage. Terminal states do not break the rail; the page header
 * carries the rejected or failed badge.
 */
export function StageRail({
  status,
  transitions = [],
  createdAt,
  "aria-label": ariaLabel = "Plan lifecycle",
}: StageRailProps) {
  const reached = reachedStageIndex(status, transitions);
  const terminal = !isStage(status);
  const currentIndex = terminal || reached >= lifecycleStages.length - 1 ? -1 : reached + 1;

  function meta(stage: LifecycleStage, index: number): string {
    if (index <= reached) {
      if (stage === "proposed") return createdAt ? `agent · ${formatTime(createdAt)}` : "agent";
      const entry = lastTransitionTo(transitions, stage);
      return entry ? `${entry.actor} · ${formatTime(entry.at)}` : "done";
    }
    if (index === currentIndex) return currentHints[stage];
    return terminal ? "not reached" : pendingHints[stage];
  }

  return (
    <ol className="rail" aria-label={ariaLabel}>
      {lifecycleStages.map((stage, index) => {
        const done = index <= reached;
        const current = index === currentIndex;
        return (
          <li
            key={stage}
            className={done ? "done" : current ? "current" : undefined}
            aria-current={current ? "step" : undefined}
          >
            <span className="dot" aria-hidden="true">
              {done ? "✓" : index + 1}
            </span>
            <span className="name">
              {stageLabels[stage]}
              <span className="sr-only">{done ? " (done)" : current ? " (current)" : ""}</span>
            </span>
            <span className="meta">{meta(stage, index)}</span>
          </li>
        );
      })}
    </ol>
  );
}
