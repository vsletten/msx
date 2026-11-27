import { TENANT_WIDE_GAP, actsInPlanTenant, mayApprove, mayChangeOperations, planTenantGap, useIdentity } from "../identity";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";

import { ApiError, portalApi } from "../api";
import { ReceiptCard } from "../components";
import type {
  ApprovalGrantInput,
  AutonomyLevel,
  GateDecision,
  JudgmentGateAnswer,
  PlanArtifact,
  PlanStep,
  PlannedWrite,
  RoleScopeTag,
} from "../types";
import {
  Badge,
  Button,
  Card,
  DecisionBadge,
  DesiredVsLive,
  Essentials,
  Field,
  MessageBar,
  PayloadDetails,
  PlanStatusBadge,
  RungGroup,
  RungOption,
  StageRail,
  SummaryList,
  TabPanel,
  Tabs,
  type EssentialItem,
  type SummaryItem,
} from "../ui";

const verbLabels: Record<string, string> = {
  create_entra_group: "Create the target device group",
  create_expedited_deployment: "Create the expedite profile",
  set_deployment_audience: "Point the profile at the device group",
  sync_device: "Sync the managed device",
  reboot_device: "Reboot the managed device",
  update_defender_signatures: "Update Defender signatures",
  publish_fix_pack: "Publish the reviewed fix pack",
  run_fix_pack: "Run the fix pack on the device",
  set_app_assignment: "Set the required app assignment",
};

const rejectableStatuses = new Set(["proposed", "dry_run", "approved"]);
// Shown when the plan's own `grantable` is false: the server refuses a grant for it.
const NOT_GRANTABLE = "Unavailable: msx requires a named approval for each plan like this one.";

type RecordTab = "plan" | "gates" | "receipts" | "history";
type BusyAction = "approve" | "approve-step" | "execute" | "verify" | "reject" | null;

function formatLocal(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? value : date.toLocaleString();
}

function formatShortHash(value: string | null): string {
  if (!value) return "not recorded";
  return value.length > 18 ? `${value.slice(0, 10)}…${value.slice(-6)}` : value;
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined || value === "") return "not recorded";
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (Array.isArray(value)) return value.map(formatValue).join(", ") || "none";
  return JSON.stringify(value);
}

function param(plan: PlanArtifact, key: string): unknown {
  for (const step of plan.steps) {
    if (key in step.params) return step.params[key];
  }
  return undefined;
}

function plannedWrites(plan: PlanArtifact): PlannedWrite[] {
  return plan.steps.flatMap((step) => step.dry_run?.planned_writes ?? []);
}

function artifactReceipts(plan: PlanArtifact) {
  return [
    ...plan.receipts,
    ...plan.steps.flatMap((step) => [
      ...(step.dry_run?.receipts ?? []),
      ...(step.execution?.receipts ?? []),
    ]),
    ...plan.verification.flatMap((check) => check.receipts),
  ];
}

function methodCounts(writes: PlannedWrite[]): { create: number; modify: number; remove: number } {
  return writes.reduce(
    (counts, write) => {
      const method = write.method.toUpperCase();
      if (method === "POST") counts.create += 1;
      else if (method === "DELETE") counts.remove += 1;
      else counts.modify += 1;
      return counts;
    },
    { create: 0, modify: 0, remove: 0 },
  );
}

function writeVersions(writes: PlannedWrite[]): string {
  const v1 = writes.filter((write) => write.url.includes("/v1.0/")).length;
  const beta = writes.filter((write) => write.url.includes("/beta/")).length;
  const other = writes.length - v1 - beta;
  return [
    v1 ? `${v1.toString()} v1.0` : "",
    beta ? `${beta.toString()} beta` : "",
    other ? `${other.toString()} other` : "",
  ].filter(Boolean).join(", ") || "no writes";
}

function compensatingActionForStep(step: PlanStep) {
  // Once execution exists, its receipt is authoritative. A dry-run undo is a
  // prediction and must not be presented as the undo actually recorded after
  // a write (or after an execution that produced no change).
  return step.execution
    ? step.execution.compensating_action
    : step.dry_run?.compensating_action ?? null;
}

function allWritesReversible(plan: PlanArtifact): boolean {
  const executedSteps = plan.steps.filter((step) => step.execution?.changed);
  if (executedSteps.length) {
    return executedSteps.every((step) => Boolean(step.execution?.compensating_action));
  }
  const plannedSteps = plan.steps.filter((step) => (step.dry_run?.planned_writes.length ?? 0) > 0);
  return plannedSteps.length > 0 && plannedSteps.every((step) => Boolean(step.dry_run?.compensating_action));
}

function titleFor(plan: PlanArtifact): string {
  if (plan.scenario_id === "vuln-remediation" && plan.decision === "expedite") {
    const release = formatValue(param(plan, "release_name") ?? param(plan, "quality_update_release"));
    const members = param(plan, "member_device_ids");
    const count = Array.isArray(members) ? members.length : null;
    const cve = plan.trigger.replace(/^CVE trigger:\s*/i, "");
    return `Expedite ${release} to ${count === null ? "the affected" : count.toString()} device${count === 1 ? "" : "s"} exposed to ${cve}`;
  }
  if (plan.scenario_id === "remediation-dispatch") {
    return `Dispatch ${plan.decision} to ${plan.subject_device_id ?? "the selected device"}`;
  }
  const decision = plan.decision.replaceAll("_", " ");
  return `${decision.charAt(0).toUpperCase()}${decision.slice(1)} · ${plan.trigger}`;
}

function subjectFor(plan: PlanArtifact): string {
  if (plan.subject_device_id) return plan.subject_device_id;
  const members = param(plan, "member_device_ids");
  if (Array.isArray(members)) return `${members.length.toString()} device${members.length === 1 ? "" : "s"}`;
  return plan.trigger;
}

/** A dry run's placeholder for an id created earlier in the plan reads as written, not escaped. */
function readablePath(path: string): string {
  try {
    return decodeURI(path);
  } catch {
    return path;
  }
}

function targetFor(plan: PlanArtifact): string {
  const release = param(plan, "quality_update_release");
  const releaseName = param(plan, "release_name");
  if (release && releaseName) return `${formatValue(releaseName)} (${formatValue(release)})`;
  if (release) return formatValue(release);
  const pack = param(plan, "pack_id");
  if (pack) return formatValue(pack);
  const ring = param(plan, "ring_id");
  if (ring) return formatValue(ring);
  return "Not recorded on artifact";
}

/** What the person at the device experiences, as the plan quotes Microsoft. Terms
 * no Graph call carries (an old artifact's deferral or deadline) are never shown. */
function impactForStep(step: PlanStep): { notice: string; source: string | null } | null {
  const impact = step.params.end_user_impact;
  if (!impact || typeof impact !== "object" || Array.isArray(impact)) return null;
  const values = impact as Record<string, unknown>;
  if (typeof values.notice !== "string" || !values.notice) return null;
  return { notice: values.notice, source: typeof values.source === "string" ? values.source : null };
}

function impactForPlan(plan: PlanArtifact): string {
  const impacts = plan.steps.flatMap((step) => impactForStep(step)?.notice ?? []);
  if (impacts.length) return impacts.join(" ");
  if (plan.steps.some((step) => step.verb === "create_expedited_deployment")) {
    const days = formatValue(param(plan, "days_until_forced_reboot"));
    return `Forced reboot deadline: ${days} day${days === "1" ? "" : "s"}. Notice and deferral details are not recorded on this artifact.`;
  }
  return "No end-user impact statement is recorded on this artifact.";
}

function notificationFor(plan: PlanArtifact): string {
  const channel = param(plan, "notification_channel") ?? param(plan, "notify") ?? param(plan, "notify_mode");
  return channel ? formatValue(channel).replaceAll("_", " ") : "Not recorded on artifact";
}

function approvalFor(plan: PlanArtifact): string {
  if (!plan.approved_by) return "Not approved";
  const as = plan.approved_as ? ` · as ${plan.approved_as.upn}` : "";
  const basis = plan.approval_basis;
  if (!basis) return `${plan.approved_by}${as} · basis not recorded`;
  if (basis.kind === "grant") {
    return `${plan.approved_by}${as} · grant ${basis.class_key ?? basis.grant_id ?? "recorded"}${basis.grant_version === null ? "" : ` v${basis.grant_version.toString()}`}`;
  }
  return `${plan.approved_by}${as} · named human${basis.reason ? ` · ${basis.reason}` : ""}`;
}

/** Confidence judged against the threshold the plan records, never a fixed one. */
function confidenceFor(plan: PlanArtifact): { label: string; detail: string | null } {
  if (plan.confidence === null) return { label: "not recorded", detail: null };
  const value = plan.confidence.toFixed(2);
  if (plan.confidence_threshold === null) return { label: "no recorded threshold", detail: value };
  const detail = `${value} against ${plan.confidence_threshold.toFixed(2)}`;
  return { label: plan.confidence >= plan.confidence_threshold ? "confident" : "not sure", detail };
}

/** What the dry run read from the tenant for this step: its read receipts' claims. */
function liveFor(step: PlanStep): string {
  const reads = (step.dry_run?.receipts ?? []).filter((receipt) => receipt.call.method.toUpperCase() === "GET");
  return reads.length ? reads.map((receipt) => receipt.claim).join(" · ") : "Nothing was read for this step; its live state isn't on this artifact.";
}

function essentialsFor(plan: PlanArtifact): EssentialItem[][] {
  const writes = plannedWrites(plan);
  const { label: confidence, detail: confidenceDetail } = confidenceFor(plan);
  return [
    [
      { term: "Decision", detail: <>{plan.decision.replaceAll("_", " ")} · {plan.judgment_source} · <b title={confidenceDetail ?? undefined}>{confidence}</b></> },
      { term: "Trigger", detail: plan.trigger },
      { term: "Subject", detail: subjectFor(plan) },
    ],
    [
      { term: "Target / cohort", detail: targetFor(plan) },
      { term: "Writes", detail: `${writes.length.toString()} planned (${writeVersions(writes)}) · ${allWritesReversible(plan) ? "all reversible" : writes.length ? "one or more lack undo" : "none"}` },
      { term: "Notify", detail: notificationFor(plan) },
    ],
    [
      { term: "Policy", detail: <>{plan.scenario_id} · version not recorded · <code title={plan.policy_hash ?? undefined}>{formatShortHash(plan.policy_hash)}</code></> },
      { term: "Approver / basis", detail: approvalFor(plan) },
      { term: "Correlation / run", detail: <code>{plan.run_id ?? "No canonical run id on artifact"}</code> },
      ...(plan.executed_as ? [{ term: "Executed as", detail: `${plan.executed_as.upn} · tenant ${plan.executed_as.tenant_id}` }] : []),
    ],
  ];
}

function StepCard({ step, index }: { step: PlanStep; index: number }) {
  const writes = step.dry_run?.planned_writes ?? [];
  const compensation = compensatingActionForStep(step);
  const impact = impactForStep(step);
  const items: SummaryItem[] = [
    { term: "Target", detail: formatValue(step.params.device_id ?? step.params.ring_id ?? step.params.display_name ?? step.params.pack_id ?? step.params.profile_id ?? "Typed target in exact write") },
    ...(impact ? [{
      term: "End-user impact",
      detail: <>{impact.notice}{impact.source ? <>{" "}<a href={impact.source} target="_blank" rel="noreferrer">Microsoft's description</a></> : null}</>,
    }] : []),
    { term: "Desired vs live", detail: <DesiredVsLive live={liveFor(step)} after={step.expected_effect} /> },
    {
      term: "Exact write",
      detail: writes.length ? (
        <div className="step-writes">
          {writes.map((write, writeIndex) => (
            <PayloadDetails
              key={`${write.method}-${write.url}-${writeIndex.toString()}`}
              method={write.method}
              path={readablePath(write.url.replace(/^https:\/\/graph\.microsoft\.com/, ""))}
              hint={step.execution ? "rendered by dry run · execution result recorded below" : "rendered by dry run · nothing sent"}
              payload={write.payload}
            />
          ))}
        </div>
      ) : <span className="empty-inline">No planned writes recorded for this step.</span>,
    },
    {
      term: "Undo",
      detail: compensation ? (
        <div className="step-writes">
          <span>{compensation.description}</span>
          {compensation.requests.map((request, requestIndex) => (
            <PayloadDetails
              key={`undo-${request.method}-${request.url}-${requestIndex.toString()}`}
              method={request.method}
              path={request.url.replace(/^https:\/\/graph\.microsoft\.com/, "")}
              hint="compensating action · not sent"
              payload={request.payload}
            />
          ))}
        </div>
      ) : "No compensating action recorded",
    },
  ];
  if (step.approval_required) {
    items.splice(1, 0, {
      term: "Disruptive consent",
      detail: step.approved_by ? `Approved separately by ${step.approved_by}${step.approved_as ? ` as ${step.approved_as.upn}` : ""}` : "Separate named approval required before execution",
    });
  }
  if (step.execution) {
    items.push({
      term: "Execution result",
      detail: <><Badge variant={step.execution.changed ? "info" : "neutral"}>{step.execution.changed ? "Changed" : "No-op"}</Badge>{" "}{step.execution.summary}</>,
    });
  }

  return (
    <article className="record-step">
      <header>
        <span className="step-number">{index + 1}</span>
        <div>
          <h3>{verbLabels[step.verb] ?? step.verb} <code>{step.verb}</code></h3>
          <p>{step.expected_effect}</p>
        </div>
        <Badge variant={step.execution ? (step.execution.changed ? "info" : "neutral") : "neutral"}>
          {step.execution ? (step.execution.changed ? "Changed" : "No-op") : "Planned"}
        </Badge>
      </header>
      <SummaryList items={items} />
    </article>
  );
}

function PlanPanel({ plan }: { plan: PlanArtifact }) {
  const writes = plannedWrites(plan);
  const counts = methodCounts(writes);
  const undo = plan.steps.filter((step) => step.dry_run?.compensating_action).length;
  const executedUndo = [...plan.steps].reverse().flatMap((step) =>
    step.execution?.changed && step.execution.compensating_action
      ? [step.execution.compensating_action.description]
      : [],
  );
  return (
    <>
      <div className="summary record-summary">
        <span><b>+{counts.create.toString()}</b> create</span>
        <span><b>~{counts.modify.toString()}</b> modify</span>
        <span><b>−{counts.remove.toString()}</b> delete</span>
        <span>Idempotent: a successful repeat is a no-op</span>
        <span>Undo: {undo.toString()} compensating action{undo === 1 ? "" : "s"} recorded</span>
      </div>
      <div className="panel record-panel">
        <section className="record-rationale" aria-labelledby="decision-rationale-title">
          <h3 id="decision-rationale-title">Decision rationale</h3>
          <p>{plan.rationale}</p>
          {Object.keys(plan.signals).length ? (
            <dl className="record-signals">
              {Object.entries(plan.signals).map(([signal, value]) => (
                <div key={signal}>
                  <dt>{signal.replaceAll("_", " ")}</dt>
                  <dd>{value.toFixed(2)}</dd>
                </div>
              ))}
            </dl>
          ) : <p className="record-empty">No numeric judgment signals recorded.</p>}
        </section>
        {plan.steps.length ? plan.steps.map((step, index) => (
          <StepCard key={`${step.verb}-${index.toString()}`} step={step} index={index} />
        )) : (
          <MessageBar variant="info" title="No writes proposed.">
            This assessment recorded a decision without entering the write lifecycle.
          </MessageBar>
        )}
        {plan.verification.length ? (
          <section className="record-results" aria-labelledby="verification-title">
            <h3 id="verification-title">Verification · live tenant re-read</h3>
            <ul className="checks">
              {plan.verification.map((check) => (
                <li key={check.description}>
                  <Badge variant={check.passed ? "success" : check.pending ? "warning" : "error"}>{check.passed ? "Pass" : check.pending ? "Waiting" : "Fail"}</Badge>
                  <span>{check.description}</span>
                </li>
              ))}
            </ul>
          </section>
        ) : <p className="record-empty">No verification checks recorded yet.</p>}
        {executedUndo.length ? (
          <section className="record-results" aria-labelledby="undo-title">
            <h3 id="undo-title">Undo plan · reverse order</h3>
            <ol className="record-undo">{executedUndo.map((description) => <li key={description}>{description}</li>)}</ol>
          </section>
        ) : null}
      </div>
    </>
  );
}

function answerText(answer: JudgmentGateAnswer): string {
  if (answer.type === "choice") return `${answer.choice} · confidence ${answer.confidence.toFixed(2)}`;
  if (answer.type === "noul") return `${answer.noul >= 0.5 ? "Yes" : "No"} · probability ${answer.noul.toFixed(2)}`;
  return `Score ${answer.score.toFixed(2)} · confidence ${answer.confidence.toFixed(2)}`;
}

function GatesPanel({ gates, scenarioId, policyHash }: { gates: GateDecision | null; scenarioId: string; policyHash: string | null }) {
  if (!gates) {
    return (
      <div className="panel record-panel">
        <MessageBar variant="info" title="Not evaluated (rules judgment).">
          This artifact has no structured gate results; no gate outcome is inferred.
        </MessageBar>
        <a href="#/gates">Open the gates workspace →</a>
      </div>
    );
  }
  return (
    <>
      <div className="summary record-summary">
        <span>Policy <b>{scenarioId}</b> · version not recorded · <code>{policyHash ?? gates.policy_hash}</code></span>
        <span>Outcome <b>{gates.outcome}</b></span>
        <span>Disposition <b>{gates.disposition.replaceAll("_", " ")}</b></span>
        {gates.threshold_disposition ? <span>Threshold disposition <b>{gates.threshold_disposition.replaceAll("_", " ")}</b></span> : null}
        <span>Composition score <b>{gates.composition_score === null ? "not recorded" : gates.composition_score.toFixed(2)}</b></span>
        <span>Fired gates <b>{gates.fired_gate_ids.join(", ") || "none"}</b></span>
        <a href="#/gates">Open gates workspace →</a>
      </div>
      <div className="panel record-panel">
        {gates.outcome === "block" ? (
          <MessageBar variant="warning" title="Blocked by retained gate policy.">
            {gates.rationale}
          </MessageBar>
        ) : null}
        <section aria-labelledby="hard-gates-title">
          <h3 id="hard-gates-title">Hard gates</h3>
          {gates.hard_gate_results.length ? gates.hard_gate_results.map((gate) => (
            <div className="record-gate" key={gate.gate_id}>
              <span className="gate-level">Hard · {gate.effect.replaceAll("_", " ")}</span>
              <div>
                <h4>{gate.message}</h4>
                <p>Predicate <code>{gate.field} {gate.op} {formatValue(gate.expected)}</code> · observed {formatValue(gate.actual)}</p>
              </div>
              <Badge variant={gate.matched ? "warning" : "success"}>{gate.matched ? "Fired" : "Passed"}</Badge>
            </div>
          )) : <p className="record-empty">No hard gate outcomes recorded.</p>}
        </section>
        <section aria-labelledby="judgment-gates-title">
          <h3 id="judgment-gates-title">Judgment gates</h3>
          {gates.judgment_results.length ? gates.judgment_results.map((gate) => {
            const fired = gates.fired_gate_ids.includes(gate.gate_id);
            return (
              <div className="record-gate" key={gate.gate_id}>
                <span className="gate-level">Judgment · {gate.primitive}</span>
                <div>
                  <h4>{gate.gate_id.replaceAll("_", " ")}</h4>
                  <p className="gate-question">Question text is not stored on this artifact.</p>
                  <p>{answerText(gate.answer)} · normalized score {gate.normalized_score.toFixed(2)}</p>
                </div>
                <Badge variant={fired ? "warning" : "info"}>{fired ? "Fired" : "Recorded"}</Badge>
              </div>
            );
          }) : <p className="record-empty">No judgment gate outcomes recorded.</p>}
        </section>
      </div>
    </>
  );
}

function ReceiptsPanel({ plan }: { plan: PlanArtifact }) {
  const receipts = artifactReceipts(plan);
  return (
    <>
      <div className="summary record-summary">
        <span>Every operational claim links its recorded call and documentation source.</span>
      </div>
      <div className="panel record-panel">
        {receipts.length ? receipts.map((receipt, index) => (
          <div className="record-receipt" key={`${receipt.call.method}-${receipt.call.url}-${index.toString()}`}>
            <ReceiptCard receipt={receipt} />
            <p className="record-receipt-time">
              Observed at · <span>Not recorded on artifact</span>
            </p>
          </div>
        )) : <p className="record-empty">No receipts recorded on this artifact.</p>}
      </div>
    </>
  );
}

function isHumanActor(actor: string): boolean {
  const normalized = actor.toLowerCase();
  return normalized !== "agent" && normalized !== "msx-agent" && !normalized.startsWith("policy:");
}

function HistoryPanel({ plan }: { plan: PlanArtifact }) {
  return (
    <div className="panel record-panel">
      <ol className="record-history" aria-label="Plan history">
        <li>
          <time dateTime={plan.created_at}>{formatLocal(plan.created_at)}</time>
          <span className="history-marker" aria-hidden="true" />
          <span><b>agent</b> proposed the plan · <span>revision {plan.revision.toString()}</span></span>
        </li>
        {plan.transitions.map((transition, index) => {
          const human = isHumanActor(transition.actor);
          return (
            <li className={human ? "human" : undefined} key={`${transition.at}-${index.toString()}`}>
              <time dateTime={transition.at}>{formatLocal(transition.at)}</time>
              <span className="history-marker" aria-hidden="true" />
              <span>
                <b>{transition.actor}</b>{" "}
                {human ? <Badge variant="info">Human</Badge> : <Badge variant="neutral">Agent / policy</Badge>}{" "}
                {transition.from_status.replaceAll("_", " ")} → {transition.to_status.replaceAll("_", " ")}
                {transition.note ? ` · ${transition.note}` : ""}
              </span>
            </li>
          );
        })}
      </ol>
      {plan.transitions.length === 0 ? <p className="record-empty">No lifecycle transitions recorded after creation.</p> : null}
    </div>
  );
}

function terminalMessage(plan: PlanArtifact): ReactNode {
  if (plan.status === "failed") {
    const failed = plan.verification.filter((check) => !check.passed && !check.pending);
    return <MessageBar variant="error" title="Verification failed.">{failed.length ? failed.map((check) => check.description).join(" · ") : "The artifact records a failed lifecycle outcome. Review verification and undo information before further action."}</MessageBar>;
  }
  if (plan.status === "rejected") {
    const transition = [...plan.transitions].reverse().find((item) => item.to_status === "rejected");
    return <MessageBar variant="error" title="Plan rejected.">{transition?.note ? `Reason recorded: ${transition.note}` : "No rejection reason is present in this artifact."}</MessageBar>;
  }
  return null;
}

interface DecisionPanelProps {
  plan: PlanArtifact;
  onPlanChange: (plan: PlanArtifact) => void;
  onPlansChanged: () => Promise<void>;
  onRefresh: () => Promise<void>;
  rejectOpen: boolean;
  onRejectOpenChange: (open: boolean) => void;
  approvalLinkExpiresAt?: string;
}

type ScopeTags =
  | { status: "idle" | "loading" }
  | { status: "ready"; tags: RoleScopeTag[] }
  | { status: "error"; message: string };

/** A whole number the person typed, or null; its bounds are the server's to judge. */
function wholeNumber(value: string): number | null {
  if (!value.trim()) return null;
  const parsed = Number(value);
  return Number.isInteger(parsed) ? parsed : null;
}

/** Every term of a standing grant is the grantor's choice: nothing is prefilled. */
interface GrantTerms {
  scopeTag: string;
  maxTargetsPerRun: string;
  maxTargetsPerDay: string;
  window: "any" | "between" | null;
  windowStart: string;
  windowEnd: string;
  expiresAt: string;
  notifyWindowMinutes: string;
}

const NO_TERMS: GrantTerms = {
  scopeTag: "",
  maxTargetsPerRun: "",
  maxTargetsPerDay: "",
  window: null,
  windowStart: "",
  windowEnd: "",
  expiresAt: "",
  notifyWindowMinutes: "",
};

function grantInput(terms: GrantTerms, autonomy: AutonomyLevel): ApprovalGrantInput | string {
  if (!terms.scopeTag) return "Choose the role scope tag the grant is limited to.";
  const perRun = wholeNumber(terms.maxTargetsPerRun);
  const perDay = wholeNumber(terms.maxTargetsPerDay);
  if (perRun === null || perDay === null) return "Enter the most targets per run and per tenant day.";
  if (terms.window === null) return "Choose when the grant may act: any time, or within a window.";
  if (terms.window === "between" && (!terms.windowStart || !terms.windowEnd)) return "Enter the window's start and end.";
  const expires = terms.expiresAt ? new Date(terms.expiresAt) : null;
  if (!expires || Number.isNaN(expires.valueOf())) return "Choose when the grant expires.";
  const minutes = wholeNumber(terms.notifyWindowMinutes);
  if (autonomy === "notify_window" && minutes === null) return "Enter the cancel window in minutes.";
  return {
    granted_scope: {
      scope_tag: terms.scopeTag,
      max_targets_per_run: perRun,
      max_targets_per_day: perDay,
      change_window: terms.window === "between" ? `${terms.windowStart}-${terms.windowEnd}` : null,
    },
    expires_at: expires.toISOString(),
    ...(autonomy === "notify_window" && minutes !== null ? { notify_window_minutes: minutes } : {}),
  };
}

function DecisionPanel({ plan, onPlanChange, onPlansChanged, onRefresh, rejectOpen, onRejectOpenChange, approvalLinkExpiresAt }: DecisionPanelProps) {
  const identity = useIdentity();
  const inTenant = actsInPlanTenant(identity, plan);
  const authorized = mayApprove(identity) && inTenant;
  const operations = mayChangeOperations(identity);
  const [autonomy, setAutonomy] = useState<AutonomyLevel>("approve_each");
  const [terms, setTerms] = useState<GrantTerms>(NO_TERMS);
  const [scopeTags, setScopeTags] = useState<ScopeTags>({ status: "idle" });
  const [rejectReason, setRejectReason] = useState("");
  const [rejectError, setRejectError] = useState<string | null>(null);
  const [busy, setBusy] = useState<BusyAction>(null);
  const [message, setMessage] = useState<{ variant: "success" | "error"; title: string; body: string } | null>(null);
  const rejectRef = useRef<HTMLInputElement>(null);
  const writeCount = plannedWrites(plan).length;
  const pendingDisruptive = plan.steps.findIndex((step) => step.approval_required && !step.approved_by);
  const hasWrites = writeCount > 0;
  const canGrant = plan.grantable;
  const showGrant = canGrant && autonomy !== "approve_each";
  const grant = showGrant ? grantInput(terms, autonomy) : undefined;
  const grantProblem = typeof grant === "string" ? grant : null;
  // Judged when the record opened; the server refuses a lapsed link whenever it lapses.
  const [openedAt] = useState(Date.now);
  const linkExpired = approvalLinkExpiresAt !== undefined && Date.parse(approvalLinkExpiresAt) <= openedAt;
  const linkExpiredReason = linkExpired ? "This approval link expired; open the plan from Plans to decide." : undefined;
  const waiting = plan.status === "executed" ? plan.verification.filter((check) => check.pending) : [];

  function setTerm<K extends keyof GrantTerms>(key: K, value: GrantTerms[K]) {
    setTerms((current) => ({ ...current, [key]: value }));
  }

  useEffect(() => {
    if (rejectOpen) rejectRef.current?.focus();
  }, [rejectOpen]);

  function selectRung(value: string) {
    setAutonomy(value as AutonomyLevel);
    // A grant is scoped to one of the tenant's own scope tags: read them once, when needed.
    if (value === "approve_each" || scopeTags.status !== "idle") return;
    setScopeTags({ status: "loading" });
    portalApi.roleScopeTags()
      .then((tags) => setScopeTags({ status: "ready", tags }))
      .catch((cause: unknown) => setScopeTags({ status: "error", message: cause instanceof Error ? cause.message : "The tenant's role scope tags could not be read." }));
  }

  function errorMessage(cause: unknown): { title: string; body: string } {
    if (cause instanceof ApiError && cause.status === 409) {
      return { title: "This action was refused.", body: `${cause.message} Refresh the record before retrying.` };
    }
    return { title: "Plan request failed.", body: cause instanceof Error ? cause.message : "The plan request did not complete. Refresh and retry." };
  }

  async function run(action: Exclude<BusyAction, null>) {
    if (busy) return;
    if (action === "reject" && !rejectReason.trim()) {
      setRejectError("A reason is required to reject this plan.");
      rejectRef.current?.focus();
      return;
    }
    setBusy(action);
    setMessage(null);
    setRejectError(null);
    try {
      let updated: PlanArtifact;
      if (action === "approve") {
        if (typeof grant === "string") return;
        updated = await portalApi.approvePlan(plan.plan_id, plan.grantable ? autonomy : "approve_each", grant, approvalLinkExpiresAt);
      } else if (action === "approve-step") {
        if (pendingDisruptive < 0) return;
        updated = await portalApi.approvePlanStep(plan.plan_id, pendingDisruptive, approvalLinkExpiresAt);
      } else if (action === "execute") updated = await portalApi.executePlan(plan.plan_id);
      else if (action === "verify") updated = await portalApi.verifyPlan(plan.plan_id);
      else updated = await portalApi.rejectPlan(plan.plan_id, rejectReason.trim());
      onPlanChange(updated);
      onRejectOpenChange(false);
      setMessage({ variant: "success", title: "Record updated.", body: `Plan is now ${updated.status.replaceAll("_", " ")}. The persisted artifact and navigation counts are refreshing.` });
      await onPlansChanged();
    } catch (cause) {
      const error = errorMessage(cause);
      setMessage({ variant: "error", ...error });
    } finally {
      setBusy(null);
    }
  }

  let primary: ReactNode = null;
  if (plan.status === "dry_run" && hasWrites) {
    primary = <Button variant="primary" size="lg" busy={busy === "approve"} disabled={!authorized || busy !== null || grantProblem !== null || linkExpired} reason={linkExpiredReason ?? grantProblem ?? undefined} onClick={() => void run("approve")}>Approve and record consent · {writeCount.toString()} write{writeCount === 1 ? "" : "s"}</Button>;
  } else if (plan.status === "approved") {
    primary = <Button variant="primary" size="lg" busy={busy === "execute"} disabled={!authorized || busy !== null || pendingDisruptive >= 0} reason={pendingDisruptive >= 0 ? "Approve the disruptive step separately before execution." : undefined} onClick={() => void run("execute")}>Execute {writeCount.toString()} approved write{writeCount === 1 ? "" : "s"}</Button>;
  } else if (plan.status === "executed") {
    primary = <Button variant="primary" size="lg" busy={busy === "verify"} disabled={!authorized || busy !== null} onClick={() => void run("verify")}>Verify against tenant</Button>;
  }

  return (
    <Card as="aside" className="record-decision" title={plan.status === "dry_run" && hasWrites ? "Decision · awaiting a named human" : `Decision · ${plan.status.replaceAll("_", " ")}`} aria-label="Decision">
      <div className="panel decision-content">
        <div className="impact"><b>What users will feel</b>{impactForPlan(plan)}</div>
        {plan.status === "dry_run" && hasWrites ? (
          <>
            <p>Consent will be recorded as {identity?.email ?? "the signed-in approver"}.</p>
            <RungGroup legend="Trust rung for this plan">
              <RungOption name="plan-rung" value="approve_each" title="Approve each" reason={plan.requires_approve_each ? "Required by this scenario's policy." : "Approve this plan only; no standing grant is created."} checked={autonomy === "approve_each"} disabled={!authorized || busy !== null} onSelect={selectRung} />
              <RungOption name="plan-rung" value="approve_class" title="Approve class" reason={!canGrant ? NOT_GRANTABLE : !operations ? TENANT_WIDE_GAP : "Create a bounded approval class using the caps below."} checked={autonomy === "approve_class"} available={canGrant && operations} disabled={!authorized || busy !== null} onSelect={selectRung} />
              <RungOption name="plan-rung" value="notify_window" title="Notify window" reason={!canGrant ? NOT_GRANTABLE : !operations ? TENANT_WIDE_GAP : "Create a bounded grant with a cancellation window."} checked={autonomy === "notify_window"} available={canGrant && operations} disabled={!authorized || busy !== null} onSelect={selectRung} />
            </RungGroup>
            {showGrant ? (
              <fieldset className="bounded-grant">
                <legend>Bounded standing grant</legend>
                <Field label="Role scope tag" hint={scopeTags.status === "error" ? undefined : "From the tenant's Intune role scope tags."} error={scopeTags.status === "error" ? `The tenant's role scope tags couldn't be read: ${scopeTags.message}` : undefined}>
                  <select id="grant-scope" value={terms.scopeTag} disabled={scopeTags.status !== "ready"} onChange={(event) => setTerm("scopeTag", event.target.value)}>
                    <option value="">{scopeTags.status === "ready" ? "Choose a scope tag" : scopeTags.status === "error" ? "Unavailable" : "Reading the tenant's scope tags…"}</option>
                    {scopeTags.status === "ready" ? scopeTags.tags.map((tag) => (
                      <option key={tag.id} value={tag.id}>{tag.display_name}{tag.is_built_in ? " (built-in)" : ""}</option>
                    )) : null}
                  </select>
                </Field>
                <Field label="Max targets / run"><input id="grant-run" type="number" step={1} value={terms.maxTargetsPerRun} onChange={(event) => setTerm("maxTargetsPerRun", event.target.value)} /></Field>
                <Field label="Max targets / tenant day"><input id="grant-day" type="number" step={1} value={terms.maxTargetsPerDay} onChange={(event) => setTerm("maxTargetsPerDay", event.target.value)} /></Field>
                <div className="field grant-window" role="radiogroup" aria-label="When the grant may act">
                  <span className="field-label">When the grant may act (tenant-local time)</span>
                  <label><input type="radio" name="grant-window" checked={terms.window === "any"} onChange={() => setTerm("window", "any")} /> Any time</label>
                  <label><input type="radio" name="grant-window" checked={terms.window === "between"} onChange={() => setTerm("window", "between")} /> Only between</label>
                  {terms.window === "between" ? (
                    <span className="grant-window-times">
                      <input aria-label="Window start" type="time" value={terms.windowStart} onChange={(event) => setTerm("windowStart", event.target.value)} />
                      <span>and</span>
                      <input aria-label="Window end" type="time" value={terms.windowEnd} onChange={(event) => setTerm("windowEnd", event.target.value)} />
                    </span>
                  ) : null}
                </div>
                <Field label="Expires"><input id="grant-expiry" type="datetime-local" value={terms.expiresAt} onChange={(event) => setTerm("expiresAt", event.target.value)} /></Field>
                {autonomy === "notify_window" ? <Field label="Cancel window minutes"><input id="grant-notify" type="number" step={1} value={terms.notifyWindowMinutes} onChange={(event) => setTerm("notifyWindowMinutes", event.target.value)} /></Field> : null}
              </fieldset>
            ) : null}
          </>
        ) : null}
        {["dry_run", "approved"].includes(plan.status) && pendingDisruptive >= 0 ? (
          <Button variant="outline" size="lg" busy={busy === "approve-step"} disabled={!authorized || busy !== null || linkExpired} reason={linkExpiredReason} onClick={() => void run("approve-step")}>
            Approve disruptive step · {verbLabels[plan.steps[pendingDisruptive]?.verb ?? ""] ?? plan.steps[pendingDisruptive]?.verb}
          </Button>
        ) : null}
        {authorized ? primary : !inTenant ? <MessageBar variant="info" title="Another tenant's plan.">{planTenantGap(plan)}</MessageBar> : <MessageBar variant="info" title="Approver role required.">An approver must record consent, execute, verify, or reject this plan.</MessageBar>}
        {!hasWrites && plan.status === "dry_run" ? (
          <MessageBar variant="info" title="No writes proposed.">Nothing enters approval or execution for this rules outcome.</MessageBar>
        ) : null}
        {plan.status === "proposed" ? (
          <MessageBar variant="info" title="Dry run not recorded.">The current API exposes no operator action until exact write payloads have been rendered.</MessageBar>
        ) : null}
        {linkExpired && approvalLinkExpiresAt && (plan.status === "dry_run" || pendingDisruptive >= 0) ? (
          <MessageBar variant="warning" title="This approval link expired.">
            It lapsed at {formatLocal(approvalLinkExpiresAt)}, so it can't approve this plan. <a href={`#/plans/${encodeURIComponent(plan.plan_id)}`}>Open the plan</a> to decide afresh, or ask for a new link.
          </MessageBar>
        ) : null}
        {waiting.length ? (
          <MessageBar variant="info" title="Not verified yet.">
            {waiting.map((check) => check.description).join(" · ")}
          </MessageBar>
        ) : null}
        {plan.status === "verified" ? <MessageBar variant="success" title="Verified.">{plan.verification.filter((check) => check.passed).length.toString()} of {plan.verification.length.toString()} checks passed. Undo information remains on this record.</MessageBar> : null}
        {terminalMessage(plan)}
        {message ? <MessageBar variant={message.variant} title={message.title} action={message.variant === "error" ? <Button variant="outline" onClick={() => void onRefresh()}>Refresh record</Button> : undefined}>{message.body}</MessageBar> : null}
        {rejectOpen && rejectableStatuses.has(plan.status) ? (
          <div className={`reject-form${rejectError ? " invalid" : ""}`} role="group" aria-label="Reject plan">
            <Field label="Rejection reason" error={rejectError ?? undefined}>
              <input ref={rejectRef} id="reject-reason" value={rejectReason} onChange={(event) => { setRejectReason(event.target.value); setRejectError(null); }} placeholder="Why this plan should not run" />
            </Field>
            <div className="reject-actions">
              <Button variant="secondary" disabled={!authorized || busy !== null} onClick={() => { onRejectOpenChange(false); setRejectError(null); }}>Cancel</Button>
              <Button variant="danger" busy={busy === "reject"} disabled={!authorized || busy !== null} onClick={() => void run("reject")}>Record rejection</Button>
            </div>
          </div>
        ) : null}
        <p className="consent">Approval records the operator, selected rung, and policy basis on the artifact. Execution remains impossible until that consent and every required disruptive-step approval are recorded.</p>
      </div>
    </Card>
  );
}

export interface PlanRecordViewProps {
  plan: PlanArtifact;
  onPlanChange: (plan: PlanArtifact) => void;
  onPlansChanged: () => Promise<void>;
  onRefresh: () => Promise<void>;
  refreshing?: boolean;
  refreshError?: string | null;
  /** Scenario names from the catalog (/api/catalog); a scenario it doesn't name shows its id. */
  scenarioNames?: Record<string, string>;
  /** Set when the plan was opened from an approval link: when that link lapses. */
  approvalLinkExpiresAt?: string;
}

export function PlanRecordView({ plan, onPlanChange, onPlansChanged, onRefresh, refreshing = false, refreshError = null, scenarioNames = {}, approvalLinkExpiresAt }: PlanRecordViewProps) {
  const [tab, setTab] = useState<RecordTab>("plan");
  const identity = useIdentity();
  const canReject = mayApprove(identity) && actsInPlanTenant(identity, plan);
  const [rejectOpen, setRejectOpen] = useState(false);
  const [commandMessage, setCommandMessage] = useState<{ variant: "success" | "error"; title: string; body: string } | null>(null);
  const idBase = useId().replaceAll(":", "");
  const gates = plan.gate_results;
  const fired = gates?.fired_gate_ids.length ?? 0;
  const tabs = [
    { id: "plan", label: "Plan", count: `${plan.steps.length.toString()} step${plan.steps.length === 1 ? "" : "s"}` },
    { id: "gates", label: "Gates", count: gates ? `${fired.toString()} fired` : "not evaluated" },
    { id: "receipts", label: "Receipts", count: artifactReceipts(plan).length },
    { id: "history", label: "History", count: plan.transitions.length + 1 },
  ];

  async function copyLink() {
    try {
      const clipboard = Reflect.get(navigator, "clipboard") as Clipboard | undefined;
      if (!clipboard) throw new Error("Clipboard access is unavailable in this browser.");
      await clipboard.writeText(window.location.href);
      setCommandMessage({ variant: "success", title: "Link copied.", body: "The deep link is ready to share." });
    } catch (cause) {
      setCommandMessage({ variant: "error", title: "Could not copy the link.", body: cause instanceof Error ? cause.message : "Copy the address from the browser instead." });
    }
  }

  function exportRecord() {
    try {
      const blob = new Blob([JSON.stringify(plan, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${plan.plan_id}.json`;
      try {
        anchor.click();
      } finally {
        URL.revokeObjectURL(url);
      }
      setCommandMessage({ variant: "success", title: "Record exported.", body: `${anchor.download} was prepared from the artifact currently shown.` });
    } catch (cause) {
      setCommandMessage({ variant: "error", title: "Could not export the record.", body: cause instanceof Error ? cause.message : "Retry after refreshing the artifact." });
    }
  }

  return (
    <section className="plan-record" aria-labelledby="plan-record-title">
      <div className="record-head">
        <div className="record-title">
          <p className="record-eyebrow">{scenarioNames[plan.scenario_id] ?? plan.scenario_id} · <code>{plan.plan_id}</code> · revision {plan.revision.toString()}</p>
          <h1 id="plan-record-title">{titleFor(plan)}</h1>
          <div className="record-subline">
            <span className="agent-badge">⬢ agent</span>
            <span>proposed {plan.provenance === "interactive" ? "on behalf of an operator" : `from ${plan.provenance}`} · {formatLocal(plan.created_at)}</span>
            <PlanStatusBadge status={plan.status} />
            <DecisionBadge decision={plan.decision} />
          </div>
        </div>
        <div className="record-commands">
          <Button variant="outline" onClick={() => void copyLink()}>Copy link</Button>
          <Button variant="outline" onClick={exportRecord}>Export record</Button>
          {canReject && rejectableStatuses.has(plan.status) ? <Button variant="danger" onClick={() => setRejectOpen(true)}>Reject…</Button> : null}
          <Button variant="ghost" busy={refreshing} onClick={() => void onRefresh()}>Refresh</Button>
        </div>
      </div>
      {refreshing ? <MessageBar variant="info" title="Refreshing record.">The current revision remains visible until the API responds.</MessageBar> : null}
      {refreshError ? <MessageBar variant="warning" title="Refresh failed; showing the last loaded revision." action={<Button variant="outline" onClick={() => void onRefresh()}>Retry</Button>}>{refreshError}</MessageBar> : null}
      {commandMessage ? <MessageBar variant={commandMessage.variant} title={commandMessage.title}>{commandMessage.body}</MessageBar> : null}
      {terminalMessage(plan)}
      <Essentials groups={essentialsFor(plan)} />
      <StageRail status={plan.status} transitions={plan.transitions} createdAt={plan.created_at} />
      <div className="record-columns">
        <Card aria-label="Plan detail" className="record-detail">
          <Tabs tabs={tabs} selected={tab} onSelect={(next) => setTab(next as RecordTab)} idBase={idBase} aria-label="Plan record sections" />
          <TabPanel idBase={idBase} id="plan" selected={tab}><PlanPanel plan={plan} /></TabPanel>
          <TabPanel idBase={idBase} id="gates" selected={tab}><GatesPanel gates={gates} scenarioId={plan.scenario_id} policyHash={plan.policy_hash} /></TabPanel>
          <TabPanel idBase={idBase} id="receipts" selected={tab}><ReceiptsPanel plan={plan} /></TabPanel>
          <TabPanel idBase={idBase} id="history" selected={tab}><HistoryPanel plan={plan} /></TabPanel>
        </Card>
        <DecisionPanel plan={plan} onPlanChange={onPlanChange} onPlansChanged={onPlansChanged} onRefresh={onRefresh} rejectOpen={rejectOpen} onRejectOpenChange={setRejectOpen} approvalLinkExpiresAt={approvalLinkExpiresAt} />
      </div>
    </section>
  );
}

export interface PlanRecordPageProps {
  planId: string;
  initialPlan: PlanArtifact | null;
  onPlanChange: (plan: PlanArtifact) => void;
  onPlansChanged: () => Promise<void>;
  scenarioNames?: Record<string, string>;
  approvalLinkExpiresAt?: string;
}

export function PlanRecordPage({ planId, initialPlan, onPlanChange, onPlansChanged, scenarioNames, approvalLinkExpiresAt }: PlanRecordPageProps) {
  const [plan, setPlan] = useState<PlanArtifact | null>(initialPlan?.plan_id === planId ? initialPlan : null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ status: number | null; message: string } | null>(null);
  const requestRef = useRef(0);

  async function load() {
    const request = requestRef.current + 1;
    requestRef.current = request;
    setLoading(true);
    setError(null);
    try {
      const loaded = await portalApi.getPlan(planId) as PlanArtifact | null;
      if (requestRef.current !== request) return;
      setPlan(loaded);
      if (loaded) onPlanChange(loaded);
    } catch (cause) {
      if (requestRef.current !== request) return;
      setError({ status: cause instanceof ApiError ? cause.status : null, message: cause instanceof Error ? cause.message : "Plan record load failed" });
    } finally {
      if (requestRef.current === request) setLoading(false);
    }
  }

  useEffect(() => {
    const request = requestRef.current + 1;
    requestRef.current = request;
    void (portalApi.getPlan(planId) as Promise<PlanArtifact | null>)
      .then((loaded) => {
        if (requestRef.current !== request) return;
        setPlan(loaded);
        if (loaded) onPlanChange(loaded);
      })
      .catch((cause: unknown) => {
        if (requestRef.current !== request) return;
        setError({ status: cause instanceof ApiError ? cause.status : null, message: cause instanceof Error ? cause.message : "Plan record load failed" });
      })
      .finally(() => {
        if (requestRef.current === request) setLoading(false);
      });
    return () => {
      requestRef.current += 1;
    };
    // The route identity is the fetch identity; callbacks are intentionally not dependencies.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [planId]);

  if (!plan && loading) return <div className="record-state" aria-busy="true"><span className="spinner" aria-hidden="true" /><strong>Loading plan record…</strong><span>Reading the persisted artifact and lifecycle receipts.</span></div>;
  if (!plan && error?.status === 404) return <div className="record-state" role="status"><strong>Plan not found</strong><span>No persisted artifact matches <code>{planId}</code>. Check the link or return to Plans.</span><a className="btn outline" href="#/plans">Open plans</a></div>;
  if (!plan && error) return <div className="record-state" role="alert"><strong>Plan record unavailable</strong><span>{error.message}</span><Button variant="outline" onClick={() => void load()}>Retry</Button></div>;
  if (!plan) return <div className="record-state"><strong>Plan record empty</strong><span>The API returned no artifact.</span></div>;

  return <PlanRecordView plan={plan} onPlanChange={(updated) => { setPlan(updated); onPlanChange(updated); }} onPlansChanged={onPlansChanged} onRefresh={load} refreshing={loading} refreshError={error?.message ?? null} scenarioNames={scenarioNames} approvalLinkExpiresAt={approvalLinkExpiresAt} />;
}
