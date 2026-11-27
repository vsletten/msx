import type { Identity } from "./identity";
import type {
  AutonomyLevel,
  ApprovalGrantInput,
  AutopilotEventSummary,
  CatalogScenario,
  ChangeBrief,
  ExposureTargetKind,
  FleetBaselineStatus,
  FleetSnapshotSaved,
  GateCompileBackend,
  GateDraftBundle,
  CveList,
  Job,
  GateScenario,
  GatesPolicy,
  GatesReplay,
  GateSignResult,
  GateThresholds,
  Diagnosis,
  ExpediteOptions,
  FixPackParameterValues,
  Health,
  InventoryChanges,
  InventoryDatasetName,
  InventoryRows,
  InventoryStatus,
  JudgmentBackend,
  PatchExposureOptions,
  PatchExposureRun,
  LeaverPickerItem,
  LeaverReport,
  LeaverRun,
  M365Connections,
  NotificationConfig,
  NotificationSettings,
  NotifyMode,
  OutboxEntry,
  PlanArtifact,
  PlanSummary,
  PostureBrief,
  Ran,
  Recorded,
  RecordedGrant,
  RemediationDispatchTargets,
  RemediationPreconditions,
  RemediationDispatchOptions,
  RoleScopeTag,
  Schedule,
  ScheduleRun,
  SigninHistoryStatus,
  UserSearch,
  WatchdogBrief,
  WatchdogWindow,
} from "./types";
import { DEFAULT_NOTIFY_MODE } from "./types";

type Method = "GET" | "POST" | "PUT" | "DELETE";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function detailFrom(value: unknown): string | null {
  if (typeof value !== "object" || value === null || !("detail" in value)) return null;
  if (typeof value.detail === "string") return value.detail;
  // A request the server's own models refused: say which field and why, in its words.
  if (!Array.isArray(value.detail)) return null;
  const problems = value.detail.flatMap((item: unknown) => {
    if (typeof item !== "object" || item === null || !("msg" in item) || typeof item.msg !== "string") return [];
    const loc = "loc" in item && Array.isArray(item.loc) ? item.loc.filter((part) => part !== "body").join(".") : "";
    return [loc ? `${loc}: ${item.msg}` : item.msg];
  });
  return problems.length ? problems.join("; ") : null;
}

async function request<T>(method: Method, path: string, body?: unknown): Promise<T> {
  if (method !== "GET" && body === undefined) body = {};
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("msx didn't answer. Check your network connection, then retry.", null);
  }

  const data: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw new ApiError(
      detailFrom(data) ?? `${response.status.toString()} ${response.statusText}`,
      response.status,
    );
  }
  return data as T;
}

/** The Inventory API's path for ``what`` and ``query``; ``.csv`` for its file (INV-16). */
export function inventoryPath(what: InventoryDatasetName | "changes", query: URLSearchParams, file = false): string {
  const asked = query.toString();
  return `/api/inventory/${what}${file ? ".csv" : ""}${asked ? `?${asked}` : ""}`;
}

export const portalApi = {
  health: () => request<Health>("GET", "/api/status"),
  me: () => request<Identity>("GET", "/api/me"),
  m365Connections: () => request<M365Connections>("GET", "/api/m365/connections"),
  /** The tenant's users whose name, UPN or email starts with ``text``: one page. */
  searchUsers: (text: string) =>
    request<UserSearch>("GET", `/api/scenarios/users?q=${encodeURIComponent(text)}`),
  startCveList: () => request<Job<CveList>>("POST", "/api/scenarios/cves/jobs"),
  cveListJob: (jobId: string) =>
    request<Job<CveList>>("GET", `/api/scenarios/cves/jobs/${encodeURIComponent(jobId)}`),
  /** The tenant's last CVE list read, whoever started it; null before the first. */
  cveListLatest: () => request<Job<CveList> | null>("GET", "/api/scenarios/cves/latest"),
  diagnose: (upn: string) => request<Diagnosis>("POST", "/api/diagnose", { upn }),
  latestDiagnosis: () => request<Diagnosis | null>("GET", "/api/diagnose/latest"),
  leaverUsers: () => request<LeaverPickerItem[]>("GET", "/api/leaver-assurance/users"),
  leaverReport: (upn: string) =>
    request<LeaverReport>("GET", `/api/leaver-assurance/${encodeURIComponent(upn)}`),
  leaverRun: (upn: string, notify: NotifyMode) =>
    request<LeaverRun & Partial<Ran>>("POST", "/api/leaver-assurance/runs", { upn, notify }),
  /** The last leaver assurance run, whoever ran it; null before the first. */
  leaverLatest: () => request<(LeaverRun & Partial<Ran>) | null>("GET", "/api/leaver-assurance/runs/latest"),
  vulnRemediationOptions: (cveId: string) =>
    request<ExpediteOptions>("GET", `/api/vuln-remediation/options?cve_id=${encodeURIComponent(cveId)}`),
  createPlan: (cveId: string, release: string, judgment: JudgmentBackend, rebootDays: number) =>
    request<PlanArtifact>("POST", "/api/plans", {
      cve_id: cveId,
      release,
      days_until_forced_reboot: rebootDays,
      judgment,
    }),
  createComplianceRescuePlan: (upn: string) =>
    request<PlanArtifact>("POST", "/api/compliance-rescue/plans", { upn }),
  /** Every recorded standing grant, expired ones marked inactive. */
  grants: () => request<RecordedGrant[]>("GET", "/api/grants"),
  remediationDispatchOptions: () =>
    request<RemediationDispatchOptions>("GET", "/api/remediation-dispatch/options"),
  /** packId: the operator's pack, used as named. Null: Jev maps the symptom (typesafe). */
  createRemediationDispatchPlan: (
    symptom: string,
    deviceId: string,
    preconditions: RemediationPreconditions,
    judgment: Extract<JudgmentBackend, "rules" | "typesafe">,
    targets: RemediationDispatchTargets = {},
    packId: string | null = null,
    packParameters: FixPackParameterValues = {},
  ) =>
    request<PlanArtifact>("POST", "/api/remediation-dispatch/plans", {
      symptom,
      device_id: deviceId,
      preconditions,
      judgment,
      ...(packId ? { pack_id: packId } : {}),
      ...(Object.keys(packParameters).length ? { pack_parameters: packParameters } : {}),
      ...targets,
    }),
  listPlans: (scheduleId?: string) => request<PlanSummary[]>(
    "GET",
    scheduleId
      ? `/api/plans?schedule_id=${encodeURIComponent(scheduleId)}`
      : "/api/plans",
  ),
  getPlan: (planId: string) => request<PlanArtifact>("GET", `/api/plans/${planId}`),
  /** `approvalLinkExpiresAt`: when the approval link the person came through lapses. */
  approvePlan: (
    planId: string,
    autonomy: AutonomyLevel,
    grant?: ApprovalGrantInput,
    approvalLinkExpiresAt?: string,
  ) => request<PlanArtifact>("POST", `/api/plans/${planId}/approve`, {
    autonomy,
    ...grant,
    ...(approvalLinkExpiresAt ? { approval_link_expires_at: approvalLinkExpiresAt } : {}),
  }),
  approvePlanStep: (planId: string, stepIndex: number, approvalLinkExpiresAt?: string) =>
    request<PlanArtifact>("POST", `/api/plans/${planId}/steps/${stepIndex.toString()}/approve`, {
        autonomy: "approve_each",
        ...(approvalLinkExpiresAt ? { approval_link_expires_at: approvalLinkExpiresAt } : {}),
    }),
  roleScopeTags: () => request<RoleScopeTag[]>("GET", "/api/role-scope-tags"),
  rejectPlan: (planId: string, reason: string) =>
    request<PlanArtifact>("POST", `/api/plans/${planId}/reject`, { reason }),
  executePlan: (planId: string) =>
    request<PlanArtifact>("POST", `/api/plans/${planId}/execute`),
  verifyPlan: (planId: string) =>
    request<PlanArtifact>("POST", `/api/plans/${planId}/verify`),
  notificationConfig: () =>
    request<NotificationConfig>("GET", "/api/notifications/config"),
  saveNotificationConfig: (change: NotificationSettings) =>
    request<NotificationConfig>("PUT", "/api/notifications/config", change),
  outbox: () => request<OutboxEntry[]>("GET", "/api/notifications/outbox"),
  gateScenarios: () => request<{ scenarios: GateScenario[] }>("GET", "/api/gates"),
  gatesPolicy: (scenario: string) =>
    request<GatesPolicy>("GET", `/api/gates/${encodeURIComponent(scenario)}`),
  replayGates: (scenario: string) =>
    request<Job<GatesReplay>>("POST", `/api/gates/${encodeURIComponent(scenario)}/replay`),
  compileGates: (scenario: string, prose: string, backend: GateCompileBackend) =>
    request<Job<GateDraftBundle>>("POST", `/api/gates/${encodeURIComponent(scenario)}/compile`, {
      prose,
      backend,
    }),
  gateJob: <T>(jobId: string) =>
    request<Job<T>>("GET", `/api/gates/jobs/${encodeURIComponent(jobId)}`),
  signGates: (draftPath: string, thresholds: GateThresholds | null) =>
    request<GateSignResult>("POST", "/api/gates/sign", { draft_id: draftPath, thresholds }),
  discardGates: (draftPath: string) =>
    request<{ discarded: string }>("POST", "/api/gates/discard", { draft_id: draftPath }),
  patchExposureOptions: () => request<PatchExposureOptions>("GET", "/api/patch-exposure/options"),
  patchExposureRun: (
    target: string,
    kind: ExposureTargetKind,
    notify: NotifyMode = DEFAULT_NOTIFY_MODE,
  ) => request<PatchExposureRun>("POST", "/api/patch-exposure/runs", {
    target,
    kind,
    notify,
  }),
  patchExposureHistory: () => request<PatchExposureRun[]>("GET", "/api/patch-exposure/runs"),
  patchExposureRunById: (runId: string) =>
    request<PatchExposureRun>("GET", `/api/patch-exposure/runs/${runId}`),
  provisioningEvents: () =>
    request<AutopilotEventSummary[]>("GET", "/api/provisioning/events"),
  diagnoseProvisioning: (device: string) =>
    request<Diagnosis & Partial<Ran>>("POST", "/api/provisioning/diagnose", { device }),
  /** The last Autopilot diagnosis, whoever ran it; null before the first. */
  provisioningLatest: () => request<(Diagnosis & Partial<Ran>) | null>("GET", "/api/provisioning/diagnose/latest"),
  watchdogDefaults: () => request<WatchdogWindow>("GET", "/api/watchdog/defaults"),
  /** ``withinDays`` null: the server's default runway. */
  watchdogRun: (withinDays: number | null, asOf: string | null, notify: NotifyMode) =>
    request<WatchdogBrief & Recorded & Partial<Ran>>("POST", "/api/watchdog/runs", {
      within_days: withinDays,
      as_of: asOf,
      notify,
    }),
  /** The last expiry watchdog run, whoever ran it; null before the first. */
  watchdogLatest: () => request<(WatchdogBrief & Recorded & Partial<Ran>) | null>("GET", "/api/watchdog/runs/latest"),
  fleetRunPosture: (notify: NotifyMode) =>
    request<Job<PostureBrief & Recorded>>("POST", "/api/fleet/runs?mode=posture", { notify }),
  fleetRunChanges: (notify: NotifyMode) =>
    request<Job<ChangeBrief & Recorded>>("POST", "/api/fleet/runs?mode=changes", { notify }),
  fleetSaveSnapshot: () => request<Job<FleetSnapshotSaved>>("POST", "/api/fleet/snapshot"),
  fleetJob: <T>(jobId: string) =>
    request<Job<T>>("GET", `/api/fleet/jobs/${encodeURIComponent(jobId)}`),
  /** The last posture or change brief, whoever ran it: running, done or failed; null
   * before the first. */
  fleetLatest: () =>
    request<Job<(PostureBrief & Recorded) | (ChangeBrief & Recorded)> | null>("GET", "/api/fleet/latest"),
  fleetBaseline: () => request<FleetBaselineStatus>("GET", "/api/fleet/baseline"),
  signinHistory: () => request<SigninHistoryStatus>("GET", "/api/fleet/signin-history"),
  keepSigninHistory: (keep: boolean) =>
    request<SigninHistoryStatus>("PUT", "/api/fleet/signin-history", { keep }),
  inventory: () => request<InventoryStatus>("GET", "/api/fleet/inventory"),
  keepInventory: (keep: boolean) => request<InventoryStatus>("PUT", "/api/fleet/inventory", { keep }),
  /** A page of a dataset's kept rows; ``query`` holds its filters and cursor (INV-15). */
  inventoryRows: (dataset: InventoryDatasetName, query: URLSearchParams) =>
    request<InventoryRows>("GET", inventoryPath(dataset, query)),
  inventoryChanges: (query: URLSearchParams) =>
    request<InventoryChanges>("GET", inventoryPath("changes", query)),
  schedules: () => request<Schedule[]>("GET", "/api/schedules"),
  createSchedule: (body: {
    scenario_id: "remediation-dispatch";
    params: {
      symptom: string;
      /** A schedule always names its pack: scheduled runs never ask Jev. */
      pack_id: string;
      device_id: string;
      preconditions: RemediationPreconditions;
      app_id?: string;
      pack_parameters?: FixPackParameterValues;
    };
    cadence: string;
    timezone: string;
    binding: string | null;
    notify: NotifyMode;
    run_now: boolean;
  }) => request<Schedule>("POST", "/api/schedules", body),
  pauseSchedule: (scheduleId: string, enabled: boolean) =>
    request<Schedule>("POST", `/api/schedules/${scheduleId}/pause`, { enabled }),
  removeSchedule: (scheduleId: string) =>
    request<{ status: string; schedule_id: string }>(
      "DELETE",
      `/api/schedules/${scheduleId}`,
    ),
  scheduleRuns: (scheduleId: string) =>
    request<ScheduleRun[]>("GET", `/api/schedules/${scheduleId}/runs`),
  cancelScheduleRun: (scheduleId: string, runId: string) =>
    request<ScheduleRun>(
      "POST",
      `/api/schedules/${scheduleId}/runs/${runId}/cancel`,
      {},
    ),
  catalog: () => request<CatalogScenario[]>("GET", "/api/catalog"),
};
