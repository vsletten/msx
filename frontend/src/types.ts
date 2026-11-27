export type FindingKind = "cause" | "contributing" | "exonerated";
export type PlanStatus =
  | "proposed"
  | "dry_run"
  | "approved"
  | "executed"
  | "verified"
  | "rejected"
  | "failed";
export type AutonomyLevel = "approve_each" | "approve_class" | "notify_window" | "autonomous";
/** The operator's attestations for the remediation requirements the tenant can't answer.
 * The licence counts only for a device with no primary user; msx reads it otherwise. */
export interface RemediationPreconditions {
  windows_enterprise_or_education_e3: boolean;
  intune_management_extension: boolean;
  device_online: boolean;
}
/** What a fix plan acts on beyond the device: the Win32 app (its Intune app id) the
 * retry pack resets, and, only when the operator turns the escalation on, the Entra group
 * the app is assigned to as required. Both are GUIDs from the connected tenant. */
export interface RemediationDispatchTargets {
  app_id?: string;
  escalate_to_required?: boolean;
  target_group_id?: string;
}
/** The operator's settings per fix pack id, each a whole number the pack declares. */
export type FixPackParameterValues = Record<string, Record<string, number>>;
export interface GrantScope {
  scope_tag: string | null;
  max_targets_per_run: number;
  max_targets_per_day: number;
  change_window: string | null;
}
/** A standing grant's terms, every one chosen by the grantor; the server judges their bounds. */
export interface ApprovalGrantInput {
  granted_scope: GrantScope;
  expires_at: string;
  notify_window_minutes?: number;
}
/** An Intune role scope tag, as the tenant's /api/role-scope-tags read returned it. */
export interface RoleScopeTag {
  id: string;
  display_name: string;
  description: string | null;
  is_built_in: boolean | null;
}
export type JudgmentBackend = "rules" | "typesafe" | "ollama" | "anthropic";
export type GateCompileBackend = "ollama" | "anthropic";
export type Channel = "teams" | "webhook";

export interface ApiCall {
  method: string;
  url: string;
}

/** A dataset msx's inventory sync kept, which a claim rests on instead of a call made now
 * (INV-13): when msx asked Microsoft for it and when it read it. */
export interface KeptSource {
  dataset: string;
  produced_at: string;
  produced: string;
  read_at: string;
}

export interface Receipt {
  claim: string;
  call: ApiCall;
  evidence: unknown;
  source: string;
  kept?: KeptSource | null;
}

export interface Finding {
  kind: FindingKind;
  code: string | null;
  summary: string;
  receipts: Receipt[];
}

export interface Diagnosis {
  question: string;
  subject: string;
  subject_device_id: string | null;
  subject_device_name: string | null;
  subject_aad_device_id: string | null;
  verdict: string;
  findings: Finding[];
  remediation: string | null;
  generated_at: string;
}

export interface ScenarioUser {
  upn: string;
  name: string;
  hint: string;
}

export interface ScenarioCve {
  id: string;
  severity: string;
  hint: string;
  exposed_machines?: number;
}

/** An expeditable Windows quality update from the acting tenant's Intune catalog. */
export interface QualityRelease {
  release: string;
  name: string;
  kb: string | null;
}

/** Software Defender reports a CVE in with no fixing KB: updating it fixes the CVE, a Windows quality update doesn't. */
export interface UnfixedProduct {
  vendor: string | null;
  product: string | null;
  versions: string[];
  machine_ids: string[];
}

/** What an expedite for one CVE can name: the releases that fix it, and why. */
export interface ExpediteOptions {
  cve_id: string;
  fixing_kbs: string[];
  fixing_release: string | null;
  /** False when no release is shown to fix the CVE: every security release is offered and none is the target. */
  confirmed: boolean;
  /** False when Defender names no fixing KB: no quality update fixes the CVE, nothing is offered, and basis names the software to update. */
  fixable_by_quality_update: boolean;
  /** The software Defender names no fixing KB for (all of it when fixable_by_quality_update is false). */
  unfixed_products: UnfixedProduct[];
  /** Expeditable security releases on or after the fix, newest first. */
  releases: QualityRelease[];
  /** The release preselected for the operator; null when the fix isn't confirmed. */
  target: string | null;
  basis: string;
  /** Intune's allowed days before a forced restart. */
  forced_reboot_days: number[];
}

export interface PatchExposureRecommendation {
  id: string;
  productName: string;
  recommendationName: string;
  recommendationCategory: string;
  remediationType: string;
  status: string;
  publicExploit: boolean;
  activeAlert: boolean;
  exposureImpact: number;
  exposedMachinesCount: number;
  exposedCriticalDevices: number;
  recommendedVersion: string | null;
  tags: string[];
}

export type ExposureTargetKind = "cve" | "recommendation" | "auto";

export interface PatchExposureCohorts {
  exposed: string[];
  targeted: string[];
  offering: string[];
  installing: string[];
  installed: string[];
  failed: string[];
  /** Exposed devices msx can't match to Intune: an Entra device id, or Defender's machine id for a device without one. */
  unmatched: string[];
  uncovered: string[];
  stale: string[];
  /** Targeted devices with no Intune deployment report rows yet: unknown, not stale. */
  report_unavailable?: string[];
  /** Exposed devices on which Defender names no fixing KB: updating their software fixes them, not an expedite. */
  no_fixing_kb?: string[];
}

export interface PatchExposureUrgency {
  level: string;
  factors: string[];
  rationale: string;
  freshness_ok: boolean;
  coverage_complete: boolean;
  summary: string;
}

export interface PatchExposureDelta {
  run_id: string;
  prior_run_id: string | null;
  observed_at: string;
  newly_exposed: string[];
  newly_covered: string[];
  newly_installed: string[];
  newly_failed: string[];
  no_longer_exposed: string[];
  became_stale: string[];
  /** Each device above → how msx shows it: Defender's computer name, with its id when another device has that name. Absent on older runs. */
  device_labels?: Record<string, string>;
}

export interface ExpediteCoverage {
  profile_id: string;
  profile_name: string | null;
  release: string;
  device_ids: string[];
  excluded_device_ids: string[];
  all_devices: boolean;
}

export interface PatchExposureRun {
  run_id: string;
  observed_at: string;
  target_kind: ExposureTargetKind;
  target_id: string;
  source: string;
  urgency: PatchExposureUrgency;
  cohorts: PatchExposureCohorts;
  notifications: string[];
  notification_mode: NotifyMode;
  /** Expedite policies whose release fixes the CVE: coverage comes from their assignments. */
  expedites: ExpediteCoverage[];
  /** The software the no_fixing_kb devices need updated. */
  unfixed_software?: string | null;
  report_job_id: string | null;
  report_name: string;
  report_refresh: string | null;
  report_rows: DeviceRow[];
  /** Each cohort id (Entra device id, or Defender's machine id) → Defender's computer name. */
  device_names?: Record<string, string>;
  receipts: Receipt[];
  state_fingerprint: string;
  delta: PatchExposureDelta | null;
  notifications_recorded: number;
}

/** Defender's recommendations; the CVE targets are the tenant's CVE list (CveList). */
export interface PatchExposureOptions {
  recommendations: PatchExposureRecommendation[];
}

/** One page of the tenant's users whose name, UPN or email starts with what was typed,
 * and whether more match (``GET /api/scenarios/users?q=``). */
export interface UserSearch {
  users: ScenarioUser[];
  more: boolean;
}

/** What reading Defender's whole vulnerability list cost. */
export interface CveListRead {
  url: string;
  requests: number;
  pages: number;
  rows: number;
  seconds: number;
  /** Set when the list came from the vulnerabilities msx kept (INV-13), not from Defender now. */
  kept?: KeptSource | null;
}

/** Every CVE Defender found on the tenant's devices, worst and widest first: a job's result. */
export interface CveList {
  cves: ScenarioCve[];
  read: CveListRead;
}

export interface LeaverPickerItem {
  upn: string;
  name: string;
  /** Null when the tenant recorded neither a leave date nor a session revocation. */
  offboarded_at: string | null;
  hint: string;
}

export type LeaverSurfaceStatus = "removed" | "residual";
/** "incomplete": no offboard time, so sessions and sign-ins couldn't be checked. */
export type LeaverReportStatus = "clean" | "residual" | "not_found" | "incomplete";

export interface LeaverSurface {
  surface: string;
  status: LeaverSurfaceStatus;
  summary: string;
  receipt: Receipt;
}

export interface LeaverReport {
  upn: string;
  display_name: string | null;
  offboarded_at: string | null;
  status: LeaverReportStatus;
  residual_count: number;
  headline: string;
  surfaces: LeaverSurface[];
  generated_at: string;
  boundary: string;
}

export interface LeaverRun extends LeaverReport, Recorded {
  notifications: string[];
  notify_mode: NotifyMode;
}

/**
 * live: signed in to Microsoft for this deployment's tenant. signed_out: the deployment has a
 * tenant but this person isn't signed in (live_blockers says why). unavailable: the deployment
 * isn't connected to any Microsoft tenant.
 */
export type TenantMode = "live" | "signed_out" | "unavailable";

export interface Health {
  worker_last_tick?: string | null;
  masked_count?: number;
  mode?: TenantMode;
  /** The tenant's domain when live, else null. */
  tenant?: string | null;
  live_blockers?: string[];
  live_capable?: boolean;
  status: string;
  judgment_backends: Record<string, boolean> & Record<JudgmentBackend, boolean>;
  /** The model each backend is configured with on the server. */
  judgment_models?: Partial<Record<Exclude<JudgmentBackend, "rules">, string>>;
  /** MSX_TENANT_TIMEZONE: the zone standing-grant change windows and daily caps are judged in, or null until it is set. */
  tenant_timezone?: string | null;
  tenant_timezone_set?: boolean;
  /** Why it matters while unset; null once set. */
  tenant_timezone_note?: string | null;
}

export interface GatePolicyLine {
  id: string;
  kind: "hard" | "judgment";
  line: string;
  source_clause: string | null;
}

/** Where judged confidence becomes a disposition; a policy that asks no judgment has none. */
export interface GateThresholds {
  act: number;
  confirm: number;
}

/** A scenario with a packaged default or customer policy (GET /api/gates). */
export interface GateScenario {
  id: string;
  label: string;
}

export interface GatesPolicy {
  scenario_id: string;
  origin: "default" | "customer";
  version: number;
  status: string;
  policy_hash: string;
  decision_mode: string;
  provenance: Record<string, unknown>;
  policy: Record<string, unknown> & { thresholds?: GateThresholds | null };
  gate_lines: GatePolicyLine[];
  /** Where the act and confirm thresholds come from, shown beside them; null without thresholds. */
  thresholds_basis: string | null;
  empty_state: string | null;
}

export interface GateReplayRow {
  cve: string;
  /** The policy's decision, as the policy makes it. */
  outcome: string;
  confidence: number;
  fired_gates: string[];
  diff: string;
  policy_hash: string;
  /** False when no Windows quality update fixes the CVE: msx won't carry out the outcome. Absent on retained replays. */
  fixable_by_quality_update?: boolean;
  /** Why not, naming the software to update. */
  fix_basis?: string | null;
}

export interface GatesReplay {
  rows: GateReplayRow[];
  table: string;
  /** Every CVE Defender reports on the tenant; rows cover all unless coverage_note says why. */
  exposed_cves: number;
  coverage_note: string | null;
  scenario_id?: string;
  origin?: "default" | "customer";
  policy_hash: string;
}

/** Work running on the server (a gates compile or replay, a fleet brief or snapshot);
 * poll it until done or failed. */
export interface Job<T> {
  job_id: string;
  kind: "compile" | "replay" | "fleet-posture" | "fleet-changes" | "fleet-snapshot" | "cve-list";
  scenario_id: string;
  status: "running" | "done" | "failed";
  /** Who started it, as a page names them to whoever opens it later. */
  started_by_name?: string | null;
  started_at: string;
  finished_at: string | null;
  result: T | null;
  error: string | null;
  /** 422 carries compiler validation messages; 409 is a refusal. */
  error_status: number | null;
}

export interface GateDraftBundle {
  draft_id: string;
  draft: Record<string, unknown> & {
    scenario_id: string;
    version: number;
    status: string;
    policy_hash: string;
    provenance: Record<string, unknown>;
  };
  source_prose: string;
  replay_table: string;
  replay_rows: GateReplayRow[];
  /** Null on drafts retained from before replay reported its coverage. */
  replay_exposed_cves?: number | null;
  replay_coverage_note?: string | null;
  diff_vs_active: GateReplayRow[];
  replayed_policy_hash: string;
  active_policy_hash: string;
  created_at: string;
  gate_lines: GatePolicyLine[];
}

export interface GateSignResult {
  policy: Record<string, unknown> & {
    policy_hash: string;
    provenance: Record<string, unknown>;
  };
  active_path: string;
  history_path: string;
  gate_lines: GatePolicyLine[];
}

export interface PlannedWrite {
  method: string;
  url: string;
  payload: Record<string, unknown> | null;
}

export interface CompensatingAction {
  description: string;
  requests: PlannedWrite[];
}

export interface VerbResult {
  verb: string;
  mode: "dry_run" | "execute";
  changed: boolean;
  summary: string;
  predicted_effect: string;
  planned_writes: PlannedWrite[];
  executed_writes: PlannedWrite[];
  receipts: Receipt[];
  compensating_action: CompensatingAction | null;
  output: Record<string, unknown>;
}

export interface ApprovalBasis {
  kind: "human" | "grant";
  grant_id: string | null;
  grant_version: number | null;
  class_key: string | null;
  reason: string | null;
}

export interface HardGateResult {
  gate_id: string;
  field: string;
  op: string;
  expected: unknown;
  actual: unknown;
  matched: boolean;
  effect: "block" | "force_wait" | "force_expedite" | "require_approval";
  message: string;
  fired?: boolean;
  field_value?: unknown;
}

export interface ChoiceGateAnswer {
  type: "choice";
  choice: string;
  probabilities: Record<string, number>;
  confidence: number;
}

export interface NoulGateAnswer {
  type: "noul";
  noul: number;
}

export interface ScoreGateAnswer {
  type: "score";
  score: number;
  legend: Record<string, string>;
  probabilities: Record<string, number>;
  confidence: number;
}

export type JudgmentGateAnswer = ChoiceGateAnswer | NoulGateAnswer | ScoreGateAnswer;

export interface JudgmentGateResult {
  gate_id: string;
  primitive: "choice" | "noul" | "score";
  normalized_score: number;
  answer: JudgmentGateAnswer;
  raw_answer?: Record<string, unknown>;
}

export interface GateDecision {
  outcome: "expedite" | "wait" | "block";
  confidence: number;
  disposition: "approve_each" | "confirm" | "act";
  hard_gate_results: HardGateResult[];
  judgment_results: JudgmentGateResult[];
  composition_score: number | null;
  policy_hash: string;
  rationale: string;
  model: string | null;
  fired_gate_ids: string[];
  threshold_disposition?: "approve_each" | "confirm" | "act";
}

/** The Entra account a live approval or write ran as (D6). */
export interface MicrosoftIdentity {
  connection_id: string;
  tenant_id: string;
  oid: string;
  upn: string;
}

export interface PlanStep {
  verb: string;
  params: Record<string, unknown>;
  expected_effect: string;
  approval_required: boolean;
  approved_by: string | null;
  approved_as?: MicrosoftIdentity | null;
  dry_run: VerbResult | null;
  execution: VerbResult | null;
}

export interface VerificationCheck {
  description: string;
  passed: boolean;
  /** Not judged yet: what decides it doesn't exist yet. The plan stays executed. */
  pending: boolean;
  receipts: Receipt[];
}

export interface PlanTransition {
  from_status: PlanStatus;
  to_status: PlanStatus;
  at: string;
  actor: string;
  note: string;
}

export interface PlanArtifact {
  plan_id: string;
  revision: number;
  created_at: string;
  scenario_id: string;
  subject_device_id: string | null;
  provenance: string;
  requires_approve_each: boolean;
  trigger: string;
  decision: string;
  rationale: string;
  judgment_source: string;
  confidence: number | null;
  /** The threshold `confidence` was judged against when the plan was built. */
  confidence_threshold: number | null;
  /** Whether a standing grant may approve this plan: the server's own rule. */
  grantable: boolean;
  signals: Record<string, number>;
  policy_hash: string | null;
  gate_results: GateDecision | null;
  receipts: Receipt[];
  steps: PlanStep[];
  status: PlanStatus;
  approved_by: string | null;
  approval_basis: ApprovalBasis | null;
  /** Live plans only: the Microsoft tenant, and the accounts that approved and executed it. */
  tenant_id?: string | null;
  approved_as?: MicrosoftIdentity | null;
  executed_as?: MicrosoftIdentity | null;
  transitions: PlanTransition[];
  verification: VerificationCheck[];
  /** Present on the execute response; the persisted artifact does not retain it. */
  run_id?: string;
}

export interface PlanSummary {
  plan_id: string;
  scenario_id: string;
  trigger: string;
  decision: string;
  status: PlanStatus;
  judgment_source: string;
  approved_by: string | null;
  created_at: string;
  n_steps: number;
}

export interface DeviceRow {
  device_name: string;
  aad_device_id: string;
  client_state: string;
  client_substate: string;
  hex_error_code: string | null;
  last_check_in: string;
}

/** What a channel's most recent notification met. */
export interface ChannelOutcome {
  status: DeliveryStatus;
  /** When it was delivered, or else when it was recorded. */
  at: string;
  result: string;
  next_attempt_at: string | null;
}

export interface ChannelAvailability {
  /** Set up so msx can send on it; whether a send landed is `last`. */
  ready: boolean;
  /** Why msx can't send on the channel as configured; null when it can. */
  reason: string | null;
  last: ChannelOutcome | null;
}

/** What a viewer may read: where each channel goes, never a webhook URL (it carries a signature). */
export interface NotificationConfig {
  channels: Channel[];
  teams_webhook_host: string;
  webhook_host: string;
  availability: Record<Channel, ChannelAvailability>;
}

/** An admin's change: a field left out keeps its saved value. */
export interface NotificationSettings {
  channels?: Channel[];
  teams_webhook_url?: string;
  webhook_url?: string;
}

export type DeliveryStatus = "pending" | "sending" | "delivered" | "failed" | "not_sent";

export interface OutboxEntry {
  at: string;
  channel: Channel;
  event: string;
  request: Record<string, unknown>;
  source: string;
  scenario?: string;
  dedup_key?: string;
  status: DeliveryStatus;
  /** Where it went: a webhook's host. */
  target: string;
  attempts: number;
  /** What answered (an HTTP status), or why it wasn't sent. */
  result: string;
  delivered_at: string | null;
  /** A retryable answer: when msx tries again. */
  next_attempt_at?: string | null;
}

export type ScenarioKind = "read" | "write";
export type ScenarioStatus = "live" | "planned";
export type TrustLevel = "read-only" | "approve-each" | "approve-class" | "autonomous";

export interface CatalogScenario {
  id: string;
  name: string;
  kind: ScenarioKind;
  status: ScenarioStatus;
  summary: string;
  surfaces: string[];
  grounding: string;
  trust: TrustLevel;
}

export type DeploymentState =
  | "unknown"
  | "success"
  | "inProgress"
  | "failure"
  | "successWithTimeout"
  | "notAttempted"
  | "disabled"
  | "successOnRetry";

export interface AutopilotEventSummary {
  id: string;
  device: string;
  serial: string;
  upn: string;
  profile: string;
  deployment_state: DeploymentState;
  device_setup: DeploymentState;
  account_setup: DeploymentState;
  total_duration: string;
  event_at: string;
  failure_details: string | null;
}

export interface FleetSnapshotSaved {
  saved_at: string;
  findings: number;
  headline: string;
}

/** "none" until someone saves a snapshot of the tenant. */
export type FleetBaseline = "saved" | "none";

export interface FleetBaselineStatus {
  baseline: FleetBaseline;
  baseline_saved_at: string | null;
  findings: number | null;
}

/** The sign-in log read nightly on this tenant (GET and PUT /api/fleet/signin-history). */
export interface SigninHistoryStatus {
  keeping: boolean;
  /** Who the nightly read acts as; paused when it can't act as them any more. */
  reader: { name: string; since: string; paused: string | null; error: string | null } | null;
  /** How many days the tenant keeps, as of the last read; null before the first. */
  window_days: number | null;
  kept_days: number;
  /** Days already a day past their end, so the nightly read can keep them. */
  keepable_days: number | null;
  oldest: string | null;
  newest: string | null;
  last_read_at: string | null;
  /** Days whose latest read Microsoft didn't answer, and when msx tries again. */
  failing: { day: string; error: string | null; retry_at: string | null }[];
  next_read_at: string | null;
}

/** One dataset the inventory sync keeps (INV-11): how old the kept copy is. */
export interface InventoryDataset {
  /** Rows kept by the last read that finished; null before the first. */
  rows: number | null;
  /** When msx asked Microsoft for it ("requested"): neither service says when it produced it. */
  produced_at: string | null;
  produced: "requested" | null;
  read_at: string | null;
  seconds: number | null;
  requests: number | null;
  /** Changes the last read found against the read before it. */
  changes: number | null;
  /** Why the latest read failed, while no read since has finished. */
  error: string | null;
  next_at: string | null;
}

/** The tenant's inventory as msx syncs it (GET and PUT /api/fleet/inventory). */
export interface InventoryStatus {
  keeping: boolean;
  /** Who the sync acts as; paused when it can't act as them any more. */
  syncer: { name: string; since: string; paused: string | null } | null;
  cadence_hours: number;
  changes_kept_days: number;
  datasets: Record<string, InventoryDataset>;
}

export type InventoryDatasetName = "devices" | "vulnerabilities" | "software";
export type InventoryChangeKind = "added" | "removed" | "changed" | "new" | "fixed" | "updated";

/** How old a kept dataset is (INV-11), and its latest failed read when newer (INV-9). */
export interface InventoryHeld {
  produced_at: string | null;
  produced: "requested" | null;
  read_at: string | null;
  error: string | null;
}

/** A page of a dataset's kept rows (GET /api/inventory/{dataset}, INV-15). Columns
 * are as Microsoft names them: Intune's export headers, Defender's JSON names. */
export interface InventoryRows extends InventoryHeld {
  dataset: InventoryDatasetName;
  paused: string | null;
  filterable: string[];
  rows: Record<string, unknown>[];
  next: string | null;
}

/** A kept change: the row as it left it, and for a changed row what changed. */
export interface InventoryChange {
  dataset: InventoryDatasetName;
  /** The changed row's key: with dataset, change and at, it names the change. */
  key: string;
  change: InventoryChangeKind;
  at: string;
  row: Record<string, unknown> | null;
  columns?: string[];
  before?: Record<string, unknown>;
}

/** A page of the kept changes, newest first (GET /api/inventory/changes, INV-15). */
export interface InventoryChanges {
  /** Each dataset the page covers: no change after its read_at means no read since. */
  datasets: Partial<Record<InventoryDatasetName, InventoryHeld>>;
  paused: string | null;
  filterable: string[];
  changes: InventoryChange[];
  next: string | null;
}

export type NotifyMode = "per_event" | "digest";

/** The server's default notify mode for every run request (NotifyMode.DIGEST). */
export const DEFAULT_NOTIFY_MODE: NotifyMode = "digest";
export type PostureSeverity = "critical" | "high" | "medium" | "low";
export type ExpirySeverity = "critical" | "ok";

export interface PostureFinding {
  area: string;
  severity: PostureSeverity;
  headline: string;
  detail: string;
  receipts: Receipt[];
}

export interface PostureBrief {
  headline: string;
  findings: PostureFinding[];
  notify: NotifyMode;
  notifications: string[];
}

export interface ChangeBrief {
  headline: string;
  new_findings: PostureFinding[];
  resolved_findings: PostureFinding[];
  notify: NotifyMode;
  notifications: string[];
  baseline?: FleetBaseline;
  baseline_saved_at?: string | null;
}

export interface Recorded {
  notifications_recorded: number;
}

/** When a run that finished inside its request ran and who ran it, as the server keeps
 * it as its page's last run; null when it couldn't be recorded. */
export interface Ran {
  run_at: string | null;
  run_by: string | null;
}

export interface RenewalStep {
  kind: "notice" | "human_action" | "verification";
  instruction: string;
  receipt: Receipt;
}

export interface ExpiryItem {
  kind: "apns" | "vpp" | "dep";
  name: string;
  expires_at: string;
  days_remaining: number;
  severity: ExpirySeverity;
  receipt: Receipt;
  renewal_runbook: RenewalStep[];
}

export interface NotificationLine {
  text: string;
  receipts: Receipt[];
}

/** An Apple artifact the tenant doesn't have: nothing to expire, not an error. */
export interface NotConfigured {
  kind: ExpiryItem["kind"];
  name: string;
  receipt: Receipt;
}

/** The runway the watchdog uses when none is chosen, and the server's reason for it. */
export interface WatchdogWindow {
  within_days: number;
  reason: string;
  source: string;
}

export interface WatchdogBrief {
  as_of: string;
  within_days: number;
  default_window?: WatchdogWindow;
  headline: string;
  headline_receipts: Receipt[];
  items: ExpiryItem[];
  not_configured?: NotConfigured[];
  notify: Record<NotifyMode, NotificationLine[]>;
}

export interface RemediationDevice {
  id: string;
  device_name: string;
  operating_system: string | null;
  compliance_state: string | null;
  /** The user Intune associates with the device, whose licences msx reads; null if none. */
  user_id?: string | null;
  user_principal_name?: string | null;
  /** managedDevice.lastSyncDateTime: the device's last completed check-in with Intune. */
  last_sync_date_time?: string | null;
}

/** One requirement Microsoft sets before a remediation runs on a device, and who answers it. */
export interface FixPackPrecondition {
  key: keyof RemediationPreconditions;
  label: string;
  /** tenant: msx reads it through Graph. attestation: Graph doesn't answer it; you attest it. */
  check: "tenant" | "attestation";
  /** A tenant check you attest instead for a device with no primary user. */
  attest_without_primary_user: boolean;
  reason: string;
  source_url: string;
}

/** A whole-number setting the operator chooses, rendered into the pack's scripts. */
export interface FixPackParameter {
  name: string;
  label: string;
  unit: string;
  description: string;
  default: number;
  default_source: string;
  minimum: number;
}

export interface FixPackSummary {
  id: string;
  display_name: string;
  version: string;
  description: string;
  symptom_classes: string[];
  content_hash: string;
  preconditions: FixPackPrecondition[];
  /** The pack acts on one Win32 app the operator names by its Intune app id. */
  needs_app: boolean;
  parameters: FixPackParameter[];
  class_key: string;
}

export interface StandingGrant {
  class_key: string;
  granted_by: string;
  granted_at: string;
  autonomy: AutonomyLevel;
  expires_at: string | null;
  granted_scope: GrantScope | null;
  note: string;
}

/** A standing grant as recorded, expired ones included: active says whether it still applies. */
export interface RecordedGrant extends StandingGrant {
  active: boolean;
}

export interface RemediationDispatchOptions {
  devices: RemediationDevice[];
  fix_packs: FixPackSummary[];
  /** Standing grants still in force: only these approve a plan or bind a schedule. */
  grants: StandingGrant[];
  /** The confidence Jev must reach before msx builds a plan from its choice. */
  dispatch_min_confidence: number;
  /** Where that number comes from, shown beside it (uncalibrated until there's outcome data). */
  dispatch_min_confidence_basis: string;
}

export type ScheduleRunStatus =
  | "claimed"
  | "processing"
  | "waiting"
  | "proposed"
  | "canceled"
  | "verified"
  | "failed"
  | "skipped"
  /** Executed; the device reported nothing within the tenant's compliance check-in threshold. */
  | "not_reported";

export interface Schedule {
  id: string;
  scenario_id: string;
  params: Record<string, unknown>;
  cadence: string;
  timezone: string;
  binding: string | null;
  notify: NotifyMode;
  enabled: boolean;
  last_run: string | null;
  next_run: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  last_outcome: ScheduleRunStatus | null;
  last_note: string;
  /** The latest occurrence missed because the next was already due, and why. */
  last_skipped_at: string | null;
  last_skipped_note: string;
  run_count: number;
}

export interface ScheduleRun {
  id: string;
  schedule_id: string;
  scheduled_for: string;
  claimed_at: string;
  status: ScheduleRunStatus;
  plan_id: string | null;
  execute_after: string | null;
  completed_at: string | null;
  canceled_at: string | null;
  canceled_by: string | null;
  note: string;
}

export interface M365Connection {
  connection_id: string;
  person_id: string;
  person_email: string;
  tenant_id: string;
  oid: string;
  upn: string;
  display_name: string;
  roles: string[];
  connected_at: string;
  roles_checked_at?: string | null;
  last_used_at?: string | null;
  revoked_at?: string | null;
  /** Entra refused a refresh: nothing runs as this connection until a new sign-in. */
  lapsed?: boolean;
}

export interface M365Connections {
  configured: boolean;
  tenant_id: string | null;
  connections: M365Connection[];
}
