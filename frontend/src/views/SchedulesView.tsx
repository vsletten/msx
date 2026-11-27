import { TENANT_WIDE_GAP, mayApprove, mayChangeOperations, mayOperate, useIdentity } from "../identity";
import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, portalApi } from "../api";
import type {
  NotifyMode,
  RemediationDispatchOptions,
  RemediationPreconditions,
  Schedule,
  ScheduleRun,
} from "../types";
import { DEFAULT_NOTIFY_MODE } from "../types";
import {
  DeviceFacts,
  FixPackRequirements,
  FixPackSettings,
  NO_ATTESTATIONS,
  attestationsToSend,
  attestedByOperator,
  packSymptom,
  parseSettings,
  type SettingsInput,
} from "./RemediationDispatchView";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  LoadingState,
  MessageBar,
  ViewHeader,
  sentenceCase,
  type BadgeVariant,
} from "../ui";

interface Props {
  onOpenPlan: (planId: string) => Promise<void>;
  onPlansChanged: () => Promise<void>;
}

type LoadState = "loading" | "ready" | "error";
type ScheduleAction = `pause:${string}` | `remove:${string}` | `cancel:${string}` | "create" | "refresh" | null;
interface Notice {
  variant: "success" | "error" | "warning";
  title: string;
  body: string;
}

const runStatusPresentation: Record<ScheduleRun["status"], { label: string; variant: BadgeVariant }> = {
  claimed: { label: "Claimed", variant: "info" },
  processing: { label: "Processing", variant: "info" },
  waiting: { label: "Waiting", variant: "warning" },
  proposed: { label: "Proposed", variant: "neutral" },
  canceled: { label: "Canceled", variant: "neutral" },
  verified: { label: "Verified", variant: "success" },
  failed: { label: "Failed", variant: "error" },
  skipped: { label: "Skipped", variant: "neutral" },
  not_reported: { label: "Not reported", variant: "warning" },
};

// Run-now hands the run off its request: while it is unclaimed or under way, the page
// asks for it again every two seconds (a fix pack's dispatch and verify take seconds).
const RUN_POLL_MS = 2000;
const settledRun = (run: ScheduleRun | undefined): run is ScheduleRun =>
  run !== undefined && run.status !== "claimed" && run.status !== "processing";
/** The browser's timezone, which a new schedule's cadence starts in. */
function browserTimezone(): string {
  return Intl.DateTimeFormat().resolvedOptions().timeZone;
}

function actionNotice(cause: unknown, fallback: string): Notice {
  const message = cause instanceof Error ? cause.message : fallback;
  return cause instanceof ApiError && cause.status === 409
    ? { variant: "warning", title: "Schedule conflict.", body: `${message} Refresh schedules before retrying.` }
    : { variant: "error", title: fallback, body: message };
}

export function SchedulesView({ onOpenPlan, onPlansChanged }: Props) {
  const identity = useIdentity();
  const operations = mayChangeOperations(identity) && mayOperate(identity);
  const canCancel = mayApprove(identity) && operations;
  const lockedReason = !mayChangeOperations(identity) ? TENANT_WIDE_GAP : !mayOperate(identity) ? "Operator role required." : undefined;
  const [options, setOptions] = useState<RemediationDispatchOptions | null>(null);
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [workerAge, setWorkerAge] = useState<number | null>(null);
  const [workerStatusAvailable, setWorkerStatusAvailable] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [runs, setRuns] = useState<ScheduleRun[]>([]);
  const [tenantTimezone, setTenantTimezone] = useState<string | null>(null);
  const [deviceId, setDeviceId] = useState("");
  // A schedule always names its pack: scheduled runs never ask Jev.
  const [packId, setPackId] = useState("");
  // What the operator typed; until then the chosen pack's own symptom stands.
  const [typedSymptom, setTypedSymptom] = useState<string | null>(null);
  const [appId, setAppId] = useState("");
  const [settings, setSettings] = useState<SettingsInput>({});
  const [cadence, setCadence] = useState("");
  const [timezone, setTimezone] = useState(browserTimezone);
  const [binding, setBinding] = useState("");
  const [notify, setNotify] = useState<NotifyMode>(DEFAULT_NOTIFY_MODE);
  const [preconditions, setPreconditions] = useState<RemediationPreconditions>(NO_ATTESTATIONS);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [busy, setBusy] = useState<ScheduleAction>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [following, setFollowing] = useState<string | null>(null);
  const [pollTick, setPollTick] = useState(0);
  const requestRef = useRef(0);
  const selectedIdRef = useRef<string | null>(null);

  const refresh = useCallback(async (preferredId?: string | null) => {
    const request = requestRef.current + 1;
    requestRef.current = request;
    setLoadState("loading");
    try {
      const [loadedOptions, loadedSchedules, health] = await Promise.all([
        portalApi.remediationDispatchOptions(),
        portalApi.schedules(),
        portalApi.health().catch(() => null),
      ]);
      if (requestRef.current !== request) return;
      setOptions(loadedOptions);
      setSchedules(loadedSchedules);
      setWorkerStatusAvailable(health !== null);
      setTenantTimezone(health?.tenant_timezone ?? null);
      setWorkerAge(health?.worker_last_tick
        ? Math.max(0, Math.floor((Date.now() - new Date(health.worker_last_tick).getTime()) / 1000))
        : null);
      setDeviceId((current) => current.length > 0 ? current : (loadedOptions.devices[0]?.id ?? ""));
      setPackId((current) => loadedOptions.fix_packs.some((pack) => pack.id === current) ? current : "");
      const candidateId = preferredId === undefined ? selectedIdRef.current : preferredId;
      const nextId = candidateId && loadedSchedules.some((item) => item.id === candidateId)
        ? candidateId
        : loadedSchedules[0]?.id ?? null;
      setSelectedId(nextId);
      selectedIdRef.current = nextId;
      const loadedRuns = nextId ? await portalApi.scheduleRuns(nextId) : [];
      if (requestRef.current !== request) return;
      setRuns(loadedRuns);
      setLoadState("ready");
    } catch (cause) {
      if (requestRef.current !== request) return;
      setLoadState("error");
      setNotice(actionNotice(cause, "Schedules unavailable."));
    }
  }, []);

  useEffect(() => {
    // Initial async hydration is the external API synchronization for this view.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh();
    return () => {
      requestRef.current += 1;
    };
  }, [refresh]);

  useEffect(() => {
    if (!following) return;
    const timer = window.setTimeout(() => {
      void Promise.all([portalApi.schedules(), portalApi.scheduleRuns(following)])
        .then(([loadedSchedules, loadedRuns]) => {
          setSchedules(loadedSchedules);
          if (selectedIdRef.current === following) setRuns(loadedRuns);
          const latest = loadedRuns[0];
          if (!settledRun(latest)) return;
          setFollowing(null);
          setNotice({ variant: "success", title: `First run ${runStatusPresentation[latest.status].label.toLowerCase()}.`, body: latest.note });
          void onPlansChanged();
        })
        .catch(() => undefined)
        .finally(() => setPollTick((tick) => tick + 1));
    }, RUN_POLL_MS);
    return () => window.clearTimeout(timer);
  }, [following, pollTick, onPlansChanged]);

  async function selectSchedule(scheduleId: string) {
    const request = requestRef.current + 1;
    requestRef.current = request;
    setSelectedId(scheduleId);
    selectedIdRef.current = scheduleId;
    setRuns([]);
    setNotice(null);
    try {
      const loadedRuns = await portalApi.scheduleRuns(scheduleId);
      if (requestRef.current === request && selectedIdRef.current === scheduleId) setRuns(loadedRuns);
    } catch (cause) {
      if (requestRef.current === request && selectedIdRef.current === scheduleId) {
        setNotice(actionNotice(cause, "Schedule run history unavailable."));
      }
    }
  }

  const device = options?.devices.find((item) => item.id === deviceId) ?? null;
  const selectedPack = options?.fix_packs.find((pack) => pack.id === packId) ?? null;
  const packs = selectedPack ? [selectedPack] : [];
  const requirements = selectedPack?.preconditions ?? [];
  const symptom = typedSymptom ?? packSymptom(selectedPack);
  const parsed = parseSettings(packs, settings);
  const unattested = requirements.some((item) => attestedByOperator(item, device) && !preconditions[item.key]);
  const createReason = lockedReason ?? (!deviceId
    ? "Select a device."
    : !selectedPack
      ? "Choose a fix pack."
      : !symptom.trim()
        ? "Describe the symptom."
        : selectedPack.needs_app && !appId.trim()
          ? "Enter the Win32 app's Intune app id."
          : !cadence.trim()
            ? "Enter a cron cadence."
            : !timezone.trim()
              ? "Enter the schedule's timezone."
              : parsed.invalid ?? (unattested ? "Attest every requirement the tenant can't answer." : undefined));

  async function createSchedule() {
    if (!deviceId || !selectedPack || !symptom.trim() || parsed.invalid) return;
    setBusy("create");
    setNotice(null);
    try {
      const created = await portalApi.createSchedule({
        scenario_id: "remediation-dispatch",
        params: {
          symptom: symptom.trim(),
          pack_id: selectedPack.id,
          device_id: deviceId,
          preconditions: attestationsToSend(requirements, device, preconditions),
          ...(selectedPack.needs_app ? { app_id: appId.trim() } : {}),
          ...(Object.keys(parsed.values).length ? { pack_parameters: parsed.values } : {}),
        },
        cadence,
        timezone,
        binding: binding || null,
        notify,
        run_now: true,
      });
      await refresh(created.id);
      setFollowing(created.id);
      setNotice({ variant: "success", title: "Schedule created.", body: "Its first run has started; this page shows its state as it goes." });
    } catch (cause) {
      setNotice(actionNotice(cause, "Could not create schedule."));
    } finally {
      setBusy(null);
    }
  }

  async function pause(schedule: Schedule) {
    setBusy(`pause:${schedule.id}`);
    setNotice(null);
    try {
      const updated = await portalApi.pauseSchedule(schedule.id, !schedule.enabled);
      await refresh(schedule.id);
      setNotice({ variant: "success", title: `Schedule ${updated.enabled ? "resumed" : "paused"}.`, body: "Run history remains immutable." });
    } catch (cause) {
      setNotice(actionNotice(cause, "Schedule update failed."));
    } finally {
      setBusy(null);
    }
  }

  async function remove(schedule: Schedule) {
    setBusy(`remove:${schedule.id}`);
    setNotice(null);
    try {
      await portalApi.removeSchedule(schedule.id);
      await refresh(null);
      setNotice({ variant: "success", title: "Schedule removed.", body: "Existing run history remains available through the API." });
    } catch (cause) {
      setNotice(actionNotice(cause, "Schedule removal failed."));
    } finally {
      setBusy(null);
    }
  }

  async function cancel(run: ScheduleRun) {
    setBusy(`cancel:${run.id}`);
    setNotice(null);
    try {
      const canceled = await portalApi.cancelScheduleRun(run.schedule_id, run.id);
      await selectSchedule(run.schedule_id);
      await onPlansChanged();
      setNotice({ variant: "success", title: `Run canceled by ${canceled.canceled_by ?? "the signed-in approver"}.`, body: "The cancellation is retained in run history." });
    } catch (cause) {
      setNotice(actionNotice(cause, "Run cancellation failed."));
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="view-shell" data-testid="schedules-view" aria-labelledby="schedules-title">
      <ViewHeader
        eyebrow="Schedules · restart-safe bounded autonomy"
        title="Run approved remediation classes on tenant time"
        titleId="schedules-title"
        description="The scheduler claims due work once, rebuilds a fresh plan, rechecks class, scope, expiry, and cadence, then executes or parks. Pause, removal, and cancellation preserve history."
        summary={loadState === "ready" ? <><strong>{schedules.length}</strong> schedule{schedules.length === 1 ? "" : "s"} · <strong>{schedules.filter((schedule) => schedule.enabled).length}</strong> enabled</> : undefined}
      />
      {notice ? (
        <MessageBar
          variant={notice.variant}
          title={notice.title}
          action={loadState === "error" ? <Button variant="outline" onClick={() => void refresh()}>Retry</Button> : undefined}
        >
          {notice.body}
        </MessageBar>
      ) : null}

      {loadState === "loading" ? <LoadingState title="Loading schedules…">Reading schedules and immutable run history.</LoadingState> : null}
      {options ? (
        <Card title="Create schedule" actions={<Badge variant="info">Object-local cadence and notify mode</Badge>}>
          <div className="form-grid panel">
            <Field label="Device" hint={<DeviceFacts device={device} />}>
              <select value={deviceId} onChange={(event) => setDeviceId(event.target.value)}>{options.devices.map((item) => <option key={item.id} value={item.id}>{item.device_name}</option>)}</select>
            </Field>
            <Field label="Fix pack">
              <select value={packId} onChange={(event) => setPackId(event.target.value)}><option value="">Choose a fix pack…</option>{options.fix_packs.map((pack) => <option key={pack.id} value={pack.id}>{pack.display_name} · {pack.version}</option>)}</select>
            </Field>
            <Field label="Symptom" hint={selectedPack ? "The pack's own symptom unless you describe yours." : undefined}>
              <input value={symptom} onChange={(event) => setTypedSymptom(event.target.value)} />
            </Field>
            {selectedPack?.needs_app ? (
              <Field label="Win32 app (Intune app id)" hint="The app this fix retries, by its Intune app id (a GUID).">
                <input value={appId} placeholder="00000000-0000-0000-0000-000000000000" spellCheck={false} autoComplete="off" onChange={(event) => setAppId(event.target.value)} />
              </Field>
            ) : null}
            <Field label="Cron cadence" hint="Five fields: minute, hour, day of month, month, day of week.">
              <input className="mono" value={cadence} required onChange={(event) => setCadence(event.target.value)} />
            </Field>
            <Field label="Schedule timezone" hint="The zone the cadence runs in; your browser's timezone until you change it.">
              <input value={timezone} required onChange={(event) => setTimezone(event.target.value)} />
            </Field>
            <Field
              label="Standing approval binding"
              hint={tenantTimezone
                ? `The grant's daily caps and change windows are judged in the tenant's timezone, ${tenantTimezone}, whatever the schedule's timezone.`
                : "The tenant's timezone, which the grant's daily caps and change windows are judged in, is unavailable."}
            >
              <select value={binding} onChange={(event) => setBinding(event.target.value)}><option value="">Uncovered · park at proposed</option>{options.grants.map((grant) => <option key={`${grant.class_key}-${grant.granted_at}`} value={grant.class_key}>{sentenceCase(grant.autonomy)} · {grant.class_key}</option>)}</select>
            </Field>
            <Field label="Notify">
              <select value={notify} onChange={(event) => setNotify(event.target.value as NotifyMode)}><option value="digest">Digest</option><option value="per_event">Per event</option></select>
            </Field>
            <FixPackRequirements
              className="checklist field-span-2"
              requirements={requirements}
              device={device}
              attested={preconditions}
              onChange={(key, value) => setPreconditions((current) => ({ ...current, [key]: value }))}
            />
          </div>
          <FixPackSettings
            packs={packs}
            input={settings}
            onChange={(id, name, value) => setSettings((current) => ({ ...current, [id]: { ...current[id], [name]: value } }))}
            heading={(pack) => `${pack.display_name} settings`}
          />
          <div className="card-actions panel">
            <Button busy={busy === "create"} disabled={busy !== null || !operations || createReason !== undefined} reason={createReason} onClick={() => void createSchedule()}>Create and run now</Button>
            <Button variant="outline" busy={busy === "refresh"} disabled={busy !== null} onClick={() => { setBusy("refresh"); setNotice(null); void refresh().finally(() => setBusy(null)); }}>Refresh grants</Button>
          </div>
        </Card>
      ) : null}
      {loadState === "ready" ? <p className="hint">{!workerStatusAvailable ? "Worker: status unavailable" : workerAge !== null ? `Worker: last tick ${workerAge.toString()} s ago` : "Worker: no tick recorded"}</p> : null}
      {loadState === "ready" ? (
        <>
          {schedules.length ? <div className="card table-wrap">
            <table aria-label="Schedules">
              <thead><tr><th>State</th><th>Cadence</th><th>Binding</th><th>Last / next</th><th>Runs</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {schedules.map((schedule) => <tr key={schedule.id}><td><button className="linkbtn" aria-pressed={selectedId === schedule.id} disabled={busy !== null} onClick={() => void selectSchedule(schedule.id)}><Badge variant={schedule.enabled ? "success" : "neutral"}>{schedule.enabled ? "Enabled" : "Paused"}</Badge></button></td><td className="mono">{schedule.cadence}<br />{schedule.timezone}</td><td className="mono">{schedule.binding ?? "Uncovered"}</td><td>{schedule.last_outcome ? sentenceCase(schedule.last_outcome) : "Never"}<br /><span className="mono">{new Date(schedule.next_run).toLocaleString()}</span>{schedule.last_skipped_note ? <><br /><span className="hint">{schedule.last_skipped_note}</span></> : null}</td><td>{schedule.run_count}</td><td className="row"><Button variant="ghost" busy={busy === `pause:${schedule.id}`} disabled={busy !== null || !operations} reason={lockedReason} onClick={() => void pause(schedule)}>{schedule.enabled ? "Pause" : "Resume"}</Button><Button variant="danger" busy={busy === `remove:${schedule.id}`} disabled={busy !== null || !canCancel} reason={lockedReason} onClick={() => void remove(schedule)}>Remove</Button></td></tr>)}
              </tbody>
            </table>
          </div> : <EmptyState title="No schedules yet" action={<Button variant="primary" onClick={() => void refresh()}>Refresh schedules</Button>}>Choose the fix pack, cadence, notification mode, and attestations above to create the first schedule.</EmptyState>}
          {schedules.length ? <div className="card table-wrap">
            <table aria-label="Schedule runs">
              <thead><tr><th>Run</th><th>Status</th><th>Scheduled for</th><th>Plan / note</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {runs.map((run) => { const status = runStatusPresentation[run.status]; return <tr key={run.id}><td className="mono">{run.id}</td><td><Badge variant={status.variant}>{status.label}</Badge></td><td>{new Date(run.scheduled_for).toLocaleString()}</td><td>{run.plan_id ? <button className="linkbtn mono" disabled={busy !== null} onClick={() => run.plan_id ? void onOpenPlan(run.plan_id) : undefined}>{run.plan_id}</button> : "None"}<br /><span className="hint">{run.note}</span></td><td>{run.status === "waiting" && mayApprove(identity) ? <Button variant="danger" busy={busy === `cancel:${run.id}`} disabled={busy !== null || !canCancel} reason={lockedReason} onClick={() => void cancel(run)}>Cancel window</Button> : null}</td></tr>; })}
                {!runs.length ? <tr><td colSpan={5} className="table-empty">No run history is retained for the selected schedule.</td></tr> : null}
              </tbody>
            </table>
          </div> : null}
        </>
      ) : null}
    </section>
  );
}
