import { useEffect, useMemo, useState } from "react";

import { portalApi } from "../api";
import { ReceiptCard } from "../components";
import { CveListStatus, type CveListHandle } from "../cveList";
import type {
  DeviceRow,
  ExposureTargetKind,
  PatchExposureDelta,
  PatchExposureRun,
  PatchExposureUrgency,
  NotifyMode,
  PatchExposureOptions,
  PatchExposureRecommendation,
  ScenarioCve,
} from "../types";
import { DEFAULT_NOTIFY_MODE } from "../types";
import {
  Badge,
  Button,
  EmptyState,
  LoadingState,
  MessageBar,
  ViewHeader,
  sentenceCase,
} from "../ui";

interface PatchExposureViewProps {
  /** The CVE targets: the tenant's CVE list, a job this page follows. */
  cveList: CveListHandle;
  onOpenView: (view: string) => void;
}

interface StoredPatchExposureViewState {
  kind: "cve" | "recommendation";
  target: string;
  notify: NotifyMode;
  runId: string;
}

interface CohortPanelProps {
  title: string;
  ids: string[];
  rows: Map<string, DeviceRow>;
  names?: Record<string, string>;
}

const PATCH_EXPOSURE_VIEW_STATE = "msx.patch-exposure-view";

function readStoredPatchExposureViewState(): StoredPatchExposureViewState | null {
  try {
    const raw = window.localStorage.getItem(PATCH_EXPOSURE_VIEW_STATE);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (isStoredPatchExposureViewState(parsed)) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function isStoredPatchExposureViewState(value: unknown): value is StoredPatchExposureViewState {
  if (typeof value !== "object" || value === null) return false;
  const next = value as Record<string, unknown>;
  return (
    (next.kind === "cve" || next.kind === "recommendation")
    && typeof next.target === "string"
    && (next.notify === "digest" || next.notify === "per_event")
    && typeof next.runId === "string"
  );
}

function writeStoredPatchExposureViewState(state: StoredPatchExposureViewState | null) {
  try {
    if (!state) {
      window.localStorage.removeItem(PATCH_EXPOSURE_VIEW_STATE);
      return;
    }
    window.localStorage.setItem(PATCH_EXPOSURE_VIEW_STATE, JSON.stringify(state));
  } catch {
    // localStorage is best effort for persistence behavior.
  }
}

function optionLabel(option: PatchExposureRecommendation | ScenarioCve, kind: string) {
  return kind === "cve"
    ? option.id
    : `${option.id} • ${"recommendationName" in option ? option.recommendationName : "recommendation"}`;
}

function formatDate(value: string): string {
  return new Date(value).toLocaleString();
}

function FreshnessBanner({ run }: { run: PatchExposureRun }) {
  const freshnessTone = run.urgency.freshness_ok ? "pass" : "cause";
  return (
    <div className={`card pad patch-freshness ${freshnessTone}`}>
      <p className="eyebrow">Freshness and source</p>
      <p>
        Observed at <strong>{formatDate(run.observed_at)}</strong>
      </p>
      <p>
        Report refresh: {run.report_refresh ? formatDate(run.report_refresh) : "unknown"}
      </p>
      <p>
        Data freshness policy: {run.urgency.freshness_ok ? "within bounds" : "stale risk window"}
      </p>
    </div>
  );
}

function UrgencyBanner({ urgency }: { urgency: PatchExposureUrgency }) {
  return (
    <div className="card pad patch-urgency">
      <p className="eyebrow">Urgency verdict</p>
      <div className="badge-row"><Badge variant={urgency.level.toLowerCase().includes("act") ? "error" : "warning"}>{sentenceCase(urgency.level)}</Badge><Badge variant={urgency.coverage_complete ? "success" : "warning"}>{urgency.coverage_complete ? "Coverage complete" : "Coverage partial"}</Badge></div>
      <p className="muted">{urgency.summary}</p>
      <p>{urgency.rationale}</p>
      <ul className="patch-factors">
        {urgency.factors.map((factor) => (
          <li key={factor}>{factor}</li>
        ))}
      </ul>
      <p className="patch-coverage">
        Coverage completeness: {urgency.coverage_complete ? "complete" : "partial"}
      </p>
    </div>
  );
}

function CohortRail({ cohorts }: { cohorts: PatchExposureRun["cohorts"] }) {
  const entries: [string, number][] = [
    ["Exposed", cohorts.exposed.length],
    ["Targeted", cohorts.targeted.length],
    ["Installing", cohorts.installing.length],
    ["Installed", cohorts.installed.length],
    ["Failed", cohorts.failed.length],
    ["Uncovered", cohorts.uncovered.length],
    ["Stale", cohorts.stale.length],
  ];
  // Unknown, not stale: shown beside the cohorts only when the run couldn't read the report.
  const reportUnavailable = cohorts.report_unavailable?.length ?? 0;
  if (reportUnavailable) entries.push(["Report unavailable", reportUnavailable]);
  // Exposed in software no quality update fixes: neither targeted nor uncovered by an expedite.
  const noFixingKb = cohorts.no_fixing_kb?.length ?? 0;
  if (noFixingKb) entries.push(["No fixing KB", noFixingKb]);

  return (
    <div className="patch-rail" aria-label="Patch exposure cohorts">
      {entries.map(([label, value]) => (
        <div className="patch-rail-pill" key={label}>
          <span>{label}</span>
          <strong>{value.toString()}</strong>
        </div>
      ))}
    </div>
  );
}

function CohortPanel({ title, ids, rows, names }: CohortPanelProps) {
  if (!ids.length) {
    return <p className="muted patch-empty-cohort">No devices in {title}.</p>;
  }

  return (
    <div className="stack" aria-label={`${title} devices`}>
      <p className="eyebrow">{title}</p>
      {ids.map((deviceId) => {
        const row = rows.get(deviceId);
        return (
          <details className="patch-device-details" key={deviceId}>
            <summary>
              <span>{row?.device_name ?? names?.[deviceId] ?? deviceId}</span>
              <span className="mono">{row?.client_state ? ` · ${row.client_state}` : ""}</span>
            </summary>
            <div className="patch-device-grid">
              <p className="mono">AAD device ID: {deviceId}</p>
              <p>State: {row?.client_state ?? "—"}</p>
              <p>Substate: {row?.client_substate ?? "—"}</p>
              <p>Last check-in: {row?.last_check_in ? new Date(row.last_check_in).toLocaleString() : "—"}</p>
              <p>Hex error code: {row?.hex_error_code ?? "—"}</p>
            </div>
          </details>
        );
      })}
    </div>
  );
}

function DeltaPanel({ delta }: { delta: PatchExposureDelta }) {
  const rows: [string, string[]][] = [
    ["newly exposed", delta.newly_exposed],
    ["newly covered", delta.newly_covered],
    ["newly installed", delta.newly_installed],
    ["newly failed", delta.newly_failed],
    ["no longer exposed", delta.no_longer_exposed],
    ["became stale", delta.became_stale],
  ];

  return (
    <details className="card pad patch-delta" open>
      <summary>Prior-run delta</summary>
      <p className="patch-delta-meta">run {delta.run_id} · observed {formatDate(delta.observed_at)}</p>
      {rows.map(([label, values]) => (
        <p key={label}>
          <strong>{label}</strong>: {values.length ? values.map((id) => delta.device_labels?.[id] ?? id).join(", ") : "none"}
        </p>
      ))}
    </details>
  );
}

function buildOptionsByKind(
  options: PatchExposureOptions | null,
  cves: ScenarioCve[] | null,
  kind: ExposureTargetKind,
): (PatchExposureRecommendation | ScenarioCve)[] {
  return kind === "cve" ? cves ?? [] : options?.recommendations ?? [];
}

export function PatchExposureView({ cveList, onOpenView }: PatchExposureViewProps) {
  const { load: loadCves, cves } = cveList;
  const [options, setOptions] = useState<PatchExposureOptions | null>(null);
  const [history, setHistory] = useState<PatchExposureRun[]>([]);
  const [current, setCurrent] = useState<PatchExposureRun | null>(null);

  const [kind, setKind] = useState<"cve" | "recommendation">("cve");
  // The target last chosen (or restored); the one run is ``target``, below.
  const [chosen, setChosen] = useState("");
  const [notify, setNotify] = useState<NotifyMode>(DEFAULT_NOTIFY_MODE);

  const [busy, setBusy] = useState<"load" | "run" | null>(null);
  const [reload, setReload] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => { loadCves(); }, [loadCves]);

  useEffect(() => {
    let active = true;
    const bootstrap = async () => {
      setBusy("load");
      setError(null);
      try {
        const [loadedOptions, loadedHistory] = await Promise.all([
          portalApi.patchExposureOptions(),
          portalApi.patchExposureHistory(),
        ]);
        if (!active) return;
        const restored = readStoredPatchExposureViewState();
        const restoredKind =
          restored?.kind === "cve" || restored?.kind === "recommendation" ? restored.kind : "cve";
        // The CVE targets may still be reading: the target is checked against them as
        // they arrive (``target``, below).
        const restoredTarget = restored?.kind === restoredKind ? restored.target : "";

        setOptions(loadedOptions);
        setHistory(loadedHistory);
        setKind(restoredKind);
        setChosen(restoredTarget);
        setNotify(restored?.notify === "per_event" ? "per_event" : DEFAULT_NOTIFY_MODE);

        const restoredRun = loadedHistory.find((run) => run.run_id === restored?.runId) ?? null;
        const defaultRun = restoredRun ?? loadedHistory[0] ?? null;
        setCurrent(defaultRun);
        writeStoredPatchExposureViewState({
          kind: restoredKind,
          target: restoredTarget,
          notify: restored?.notify === "per_event" ? "per_event" : DEFAULT_NOTIFY_MODE,
          runId: defaultRun?.run_id ?? "",
        });
      } catch (cause) {
        if (active) {
          setError(cause instanceof Error ? cause.message : "Failed to load patch exposure data");
        }
      } finally {
        if (active) setBusy(null);
      }
    };

    if (!options) void bootstrap();
    return () => {
      active = false;
    };
  }, [options, reload]);

  const available = useMemo(() => buildOptionsByKind(options, cves, kind as ExposureTargetKind), [cves, kind, options]);
  // Every target arrives in one list; the search narrows it here.
  const [query, setQuery] = useState("");
  const matchesQuery = (option: (typeof available)[number], text: string) =>
    optionLabel(option, kind).toLowerCase().includes(text.trim().toLowerCase());
  const shown = available.filter((option) => matchesQuery(option, query));
  // The chosen target while it is one of the targets; otherwise, unless a search narrows
  // them, the first: none chosen yet, a stored one the tenant no longer has, or a CVE
  // list that arrived after the page.
  const target = available.some((option) => option.id === chosen) ? chosen : query ? "" : (available[0]?.id ?? "");

  function selectTarget(next: string) {
    setChosen(next);
    writeStoredPatchExposureViewState({ kind, target: next, notify, runId: current?.run_id ?? "" });
  }

  const reportRows = useMemo(() => {
    if (!current) return new Map<string, DeviceRow>();
    return new Map(current.report_rows.map((row) => [row.aad_device_id, row]));
  }, [current]);

  async function runExposure() {
    if (!target) return;
    setBusy("run");
    setMessage(null);
    setError(null);
    try {
      const next = await portalApi.patchExposureRun(target, kind, notify);
      setHistory((previous) => [next, ...previous.filter((candidate) => candidate.run_id !== next.run_id)]);
      setCurrent(next);
      writeStoredPatchExposureViewState({
        kind,
        target,
        notify,
        runId: next.run_id,
      });
      setMessage(`${next.notifications_recorded.toString()} notification${next.notifications_recorded === 1 ? "" : "s"} recorded.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Patch exposure run failed");
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="view-shell" aria-labelledby="patch-exposure-title">
      <ViewHeader
        eyebrow="Patch exposure brief · read only"
        title="Where is this tenant still exposed?"
        titleId="patch-exposure-title"
        description="Correlate Defender exposure with Intune rollout intent, then inspect urgency, cohort health, prior-run delta, and failed or uncovered devices."
        summary={current ? <><strong>{current.cohorts.exposed.length}</strong> exposed · <strong>{current.cohorts.failed.length}</strong> failed · {sentenceCase(current.urgency.level)}</> : undefined}
      />

      <div className="stack">
        {busy === "load" && !options ? <LoadingState title="Loading patch exposure…">Reading targets and retained run history.</LoadingState> : null}
        {error ? <MessageBar variant="error" title="Patch exposure unavailable." action={!options ? <Button variant="outline" onClick={() => setReload((value) => value + 1)}>Retry</Button> : undefined}>{error} Review the selected target and retry.</MessageBar> : null}
        {message ? <MessageBar variant="success" title="Patch exposure record updated.">{message}</MessageBar> : null}
        {kind === "cve" && cveList.error ? (
          <MessageBar variant="error" title="The CVE list didn't load." action={<Button variant="outline" onClick={cveList.readAgain}>Read again</Button>}>
            {`${cveList.error} Recommendations don't depend on it.`}
          </MessageBar>
        ) : null}
        {kind === "cve" ? <CveListStatus list={cveList} /> : null}

        <div className="card pad chooser-card patch-controls">
          <label className="field">
            Target type
            <select
              value={kind}
              onChange={(event) => {
                const next = event.target.value as "cve" | "recommendation";
                const nextOptions = buildOptionsByKind(options, cves, next);
                setKind(next);
                setQuery("");
                setChosen(nextOptions[0]?.id ?? "");
                setNotify(notify);
                setError(null);
                writeStoredPatchExposureViewState({
                  kind: next,
                  target: nextOptions[0]?.id ?? "",
                  notify,
                  runId: "",
                });
              }}
            >
              <option value="cve">CVE</option>
              <option value="recommendation">Recommendation</option>
            </select>
          </label>

          <label className="field">
            Find a target
            <input
              type="search"
              aria-label="Find a target"
              value={query}
              placeholder={kind === "cve" ? "CVE ID" : "recommendation or CVE"}
              autoComplete="off"
              spellCheck={false}
              disabled={!available.length}
              onChange={(event) => {
                const text = event.target.value;
                setQuery(text);
                const matching = available.filter((option) => matchesQuery(option, text));
                if (!matching.some((option) => option.id === target)) selectTarget(matching[0]?.id ?? "");
              }}
            />
            <span className="hint">{shown.length} of {available.length}</span>
          </label>

          <label className="field">
            Target
            <select
              value={target}
              onChange={(event) => selectTarget(event.target.value)}
              disabled={!shown.length}
            >
              {shown.length ? (
                shown.map((option) => (
                  <option value={option.id} key={option.id}>
                    {optionLabel(option, kind)}
                  </option>
                ))
              ) : (
                <option value="">{available.length ? "No target matches" : kind === "cve" && cves === null ? "Reading the tenant's CVEs…" : "No options available"}</option>
              )}
            </select>
          </label>

          <label className="field">
            Notify
            <select
              value={notify}
              onChange={(event) => {
                const nextNotify = event.target.value as NotifyMode;
                setNotify(nextNotify);
                writeStoredPatchExposureViewState({
                  kind,
                  target,
                  notify: nextNotify,
                  runId: current?.run_id ?? "",
                });
              }}
            >
              <option value="digest">Digest</option>
              <option value="per_event">Per event</option>
            </select>
          </label>

          <Button
            variant="primary"
            busy={busy === "run"}
            disabled={busy !== null || !target}
            onClick={() => void runExposure()}
          >
            Run patch exposure brief
          </Button>
          <Button
            variant="outline"
            onClick={() => onOpenView("remediate")}
          >
            Open governed remediation
          </Button>
        </div>

        {history.length ? (
          <div className="card pad">
            <p className="eyebrow">History</p>
            <div className="patch-history">
              {history.map((run) => (
                <button
                  type="button"
                  className={`patch-history-item ${current?.run_id === run.run_id ? "active" : ""}`}
                  key={run.run_id}
                  onClick={() => {
                    setCurrent(run);
                    writeStoredPatchExposureViewState({
                      kind,
                      target,
                      notify,
                      runId: run.run_id,
                    });
                  }}
                >
                  <span>{run.target_id}</span>
                  <span className="mono">{formatDate(run.observed_at)}</span>
                  <Badge variant={run.urgency.level.toLowerCase().includes("act") ? "error" : "warning"}>{sentenceCase(run.urgency.level)}</Badge>
                </button>
              ))}
            </div>
          </div>
        ) : null}

        {!history.length && options ? (
          <EmptyState title="No patch exposure runs" action={<Button variant="primary" disabled={!target} onClick={() => void runExposure()}>Run first exposure brief</Button>}>
            Run this object once to establish the baseline for prior-run comparison.
          </EmptyState>
        ) : null}

        {current ? (
          <div className="stack" aria-live="polite">
            <div className="card verdict">
              <p className="question mono">
                {current.target_id} · {sentenceCase(current.target_kind)} · source {current.source}
              </p>
              <p className="answer">{current.urgency.summary}</p>
            </div>

            <FreshnessBanner run={current} />
            <UrgencyBanner urgency={current.urgency} />
            <CohortRail cohorts={current.cohorts} />
            {current.cohorts.no_fixing_kb?.length ? (
              <MessageBar variant="warning" title={`No Windows quality update fixes ${current.target_id} on ${current.cohorts.no_fixing_kb.length.toString()} device${current.cohorts.no_fixing_kb.length === 1 ? "" : "s"}.`}>
                {`Defender names no fixing KB there${current.unfixed_software ? `: it reports the CVE in ${current.unfixed_software}` : ""}. Update that software; an expedite can't fix it.`}
              </MessageBar>
            ) : null}
            {current.cohorts.report_unavailable?.length ? (
              <MessageBar variant="info" title={`Deployment report unavailable for ${current.cohorts.report_unavailable.length.toString()} targeted device${current.cohorts.report_unavailable.length === 1 ? "" : "s"}.`}>
                Intune hasn't given msx deployment report rows for them yet, so their install state is unknown. They aren't counted as stale.
              </MessageBar>
            ) : null}

            {current.delta ? <DeltaPanel delta={current.delta} /> : (
              <div className="empty">No prior baseline available; delta starts from first run.</div>
            )}

            <div className="patch-drilldown">
              <div className="card pad">
                <CohortPanel title="Failed devices" ids={current.cohorts.failed} rows={reportRows} names={current.device_names} />
              </div>
              <div className="card pad">
                <CohortPanel title="Uncovered devices" ids={current.cohorts.uncovered} rows={reportRows} names={current.device_names} />
              </div>
              {current.cohorts.report_unavailable?.length ? (
                <div className="card pad">
                  <CohortPanel title="Report unavailable" ids={current.cohorts.report_unavailable} rows={reportRows} names={current.device_names} />
                </div>
              ) : null}
              {current.cohorts.no_fixing_kb?.length ? (
                <div className="card pad">
                  <CohortPanel title="No fixing KB" ids={current.cohorts.no_fixing_kb} rows={reportRows} names={current.device_names} />
                </div>
              ) : null}
            </div>

            <div className="card pad">
              <p className="eyebrow">Notifications · {sentenceCase(current.notification_mode)}</p>
              {current.notifications.length ? (
                current.notifications.map((line) => <p className="mono notification-line" key={line}>{line}</p>)
              ) : (
                <p className="muted">No notifications recorded for this run.</p>
              )}
            </div>

            <div className="card pad">
              <p className="eyebrow">Evidence receipts</p>
              {current.receipts.length ? (
                current.receipts.map((receipt) => (
                  <ReceiptCard receipt={receipt} key={receipt.call.url + receipt.claim} />
                ))
              ) : (
                <p className="muted">No receipts recorded for this run.</p>
              )}
            </div>
          </div>
        ) : null}
      </div>
    </section>
  );
}
