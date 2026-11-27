import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, portalApi } from "../api";
import { ReceiptCard } from "../components";
import { followJob, lastRunFailed, ranLabel, viaLatest } from "../jobs";
import type {
  ChangeBrief,
  FleetBaselineStatus,
  InventoryDataset,
  InventoryStatus,
  Job,
  NotifyMode,
  PostureBrief,
  PostureFinding,
  Recorded,
  SigninHistoryStatus,
} from "../types";
import { DEFAULT_NOTIFY_MODE } from "../types";
import {
  Badge,
  Button,
  buttonClassName,
  Card,
  EmptyState,
  Field,
  LoadingState,
  MessageBar,
  ViewHeader,
  type BadgeVariant,
  plural,
  sentenceCase,
} from "../ui";

const severityVariant: Record<string, BadgeVariant> = {
  critical: "error",
  high: "warning",
  medium: "info",
  low: "neutral",
};

function FindingRow({ finding, change }: { finding: PostureFinding; change?: "new" | "resolved" }) {
  return (
    <article className="finding">
      <h3>
        {change ? <Badge variant={change === "new" ? "error" : "success"}>{sentenceCase(change)}</Badge> : null}
        <Badge variant={severityVariant[finding.severity] ?? "neutral"}>{sentenceCase(finding.severity)}</Badge>
        <Badge variant="neutral">{sentenceCase(finding.area)}</Badge>
        {finding.headline}
      </h3>
      <p className="muted">{finding.detail}</p>
      {finding.receipts.map((receipt) => <ReceiptCard receipt={receipt} key={receipt.claim} />)}
    </article>
  );
}

function NotificationsFooter({ mode, lines }: { mode: NotifyMode; lines: string[] }) {
  return (
    <Card title="Recorded notifications" actions={<Badge variant="info">{mode === "per_event" ? "Per event" : "Digest"}</Badge>}>
      <div className="panel stack compact">
        {lines.length ? lines.map((line) => <p className="code-line" key={line}>{line}</p>) : <p className="muted">No notification payloads were recorded for this brief.</p>}
      </div>
    </Card>
  );
}

function baselineLabel(brief: ChangeBrief): string {
  return brief.baseline === "saved" && brief.baseline_saved_at
    ? `Your snapshot · ${new Date(brief.baseline_saved_at).toLocaleString()}`
    : "No baseline yet: save a snapshot";
}

function when(at: string | null): string {
  return at ? new Date(at).toLocaleString() : "Not yet";
}

// Owned: while msx catches up it keeps a day every 6 s to 100 s (the pilot tenant,
// 2026-10-27), so the card re-reads its status this often to show each one soon after.
// Each re-read is one database read and no call to Microsoft.
export const SIGNIN_HISTORY_POLL_MS = 10_000;

function soonest(times: (string | null)[]): string | null {
  return times.reduce<string | null>((first, at) => (at !== null && (first === null || Date.parse(at) < Date.parse(first)) ? at : first), null);
}

function due(at: string | null): boolean {
  return at !== null && Date.parse(at) <= Date.now();
}

/** When the card looks again: every poll while msx reads (never read yet, or a day is
 * due), else once the next read is due; null while paused or not kept. */
function nextLook(history: SigninHistoryStatus | null): number | null {
  const reader = history?.reader;
  if (!history?.keeping || !reader || reader.paused) return null;
  if (history.keepable_days === null && !reader.error) return SIGNIN_HISTORY_POLL_MS;
  if (history.next_read_at === null) return null;
  return Math.max(SIGNIN_HISTORY_POLL_MS, Date.parse(history.next_read_at) - Date.now());
}

interface CardError {
  title: string;
  detail: string;
}

function cardError(title: string, cause: unknown): CardError {
  return { title, detail: cause instanceof Error ? cause.message : "The server didn't answer." };
}

/** A card's status on the server: read when the card opens, again when ``look`` says
 * (ms from now; null: not until asked), on Refresh, and as ``change`` answers it. A
 * look that fails says so and is tried again when ``look`` says. */
function useFollowed<T>(load: () => Promise<T>, look: (status: T | null) => number | null, didntLoad: string) {
  const [status, setStatus] = useState<T | null>(null);
  const [error, setError] = useState<CardError | null>(null);
  const [busy, setBusy] = useState(false);
  // Counts looks that failed: each one schedules the next, as a new status would.
  const [missed, setMissed] = useState(0);

  useEffect(() => {
    let wanted = true;
    load().then(
      (loaded) => {
        if (wanted) setStatus(loaded);
      },
      (cause: unknown) => {
        if (wanted) setError(cardError(didntLoad, cause));
      },
    );
    return () => {
      wanted = false;
    };
  }, [load, didntLoad]);

  // The card follows the read rather than showing what it had when it opened.
  useEffect(() => {
    const wait = look(status);
    if (wait === null) return;
    let wanted = true;
    const timer = setTimeout(() => {
      load().then(
        (loaded) => {
          if (!wanted) return;
          // A look that worked answers a look that failed, not a refused change.
          setError((shown) => (shown?.title === didntLoad ? null : shown));
          setStatus(loaded);
        },
        (cause: unknown) => {
          if (!wanted) return;
          setError(cardError(didntLoad, cause));
          setMissed((count) => count + 1);
        },
      );
    }, wait);
    return () => {
      wanted = false;
      clearTimeout(timer);
    };
  }, [status, missed, load, look, didntLoad]);

  /** Answer the card with ``ask``'s status, or say ``failed`` and why. */
  async function change(ask: () => Promise<T>, failed: string) {
    setBusy(true);
    setError(null);
    try {
      setStatus(await ask());
    } catch (cause) {
      setError(cardError(failed, cause));
    } finally {
      setBusy(false);
    }
  }

  return { status, error, busy, change, refresh: () => change(load, didntLoad) };
}

const loadSigninHistory = () => portalApi.signinHistory();

/** The sign-in log read each night and kept, so a brief reads only today from Microsoft. */
function SigninHistoryCard() {
  const { status: history, error, busy, change, refresh } = useFollowed(loadSigninHistory, nextLook, "Sign-in history didn't load.");

  function keep(on: boolean) {
    return change(() => portalApi.keepSigninHistory(on), on ? "Sign-in history isn't kept." : "Sign-in history is still kept.");
  }

  const reader = history?.reader ?? null;
  const days = history?.window_days ? `${history.window_days.toString()} days` : "the days your tenant keeps";
  const badge = !history?.keeping
    ? <Badge variant="neutral">Not kept</Badge>
    : reader?.paused
      ? <Badge variant="warning">Paused</Badge>
      : <Badge variant="success">Kept nightly</Badge>;
  return (
    <Card title="Sign-in history" actions={history ? badge : null}>
      <div className="panel stack compact">
        {error ? <MessageBar variant="warning" title={error.title}>{error.detail}</MessageBar> : null}
        {history && !history.keeping ? (
          <>
            <p className="muted">
              Each brief reads {days} of sign-ins from Microsoft, which can take minutes or not answer at all.
              Keep them instead: msx reads each day&apos;s sign-ins a day after it ends and keeps its Conditional
              Access failures, so a brief reads only yesterday and today from Microsoft. The nightly read acts as you.
            </p>
            <div><Button variant="primary" busy={busy} disabled={busy} onClick={() => void keep(true)}>Keep sign-in history</Button></div>
          </>
        ) : null}
        {history?.keeping && reader ? (
          <>
            {reader.paused ? (
              <MessageBar variant="warning" title="The nightly read is paused." action={<Button variant="outline" busy={busy} disabled={busy} onClick={() => void keep(true)}>Keep it as you</Button>}>
                {reader.paused}
              </MessageBar>
            ) : null}
            {reader.error ? <MessageBar variant="warning" title="The last nightly read failed.">{reader.error} msx tries again within the hour.</MessageBar> : null}
            {history.failing.length ? (
              <MessageBar variant="info" title={`Microsoft didn't answer for ${history.failing.length.toString()} day${history.failing.length === 1 ? "" : "s"}.`}>
                msx reads {history.failing.length === 1 ? "it" : "them"} again from {when(soonest(history.failing.map((day) => day.retry_at)))}; until then a brief reads {history.failing.length === 1 ? "that day" : "those days"} from Microsoft.
              </MessageBar>
            ) : null}
            <div className="essentials">
              <dl><dt>Read as</dt><dd>{reader.name}</dd></dl>
              <dl><dt>Days kept</dt><dd>{history.kept_days.toString()} of {history.keepable_days?.toString() ?? "…"}</dd></dl>
              <dl><dt>Last read</dt><dd>{when(history.last_read_at)}</dd></dl>
              <dl><dt>Next read</dt><dd>{reader.paused ? "Paused" : due(history.next_read_at) ? "Now" : when(history.next_read_at)}</dd></dl>
            </div>
            <p className="muted">msx reads the days it hasn&apos;t kept in the background, newest first. Stopping lets go of the days it kept.</p>
            <div className="object-controls">
              <Button variant="outline" busy={busy} disabled={busy} onClick={() => void refresh()}>Refresh</Button>
              <Button variant="outline" busy={busy} disabled={busy} onClick={() => void keep(false)}>Stop keeping</Button>
            </div>
          </>
        ) : null}
      </div>
    </Card>
  );
}

const INVENTORY_NAMES: Record<string, string> = {
  devices: "Intune devices",
  vulnerabilities: "Defender vulnerabilities",
  software: "Defender software",
};

/** When the inventory card looks again: every poll while a read is due (it may wait
 * minutes on Microsoft's export), else once the next read is; null while paused or off. */
function nextInventoryLook(inventory: InventoryStatus | null): number | null {
  if (!inventory?.keeping || !inventory.syncer || inventory.syncer.paused) return null;
  const next = soonest(Object.values(inventory.datasets).map((dataset) => dataset.next_at));
  if (next === null) return null;
  return Math.max(SIGNIN_HISTORY_POLL_MS, Date.parse(next) - Date.now());
}

function produced(dataset: InventoryDataset): string {
  if (dataset.produced_at === null) return "Not yet";
  const at = when(dataset.produced_at);
  // INV-11: neither Intune's export nor Defender's says how old it is, so msx names
  // when it asked.
  return `Asked ${at}`;
}

function InventoryDatasetRow({ name, dataset, paused }: { name: string; dataset: InventoryDataset; paused: boolean }) {
  const label = INVENTORY_NAMES[name] ?? name;
  return (
    <article className="finding">
      <h3>{label}</h3>
      {dataset.error ? (
        <MessageBar variant="warning" title={`The last read of ${label.toLowerCase()} failed.`}>
          {dataset.error.replace(/\.?$/, ".")} {dataset.rows === null ? "" : "msx keeps what it read before. "}
          {paused ? "" : `It tries again from ${when(dataset.next_at)}.`}
        </MessageBar>
      ) : null}
      <div className="essentials">
        <dl><dt>Rows</dt><dd>{dataset.rows === null ? "None yet" : dataset.rows.toLocaleString()}</dd></dl>
        <dl><dt>As of</dt><dd>{produced(dataset)}</dd></dl>
        <dl><dt>Read</dt><dd>{dataset.read_at === null ? "Not yet" : `${when(dataset.read_at)} · ${(dataset.seconds ?? 0).toString()} s, ${plural(dataset.requests ?? 0, "request")}`}</dd></dl>
        <dl><dt>Changes</dt><dd>{dataset.changes === null ? "None yet" : dataset.changes.toLocaleString()}</dd></dl>
        <dl><dt>Next read</dt><dd>{paused ? "Paused" : due(dataset.next_at) ? "Now" : when(dataset.next_at)}</dd></dl>
      </div>
    </article>
  );
}

const loadInventory = () => portalApi.inventory();

/** The fleet's inventory kept in msx, read from Microsoft on a cadence (INV-1, INV-11). */
function InventoryCard() {
  const { status: inventory, error, busy, change, refresh } = useFollowed(loadInventory, nextInventoryLook, "Inventory sync didn't load.");

  function keep(on: boolean) {
    return change(() => portalApi.keepInventory(on), on ? "Inventory isn't synced." : "Inventory is still synced.");
  }

  const syncer = inventory?.syncer ?? null;
  const every = inventory ? `${inventory.cadence_hours.toString()} hours` : "";
  const badge = !inventory?.keeping
    ? <Badge variant="neutral">Not synced</Badge>
    : syncer?.paused
      ? <Badge variant="warning">Paused</Badge>
      : <Badge variant="success">{`Every ${every}`}</Badge>;
  return (
    <Card title="Inventory sync" actions={inventory ? badge : null}>
      <div className="panel stack compact">
        {error ? <MessageBar variant="warning" title={error.title}>{error.detail}</MessageBar> : null}
        {inventory && !inventory.keeping ? (
          <>
            <p className="muted">
              msx asks Microsoft for the fleet each time a screen needs it. Sync it instead: every {every} msx asks
              Intune for its All devices export and Defender for its vulnerabilities and software, and keeps them, with
              what changed between reads for {inventory.changes_kept_days.toString()} days. The sync acts as you.
            </p>
            <div><Button variant="primary" busy={busy} disabled={busy} onClick={() => void keep(true)}>Sync inventory</Button></div>
          </>
        ) : null}
        {inventory?.keeping && syncer ? (
          <>
            {syncer.paused ? (
              <MessageBar variant="warning" title="The inventory sync is paused." action={<Button variant="outline" busy={busy} disabled={busy} onClick={() => void keep(true)}>Sync it as you</Button>}>
                {syncer.paused}
              </MessageBar>
            ) : null}
            <div className="essentials">
              <dl><dt>Read as</dt><dd>{syncer.name}</dd></dl>
              <dl><dt>Since</dt><dd>{when(syncer.since)}</dd></dl>
              <dl><dt>Changes kept</dt><dd>{`${inventory.changes_kept_days.toString()} days`}</dd></dl>
            </div>
            {Object.entries(inventory.datasets).map(([name, dataset]) => (
              <InventoryDatasetRow key={name} name={name} dataset={dataset} paused={syncer.paused !== null} />
            ))}
            <p className="muted">A read that fails keeps what msx read before. Stopping lets go of everything kept.</p>
            <div className="object-controls">
              <a className={buttonClassName("outline")} href="#/inventory">Open the inventory</a>
              <Button variant="outline" busy={busy} disabled={busy} onClick={() => void refresh()}>Refresh</Button>
              <Button variant="outline" busy={busy} disabled={busy} onClick={() => void keep(false)}>Stop syncing</Button>
            </div>
          </>
        ) : null}
      </div>
    </Card>
  );
}

type BaselineState = "loading" | "ready" | "error";

type Brief = (PostureBrief & Recorded) | (ChangeBrief & Recorded);

/** When the brief shown ran, and who ran it. */
interface RanBrief {
  at: string;
  by: string | null;
}

export function FleetView() {
  const [notify, setNotify] = useState<NotifyMode>(DEFAULT_NOTIFY_MODE);
  const [posture, setPosture] = useState<(PostureBrief & Recorded) | null>(null);
  const [changes, setChanges] = useState<(ChangeBrief & Recorded) | null>(null);
  const [baseline, setBaseline] = useState<FleetBaselineStatus | null>(null);
  const [baselineState, setBaselineState] = useState<BaselineState>("loading");
  const [message, setMessage] = useState<string | null>(null);
  const [baselineError, setBaselineError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"posture" | "changes" | "snapshot" | null>(null);
  const [progress, setProgress] = useState<string | null>(null);
  const [ran, setRan] = useState<RanBrief | null>(null);
  // The page's last brief is the server's: read it before saying none has run.
  const [lastLoaded, setLastLoaded] = useState(false);
  const [lastError, setLastError] = useState<string | null>(null);
  const baselineLoadGeneration = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  /** A brief or snapshot reads the whole tenant, its sign-in log included, so the server
   * runs it as a job: follow it to its result, or throw what it failed with. */
  async function finished<T>(
    started: Job<T>,
    label: string,
    poll: (jobId: string) => Promise<Job<T>> = (jobId) => portalApi.fleetJob<T>(jobId),
  ): Promise<{ result: T; job: Job<T> } | null> {
    const job = await followJob(
      started,
      poll,
      (seconds) => setProgress(`${label} — running for ${seconds.toString()} s.`),
      () => mountedRef.current,
    );
    setProgress(null);
    if (!mountedRef.current) return null;
    if (job.status === "failed" || job.result === null) {
      throw new ApiError(job.error ?? "The server couldn't finish it.", job.error_status);
    }
    return { result: job.result, job };
  }

  function show(job: Job<Brief>, result: Brief) {
    if (job.kind === "fleet-changes") {
      setPosture(null);
      setChanges(result as ChangeBrief & Recorded);
    } else {
      setChanges(null);
      setPosture(result as PostureBrief & Recorded);
    }
    setRan({ at: job.finished_at ?? job.started_at, by: job.started_by_name ?? null });
  }

  // The last brief, whoever ran it: shown when it is done, followed while it runs, so
  // leaving the page (or opening it elsewhere) loses nothing.
  useEffect(() => {
    const wanted = () => mountedRef.current;
    void (async () => {
      let last: Job<Brief> | null = null;
      try {
        last = await portalApi.fleetLatest();
      } catch (cause) {
        // The page still runs briefs; it says it couldn't show the last one.
        if (wanted()) setLastError(lastRunFailed(cause));
      }
      if (!wanted()) return;
      setLastLoaded(true);
      if (last === null) return;
      const who = last.started_by_name ? ` by ${last.started_by_name}` : "";
      try {
        if (last.status === "running") setBusy(last.kind === "fleet-changes" ? "changes" : "posture");
        const done = await finished(last, `Brief started${who}`, viaLatest(() => portalApi.fleetLatest()));
        if (done) show(done.job, done.result);
      } catch (cause) {
        if (wanted()) {
          setActionError(`The last brief${who} didn't finish: ${cause instanceof Error ? cause.message : "the server couldn't finish it."}`);
        }
      } finally {
        if (wanted()) setBusy((current) => (current === "snapshot" ? current : null));
      }
    })();
    // Once per page open.
  }, []);

  const loadBaseline = useCallback(async () => {
    const generation = ++baselineLoadGeneration.current;
    setBaselineState("loading");
    setBaselineError(null);
    try {
      const loaded = await portalApi.fleetBaseline();
      if (generation !== baselineLoadGeneration.current) return;
      setBaseline(loaded);
      setBaselineState("ready");
    } catch (cause) {
      if (generation !== baselineLoadGeneration.current) return;
      setBaseline(null);
      setBaselineState("error");
      setBaselineError(cause instanceof Error ? cause.message : "Fleet baseline unavailable");
    }
  }, []);

  useEffect(() => {
    void Promise.resolve().then(loadBaseline);
    return () => {
      baselineLoadGeneration.current += 1;
    };
  }, [loadBaseline]);

  function recordedNote(recorded: number): string {
    return `${recorded.toString()} notification${recorded === 1 ? "" : "s"} recorded — see Monitor › outbox.`;
  }

  async function run(kind: "posture" | "changes") {
    setBusy(kind);
    setActionError(null);
    setMessage(null);
    try {
      const done = kind === "posture"
        ? await finished<Brief>(await portalApi.fleetRunPosture(notify), "Reading the tenant for the posture brief")
        : await finished<Brief>(await portalApi.fleetRunChanges(notify), "Reading the tenant for the change brief");
      if (!done) return;
      show(done.job, done.result);
      setMessage(recordedNote(done.result.notifications_recorded));
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Fleet run failed");
    } finally {
      setProgress(null);
      setBusy(null);
    }
  }

  async function saveSnapshot() {
    setBusy("snapshot");
    setActionError(null);
    setMessage(null);
    try {
      const done = await finished(await portalApi.fleetSaveSnapshot(), "Reading the tenant for the snapshot");
      if (!done) return;
      const saved = done.result;
      baselineLoadGeneration.current += 1;
      setBaseline({ baseline: "saved", baseline_saved_at: saved.saved_at, findings: saved.findings });
      setBaselineState("ready");
      setBaselineError(null);
      setMessage("Snapshot saved as the reconciliation baseline — run the change brief to reconcile.");
    } catch (cause) {
      setActionError(cause instanceof Error ? cause.message : "Snapshot save failed");
    } finally {
      setProgress(null);
      setBusy(null);
    }
  }

  const activeBrief = posture ?? changes;
  const resultCount = posture
    ? posture.findings.length
    : changes
      ? changes.new_findings.length + changes.resolved_findings.length
      : 0;

  return (
    <section className="view-shell" aria-labelledby="fleet-title">
      <ViewHeader
        eyebrow="Fleet brief · read only"
        title="What changed in the fleet?"
        titleId="fleet-title"
        description="Join drift, exposure, software, and access failures into a prioritized posture brief, or reconcile the net change against a saved snapshot."
        summary={activeBrief ? <><strong>{resultCount}</strong> finding{resultCount === 1 ? "" : "s"} · <strong>{activeBrief.notify === "per_event" ? "Per event" : "Digest"}</strong> notifications</> : undefined}
      />

      <Card title="Brief options" actions={<Badge variant="info">Read only</Badge>}>
        <div className="object-controls panel">
          <Field label="Notify">
            <select aria-label="Notify" value={notify} onChange={(event) => setNotify(event.target.value as NotifyMode)}>
              <option value="digest">Digest</option>
              <option value="per_event">Per event</option>
            </select>
          </Field>
          <Button variant="primary" busy={busy === "posture"} disabled={busy !== null} onClick={() => void run("posture")}>Run posture brief</Button>
          <Button variant="secondary" busy={busy === "changes"} disabled={busy !== null} onClick={() => void run("changes")}>Run change brief</Button>
          <Button variant="outline" busy={busy === "snapshot"} disabled={busy !== null} onClick={() => void saveSnapshot()}>Save snapshot</Button>
        </div>
      </Card>

      <SigninHistoryCard />

      <InventoryCard />

      {baselineState === "loading" ? <LoadingState title="Loading fleet baseline…">Checking the reconciliation point.</LoadingState> : null}
      {baselineState === "error" ? (
        <MessageBar variant="warning" title="Baseline unavailable." action={<Button variant="outline" onClick={() => void loadBaseline()}>Retry baseline</Button>}>
          {baselineError} Posture briefs still work, but change reconciliation needs a baseline.
        </MessageBar>
      ) : null}
      {baselineState === "ready" ? (
        <div className="essentials fleet-baseline">
          <dl><dt>Baseline</dt><dd>{baseline?.baseline === "saved" ? "Saved snapshot" : "No baseline yet: save a snapshot"}</dd></dl>
          <dl><dt>Saved</dt><dd>{baseline?.baseline_saved_at ? new Date(baseline.baseline_saved_at).toLocaleString() : "Not yet"}</dd></dl>
          <dl><dt>Findings</dt><dd>{baseline?.findings ?? "Recomputed on run"}</dd></dl>
        </div>
      ) : null}

      {progress ? <LoadingState title={progress}>The brief appears here when the server finishes.</LoadingState> : null}
      {actionError ? <MessageBar variant="error" title="Fleet action failed.">{actionError} Review the options on this brief and retry.</MessageBar> : null}
      {message ? <MessageBar variant="success" title="Fleet record updated.">{message}</MessageBar> : null}
      {lastError ? <MessageBar variant="warning" title="The last run didn't load.">{lastError} You can still run it again.</MessageBar> : null}
      {baselineState === "ready" && lastLoaded && !lastError && !activeBrief && !progress ? (
        <EmptyState title="No fleet brief has been run" action={<Button variant="primary" onClick={() => void run("posture")}>Run first posture brief</Button>}>
          Start with current posture, then save a snapshot before using the change brief.
        </EmptyState>
      ) : null}
      {posture ? (
        <div className="stack result-stack" aria-live="polite">
          <Card title="Posture summary" actions={<Badge variant={posture.findings.length ? "warning" : "success"}>{posture.findings.length ? "Review needed" : "No findings"}</Badge>}>
            <p className="result-headline">{posture.headline}</p>
            {ran ? <p className="muted">Run {ranLabel(ran.at, ran.by)}</p> : null}
          </Card>
          {posture.findings.length ? <Card title="Findings">{posture.findings.map((finding) => <FindingRow finding={finding} key={finding.headline} />)}</Card> : null}
          <NotificationsFooter mode={posture.notify} lines={posture.notifications} />
        </div>
      ) : null}
      {changes ? (
        <div className="stack result-stack" aria-live="polite">
          <Card title="Change summary" actions={<Badge variant={resultCount ? "warning" : "success"}>{resultCount ? "Changes found" : "No net change"}</Badge>}>
            <div className="result-summary"><p>{changes.headline}</p><span>Compared with {baselineLabel(changes)}</span></div>
            {ran ? <p className="muted">Run {ranLabel(ran.at, ran.by)}</p> : null}
          </Card>
          {resultCount ? (
            <Card title="Reconciled findings">
              {changes.new_findings.map((finding) => <FindingRow finding={finding} change="new" key={finding.headline} />)}
              {changes.resolved_findings.map((finding) => <FindingRow finding={finding} change="resolved" key={finding.headline} />)}
            </Card>
          ) : null}
          <NotificationsFooter mode={changes.notify} lines={changes.notifications} />
        </div>
      ) : null}
    </section>
  );
}
