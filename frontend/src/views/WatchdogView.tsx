import { useEffect, useState } from "react";

import { portalApi } from "../api";
import { ReceiptCard } from "../components";
import { lastRunFailed, ranLabel } from "../jobs";
import { DEFAULT_NOTIFY_MODE } from "../types";
import type { ExpiryItem, NotifyMode, Ran, Recorded, WatchdogBrief, WatchdogWindow } from "../types";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  LoadingState,
  MessageBar,
  ViewHeader,
  type BadgeVariant,
  sentenceCase,
} from "../ui";

const severityVariant: Record<string, BadgeVariant> = {
  critical: "error",
  ok: "success",
};
const kindLabels: Record<ExpiryItem["kind"], string> = {
  apns: "Apple push certificate",
  vpp: "Volume purchasing token",
  dep: "Automated device enrollment token",
};
const stepVariant: Record<string, BadgeVariant> = {
  notice: "info",
  human_action: "warning",
  verification: "success",
};

function today(): string {
  return new Date().toISOString().slice(0, 10);
}

export function WatchdogView() {
  // null: the server's default runway, shown from /api/watchdog/defaults.
  const [withinDays, setWithinDays] = useState<number | null>(null);
  const [defaults, setDefaults] = useState<WatchdogWindow | null>(null);
  const [asOf, setAsOf] = useState<string>(today());
  const [notify, setNotify] = useState<NotifyMode>(DEFAULT_NOTIFY_MODE);
  const [brief, setBrief] = useState<(WatchdogBrief & Recorded & Partial<Ran>) | null>(null);
  // The page's last run is the server's: read it before saying none has run.
  const [lastLoaded, setLastLoaded] = useState(false);
  const [lastError, setLastError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    portalApi.watchdogDefaults().then((value) => { if (live) setDefaults(value); }, () => undefined);
    return () => { live = false; };
  }, []);

  // The last run, whoever ran it, so leaving the page loses nothing.
  useEffect(() => {
    let live = true;
    portalApi.watchdogLatest().then(
      (last) => { if (live && last) setBrief((current) => current ?? last); },
      (cause: unknown) => { if (live) setLastError(lastRunFailed(cause)); },
    ).finally(() => { if (live) setLastLoaded(true); });
    return () => { live = false; };
  }, []);

  async function run() {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const result = await portalApi.watchdogRun(withinDays, asOf || null, notify);
      setBrief(result);
      setMessage(`${result.notifications_recorded.toString()} notification${result.notifications_recorded === 1 ? "" : "s"} recorded — see Monitor › outbox.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Watchdog run failed");
    } finally {
      setBusy(false);
    }
  }

  const notices = brief ? brief.notify[notify] : [];
  const criticalCount = brief?.items.filter((item) => item.severity === "critical").length ?? 0;
  const notConfigured = brief?.not_configured ?? [];

  return (
    <section className="view-shell" aria-labelledby="watchdog-title">
      <ViewHeader
        eyebrow="Expiry watchdog · read only"
        title="What expires next?"
        titleId="watchdog-title"
        description="Review the Apple enrollment trust chain as a renewal runway. Each item retains its expiry receipt and a human renewal runbook; renewal itself stays a human action."
        summary={brief ? <><strong>{brief.items.length}</strong> expiring item{brief.items.length === 1 ? "" : "s"} · <strong>{criticalCount}</strong> critical{notConfigured.length ? <> · <strong>{notConfigured.length}</strong> not configured</> : null}</> : undefined}
      />

      <Card title="Watchdog options" actions={<Badge variant="info">Read only</Badge>}>
        <div className="object-controls panel">
          <Field label="Run as of"><input type="date" value={asOf} onChange={(event) => setAsOf(event.target.value)} /></Field>
          <Field label="Critical within (days)" hint={defaults && withinDays === null ? <>Default: {defaults.reason} <a href={defaults.source} target="_blank" rel="noreferrer">Source</a></> : undefined}><input type="number" min={0} value={withinDays ?? defaults?.within_days ?? ""} onChange={(event) => setWithinDays(event.target.value === "" ? null : Math.max(0, Number(event.target.value) || 0))} /></Field>
          <Field label="Notify">
            <select aria-label="Notify" value={notify} onChange={(event) => setNotify(event.target.value as NotifyMode)}>
              <option value="digest">Digest</option>
              <option value="per_event">Per event</option>
            </select>
          </Field>
          <Button variant="primary" busy={busy} onClick={() => void run()}>Run watchdog</Button>
        </div>
      </Card>

      {error ? <MessageBar variant="error" title="Watchdog run failed.">{error} Review this watchdog's date and cadence, then retry.</MessageBar> : null}
      {message ? <MessageBar variant="success" title="Watchdog record updated.">{message}</MessageBar> : null}
      {!brief && !lastLoaded ? <LoadingState title="Loading the last watchdog brief…">Checking for the last run.</LoadingState> : null}
      {lastError ? <MessageBar variant="warning" title="The last run didn't load.">{lastError} You can still run it again.</MessageBar> : null}
      {!brief && lastLoaded && !lastError ? (
        <EmptyState title="No expiry brief yet" action={<Button variant="primary" onClick={() => void run()}>Run first watchdog brief</Button>}>
          Run the watchdog to read current expiry evidence and record the selected notification cadence.
        </EmptyState>
      ) : null}
      {brief ? (
        <div className="stack result-stack" aria-live="polite">
          <Card title="Renewal runway" actions={<Badge variant={criticalCount ? "error" : "success"}>{criticalCount ? "Action required" : "Within policy"}</Badge>}>
            <div className="result-summary"><p>{brief.headline}</p><span>As of {brief.as_of} · critical within {brief.within_days} days</span></div>
            {brief.run_at ? <p className="muted">Run {ranLabel(brief.run_at, brief.run_by)}</p> : null}
            <div className="panel">{brief.headline_receipts.map((receipt) => <ReceiptCard receipt={receipt} key={receipt.claim} />)}</div>
          </Card>
          {brief.items.length ? (
            <div className="object-list watchdog-list">
              {brief.items.map((item) => (
                <Card
                  as="article"
                  title={item.name}
                  actions={<><Badge variant={severityVariant[item.severity] ?? "neutral"}>{sentenceCase(item.severity)}</Badge><Badge variant="neutral">{kindLabels[item.kind]}</Badge></>}
                  key={item.name}
                >
                  <div className="panel stack compact">
                    <p><strong>{item.days_remaining} days remaining</strong> · expires {item.expires_at.slice(0, 10)}</p>
                    <ReceiptCard receipt={item.receipt} />
                    <div className="runbook-list" aria-label={`${item.name} renewal runbook`}>
                      {item.renewal_runbook.map((step) => (
                        <div className="runbook-row" key={step.instruction}>
                          <Badge variant={stepVariant[step.kind] ?? "neutral"}>{sentenceCase(step.kind)}</Badge>
                          <div><p>{step.instruction}</p><ReceiptCard receipt={step.receipt} /></div>
                        </div>
                      ))}
                    </div>
                  </div>
                </Card>
              ))}
            </div>
          ) : (
            <MessageBar variant="success" title="No renewals in the selected runway.">Run again with a wider window when planning the next renewal cycle.</MessageBar>
          )}
          {notConfigured.length ? (
            <Card title="Not configured" actions={<Badge variant="neutral">{notConfigured.length}</Badge>}>
              <div className="object-list" aria-label="Not configured in the tenant">
                {notConfigured.map((absent) => (
                  <article className="finding" key={absent.kind}>
                    <h3><Badge variant="neutral">Not configured</Badge>{absent.name}</h3>
                    <p className="muted">{kindLabels[absent.kind]}: the tenant has none, so there is nothing to renew.</p>
                    <ReceiptCard receipt={absent.receipt} />
                  </article>
                ))}
              </div>
            </Card>
          ) : null}
          <Card title="Recorded notifications" actions={<Badge variant="info">{notify === "per_event" ? "Per event" : "Digest"}</Badge>}>
            <div className="panel stack compact">
              {notices.length ? notices.map((line) => <p className="code-line" key={line.text}>{line.text}</p>) : <p className="muted">No notification payloads were recorded for this run.</p>}
            </div>
          </Card>
        </div>
      ) : null}
    </section>
  );
}
