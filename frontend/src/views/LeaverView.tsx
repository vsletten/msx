import { useCallback, useEffect, useRef, useState } from "react";

import { portalApi } from "../api";
import { ReceiptCard } from "../components";
import { lastRunFailed, ranLabel } from "../jobs";
import type { LeaverPickerItem, LeaverRun, NotifyMode, Ran } from "../types";
import { DEFAULT_NOTIFY_MODE } from "../types";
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
} from "../ui";

type LoadState = "loading" | "ready" | "error";

const reportStatusPresentation: Record<LeaverRun["status"], { label: string; variant: BadgeVariant }> = {
  clean: { label: "Access removed", variant: "success" },
  residual: { label: "Residual access", variant: "error" },
  not_found: { label: "User not found", variant: "info" },
  incomplete: { label: "Partly checked", variant: "warning" },
};

export function LeaverView() {
  const [users, setUsers] = useState<LeaverPickerItem[]>([]);
  const [selected, setSelected] = useState("");
  // Every disabled account arrives in one list; the search narrows it here.
  const [query, setQuery] = useState("");
  const needle = query.trim().toLowerCase();
  const shown = needle ? users.filter((user) => user.upn.toLowerCase().includes(needle) || user.name.toLowerCase().includes(needle)) : users;
  const [notify, setNotify] = useState<NotifyMode>(DEFAULT_NOTIFY_MODE);
  const [report, setReport] = useState<(LeaverRun & Partial<Ran>) | null>(null);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastError, setLastError] = useState<string | null>(null);
  const loadGeneration = useRef(0);

  const loadUsers = useCallback(async () => {
    const generation = ++loadGeneration.current;
    setLoadState("loading");
    setError(null);
    try {
      const loaded = await portalApi.leaverUsers();
      if (generation !== loadGeneration.current) return;
      setUsers(loaded);
      setSelected((current) => current && loaded.some((user) => user.upn === current) ? current : (loaded[0]?.upn ?? ""));
      setLoadState("ready");
    } catch (cause) {
      if (generation !== loadGeneration.current) return;
      setUsers([]);
      setLoadState("error");
      setError(cause instanceof Error ? cause.message : "Leaver picker failed");
    }
  }, []);

  useEffect(() => {
    void Promise.resolve().then(loadUsers);
    return () => {
      loadGeneration.current += 1;
    };
  }, [loadUsers]);

  // The last run, whoever ran it, so leaving the page loses nothing.
  useEffect(() => {
    let wanted = true;
    portalApi.leaverLatest().then((last) => {
      if (!wanted || last === null) return;
      setReport((current) => current ?? last);
      setSelected((current) => current || last.upn);
    }).catch((cause: unknown) => {
      if (wanted) setLastError(lastRunFailed(cause));
    });
    return () => {
      wanted = false;
    };
  }, []);

  async function run() {
    if (!selected) return;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const result = await portalApi.leaverRun(selected, notify);
      setReport(result);
      setMessage(`${result.notifications_recorded.toString()} notification${result.notifications_recorded === 1 ? "" : "s"} recorded — see Monitor › outbox.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Leaver assurance failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="view-shell" aria-labelledby="leaver-title">
      <ViewHeader
        eyebrow="Leaver assurance · Graph GET only"
        title="Did the leaver actually lose access?"
        titleId="leaver-title"
        description="Re-read account, sessions, sign-ins, groups, app assignments, licenses, and managed devices against the offboard time. Every surface retains a Microsoft Learn receipt."
        summary={report ? <><strong>{report.surfaces.length}</strong> surfaces checked · <strong>{report.residual_count}</strong> residual</> : undefined}
      />

      {loadState === "loading" ? <LoadingState title="Loading offboarded users…">Reading available assurance subjects.</LoadingState> : null}
      {loadState === "error" ? (
        <MessageBar variant="error" title="Offboarded users unavailable." action={<Button variant="outline" onClick={() => void loadUsers()}>Retry</Button>}>
          {error} Retry before running assurance.
        </MessageBar>
      ) : null}
      {loadState === "ready" && users.length === 0 ? (
        <EmptyState title="No offboarded users" action={<Button variant="primary" onClick={() => void loadUsers()}>Refresh users</Button>}>
          Refresh after an offboarded user is available in this tenant.
        </EmptyState>
      ) : null}
      {loadState === "ready" && users.length ? (
        <Card title="Assurance object" actions={<Badge variant="info">Read only</Badge>}>
          <div className="object-controls panel">
            <Field label="Find an offboarded user" hint={`${String(shown.length)} of ${String(users.length)} disabled account${users.length === 1 ? "" : "s"}`}>
              <input
                type="search"
                aria-label="Find an offboarded user"
                value={query}
                placeholder="name or user@domain"
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => {
                  const next = event.target.value.trim().toLowerCase();
                  const matching = next ? users.filter((user) => user.upn.toLowerCase().includes(next) || user.name.toLowerCase().includes(next)) : users;
                  setQuery(event.target.value);
                  if (!matching.some((user) => user.upn === selected)) { setSelected(matching[0]?.upn ?? ""); setReport(null); setMessage(null); }
                }}
              />
            </Field>
            <Field label="Offboarded user">
              <select aria-label="Offboarded user" value={selected} disabled={!shown.length} onChange={(event) => { setSelected(event.target.value); setReport(null); setMessage(null); }}>
                {shown.length ? shown.map((user) => <option value={user.upn} key={user.upn}>{user.name} · {user.hint}</option>) : <option value="">No disabled account matches</option>}
              </select>
            </Field>
            <Field label="Notify">
              <select aria-label="Notify" value={notify} onChange={(event) => setNotify(event.target.value as NotifyMode)}>
                <option value="digest">Digest</option>
                <option value="per_event">Per event</option>
              </select>
            </Field>
            <Button variant="primary" busy={busy} disabled={busy || !selected} onClick={() => void run()}>Run assurance</Button>
          </div>
        </Card>
      ) : null}

      {error && loadState === "ready" ? <MessageBar variant="error" title="Leaver action failed.">{error} Review this user and retry.</MessageBar> : null}
      {message ? <MessageBar variant="success" title="Leaver record updated.">{message}</MessageBar> : null}
      {lastError ? <MessageBar variant="warning" title="The last run didn't load.">{lastError} You can still run it again.</MessageBar> : null}
      {report ? (
        <div className="stack result-stack" aria-live="polite">
          <Card title="Assurance summary" actions={<Badge variant={reportStatusPresentation[report.status].variant}>{reportStatusPresentation[report.status].label}</Badge>}>
            <div className="result-summary">
              <p>{report.headline}</p>
              <span>{report.status === "not_found" ? report.upn : `${report.display_name ?? report.upn} · offboarded ${report.offboarded_at?.slice(0, 10) ?? "date unavailable"}`}</span>
            </div>
            {report.run_at ? <p className="muted">Run {ranLabel(report.run_at, report.run_by)}</p> : null}
          </Card>
          <Card title="Access surfaces">
            {report.surfaces.map((surface) => (
              <article className="finding" key={surface.surface}>
                <h3><Badge variant={surface.status === "residual" ? "error" : "success"}>{surface.status === "residual" ? "Residual" : "Removed"}</Badge>{surface.surface}: {surface.summary}</h3>
                <ReceiptCard receipt={surface.receipt} />
              </article>
            ))}
          </Card>
          <MessageBar variant="info" title="Assurance boundary.">{report.boundary}</MessageBar>
          <Card title="Recorded notifications" actions={<Badge variant="info">{report.notify_mode === "per_event" ? "Per event" : "Digest"}</Badge>}>
            <div className="panel stack compact">{report.notifications.map((line) => <p className="code-line" key={line}>{line}</p>)}</div>
          </Card>
        </div>
      ) : null}
    </section>
  );
}
