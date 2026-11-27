import { useEffect, useRef, useState } from "react";

import { portalApi } from "../api";
import { Findings } from "../components";
import type { Diagnosis, PlanArtifact, UserSearch } from "../types";
import {
  Badge,
  Button,
  Card,
  Field,
  LoadingState,
  MessageBar,
  ViewHeader,
} from "../ui";

// One search per pause in typing, not per keystroke: at 40 words a minute (5 characters
// a word) a keystroke comes every 300 ms, so a longer pause means the person stopped.
const SEARCH_PAUSE_MS = 300;

interface DiagnoseViewProps {
  diagnosis: Diagnosis | null;
  selectedUpn: string;
  onSelectedUpnChange: (upn: string) => void;
  onDiagnosisChange: (diagnosis: Diagnosis | null) => void;
  onPlanChange: (plan: PlanArtifact | null) => void;
  onPlansChanged: () => Promise<void>;
}

export function DiagnoseView({
  diagnosis,
  selectedUpn,
  onSelectedUpnChange,
  onDiagnosisChange,
  onPlanChange,
  onPlansChanged,
}: DiagnoseViewProps) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [rescueBusy, setRescueBusy] = useState(false);
  const [query, setQuery] = useState(selectedUpn);
  // The tenant's users are searched as someone types, a page of matches at a time
  // (GET /api/scenarios/users), as the Entra admin center's pickers do: no page load
  // reads them all.
  const [found, setFound] = useState<UserSearch | null>(null);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const searchGeneration = useRef(0);
  const matches = found?.users ?? [];

  useEffect(() => {
    const text = query.trim();
    const generation = ++searchGeneration.current;
    if (text && text === selectedUpn) return; // a chosen user: nothing to search for
    const timer = window.setTimeout(() => {
      if (!text) {
        setFound(null);
        setSearchError(null);
        return;
      }
      setSearching(true);
      portalApi.searchUsers(text).then(
        (result) => {
          if (generation !== searchGeneration.current) return;
          setFound(result);
          setSearchError(null);
        },
        (cause: unknown) => {
          if (generation !== searchGeneration.current) return;
          setFound(null);
          setSearchError(cause instanceof Error ? cause.message : "The user search didn't answer.");
        },
      ).finally(() => {
        if (generation === searchGeneration.current) setSearching(false);
      });
    }, text ? SEARCH_PAUSE_MS : 0);
    return () => window.clearTimeout(timer);
  }, [query, selectedUpn]);

  async function diagnose() {
    if (!selectedUpn) return;
    setBusy(true);
    setError(null);
    try {
      onDiagnosisChange(await portalApi.diagnose(selectedUpn));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Diagnosis failed");
    } finally {
      setBusy(false);
    }
  }

  async function rescue() {
    if (!diagnosis?.subject_device_id) return;
    setRescueBusy(true);
    setError(null);
    try {
      const created = await portalApi.createComplianceRescuePlan(diagnosis.subject);
      onPlanChange(created);
      await onPlansChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Compliance rescue failed");
    } finally {
      setRescueBusy(false);
    }
  }

  return (
    <section className="view-shell" aria-labelledby="diagnose-title">
      <ViewHeader
        eyebrow="Access diagnosis · read first"
        title="Why is this user blocked?"
        titleId="diagnose-title"
        description="Intersect sign-in logs, Intune compliance, Identity Protection, and licensing into one causal answer. Every finding retains its API call, evidence, and Microsoft Learn source."
        summary={diagnosis ? <><strong>{diagnosis.findings.length}</strong> finding{diagnosis.findings.length === 1 ? "" : "s"} · generated {new Date(diagnosis.generated_at).toLocaleString()}</> : undefined}
      />

      {searchError ? <MessageBar variant="error" title="The user search didn't answer.">{searchError} You can still type a user's full UPN.</MessageBar> : null}
      <Card title="Choose a user" actions={<Badge variant="info">Read only</Badge>}>
        <div className="panel">
          <Field label="Find a user, or type a UPN" hint="Type the start of a name, UPN or email.">
            <input
              type="search"
              // A user restored from the last diagnosis shows here until someone types.
              value={query || selectedUpn}
              placeholder="name or user@domain"
              autoComplete="off"
              spellCheck={false}
              onChange={(event) => {
                const value = event.target.value;
                setQuery(value);
                const typed = value.trim();
                onSelectedUpnChange(typed.includes("@") ? typed : "");
              }}
            />
          </Field>
        </div>
        {matches.length ? (
          <div className="choice-grid panel" role="group" aria-label="Users">
            {matches.map((user) => (
              <button
                type="button"
                className="choice-card"
                aria-pressed={selectedUpn === user.upn}
                onClick={() => {
                  onSelectedUpnChange(user.upn);
                  setQuery(user.upn);
                }}
                key={user.upn}
              >
                <strong>{user.name}</strong>
                {user.hint ? <span>{user.hint}</span> : null}
                <code>{user.upn}</code>
              </button>
            ))}
          </div>
        ) : found && query.trim() ? (
          <p className="muted panel">No user's name, UPN or email starts with that. A full UPN is diagnosed as typed.</p>
        ) : null}
        {/* A search dropped by clearing the box or choosing a user never reports back. */}
        {searching && query.trim() && query.trim() !== selectedUpn ? <LoadingState title="Searching the tenant's users…">Matches appear here.</LoadingState> : null}
        {found?.more ? (
          <p className="muted panel">Showing the first {matches.length} matches. Type more to narrow them.</p>
        ) : null}
        <div className="card-actions panel">
          <Button variant="primary" busy={busy} disabled={!selectedUpn} reason={!selectedUpn ? "Choose a user or type a full UPN before running diagnosis." : undefined} onClick={() => void diagnose()}>
            Diagnose access
          </Button>
        </div>
      </Card>

      {error ? <MessageBar variant="error" title="Diagnosis failed.">{error}</MessageBar> : null}
      {diagnosis ? (
        <div className="stack result-stack" aria-live="polite">
          <Card title="Diagnosis summary" actions={<Badge variant={diagnosis.findings.some((finding) => finding.kind === "cause") ? "error" : "warning"}>{diagnosis.findings.some((finding) => finding.kind === "cause") ? "Cause found" : "Contributing evidence"}</Badge>}>
            <div className="result-summary"><p>{diagnosis.verdict}</p><code>{diagnosis.question}</code></div>
          </Card>
          <Findings findings={diagnosis.findings} />
          {diagnosis.remediation ? (
            <MessageBar
              variant="info"
              title="Recommended remediation."
              action={diagnosis.subject_device_id ? <Button variant="primary" busy={rescueBusy} onClick={() => void rescue()}>Rescue →</Button> : undefined}
            >
              {diagnosis.remediation}
            </MessageBar>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
