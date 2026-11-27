import { TENANT_WIDE_GAP, mayApprove, mayChangeOperations, mayOperate, useIdentity } from "../identity";
import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, portalApi } from "../api";
import { followJob } from "../jobs";
import { backendLabel } from "../judgment";
import type {
  GateCompileBackend,
  GateDraftBundle,
  Job,
  GateReplayRow,
  GateScenario,
  GateThresholds,
  GatesPolicy,
  GatesReplay,
  Health,
} from "../types";
import { Badge, Button, Field, LoadingState, MessageBar, ViewHeader, sentenceCase } from "../ui";

// The compilers POST /api/gates/{scenario}/compile accepts; /api/status says which are available.
const compilers: GateCompileBackend[] = ["ollama", "anthropic"];
type BusyAction = "load" | "replay" | "compile" | "sign" | "discard" | null;
interface Notice {
  variant: "success" | "error" | "warning" | "info";
  title: string;
  body: string;
}

function errorNotice(cause: unknown, fallback: string): Notice {
  const message = cause instanceof Error ? cause.message : fallback;
  if (cause instanceof ApiError && cause.status === 409) {
    return { variant: "warning", title: "This action was refused.", body: `${message} Reload the active policy before retrying.` };
  }
  return { variant: "error", title: fallback, body: message };
}

function validationMessages(message: string): string[] {
  return message
    .split("\n")
    .map((line) => line.replace(/^-\s*/, "").trim())
    .filter((line) => line.length > 0 && line !== "Policy compilation failed:");
}

function displayValue(value: unknown): string {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

/** Reads a threshold field: a number from 0 to 1, or the reason it isn't one. */
function thresholdValue(raw: string): number | string {
  if (!raw.trim()) return "Set this threshold.";
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0 || value > 1) return "Enter a number from 0 to 1.";
  return value;
}

function Coverage({ rows, exposed, note }: { rows: number; exposed: number | null | undefined; note: string | null | undefined }) {
  if (note) return <p className="muted">{note}</p>;
  if (exposed === null || exposed === undefined) return null;
  return <p className="muted">Replayed {rows} of {exposed} exposed CVE{exposed === 1 ? "" : "s"}.</p>;
}

function ReplayRows({ rows, label }: { rows: GateReplayRow[]; label: string }) {
  return (
    <div className="table-wrap">
      <table aria-label={label}>
        <thead>
          <tr><th>CVE evidence</th><th>Outcome</th><th>Confidence</th><th>Fired gates</th><th>Diff vs active</th></tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={`${row.cve}-${row.policy_hash}`}>
              <td className="mono">{row.cve}</td>
              <td>
                {sentenceCase(row.outcome)}
                {/* The policy's decision stands, but no Windows quality update can carry it out. */}
                {row.fixable_by_quality_update === false ? (
                  <p className="muted">{`Not actionable: no Windows quality update fixes it. ${row.fix_basis ?? ""}`.trim()}</p>
                ) : null}
              </td>
              <td className="mono">{row.confidence.toFixed(3)}</td>
              <td>{row.fired_gates.join(", ") || "none"}</td>
              <td>{row.diff}</td>
            </tr>
          ))}
          {rows.length === 0 ? <tr><td className="empty" colSpan={5}>No CVEs were replayed.</td></tr> : null}
        </tbody>
      </table>
    </div>
  );
}

function ReplayTable({ replay }: { replay: GatesReplay }) {
  const label = "Tenant CVE replay";
  return (
    <section className="card pad gates-replay" aria-labelledby="tenant-cve-replay-title">
      <h2 id="tenant-cve-replay-title">{label}</h2>
      <p className="mono muted">Policy hash {replay.policy_hash}</p>
      <Coverage rows={replay.rows.length} exposed={replay.exposed_cves} note={replay.coverage_note} />
      <ReplayRows rows={replay.rows} label={label} />
    </section>
  );
}

function ThresholdsSummary({ policy }: { policy: GatesPolicy }) {
  const thresholds = policy.policy.thresholds;
  if (!thresholds) {
    return <div><dt>Thresholds</dt><dd>None: this policy asks no judgment.</dd></div>;
  }
  return (
    <div>
      <dt>Thresholds</dt>
      <dd>
        Act at {thresholds.act}, confirm at {thresholds.confirm}
        {policy.thresholds_basis ? ` · ${policy.thresholds_basis}` : null}
      </dd>
    </div>
  );
}

function PolicyPanel({ policy, label }: { policy: GatesPolicy; label: string }) {
  const provenance = Object.entries(policy.provenance).filter(([, value]) => value !== null && value !== "");
  const groups = (["hard", "judgment"] as const).map((kind) => ({
    kind,
    lines: policy.gate_lines.filter((line) => line.kind === kind),
  }));
  return (
    <div className="stack" data-testid="gates-policy">
      <section className="card pad gates-policy-header">
        <div className="gate-summary-head">
          <div>
            <p className="eyebrow">{policy.origin === "customer" ? "Customer policy" : "Package default"} · {sentenceCase(policy.status)}</p>
            <h2>{label}</h2>
          </div>
          <Badge variant="success">Version {policy.version}</Badge>
        </div>
        <dl className="gates-policy-summary">
          <div><dt>Policy hash</dt><dd><code>{policy.policy_hash}</code></dd></div>
          <div><dt>Decision mode</dt><dd>{sentenceCase(policy.decision_mode)}</dd></div>
          <ThresholdsSummary policy={policy} />
        </dl>
        {provenance.length ? (
          <dl className="gates-provenance">
            {provenance.map(([key, value]) => (
              <div key={key}><dt>{sentenceCase(key)}</dt><dd>{displayValue(value)}</dd></div>
            ))}
          </dl>
        ) : null}
      </section>
      {policy.empty_state ? (
        <MessageBar variant="warning" title={policy.empty_state}>
          The packaged policy remains active until a named reviewer signs a customer draft.
        </MessageBar>
      ) : null}
      {groups.map(({ kind, lines }) => (
        <section className="card pad gates-policy-group" key={kind}>
          <h2>{kind === "hard" ? "Hard" : "Judgment"} gates · {lines.length}</h2>
          {lines.length ? lines.map((line) => (
            <div className="gate-line" key={line.id}>
              <Badge variant={kind === "hard" ? "warning" : "info"}>{sentenceCase(kind)}</Badge>
              <div>
                <p>{line.line}</p>
                {line.source_clause ? <p className="gate-source-clause">Source: “{line.source_clause}”</p> : null}
              </div>
            </div>
          )) : <p className="empty">No {kind} gates in this policy.</p>}
        </section>
      ))}
    </div>
  );
}

function DraftPanel({
  draft,
  busy,
  onSign,
  onDiscard,
}: {
  draft: GateDraftBundle;
  busy: BusyAction;
  onSign: (thresholds: GateThresholds | null) => Promise<void>;
  onDiscard: () => Promise<void>;
}) {
  const identity = useIdentity();
  // No starting values: the reviewer sets both against this draft's replay.
  const [act, setAct] = useState("");
  const [confirm, setConfirm] = useState("");
  const asksJudgment = draft.gate_lines.some((line) => line.kind === "judgment");
  const actValue = thresholdValue(act);
  const confirmValue = thresholdValue(confirm);
  const orderError =
    typeof actValue === "number" && typeof confirmValue === "number" && confirmValue > actValue
      ? "Confirm must be at most act."
      : null;
  const thresholds: GateThresholds | null =
    typeof actValue === "number" && typeof confirmValue === "number" && !orderError
      ? { act: actValue, confirm: confirmValue }
      : null;
  const ready = !asksJudgment || thresholds !== null;
  const mayApproveDraft = mayApprove(identity) && mayChangeOperations(identity);

  return (
    <div className="stack gates-draft">
      <section className="card pad" aria-labelledby="unsigned-draft-title">
        <h2 id="unsigned-draft-title">Unsigned draft</h2>
        <p className="muted">Review the retained customer prose against every compiled gate before activation.</p>
        <div className="gate-review-grid">
          <div><h3>Customer prose</h3><pre className="gate-source-prose">{draft.source_prose}</pre></div>
          <div>
            <h3>Compiled gates</h3>
            {draft.gate_lines.length ? draft.gate_lines.map((line) => (
              <div className="gate-review-item" key={line.id}>
                <Badge variant={line.kind === "hard" ? "warning" : "info"}>{sentenceCase(line.kind)}</Badge>
                <blockquote>{line.source_clause ?? "No source clause recorded"}</blockquote>
                <p>{line.line}</p>
              </div>
            )) : <p className="empty">No gates compiled.</p>}
          </div>
        </div>
        <p className="mono muted">Draft {draft.draft_id}</p>
      </section>
      <section className="card pad gates-replay" aria-labelledby="draft-sign-title">
        <h2 id="draft-sign-title">Sign against the replay</h2>
        <p className="mono muted">Policy hash {draft.replayed_policy_hash}</p>
        <Coverage rows={draft.replay_rows.length} exposed={draft.replay_exposed_cves} note={draft.replay_coverage_note} />
        <ReplayRows rows={draft.replay_rows} label="Draft replay" />
        {asksJudgment ? (
          <p className="muted">
            Judged confidence at or above act acts; at or above confirm asks for confirmation; below confirm needs approval each time.
            Set both against the confidences replayed above.
          </p>
        ) : (
          <p className="muted">This draft asks no judgment, so it has no confidence thresholds to set.</p>
        )}
        <div className="gates-sign-actions">
          {asksJudgment ? (
            <>
              <Field label="Act at" error={act && typeof actValue === "string" ? actValue : null}>
                <input aria-label="Act at" inputMode="decimal" value={act} onChange={(event) => setAct(event.target.value)} />
              </Field>
              <Field label="Confirm at" error={confirm && typeof confirmValue === "string" ? confirmValue : orderError}>
                <input aria-label="Confirm at" inputMode="decimal" value={confirm} onChange={(event) => setConfirm(event.target.value)} />
              </Field>
            </>
          ) : null}
        </div>
        <div className="gates-sign-actions">
          <p>Signed as {identity?.email ?? "the signed-in approver"}.</p>
          <Button
            variant="primary"
            busy={busy === "sign"}
            disabled={busy !== null || !mayApproveDraft || !ready}
            reason={!mayChangeOperations(identity) ? TENANT_WIDE_GAP : !ready ? "Set act and confirm against the replay first." : undefined}
            onClick={() => void onSign(asksJudgment ? thresholds : null)}
          >
            Sign and activate
          </Button>
          <Button variant="outline" busy={busy === "discard"} disabled={busy !== null || !mayChangeOperations(identity) || !mayOperate(identity)} reason={mayChangeOperations(identity) ? undefined : TENANT_WIDE_GAP} onClick={() => void onDiscard()}>Discard draft</Button>
        </div>
      </section>
    </div>
  );
}

export function GatesView({ health }: { health: Health | null }) {
  const [scenarios, setScenarios] = useState<GateScenario[] | null>(null);
  const [scenario, setScenario] = useState<string | null>(null);
  const [policy, setPolicy] = useState<GatesPolicy | null>(null);
  const [replay, setReplay] = useState<GatesReplay | null>(null);
  const [draft, setDraft] = useState<GateDraftBundle | null>(null);
  const [prose, setProse] = useState("");
  const [chosenCompiler, setChosenCompiler] = useState<GateCompileBackend | null>(null);
  const [proseError, setProseError] = useState<string | null>(null);
  const [validationErrors, setValidationErrors] = useState<string[]>([]);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState<BusyAction>("load");
  const [progress, setProgress] = useState<string | null>(null);
  const proseRef = useRef<HTMLTextAreaElement>(null);
  const requestRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadScenarios = useCallback(async () => {
    setBusy("load");
    setNotice(null);
    try {
      const loaded = (await portalApi.gateScenarios()).scenarios;
      if (!mountedRef.current) return;
      setScenarios(loaded);
      setScenario((current) => current ?? loaded[0]?.id ?? null);
      if (!loaded.length) setBusy(null);
    } catch (cause) {
      if (!mountedRef.current) return;
      setNotice(errorNotice(cause, "Gates policy unavailable."));
      setBusy(null);
    }
  }, []);

  const load = useCallback(async (selectedScenario: string) => {
    const request = requestRef.current + 1;
    requestRef.current = request;
    setBusy("load");
    setNotice(null);
    try {
      const loaded = await portalApi.gatesPolicy(selectedScenario);
      if (requestRef.current !== request) return;
      setPolicy(loaded);
    } catch (cause) {
      if (requestRef.current !== request) return;
      setPolicy(null);
      setNotice(errorNotice(cause, "Gates policy unavailable."));
    } finally {
      if (requestRef.current === request) setBusy(null);
    }
  }, []);

  useEffect(() => {
    // Initial async hydration is the external API synchronization for this view.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadScenarios();
  }, [loadScenarios]);

  useEffect(() => {
    if (scenario === null) return;
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load(scenario);
    return () => {
      requestRef.current += 1;
    };
  }, [load, scenario]);

  /** Follows a compile or replay job until the server says it is done or failed. */
  async function follow<T>(started: Job<T>, label: string): Promise<Job<T>> {
    const job = await followJob(
      started,
      (jobId) => portalApi.gateJob<T>(jobId),
      (seconds) => setProgress(`${label} — running for ${seconds.toString()} s.`),
      () => mountedRef.current,
    );
    setProgress(null);
    return job;
  }

  const viewer = useIdentity();
  const operations = mayChangeOperations(viewer) && mayOperate(viewer);
  const typesafeReady = health?.judgment_backends.typesafe === true;
  // The default compiler is the first one the server reports as available.
  const available = compilers.filter((candidate) => health?.judgment_backends[candidate] === true);
  const backend = chosenCompiler && available.includes(chosenCompiler) ? chosenCompiler : (available[0] ?? null);
  const compilerReady = operations && typesafeReady && backend !== null;
  const compilerReason = !operations
    ? TENANT_WIDE_GAP
    : !typesafeReady
      ? "Compilation unavailable: TypeSafe custody is not reported by /api/status."
      : backend === null
        ? "Compilation unavailable: /api/status reports no compiler's custody."
        : undefined;
  const scenarioLabel = (id: string) => scenarios?.find((item) => item.id === id)?.label ?? sentenceCase(id);

  async function runReplay() {
    if (scenario === null) return;
    setBusy("replay");
    setNotice(null);
    try {
      const job = await follow(await portalApi.replayGates(scenario), "Replaying the tenant's CVEs");
      if (!mountedRef.current) return;
      if (job.status === "failed" || !job.result) {
        setNotice(errorNotice(new ApiError(job.error ?? "The replay failed.", job.error_status), "Policy replay failed."));
        return;
      }
      setReplay(job.result);
      setNotice({ variant: "success", title: "Replay complete.", body: "The tenant's CVE evidence was evaluated against the active policy." });
    } catch (cause) {
      setNotice(errorNotice(cause, "Policy replay failed."));
    } finally {
      setProgress(null);
      setBusy(null);
    }
  }

  async function compile() {
    if (scenario === null || backend === null) return;
    if (!prose.trim()) {
      setProseError("Write the customer policy before proposing a draft.");
      proseRef.current?.focus();
      return;
    }
    setProseError(null);
    setValidationErrors([]);
    setNotice(null);
    setBusy("compile");
    try {
      const job = await follow(await portalApi.compileGates(scenario, prose.trim(), backend), "Compiling the draft and replaying it on the tenant's CVEs");
      if (!mountedRef.current) return;
      if (job.status === "failed" || !job.result) {
        if (job.error_status === 422) {
          setValidationErrors(validationMessages(job.error ?? ""));
        } else {
          setNotice(errorNotice(new ApiError(job.error ?? "The compile failed.", job.error_status), "Policy compilation failed."));
        }
        return;
      }
      setDraft(job.result);
      setNotice({ variant: "success", title: "Draft compiled and replayed.", body: "Review the source mapping and replay outcomes, then set the thresholds before signing." });
    } catch (cause) {
      setNotice(errorNotice(cause, "Policy compilation failed."));
    } finally {
      setProgress(null);
      setBusy(null);
    }
  }

  async function sign(thresholds: GateThresholds | null) {
    if (!draft || scenario === null) return;
    setBusy("sign");
    setNotice(null);
    try {
      const result = await portalApi.signGates(draft.draft_id, thresholds);
      const reviewedBy = result.policy.provenance.reviewed_by;
      const reviewerLabel = typeof reviewedBy === "string" ? reviewedBy : "the signed-in approver";
      setDraft(null);
      setReplay(null);
      await load(scenario);
      setNotice({ variant: "success", title: `Signed and active by ${reviewerLabel}.`, body: `Previous policy archived at ${result.history_path}.` });
    } catch (cause) {
      setNotice(errorNotice(cause, "Policy signing failed."));
      setBusy(null);
    }
  }

  async function discard() {
    if (!draft) return;
    setBusy("discard");
    setNotice(null);
    try {
      await portalApi.discardGates(draft.draft_id);
      setDraft(null);
      setNotice({ variant: "info", title: "Draft discarded. Active policy unchanged.", body: "No policy activation occurred." });
    } catch (cause) {
      setNotice(errorNotice(cause, "Draft discard failed."));
    } finally {
      setBusy(null);
    }
  }

  function retry() {
    if (scenarios === null) void loadScenarios();
    else if (scenario !== null) void load(scenario);
  }

  return (
    <section className="view-shell gates-view" aria-labelledby="gates-title">
      <ViewHeader
        eyebrow="Scenario gates · customer-owned policy"
        title="What makes this scenario act, wait, or ask?"
        titleId="gates-title"
        description="Hard gates retain exact predicates. Judgment gates ask bounded questions over named evidence. The retained policy never writes to Microsoft Graph."
        summary={policy ? <><strong>Version {policy.version}</strong> · {policy.gate_lines.length} gates · {policy.origin === "customer" ? "Customer policy" : "Package default"}</> : undefined}
      />

      <div className="stack">
        <section className="card pad gates-controls" aria-label="Gates controls">
          <Field label="Scenario">
            <select value={scenario ?? ""} disabled={busy !== null || !scenarios?.length} onChange={(event) => {
              setScenario(event.target.value);
              setPolicy(null);
              setReplay(null);
              setDraft(null);
            }}>
              {(scenarios ?? []).map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
            </select>
          </Field>
          <Button
            busy={busy === "replay"}
            disabled={busy !== null || !operations || !typesafeReady || !policy}
            reason={!operations ? TENANT_WIDE_GAP : !typesafeReady ? "Replay unavailable: TypeSafe custody is not reported by /api/status." : undefined}
            onClick={() => void runReplay()}
          >
            Replay the tenant's CVEs
          </Button>
        </section>

        <section className="card pad stack" aria-labelledby="gates-propose-title">
          <div>
            <p className="eyebrow">Propose from text · draft first, consent before activation</p>
            <h2 id="gates-propose-title">Compile an unsigned customer draft</h2>
          </div>
          <Field label="Customer policy" error={proseError} hint="Exact rules remain deterministic; semantic clauses become bounded judgment questions.">
            <textarea aria-label="Customer policy" ref={proseRef} rows={7} value={prose} onChange={(event) => setProse(event.target.value)} />
          </Field>
          <div className="gates-propose-actions">
            <Field label="Compile with" hint="The selected compiler and TypeSafe replay backend must both report server custody.">
              <select value={backend ?? ""} disabled={busy !== null || backend === null} onChange={(event) => setChosenCompiler(event.target.value as GateCompileBackend)}>
                {compilers.map((candidate) => (
                  <option key={candidate} value={candidate} disabled={health?.judgment_backends[candidate] !== true}>
                    {backendLabel(candidate, health?.judgment_models)}{health?.judgment_backends[candidate] === true ? "" : " — custody unavailable"}
                  </option>
                ))}
              </select>
            </Field>
            <Button variant="primary" busy={busy === "compile"} disabled={busy !== null || !compilerReady || scenario === null} reason={compilerReason} onClick={() => void compile()}>
              Propose from text
            </Button>
          </div>
          <p className="muted">Compilation creates an unsigned draft and replays it against the tenant's CVE evidence. Nothing becomes active until a named reviewer sets its thresholds and signs.</p>
        </section>

        {progress ? <LoadingState title={progress}>Results appear here when the server finishes.</LoadingState> : null}
        {validationErrors.length ? (
          <MessageBar variant="error" title="Draft validation failed.">
            <ul className="gate-error-list">{validationErrors.map((item) => <li key={item}>{item}</li>)}</ul>
          </MessageBar>
        ) : null}
        {notice ? <MessageBar variant={notice.variant} title={notice.title} action={notice.title === "Gates policy unavailable." ? <Button variant="outline" onClick={retry}>Retry</Button> : undefined}>{notice.body}</MessageBar> : null}
        {scenarios !== null && scenarios.length === 0 ? <MessageBar variant="info" title="No scenario has a gates policy.">The server lists no packaged or customer policy.</MessageBar> : null}
        {draft ? <DraftPanel key={draft.draft_id} draft={draft} busy={busy} onSign={sign} onDiscard={discard} /> : null}
        {busy === "load" ? <LoadingState title="Loading active scenario policy…">Reading the signed policy and provenance.</LoadingState> : null}
        {policy ? <PolicyPanel policy={policy} label={scenarioLabel(policy.scenario_id)} /> : null}
        {replay ? <ReplayTable replay={replay} /> : null}
      </div>
    </section>
  );
}
