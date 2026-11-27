import { useEffect, useState } from "react";

import { portalApi } from "../api";
import { backendLabel } from "../judgment";
import { ErrorNotice, LoadingButton } from "../components";
import { CveListStatus, type CveListHandle } from "../cveList";
import { Button, MessageBar, plural } from "../ui";
import type { ExpediteOptions, Health, JudgmentBackend, PlanArtifact } from "../types";

const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;

interface RemediateViewProps {
  cveList: CveListHandle;
  backends: Health["judgment_backends"] | null;
  models?: Health["judgment_models"] | null;
  onPlanChange: (plan: PlanArtifact | null) => void;
  onPlansChanged: () => Promise<void>;
}

const judgmentBackends: JudgmentBackend[] = ["rules", "typesafe", "ollama", "anthropic"];

function actionError(cause: unknown): string {
  return cause instanceof Error ? cause.message : "Plan request failed";
}

export function RemediateView({
  cveList,
  backends,
  models = null,
  onPlanChange,
  onPlansChanged,
}: RemediateViewProps) {
  const { load: loadCves } = cveList;
  const cves = cveList.cves ?? [];
  const [selectedCve, setSelectedCve] = useState("");
  const [typedCve, setTypedCve] = useState("");
  // Every CVE Defender found arrives in one list; what's typed narrows it here.
  const needle = typedCve.trim().toUpperCase();
  const shownCves = needle ? cves.filter((cve) => cve.id.toUpperCase().includes(needle)) : cves;
  const [judgment, setJudgment] = useState<JudgmentBackend>("rules");
  // The releases that fix the chosen CVE, as the server reads them from Defender and Intune.
  const [options, setOptions] = useState<ExpediteOptions | null>(null);
  const [optionsError, setOptionsError] = useState<{ cve: string; message: string } | null>(null);
  const current = options?.cve_id === selectedCve ? options : null;
  // Defender names no fixing KB: no quality update fixes the CVE, so there is nothing to expedite.
  const notFixable = current?.fixable_by_quality_update === false;
  const failed = optionsError?.cve === selectedCve ? optionsError.message : null;
  // The server's target until the operator picks another release for this CVE.
  const [picked, setPicked] = useState<{ cve: string; release: string } | null>(null);
  const effectiveRelease = (picked?.cve === selectedCve ? picked.release : current?.target) ?? "";
  // Microsoft documents no default for the restart deadline, so none is preselected.
  const [rebootDays, setRebootDays] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => { loadCves(); }, [loadCves]);

  useEffect(() => {
    if (!selectedCve) return;
    let live = true;
    portalApi.vulnRemediationOptions(selectedCve).then(
      (loaded) => { if (live) setOptions(loaded); },
      (cause: unknown) => { if (live) setOptionsError({ cve: selectedCve, message: actionError(cause) }); },
    );
    return () => { live = false; };
  }, [selectedCve]);

  async function assess() {
    if (!selectedCve) return;
    setBusy(true);
    setError(null);
    try {
      const created = await portalApi.createPlan(selectedCve, effectiveRelease, judgment, Number(rebootDays));
      onPlanChange(created);
      await onPlansChanged();
    } catch (cause) {
      setError(actionError(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="remediate-title">
      <p className="eyebrow">Vulnerability remediation · write-bearing, governed</p>
      <h1 id="remediate-title">Assess a CVE, then execute a governed expedite</h1>
      <p className="lede">
        The agent proposes a typed plan; the plan record carries approval, execution, verification,
        gates, receipts, and history at its own deep link.
      </p>

      <div className="stack">
        {cveList.error ? (
          <MessageBar variant="error" title="The CVE list didn't load." action={<Button variant="outline" onClick={cveList.readAgain}>Read again</Button>}>
            {`${cveList.error} You can still type a CVE ID.`}
          </MessageBar>
        ) : null}
        {failed ? <ErrorNotice message={`The releases that fix ${selectedCve} didn't load. ${failed}`} /> : null}
        <div className="card pad">
          <CveListStatus list={cveList} />
          {cveList.cves?.length === 0 ? (
            <p className="muted">Defender reports no CVEs on the tenant's devices yet. Type a CVE ID to assess one.</p>
          ) : null}
          <label className="field">
            <span>CVE</span>
            <input
              value={typedCve}
              placeholder="CVE-YYYY-NNNNN"
              autoComplete="off"
              spellCheck={false}
              onChange={(event) => {
                const value = event.target.value.trim();
                setTypedCve(event.target.value);
                setSelectedCve(CVE_ID.test(value) ? value.toUpperCase() : "");
              }}
            />
          </label>
          {cves.length ? (
            <p className="muted">
              {needle ? `${String(shownCves.length)} of ${plural(cves.length, "CVE")} ${shownCves.length === 1 ? "matches" : "match"}.` : `${plural(cves.length, "CVE")} on the tenant's devices. Type to narrow the list.`}
            </p>
          ) : null}
          <div className="chips" role="group" aria-label="CVEs on the tenant's devices">
            {shownCves.map((cve) => (
              <button
                type="button"
                className="choice"
                aria-pressed={selectedCve === cve.id}
                onClick={() => {
                  setSelectedCve(cve.id);
                  setTypedCve(cve.id);
                }}
                key={cve.id}
              >
                <span className="who">
                  {cve.id}
                  <span className={`severity ${cve.severity.toLowerCase()}`}>
                    {cve.severity}
                  </span>
                </span>
                <span className="hint">{cve.hint}</span>
              </button>
            ))}
          </div>
          {notFixable ? (
            <MessageBar variant="warning" title={`No Windows quality update fixes ${current.cve_id}.`}>{current.basis}</MessageBar>
          ) : null}
          {notFixable ? null : <div className="plan-controls">
            <label className="field">
              <span>Judgment</span>
              <select
                value={judgment}
                onChange={(event) => setJudgment(event.target.value as JudgmentBackend)}
              >
                {judgmentBackends.map((backend) => {
                  const unavailable = backend !== "rules" && backends?.[backend] !== true;
                  return (
                    <option value={backend} disabled={unavailable} key={backend}>
                      {backend === "rules" ? "rules (deterministic)" : backendLabel(backend, models)}
                      {unavailable ? " — server custody unavailable" : ""}
                    </option>
                  );
                })}
              </select>
            </label>
            <label className="field">
              <span>Quality update to expedite</span>
              <select value={effectiveRelease} disabled={!current?.releases.length} onChange={(event) => setPicked({ cve: selectedCve, release: event.target.value })}>
                {current?.releases.length ? null : (
                  <option value="">{!selectedCve ? "Choose a CVE first" : current ? "No expeditable security update to offer" : "Reading the releases that fix it…"}</option>
                )}
                {current?.releases.length && !effectiveRelease ? <option value="">Choose a release…</option> : null}
                {(current?.releases ?? []).map((item) => (
                  <option value={item.release} key={item.release}>
                    {item.name}{item.kb ? ` (${/^\d+$/.test(item.kb.replace(/^KB/i, "")) ? `KB${item.kb.replace(/^KB/i, "")}` : `build ${item.kb}`})` : ""}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Days before a forced restart</span>
              <select value={rebootDays} disabled={!current} onChange={(event) => setRebootDays(event.target.value)}>
                <option value="">Choose…</option>
                {(current?.forced_reboot_days ?? []).map((days) => (
                  <option value={days.toString()} key={days}>{`${days.toString()} day${days === 1 ? "" : "s"}`}</option>
                ))}
              </select>
            </label>
            <LoadingButton
              type="button"
              className="btn"
              busy={busy}
              disabled={!selectedCve || !effectiveRelease || rebootDays === ""}
              onClick={() => void assess()}
            >
              Assess &amp; plan
            </LoadingButton>
          </div>}
          {current?.confirmed ? <p className="muted">{current.basis}</p> : null}
          {current && !current.confirmed && !notFixable ? (
            <MessageBar variant="warning">{`msx could not confirm a Windows quality update fixes ${current.cve_id}: ${current.basis}`}</MessageBar>
          ) : null}
        </div>
        {error ? <ErrorNotice message={error} /> : null}
      </div>
    </section>
  );
}
