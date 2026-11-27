import { useCallback, useEffect, useRef, useState } from "react";

import { portalApi } from "../api";
import { Findings } from "../components";
import { lastRunFailed, ranLabel } from "../jobs";
import type { AutopilotEventSummary, DeploymentState, Diagnosis, Ran } from "../types";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  LoadingState,
  MessageBar,
  ViewHeader,
  type BadgeVariant,
} from "../ui";

const statePresentation: Record<DeploymentState, { label: string; variant: BadgeVariant }> = {
  unknown: { label: "Unknown", variant: "neutral" },
  success: { label: "Succeeded", variant: "success" },
  inProgress: { label: "In progress", variant: "info" },
  failure: { label: "Failed", variant: "error" },
  successWithTimeout: { label: "Succeeded with timeout", variant: "warning" },
  notAttempted: { label: "Not attempted", variant: "neutral" },
  disabled: { label: "Disabled", variant: "neutral" },
  successOnRetry: { label: "Succeeded on retry", variant: "success" },
};

type LoadState = "loading" | "ready" | "error";

export function ProvisionView() {
  const [events, setEvents] = useState<AutopilotEventSummary[]>([]);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [diagnosis, setDiagnosis] = useState<(Diagnosis & Partial<Ran>) | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastError, setLastError] = useState<string | null>(null);
  const [busyDevice, setBusyDevice] = useState<string | null>(null);
  const loadGeneration = useRef(0);

  const load = useCallback(async () => {
    const generation = ++loadGeneration.current;
    setLoadState("loading");
    setError(null);
    try {
      const loaded = await portalApi.provisioningEvents();
      if (generation !== loadGeneration.current) return;
      setEvents(loaded);
      setLoadState("ready");
    } catch (cause) {
      if (generation !== loadGeneration.current) return;
      setEvents([]);
      setError(cause instanceof Error ? cause.message : "Provisioning events load failed");
      setLoadState("error");
    }
  }, []);

  useEffect(() => {
    void Promise.resolve().then(load);
    return () => {
      loadGeneration.current += 1;
    };
  }, [load]);

  // The last diagnosis, whoever ran it, so leaving the page loses nothing.
  useEffect(() => {
    let live = true;
    portalApi.provisioningLatest().then(
      (last) => { if (live && last) setDiagnosis((current) => current ?? last); },
      (cause: unknown) => { if (live) setLastError(lastRunFailed(cause)); },
    );
    return () => { live = false; };
  }, []);

  async function diagnose(device: string) {
    setBusyDevice(device);
    setError(null);
    try {
      setDiagnosis(await portalApi.diagnoseProvisioning(device));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Provisioning diagnosis failed");
    } finally {
      setBusyDevice(null);
    }
  }

  const failedCount = events.filter((event) => event.deployment_state === "failure").length;
  const succeededCount = events.filter((event) => statePresentation[event.deployment_state].variant === "success").length;
  const outcome: { label: string; variant: BadgeVariant } = failedCount
    ? { label: `${failedCount.toString()} failed`, variant: "error" }
    : succeededCount === events.length
      ? { label: "All succeeded", variant: "success" }
      : { label: `${succeededCount.toString()} of ${events.length.toString()} succeeded`, variant: "info" };

  return (
    <section className="view-shell" aria-labelledby="provision-title">
      <ViewHeader
        eyebrow="Provisioning diagnosis · read only"
        title="Why did provisioning fail?"
        titleId="provision-title"
        description="Review Autopilot deployments newest first, then inspect enrollment state, phase duration, and documented failure-code evidence for one device."
        summary={loadState === "ready" && events.length ? <><strong>{events.length}</strong> deployments · <strong>{failedCount}</strong> failed</> : undefined}
      />

      {loadState === "loading" ? (
        <LoadingState title="Loading provisioning events…">Reading Autopilot deployment records.</LoadingState>
      ) : null}
      {loadState === "error" ? (
        <MessageBar variant="error" title="Provisioning events unavailable." action={<Button variant="outline" onClick={() => void load()}>Retry</Button>}>
          {error} Retry after the portal API is available.
        </MessageBar>
      ) : null}
      {loadState === "ready" && events.length === 0 ? (
        <EmptyState title="No provisioning events" action={<Button variant="primary" onClick={() => void load()}>Refresh events</Button>}>
          Refresh after a device begins Autopilot enrollment.
        </EmptyState>
      ) : null}
      {loadState === "ready" && events.length ? (
        <Card title="Recent deployments" actions={<Badge variant={outcome.variant}>{outcome.label}</Badge>}>
          <div className="object-list">
            {events.map((event) => {
              const presentation = statePresentation[event.deployment_state];
              return (
                <article className="object-row" key={event.id}>
                  <Badge variant={presentation.variant}>{presentation.label}</Badge>
                  <div className="object-row-main">
                    <strong>{event.device} · {event.upn}</strong>
                    <span>{event.profile} · device {statePresentation[event.device_setup].label} · account {statePresentation[event.account_setup].label} · total {event.total_duration}</span>
                  </div>
                  <Button
                    variant="outline"
                    busy={busyDevice === event.device}
                    disabled={busyDevice !== null}
                    onClick={() => void diagnose(event.device)}
                  >
                    {event.deployment_state === "success" ? "Verify evidence" : "Diagnose failure"}
                  </Button>
                </article>
              );
            })}
          </div>
        </Card>
      ) : null}

      {lastError ? <MessageBar variant="warning" title="The last run didn't load.">{lastError} You can still run it again.</MessageBar> : null}
      {error && loadState === "ready" ? <MessageBar variant="error" title="Diagnosis unavailable.">{error} Select the device and retry.</MessageBar> : null}
      {diagnosis ? (
        <div className="stack result-stack" aria-live="polite">
          <Card title="Diagnosis summary" actions={<Badge variant="info">Read only</Badge>}>
            <div className="result-summary"><p>{diagnosis.verdict}</p><code>{diagnosis.question}</code></div>
            {diagnosis.run_at ? <p className="muted">Run {ranLabel(diagnosis.run_at, diagnosis.run_by)}</p> : null}
          </Card>
          <Findings findings={diagnosis.findings} />
          {diagnosis.remediation ? <MessageBar variant="info" title="Recommended next step.">{diagnosis.remediation}</MessageBar> : null}
        </div>
      ) : null}
    </section>
  );
}
