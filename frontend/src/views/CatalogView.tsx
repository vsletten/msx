import { useCallback, useEffect, useRef, useState } from "react";

import { portalApi } from "../api";
import type { CatalogScenario } from "../types";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  LoadingState,
  MessageBar,
  ViewHeader,
  sentenceCase,
} from "../ui";

/** Catalog id → portal view. A live scenario must appear here (iron rule 5). */
export const catalogActions: Record<string, { view: string; label: string }> = {
  "access-diagnosis": { view: "diagnose", label: "Open diagnose" },
  "compliance-rescue": { view: "diagnose", label: "Open diagnose and rescue" },
  "vuln-remediation": { view: "remediate", label: "Open remediate" },
  "remediation-dispatch": { view: "fix-packs", label: "Open fix packs" },
  "deployment-tracking": { view: "monitor", label: "Open monitor" },
  "provisioning-diagnosis": { view: "provision", label: "Open provision" },
  "fleet-posture-brief": { view: "fleet", label: "Open fleet" },
  "expiry-watchdog": { view: "watchdog", label: "Open watchdog" },
  "patch-intelligence": { view: "patch-intelligence", label: "Open patch exposure brief" },
  "leaver-assurance": { view: "leaver", label: "Open leavers" },
};

interface CatalogViewProps {
  onOpenView: (view: string) => void;
}

type LoadState = "loading" | "ready" | "error";

export function CatalogView({ onOpenView }: CatalogViewProps) {
  const [catalog, setCatalog] = useState<CatalogScenario[]>([]);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [error, setError] = useState<string | null>(null);
  const loadGeneration = useRef(0);

  const load = useCallback(async () => {
    const generation = ++loadGeneration.current;
    setLoadState("loading");
    setError(null);
    try {
      const loaded = await portalApi.catalog();
      if (generation !== loadGeneration.current) return;
      setCatalog(loaded);
      setLoadState("ready");
    } catch (cause) {
      if (generation !== loadGeneration.current) return;
      setCatalog([]);
      setError(cause instanceof Error ? cause.message : "Catalog load failed");
      setLoadState("error");
    }
  }, []);

  useEffect(() => {
    void Promise.resolve().then(load);
    return () => {
      loadGeneration.current += 1;
    };
  }, [load]);

  const liveCount = catalog.filter((scenario) => scenario.status === "live").length;

  return (
    <section className="view-shell" aria-labelledby="catalog-title">
      <ViewHeader
        eyebrow="Scenario catalog · live registry"
        title="What can the agent do?"
        titleId="catalog-title"
        description="The typed product contract loaded from the same catalog used by the API and generated documentation. Live scenarios are shipped; planned scenarios remain explicit promises."
        summary={loadState === "ready" && catalog.length ? (
          <>
            <strong>{catalog.length}</strong> scenarios · <strong>{liveCount}</strong> live · {catalog.length - liveCount} planned
          </>
        ) : undefined}
      />

      {loadState === "loading" ? (
        <LoadingState title="Loading scenario catalog…">Reading the live scenario registry.</LoadingState>
      ) : null}
      {loadState === "error" ? (
        <MessageBar variant="error" title="Catalog unavailable." action={<Button variant="outline" onClick={() => void load()}>Retry</Button>}>
          {error} Retry after the portal API is available.
        </MessageBar>
      ) : null}
      {loadState === "ready" && catalog.length === 0 ? (
        <EmptyState title="No scenarios are published" action={<Button variant="primary" onClick={() => void load()}>Refresh catalog</Button>}>
          Refresh the registry before concluding that the tenant has no available operations.
        </EmptyState>
      ) : null}
      {loadState === "ready" && catalog.length > 0 ? (
        <div className="catalog-grid">
          {catalog.map((scenario) => {
            const action = catalogActions[scenario.id];
            return (
              <Card
                as="article"
                className="catalog-card"
                title={scenario.name}
                actions={<Badge variant={scenario.status === "live" ? "success" : "neutral"}>{sentenceCase(scenario.status)}</Badge>}
                key={scenario.id}
              >
                <div className="catalog-card-body">
                  <code className="catalog-id">{scenario.id}</code>
                  <p>{scenario.summary}</p>
                  <div className="badge-row">
                    <Badge variant={scenario.kind === "write" ? "warning" : "info"}>{scenario.kind === "write" ? "Governed write" : "Read only"}</Badge>
                    <Badge variant="neutral">{sentenceCase(scenario.trust)}</Badge>
                  </div>
                  <dl className="catalog-details">
                    <div><dt>Product areas</dt><dd>{scenario.surfaces.join(" · ")}</dd></div>
                    <div><dt>Grounding</dt><dd><code>{scenario.grounding}</code></dd></div>
                  </dl>
                  {action ? (
                    <Button variant="outline" onClick={() => onOpenView(action.view)}>{action.label}</Button>
                  ) : (
                    <Badge variant="neutral">No portal flow yet</Badge>
                  )}
                </div>
              </Card>
            );
          })}
        </div>
      ) : null}
    </section>
  );
}
