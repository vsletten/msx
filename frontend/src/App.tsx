import { IdentityContext, type Identity } from "./identity";
import { useCallback, useEffect, useMemo, useState } from "react";

import { portalApi } from "./api";
import { useCveList } from "./cveList";
import {
  DEFAULT_HASH,
  grantExpiresWithin,
  isAwaitingApproval,
  navigate,
  parseHash,
  type PortalRoute,
  type ScenarioView,
} from "./portal";
import { AppShell, type Breadcrumb, type NavCounts } from "./shell/AppShell";
import type {
  Diagnosis,
  Health,
  PlanArtifact,
  PlanSummary,
  RecordedGrant,
  StandingGrant,
} from "./types";
import { AuditView } from "./views/AuditView";
import { CatalogView } from "./views/CatalogView";
import { ConnectionsView } from "./views/ConnectionsView";
import { InventoryView } from "./views/InventoryView";
import { DiagnoseView } from "./views/DiagnoseView";
import { FleetView } from "./views/FleetView";
import { GatesView } from "./views/GatesView";
import { LeaverView } from "./views/LeaverView";
import { MonitorView } from "./views/MonitorView";
import { PatchExposureView } from "./views/PatchExposureView";
import { PlanRecordPage } from "./views/PlanRecordView";
import { ProvisionView } from "./views/ProvisionView";
import { RemediateView } from "./views/RemediateView";
import { RemediationDispatchView } from "./views/RemediationDispatchView";
import { SchedulesView } from "./views/SchedulesView";
import { WatchdogView } from "./views/WatchdogView";

type Theme = "light" | "dark";
type PlanDetails = Record<string, PlanArtifact>;
interface PlanDetailsLoad {
  details: PlanDetails;
  failedPlanIds: string[];
}

const scenarioLabels: Record<ScenarioView, string> = {
  diagnose: "Diagnose access",
  remediate: "Vulnerability remediation",
  "fix-packs": "Fix packs",
  monitor: "Notifications",
  provision: "Provisioning",
  fleet: "Fleet brief",
  leaver: "Leaver assurance",
  watchdog: "Expiry watchdog",
  "patch-intelligence": "Patch exposure",
};

const recordLabels = {
  plans: "Plans",
  schedules: "Schedules",
  grants: "Standing grants",
  gates: "Gates",
  outbox: "Outbox",
  catalog: "Catalog",
  connections: "Microsoft connections",
  inventory: "Inventory",
} as const;

const needsYouLabels = {
  approvals: "Awaiting approval",
  "verification-failed": "Verification failed",
  "grants-expiring": "Grants expiring",
} as const;

function savedTheme(): Theme | null {
  if (typeof window === "undefined") return null;
  const saved = window.localStorage.getItem("msx-portal-theme");
  return saved === "light" || saved === "dark" ? saved : null;
}

function readRoute(): PortalRoute {
  if (typeof window === "undefined") return parseHash(DEFAULT_HASH).route;
  return parseHash(window.location.hash).route;
}

function useHashRoute(): PortalRoute {
  const [route, setRoute] = useState<PortalRoute>(readRoute);

  useEffect(() => {
    function syncRoute() {
      const parsed = parseHash(window.location.hash);
      if (!parsed.recognized) window.history.replaceState(null, "", DEFAULT_HASH);
      setRoute(parsed.route);
    }

    syncRoute();
    window.addEventListener("hashchange", syncRoute);
    return () => window.removeEventListener("hashchange", syncRoute);
  }, []);

  return route;
}

async function loadPlanDetails(summaries: PlanSummary[]): Promise<PlanDetailsLoad> {
  const ids = [...new Set(summaries.map((summary) => summary.plan_id))];
  const results = await Promise.allSettled(ids.map((planId) => portalApi.getPlan(planId)));
  const details: PlanDetails = {};
  const failedPlanIds: string[] = [];
  results.forEach((result, index) => {
    const planId = ids[index];
    if (!planId) return;
    if (result.status === "fulfilled") details[planId] = result.value;
    else failedPlanIds.push(planId);
  });
  return { details, failedPlanIds };
}

function breadcrumbsFor(route: PortalRoute): Breadcrumb[] {
  switch (route.kind) {
    case "needs-you":
      return [{ label: "Needs you", href: DEFAULT_HASH }, { label: needsYouLabels[route.view] }];
    case "scenario":
      return [{ label: "Scenarios" }, { label: scenarioLabels[route.view] }];
    case "record":
      return [{ label: "Records" }, { label: recordLabels[route.view] }];
    case "plan":
      return [{ label: "Plans", href: "#/plans" }, { label: route.planId }];
  }
}

type NeedsYouLoadStatus = "loading" | "ready" | "error";

function NeedsYouPlans({
  title,
  plans,
  status = "ready",
  errorLabel = "Approval details unavailable",
  errorMessage = "Approval details unavailable for one or more plans. Showing confirmed items only.",
}: {
  title: string;
  plans: PlanSummary[];
  status?: NeedsYouLoadStatus;
  errorLabel?: string;
  errorMessage?: string;
}) {
  return (
    <section aria-labelledby="needs-you-title">
      <p className="eyebrow">Needs you · governed operations</p>
      <h1 id="needs-you-title">{title}</h1>
      <p className="lede">Items requiring an operator decision or follow-up.</p>
      <div className="card audit-list">
        {status === "loading" ? (
          <p className="empty" aria-busy="true">Loading approval data…</p>
        ) : (
          <>
            {status === "error" ? (
              <div className="notice error" role="alert" aria-label={errorLabel}>
                {errorMessage}
              </div>
            ) : null}
            {plans.map((plan) => (
              <a className="plan-row" href={`#/plans/${encodeURIComponent(plan.plan_id)}`} key={plan.plan_id}>
                <span className={`pill ${plan.status === "failed" ? "cause" : "hold"}`}>
                  {plan.status.replace("_", " ")}
                </span>
                <span className="plan-main">
                  <strong>{plan.trigger} · {plan.decision}</strong>
                  <span className="mono">{plan.plan_id} · {plan.n_steps} steps</span>
                </span>
                <time className="mono" dateTime={plan.created_at}>
                  {new Date(plan.created_at).toLocaleString()}
                </time>
              </a>
            ))}
            {plans.length === 0 && status === "ready" ? (
              <p className="empty">Nothing needs attention here.</p>
            ) : null}
          </>
        )}
      </div>
    </section>
  );
}

function ExpiringGrants({ grants, status }: { grants: StandingGrant[]; status: NeedsYouLoadStatus }) {
  return (
    <section aria-labelledby="needs-you-title">
      <p className="eyebrow">Needs you · trust ramp</p>
      <h1 id="needs-you-title">Grants expiring</h1>
      <p className="lede">Standing grants that expire within seven days.</p>
      <div className="card audit-list">
        {status === "loading" ? (
          <p className="empty" aria-busy="true">Loading standing grant data…</p>
        ) : status === "error" ? (
          <div className="notice error" role="alert" aria-label="Standing grant data unavailable">
            Standing grant data unavailable. Expiring-grant totals cannot be determined.
          </div>
        ) : grants.length ? (
          grants.map((grant) => (
            <a className="plan-row" href="#/grants" key={`${grant.class_key}-${grant.granted_at}`}>
              <span className="pill hold">expiring</span>
              <span className="plan-main">
                <strong>{grant.class_key}</strong>
                <span className="mono">{grant.autonomy.replaceAll("_", "-")} · by {grant.granted_by}</span>
              </span>
              <time className="mono" dateTime={grant.expires_at ?? undefined}>
                {grant.expires_at ? new Date(grant.expires_at).toLocaleString() : ""}
              </time>
            </a>
          ))
        ) : (
          <p className="empty">No standing grants expire within seven days.</p>
        )}
      </div>
    </section>
  );
}

/** The grants record, expired grants included: its own read, since the dispatch options
 * carry only the grants that still apply. */
function StandingGrantsView() {
  const [grants, setGrants] = useState<RecordedGrant[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let active = true;
    void portalApi.grants()
      .then((loaded) => {
        if (active) setGrants(loaded);
      })
      .catch(() => {
        if (active) setFailed(true);
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <section aria-labelledby="grants-title">
      <p className="eyebrow">Records · trust ramp</p>
      <h1 id="grants-title">Standing grants</h1>
      <p className="lede">Approval classes recorded for remediation dispatch. Expired grants approve nothing.</p>
      <div className="card audit-list">
        {failed ? (
          <div className="notice error" role="alert" aria-label="Standing grants unavailable">
            Standing grants unavailable.
          </div>
        ) : grants === null ? (
          <p className="empty" aria-busy="true">Loading standing grants…</p>
        ) : grants.length ? grants.map((grant) => (
          <div className="plan-row" key={`${grant.class_key}-${grant.granted_at}`}>
            {grant.active
              ? <span className="pill info">{grant.autonomy.replaceAll("_", "-")}</span>
              : <span className="pill idle">expired</span>}
            <span className="plan-main">
              <strong>{grant.class_key}</strong>
              <span className="mono">{grant.autonomy.replaceAll("_", "-")} · granted by {grant.granted_by}{grant.note ? ` · ${grant.note}` : ""}</span>
            </span>
            <time className="mono" dateTime={grant.expires_at ?? undefined}>
              {grant.expires_at
                ? `${grant.active ? "expires" : "expired"} ${new Date(grant.expires_at).toLocaleString()}`
                : "No expiry"}
            </time>
          </div>
        )) : <p className="empty">No standing grants recorded.</p>}
      </div>
    </section>
  );
}

/** The grants that can approve now. Read from the grant record, not the Fix packs
 * options, which also read every managed device in the tenant. */
function activeGrants(recorded: RecordedGrant[]): StandingGrant[] {
  return recorded.filter((grant) => grant.active);
}

export function App() {
  const route = useHashRoute();
  const [theme, setTheme] = useState<Theme | null>(savedTheme);
  // Read once a CVE picker first needs it; both pickers share it.
  const cveList = useCveList();
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [plans, setPlans] = useState<PlanSummary[]>([]);
  const [plansStatus, setPlansStatus] = useState<NeedsYouLoadStatus>("loading");
  const [planDetails, setPlanDetails] = useState<PlanDetails>({});
  const [planDetailFailures, setPlanDetailFailures] = useState<string[] | null>(null);
  const [grants, setGrants] = useState<StandingGrant[]>([]);
  const [grantsStatus, setGrantsStatus] = useState<NeedsYouLoadStatus>("loading");
  const [diagnosis, setDiagnosis] = useState<Diagnosis | null>(null);
  const [selectedUpn, setSelectedUpn] = useState("");
  const [activePlan, setActivePlan] = useState<PlanArtifact | null>(null);
  // Scenario names as the catalog states them; until it loads, views show the raw id.
  const [scenarioNames, setScenarioNames] = useState<Record<string, string>>({});
  const [bootError, setBootError] = useState<string | null>(null);

  const refreshPlans = useCallback(async () => {
    const [plansResult, grantsResult] = await Promise.allSettled([
      portalApi.listPlans(),
      portalApi.grants(),
    ]);
    if (grantsResult.status === "fulfilled") {
      setGrants(activeGrants(grantsResult.value));
      setGrantsStatus("ready");
    } else {
      setGrantsStatus("error");
    }
    if (plansResult.status === "rejected") {
      setPlansStatus("error");
      return;
    }

    const loadedPlans = plansResult.value;
    setPlans(loadedPlans);
    setPlansStatus("ready");
    const loadedDetails = await loadPlanDetails(loadedPlans);
    setPlanDetails(loadedDetails.details);
    setPlanDetailFailures(loadedDetails.failedPlanIds);
  }, []);

  useEffect(() => {
    if (theme) {
      document.documentElement.dataset.theme = theme;
      window.localStorage.setItem("msx-portal-theme", theme);
    } else {
      delete document.documentElement.dataset.theme;
    }
  }, [theme]);

  useEffect(() => {
    let active = true;

    // Each boot read stands alone: the tenant's subjects failing to load is that view's
    // error, while status and identity failing leave the whole portal unusable.
    const bootFailed = (cause: unknown) => {
      if (active) setBootError(cause instanceof Error ? cause.message : "Portal API boot failed");
    };
    void portalApi.health()
      .then((loadedHealth) => {
        if (active) setHealth(loadedHealth);
      })
      .catch(bootFailed);
    void portalApi.me()
      .then((loadedIdentity) => {
        if (active) setIdentity(loadedIdentity);
      })
      .catch(bootFailed);
    void portalApi.catalog()
      .then((catalog) => {
        if (active) setScenarioNames(Object.fromEntries(catalog.map((scenario) => [scenario.id, scenario.name])));
      })
      .catch(() => undefined);

    void portalApi.latestDiagnosis()
      .then((loadedDiagnosis) => {
        if (!active) return;
        setDiagnosis(loadedDiagnosis);
        setSelectedUpn(loadedDiagnosis?.subject ?? "");
      })
      .catch(() => undefined);

    void portalApi.grants()
      .then((recorded) => {
        if (!active) return;
        setGrants(activeGrants(recorded));
        setGrantsStatus("ready");
      })
      .catch(() => {
        if (active) setGrantsStatus("error");
      });

    void portalApi.listPlans()
      .then(async (loadedPlans) => ({
        loadedPlans,
        loadedDetails: await loadPlanDetails(loadedPlans),
      }))
      .then(({ loadedPlans, loadedDetails }) => {
        if (!active) return;
        setPlans(loadedPlans);
        setPlansStatus("ready");
        setPlanDetails(loadedDetails.details);
        setPlanDetailFailures(loadedDetails.failedPlanIds);
        setActivePlan(loadedPlans[0] ? loadedDetails.details[loadedPlans[0].plan_id] ?? null : null);
      })
      .catch(() => {
        if (!active) return;
        setPlansStatus("error");
      });

    return () => {
      active = false;
    };
  }, []);

  function toggleTheme() {
    const systemDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const current = theme ?? (systemDark ? "dark" : "light");
    setTheme(current === "dark" ? "light" : "dark");
  }

  function updateActivePlan(plan: PlanArtifact | null) {
    setActivePlan(plan);
    if (plan) {
      setPlanDetails((current) => ({ ...current, [plan.plan_id]: plan }));
      setPlanDetailFailures((current) => current?.filter((planId) => planId !== plan.plan_id) ?? null);
    }
  }

  function openPlan(plan: PlanArtifact | null) {
    updateActivePlan(plan);
    if (plan) navigate(`#/plans/${encodeURIComponent(plan.plan_id)}`);
  }

  const awaitingApproval = useMemo(
    () => plans.filter((plan) => isAwaitingApproval(plan, planDetails[plan.plan_id])),
    [planDetails, plans],
  );
  const verificationFailed = useMemo(
    () => plans.filter((plan) => plan.status === "failed"),
    [plans],
  );
  const expiringGrants = useMemo(
    () => grants.filter((grant) => grantExpiresWithin(grant, new Date(), 7)),
    [grants],
  );
  const approvalStatus: NeedsYouLoadStatus = plansStatus !== "ready"
    ? plansStatus
    : planDetailFailures === null
      ? "loading"
      : planDetailFailures.length > 0
        ? "error"
        : "ready";
  const counts: NavCounts = {
    approvals: plansStatus === "error"
      ? "!"
      : approvalStatus === "loading"
        ? "…"
        : approvalStatus === "error"
          ? `${awaitingApproval.length.toString()}+`
          : awaitingApproval.length,
    verificationFailed: plansStatus === "loading" ? "…" : plansStatus === "error" ? "!" : verificationFailed.length,
    grantsExpiring: grantsStatus === "loading" ? "…" : grantsStatus === "error" ? "!" : expiringGrants.length,
    plans: plansStatus === "loading" ? "…" : plansStatus === "error" ? "!" : plans.length,
  };

  function scenarioPanel(view: ScenarioView) {
    switch (view) {
      case "diagnose":
        return (
          <DiagnoseView
            diagnosis={diagnosis}
            selectedUpn={selectedUpn}
            onSelectedUpnChange={setSelectedUpn}
            onDiagnosisChange={setDiagnosis}
            onPlanChange={openPlan}
            onPlansChanged={refreshPlans}
          />
        );
      case "remediate":
        return (
          <RemediateView
            cveList={cveList}
            backends={health?.judgment_backends ?? null}
            models={health?.judgment_models ?? null}
            onPlanChange={openPlan}
            onPlansChanged={refreshPlans}
          />
        );
      case "fix-packs":
        return (
          <RemediationDispatchView
            backends={health?.judgment_backends ?? null}
            models={health?.judgment_models ?? null}
            onPlanChange={openPlan}
            onPlansChanged={refreshPlans}
          />
        );
      case "monitor":
        return <MonitorView />;
      case "provision":
        return <ProvisionView />;
      case "fleet":
        return <FleetView />;
      case "leaver":
        return <LeaverView />;
      case "watchdog":
        return <WatchdogView />;
      case "patch-intelligence":
        return <PatchExposureView cveList={cveList} onOpenView={(next) => navigate(`#/scenarios/${next}`)} />;
    }
  }

  const currentPanel = (() => {
    switch (route.kind) {
      case "needs-you":
        if (route.view === "approvals") {
          return (
            <NeedsYouPlans
              title="Awaiting approval"
              plans={awaitingApproval}
              status={approvalStatus}
              errorLabel={plansStatus === "error" ? "Plan list unavailable" : undefined}
              errorMessage={plansStatus === "error"
                ? "Plan list unavailable. Approval totals cannot be determined."
                : undefined}
            />
          );
        }
        if (route.view === "verification-failed") {
          return (
            <NeedsYouPlans
              title="Verification failed"
              plans={verificationFailed}
              status={plansStatus}
              errorLabel="Plan list unavailable"
              errorMessage="Plan list unavailable. Verification-failure totals cannot be determined."
            />
          );
        }
        return <ExpiringGrants grants={expiringGrants} status={grantsStatus} />;
      case "scenario":
        return scenarioPanel(route.view);
      case "plan": {
        const plan = planDetails[route.planId] ?? (activePlan?.plan_id === route.planId ? activePlan : null);
        return (
          <PlanRecordPage
            key={route.planId}
            planId={route.planId}
            approvalLinkExpiresAt={route.approvalLinkExpiresAt}
            scenarioNames={scenarioNames}
            initialPlan={plan}
            onPlanChange={(updated) => updateActivePlan(updated)}
            onPlansChanged={refreshPlans}
          />
        );
      }
      case "record":
        switch (route.view) {
          case "plans":
            return (
              <AuditView
                plans={plans}
                scenarioNames={scenarioNames}
                loadState={plansStatus}
                error={plansStatus === "error" ? "The plan list could not be loaded." : null}
                onRetry={refreshPlans}
              />
            );
          case "schedules":
            return (
              <SchedulesView
                onOpenPlan={(planId) => {
                  navigate(`#/plans/${encodeURIComponent(planId)}`);
                  return Promise.resolve();
                }}
                onPlansChanged={refreshPlans}
              />
            );
          case "grants":
            return <StandingGrantsView />;
          case "gates":
            return <GatesView health={health} />;
          case "outbox":
            return <MonitorView />;
          case "catalog":
            return <CatalogView onOpenView={(next) => navigate(`#/scenarios/${next}`)} />;
          case "connections":
            return <ConnectionsView />;
          case "inventory":
            return <InventoryView />;
        }
    }
  })();

  return (
    <IdentityContext.Provider value={identity}>
    <AppShell
      currentHash={route.hash}
      counts={counts}
      health={health}
      breadcrumbs={breadcrumbsFor(route)}
      onToggleTheme={toggleTheme}
    >
      {bootError ? (
        <div className="notice error boot-error" role="alert">
          <strong>Portal API unavailable.</strong> {bootError}
        </div>
      ) : null}
      {currentPanel}
    </AppShell>
    </IdentityContext.Provider>
  );
}
