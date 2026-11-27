import { useMemo, useState } from "react";

import type { PlanSummary } from "../types";
import {
  Button,
  EmptyState,
  LoadingState,
  MessageBar,
  PlanStatusBadge,
  ViewHeader,
  buttonClassName,
} from "../ui";

interface AuditViewProps {
  plans: PlanSummary[];
  /** Scenario names from the catalog (/api/catalog); a scenario it doesn't name shows its id. */
  scenarioNames?: Record<string, string>;
  loadState: "loading" | "ready" | "error";
  error: string | null;
  onRetry: () => void | Promise<void>;
}

const PAGE_SIZE = 10;

export function AuditView({ plans, scenarioNames = {}, loadState, error, onRetry }: AuditViewProps) {
  const [page, setPage] = useState(0);
  const pageCount = Math.max(1, Math.ceil(plans.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount - 1);

  const visiblePlans = useMemo(
    () => plans.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE),
    [currentPage, plans],
  );
  const first = plans.length ? currentPage * PAGE_SIZE + 1 : 0;
  const last = Math.min((currentPage + 1) * PAGE_SIZE, plans.length);

  return (
    <section className="view-shell" aria-labelledby="plans-title">
      <ViewHeader
        eyebrow="Plans · canonical change records"
        title="Every plan, every transition"
        titleId="plans-title"
        description="Review each governed operation by status, scenario, subject, approver, and time. Every row opens the canonical retained plan record."
        summary={loadState === "ready" ? <><strong>{plans.length}</strong> retained plan{plans.length === 1 ? "" : "s"}</> : undefined}
      />

      {loadState === "loading" ? (
        <LoadingState title="Loading plans…">Reading retained plan summaries.</LoadingState>
      ) : null}
      {loadState === "error" ? (
        <MessageBar
          variant="error"
          title="Plans unavailable."
          action={<Button variant="outline" onClick={() => void onRetry()}>Retry</Button>}
        >
          {error ?? "The plan store could not be read. Retry after the portal API is available."}
        </MessageBar>
      ) : null}
      {loadState === "ready" && plans.length === 0 ? (
        <EmptyState
          title="No plans recorded"
          action={<a className={buttonClassName("primary")} href="#/scenarios/remediate">Assess a vulnerability</a>}
        >
          Start with an assessment; its dry-run becomes the first canonical plan record.
        </EmptyState>
      ) : null}
      {loadState === "ready" && plans.length > 0 ? (
        <div className="stack">
          <div className="card table-wrap plans-table">
            <table aria-label="Plans">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Scenario</th>
                  <th>Subject</th>
                  <th>Approver</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {visiblePlans.map((plan) => (
                  <tr key={plan.plan_id}>
                    <td><PlanStatusBadge status={plan.status} /></td>
                    <td>{scenarioNames[plan.scenario_id] ?? plan.scenario_id}</td>
                    <td>
                      <a className="plan-record-link" href={`#/plans/${encodeURIComponent(plan.plan_id)}`}>
                        <span>{plan.trigger}</span>
                        <code>{plan.plan_id}</code>
                      </a>
                    </td>
                    <td>{plan.approved_by ?? "Not approved"}</td>
                    <td>
                      <time dateTime={plan.created_at}>{new Date(plan.created_at).toLocaleString()}</time>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <nav className="pagination" aria-label="Plans pages">
            <span>{first}–{last} of {plans.length}</span>
            <Button variant="outline" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>
              Previous page
            </Button>
            <Button variant="outline" disabled={currentPage >= pageCount - 1} onClick={() => setPage(currentPage + 1)}>
              Next page
            </Button>
          </nav>
        </div>
      ) : null}
    </section>
  );
}
