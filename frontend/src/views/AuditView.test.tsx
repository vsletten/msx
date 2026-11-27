import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import type { PlanSummary } from "../types";
import { AuditView } from "./AuditView";

const plans: PlanSummary[] = Array.from({ length: 11 }, (_, index) => ({
  plan_id: `plan-${String(index + 1).padStart(2, "0")}`,
  scenario_id: index % 2 ? "compliance-rescue" : "vuln-remediation",
  trigger: index % 2 ? "User One blocked by stale compliance" : `CVE-2026-${String(9900 + index)}`,
  decision: "expedite",
  status: index === 0 ? "verified" : "dry_run",
  judgment_source: "rules",
  approved_by: index === 0 ? "Ada Admin" : null,
  created_at: `2026-10-01T${String(index).padStart(2, "0")}:00:00Z`,
  n_steps: 2,
}));

describe("Plans view", () => {
  it("renders explicit loading, error, and actionable empty states", () => {
    const retry = vi.fn();
    const { rerender } = render(<AuditView plans={[]} loadState="loading" error={null} onRetry={retry} />);
    expect(screen.getByRole("status")).toHaveAttribute("aria-busy", "true");
    expect(screen.getByText("Loading plans…")).toBeInTheDocument();

    rerender(<AuditView plans={[]} loadState="error" error="plan store unavailable" onRetry={retry} />);
    expect(screen.getByRole("alert")).toHaveTextContent("plan store unavailable");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);

    rerender(<AuditView plans={[]} loadState="ready" error={null} onRetry={retry} />);
    expect(screen.getByRole("link", { name: "Assess a vulnerability" })).toHaveAttribute("href", "#/scenarios/remediate");
  });

  it("renders a paged canonical plan table with the required columns", () => {
    render(<AuditView plans={plans} loadState="ready" error={null} onRetry={() => undefined} />);
    const table = screen.getByRole("table", { name: "Plans" });
    for (const heading of ["Status", "Scenario", "Subject", "Approver", "Time"]) {
      expect(within(table).getByRole("columnheader", { name: heading })).toBeInTheDocument();
    }
    expect(within(table).getByRole("link", { name: /plan-01/ })).toHaveAttribute("href", "#/plans/plan-01");
    expect(within(table).getByText("Verified")).toBeInTheDocument();
    expect(screen.getByText("1–10 of 11")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /plan-11/ })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByRole("link", { name: /plan-11/ })).toHaveAttribute("href", "#/plans/plan-11");
    expect(screen.getByText("11–11 of 11")).toBeInTheDocument();
  });

  it("names each scenario as the catalog does, and otherwise by its id", () => {
    const rows = [plans[0], plans[1]].filter((plan): plan is PlanSummary => Boolean(plan));
    const { rerender } = render(<AuditView plans={rows} loadState="ready" error={null} onRetry={() => undefined} />);
    const table = screen.getByRole("table", { name: "Plans" });
    expect(within(table).getByText("vuln-remediation")).toBeInTheDocument();
    expect(within(table).getByText("compliance-rescue")).toBeInTheDocument();
    rerender(<AuditView plans={rows} scenarioNames={{ "compliance-rescue": "Rescue a blocked user" }} loadState="ready" error={null} onRetry={() => undefined} />);
    expect(within(screen.getByRole("table", { name: "Plans" })).getByText("Rescue a blocked user")).toBeInTheDocument();
    expect(screen.queryByText("Compliance rescue")).not.toBeInTheDocument();
  });
});
