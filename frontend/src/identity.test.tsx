import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { AppShell, TopBar } from "./shell/AppShell";
import { IdentityContext, type Identity } from "./identity";
import { PlanRecordView } from "./views/PlanRecordView";
import { testPlan } from "./views/PlanRecordView.testdata";

const noop = () => undefined;
const refresh = () => Promise.resolve();

it("explains masked records without hiding visible content", () => {
  render(<AppShell currentHash="#/plans" counts={{ approvals: 0, verificationFailed: 0, grantsExpiring: 0, plans: 1 }} health={{ status: "ok", masked_count: 7, judgment_backends: { rules: true, typesafe: false, anthropic: false, ollama: false } }} breadcrumbs={[]} onToggleTheme={noop}><p>Visible plan</p></AppShell>);
  expect(screen.getByText("7 records are masked in this copy of the database")).toBeInTheDocument();
  expect(screen.getByText("Visible plan")).toBeInTheDocument();
});

describe("signed-in permissions", () => {
  it.each([null, "operator", "viewer"] as const)("requires an approver for plan actions with %s identity", (role) => {
    const identity: Identity | null = role ? { id: "test-person", email: "operator@contoso.example", name: "Test Operator", role } : null;
    render(<IdentityContext.Provider value={identity}><PlanRecordView plan={testPlan()} onPlanChange={noop} onPlansChanged={refresh} onRefresh={refresh} /></IdentityContext.Provider>);
    expect(screen.getByText("Approver role required.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approve and record/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reject…" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Approver")).not.toBeInTheDocument();
  });
});

// A sign-in proxy may answer sign-out with a 401 page after clearing its cookie.
// A native POST navigation displays that page without mistaking 401 for failure.
it("posts sign-out as a page navigation owned by the gate", () => {
  const identity: Identity = { id: "test", email: "ada@example.test", name: "Ada", role: "admin", sign_out_url: "/oauth2/sign_out" };
  render(<IdentityContext.Provider value={identity}><TopBar breadcrumbs={[]} onToggleTheme={noop} /></IdentityContext.Provider>);
  const form = screen.getByRole("button", { name: "Sign out" }).closest("form");
  expect(form).toHaveAttribute("action", "/oauth2/sign_out");
  expect(form).toHaveAttribute("method", "post");
  expect(screen.getByRole("button", { name: "Sign out" })).toHaveAttribute("type", "submit");
});

it("does not offer sign-out on a laptop", () => {
  render(<TopBar breadcrumbs={[]} onToggleTheme={noop} />);
  expect(screen.queryByRole("button", { name: "Sign out" })).not.toBeInTheDocument();
});
