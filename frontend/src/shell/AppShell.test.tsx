import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import type { Health } from "../types";
import { AppShell } from "./AppShell";

const counts = { approvals: 0, verificationFailed: 0, grantsExpiring: 0, plans: 0 };
const backends = { rules: true, typesafe: false, ollama: false, anthropic: false };
const noop = () => undefined;

function renderShell(health: Health | null) {
  render(<AppShell currentHash="#/plans" counts={counts} health={health} breadcrumbs={[]} onToggleTheme={noop}><p>Page</p></AppShell>);
  return screen.getByRole("navigation", { name: "Portal" });
}

describe("tenant badge and mode banner", () => {
  it("shows the tenant's domain and live when signed in to Microsoft", () => {
    const sidebar = renderShell({ status: "ok", mode: "live", tenant: "contoso.example", live_capable: true, live_blockers: [], judgment_backends: backends });
    expect(within(sidebar).getByText("contoso.example")).toBeInTheDocument();
    expect(within(sidebar).getByText("live")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Live: contoso.example");
  });

  it("offers Microsoft sign-in when the deployment has a tenant but this person isn't signed in", () => {
    const sidebar = renderShell({ status: "ok", mode: "signed_out", tenant: null, live_capable: true, live_blockers: ["your Microsoft sign-in has lapsed"], judgment_backends: backends });
    expect(within(sidebar).getByRole("link", { name: "Not signed in to Microsoft" })).toHaveAttribute("href", "/auth/m365/start?next=/");
    expect(within(sidebar).queryByText("live")).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Can't reach the Microsoft tenant: your Microsoft sign-in has lapsed.");
    expect(within(screen.getByRole("status")).getByRole("link", { name: "Sign in to Microsoft" })).toHaveAttribute("href", "/auth/m365/start?next=/");
  });

  it("says no tenant is connected when the deployment has none", () => {
    const sidebar = renderShell({ status: "ok", mode: "unavailable", tenant: null, live_capable: false, live_blockers: [], judgment_backends: backends });
    expect(within(sidebar).getByText("No Microsoft tenant connected")).toBeInTheDocument();
    expect(within(sidebar).queryByText("live")).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("No Microsoft tenant connected: this deployment can't read or change a tenant.");
    expect(screen.queryByRole("link", { name: /Sign in/ })).not.toBeInTheDocument();
  });

  it("shows only an ellipsis while status loads, and never a search box", () => {
    const sidebar = renderShell(null);
    expect(within(sidebar).getByText("…")).toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(screen.queryByText(/Search plans/)).not.toBeInTheDocument();
  });
});

describe("sidebar footer", () => {
  it("labels each configured provider with the model the server reports", () => {
    const sidebar = renderShell({
      status: "ok",
      mode: "live",
      tenant: "contoso.example",
      judgment_backends: { rules: true, typesafe: true, ollama: false, anthropic: true },
      judgment_models: { typesafe: "jev-model", anthropic: "compiler-model" },
    });
    expect(within(sidebar).getByText(/Configured providers: TypeSafe · jev-model, Anthropic · compiler-model/)).toBeInTheDocument();
    expect(within(sidebar).getByText(/rules fallback available/)).toBeInTheDocument();
  });

  it("claims no rules fallback the server doesn't report", () => {
    const sidebar = renderShell({ status: "ok", judgment_backends: { ...backends, rules: false } });
    expect(within(sidebar).queryByText(/rules fallback available/)).not.toBeInTheDocument();
  });

  it("shows the tenant's time zone", () => {
    const set = renderShell({ status: "ok", judgment_backends: backends, tenant_timezone: "Europe/London", tenant_timezone_set: true, tenant_timezone_note: null });
    expect(within(set).getByText(/Tenant time zone: Europe\/London/)).toBeInTheDocument();
  });

  it("says when the tenant's time zone isn't set, with the server's reason", () => {
    const sidebar = renderShell({ status: "ok", judgment_backends: backends, tenant_timezone: null, tenant_timezone_set: false, tenant_timezone_note: "Set MSX_TENANT_TIMEZONE." });
    expect(within(sidebar).getByText(/Tenant time zone: not set/)).toHaveAttribute("title", "Set MSX_TENANT_TIMEZONE.");
  });
});
