import { fireEvent, render, screen } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import { IdentityContext, type Identity } from "../identity";
import { TopBar } from "../shell/AppShell";
import type { M365Connections } from "../types";
import { ConnectionsView } from "./ConnectionsView";

const TENANT = "11111111-2222-3333-4444-555555555555";
const noop = () => undefined;

const connected: Identity = {
  id: "person-1",
  email: "alex@ops.example",
  name: "Alex",
  role: "admin",
  mode: "live",
  live_blockers: [],
  live_capable: true,
  microsoft: {
    upn: "admin@contoso.example",
    display_name: "Test Admin",
    tenant_id: TENANT,
    connected_at: "2026-10-08T15:00:00Z",
    last_used_at: "2026-10-08T15:05:00Z",
    roles: ["MSX.Admin"],
  },
};

const unconnected: Identity = {
  id: "person-2",
  email: "user.two@contoso.example",
  name: "User Two",
  role: "viewer",
  mode: "signed_out",
  live_blockers: ["you haven't signed in to Microsoft yet"],
  live_capable: true,
  microsoft: null,
};

const listing: M365Connections = {
  configured: true,
  tenant_id: TENANT,
  connections: [
    {
      connection_id: "c-1",
      person_id: "person-1",
      person_email: "alex@ops.example",
      tenant_id: TENANT,
      oid: "00000000-0000-0000-0000-00000000a11c",
      upn: "admin@contoso.example",
      display_name: "Test Admin",
      roles: ["MSX.Admin"],
      connected_at: "2026-10-08T15:00:00Z",
      last_used_at: "2026-10-08T15:05:00Z",
      revoked_at: null,
    },
    {
      connection_id: "c-2",
      person_id: "person-3",
      person_email: "sam@ops.example",
      tenant_id: TENANT,
      oid: "00000000-0000-0000-0000-00000000b0b0",
      upn: "sam@contoso.example",
      display_name: "Sam",
      roles: [],
      connected_at: "2026-10-08T14:00:00Z",
      last_used_at: null,
      revoked_at: "2026-10-08T14:30:00Z",
    },
    {
      connection_id: "c-3",
      person_id: "person-4",
      person_email: "lee@ops.example",
      tenant_id: TENANT,
      oid: "00000000-0000-0000-0000-00000000c0c0",
      upn: "lee@contoso.example",
      display_name: "Lee",
      roles: ["MSX.Approver"],
      connected_at: "2026-10-08T13:00:00Z",
      last_used_at: "2026-10-08T13:30:00Z",
      revoked_at: null,
      lapsed: true,
    },
  ],
};

function renderAs(identity: Identity | null, ui: ReactElement) {
  return render(<IdentityContext.Provider value={identity}>{ui}</IdentityContext.Provider>);
}

describe("Microsoft connections", () => {
  afterEach(() => vi.restoreAllMocks());

  it("lists connected people with their Microsoft account, roles, and last use", async () => {
    vi.spyOn(portalApi, "m365Connections").mockResolvedValue(listing);
    renderAs(connected, <ConnectionsView />);
    expect(await screen.findByRole("cell", { name: "alex@ops.example" })).toBeInTheDocument();
    expect(screen.getByText(/Acting as/)).toHaveTextContent("admin@contoso.example");
    expect(screen.getByRole("cell", { name: "sam@contoso.example" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "none (viewer)" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "not yet" })).toBeInTheDocument();
    expect(screen.getByText("Signed out")).toBeInTheDocument();
    expect(screen.getByText("Sign-in lapsed")).toBeInTheDocument();
    expect(screen.getAllByText(TENANT).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Sign in to Microsoft" })).not.toBeInTheDocument();
  });

  it("explains why a signed-out person can't reach the tenant and offers sign-in", async () => {
    vi.spyOn(portalApi, "m365Connections").mockResolvedValue({ ...listing, connections: [] });
    renderAs(unconnected, <ConnectionsView />);
    expect(await screen.findByText("Nobody has connected yet")).toBeInTheDocument();
    expect(screen.getByText("Not signed in")).toBeInTheDocument();
    expect(screen.getByText(/Can't reach the tenant for you: you haven't signed in to Microsoft yet/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign in to Microsoft" })).toBeInTheDocument();
  });

  it("says plainly when no tenant is configured", async () => {
    vi.spyOn(portalApi, "m365Connections").mockResolvedValue({ configured: false, tenant_id: null, connections: [] });
    renderAs({ ...unconnected, mode: "unavailable", live_capable: false, live_blockers: [] }, <ConnectionsView />);
    expect(await screen.findByText("No tenant is configured")).toBeInTheDocument();
    expect(screen.getByText("No tenant")).toBeInTheDocument();
    expect(screen.getByText(/isn't connected to a Microsoft tenant/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sign in to Microsoft" })).not.toBeInTheDocument();
  });

  it("recovers from a failed load", async () => {
    const load = vi.spyOn(portalApi, "m365Connections")
      .mockRejectedValueOnce(new Error("Portal API unavailable"))
      .mockResolvedValueOnce(listing);
    renderAs(connected, <ConnectionsView />);
    expect(await screen.findByText(/Portal API unavailable/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("cell", { name: "alex@ops.example" })).toBeInTheDocument();
    expect(load).toHaveBeenCalledTimes(2);
  });
});

describe("shell in a deployment connected to a tenant", () => {
  it("shows the Microsoft account the app acts as", () => {
    renderAs(connected, <TopBar breadcrumbs={[]} onToggleTheme={noop} />);
    expect(screen.getByRole("link", { name: "Acting as admin@contoso.example" })).toHaveAttribute("href", "#/connections");
  });
});
