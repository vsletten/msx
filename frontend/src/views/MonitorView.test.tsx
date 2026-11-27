import { render } from "../testIdentity";
import { fireEvent, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import type { CatalogScenario, NotificationConfig, OutboxEntry } from "../types";
import { MonitorView } from "./MonitorView";

afterEach(() => vi.restoreAllMocks());

const config: NotificationConfig = {
  channels: ["teams"],
  teams_webhook_host: "contoso.webhook.office.example",
  webhook_host: "",
  availability: {
    teams: {
      ready: true,
      reason: null,
      last: { status: "delivered", at: "2026-10-15T09:00:00Z", result: "HTTP 202", next_attempt_at: null },
    },
    webhook: { ready: false, reason: "No webhook URL.", last: null },
  },
};

const tracking: CatalogScenario = {
  id: "deployment-tracking",
  name: "Deployment tracking",
  kind: "read",
  status: "planned",
  summary: "Tracks update deployment progress and explains failed device states.",
  surfaces: ["Intune report export", "Intune managed devices"],
  grounding: "",
  trust: "read-only",
};

function entry(index: number, overrides: Partial<OutboxEntry> = {}): OutboxEntry {
  return {
    at: new Date(Date.UTC(2026, 9, 15, 9, index)).toISOString(),
    channel: "teams",
    event: `Device failed: ${index.toString()}`,
    request: {},
    source: "",
    scenario: "patch-exposure",
    dedup_key: `key-${index.toString()}`,
    status: "delivered",
    target: "contoso.webhook.office.example",
    attempts: 1,
    result: "HTTP 202",
    delivered_at: null,
    ...overrides,
  };
}

describe("deployment tracking and notifications", () => {
  it("takes what tracking can't do yet from the catalog, and offers no deployment poll", async () => {
    vi.spyOn(portalApi, "notificationConfig").mockResolvedValue(config);
    vi.spyOn(portalApi, "outbox").mockResolvedValue([]);
    vi.spyOn(portalApi, "catalog").mockResolvedValue([tracking]);

    render(<MonitorView />);

    expect(await screen.findByText("Deployment tracking: Planned.")).toBeInTheDocument();
    expect(screen.getByText(/It reads Intune report export, Intune managed devices/)).toBeInTheDocument();
    expect(screen.queryByText(/which msx doesn't read yet/)).not.toBeInTheDocument();
    expect(await screen.findByRole("checkbox", { name: "Teams" })).toBeChecked();
    expect(screen.queryByRole("button", { name: /Poll/ })).not.toBeInTheDocument();
  });

  it("says nothing about tracking once the catalog lists it as live", async () => {
    vi.spyOn(portalApi, "notificationConfig").mockResolvedValue(config);
    vi.spyOn(portalApi, "outbox").mockResolvedValue([]);
    vi.spyOn(portalApi, "catalog").mockResolvedValue([{ ...tracking, status: "live" }]);

    render(<MonitorView />);

    expect(await screen.findByRole("checkbox", { name: "Teams" })).toBeInTheDocument();
    expect(screen.queryByText(/Deployment tracking:/)).not.toBeInTheDocument();
  });

  it("shows where each channel goes and why one can't deliver, never a recorded-only claim", async () => {
    vi.spyOn(portalApi, "notificationConfig").mockResolvedValue(config);
    vi.spyOn(portalApi, "outbox").mockResolvedValue([]);
    vi.spyOn(portalApi, "catalog").mockResolvedValue([]);

    render(<MonitorView />);

    expect(await screen.findByText("contoso.webhook.office.example")).toBeInTheDocument();
    expect(screen.getByText("No webhook URL.")).toBeInTheDocument();
    expect(screen.getByText("1 delivering")).toBeInTheDocument();
    expect(screen.queryByText(/not sent/i)).not.toBeInTheDocument();
  });

  it("counts a channel as delivering only once a send has landed on it", async () => {
    const unproven: NotificationConfig = {
      ...config,
      channels: ["teams", "webhook"],
      webhook_host: "hooks.contoso.example",
      availability: {
        ...config.availability,
        teams: {
          ready: true,
          reason: null,
          last: { status: "failed", at: "2026-10-15T09:00:00Z", result: "HTTP 400", next_attempt_at: null },
        },
        webhook: { ready: true, reason: null, last: null },
      },
    };
    vi.spyOn(portalApi, "notificationConfig").mockResolvedValue(unproven);
    vi.spyOn(portalApi, "outbox").mockResolvedValue([]);
    vi.spyOn(portalApi, "catalog").mockResolvedValue([]);

    render(<MonitorView />);

    expect(await screen.findByText("None delivered yet")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
    expect(screen.getByText("Nothing sent yet")).toBeInTheDocument();
    expect(screen.queryByText(/Can deliver/)).not.toBeInTheDocument();
  });

  it("pages the whole outbox with its true count, and shows each delivery", async () => {
    const entries = [
      ...Array.from({ length: 12 }, (_, index) => entry(index)),
      entry(12, { status: "failed", result: "HTTP 503" }),
    ];
    vi.spyOn(portalApi, "notificationConfig").mockResolvedValue(config);
    vi.spyOn(portalApi, "outbox").mockResolvedValue(entries);
    vi.spyOn(portalApi, "catalog").mockResolvedValue([]);

    render(<MonitorView />);

    expect(await screen.findByText("13 total")).toBeInTheDocument();
    const pages = screen.getByRole("navigation", { name: "Outbox pages" });
    expect(within(pages).getByText("1–10 of 13")).toBeInTheDocument();
    fireEvent.click(within(pages).getByRole("button", { name: "Next page" }));
    expect(within(pages).getByText("11–13 of 13")).toBeInTheDocument();
    expect(screen.getByText("Device failed: 12")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
    expect(screen.getByText("HTTP 503")).toBeInTheDocument();
  });

  it("keeps each notification panel usable when the other fails to load", async () => {
    vi.spyOn(portalApi, "notificationConfig").mockRejectedValue(new Error("config unavailable"));
    vi.spyOn(portalApi, "outbox").mockRejectedValue(new Error("outbox unavailable"));
    vi.spyOn(portalApi, "catalog").mockResolvedValue([]);

    render(<MonitorView />);

    expect(await screen.findByText("Notification settings unavailable.")).toBeInTheDocument();
    expect(await screen.findByText("Notification outbox unavailable.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry notification settings" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry outbox" })).toBeInTheDocument();
  });
});
