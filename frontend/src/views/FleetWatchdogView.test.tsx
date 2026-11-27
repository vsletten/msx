import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import type { InventoryDataset, InventoryStatus, Job, PostureBrief, Recorded, SigninHistoryStatus, WatchdogBrief } from "../types";
import { FleetView, SIGNIN_HISTORY_POLL_MS } from "./FleetView";
import { WatchdogView } from "./WatchdogView";

const posture: PostureBrief & Recorded = {
  headline: "Two fleet items need review.",
  findings: [],
  notify: "per_event",
  notifications: ["Fleet item changed"],
  notifications_recorded: 1,
};
const watchdog: WatchdogBrief & Recorded = {
  as_of: "2026-10-01",
  within_days: 30,
  headline: "One token needs renewal.",
  headline_receipts: [],
  items: [],
  notify: { digest: [], per_event: [] },
  notifications_recorded: 0,
};

function job<T>(status: Job<T>["status"], result: T | null, error: string | null = null, errorStatus: number | null = null): Job<T> {
  return {
    job_id: "job-1",
    kind: "fleet-posture",
    scenario_id: "fleet-posture-brief",
    status,
    started_at: new Date().toISOString(),
    finished_at: status === "running" ? null : new Date().toISOString(),
    result,
    error,
    error_status: errorStatus,
  };
}

const notKept: SigninHistoryStatus = {
  keeping: false,
  reader: null,
  window_days: null,
  kept_days: 0,
  keepable_days: null,
  oldest: null,
  newest: null,
  last_read_at: null,
  failing: [],
  next_read_at: null,
};

const notSynced: InventoryStatus = {
  keeping: false,
  syncer: null,
  cadence_hours: 6,
  changes_kept_days: 30,
  datasets: {
    devices: {
      rows: null,
      produced_at: null,
      produced: null,
      read_at: null,
      seconds: null,
      requests: null,
      changes: null,
      error: null,
      next_at: null,
    },
  },
};

beforeEach(() => {
  // Nothing has run yet unless a test says otherwise.
  vi.spyOn(portalApi, "fleetLatest").mockResolvedValue(null);
  vi.spyOn(portalApi, "signinHistory").mockResolvedValue(notKept);
  vi.spyOn(portalApi, "inventory").mockResolvedValue(notSynced);
  vi.spyOn(portalApi, "watchdogLatest").mockResolvedValue(null);
});
afterEach(() => vi.restoreAllMocks());

describe("Fleet and watchdog action states", () => {
  it("keeps per-event and digest choices on the fleet brief and renders success", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
    vi.spyOn(portalApi, "fleetRunPosture").mockResolvedValue(job("done", posture));
    render(<FleetView />);
    expect(screen.getByText("Loading fleet baseline…")).toBeInTheDocument();
    expect(await screen.findByText("No fleet brief has been run")).toBeInTheDocument();
    expect(screen.getByText("No baseline yet: save a snapshot")).toBeInTheDocument();
    const notify = screen.getByLabelText("Notify");
    expect(notify).toContainHTML("Per event");
    fireEvent.change(notify, { target: { value: "per_event" } });
    fireEvent.click(screen.getByRole("button", { name: "Run posture brief" }));
    expect(await screen.findByText("Two fleet items need review.")).toBeInTheDocument();
    expect(portalApi.fleetRunPosture).toHaveBeenCalledWith("per_event");
  });

  it("follows a posture brief the server runs as a job, then shows it", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
    vi.spyOn(portalApi, "fleetRunPosture").mockResolvedValue(job<PostureBrief & Recorded>("running", null));
    let finish: (done: Job<PostureBrief & Recorded>) => void = () => undefined;
    const poll = vi
      .spyOn(portalApi, "fleetJob")
      .mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    render(<FleetView />);
    await screen.findByText("No fleet brief has been run");
    fireEvent.click(screen.getByRole("button", { name: "Run posture brief" }));
    expect(await screen.findByText(/Reading the tenant for the posture brief — running for \d+ s\./)).toBeInTheDocument();
    finish(job("done", posture));
    expect(await screen.findByText("Two fleet items need review.")).toBeInTheDocument();
    expect(poll).toHaveBeenCalledWith("job-1");
    expect(screen.queryByText(/running for/)).not.toBeInTheDocument();
  });

  it("shows why a brief's job failed", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
    vi.spyOn(portalApi, "fleetRunPosture").mockResolvedValue(
      job<PostureBrief & Recorded>("failed", null, "GET /v1.0/auditLogs/signIns: Microsoft hadn't finished answering.", 504),
    );
    render(<FleetView />);
    await screen.findByText("No fleet brief has been run");
    fireEvent.click(screen.getByRole("button", { name: "Run posture brief" }));
    expect(await screen.findByText("Fleet action failed.")).toBeInTheDocument();
    expect(screen.getByText(/Microsoft hadn't finished answering/)).toBeInTheDocument();
  });

  it("keeps notification cadence on watchdog and renders initial, error, and success states", async () => {
    vi.spyOn(portalApi, "watchdogRun")
      .mockRejectedValueOnce(new Error("watchdog unavailable"))
      .mockResolvedValueOnce(watchdog);
    render(<WatchdogView />);
    expect(await screen.findByText("No expiry brief yet")).toBeInTheDocument();
    expect(screen.getByLabelText("Notify")).toContainHTML("Per event");
    fireEvent.click(screen.getByRole("button", { name: "Run watchdog" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("watchdog unavailable");
    fireEvent.click(screen.getByRole("button", { name: "Run watchdog" }));
    expect(await screen.findByText("One token needs renewal.")).toBeInTheDocument();
  });

  it("shows Apple artifacts the tenant doesn't have as not configured, not as errors", async () => {
    const absent = (kind: "apns" | "vpp" | "dep", name: string) => ({
      kind,
      name,
      receipt: {
        claim: `No ${name} configured in Intune: nothing to renew`,
        call: { method: "GET", url: "https://graph.microsoft.com/v1.0/deviceAppManagement/vppTokens" },
        evidence: { configured: false },
        source: "https://learn.microsoft.com/graph/api/intune-onboarding-vpptoken-list?view=graph-rest-1.0",
      },
    });
    vi.spyOn(portalApi, "watchdogRun").mockResolvedValue({
      ...watchdog,
      headline: "Expiry watchdog: 0 critical within 30 days, 0 warning, 0 healthy. Not configured: Apple MDM push certificate, VPP tokens, DEP/ADE tokens.",
      not_configured: [absent("apns", "Apple MDM push certificate"), absent("vpp", "VPP tokens"), absent("dep", "DEP/ADE tokens")],
    });
    render(<WatchdogView />);
    fireEvent.click(screen.getByRole("button", { name: "Run watchdog" }));

    const rows = within(await screen.findByLabelText("Not configured in the tenant"));
    expect(rows.getAllByText("Not configured")).toHaveLength(3);
    expect(rows.getByRole("heading", { name: /VPP tokens/ })).toBeInTheDocument();
    expect(rows.getByText(/Automated device enrollment token: the tenant has none/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByText("No renewals in the selected runway.")).toBeInTheDocument();
  });

  it("keeps baseline and action failures independently visible", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockRejectedValue(new Error("baseline unavailable"));
    vi.spyOn(portalApi, "fleetRunPosture").mockRejectedValue(new Error("posture unavailable"));

    render(<FleetView />);
    expect(await screen.findByText("Baseline unavailable.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run posture brief" }));

    expect(await screen.findByText("Fleet action failed.")).toBeInTheDocument();
    expect(screen.getAllByRole("alert")).toHaveLength(2);
    expect(screen.getByText("Baseline unavailable.")).toBeInTheDocument();
    expect(screen.getByText(/posture unavailable/i)).toBeInTheDocument();
  });

  it("keeps a baseline failure visible while rendering a successful posture brief", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockRejectedValue(new Error("baseline unavailable"));
    vi.spyOn(portalApi, "fleetRunPosture").mockResolvedValue(job("done", posture));

    render(<FleetView />);
    expect(await screen.findByText("Baseline unavailable.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run posture brief" }));

    expect(await screen.findByText("Two fleet items need review.")).toBeInTheDocument();
    expect(screen.getByText("Baseline unavailable.")).toBeInTheDocument();
    expect(screen.getByText(/1 notification recorded/)).toBeInTheDocument();
    expect(screen.queryByText("Fleet action failed.")).not.toBeInTheDocument();
  });

  it("shows the server's default runway with its reason, and sends none until the operator picks one", async () => {
    vi.spyOn(portalApi, "watchdogDefaults").mockResolvedValue({
      within_days: 7,
      reason: "Intune's connector status warns when a certificate or credential will expire within seven days.",
      source: "https://learn.microsoft.com/intune/governance/tenant-status",
    });
    const run = vi.spyOn(portalApi, "watchdogRun").mockResolvedValue(watchdog);
    render(<WatchdogView />);

    const runway = await screen.findByDisplayValue("7");
    expect(screen.getByText(/will expire within seven days/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Source" })).toHaveAttribute("href", "https://learn.microsoft.com/intune/governance/tenant-status");
    fireEvent.click(screen.getByRole("button", { name: "Run watchdog" }));
    await waitFor(() => expect(run).toHaveBeenLastCalledWith(null, expect.any(String), "digest"));

    fireEvent.change(runway, { target: { value: "14" } });
    expect(screen.queryByText(/will expire within seven days/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run watchdog" }));
    await waitFor(() => expect(run).toHaveBeenLastCalledWith(14, expect.any(String), "digest"));
  });

  it("shows the last brief when the page opens again, with when it ran and who ran it", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
    vi.spyOn(portalApi, "fleetLatest").mockResolvedValue({ ...job("done", posture), started_by_name: "Rae Approver", finished_at: "2026-10-23T17:40:10Z" });
    render(<FleetView />);
    expect(await screen.findByText("Two fleet items need review.")).toBeInTheDocument();
    expect(screen.getByText(/Run .* by Rae Approver/)).toBeInTheDocument();
    expect(screen.queryByText("No fleet brief has been run")).not.toBeInTheDocument();
  });

  it("follows a brief someone else has under way, through the page's last brief", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
    const fleetJob = vi.spyOn(portalApi, "fleetJob");
    type Last = Awaited<ReturnType<typeof portalApi.fleetLatest>>;
    let finish: (last: Last) => void = () => undefined;
    vi.spyOn(portalApi, "fleetLatest")
      .mockResolvedValueOnce({ ...job<PostureBrief & Recorded>("running", null), started_by_name: "Rae Approver" })
      .mockImplementationOnce(() => new Promise<Last>((resolve) => { finish = resolve; }));
    render(<FleetView />);
    expect(await screen.findByText(/Brief started by Rae Approver — running for/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run posture brief" })).toBeDisabled();
    act(() => { finish({ ...job("done", posture), started_by_name: "Rae Approver" }); });
    expect(await screen.findByText("Two fleet items need review.")).toBeInTheDocument();
    // Its id is Rae's: the page never asks for it by id.
    expect(fleetJob).not.toHaveBeenCalled();
  });

  it("says the last brief didn't load, rather than that none has run", async () => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
    vi.spyOn(portalApi, "fleetLatest").mockRejectedValue(new Error("The last run's storage is unavailable."));
    render(<FleetView />);
    expect(await screen.findByText("The last run didn't load.")).toBeInTheDocument();
    expect(screen.getByText(/storage is unavailable\. You can still run it again\./)).toBeInTheDocument();
    expect(screen.queryByText("No fleet brief has been run")).not.toBeInTheDocument();
  });

  it("says the last watchdog run didn't load, rather than that none has run", async () => {
    vi.spyOn(portalApi, "watchdogLatest").mockRejectedValue(new Error("The last run's storage is unavailable."));
    render(<WatchdogView />);
    expect(await screen.findByText("The last run didn't load.")).toBeInTheDocument();
    expect(screen.queryByText("No expiry brief yet")).not.toBeInTheDocument();
  });

  it("shows the last watchdog run when the page opens again", async () => {
    vi.spyOn(portalApi, "watchdogLatest").mockResolvedValue({ ...watchdog, run_at: "2026-10-23T17:40:10Z", run_by: "Rae Approver" });
    render(<WatchdogView />);
    expect(await screen.findByText("One token needs renewal.")).toBeInTheDocument();
    expect(screen.getByText(/Run .* by Rae Approver/)).toBeInTheDocument();
    expect(screen.queryByText("No expiry brief yet")).not.toBeInTheDocument();
  });
});

describe("Fleet sign-in history", () => {
  beforeEach(() => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
  });

  it("keeps the sign-in log nightly as the person who asks, and says how far it got", async () => {
    vi.spyOn(portalApi, "keepSigninHistory").mockResolvedValue({
      ...notKept,
      keeping: true,
      reader: { name: "Rae Reader", since: "2026-10-27T15:00:00Z", paused: null, error: null },
      window_days: 30,
      kept_days: 12,
      keepable_days: 29,
      last_read_at: "2026-10-27T15:01:00Z",
      next_read_at: "2026-10-27T15:02:00Z",
    });
    render(<FleetView />);
    const card = (await screen.findByText("Not kept")).closest("section") ?? document.body;
    expect(within(card).getByText(/The nightly read acts as you/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Keep sign-in history" }));
    expect(await screen.findByText("Kept nightly")).toBeInTheDocument();
    expect(portalApi.keepSigninHistory).toHaveBeenCalledWith(true);
    expect(screen.getByText("Rae Reader")).toBeInTheDocument();
    expect(screen.getByText("12 of 29")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Stop keeping" })).toBeInTheDocument();
  });

  it("says when the nightly read is paused and lets someone keep it as themselves", async () => {
    vi.spyOn(portalApi, "signinHistory").mockResolvedValue({
      ...notKept,
      keeping: true,
      reader: {
        name: "Gone Person",
        since: "2026-10-20T15:00:00Z",
        paused: "Gone Person is no longer signed in to Microsoft on msx, so the nightly read can't act as them.",
        error: null,
      },
      window_days: 30,
      kept_days: 30,
      failing: [{ day: "2026-10-26", error: "no answer", retry_at: "2026-10-28T01:05:00Z" }],
    });
    vi.spyOn(portalApi, "keepSigninHistory").mockResolvedValue(notKept);
    render(<FleetView />);
    expect(await screen.findByText("The nightly read is paused.")).toBeInTheDocument();
    expect(screen.getByText(/Gone Person is no longer signed in/)).toBeInTheDocument();
    expect(screen.getByText("Microsoft didn't answer for 1 day.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Keep it as you" }));
    await waitFor(() => expect(portalApi.keepSigninHistory).toHaveBeenCalledWith(true));
  });

  it("looks again when the next read comes due, not before", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const caughtUp: SigninHistoryStatus = {
      ...notKept,
      keeping: true,
      reader: { name: "Rae Reader", since: new Date(Date.now() - 86_400_000).toISOString(), paused: null, error: null },
      window_days: 30,
      kept_days: 26,
      keepable_days: 29,
      next_read_at: new Date(Date.now() + 60_000).toISOString(),
    };
    const reading = { ...caughtUp, next_read_at: new Date(Date.now() - 1_000).toISOString() };
    const status = vi.spyOn(portalApi, "signinHistory").mockResolvedValueOnce(caughtUp).mockResolvedValue(reading);
    try {
      render(<FleetView />);
      expect(await screen.findByText("26 of 29")).toBeInTheDocument();
      expect(screen.queryByText("Now")).not.toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS * 5);
      });
      expect(status).toHaveBeenCalledTimes(1);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS);
      });
      expect(await screen.findByText("Now")).toBeInTheDocument();
      expect(status).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("follows the read while msx catches up, saying it reads now, and stops once caught up", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const catching: SigninHistoryStatus = {
      ...notKept,
      keeping: true,
      reader: { name: "Rae Reader", since: new Date(Date.now() - 600_000).toISOString(), paused: null, error: null },
      window_days: 30,
      kept_days: 3,
      keepable_days: 29,
      next_read_at: new Date(Date.now() - 86_400_000).toISOString(),
    };
    const caughtUp = { ...catching, kept_days: 29, next_read_at: new Date(Date.now() + 86_400_000).toISOString() };
    const status = vi.spyOn(portalApi, "signinHistory").mockResolvedValueOnce(catching).mockResolvedValue(caughtUp);
    try {
      render(<FleetView />);
      expect(await screen.findByText("3 of 29")).toBeInTheDocument();
      expect(screen.getByText("Now")).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS);
      });
      expect(await screen.findByText("29 of 29")).toBeInTheDocument();
      expect(screen.queryByText("Now")).not.toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS * 3);
      });
      expect(status).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("says when msx next tries a day Microsoft didn't answer: the soonest retry, not the newest day's", async () => {
    const sooner = "2026-10-27T21:21:20Z";
    const later = "2026-10-27T22:19:45Z";
    vi.spyOn(portalApi, "signinHistory").mockResolvedValue({
      ...notKept,
      keeping: true,
      reader: { name: "Rae Reader", since: "2026-10-27T20:10:00Z", paused: null, error: null },
      window_days: 30,
      kept_days: 26,
      keepable_days: 29,
      failing: [
        { day: "2026-10-25", error: "no answer", retry_at: later },
        { day: "2026-10-20", error: "no answer", retry_at: sooner },
      ],
      next_read_at: sooner,
    });
    render(<FleetView />);
    expect(await screen.findByText("Microsoft didn't answer for 2 days.")).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`again from ${new Date(sooner).toLocaleString()}`))).toBeInTheDocument();
  });

  it("says a refused keep as that, not as a page that didn't load", async () => {
    vi.spyOn(portalApi, "keepSigninHistory").mockRejectedValue(new Error("Your role can't do this."));
    render(<FleetView />);
    fireEvent.click(await screen.findByRole("button", { name: "Keep sign-in history" }));
    expect(await screen.findByText("Sign-in history isn't kept.")).toBeInTheDocument();
    expect(screen.getByText("Your role can't do this.")).toBeInTheDocument();
  });

  it("says the sign-in history didn't load rather than offering to keep it", async () => {
    vi.spyOn(portalApi, "signinHistory").mockRejectedValue(new Error("Sign in to Microsoft to use msx."));
    render(<FleetView />);
    expect(await screen.findByText("Sign-in history didn't load.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Keep sign-in history" })).not.toBeInTheDocument();
  });
});

describe("Fleet inventory sync", () => {
  const read: InventoryDataset = {
    rows: 412,
    produced_at: "2026-10-27T14:59:30Z",
    produced: "requested",
    read_at: "2026-10-27T15:02:10Z",
    seconds: 41.5,
    requests: 7,
    changes: 3,
    error: null,
    next_at: "2026-10-27T21:02:10Z",
  };
  const synced: InventoryStatus = {
    ...notSynced,
    keeping: true,
    syncer: { name: "Rae Reader", since: "2026-10-27T15:00:00Z", paused: null },
    datasets: { devices: read },
  };

  beforeEach(() => {
    vi.spyOn(portalApi, "fleetBaseline").mockResolvedValue({ baseline: "none", baseline_saved_at: null, findings: null });
  });

  function inventoryCard(): HTMLElement {
    return screen.getByText("Inventory sync").closest("section") ?? document.body;
  }

  it("syncs as the person who asks, and says how old each dataset is (INV-1, INV-11)", async () => {
    vi.spyOn(portalApi, "keepInventory").mockResolvedValue(synced);
    render(<FleetView />);
    expect(await screen.findByText("Not synced")).toBeInTheDocument();
    expect(within(inventoryCard()).getByText(/The sync acts as you/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Sync inventory" }));
    expect(await screen.findByText("Every 6 hours")).toBeInTheDocument();
    expect(portalApi.keepInventory).toHaveBeenCalledWith(true);
    const card = within(inventoryCard());
    expect(card.getByText("Rae Reader")).toBeInTheDocument();
    expect(card.getByText("Intune devices")).toBeInTheDocument();
    expect(card.getByText((412).toLocaleString())).toBeInTheDocument();
    // Intune doesn't say how old its export is: the card names when msx asked.
    expect(card.getByText(`Asked ${new Date("2026-10-27T14:59:30Z").toLocaleString()}`)).toBeInTheDocument();
    expect(card.getByText(`${new Date("2026-10-27T15:02:10Z").toLocaleString()} · 41.5 s, 7 requests`)).toBeInTheDocument();
    expect(card.getByRole("button", { name: "Stop syncing" })).toBeInTheDocument();
    expect(card.getByRole("link", { name: "Open the inventory" })).toHaveAttribute("href", "#/inventory");
  });

  it("counts a read's one request as one", async () => {
    vi.spyOn(portalApi, "inventory").mockResolvedValue({ ...synced, datasets: { devices: { ...read, seconds: 0.4, requests: 1 } } });
    render(<FleetView />);
    expect(await screen.findByText(`${new Date("2026-10-27T15:02:10Z").toLocaleString()} · 0.4 s, 1 request`)).toBeInTheDocument();
  });

  it("stops, letting go of what it kept", async () => {
    vi.spyOn(portalApi, "inventory").mockResolvedValue(synced);
    vi.spyOn(portalApi, "keepInventory").mockResolvedValue(notSynced);
    render(<FleetView />);
    fireEvent.click(await screen.findByRole("button", { name: "Stop syncing" }));
    expect(await screen.findByText("Not synced")).toBeInTheDocument();
    expect(portalApi.keepInventory).toHaveBeenCalledWith(false);
  });

  it("says why the sync is paused and lets someone sync it as themselves", async () => {
    const paused = "Gone Person is no longer signed in to Microsoft on msx, so the inventory sync can't act as them.";
    vi.spyOn(portalApi, "inventory").mockResolvedValue({
      ...synced,
      syncer: { name: "Gone Person", since: "2026-10-20T15:00:00Z", paused },
      datasets: { devices: { ...read, next_at: null } },
    });
    vi.spyOn(portalApi, "keepInventory").mockResolvedValue(synced);
    render(<FleetView />);
    expect(await screen.findByText("The inventory sync is paused.")).toBeInTheDocument();
    expect(screen.getByText(paused)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Sync it as you" }));
    await waitFor(() => expect(portalApi.keepInventory).toHaveBeenCalledWith(true));
  });

  it("says a read failed while keeping what it read before (INV-9)", async () => {
    vi.spyOn(portalApi, "inventory").mockResolvedValue({
      ...synced,
      datasets: { devices: { ...read, error: "Intune's export of devices failed", next_at: "2026-10-27T22:02:10Z" } },
    });
    render(<FleetView />);
    expect(await screen.findByText("The last read of intune devices failed.")).toBeInTheDocument();
    expect(screen.getByText(/Intune's export of devices failed\. msx keeps what it read before\./)).toBeInTheDocument();
    expect(within(inventoryCard()).getByText((412).toLocaleString())).toBeInTheDocument();
  });

  it("looks again when the next read comes due, then while it's under way", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const waiting: InventoryStatus = {
      ...synced,
      datasets: { devices: { ...read, next_at: new Date(Date.now() + 60_000).toISOString() } },
    };
    const reading: InventoryStatus = {
      ...synced,
      datasets: { devices: { ...read, next_at: new Date(Date.now() - 1_000).toISOString() } },
    };
    const status = vi.spyOn(portalApi, "inventory").mockResolvedValueOnce(waiting).mockResolvedValue(reading);
    try {
      render(<FleetView />);
      expect(await screen.findByText("Every 6 hours")).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS * 5);
      });
      expect(status).toHaveBeenCalledTimes(1);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS);
      });
      expect(await within(inventoryCard()).findByText("Now")).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS);
      });
      expect(status).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps following after a look fails, and clears the failure once one works", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const reading: InventoryStatus = {
      ...synced,
      datasets: { devices: { ...read, next_at: new Date(Date.now() - 1_000).toISOString() } },
    };
    const caughtUp: InventoryStatus = {
      ...synced,
      datasets: { devices: { ...read, rows: 413, next_at: new Date(Date.now() + 21_600_000).toISOString() } },
    };
    const status = vi
      .spyOn(portalApi, "inventory")
      .mockResolvedValueOnce(reading)
      .mockRejectedValueOnce(new Error("The server didn't answer."))
      .mockResolvedValue(caughtUp);
    try {
      render(<FleetView />);
      expect(await screen.findByText("Every 6 hours")).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS);
      });
      expect(await screen.findByText("Inventory sync didn't load.")).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(SIGNIN_HISTORY_POLL_MS);
      });
      expect(await within(inventoryCard()).findByText((413).toLocaleString())).toBeInTheDocument();
      expect(screen.queryByText("Inventory sync didn't load.")).not.toBeInTheDocument();
      expect(status).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it("doesn't promise a retry while the sync is paused", async () => {
    vi.spyOn(portalApi, "inventory").mockResolvedValue({
      ...synced,
      syncer: { name: "Gone Person", since: "2026-10-20T15:00:00Z", paused: "Gone Person is no longer signed in." },
      datasets: { devices: { ...read, error: "Intune's export of devices failed", next_at: null } },
    });
    render(<FleetView />);
    expect(await screen.findByText("The last read of intune devices failed.")).toBeInTheDocument();
    expect(screen.queryByText(/tries again/)).not.toBeInTheDocument();
  });

  it("says the inventory sync didn't load rather than offering to turn it on", async () => {
    vi.spyOn(portalApi, "inventory").mockRejectedValue(new Error("Sign in to Microsoft to use msx."));
    render(<FleetView />);
    expect(await screen.findByText("Inventory sync didn't load.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sync inventory" })).not.toBeInTheDocument();
  });
});
