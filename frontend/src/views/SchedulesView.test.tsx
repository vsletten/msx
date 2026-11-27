import { render, testIdentity } from "../testIdentity";
import { render as renderAs, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { RemediationDispatchOptions, Schedule, ScheduleRun } from "../types";
import { IdentityContext, TENANT_WIDE_GAP } from "../identity";
import { SchedulesView } from "./SchedulesView";
import { appPack, diskPack, dispatchOptions } from "./RemediationDispatchView.testdata";

const options: RemediationDispatchOptions = dispatchOptions();
const schedule: Schedule = {
  id: "schedule-1",
  scenario_id: "remediation-dispatch",
  params: {},
  cadence: "45 6 * * *",
  timezone: "America/Los_Angeles",
  binding: null,
  notify: "digest",
  enabled: true,
  last_run: null,
  next_run: "2026-10-02T13:45:00Z",
  created_by: "alex",
  created_at: "2026-10-01T12:00:00Z",
  updated_at: "2026-10-01T12:00:00Z",
  last_outcome: "waiting",
  last_note: "Waiting in notification window",
  last_skipped_at: null,
  last_skipped_note: "",
  run_count: 1,
};
const run: ScheduleRun = {
  id: "run-1",
  schedule_id: schedule.id,
  scheduled_for: "2026-10-01T12:00:00Z",
  claimed_at: "2026-10-01T12:00:00Z",
  status: "waiting",
  plan_id: "plan-1",
  execute_after: "2026-10-01T12:30:00Z",
  completed_at: null,
  canceled_at: null,
  canceled_by: null,
  note: "Cancellation window open",
};

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    statusText: status === 409 ? "Conflict" : "OK",
    headers: { "Content-Type": "application/json" },
  });
}

function installApi(overrides: Record<string, Response> = {}) {
  const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const key = `${init?.method ?? "GET"} ${path}`;
    if (overrides[key]) return Promise.resolve(overrides[key].clone());
    if (key === "GET /api/remediation-dispatch/options") return Promise.resolve(response(options));
    if (key === "GET /api/schedules") return Promise.resolve(response([schedule]));
    if (key === "GET /api/status") {
      return Promise.resolve(response({ worker_last_tick: new Date(Date.now() - 40000).toISOString(), tenant_timezone: "Europe/Oslo" }));
    }
    if (key === `GET /api/schedules/${schedule.id}/runs`) return Promise.resolve(response([run]));
    if (key === `POST /api/schedules/${schedule.id}/pause`) return Promise.resolve(response({ ...schedule, enabled: false }));
    if (key === `POST /api/schedules/${schedule.id}/runs/${run.id}/cancel`) {
      return Promise.resolve(response({ ...run, status: "canceled", canceled_by: "alex" }));
    }
    return Promise.resolve(response({ detail: `unexpected ${key}` }, 500));
  });
  vi.stubGlobal("fetch", fetchStub);
  return fetchStub;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** Names a pack and a cadence, and ticks every attestation the form asks for. */
function fillSchedule(packId: string = diskPack.id) {
  fireEvent.change(screen.getByLabelText("Fix pack"), { target: { value: packId } });
  fireEvent.change(screen.getByLabelText(/^Cron cadence/), { target: { value: "0 2 * * 1" } });
  const group = screen.getByRole("group", { name: "Remediation requirements" });
  for (const checkbox of within(group).getAllByRole("checkbox")) fireEvent.click(checkbox);
}

function scheduleBody(fetchStub: ReturnType<typeof installApi>): Record<string, unknown> {
  const call = fetchStub.mock.calls.find(([input, init]) => input === "/api/schedules" && init?.method === "POST");
  if (typeof call?.[1]?.body !== "string") throw new Error("schedule request is missing");
  return JSON.parse(call[1].body) as Record<string, unknown>;
}

describe("SchedulesView run outcomes", () => {
  it("shows a run whose device never reported as not reported, not failed", async () => {
    const note = "Plan plan-1 executed. Intune accepted fix pack p for device d; not reported: no result in the 30 days the tenant allows.";
    installApi({ [`GET /api/schedules/${schedule.id}/runs`]: response([{ ...run, status: "not_reported", note }]) });
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);

    expect(await screen.findByText("Not reported")).toBeInTheDocument();
    expect(screen.getByText(note)).toBeInTheDocument();
    expect(screen.queryByText("Failed")).not.toBeInTheDocument();
  });
});

describe("SchedulesView create form", () => {
  it("starts with no cadence and the browser's timezone, and needs a pack and a cadence", async () => {
    installApi();
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    await screen.findByRole("button", { name: "Pause" });

    // Regression: a cadence of 45 6 * * * in America/Los_Angeles was preset for everyone.
    expect(screen.getByLabelText(/^Cron cadence/)).toHaveValue("");
    expect(screen.getByLabelText(/^Schedule timezone/)).toHaveValue(Intl.DateTimeFormat().resolvedOptions().timeZone);
    expect(screen.queryByLabelText(/^Tenant timezone/)).not.toBeInTheDocument();
    const create = screen.getByRole("button", { name: "Create and run now" });
    expect(create).toBeDisabled();
    expect(create).toHaveAccessibleDescription("Choose a fix pack.");
    fireEvent.change(screen.getByLabelText("Fix pack"), { target: { value: diskPack.id } });
    expect(create).toHaveAccessibleDescription("Enter a cron cadence.");
  });

  it("shows the tenant timezone the grant's caps and change windows are judged in", async () => {
    installApi();
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    await screen.findByRole("button", { name: "Pause" });

    expect(screen.getByText(/judged in the tenant's timezone, Europe\/Oslo, whatever the schedule's timezone/)).toBeInTheDocument();
  });

  it("takes the symptom from the chosen pack and sends the pack, app, settings and attestations", async () => {
    const fetchStub = installApi({ "POST /api/schedules": response(schedule) });
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    await screen.findByRole("button", { name: "Pause" });

    // Regression: "Win32 app install is stuck in Company Portal" was preset whatever the pack.
    expect(screen.getByLabelText(/^Symptom/)).toHaveValue("");
    fillSchedule(appPack.id);
    expect(screen.getByLabelText(/^Symptom/)).toHaveValue("stuck install");
    fireEvent.change(screen.getByLabelText(/^Win32 app \(Intune app id\)/), {
      target: { value: "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f" },
    });
    fireEvent.change(screen.getByLabelText(/^Schedule timezone/), { target: { value: "UTC" } });
    fireEvent.click(screen.getByRole("button", { name: "Create and run now" }));

    expect(await screen.findByText("Schedule created.")).toBeInTheDocument();
    expect(scheduleBody(fetchStub)).toMatchObject({
      cadence: "0 2 * * 1",
      timezone: "UTC",
      params: {
        symptom: "stuck install",
        pack_id: "win32-grs-reset",
        device_id: "device-1",
        app_id: "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
        // The device has a primary user: msx reads the licence instead.
        preconditions: { windows_enterprise_or_education_e3: false, intune_management_extension: true, device_online: true },
      },
    });
  });

  it("sends the disk pack's settings as the operator set them", async () => {
    const fetchStub = installApi({ "POST /api/schedules": response(schedule) });
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    await screen.findByRole("button", { name: "Pause" });
    fillSchedule(diskPack.id);
    fireEvent.change(screen.getByLabelText(/^Minimum file age \(days\)/), { target: { value: "30" } });
    fireEvent.click(screen.getByRole("button", { name: "Create and run now" }));

    expect(await screen.findByText("Schedule created.")).toBeInTheDocument();
    expect(scheduleBody(fetchStub)).toMatchObject({
      params: { symptom: "low disk", pack_id: "disk-cleanup", pack_parameters: { "disk-cleanup": { min_free_gb: 5, min_age_days: 30 } } },
    });
  });
});

describe("SchedulesView parity controls", () => {
  it("shows a capacity conflict without claiming that a schedule was created", async () => {
    const message = "The standing grant daily capacity is exhausted; nothing was scheduled or executed.";
    installApi({ "POST /api/schedules": response({ detail: message }, 409) });
    const plansChanged = vi.fn(() => Promise.resolve());
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={plansChanged} />);
    await screen.findByRole("button", { name: "Pause" });
    fillSchedule();
    fireEvent.click(screen.getByRole("button", { name: "Create and run now" }));
    expect(await screen.findByText(/daily capacity is exhausted; nothing was scheduled or executed/)).toBeInTheDocument();
    expect(screen.getByText("Schedule conflict.")).toBeInTheDocument();
    expect(screen.queryByText("Schedule created.")).not.toBeInTheDocument();
    expect(plansChanged).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Create and run now" })).toBeEnabled();
  });

  it("keeps schedules and controls available when worker status fails", async () => {
    installApi({ "GET /api/status": response({ detail: "status unavailable" }, 500) });
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    expect(await screen.findByRole("button", { name: "Pause" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Cancel window" })).toBeEnabled();
    expect(screen.getByText("Worker: status unavailable")).toBeInTheDocument();
    expect(screen.queryByText("Schedules unavailable.")).not.toBeInTheDocument();
  });

  it("renders loading, success, pause, run-cancel, and plan navigation states", async () => {
    vi.spyOn(Date, "now").mockReturnValue(new Date("2026-10-08T12:00:00Z").getTime());
    const fetchStub = installApi();
    const openPlan = vi.fn(() => Promise.resolve());
    const plansChanged = vi.fn(() => Promise.resolve());
    render(<SchedulesView onOpenPlan={openPlan} onPlansChanged={plansChanged} />);

    expect(screen.getByRole("status")).toHaveAttribute("aria-busy", "true");
    expect(screen.getByText("Loading schedules…")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Pause" }));
    expect(screen.getByText(/Worker: last tick 40 s ago/)).toBeInTheDocument();
    expect(await screen.findByText("Schedule paused.")).toBeInTheDocument();
    expect(fetchStub).toHaveBeenCalledWith(
      `/api/schedules/${schedule.id}/pause`,
      expect.objectContaining({ method: "POST", body: JSON.stringify({ enabled: false }) }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Cancel window" }));
    expect(await screen.findByText("Run canceled by alex.")).toBeInTheDocument();
    expect(plansChanged).toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "plan-1" }));
    expect(openPlan).toHaveBeenCalledWith("plan-1");
  });

  it("locks schedule changes until the person signs in to Microsoft where msx can reach a tenant", async () => {
    const fetchStub = installApi();
    renderAs(
      <IdentityContext.Provider value={{ ...testIdentity, role: "approver", live_capable: true, mode: "signed_out" }}>
        <SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />
      </IdentityContext.Provider>,
    );
    const pause = await screen.findByRole("button", { name: "Pause" });
    expect(pause).toBeDisabled();
    expect(pause).toHaveAccessibleDescription(TENANT_WIDE_GAP);
    expect(screen.getByRole("button", { name: "Remove" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Cancel window" })).toBeDisabled();
    fireEvent.click(pause);
    expect(fetchStub).not.toHaveBeenCalledWith(`/api/schedules/${schedule.id}/pause`, expect.anything());
  });

  it("shows an explicit empty state", async () => {
    installApi({ "GET /api/schedules": response([]) });
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    expect(await screen.findByRole("heading", { name: "No schedules yet" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh schedules" })).toBeEnabled();
    expect(screen.queryByRole("table", { name: "Schedule runs" })).not.toBeInTheDocument();
  });

  it("surfaces 409 conflicts without optimistic state and supports retry after load failure", async () => {
    installApi({
      [`POST /api/schedules/${schedule.id}/pause`]: response({ detail: "schedule revision changed" }, 409),
      [`POST /api/schedules/${schedule.id}/runs/${run.id}/cancel`]: response({ detail: "run is no longer waiting" }, 409),
    });
    const first = render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Pause" }));
    expect(await screen.findByText("Schedule conflict.")).toBeInTheDocument();
    expect(screen.getByText(/schedule revision changed/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel window" }));
    expect(await screen.findByText(/run is no longer waiting/)).toBeInTheDocument();
    first.unmount();

    const fetchStub = vi.fn()
      .mockResolvedValueOnce(response({ detail: "options unavailable" }, 500))
      .mockResolvedValueOnce(response({ detail: "schedule store unavailable" }, 500))
      .mockResolvedValueOnce(response({ worker_last_tick: null }))
      .mockResolvedValueOnce(response(options))
      .mockResolvedValueOnce(response([schedule]))
      .mockResolvedValueOnce(response({ worker_last_tick: null }))
      .mockResolvedValueOnce(response([run]));
    vi.stubGlobal("fetch", fetchStub);
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    expect(await screen.findByText("Schedules unavailable.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("button", { name: "Pause" })).toBeInTheDocument();
    await waitFor(() => expect(fetchStub).toHaveBeenCalledTimes(7));
  });

  it("ignores stale run-history failures after a newer schedule selection", async () => {
    const secondSchedule = { ...schedule, id: "schedule-2" };
    let rejectSecond!: (reason: Error) => void;
    let secondRequests = 0;
    const fetchStub = vi.fn((input: RequestInfo | URL) => {
      const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (path === "/api/remediation-dispatch/options") return Promise.resolve(response(options));
      if (path === "/api/schedules") return Promise.resolve(response([schedule, secondSchedule]));
      if (path === "/api/status") return Promise.resolve(response({ worker_last_tick: null }));
      if (path === `/api/schedules/${schedule.id}/runs`) return Promise.resolve(response([run]));
      if (path === `/api/schedules/${secondSchedule.id}/runs`) {
        secondRequests += 1;
        return new Promise<Response>((_resolve, reject) => { rejectSecond = reject; });
      }
      return Promise.resolve(response({ detail: `unexpected GET ${path}` }, 500));
    });
    vi.stubGlobal("fetch", fetchStub);
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);

    const scheduleButtons = await screen.findAllByRole("button", { name: "Enabled" });
    const [firstScheduleButton, secondScheduleButton] = scheduleButtons;
    if (!firstScheduleButton || !secondScheduleButton) throw new Error("expected two schedule controls");
    fireEvent.click(secondScheduleButton);
    await waitFor(() => expect(secondRequests).toBe(1));
    fireEvent.click(firstScheduleButton);
    rejectSecond(new Error("stale history failure"));

    await waitFor(() => expect(fetchStub).toHaveBeenCalledTimes(6));
    expect(screen.queryByText("stale history failure")).not.toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "plan-1" })).toBeInTheDocument();
  });

  it("answers run-now at once, then follows the first run until it settles", async () => {
    const created = { ...schedule, id: "schedule-new", last_outcome: null, run_count: 0 };
    const processing: ScheduleRun = { ...run, id: "run-new", schedule_id: created.id, status: "processing", note: "" };
    const verified: ScheduleRun = { ...processing, status: "verified", note: "Executed and verified." };
    const answers = [[], [processing], [verified]];
    const fetchStub = installApi({ "POST /api/schedules": response(created) });
    const runsFor = vi.fn(() => Promise.resolve(response(answers.shift() ?? [verified])));
    fetchStub.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const key = `${init?.method ?? "GET"} ${path}`;
      if (key === "POST /api/schedules") return Promise.resolve(response(created));
      if (key === "GET /api/schedules") return Promise.resolve(response([created]));
      if (key === `GET /api/schedules/${created.id}/runs`) return runsFor();
      if (key === "GET /api/remediation-dispatch/options") return Promise.resolve(response(options));
      if (key === "GET /api/status") return Promise.resolve(response({ worker_last_tick: null }));
      return Promise.resolve(response({ detail: `unexpected ${key}` }, 500));
    });
    const plansChanged = vi.fn(() => Promise.resolve());
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={plansChanged} />);
      await screen.findByRole("button", { name: "Pause" });
      fillSchedule();
      fireEvent.click(screen.getByRole("button", { name: "Create and run now" }));
      expect(await screen.findByText("Schedule created.")).toBeInTheDocument();
      expect(screen.getByText(/Its first run has started/)).toBeInTheDocument();
      expect(plansChanged).not.toHaveBeenCalled();

      await vi.advanceTimersByTimeAsync(2000);
      expect(await screen.findByText("Processing")).toBeInTheDocument();
      await vi.advanceTimersByTimeAsync(2000);
      expect(await screen.findByText("First run verified.")).toBeInTheDocument();
      expect(screen.getAllByText("Executed and verified.").length).toBeGreaterThan(0);
      expect(plansChanged).toHaveBeenCalledTimes(1);
      const settledCalls = runsFor.mock.calls.length;
      await vi.advanceTimersByTimeAsync(6000);
      expect(runsFor).toHaveBeenCalledTimes(settledCalls);
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows why a schedule's run was skipped, and claims nothing about the worker it can't see", async () => {
    const note = "The 2026-10-01T13:45:00+00:00 run was missed: no msx tick claimed it before the next run came due at 2026-10-02T13:45:00+00:00.";
    installApi({
      "GET /api/schedules": response([{ ...schedule, last_skipped_at: "2026-10-01T13:45:00Z", last_skipped_note: note }]),
      "GET /api/status": response({ worker_last_tick: null }),
    });
    render(<SchedulesView onOpenPlan={() => Promise.resolve()} onPlansChanged={() => Promise.resolve()} />);
    expect(await screen.findByText(note)).toBeInTheDocument();
    expect(screen.getByText("Worker: no tick recorded")).toBeInTheDocument();
  });
});
