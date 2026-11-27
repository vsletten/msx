import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { cveListOf } from "../test/cveList";
import type { PatchExposureRun } from "../types";
import { PatchExposureView } from "./PatchExposureView";

// The tenant's CVE list, as its job reads it (App passes it in).
const CVES = [{ id: "CVE-2026-0001", severity: "Critical", hint: "2 devices exposed" }];

const exposureRun: PatchExposureRun = {
  run_id: "run-1",
  observed_at: "2026-07-22T00:00:00Z",
  target_kind: "cve",
  target_id: "CVE-2026-0001",
  source: "mde",
  urgency: {
    level: "ACT NOW",
    factors: ["Public exploit in the field", "High critical device count"],
    rationale: "Critical exposure",
    freshness_ok: true,
    coverage_complete: false,
    summary: "Act now",
  },
  cohorts: {
    exposed: ["device-1", "device-2"],
    targeted: ["device-1"],
    offering: ["device-3"],
    installing: [],
    installed: ["device-1"],
    failed: ["device-2"],
    unmatched: [],
    uncovered: ["device-3"],
    stale: [],
  },
  notifications: ["patch exposure changed"],
  notification_mode: "digest",
  expedites: [],
  report_job_id: null,
  report_name: "QualityUpdateDeviceStatusByPolicy",
  report_refresh: null,
  report_rows: [],
  receipts: [],
  state_fingerprint: "fingerprint-1",
  delta: {
    run_id: "run-1",
    prior_run_id: "run-0",
    observed_at: "2026-07-22T00:00:00Z",
    newly_exposed: ["device-1", "device-2"],
    newly_covered: [],
    newly_installed: ["device-1"],
    newly_failed: [],
    no_longer_exposed: [],
    became_stale: [],
    device_labels: { "device-1": "PC-ONE" },
  },
  notifications_recorded: 1,
};

function setupFetchForInitialLoad() {
  vi.stubGlobal(
    "fetch",
    vi.fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            recommendations: [{ id: "rec-1", productName: "product", recommendationName: "recommendation", recommendationCategory: "cat", remediationType: "patch", status: "active", publicExploit: false, activeAlert: false, exposureImpact: 1.0, exposedMachinesCount: 1, exposedCriticalDevices: 0, recommendedVersion: null, tags: [] }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(new Response(JSON.stringify([]), { status: 200, headers: { "Content-Type": "application/json" } }),
      ),
  );
}

describe("Patch exposure brief surface", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders explicit empty state and target controls", async () => {
    setupFetchForInitialLoad();
    render(<PatchExposureView cveList={cveListOf(CVES)} onOpenView={() => undefined} />);

    expect(await screen.findByRole("heading", { name: "No patch exposure runs" })).toBeInTheDocument();
    expect(screen.getByText("Run this object once to establish the baseline for prior-run comparison.")).toBeInTheDocument();
    expect(screen.getByLabelText("Target type")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run patch exposure brief" })).toBeInTheDocument();
  });

  it("runs a brief and renders the result, with run history persisted", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn()
        .mockResolvedValueOnce(
          new Response(
            JSON.stringify({
              recommendations: [{ id: "rec-1", productName: "product", recommendationName: "recommendation", recommendationCategory: "cat", remediationType: "patch", status: "active", publicExploit: false, activeAlert: false, exposureImpact: 1.0, exposedMachinesCount: 1, exposedCriticalDevices: 0, recommendedVersion: null, tags: [] }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        )
        .mockResolvedValueOnce(new Response(JSON.stringify([]), { status: 200, headers: { "Content-Type": "application/json" } }),
        )
        .mockResolvedValueOnce(new Response(JSON.stringify(exposureRun), { status: 200, headers: { "Content-Type": "application/json" } }))
        .mockResolvedValueOnce(new Response(JSON.stringify([exposureRun]), { status: 200, headers: { "Content-Type": "application/json" } }),
        ),
    );

    render(<PatchExposureView cveList={cveListOf(CVES)} onOpenView={() => undefined} />);

    const runButtons = await screen.findAllByRole("button", { name: "Run patch exposure brief" });
    const runButton = runButtons[0];
    if (!runButton) {
      throw new Error("Run patch exposure brief button should be available");
    }
    // The button mounts disabled (busy=load, target empty) and enables once the
    // bootstrap fetch resolves; wait for it instead of asserting synchronously.
    await waitFor(() => expect(runButton).toBeEnabled());
    fireEvent.click(runButton);

    expect(await screen.findByText("1 notification recorded."))
      .toBeInTheDocument();
    expect(await screen.findByText("Prior-run delta")).toBeInTheDocument();
    // Devices read as msx labels them; one without a label (an older run) as its id.
    expect(screen.getByText("newly exposed").parentElement).toHaveTextContent(/^newly exposed: PC-ONE, device-2$/);
    expect(screen.getByText("Failed devices")).toBeInTheDocument();
    expect(within(screen.getByLabelText("Patch exposure cohorts")).queryByText("Report unavailable")).not.toBeInTheDocument();
  });

  it("shows devices without deployment report rows beside the cohorts, not as stale", async () => {
    const run: PatchExposureRun = {
      ...exposureRun,
      urgency: { ...exposureRun.urgency, level: "WATCH FOR DEFENDER CLOSURE", freshness_ok: true },
      cohorts: { ...exposureRun.cohorts, failed: [], stale: [], report_unavailable: ["device-4", "device-5"] },
    };
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    vi.stubGlobal(
      "fetch",
      vi.fn()
        .mockResolvedValueOnce(json({ recommendations: [] }))
        .mockResolvedValueOnce(json([]))
        .mockResolvedValueOnce(json(run))
        .mockResolvedValueOnce(json([run])),
    );

    render(<PatchExposureView cveList={cveListOf(CVES)} onOpenView={() => undefined} />);
    const runButton = (await screen.findAllByRole("button", { name: "Run patch exposure brief" }))[0];
    if (!runButton) throw new Error("Run patch exposure brief button should be available");
    await waitFor(() => expect(runButton).toBeEnabled());
    fireEvent.click(runButton);

    const rail = within(await screen.findByLabelText("Patch exposure cohorts"));
    expect(rail.getByText("Report unavailable").nextSibling).toHaveTextContent("2");
    expect(rail.getByText("Stale").nextSibling).toHaveTextContent("0");
    expect(screen.getByText("Deployment report unavailable for 2 targeted devices.")).toBeInTheDocument();
    expect(screen.getByText(/They aren't counted as stale/)).toBeInTheDocument();
    expect(screen.getByText("Data freshness policy: within bounds")).toBeInTheDocument();
  });

  it("names the software a quality update doesn't fix, never counting its devices as uncovered", async () => {
    // As the pilot tenant's Defender reports CVE-2026-75803: OpenSSL, and no fixing KB.
    const summary = "ACT NOW: CVE-2026-75803 exposed=2, covered=0, failed=0, uncovered=0, stale=0, no fixing KB=2 (update openssl 3.5.7.0, 3.6.3.0; an expedite can't fix it).";
    const run: PatchExposureRun = {
      ...exposureRun,
      target_id: "CVE-2026-75803",
      urgency: { ...exposureRun.urgency, summary, rationale: "Immediate action is needed: Defender names no fixing KB for CVE-2026-75803: it reports the CVE in openssl 3.5.7.0, 3.6.3.0 on 2 devices, which a Windows quality update doesn't fix. Update that software; an expedite can't." },
      cohorts: { ...exposureRun.cohorts, exposed: ["device-1", "device-2"], targeted: [], offering: [], installed: [], failed: [], uncovered: [], no_fixing_kb: ["device-1", "device-2"] },
      unfixed_software: "openssl 3.5.7.0, 3.6.3.0",
      device_names: { "device-1": "PC-ONE", "device-2": "PC-TWO" },
      notifications: [summary],
      delta: null,
    };
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    vi.stubGlobal(
      "fetch",
      vi.fn()
        .mockResolvedValueOnce(json({ recommendations: [] }))
        .mockResolvedValueOnce(json([]))
        .mockResolvedValueOnce(json(run))
        .mockResolvedValueOnce(json([run])),
    );

    render(<PatchExposureView cveList={cveListOf([{ id: "CVE-2026-75803", severity: "Critical", hint: "2 devices exposed" }])} onOpenView={() => undefined} />);
    const runButton = (await screen.findAllByRole("button", { name: "Run patch exposure brief" }))[0];
    if (!runButton) throw new Error("Run patch exposure brief button should be available");
    await waitFor(() => expect(runButton).toBeEnabled());
    fireEvent.click(runButton);

    const rail = within(await screen.findByLabelText("Patch exposure cohorts"));
    expect(rail.getByText("No fixing KB").nextSibling).toHaveTextContent("2");
    expect(rail.getByText("Uncovered").nextSibling).toHaveTextContent("0");
    expect(screen.getByText("No Windows quality update fixes CVE-2026-75803 on 2 devices.")).toBeInTheDocument();
    expect(screen.getByText("Defender names no fixing KB there: it reports the CVE in openssl 3.5.7.0, 3.6.3.0. Update that software; an expedite can't fix it.")).toBeInTheDocument();
    expect(within(screen.getByLabelText("No fixing KB devices")).getByText("PC-TWO")).toBeInTheDocument();
  });

  it("searches every target the server lists", async () => {
    const cves = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2025-1234"].map((id) => ({ id, severity: "High", hint: "1 device exposed" }));
    vi.stubGlobal(
      "fetch",
      vi.fn()
        .mockResolvedValueOnce(new Response(JSON.stringify({ recommendations: [] }), { status: 200, headers: { "Content-Type": "application/json" } }))
        .mockResolvedValueOnce(new Response(JSON.stringify([]), { status: 200, headers: { "Content-Type": "application/json" } })),
    );
    render(<PatchExposureView cveList={cveListOf(cves)} onOpenView={() => undefined} />);
    const target = await screen.findByLabelText("Target");
    await waitFor(() => expect(within(target).getAllByRole("option")).toHaveLength(3));

    fireEvent.change(screen.getByLabelText("Find a target"), { target: { value: "1234" } });

    expect(within(target).getAllByRole("option").map((option) => option.textContent)).toEqual(["CVE-2025-1234"]);
    expect(target).toHaveValue("CVE-2025-1234");
    expect(screen.getByText("1 of 3")).toBeInTheDocument();
  });

  it("follows the tenant's CVE list as it reads, then targets the worst CVE", async () => {
    const load = vi.fn();
    setupFetchForInitialLoad();
    const { rerender } = render(<PatchExposureView cveList={cveListOf(null, { load, running: 5 })} onOpenView={() => undefined} />);

    expect(load).toHaveBeenCalledTimes(1);
    expect(screen.getByText("Reading the CVEs Defender found on the tenant's devices — running for 5 s.")).toBeInTheDocument();
    const target = await screen.findByLabelText("Target");
    await waitFor(() => expect(within(target).getByRole("option")).toHaveTextContent("Reading the tenant's CVEs…"));
    expect(screen.getAllByRole("button", { name: "Run patch exposure brief" })[0]).toBeDisabled();

    rerender(<PatchExposureView cveList={cveListOf(CVES, { load })} onOpenView={() => undefined} />);

    await waitFor(() => expect(target).toHaveValue("CVE-2026-0001"));
    expect(screen.getAllByRole("button", { name: "Run patch exposure brief" })[0]).toBeEnabled();
    // Recommendations come from the page's own read, never from the CVE list.
    fireEvent.change(screen.getByLabelText("Target type"), { target: { value: "recommendation" } });
    expect(target).toHaveValue("rec-1");
  });
});
