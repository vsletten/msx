import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, portalApi } from "./api";
import type { PatchExposureOptions, PatchExposureRun } from "./types";

describe("portal API client", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("preserves a lifecycle guard's 409 detail", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "dry_run → executed is not allowed" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    await expect(portalApi.executePlan("plan-guarded")).rejects.toEqual(
      new ApiError("dry_run → executed is not allowed", 409),
    );
  });

  it("names the field a server bound refused, in the server's words", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({
          detail: [{ loc: ["body", "granted_scope", "max_targets_per_run"], msg: "Input should be greater than or equal to 1" }],
        }), { status: 422, headers: { "Content-Type": "application/json" } }),
      ),
    );

    await expect(portalApi.approvePlan("plan-1", "approve_class")).rejects.toEqual(
      new ApiError("granted_scope.max_targets_per_run: Input should be greater than or equal to 1", 422),
    );
  });

  it("reports an unreachable backend without leaking browser errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));

    await expect(portalApi.health()).rejects.toSatisfy((error: unknown) => {
      return (
        error instanceof ApiError &&
        error.status === null &&
        error.message === "msx didn't answer. Check your network connection, then retry."
      );
    });
  });

  it("never tells a hosted person to start a local server", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));

    await expect(portalApi.health()).rejects.toSatisfy(
      (error: unknown) => error instanceof ApiError && !/msx serve|preview/.test(error.message),
    );
  });

  it("uses unified plan routes for every React lifecycle operation", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    await portalApi.createPlan("CVE-2026-0001", "2026-10-14T00:00:00Z", "typesafe", 1);
    await portalApi.listPlans("schedule-1");
    await portalApi.getPlan("plan-1");
    await portalApi.approvePlan("plan-1", "approve_each");
    await portalApi.rejectPlan("plan-1", "change freeze");
    await portalApi.executePlan("plan-1");
    await portalApi.verifyPlan("plan-1");

    const paths = vi.mocked(fetch).mock.calls.map(([path]) => path);
    expect(paths).toEqual([
      "/api/plans",
      "/api/plans?schedule_id=schedule-1",
      "/api/plans/plan-1",
      "/api/plans/plan-1/approve",
      "/api/plans/plan-1/reject",
      "/api/plans/plan-1/execute",
      "/api/plans/plan-1/verify",
    ]);
    expect(paths.every((path) => typeof path === "string" && !path.includes("/api/vra/"))).toBe(true);
  });

  it("calls the complete typed gates workflow without path drift", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    await portalApi.gateScenarios();
    await portalApi.gatesPolicy("vuln-remediation");
    await portalApi.replayGates("vuln-remediation");
    await portalApi.compileGates("vuln-remediation", "customer prose", "ollama");
    await portalApi.gateJob("job-1");
    await portalApi.signGates("/state/draft.json", { act: 0.9, confirm: 0.7 });
    await portalApi.discardGates("/state/draft.json");

    expect(vi.mocked(fetch).mock.calls.map(([path]) => path)).toEqual([
      "/api/gates",
      "/api/gates/vuln-remediation",
      "/api/gates/vuln-remediation/replay",
      "/api/gates/vuln-remediation/compile",
      "/api/gates/jobs/job-1",
      "/api/gates/sign",
      "/api/gates/discard",
    ]);
    expect(vi.mocked(fetch).mock.calls[5]?.[1]?.body).toBe(
      JSON.stringify({ draft_id: "/state/draft.json", thresholds: { act: 0.9, confirm: 0.7 } }),
    );
  });

  it("calls typed patch-exposure endpoints without path drift", async () => {
    const options: PatchExposureOptions = {
      recommendations: [{ id: "rec-1", productName: "X", recommendationName: "update", recommendationCategory: "security", remediationType: "microsoft_update", status: "active", publicExploit: false, activeAlert: false, exposureImpact: 1.3, exposedMachinesCount: 3, exposedCriticalDevices: 1, recommendedVersion: null, tags: ["x"] }],
    };

    const run: PatchExposureRun = {
      run_id: "run-1",
      observed_at: "2026-07-22T00:00:00Z",
      target_kind: "cve",
      target_id: "CVE-2026-0001",
      source: "mde",
      urgency: {
        level: "ACT NOW",
        factors: ["public exploit"],
        rationale: "critical path",
        freshness_ok: true,
        coverage_complete: false,
        summary: "act now",
      },
      cohorts: {
        exposed: [],
        targeted: [],
        offering: [],
        installing: [],
        installed: [],
        failed: [],
        unmatched: [],
        uncovered: [],
        stale: [],
      },
      notifications: ["n1"],
      notification_mode: "digest",
      expedites: [],
      report_job_id: null,
      report_name: "QualityUpdateDeviceStatusByPolicy",
      report_refresh: null,
      report_rows: [],
      receipts: [],
      state_fingerprint: "f",
      delta: null,
      notifications_recorded: 1,
    };

    vi.stubGlobal(
      "fetch",
      vi.fn()
        .mockResolvedValue(
          new Response(JSON.stringify(options), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        )
        .mockResolvedValue(
          new Response(JSON.stringify(run), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        )
        .mockResolvedValue(
          new Response(JSON.stringify([run]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        )
        .mockResolvedValue(
          new Response(JSON.stringify(run), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        ),
    );

    await portalApi.patchExposureOptions();
    await portalApi.patchExposureRun("CVE-2026-0001", "cve", "digest");
    await portalApi.patchExposureHistory();
    await portalApi.patchExposureRunById("run-1");

    const fetchStub = vi.mocked(fetch);
    expect(fetchStub).toHaveBeenCalledTimes(4);
    expect(fetchStub.mock.calls[0]?.[0]).toBe("/api/patch-exposure/options");
    expect(fetchStub.mock.calls[1]?.[0]).toBe("/api/patch-exposure/runs");
    expect(fetchStub.mock.calls[2]?.[0]).toBe("/api/patch-exposure/runs");
    expect(fetchStub.mock.calls[3]?.[0]).toBe("/api/patch-exposure/runs/run-1");
  });
});
