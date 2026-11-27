import { render } from "../testIdentity";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Health } from "../types";
import { GatesView } from "./GatesView";

const health: Health = {
  status: "ok",
  judgment_backends: { rules: true, typesafe: true, ollama: true, anthropic: false },
};

const scenarios = { scenarios: [{ id: "vuln-remediation", label: "Vulnerability remediation" }] };

const policy = {
  scenario_id: "vuln-remediation",
  origin: "default" as const,
  version: 1,
  status: "active",
  policy_hash: "a".repeat(64),
  decision_mode: "Direct decision gate 'action' controls outcome.",
  provenance: { compiled_by: "package", reviewed_by: null },
  policy: { thresholds: { act: 0.9, confirm: 0.75 } },
  gate_lines: [
    { id: "ring-cap", kind: "hard" as const, line: "Ring count must remain below 50.", source_clause: "Never exceed 50 devices." },
    { id: "customer-impact", kind: "judgment" as const, line: "Ask whether customer-facing systems require review.", source_clause: "Customer-facing systems require review." },
  ],
  thresholds_basis: "uncalibrated: packaged with msx, which has no outcome data yet to set them from",
  empty_state: "Package default active — no customer policy.",
};

const replay = {
  rows: [
    { cve: "CVE-2026-0001", outcome: "expedite", confidence: 0.91, fired_gates: ["customer-impact"], diff: "same", policy_hash: policy.policy_hash },
  ],
  table: "deterministic",
  exposed_cves: 2,
  coverage_note: "Replayed 1 of 2 exposed CVEs: all of them need 120 device lookups, and Defender allows 100 a minute (Get machine by ID). These are the worst and widest that fit.",
  scenario_id: policy.scenario_id,
  origin: policy.origin,
  policy_hash: policy.policy_hash,
};

const draft = {
  draft_id: "vuln-remediation-test",
  draft: { scenario_id: policy.scenario_id, version: 2, status: "draft", policy_hash: "b".repeat(64), provenance: {}, thresholds: null },
  source_prose: "Customer-facing systems require review.",
  replay_table: "deterministic",
  replay_rows: replay.rows,
  replay_exposed_cves: 1,
  replay_coverage_note: null,
  diff_vs_active: replay.rows,
  replayed_policy_hash: "b".repeat(64),
  active_policy_hash: policy.policy_hash,
  created_at: "2026-10-01T12:00:00Z",
  gate_lines: policy.gate_lines,
};

function job(kind: "compile" | "replay", status: "running" | "done" | "failed", extra: Record<string, unknown> = {}) {
  return {
    job_id: `${kind}-job`,
    kind,
    scenario_id: policy.scenario_id,
    status,
    started_at: new Date().toISOString(),
    finished_at: status === "running" ? null : new Date().toISOString(),
    result: null,
    error: null,
    error_status: null,
    ...extra,
  };
}

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    statusText: status === 409 ? "Conflict" : status === 422 ? "Unprocessable Entity" : "OK",
    headers: { "Content-Type": "application/json" },
  });
}

function installApi(overrides: Record<string, Response> = {}) {
  const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const key = `${init?.method ?? "GET"} ${path}`;
    if (overrides[key]) return Promise.resolve(overrides[key].clone());
    if (key === "GET /api/gates") return Promise.resolve(response(scenarios));
    if (key === "GET /api/gates/vuln-remediation") return Promise.resolve(response(policy));
    if (key === "POST /api/gates/vuln-remediation/replay") return Promise.resolve(response(job("replay", "running"), 202));
    if (key === "GET /api/gates/jobs/replay-job") return Promise.resolve(response(job("replay", "done", { result: replay })));
    if (key === "POST /api/gates/vuln-remediation/compile") return Promise.resolve(response(job("compile", "running"), 202));
    if (key === "GET /api/gates/jobs/compile-job") return Promise.resolve(response(job("compile", "done", { result: draft })));
    if (key === "POST /api/gates/sign") {
      return Promise.resolve(response({
        policy: { ...draft.draft, status: "active", provenance: { reviewed_by: "Ada Admin", reviewed_at: "2026-10-01T12:01:00Z" } },
        active_path: "/state/gates/vuln-remediation.json",
        history_path: "/state/gates/history/v1.json",
        gate_lines: draft.gate_lines,
      }));
    }
    if (key === "POST /api/gates/discard") return Promise.resolve(response({ discarded: draft.draft_id }));
    return Promise.resolve(response({ detail: `unexpected ${key}` }, 500));
  });
  vi.stubGlobal("fetch", fetchStub);
  return fetchStub;
}

async function proposeDraft() {
  await screen.findByText("Ring count must remain below 50.");
  fireEvent.change(screen.getByLabelText("Customer policy"), { target: { value: draft.source_prose } });
  fireEvent.click(screen.getByRole("button", { name: "Propose from text" }));
  return screen.findByRole("heading", { name: "Unsigned draft" });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("GatesView", () => {
  it("renders deterministic loading, package-default, policy, and grouped gate states", async () => {
    let resolveLoad!: (value: Response) => void;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      if (input === "/api/gates") return Promise.resolve(response(scenarios));
      return new Promise<Response>((resolve) => { resolveLoad = resolve; });
    }));
    render(<GatesView health={health} />);
    expect(screen.getByRole("status")).toHaveAttribute("aria-busy", "true");
    expect(screen.getByText("Loading active scenario policy…")).toBeInTheDocument();

    await waitFor(() => expect(resolveLoad).toBeDefined());
    resolveLoad(response(policy));
    expect(await screen.findByText("Package default active — no customer policy.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Vulnerability remediation" })).toBeInTheDocument();
    expect(screen.getByText(policy.policy_hash)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Hard gates · 1" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Judgment gates · 1" })).toBeInTheDocument();
    expect(screen.getByText("Source: “Never exceed 50 devices.”")).toBeInTheDocument();
  });

  it("labels the thresholds with the basis the server gives for them", async () => {
    // Issue #83: the packaged values stay uncalibrated until there's outcome data, and say so.
    installApi();
    render(<GatesView health={health} />);
    expect(await screen.findByText(/Act at 0\.9, confirm at 0\.75/)).toHaveTextContent(
      "Act at 0.9, confirm at 0.75 · uncalibrated: packaged with msx, which has no outcome data yet to set them from",
    );
  });

  it("offers the scenarios the server lists and loads the first one", async () => {
    const fetchStub = installApi({
      "GET /api/gates": response({
        scenarios: [
          { id: "vuln-remediation", label: "Vulnerability remediation" },
          { id: "other-scenario", label: "Other scenario" },
        ],
      }),
    });
    render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    const select = screen.getByRole("combobox", { name: "Scenario" });
    expect(within(select).getAllByRole("option").map((option) => option.textContent)).toEqual([
      "Vulnerability remediation",
      "Other scenario",
    ]);
    expect(select).toHaveValue("vuln-remediation");
    expect(fetchStub).toHaveBeenCalledWith("/api/gates", expect.objectContaining({ method: "GET" }));
  });

  it("defaults the compiler to the first one the server reports as available", async () => {
    const fetchStub = installApi();
    render(<GatesView health={{ ...health, judgment_backends: { rules: true, typesafe: true, ollama: false, anthropic: true } }} />);
    await proposeDraft();
    expect(screen.getByRole("combobox", { name: /Compile with/ })).toHaveValue("anthropic");
    expect(fetchStub).toHaveBeenCalledWith("/api/gates/vuln-remediation/compile", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ prose: draft.source_prose, backend: "anthropic" }),
    }));
  });

  it("replays as a job, shows progress, then the table and its CVE coverage", async () => {
    const fetchStub = installApi({
      "POST /api/gates/vuln-remediation/replay": response(job("replay", "running", { started_at: new Date(Date.now() - 3000).toISOString() }), 202),
    });
    render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    fireEvent.click(screen.getByRole("button", { name: "Replay the tenant's CVEs" }));

    const table = await screen.findByRole("table", { name: "Tenant CVE replay" });
    expect(within(table).getByText("CVE-2026-0001")).toBeInTheDocument();
    expect(within(table).getByText("0.910")).toBeInTheDocument();
    expect(screen.getByText(replay.coverage_note)).toBeInTheDocument();
    expect(fetchStub).toHaveBeenCalledWith("/api/gates/vuln-remediation/replay", expect.objectContaining({ method: "POST" }));
    expect(fetchStub).toHaveBeenCalledWith("/api/gates/jobs/replay-job", expect.objectContaining({ method: "GET" }));
  });

  it("marks a replayed expedite no Windows quality update can carry out", async () => {
    // As the pilot tenant's Defender reports its CVEs: OpenSSL, and no fixing KB. The policy's
    // decision stands; the row says msx can't carry it out, and what to update instead.
    const basis = "Defender names no fixing KB for CVE-2026-75803: it reports the CVE in openssl 3.5.7.0, 3.6.3.0 on 2 devices, which a Windows quality update doesn't fix. Update that software; an expedite can't.";
    const openssl = { ...replay, rows: [{ cve: "CVE-2026-75803", outcome: "expedite", confidence: 1, fired_gates: ["severity-critical-or-high"], diff: "same", policy_hash: policy.policy_hash, fixable_by_quality_update: false, fix_basis: basis }] };
    installApi({ "GET /api/gates/jobs/replay-job": response(job("replay", "done", { result: openssl })) });
    render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    fireEvent.click(screen.getByRole("button", { name: "Replay the tenant's CVEs" }));

    const table = await screen.findByRole("table", { name: "Tenant CVE replay" });
    const row = within(table).getByText("CVE-2026-75803").closest("tr");
    if (!row) throw new Error("the OpenSSL CVE's row is missing");
    expect(within(row).getByText("Expedite")).toBeInTheDocument();
    expect(within(row).getByText(`Not actionable: no Windows quality update fixes it. ${basis}`)).toBeInTheDocument();
  });

  it("doesn't mark a replayed CVE a quality update fixes", async () => {
    installApi();
    render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    fireEvent.click(screen.getByRole("button", { name: "Replay the tenant's CVEs" }));

    const table = await screen.findByRole("table", { name: "Tenant CVE replay" });
    expect(within(table).queryByText(/Not actionable/)).not.toBeInTheDocument();
  });

  it("keeps polling a running job until the server finishes it", async () => {
    let polls = 0;
    const fetchStub = installApi();
    const answer = fetchStub.getMockImplementation();
    fetchStub.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      if (input === "/api/gates/jobs/replay-job") {
        polls += 1;
        return Promise.resolve(response(polls === 1 ? job("replay", "running") : job("replay", "done", { result: replay })));
      }
      return answer ? answer(input, init) : Promise.reject(new Error("no stub"));
    });
    render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    fireEvent.click(screen.getByRole("button", { name: "Replay the tenant's CVEs" }));
    expect(await screen.findByText(/Replaying the tenant's CVEs — running for/)).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "Tenant CVE replay" }, { timeout: 3000 })).toBeInTheDocument();
    expect(polls).toBe(2);
  });

  it("validates prose inline, moves focus, compiles, and signs with the reviewer's thresholds", async () => {
    const fetchStub = installApi();
    render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");

    fireEvent.click(screen.getByRole("button", { name: "Propose from text" }));
    expect(screen.getByText("Write the customer policy before proposing a draft.")).toBeInTheDocument();
    expect(screen.getByLabelText("Customer policy")).toHaveFocus();

    const draftHeading = await proposeDraft();
    const draftPanel = draftHeading.closest("section");
    if (!draftPanel) throw new Error("unsigned draft section is missing");
    expect(within(draftPanel).getAllByText("Customer-facing systems require review.")).toHaveLength(2);

    const signForm = screen.getByRole("heading", { name: "Sign against the replay" }).closest("section");
    if (!signForm) throw new Error("sign form is missing");
    expect(within(signForm).getByRole("table", { name: "Draft replay" })).toBeInTheDocument();
    expect(within(signForm).getByText("Replayed 1 of 1 exposed CVE.")).toBeInTheDocument();
    const signButton = within(signForm).getByRole("button", { name: "Sign and activate" });
    expect(within(signForm).getByLabelText("Act at")).toHaveValue("");
    expect(within(signForm).getByLabelText("Confirm at")).toHaveValue("");
    expect(signButton).toBeDisabled();

    fireEvent.change(within(signForm).getByLabelText("Act at"), { target: { value: "0.8" } });
    fireEvent.change(within(signForm).getByLabelText("Confirm at"), { target: { value: "0.85" } });
    expect(within(signForm).getByText("Confirm must be at most act.")).toBeInTheDocument();
    expect(signButton).toBeDisabled();

    fireEvent.change(within(signForm).getByLabelText("Confirm at"), { target: { value: "0.6" } });
    expect(signButton).toBeEnabled();
    fireEvent.click(signButton);

    expect(await screen.findByText("Signed and active by Ada Admin.")).toBeInTheDocument();
    expect(fetchStub).toHaveBeenCalledWith("/api/gates/sign", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ draft_id: draft.draft_id, thresholds: { act: 0.8, confirm: 0.6 } }),
    }));
  });

  it("discards an unsigned draft without changing the active policy", async () => {
    installApi();
    render(<GatesView health={health} />);
    await proposeDraft();
    fireEvent.click(await screen.findByRole("button", { name: "Discard draft" }));
    expect(await screen.findByText("Draft discarded. Active policy unchanged.")).toBeInTheDocument();
    expect(screen.getByText("Ring count must remain below 50.")).toBeInTheDocument();
  });

  it("distinguishes validation, conflict, and load errors and supports retry", async () => {
    installApi({
      "GET /api/gates/jobs/compile-job": response(job("compile", "failed", {
        error: "Policy compilation failed:\n- hard_gates.0.field: unknown path",
        error_status: 422,
      })),
    });
    const { unmount } = render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    fireEvent.change(screen.getByLabelText("Customer policy"), { target: { value: draft.source_prose } });
    fireEvent.click(screen.getByRole("button", { name: "Propose from text" }));
    expect(await screen.findByText("Draft validation failed.")).toBeInTheDocument();
    expect(screen.getByText("hard_gates.0.field: unknown path")).toBeInTheDocument();
    unmount();

    installApi({
      "GET /api/gates/jobs/replay-job": response(job("replay", "failed", { error: "policy changed during replay", error_status: 409 })),
    });
    const second = render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    fireEvent.click(screen.getByRole("button", { name: "Replay the tenant's CVEs" }));
    expect(await screen.findByText("This action was refused.")).toBeInTheDocument();
    expect(screen.getByText(/policy changed during replay/)).toBeInTheDocument();
    second.unmount();

    installApi({ "POST /api/gates/vuln-remediation/replay": response({ detail: "TYPESAFE_API_KEY is not set" }, 409) });
    const third = render(<GatesView health={health} />);
    await screen.findByText("Ring count must remain below 50.");
    fireEvent.click(screen.getByRole("button", { name: "Replay the tenant's CVEs" }));
    expect(await screen.findByText(/TYPESAFE_API_KEY is not set/)).toBeInTheDocument();
    third.unmount();

    const fetchStub = vi.fn()
      .mockResolvedValueOnce(response(scenarios))
      .mockResolvedValueOnce(response({ detail: "policy store unavailable" }, 500))
      .mockResolvedValueOnce(response(policy));
    vi.stubGlobal("fetch", fetchStub);
    render(<GatesView health={health} />);
    expect(await screen.findByText("Gates policy unavailable.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Ring count must remain below 50.")).toBeInTheDocument();
    await waitFor(() => expect(fetchStub).toHaveBeenCalledTimes(3));
  });

  it("fails closed when backend custody is unavailable", async () => {
    installApi();
    render(<GatesView health={{ ...health, judgment_backends: { rules: true, typesafe: false, ollama: false, anthropic: false } }} />);
    expect(await screen.findByRole("button", { name: "Replay the tenant's CVEs" })).toBeDisabled();
    expect(screen.getByText("Replay unavailable: TypeSafe custody is not reported by /api/status.")).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /Ollama/ })).toBeDisabled();
    expect(screen.getByRole("option", { name: /Anthropic/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Propose from text" })).toBeDisabled();
    expect(screen.queryByText(/API key/i)).not.toBeInTheDocument();
  });
});
