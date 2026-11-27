import { render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";

const diagnosis = {
  question: "Why is User One blocked?",
  subject: "user.one@contoso.example",
  verdict: "Restored diagnosis verdict",
  findings: [],
  remediation: null,
  generated_at: "2026-07-22T12:00:00Z",
};

const plan = {
  plan_id: "plan-reload",
  revision: 2,
  created_at: "2026-07-22T12:01:00Z",
  scenario_id: "vuln-remediation",
  subject_device_id: null,
  provenance: "interactive",
  requires_approve_each: false,
  trigger: "CVE-2026-0001",
  decision: "expedite",
  rationale: "Restored approved plan",
  judgment_source: "rules",
  confidence: null,
  signals: {},
  policy_hash: null,
  gate_results: null,
  receipts: [],
  steps: [],
  status: "approved",
  approved_by: "alex",
  approval_basis: {
    kind: "human",
    grant_id: null,
    grant_version: null,
    class_key: null,
    reason: null,
  },
  transitions: [{
    from_status: "dry_run",
    to_status: "approved",
    at: "2026-07-22T12:02:00Z",
    actor: "alex",
    note: "approve-each",
  }],
  verification: [],
};

afterEach(() => {
  window.history.replaceState(null, "", "#/needs-you/approvals");
  vi.unstubAllGlobals();
});

describe("server-state restoration", () => {
  it("restores the latest diagnosis and plan during portal boot", async () => {
    window.history.replaceState(null, "", "#/scenarios/diagnose");
    const saved = new Map<string, string>();
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      value: {
        getItem: (key: string) => saved.get(key) ?? null,
        setItem: (key: string, value: string) => saved.set(key, value),
      },
    });
    const responses: Record<string, unknown> = {
      "/api/me": { id: "test-person", email: "admin@contoso.example", name: "Ada Admin", role: "admin" },
      "/api/status": {
        status: "ok",
        judgment_backends: { rules: true, ollama: false, anthropic: false },
      },
      "/api/plans": [
        {
          plan_id: plan.plan_id,
          trigger: plan.trigger,
          decision: plan.decision,
          status: plan.status,
          judgment_source: plan.judgment_source,
          approved_by: plan.approved_by,
          created_at: plan.created_at,
          n_steps: 0,
        },
      ],
      "/api/diagnose/latest": diagnosis,
      [`/api/plans/${plan.plan_id}`]: plan,
    };
    const fetchStub = vi.fn((input: RequestInfo | URL) => {
      const path =
        input instanceof Request
          ? new URL(input.url).pathname
          : input instanceof URL
            ? input.pathname
            : input;
      const body = responses[path];
      return Promise.resolve(
        body === undefined
          ? new Response(null, { status: 404 })
          : new Response(JSON.stringify(body), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            }),
      );
    });
    vi.stubGlobal("fetch", fetchStub);

    render(<App />);

    expect(await screen.findByText(diagnosis.verdict)).toBeInTheDocument();
    expect(screen.getByLabelText(/Find a user, or type a UPN/)).toHaveValue(diagnosis.subject);
    window.history.replaceState(null, "", `#/plans/${plan.plan_id}`);
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByText(plan.rationale)).toBeInTheDocument();
    const rail = screen.getByRole("list", { name: "Plan lifecycle" });
    expect(within(rail).getByText("Approved").closest("li")).toHaveClass("done");
    expect(within(rail).getByText("Executed").closest("li")).toHaveAttribute(
      "aria-current",
      "step",
    );
    expect(fetchStub).toHaveBeenCalledWith(
      "/api/diagnose/latest",
      expect.objectContaining({ method: "GET" }),
    );
    expect(fetchStub).toHaveBeenCalledWith(
      `/api/plans/${plan.plan_id}`,
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("keeps core portal boot available when optional restoration fails", async () => {
    window.history.replaceState(null, "", "#/scenarios/diagnose");
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      value: { getItem: () => null, setItem: () => undefined },
    });
    const fetchStub = vi.fn((input: RequestInfo | URL) => {
      const path =
        input instanceof Request
          ? new URL(input.url).pathname
          : input instanceof URL
            ? input.pathname
            : input;
      const core: Record<string, unknown> = {
        "/api/me": { id: "test-person", email: "admin@contoso.example", name: "Ada Admin", role: "admin" },
      "/api/status": {
          status: "ok",
          judgment_backends: { rules: true, ollama: false, anthropic: false },
        },
        "/api/plans": [
          {
            plan_id: plan.plan_id,
            trigger: plan.trigger,
            decision: plan.decision,
            status: plan.status,
            judgment_source: plan.judgment_source,
            approved_by: plan.approved_by,
            created_at: plan.created_at,
            n_steps: 0,
          },
        ],
      };
      const body = core[path];
      return Promise.resolve(
        body === undefined
          ? new Response(JSON.stringify({ detail: "restore unavailable" }), { status: 500 })
          : new Response(JSON.stringify(body), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            }),
      );
    });
    vi.stubGlobal("fetch", fetchStub);

    render(<App />);

    expect(await screen.findByLabelText(/Find a user, or type a UPN/)).toBeInTheDocument();
    expect(screen.queryByText("Portal API unavailable.")).not.toBeInTheDocument();
    expect(screen.queryByText(diagnosis.verdict)).not.toBeInTheDocument();
  });
});