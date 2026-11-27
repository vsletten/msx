import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { doneCveListJob } from "./test/cveList";
import type { PlanArtifact } from "./types";
import { testPlan } from "./views/PlanRecordView.testdata";
import { dispatchOptions } from "./views/RemediationDispatchView.testdata";

const diagnosis = {
  question: "Why is User One blocked?",
  subject: "user.one@contoso.example",
  subject_device_id: "device-1",
  subject_device_name: "Laptop 1",
  subject_aad_device_id: "aad-1",
  verdict: "Device compliance blocks access.",
  findings: [],
  remediation: "Restore compliance.",
  generated_at: "2026-10-01T12:00:00Z",
};

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function installApi(created: PlanArtifact) {
  const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const path = input instanceof Request ? new URL(input.url).pathname : new URL(input.toString(), window.location.href).pathname;
    const method = init?.method ?? "GET";
    let body: unknown = [];
    if (path === "/api/scenarios/users") body = { users: [{ upn: diagnosis.subject, name: "User One", hint: "blocked" }], more: false };
    else if (path === "/api/scenarios/cves/latest") body = null;
    else if (path === "/api/scenarios/cves/jobs" && method === "POST") body = doneCveListJob([{ id: "CVE-2026-0001", severity: "Critical", hint: "expedite" }]);
    else if (path === "/api/vuln-remediation/options") body = { cve_id: "CVE-2026-0001", fixing_kbs: ["5050001"], fixing_release: "2026-10-14T00:00:00Z", confirmed: true, fixable_by_quality_update: true, unfixed_products: [], releases: [{ release: "2026-10-14T00:00:00Z", name: "2026.10 B security update", kb: "5050001" }], target: "2026-10-14T00:00:00Z", basis: "Defender names fixing KB 5050001 for CVE-2026-0001; Intune's catalog carries it in 2026.10 B security update (2026-10-14T00:00:00Z). That release or a later security release fixes it.", forced_reboot_days: [0, 1, 2] };
    else if (path === "/api/me") body = { id: "test-person", email: "admin@contoso.example", name: "Ada Admin", role: "admin" };
    else if (path === "/api/status") body = { status: "ok", judgment_backends: { rules: true, typesafe: true, ollama: false, anthropic: false } };
    else if (path === "/api/diagnose/latest") body = diagnosis;
    else if (path === "/api/plans" && method === "GET") body = [];
    else if (path === "/api/plans" && method === "POST") body = created;
    else if (path === "/api/compliance-rescue/plans" && method === "POST") body = created;
    else if (path === "/api/remediation-dispatch/plans" && method === "POST") body = created;
    else if (path === "/api/remediation-dispatch/options") body = dispatchOptions();
    else if (path === `/api/plans/${created.plan_id}`) body = created;
    return Promise.resolve(response(body));
  });
  vi.stubGlobal("fetch", fetchStub);
  return fetchStub;
}

function setRoute(hash: string) {
  window.history.replaceState(null, "", hash);
}

beforeEach(() => {
  window.localStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("create-to-plan navigation parity", () => {
  it("navigates vulnerability remediation creation to its plan record", async () => {
    const created = testPlan("dry_run", { plan_id: "vulnerability-created" });
    const fetchStub = installApi(created);
    setRoute("#/scenarios/remediate");
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /CVE-2026-0001/ }));
    await screen.findByRole("option", { name: /2026\.10 B security update/ });
    fireEvent.change(screen.getByLabelText("Days before a forced restart"), { target: { value: "1" } });
    fireEvent.click(screen.getByRole("button", { name: "Assess & plan" }));
    await waitFor(() => expect(window.location.hash).toBe("#/plans/vulnerability-created"));
    expect(fetchStub).toHaveBeenCalledWith("/api/plans", expect.objectContaining({ method: "POST" }));
  });

  it("navigates compliance rescue creation to its plan record", async () => {
    const created = testPlan("dry_run", { plan_id: "compliance-created", scenario_id: "compliance-rescue" });
    const fetchStub = installApi(created);
    setRoute("#/scenarios/diagnose");
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Rescue →" }));
    await waitFor(() => expect(window.location.hash).toBe("#/plans/compliance-created"));
    expect(fetchStub).toHaveBeenCalledWith("/api/compliance-rescue/plans", expect.objectContaining({ method: "POST" }));
  });

  it("navigates remediation dispatch creation to its plan record", async () => {
    const created = testPlan("dry_run", { plan_id: "dispatch-created", scenario_id: "remediation-dispatch" });
    const fetchStub = installApi(created);
    setRoute("#/scenarios/fix-packs");
    render(<App />);
    await screen.findByRole("option", { name: /LAPTOP-01/ });
    fireEvent.change(screen.getByLabelText("Fix pack"), { target: { value: "disk-cleanup" } });
    const requirements = screen.getByRole("group", { name: "Remediation requirements" });
    for (const checkbox of within(requirements).getAllByRole("checkbox")) fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole("button", { name: "Build governed fix plan" }));
    await waitFor(() => expect(window.location.hash).toBe("#/plans/dispatch-created"));
    expect(fetchStub).toHaveBeenCalledWith("/api/remediation-dispatch/plans", expect.objectContaining({ method: "POST" }));
  });
});
