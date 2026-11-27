import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Health, PlanArtifact } from "../types";
import { testPlan } from "./PlanRecordView.testdata";
import { cveListOf } from "../test/cveList";
import { RemediateView } from "./RemediateView";
import { RemediationDispatchView } from "./RemediationDispatchView";
import { dispatchOptions } from "./RemediationDispatchView.testdata";

const unavailable: Health["judgment_backends"] = {
  rules: true,
  typesafe: false,
  ollama: false,
  anthropic: false,
};
const available: Health["judgment_backends"] = { ...unavailable, typesafe: true };
const models: Health["judgment_models"] = { typesafe: "jev-1.13.0", ollama: "glm-5.3-flash", anthropic: "claude-haiku-4-5-20251001" };
const plansChanged = () => Promise.resolve();

function response(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("judgment backend custody", () => {
  it("labels each backend with the model the server is configured with, never a built-in one", () => {
    const { rerender } = render(
      <RemediateView cveList={cveListOf([])} backends={available} models={models} onPlanChange={() => undefined} onPlansChanged={plansChanged} />,
    );
    expect(screen.getByRole("option", { name: "TypeSafe · jev-1.13.0" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /^Ollama · glm-5\.3-flash/ })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /^Anthropic · claude-haiku-4-5-20251001/ })).toBeInTheDocument();

    rerender(
      <RemediateView cveList={cveListOf([])} backends={available} models={{ ...models, ollama: "another-model" }} onPlanChange={() => undefined} onPlansChanged={plansChanged} />,
    );
    expect(screen.getByRole("option", { name: /^Ollama · another-model/ })).toBeInTheDocument();

    rerender(<RemediateView cveList={cveListOf([])} backends={available} onPlanChange={() => undefined} onPlansChanged={plansChanged} />);
    expect(screen.getByRole("option", { name: /^Ollama( —|$)/ })).toBeInTheDocument();
    expect(screen.queryByText(/glm|jev-|haiku/)).not.toBeInTheDocument();
  });

  it("offers TypeSafe only when /api/status reports custody and never claims key readiness", () => {
    const { rerender } = render(
      <RemediateView cveList={cveListOf([])} backends={unavailable} onPlanChange={() => undefined} onPlansChanged={plansChanged} />,
    );
    expect(screen.getByRole("option", { name: /TypeSafe/ })).toBeDisabled();
    expect(screen.getByRole("option", { name: /TypeSafe/ })).toHaveTextContent("server custody unavailable");
    expect(screen.queryByText(/API key/i)).not.toBeInTheDocument();

    rerender(<RemediateView cveList={cveListOf([])} backends={available} onPlanChange={() => undefined} onPlansChanged={plansChanged} />);
    expect(screen.getByRole("option", { name: /TypeSafe/ })).toBeEnabled();
  });

  it("labels the dispatch threshold with the basis the server gives for it", async () => {
    // Issue #83: the threshold stays uncalibrated until there's outcome data, and says so.
    const basis = "uncalibrated: msx has no outcome data yet to set it from; MSX_DISPATCH_MIN_CONFIDENCE sets it";
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (path === "/api/remediation-dispatch/options") {
        return Promise.resolve(response(dispatchOptions({ dispatch_min_confidence: 0.8, dispatch_min_confidence_basis: basis })));
      }
      return Promise.resolve(response([]));
    }));
    render(<RemediationDispatchView backends={available} models={models} onPlanChange={vi.fn()} onPlansChanged={plansChanged} />);

    await screen.findByRole("option", { name: "TypeSafe · jev-1.13.0" });
    fireEvent.change(screen.getByLabelText(/^Judgment/), { target: { value: "typesafe" } });
    expect(screen.getByText(`Jev's choice builds a plan only at confidence 0.80 or above (${basis}); below it, msx refuses and you choose the pack.`)).toBeInTheDocument();
  });

  it("passes the selected TypeSafe backend through remediation-dispatch plan creation", async () => {
    const created: PlanArtifact = testPlan("dry_run", { plan_id: "dispatch-created", scenario_id: "remediation-dispatch" });
    const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (path === "/api/remediation-dispatch/options") {
        return Promise.resolve(response(dispatchOptions({ dispatch_min_confidence: 0.65 })));
      }
      if (path === "/api/remediation-dispatch/plans" && init?.method === "POST") return Promise.resolve(response(created));
      return Promise.resolve(response([]));
    });
    vi.stubGlobal("fetch", fetchStub);
    const onPlanChange = vi.fn();
    render(<RemediationDispatchView backends={available} models={models} onPlanChange={onPlanChange} onPlansChanged={plansChanged} />);

    const typeSafe = await screen.findByRole("option", { name: "TypeSafe · jev-1.13.0" });
    expect(typeSafe).toBeEnabled();
    fireEvent.change(screen.getByLabelText(/^Judgment/), { target: { value: "typesafe" } });
    // The threshold the server applies, beside the choice to let Jev map the symptom.
    expect(screen.getByText(/confidence 0\.65 or above/)).toBeInTheDocument();
    expect(screen.getByLabelText("Fix pack")).toHaveValue("");
    expect(screen.getByRole("option", { name: "Jev maps the symptom" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Observed symptom"), { target: { value: "Only 600 MB free" } });
    const requirements = screen.getByRole("group", { name: "Remediation requirements" });
    for (const checkbox of within(requirements).getAllByRole("checkbox")) fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole("button", { name: "Build governed fix plan" }));

    await waitFor(() => expect(onPlanChange).toHaveBeenCalledWith(created));
    const request = fetchStub.mock.calls.find(([input]) => input === "/api/remediation-dispatch/plans");
    if (!request) throw new Error("remediation dispatch request is missing");
    expect(request[1]?.method).toBe("POST");
    const body = request[1]?.body;
    if (typeof body !== "string") throw new Error("remediation dispatch body is not JSON text");
    const sent = JSON.parse(body) as Record<string, unknown>;
    expect(sent).toMatchObject({ judgment: "typesafe", symptom: "Only 600 MB free" });
    // No pack named: Jev maps it. Each pack's settings go along in case Jev picks it.
    expect(sent).not.toHaveProperty("pack_id");
    expect(sent.pack_parameters).toEqual({ "disk-cleanup": { min_free_gb: 5, min_age_days: 7 } });
  });
});

describe("vulnerability remediation subjects", () => {
  const cve = "CVE-2026-21001";
  const options = {
    cve_id: cve,
    fixing_kbs: ["5040001"],
    fixing_release: "2026-09-09T00:00:00Z",
    confirmed: true,
    fixable_by_quality_update: true,
    unfixed_products: [],
    releases: [
      { release: "2026-10-14T00:00:00Z", name: "2026.10 B security update", kb: "5050001" },
      { release: "2026-09-09T00:00:00Z", name: "2026.09 B security update", kb: null },
    ],
    target: "2026-09-09T00:00:00Z",
    basis: "Defender names fixing KB 5040001 for CVE-2026-21001; Intune's catalog carries it in 2026.09 B security update (2026-09-09T00:00:00Z).",
    forced_reboot_days: [0, 1, 2],
  };

  function api(optionsResponse: Response) {
    const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (path === "/api/plans" && init?.method === "POST") return Promise.resolve(response(testPlan()));
      if (path === `/api/vuln-remediation/options?cve_id=${cve}`) return Promise.resolve(optionsResponse);
      return Promise.resolve(response([]));
    });
    vi.stubGlobal("fetch", fetchStub);
    return fetchStub;
  }

  it("offers only the releases that fix the CVE and plans with the operator's restart deadline", async () => {
    const fetchStub = api(response(options));
    render(
      <RemediateView cveList={cveListOf([])} backends={unavailable} onPlanChange={() => undefined} onPlansChanged={plansChanged} />,
    );

    expect(screen.getByText(/Defender reports no CVEs/)).toBeInTheDocument();
    const assess = screen.getByRole("button", { name: "Assess & plan" });
    fireEvent.change(screen.getByLabelText("CVE"), { target: { value: "cve-2026-21001" } });
    expect(await screen.findByText(options.basis)).toBeInTheDocument();
    expect(screen.queryByText(/msx could not confirm/)).not.toBeInTheDocument();
    const releases = screen.getByLabelText("Quality update to expedite");
    // The server's releases, newest first, starting on the one that fixes the CVE.
    expect(Array.from((releases as HTMLSelectElement).options, (option) => option.value)).toEqual(options.releases.map((item) => item.release));
    expect(releases).toHaveValue(options.target);
    // No restart deadline is preselected: Microsoft documents no default.
    expect(screen.getByLabelText("Days before a forced restart")).toHaveValue("");
    expect(assess).toBeDisabled();

    fireEvent.change(releases, { target: { value: "2026-10-14T00:00:00Z" } });
    fireEvent.change(screen.getByLabelText("Days before a forced restart"), { target: { value: "0" } });
    fireEvent.click(assess);

    await waitFor(() => expect(fetchStub).toHaveBeenCalledWith("/api/plans", expect.objectContaining({ method: "POST" })));
    const post = fetchStub.mock.calls.find(([path]) => path === "/api/plans");
    expect(JSON.parse(typeof post?.[1]?.body === "string" ? post[1].body : "{}")).toMatchObject({
      cve_id: cve,
      release: "2026-10-14T00:00:00Z",
      days_until_forced_reboot: 0,
    });
  });

  it("preselects nothing and says so when msx can't confirm which release fixes the CVE", async () => {
    // Defender names a fixing KB (so a quality update fixes it), but Intune's catalog doesn't carry it.
    const unconfirmed = {
      ...options,
      fixing_kbs: ["5099999"],
      fixing_release: null,
      confirmed: false,
      target: null,
      basis: "Defender names fixing KB 5099999 for CVE-2026-21001, which Intune's quality update catalog doesn't carry, so every expeditable security release is offered, newest first, and msx chooses none.",
    };
    const fetchStub = api(response(unconfirmed));
    render(
      <RemediateView cveList={cveListOf([])} backends={unavailable} onPlanChange={() => undefined} onPlansChanged={plansChanged} />,
    );

    fireEvent.change(screen.getByLabelText("CVE"), { target: { value: "cve-2026-21001" } });
    expect(await screen.findByText(`msx could not confirm a Windows quality update fixes ${cve}: ${unconfirmed.basis}`)).toBeInTheDocument();
    const releases = screen.getByLabelText("Quality update to expedite");
    expect(releases).toHaveValue("");
    fireEvent.change(screen.getByLabelText("Days before a forced restart"), { target: { value: "1" } });
    const assess = screen.getByRole("button", { name: "Assess & plan" });
    expect(assess).toBeDisabled();

    fireEvent.change(releases, { target: { value: "2026-09-09T00:00:00Z" } });
    fireEvent.click(assess);

    await waitFor(() => expect(fetchStub).toHaveBeenCalledWith("/api/plans", expect.objectContaining({ method: "POST" })));
    const post = fetchStub.mock.calls.find(([path]) => path === "/api/plans");
    expect(JSON.parse(typeof post?.[1]?.body === "string" ? post[1].body : "{}")).toMatchObject({
      cve_id: cve,
      release: "2026-09-09T00:00:00Z",
      days_until_forced_reboot: 1,
    });
  });

  it("offers no release and no plan for a CVE no Windows quality update fixes, and says what to update", async () => {
    // As the pilot tenant's Defender reports its CVEs: OpenSSL, and no fixing KB.
    const notFixable = {
      ...options,
      fixing_kbs: [],
      fixing_release: null,
      confirmed: false,
      fixable_by_quality_update: false,
      unfixed_products: [{ vendor: "openssl", product: "openssl", versions: ["3.5.7.0", "3.6.3.0"], machine_ids: ["f1654d3a8f4a74128a4323af1704dea291d6f85c", "6ba76552327e4c0078637ad3fc4643988b57138c"] }],
      releases: [],
      target: null,
      basis: "Defender names no fixing KB for CVE-2026-21001: it reports the CVE in openssl 3.5.7.0, 3.6.3.0 on 2 devices, which a Windows quality update doesn't fix. Update that software; an expedite can't.",
    };
    const fetchStub = api(response(notFixable));
    render(
      <RemediateView cveList={cveListOf([])} backends={unavailable} onPlanChange={() => undefined} onPlansChanged={plansChanged} />,
    );

    fireEvent.change(screen.getByLabelText("CVE"), { target: { value: "cve-2026-21001" } });
    expect(await screen.findByText(notFixable.basis)).toBeInTheDocument();
    expect(screen.getByText(`No Windows quality update fixes ${cve}.`)).toBeInTheDocument();
    expect(screen.queryByLabelText("Quality update to expedite")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Days before a forced restart")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Assess & plan" })).not.toBeInTheDocument();
    expect(screen.queryByText(/msx could not confirm/)).not.toBeInTheDocument();
    expect(fetchStub).not.toHaveBeenCalledWith("/api/plans", expect.anything());
  });

  it("won't plan an expedite when the releases that fix the CVE didn't load", async () => {
    api(new Response(JSON.stringify({ detail: "Microsoft refused the request." }), { status: 502, headers: { "Content-Type": "application/json" } }));
    render(
      <RemediateView cveList={cveListOf([{ id: cve, severity: "High", hint: "1 device exposed" }])} backends={unavailable} onPlanChange={() => undefined} onPlansChanged={plansChanged} />,
    );

    fireEvent.click(screen.getByRole("button", { name: /CVE-2026-21001/ }));
    expect(await screen.findByText(/The releases that fix CVE-2026-21001 didn't load. Microsoft refused the request./)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assess & plan" })).toBeDisabled();
  });
});
