import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { doneCveListJob } from "./test/cveList";

const NOW = new Date("2026-10-01T12:00:00Z");

const planSummaries = [
  {
    plan_id: "dry-plan",
    scenario_id: "vuln-remediation",
    trigger: "CVE-2026-0001",
    decision: "expedite",
    status: "dry_run",
    judgment_source: "rules",
    approved_by: null,
    created_at: "2026-10-01T10:00:00Z",
    n_steps: 1,
  },
  {
    plan_id: "partial-plan",
    scenario_id: "remediation-dispatch",
    trigger: "slow device",
    decision: "repair",
    status: "approved",
    judgment_source: "rules",
    approved_by: "alex",
    created_at: "2026-10-01T09:00:00Z",
    n_steps: 2,
  },
  {
    plan_id: "approved-plan",
    scenario_id: "vuln-remediation",
    trigger: "CVE-2026-0002",
    decision: "expedite",
    status: "approved",
    judgment_source: "rules",
    approved_by: "alex",
    created_at: "2026-10-01T08:00:00Z",
    n_steps: 1,
  },
  {
    plan_id: "failed-plan",
    scenario_id: "patch-rollback",
    trigger: "deployment regression",
    decision: "rollback",
    status: "failed",
    judgment_source: "rules",
    approved_by: "alex",
    created_at: "2026-10-01T07:00:00Z",
    n_steps: 1,
  },
] as const;

function artifact(planId: string) {
  const summary = planSummaries.find((plan) => plan.plan_id === planId) ?? planSummaries[0];
  return {
    ...summary,
    plan_id: planId,
    revision: 3,
    subject_device_id: planId === "partial-plan" ? "device-1" : null,
    provenance: "interactive",
    requires_approve_each: true,
    rationale: `${planId} rationale`,
    confidence: null,
    signals: {},
    policy_hash: null,
    gate_results: null,
    receipts: [],
    steps: [
      {
        verb: "test_verb",
        params: {},
        expected_effect: "test effect",
        approval_required: true,
        approved_by: planId === "partial-plan" ? null : "alex",
        dry_run: null,
        execution: null,
      },
    ],
    approval_basis: summary.approved_by ? {
      kind: "human",
      grant_id: null,
      grant_version: null,
      class_key: null,
      reason: null,
    } : null,
    transitions: [],
    verification: [],
  };
}

const grants = [
  {
    class_key: "fix-pack:browser-repair",
    granted_by: "alex",
    granted_at: "2026-09-20T12:00:00Z",
    autonomy: "approve_class",
    expires_at: "2026-10-05T12:00:00Z",
    granted_scope: null,
    note: "expires soon",
  },
  {
    class_key: "fix-pack:vpn-repair",
    granted_by: "alex",
    granted_at: "2026-09-20T12:00:00Z",
    autonomy: "approve_class",
    expires_at: "2026-10-20T12:00:00Z",
    granted_scope: null,
    note: "not soon",
  },
  {
    class_key: "fix-pack:no-expiry",
    granted_by: "alex",
    granted_at: "2026-09-20T12:00:00Z",
    autonomy: "approve_class",
    expires_at: null,
    granted_scope: null,
    note: "never expires",
  },
] as const;

// The grants record: the options' active grants plus one that expired.
const recordedGrants = [
  ...grants.map((grant) => ({ ...grant, active: true })),
  {
    class_key: "fix-pack:old-repair",
    granted_by: "alex",
    granted_at: "2026-06-01T12:00:00Z",
    autonomy: "approve_class",
    expires_at: "2026-08-30T12:00:00Z",
    granted_scope: null,
    note: "",
    active: false,
  },
];

function inputUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  return input instanceof URL ? input.href : input.url;
}

function installApi(failPaths = new Set<string>(), catalog: unknown[] = []) {
  const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(inputUrl(input), window.location.href);
    const path = url.pathname;
    if (failPaths.has(path)) {
      return Promise.resolve(
        new Response(JSON.stringify({ detail: `${path} failed` }), {
          status: 500,
          statusText: "Internal Server Error",
          headers: { "Content-Type": "application/json" },
        }),
      );
    }
    let body: unknown;

    if (path === "/api/scenarios/users") {
      body = { users: [], more: false };
    } else if (path === "/api/scenarios/cves/latest") {
      body = null;
    } else if (path === "/api/scenarios/cves/jobs" && init?.method === "POST") {
      body = doneCveListJob([{ id: "CVE-2026-0001", severity: "Critical", hint: "expedite" }]);
    } else if (path === "/api/vuln-remediation/options") body = { cve_id: "CVE-2026-0001", fixing_kbs: ["5050001"], fixing_release: "2026-10-14T00:00:00Z", confirmed: true, fixable_by_quality_update: true, unfixed_products: [], releases: [{ release: "2026-10-14T00:00:00Z", name: "2026.10 B security update", kb: "5050001" }], target: "2026-10-14T00:00:00Z", basis: "Defender names fixing KB 5050001 for CVE-2026-0001; Intune's catalog carries it in 2026.10 B security update (2026-10-14T00:00:00Z). That release or a later security release fixes it.", forced_reboot_days: [0, 1, 2] };
    else if (path === "/api/me") body = { id: "test-person", email: "admin@contoso.example", name: "Ada Admin", role: "admin" };
    else if (path === "/api/status") {
      body = {
        status: "ok",
        mode: "live",
        tenant: "contoso.example",
        live_capable: true,
        live_blockers: [],
        judgment_backends: { rules: true, typesafe: true, ollama: false, anthropic: false },
      };
    } else if (path === "/api/plans" && init?.method === "POST") {
      body = artifact("created-plan");
    } else if (path === "/api/plans") body = planSummaries;
    else if (path === "/api/diagnose/latest") body = null;
    else if (path === "/api/remediation-dispatch/options") {
      body = { devices: [], fix_packs: [], grants };
    } else if (path === "/api/grants") {
      body = recordedGrants;
    } else if (path.startsWith("/api/plans/")) {
      body = artifact(decodeURIComponent(path.slice("/api/plans/".length)));
    } else if (path === "/api/catalog") body = catalog;
    else body = [];

    return Promise.resolve(
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
  });
  vi.stubGlobal("fetch", fetchStub);
  return fetchStub;
}

function setHash(hash: string) {
  window.history.replaceState(null, "", hash);
}

function navigateHash(hash: string) {
  setHash(hash);
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.setSystemTime(NOW);
  setHash("#/needs-you/approvals");
  window.localStorage.clear();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("Phase 1 portal shell", () => {
  it("renders the shell with the exact three navigation groups and all existing views reachable", async () => {
    installApi();
    render(<App />);

    const sidebar = screen.getByRole("navigation", { name: "Portal" });
    expect(within(sidebar).getByText("msx-agent")).toBeInTheDocument();
    expect(await within(sidebar).findByText("contoso.example")).toBeInTheDocument();
    expect(within(sidebar).getByText("live")).toBeInTheDocument();
    expect(within(sidebar).getAllByRole("heading", { level: 2 }).map((heading) => heading.textContent)).toEqual([
      "Needs you",
      "Scenarios",
      "Records",
    ]);

    const expectedLinks = [
      ["Awaiting approval", "#/needs-you/approvals"],
      ["Verification failed", "#/needs-you/verification-failed"],
      ["Grants expiring", "#/needs-you/grants-expiring"],
      ["Diagnose access", "#/scenarios/diagnose"],
      ["Vulnerability remediation", "#/scenarios/remediate"],
      ["Fix packs", "#/scenarios/fix-packs"],
      ["Notifications", "#/scenarios/monitor"],
      ["Provisioning", "#/scenarios/provision"],
      ["Leaver assurance", "#/scenarios/leaver"],
      ["Fleet brief", "#/scenarios/fleet"],
      ["Expiry watchdog", "#/scenarios/watchdog"],
      ["Patch exposure", "#/scenarios/patch-intelligence"],
      ["Plans", "#/plans"],
      ["Schedules", "#/schedules"],
      ["Standing grants", "#/grants"],
      ["Gates", "#/gates"],
      ["Outbox", "#/outbox"],
      ["Catalog", "#/catalog"],
    ] as const;
    for (const [name, href] of expectedLinks) {
      expect(within(sidebar).getByRole("link", { name: new RegExp(`^${name}`) })).toHaveAttribute("href", href);
    }

    expect(within(sidebar).queryByRole("link", { name: /Patch rollback/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/Search plans/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Toggle light and dark theme" })).toBeInTheDocument();
    expect(await screen.findByTitle("admin@contoso.example")).toHaveTextContent("A");
    expect(await within(sidebar).findByText(/Configured providers: TypeSafe/i)).toBeInTheDocument();
    expect(within(sidebar).getByText(/rules fallback available/i)).toBeInTheDocument();
    expect(within(sidebar).queryByText(/Judgment: TypeSafe/i)).not.toBeInTheDocument();
  });

  it("derives views from hashes, follows hash changes, and canonicalizes unknown routes", async () => {
    installApi();
    setHash("#/scenarios/diagnose");
    const { unmount } = render(<App />);
    expect(screen.getByRole("heading", { name: "Why is this user blocked?" })).toBeInTheDocument();

    navigateHash("#/plans");
    expect(await screen.findByRole("heading", { name: "Every plan, every transition" })).toBeInTheDocument();

    navigateHash("#/scenarios/diagnose");
    expect(await screen.findByRole("heading", { name: "Why is this user blocked?" })).toBeInTheDocument();
    unmount();

    setHash("#/not-a-route");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Awaiting approval" })).toBeInTheDocument();
    expect(window.location.hash).toBe("#/needs-you/approvals");
  });

  it("names plans' scenarios as the catalog does, and otherwise by id", async () => {
    installApi(new Set(), [{ id: "remediation-dispatch", name: "Dispatch a fix pack", kind: "operate", status: "live", summary: "", surfaces: [], grounding: "", trust: "approve-each" }]);
    setHash("#/plans");
    render(<App />);
    const table = await screen.findByRole("table", { name: "Plans" });
    expect(await within(table).findByText("Dispatch a fix pack")).toBeInTheDocument();
    expect(within(table).getAllByText("vuln-remediation").length).toBeGreaterThan(0);
    expect(within(table).queryByText("Fix packs")).not.toBeInTheDocument();
  });

  it("restores a plan deep link and mounts the dedicated plan record", async () => {
    const fetchStub = installApi();
    setHash("#/plans/partial-plan");
    render(<App />);

    expect(await screen.findByText("partial-plan rationale")).toBeInTheDocument();
    expect(screen.getByRole("tablist", { name: "Plan record sections" })).toBeInTheDocument();
    expect(screen.getByRole("complementary", { name: "Decision" })).toBeInTheDocument();
    expect(fetchStub).toHaveBeenCalledWith(
      "/api/plans/partial-plan",
      expect.objectContaining({ method: "GET" }),
    );
    expect(window.location.hash).toBe("#/plans/partial-plan");
  });

  it("navigates from a write-scenario form to the new plan record after creation", async () => {
    const fetchStub = installApi();
    setHash("#/scenarios/remediate");
    render(<App />);

    fireEvent.click(await screen.findByRole("button", { name: /CVE-2026-0001/ }));
    await screen.findByRole("option", { name: /2026\.10 B security update/ });
    fireEvent.change(screen.getByLabelText("Days before a forced restart"), { target: { value: "1" } });
    fireEvent.click(screen.getByRole("button", { name: "Assess & plan" }));

    expect(await screen.findByText("created-plan rationale")).toBeInTheDocument();
    expect(window.location.hash).toBe("#/plans/created-plan");
    expect(fetchStub).toHaveBeenCalledWith(
      "/api/plans",
      expect.objectContaining({ method: "POST" }),
    );
    // The expedite targets the release the server offers for the CVE, with the operator's deadline.
    const post = fetchStub.mock.calls.find(([url, init]) => url === "/api/plans" && init?.method === "POST");
    expect(JSON.parse(typeof post?.[1]?.body === "string" ? post[1].body : "{}")).toMatchObject({ cve_id: "CVE-2026-0001", release: "2026-10-14T00:00:00Z", days_until_forced_reboot: 1 });
    expect(screen.getByRole("tablist", { name: "Plan record sections" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
  });

  it("updates a deep-linked older plan immediately and refreshes every current plan detail", async () => {
    let rejected = false;
    const originalPlan = artifact("partial-plan");
    const rejectedPlan = {
      ...originalPlan,
      status: "rejected" as const,
      rationale: "partial-plan rejected rationale",
    };
    const fetchStub = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? new URL(input.url) : new URL(input.toString(), window.location.href);
      const path = url.pathname;
      let body: unknown;

      if (path === "/api/me") body = { id: "test-person", email: "admin@contoso.example", name: "Ada Admin", role: "admin" };
    else if (path === "/api/status") {
        body = {
          status: "ok",
          judgment_backends: { rules: true, typesafe: true, ollama: false, anthropic: false },
        };
      } else if (path === "/api/plans" && init?.method === "GET") {
        body = planSummaries.map((plan) =>
          rejected && plan.plan_id === "partial-plan" ? { ...plan, status: "rejected" } : plan,
        );
      } else if (path === "/api/plans/partial-plan/reject" && init?.method === "POST") {
        rejected = true;
        body = rejectedPlan;
      } else if (path === "/api/diagnose/latest") body = null;
      else if (path === "/api/remediation-dispatch/options") {
        body = { devices: [], fix_packs: [], grants };
      } else if (path.startsWith("/api/plans/")) {
        const planId = decodeURIComponent(path.slice("/api/plans/".length));
        body = rejected && planId === "partial-plan" ? rejectedPlan : artifact(planId);
      } else body = [];

      return Promise.resolve(
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    });
    vi.stubGlobal("fetch", fetchStub);
    setHash("#/plans/partial-plan");
    render(<App />);

    expect(await screen.findByText("partial-plan rationale")).toBeInTheDocument();
    const detailCallsBeforeReject = fetchStub.mock.calls.filter(([input]) =>
      inputUrl(input).endsWith("/api/plans/partial-plan"),
    ).length;

    fireEvent.click(screen.getByRole("button", { name: "Reject…" }));
    fireEvent.change(screen.getByLabelText("Rejection reason"), {
      target: { value: "operator rejected it" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Record rejection" }));

    expect(await screen.findByText("partial-plan rejected rationale")).toBeInTheDocument();
    await waitFor(() => {
      const sidebar = screen.getByRole("navigation", { name: "Portal" });
      expect(within(within(sidebar).getByRole("link", { name: /^Awaiting approval/ })).getByText("1")).toBeInTheDocument();
      expect(fetchStub.mock.calls.filter(([input]) =>
        inputUrl(input).endsWith("/api/plans/partial-plan"),
      ).length).toBeGreaterThan(detailCallsBeforeReject);
    });
  });

  it("derives needs-you counts and rows from plan details and expiring grants", async () => {
    installApi();
    render(<App />);

    const sidebar = screen.getByRole("navigation", { name: "Portal" });
    const approvalLink = within(sidebar).getByRole("link", { name: /^Awaiting approval/ });
    expect(await within(approvalLink).findByText("2")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /CVE-2026-0001.*dry-plan/i })).toHaveAttribute(
      "href",
      "#/plans/dry-plan",
    );
    expect(screen.getByRole("link", { name: /slow device.*partial-plan/i })).toHaveAttribute(
      "href",
      "#/plans/partial-plan",
    );
    expect(screen.queryByText(/approved-plan rationale/i)).not.toBeInTheDocument();

    navigateHash("#/needs-you/verification-failed");
    expect(await screen.findByRole("heading", { name: "Verification failed" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /deployment regression.*failed-plan/i })).toHaveAttribute(
      "href",
      "#/plans/failed-plan",
    );
    expect(within(within(sidebar).getByRole("link", { name: /^Verification failed/ })).getByText("1")).toBeInTheDocument();

    navigateHash("#/needs-you/grants-expiring");
    expect(await screen.findByRole("heading", { name: "Grants expiring" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /fix-pack:browser-repair/i })).toHaveAttribute("href", "#/grants");
    expect(screen.queryByText("fix-pack:vpn-repair")).not.toBeInTheDocument();
    expect(screen.queryByText("fix-pack:no-expiry")).not.toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Grants expiring/ })).getByText("1")).toBeInTheDocument();
  });

  it("shows partial approval data as incomplete when a plan detail request fails", async () => {
    installApi(new Set(["/api/plans/partial-plan"]));
    render(<App />);

    const sidebar = screen.getByRole("navigation", { name: "Portal" });
    expect(within(within(sidebar).getByRole("link", { name: /^Awaiting approval/ })).getByText("…")).toBeInTheDocument();
    expect(screen.getByText("Loading approval data…")).toBeInTheDocument();

    expect(await screen.findByRole("alert", { name: /approval details unavailable/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /CVE-2026-0001.*dry-plan/i })).toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Awaiting approval/ })).getByText("1+")).toBeInTheDocument();
    expect(screen.queryByText("Nothing needs attention here.")).not.toBeInTheDocument();
  });

  it("lists expired grants on the Standing grants page, marked expired", async () => {
    installApi();
    setHash("#/grants");
    render(<App />);

    const expired = await screen.findByText("fix-pack:old-repair");
    const row = expired.closest(".plan-row");
    if (!(row instanceof HTMLElement)) throw new Error("expired grant row is missing");
    expect(within(row).getByText("expired")).toBeInTheDocument();
    expect(within(row).getByText(/^expired /)).toHaveAttribute("datetime", "2026-08-30T12:00:00Z");
    const current = screen.getByText("fix-pack:vpn-repair").closest(".plan-row");
    if (!(current instanceof HTMLElement)) throw new Error("active grant row is missing");
    expect(within(current).queryByText("expired")).not.toBeInTheDocument();
    expect(within(current).getByText(/^expires /)).toBeInTheDocument();
  });

  it("says the grants record is unavailable instead of showing none", async () => {
    installApi(new Set(["/api/grants"]));
    setHash("#/grants");
    render(<App />);

    expect(await screen.findByRole("alert", { name: "Standing grants unavailable" })).toBeInTheDocument();
    expect(screen.queryByText("No standing grants recorded.")).not.toBeInTheDocument();
  });

  it("shows a distinct error instead of zero when the grants record fails", async () => {
    installApi(new Set(["/api/grants"]));
    setHash("#/needs-you/grants-expiring");
    render(<App />);

    const sidebar = screen.getByRole("navigation", { name: "Portal" });
    expect(within(within(sidebar).getByRole("link", { name: /^Grants expiring/ })).getByText("…")).toBeInTheDocument();
    expect(screen.getByText("Loading standing grant data…")).toBeInTheDocument();

    expect(await screen.findByRole("alert", { name: /standing grant data unavailable/i })).toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Grants expiring/ })).getByText("!")).toBeInTheDocument();
    expect(screen.queryByText("No standing grants expire within seven days.")).not.toBeInTheDocument();
  });

  it("does not show zero plan-derived counts when the plan list fails", async () => {
    installApi(new Set(["/api/plans"]));
    render(<App />);

    const sidebar = screen.getByRole("navigation", { name: "Portal" });
    expect(within(within(sidebar).getByRole("link", { name: /^Awaiting approval/ })).getByText("…")).toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Verification failed/ })).getByText("…")).toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Plans/ })).getByText("…")).toBeInTheDocument();

    expect(await screen.findByRole("alert", { name: /plan list unavailable/i })).toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Awaiting approval/ })).getByText("!")).toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Verification failed/ })).getByText("!")).toBeInTheDocument();
    expect(within(within(sidebar).getByRole("link", { name: /^Plans/ })).getByText("!")).toBeInTheDocument();
    expect(await within(within(sidebar).getByRole("link", { name: /^Grants expiring/ })).findByText("1")).toBeInTheDocument();
    expect(screen.queryByText("Nothing needs attention here.")).not.toBeInTheDocument();
  });

  it("boots without reading the tenant's users or devices, and shows a failed search or CVE list in its view", async () => {
    const fetchStub = installApi(new Set(["/api/scenarios/users", "/api/scenarios/cves/jobs"]));
    setHash("#/scenarios/diagnose");
    render(<App />);

    fireEvent.change(await screen.findByLabelText(/Find a user, or type a UPN/), { target: { value: "us" } });
    expect(await screen.findByText("The user search didn't answer.")).toBeInTheDocument();
    expect(screen.getByText(/\/api\/scenarios\/users failed/)).toBeInTheDocument();
    const asked = fetchStub.mock.calls.map(([input]) => new URL(inputUrl(input), window.location.href).pathname);
    expect(asked.filter((path) => path === "/api/scenarios/users")).toHaveLength(1);
    expect(asked).not.toContain("/api/remediation-dispatch/options");
    expect(await screen.findByTitle("admin@contoso.example")).toHaveTextContent("A");
    expect(await within(screen.getByRole("navigation", { name: "Portal" })).findByText("contoso.example")).toBeInTheDocument();
    expect(screen.queryByText("Portal API unavailable.")).not.toBeInTheDocument();

    navigateHash("#/scenarios/remediate");
    expect(await screen.findByText(/\/api\/scenarios\/cves\/jobs failed You can still type a CVE ID\./)).toBeInTheDocument();
  });

  it.each(["/api/status", "/api/me"])("shows a boot error when %s fails, while the views still load", async (path) => {
    installApi(new Set([path]));
    render(<App />);

    expect(await screen.findByText("Portal API unavailable.")).toBeInTheDocument();
    expect(screen.getByText(`${path} failed`)).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /CVE-2026-0001.*dry-plan/i })).toBeInTheDocument();
  });
});
