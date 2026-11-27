import { render, testIdentity } from "../testIdentity";
import { render as renderAs, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { PlanArtifact, PlanStatus, PlanStep, VerbResult } from "../types";
import { IdentityContext, TENANT_WIDE_GAP } from "../identity";
import { portalApi } from "../api";
import { PlanRecordPage, PlanRecordView } from "./PlanRecordView";
import { testPlan } from "./PlanRecordView.testdata";

const noOp = () => undefined;
const refresh = vi.fn(() => Promise.resolve());
const plansChanged = vi.fn(() => Promise.resolve());

function renderRecord(plan: PlanArtifact, onPlanChange = vi.fn()) {
  return render(
    <PlanRecordView
      plan={plan}
      onPlanChange={onPlanChange}
      onPlansChanged={plansChanged}
      onRefresh={refresh}
    />,
  );
}

function firstStep(plan: PlanArtifact): PlanStep {
  const step = plan.steps[0];
  if (!step) throw new Error("test plan requires a plan step");
  return step;
}

function dryRunFor(step: PlanStep): VerbResult {
  if (!step.dry_run) throw new Error("test plan requires a dry-run result");
  return step.dry_run;
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    statusText: status === 404 ? "Not Found" : status === 409 ? "Conflict" : "OK",
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  window.history.replaceState(null, "", "#/plans/plan-dry_run");
  plansChanged.mockClear();
  refresh.mockClear();
});

afterEach(() => {
  vi.restoreAllMocks();
  delete document.documentElement.dataset.theme;
});

describe("PlanRecordView status and structure", () => {
  const cases: [PlanStatus, string, string | null][] = [
    ["proposed", "Proposed", null],
    ["dry_run", "Awaiting approval", "Approve and record consent · 1 write"],
    ["approved", "Approved, not executed", "Execute 1 approved write"],
    ["executed", "Executed, verify pending", "Verify against tenant"],
    ["verified", "Verified", null],
    ["failed", "Verification failed", null],
    ["rejected", "Rejected", null],
  ];

  it.each(cases)("renders %s with the allowed primary action", (status, badge, primary) => {
    renderRecord(testPlan(status));
    expect(screen.getAllByText(badge).length).toBeGreaterThan(0);
    if (primary) expect(screen.getByRole("button", { name: primary })).toBeEnabled();
    else {
      expect(screen.queryByRole("button", { name: /Approve and record|Execute .* approved|Verify against/ })).not.toBeInTheDocument();
    }
    const reject = screen.queryByRole("button", { name: "Reject…" });
    expect(Boolean(reject)).toBe(["proposed", "dry_run", "approved"].includes(status));
  });

  it("renders the approved Option A hierarchy and truthfully exposes artifact metadata", () => {
    renderRecord(testPlan());
    expect(screen.getByRole("heading", { name: /Expedite .*CVE-2026-0001/ })).toBeInTheDocument();
    expect(screen.getByText("⬢ agent")).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveTextContent("confident");
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveTextContent("version not recorded");
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveTextContent("Not recorded on artifact");
    expect(screen.getByRole("list", { name: "Plan lifecycle" })).toBeInTheDocument();
    expect(screen.getByRole("tablist", { name: "Plan record sections" })).toBeInTheDocument();
    expect(screen.getByRole("complementary", { name: "Decision" })).toBeInTheDocument();
    expect(screen.getByText("Create the target device group")).toBeInTheDocument();
    expect(screen.queryByText("No compensating action recorded")).not.toBeInTheDocument();
    expect(screen.getByText("POST")).toBeInTheDocument();
    expect(screen.getByText("DELETE")).toBeInTheDocument();
    expect(screen.getAllByText("Users are warned", { exact: false }).length).toBeGreaterThan(0);
  });

  it("judges confidence against the threshold the plan records, not a fixed one", () => {
    renderRecord(testPlan("dry_run", { confidence: 0.8, confidence_threshold: 0.85 }));
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveTextContent("not sure");
    expect(screen.getByTitle("0.80 against 0.85")).toBeInTheDocument();
  });

  it("names a confidence with no recorded threshold instead of guessing one", () => {
    renderRecord(testPlan("dry_run", { confidence: 0.99, confidence_threshold: null }));
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveTextContent("no recorded threshold");
  });

  it("shows only Microsoft's documented reboot behavior, never deferrals or deadlines no call carries", () => {
    const base = testPlan("dry_run");
    const step = firstStep(base);
    renderRecord({
      ...base,
      steps: [{
        ...step,
        verb: "reboot_device",
        params: {
          device_id: "device-1",
          end_user_impact: { notice: "Intune restarts the device, usually within 5 minutes.", source: "https://learn.microsoft.com/intune/device-management/actions/restart", defer_budget: 2, deadline: "Within 24 hours" },
        },
      }],
    });
    expect(screen.getAllByText(/Intune restarts the device, usually within 5 minutes\./).length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "Microsoft's description" })).toHaveAttribute("href", "https://learn.microsoft.com/intune/device-management/actions/restart");
    expect(screen.queryByText(/Deferrals|Deadline|Within 24 hours/)).not.toBeInTheDocument();
  });

  it("shows as live only what the dry run read, never an assumed state", () => {
    const base = testPlan("dry_run");
    const step = firstStep(base);
    const dryRun = dryRunFor(step);
    renderRecord({
      ...base,
      steps: [{
        ...step,
        verb: "sync_device",
        dry_run: {
          ...dryRun,
          receipts: [{ claim: "Managed device device-1 compliance state was read before sync_device", call: { method: "GET", url: "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/device-1" }, evidence: {}, source: "https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get" }],
        },
      }, { ...step, verb: "create_entra_group", dry_run: { ...dryRun, receipts: [] } }],
    });
    expect(screen.getByText("Managed device device-1 compliance state was read before sync_device")).toBeInTheDocument();
    expect(screen.getByText("Nothing was read for this step; its live state isn't on this artifact.")).toBeInTheDocument();
    expect(screen.queryByText(/has not received this requested sync|may not exist yet/)).not.toBeInTheDocument();
  });

  it("names the scenario as the catalog does, or by its id", () => {
    const { container, rerender } = renderRecord(testPlan());
    expect(container.querySelector(".record-eyebrow")).toHaveTextContent(/^vuln-remediation ·/);
    rerender(<PlanRecordView plan={testPlan()} onPlanChange={noOp} onPlansChanged={plansChanged} onRefresh={refresh} scenarioNames={{ "vuln-remediation": "Patch a vulnerability" }} />);
    expect(container.querySelector(".record-eyebrow")).toHaveTextContent(/^Patch a vulnerability ·/);
  });

  it("uses a safe raw-id fallback for an unknown verb and explicit empty states", () => {
    const baseStep = firstStep(testPlan());
    const plan = testPlan("dry_run", {
      gate_results: null,
      receipts: [],
      verification: [],
      steps: [{
        ...baseStep,
        verb: "future_typed_verb",
        dry_run: { ...dryRunFor(baseStep), verb: "future_typed_verb", planned_writes: [] },
      }],
    });
    renderRecord(plan);
    expect(screen.getAllByText("future_typed_verb").length).toBeGreaterThan(0);
    expect(screen.getByText("No planned writes recorded for this step.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /Gates/ }));
    expect(screen.getByText("Not evaluated (rules judgment).")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /Receipts/ }));
    expect(screen.getByText("No receipts recorded on this artifact.")).toBeInTheDocument();
  });

  it("groups hard and judgment gate outcomes and marks human history in text", () => {
    renderRecord(testPlan("approved"));
    fireEvent.click(screen.getByRole("tab", { name: /Gates/ }));
    expect(screen.getByRole("heading", { name: "Hard gates" })).toBeInTheDocument();
    expect(screen.getByText("Public exploit present → require named approval")).toBeInTheDocument();
    expect(screen.getAllByText("Fired").length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "Judgment gates" })).toBeInTheDocument();
    expect(screen.getByText(/Question text is not stored/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /History/ }));
    expect(screen.getByText("Human")).toBeInTheDocument();
    expect(screen.getAllByText("Agent / policy").length).toBeGreaterThan(0);
  });

  it("renders receipt source, request, payload, and truthful observed-at fallback", () => {
    renderRecord(testPlan("executed"));
    fireEvent.click(screen.getByRole("tab", { name: /Receipts/ }));
    expect(screen.getAllByText(/api\.security\.microsoft\.com/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/GET/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Observed at ·", { exact: false }).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Not recorded on artifact").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Evidence").length).toBeGreaterThan(0);
  });

  it("uses execution receipts as the source of truth for undo after writes land", () => {
    const base = testPlan("executed");
    const step = firstStep(base);
    const dryRun = dryRunFor(step);
    const execution = step.execution;
    if (!execution) throw new Error("test plan requires an execution result");
    const plan = {
      ...base,
      steps: [{
        ...step,
        dry_run: { ...dryRun, compensating_action: null },
        execution: {
          ...execution,
          compensating_action: {
            description: "Delete the group created by execution",
            requests: [{ method: "DELETE", url: "https://graph.microsoft.com/v1.0/groups/group-1", payload: null }],
          },
        },
      }],
    };

    renderRecord(plan);
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveTextContent("all reversible");
    expect(screen.getAllByText("Delete the group created by execution").length).toBeGreaterThan(0);
    expect(screen.queryByText("No compensating action recorded")).not.toBeInTheDocument();
    expect(screen.queryByText("rendered by dry run · nothing sent")).not.toBeInTheDocument();
    expect(screen.getAllByText("rendered by dry run · execution result recorded below").length).toBeGreaterThan(0);
  });

  it("does not invent notice or deferral guarantees when only a reboot deadline is recorded", () => {
    const base = testPlan("dry_run");
    const step = firstStep(base);
    renderRecord({
      ...base,
      steps: [{
        ...step,
        verb: "create_expedited_deployment",
        params: { days_until_forced_reboot: 3 },
      }],
    });
    expect(screen.getByText(/Forced reboot deadline: 3 days/)).toBeInTheDocument();
    expect(screen.getByText(/Notice and deferral details are not recorded/)).toBeInTheDocument();
    expect(screen.queryByText(/may defer after notice/)).not.toBeInTheDocument();
  });

  it("names the release as Intune's catalog does and shows a planned id as written", () => {
    const base = testPlan("dry_run");
    const step = firstStep(base);
    const write = step.dry_run?.planned_writes[0];
    if (!step.dry_run || !write) throw new Error("test plan requires a planned write");
    renderRecord({
      ...base,
      steps: [{
        ...step,
        verb: "create_expedited_deployment",
        params: {
          quality_update_release: "2026-10-13T00:00:00Z",
          release_name: "2026.10 B SecurityUpdate for Windows 10 and later",
        },
        dry_run: {
          ...step.dry_run,
          planned_writes: [{
            ...write,
            url: "https://graph.microsoft.com/beta/deviceManagement/windowsQualityUpdateProfiles/%3Cprofile_id%20%28created%20earlier%20in%20this%20plan%29%3E/assign",
          }],
        },
      }],
    });
    expect(screen.getByRole("heading", { name: /^Expedite 2026\.10 B SecurityUpdate for Windows 10 and later to / })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Essentials" })).toHaveTextContent(
      "2026.10 B SecurityUpdate for Windows 10 and later (2026-10-13T00:00:00Z)",
    );
    expect(screen.getByText(
      "/beta/deviceManagement/windowsQualityUpdateProfiles/<profile_id (created earlier in this plan)>/assign",
    )).toBeInTheDocument();
  });

  it("supports arrow-key tab navigation and visible focus targets", () => {
    renderRecord(testPlan());
    const planTab = screen.getByRole("tab", { name: /Plan/ });
    planTab.focus();
    fireEvent.keyDown(planTab, { key: "ArrowRight" });
    const gatesTab = screen.getByRole("tab", { name: /Gates/ });
    expect(gatesTab).toHaveFocus();
    expect(gatesTab).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(gatesTab, { key: "End" });
    expect(screen.getByRole("tab", { name: /History/ })).toHaveFocus();
  });

  it("renders under both explicit themes without changing text-bearing states", () => {
    const { rerender } = renderRecord(testPlan("verified"));
    document.documentElement.dataset.theme = "dark";
    rerender(<PlanRecordView plan={testPlan("verified")} onPlanChange={noOp} onPlansChanged={plansChanged} onRefresh={refresh} />);
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    expect(screen.getAllByText("Verified").length).toBeGreaterThan(0);
    document.documentElement.dataset.theme = "light";
    expect(screen.getByRole("list", { name: "Plan lifecycle" })).toBeInTheDocument();
  });
});

describe("PlanRecordView guarded actions", () => {
  it("validates rejection inline, focuses the field, and never invokes prompt/confirm/alert", async () => {
    const promptSpy = vi.spyOn(window, "prompt");
    const confirmSpy = vi.spyOn(window, "confirm");
    const alertSpy = vi.spyOn(window, "alert");
    const rejected = testPlan("rejected");
    const fetchStub = vi.fn().mockResolvedValue(jsonResponse(rejected));
    vi.stubGlobal("fetch", fetchStub);
    const onPlanChange = vi.fn();
    renderRecord(testPlan(), onPlanChange);

    fireEvent.click(screen.getByRole("button", { name: "Reject…" }));
    expect(screen.getByLabelText("Rejection reason")).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "Record rejection" }));
    expect(screen.getByText("A reason is required to reject this plan.")).toBeInTheDocument();
    expect(fetchStub).not.toHaveBeenCalled();
    fireEvent.change(screen.getByPlaceholderText("Why this plan should not run"), { target: { value: "Change freeze" } });
    fireEvent.click(screen.getByRole("button", { name: "Record rejection" }));
    await waitFor(() => expect(onPlanChange).toHaveBeenCalledWith(rejected));
    expect(screen.getByText("Record updated.")).toBeInTheDocument();
    expect(fetchStub).toHaveBeenCalledWith("/api/plans/plan-dry_run/reject", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ reason: "Change freeze" }),
    }));
    expect(promptSpy).not.toHaveBeenCalled();
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("shows disruptive-step approval separately and blocks execute until it lands", async () => {
    const baseStep = firstStep(testPlan("approved"));
    const plan = testPlan("approved", {
      steps: [{ ...baseStep, approval_required: true, approved_by: null }],
    });
    const updated = { ...plan, steps: [{ ...baseStep, approved_by: "alex" }] };
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(updated)));
    const onPlanChange = vi.fn();
    renderRecord(plan, onPlanChange);
    expect(screen.getByRole("button", { name: "Execute 1 approved write" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /Approve disruptive step/ }));
    await waitFor(() => expect(onPlanChange).toHaveBeenCalledWith(updated));
    expect(fetch).toHaveBeenCalledWith("/api/plans/plan-approved/steps/0/approve", expect.objectContaining({ method: "POST" }));
  });

  it("offers a grant only on the server's word and leaves every term to the grantor", async () => {
    const tags = vi.spyOn(portalApi, "roleScopeTags").mockResolvedValue([
      { id: "0", display_name: "Default", description: null, is_built_in: true },
      { id: "4", display_name: "Field devices", description: null, is_built_in: false },
    ]);
    const approved = testPlan("approved", { scenario_id: "remediation-dispatch", grantable: true });
    const fetchStub = vi.fn().mockResolvedValue(jsonResponse(approved));
    vi.stubGlobal("fetch", fetchStub);
    renderRecord(testPlan("dry_run", { scenario_id: "remediation-dispatch", decision: "disk-cleanup", requires_approve_each: false, grantable: true }));
    fireEvent.click(screen.getByRole("radio", { name: /Approve class/ }));
    expect(screen.getByText("Bounded standing grant")).toBeInTheDocument();
    expect(await screen.findByRole("option", { name: "Field devices" })).toBeInTheDocument();
    expect(tags).toHaveBeenCalledTimes(1);
    // Nothing is chosen for the grantor: no scope tag, caps, window or expiry.
    expect(screen.getByLabelText("Role scope tag", { exact: false })).toHaveValue("");
    expect(screen.getByLabelText("Max targets / run")).toHaveValue(null);
    expect(screen.getByLabelText("Max targets / tenant day")).toHaveValue(null);
    expect(screen.getByRole("radio", { name: "Any time" })).not.toBeChecked();
    expect(screen.getByRole("radio", { name: "Only between" })).not.toBeChecked();
    expect(screen.getByLabelText("Expires")).toHaveValue("");
    const approve = screen.getByRole("button", { name: /Approve and record consent/ });
    expect(approve).toBeDisabled();
    expect(screen.getByText("Choose the role scope tag the grant is limited to.")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Role scope tag", { exact: false }), { target: { value: "4" } });
    fireEvent.change(screen.getByLabelText("Max targets / run"), { target: { value: "2" } });
    fireEvent.change(screen.getByLabelText("Max targets / tenant day"), { target: { value: "6" } });
    fireEvent.click(screen.getByRole("radio", { name: "Only between" }));
    fireEvent.change(screen.getByLabelText("Window start"), { target: { value: "20:00" } });
    fireEvent.change(screen.getByLabelText("Window end"), { target: { value: "06:00" } });
    fireEvent.change(screen.getByLabelText("Expires"), { target: { value: "2026-11-02T18:30" } });
    expect(approve).toBeEnabled();
    fireEvent.click(approve);
    await waitFor(() => expect(fetchStub).toHaveBeenCalled());
    const body = JSON.parse((fetchStub.mock.calls[0] as [string, RequestInit & { body: string }])[1].body) as Record<string, unknown>;
    expect(body).toEqual({
      autonomy: "approve_class",
      granted_scope: { scope_tag: "4", max_targets_per_run: 2, max_targets_per_day: 6, change_window: "20:00-06:00" },
      expires_at: new Date("2026-11-02T18:30").toISOString(),
    });
  });

  it("makes acting any time an explicit choice and the cancel window the grantor's", async () => {
    vi.spyOn(portalApi, "roleScopeTags").mockResolvedValue([{ id: "0", display_name: "Default", description: null, is_built_in: true }]);
    const fetchStub = vi.fn().mockResolvedValue(jsonResponse(testPlan("approved")));
    vi.stubGlobal("fetch", fetchStub);
    renderRecord(testPlan("dry_run", { scenario_id: "remediation-dispatch", requires_approve_each: false, grantable: true }));
    fireEvent.click(screen.getByRole("radio", { name: /Notify window/ }));
    await screen.findByRole("option", { name: /Default/ });
    fireEvent.change(screen.getByLabelText("Role scope tag", { exact: false }), { target: { value: "0" } });
    fireEvent.change(screen.getByLabelText("Max targets / run"), { target: { value: "1" } });
    fireEvent.change(screen.getByLabelText("Max targets / tenant day"), { target: { value: "1" } });
    fireEvent.click(screen.getByRole("radio", { name: "Any time" }));
    fireEvent.change(screen.getByLabelText("Expires"), { target: { value: "2026-11-02T18:30" } });
    expect(screen.getByLabelText("Cancel window minutes")).toHaveValue(null);
    expect(screen.getByText("Enter the cancel window in minutes.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Cancel window minutes"), { target: { value: "45" } });
    fireEvent.click(screen.getByRole("button", { name: /Approve and record consent/ }));
    await waitFor(() => expect(fetchStub).toHaveBeenCalled());
    const body = JSON.parse((fetchStub.mock.calls[0] as [string, RequestInit & { body: string }])[1].body) as { granted_scope: { change_window: unknown }; notify_window_minutes: unknown };
    expect(body.granted_scope.change_window).toBeNull();
    expect(body.notify_window_minutes).toBe(45);
  });

  it("says which permission an admin must consent when the scope tags can't be read", async () => {
    const refusal = "Microsoft Graph refused to list the tenant's role scope tags (403). msx's app registration needs the delegated Microsoft Graph permission DeviceManagementRBAC.Read.All, and a tenant admin must grant consent for it.";
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ detail: refusal }, 403)));
    renderRecord(testPlan("dry_run", { scenario_id: "remediation-dispatch", requires_approve_each: false, grantable: true }));
    fireEvent.click(screen.getByRole("radio", { name: /Approve class/ }));
    expect(await screen.findByText(`The tenant's role scope tags couldn't be read: ${refusal}`)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Approve and record consent/ })).toBeDisabled();
  });

  it("offers no standing grant on a vulnerability plan", () => {
    renderRecord(testPlan("dry_run"));
    expect(screen.getByRole("radio", { name: /Approve each/ })).toBeChecked();
    expect(screen.getByText("Required by this scenario's policy.")).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: /Approve class/ })).toBeDisabled();
    expect(screen.getByRole("radio", { name: /Notify window/ })).toBeDisabled();
    expect(screen.queryByText("Bounded standing grant")).not.toBeInTheDocument();
  });

  it("offers no standing grant before the person signs in to Microsoft where msx can reach a tenant", () => {
    renderAs(
      <IdentityContext.Provider value={{ ...testIdentity, role: "approver", live_capable: true, mode: "signed_out" }}>
        <PlanRecordView plan={testPlan("dry_run", { scenario_id: "remediation-dispatch", decision: "disk-cleanup", requires_approve_each: false, grantable: true })} onPlanChange={vi.fn()} onPlansChanged={plansChanged} onRefresh={refresh} />
      </IdentityContext.Provider>,
    );
    expect(screen.getByRole("radio", { name: /Approve each/ })).toBeEnabled();
    expect(screen.getByRole("radio", { name: /Approve class/ })).toBeDisabled();
    expect(screen.getByRole("radio", { name: /Notify window/ })).toBeDisabled();
    expect(screen.getAllByText(TENANT_WIDE_GAP)).toHaveLength(2);
  });

  it.each([
    ["a signed-out person on a tenant plan", { mode: "signed_out" as const }, "tenant-1"],
    ["a live person on a plan built without a tenant", { mode: "live" as const, microsoft: { upn: "admin@contoso.example", display_name: "Admin", tenant_id: "tenant-1", connected_at: "2026-10-08T00:00:00Z", roles: ["MSX.Admin"] } }, null],
  ])("never offers %s a decision the server refuses", (_who, session, tenant) => {
    renderAs(
      <IdentityContext.Provider value={{ ...testIdentity, role: "approver", live_capable: true, ...session }}>
        <PlanRecordView plan={testPlan("dry_run", { tenant_id: tenant })} onPlanChange={vi.fn()} onPlansChanged={plansChanged} onRefresh={refresh} />
      </IdentityContext.Provider>,
    );
    expect(screen.getByText("Another tenant's plan.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approve and record/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reject…" })).not.toBeInTheDocument();
  });

  it("shows the Microsoft account behind each live approval and the execution", () => {
    const account = (upn: string) => ({ connection_id: upn, tenant_id: "tenant-1", oid: upn, upn });
    const plan = testPlan("executed", { approved_as: account("admin@contoso.example"), executed_as: account("admin@contoso.example") });
    const step = firstStep(plan);
    step.approval_required = true;
    step.approved_by = "user.two@contoso.example";
    step.approved_as = account("user.two@contoso.example");
    renderRecord(plan);
    expect(screen.getByText(/as admin@contoso\.example/)).toBeInTheDocument();
    expect(screen.getByText("admin@contoso.example · tenant tenant-1")).toBeInTheDocument();
    expect(screen.getByText("Approved separately by user.two@contoso.example as user.two@contoso.example")).toBeInTheDocument();
  });

  it("disables grant rungs whenever the server says no grant may approve the plan", () => {
    // A remediation-dispatch plan is no exception: the plan's own grantable decides.
    renderRecord(testPlan("dry_run", { scenario_id: "remediation-dispatch", requires_approve_each: false, grantable: false }));
    expect(screen.getByRole("radio", { name: /Approve class/ })).toBeDisabled();
    expect(screen.getAllByText("Unavailable: msx requires a named approval for each plan like this one.")).toHaveLength(2);
    expect(screen.getByRole("radio", { name: /Notify window/ })).toBeDisabled();
  });

  it("refuses to approve through an expired approval link and points to a fresh decision", () => {
    const fetchStub = vi.fn();
    vi.stubGlobal("fetch", fetchStub);
    render(<PlanRecordView plan={testPlan()} onPlanChange={vi.fn()} onPlansChanged={plansChanged} onRefresh={refresh} approvalLinkExpiresAt="2020-01-01T00:00:00Z" />);
    expect(screen.getByText("This approval link expired.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the plan" })).toHaveAttribute("href", "#/plans/plan-dry_run");
    expect(screen.getByRole("button", { name: /Approve and record consent/ })).toBeDisabled();
    expect(fetchStub).not.toHaveBeenCalled();
  });

  it("sends the approval link's expiry so the server can refuse a lapsed one", async () => {
    const fetchStub = vi.fn().mockResolvedValue(jsonResponse(testPlan("approved")));
    vi.stubGlobal("fetch", fetchStub);
    render(<PlanRecordView plan={testPlan()} onPlanChange={vi.fn()} onPlansChanged={plansChanged} onRefresh={refresh} approvalLinkExpiresAt="2999-01-01T00:00:00Z" />);
    fireEvent.click(screen.getByRole("button", { name: /Approve and record consent/ }));
    await waitFor(() => expect(fetchStub).toHaveBeenCalled());
    expect(fetchStub).toHaveBeenCalledWith("/api/plans/plan-dry_run/approve", expect.objectContaining({
      body: JSON.stringify({ autonomy: "approve_each", approval_link_expires_at: "2999-01-01T00:00:00Z" }),
    }));
  });

  it("keeps a plan whose evidence isn't in yet verifiable and says what it waits for", () => {
    renderRecord(testPlan("executed", {
      verification: [
        { description: "Compliance re-read: compliant", passed: true, pending: false, receipts: [] },
        { description: "Not verified yet: user1 hasn't signed in since the rescue ran", passed: false, pending: true, receipts: [] },
      ],
    }));
    expect(screen.getByText("Not verified yet.")).toBeInTheDocument();
    expect(screen.getByText("Waiting")).toBeInTheDocument();
    expect(screen.queryByText("Fail")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Verify against tenant" })).toBeEnabled();
  });

  it("renders a 409 with the server's sentence and a refresh action", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ detail: "artifact revision changed" }, 409)));
    renderRecord(testPlan());
    fireEvent.click(screen.getByRole("button", { name: "Approve and record consent · 1 write" }));
    expect(await screen.findByText("This action was refused.")).toBeInTheDocument();
    expect(screen.getByText(/artifact revision changed.*Refresh the record/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh record" })).toBeInTheDocument();
  });

  it("shows the server's refusal when the person isn't signed in to Microsoft", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ detail: "Sign in to Microsoft to act in the tenant." }, 409)));
    renderRecord(testPlan("approved"));
    fireEvent.click(screen.getByRole("button", { name: /Execute 1 approved write/ }));
    expect(await screen.findByText(/Sign in to Microsoft to act in the tenant\./)).toBeInTheDocument();
  });

  it("offers no out-of-band change to an executed plan, only verification", () => {
    renderRecord(testPlan("executed"));
    expect(screen.getByRole("button", { name: "Verify against tenant" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /drift/i })).not.toBeInTheDocument();
  });
});

describe("PlanRecordView commands and read states", () => {
  it("copies the deep link and exports the artifact JSON", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
    const createObjectURL = vi.fn(() => "blob:record");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectURL });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(noOp);
    renderRecord(testPlan());

    fireEvent.click(screen.getByRole("button", { name: "Copy link" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(window.location.href));
    expect(await screen.findByText("Link copied.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Export record" }));
    expect(createObjectURL).toHaveBeenCalledWith(expect.any(Blob));
    expect(click).toHaveBeenCalled();
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:record");
    expect(screen.getByText("Record exported.")).toBeInTheDocument();
  });

  it("shows loading then a deterministic not-found state", async () => {
    let resolveRequest!: (value: Response) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>((resolve) => { resolveRequest = resolve; })));
    render(<PlanRecordPage planId="missing-plan" initialPlan={null} onPlanChange={noOp} onPlansChanged={plansChanged} />);
    expect(screen.getByText("Loading plan record…")).toBeInTheDocument();
    resolveRequest(jsonResponse({ detail: "no plan missing-plan" }, 404));
    expect(await screen.findByText("Plan not found")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open plans" })).toHaveAttribute("href", "#/plans");
  });

  it("shows retry for an API error without mislabeling it as empty", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ detail: "store unavailable" }, 500)));
    render(<PlanRecordPage planId="plan-error" initialPlan={null} onPlanChange={noOp} onPlansChanged={plansChanged} />);
    expect(await screen.findByText("Plan record unavailable")).toBeInTheDocument();
    expect(screen.getByText("store unavailable")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(screen.queryByText("Plan record empty")).not.toBeInTheDocument();
  });

  it("shows an explicit empty-artifact state without calling the plan callback", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(null)));
    const onPlanChange = vi.fn();
    render(<PlanRecordPage planId="empty-plan" initialPlan={null} onPlanChange={onPlanChange} onPlansChanged={plansChanged} />);
    expect(await screen.findByText("Plan record empty")).toBeInTheDocument();
    expect(screen.getByText("The API returned no artifact.")).toBeInTheDocument();
    expect(onPlanChange).not.toHaveBeenCalled();
  });

  it("keeps stale content visible and labels a failed refresh", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ detail: "refresh unavailable" }, 500)));
    render(<PlanRecordPage planId="plan-dry_run" initialPlan={testPlan()} onPlanChange={noOp} onPlansChanged={plansChanged} />);
    expect(screen.getByRole("heading", { name: /CVE-2026-0001/ })).toBeInTheDocument();
    expect(await screen.findByText("Refresh failed; showing the last loaded revision.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});
