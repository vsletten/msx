import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import type { Diagnosis, PlanArtifact, UserSearch } from "../types";
import { DiagnoseView } from "./DiagnoseView";

const diagnosis: Diagnosis = {
  question: "Why is User One blocked?",
  subject: "user.one@contoso.example",
  subject_device_id: "device-1",
  subject_device_name: "DEVICE-01",
  subject_aad_device_id: "aad-device-1",
  verdict: "Conditional Access requires compliance and the device is noncompliant.",
  findings: [
    {
      kind: "contributing",
      code: "stale_check_in",
      summary: "The Intune check-in is stale.",
      receipts: [],
    },
  ],
  remediation: "Refresh policy, then retry sign-in.",
  generated_at: "2026-08-04T14:00:00Z",
};

const rescuePlan: PlanArtifact = {
  plan_id: "plan-rescue",
  revision: 1,
  created_at: "2026-08-04T14:00:01Z",
  scenario_id: "compliance-rescue",
  subject_device_id: "device-1",
  provenance: "interactive",
  requires_approve_each: true,
  trigger: "Access diagnosis: user.one@contoso.example",
  decision: "rescue",
  rationale: "The Intune evaluation is stale; request a policy sync before escalation.",
  judgment_source: "rules",
  confidence: null,
  confidence_threshold: null,
  grantable: false,
  signals: {},
  policy_hash: null,
  gate_results: null,
  receipts: [],
  steps: [
    {
      verb: "sync_device",
      params: { device_id: "device-1" },
      expected_effect: "DEVICE-01 checks in and refreshes compliance",
      approval_required: false,
      approved_by: null,
      dry_run: {
        verb: "sync_device",
        mode: "dry_run",
        changed: false,
        summary: "Would send syncDevice",
        predicted_effect: "Device sync requested",
        planned_writes: [
          {
            method: "POST",
            url: "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/device-1/syncDevice",
            payload: null,
          },
        ],
        executed_writes: [],
        receipts: [],
        compensating_action: null,
        output: {},
      },
      execution: null,
    },
  ],
  status: "dry_run",
  approved_by: null,
  approval_basis: null,
  transitions: [],
  verification: [],
};

const props = {
  users: [
    {
      upn: "user.one@contoso.example",
      name: "User One",
      hint: "blocked",
    },
  ],
  diagnosis,
  selectedUpn: "user.one@contoso.example",
  onSelectedUpnChange: vi.fn(),
  onDiagnosisChange: vi.fn(),
  onPlansChanged: vi.fn(() => Promise.resolve()),
};

describe("Diagnose compliance rescue", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it("offers Rescue after a causal device diagnosis and mints one plan", async () => {
    const onPlanChange = vi.fn();
    const fetchStub = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(rescuePlan), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchStub);

    render(
      <DiagnoseView
        {...props}
        onPlanChange={onPlanChange}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Rescue →" }));

    await waitFor(() => expect(screen.getByRole("button", { name: "Rescue →" })).toBeEnabled());
    expect(fetchStub).toHaveBeenCalledWith(
      "/api/compliance-rescue/plans",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ upn: "user.one@contoso.example" }),
      }),
    );
    expect(onPlanChange).toHaveBeenCalledWith(rescuePlan);
  });

  it("retires the inline lifecycle after plan creation", () => {
    render(
      <DiagnoseView
        {...props}
        onPlanChange={() => undefined}
      />,
    );

    expect(screen.queryByRole("list", { name: "Plan lifecycle" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
  });
});

describe("Diagnose subject picker", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const tenantUsers = [
    { upn: "msx-user-01@tenant.example", name: "User One", hint: "" },
    { upn: "old@tenant.example", name: "Old Account", hint: "account disabled" },
  ];

  it("searches the tenant as the operator types, once typing pauses, and lists the matches", async () => {
    const search = vi.spyOn(portalApi, "searchUsers").mockResolvedValue({ users: tenantUsers, more: false });
    render(<DiagnoseView {...props} diagnosis={null} selectedUpn="" onPlanChange={() => undefined} />);

    // Nothing is read before anyone types: no page load reads the tenant's users.
    expect(search).not.toHaveBeenCalled();
    const box = screen.getByLabelText(/Find a user, or type a UPN/);
    fireEvent.change(box, { target: { value: "o" } });
    fireEvent.change(box, { target: { value: "ol" } });
    expect(await screen.findByRole("button", { name: /Old Account/ })).toBeInTheDocument();
    expect(screen.getByText("account disabled")).toBeInTheDocument();
    expect(search).toHaveBeenCalledTimes(1); // one search per pause, not per keystroke
    expect(search).toHaveBeenCalledWith("ol");
  });

  it("stops saying it is searching once the box is cleared mid-search", async () => {
    let answer: (found: UserSearch) => void = () => undefined;
    vi.spyOn(portalApi, "searchUsers").mockImplementation(() => new Promise<UserSearch>((resolve) => { answer = resolve; }));
    render(<DiagnoseView {...props} diagnosis={null} selectedUpn="" onPlanChange={() => undefined} />);

    const box = screen.getByLabelText(/Find a user, or type a UPN/);
    fireEvent.change(box, { target: { value: "ol" } });
    expect(await screen.findByText("Searching the tenant's users…")).toBeInTheDocument();
    fireEvent.change(box, { target: { value: "" } });
    act(() => { answer({ users: tenantUsers, more: false }); });
    await waitFor(() => { expect(screen.queryByText("Searching the tenant's users…")).not.toBeInTheDocument(); });
    expect(screen.queryByRole("button", { name: /Old Account/ })).not.toBeInTheDocument();
  });

  it("selects a typed UPN as typed, and nothing for a partial one", () => {
    vi.spyOn(portalApi, "searchUsers").mockResolvedValue({ users: [], more: false });
    const onSelectedUpnChange = vi.fn();
    render(<DiagnoseView {...props} diagnosis={null} selectedUpn="" onSelectedUpnChange={onSelectedUpnChange} onPlanChange={() => undefined} />);

    fireEvent.change(screen.getByLabelText(/Find a user, or type a UPN/), { target: { value: "someone" } });
    expect(onSelectedUpnChange).toHaveBeenLastCalledWith("");
    fireEvent.change(screen.getByLabelText(/Find a user, or type a UPN/), { target: { value: " someone@tenant.example " } });
    expect(onSelectedUpnChange).toHaveBeenLastCalledWith("someone@tenant.example");
  });

  it("keeps the picker usable when the search gets no answer", async () => {
    vi.spyOn(portalApi, "searchUsers").mockRejectedValue(new Error("Microsoft didn't answer in time (GET /v1.0/users: ReadTimeout). Try again."));
    render(<DiagnoseView {...props} diagnosis={null} selectedUpn="" onPlanChange={() => undefined} />);

    fireEvent.change(screen.getByLabelText(/Find a user, or type a UPN/), { target: { value: "us" } });
    expect(await screen.findByText(/You can still type a user's full UPN/)).toBeInTheDocument();
    expect(screen.getByLabelText(/Find a user, or type a UPN/)).toBeEnabled();
  });

  it("says when more users match than it draws", async () => {
    vi.spyOn(portalApi, "searchUsers").mockResolvedValue({ users: tenantUsers, more: true });
    render(<DiagnoseView {...props} diagnosis={null} selectedUpn="" onPlanChange={() => undefined} />);

    fireEvent.change(screen.getByLabelText(/Find a user, or type a UPN/), { target: { value: "m" } });

    expect(await screen.findByText("Showing the first 2 matches. Type more to narrow them.")).toBeInTheDocument();
  });

  it("says plainly when nothing matches", async () => {
    vi.spyOn(portalApi, "searchUsers").mockResolvedValue({ users: [], more: false });
    render(<DiagnoseView {...props} diagnosis={null} selectedUpn="" onPlanChange={() => undefined} />);

    fireEvent.change(screen.getByLabelText(/Find a user, or type a UPN/), { target: { value: "zz" } });

    expect(await screen.findByText(/No user's name, UPN or email starts with that/)).toBeInTheDocument();
  });
});
