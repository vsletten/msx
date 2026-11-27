import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import type { PlanArtifact, RemediationDispatchOptions } from "../types";
import { RemediationDispatchView } from "./RemediationDispatchView";
import { appPack, device, diskPack, dispatchOptions, userlessDevice } from "./RemediationDispatchView.testdata";

const emptyOptions: RemediationDispatchOptions = { ...dispatchOptions(), devices: [], fix_packs: [] };
const created = { plan_id: "dispatch-1" } as unknown as PlanArtifact;
const appId = "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f";
const groupId = "8d2e4f60-1a3b-4c5d-9e7f-0a1b2c3d4e5f";
const appField = /^Win32 app \(Intune app id\)/;
const groupField = /^Required-assignment group \(Entra group id\)/;
const build = () => screen.getByRole("button", { name: "Build governed fix plan" });

function props() {
  return { backends: null, onPlanChange: vi.fn(), onPlansChanged: vi.fn(() => Promise.resolve()) };
}

function choosePack(id: string) {
  fireEvent.change(screen.getByLabelText("Fix pack"), { target: { value: id } });
}

/** Ticks every attestation the view asks for, and nothing else. */
function attestAll() {
  const group = screen.getByRole("group", { name: "Remediation requirements" });
  for (const checkbox of within(group).getAllByRole("checkbox")) fireEvent.click(checkbox);
}

async function ready(options: RemediationDispatchOptions = dispatchOptions()) {
  vi.spyOn(portalApi, "remediationDispatchOptions").mockResolvedValue(options);
  const create = vi.spyOn(portalApi, "createRemediationDispatchPlan").mockResolvedValue(created);
  const given = props();
  const view = render(<RemediationDispatchView {...given} />);
  await screen.findByLabelText("Fix pack");
  return { create, given, view };
}

afterEach(() => vi.restoreAllMocks());

describe("RemediationDispatchView states", () => {
  it("renders loading and an actionable empty device state", async () => {
    vi.spyOn(portalApi, "remediationDispatchOptions").mockResolvedValue(emptyOptions);
    render(<RemediationDispatchView {...props()} />);
    expect(screen.getByText("Loading fix-pack options…")).toBeInTheDocument();
    expect(await screen.findByText("No managed devices available")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh options" })).toBeInTheDocument();
  });

  it("retries errors and renders the chosen fix pack", async () => {
    const load = vi.spyOn(portalApi, "remediationDispatchOptions")
      .mockRejectedValueOnce(new Error("options unavailable"))
      .mockResolvedValueOnce(dispatchOptions());
    render(<RemediationDispatchView {...props()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("options unavailable");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByLabelText("Fix pack");
    choosePack(appPack.id);
    expect(await screen.findByRole("heading", { name: /Reset Win32 app state/ })).toBeInTheDocument();
    expect(screen.getByText("No standing grant")).toBeInTheDocument();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("disables plan creation with a truthful reason when devices exist but packs do not", async () => {
    await ready({ ...emptyOptions, devices: [device] });

    expect(build()).toBeDisabled();
    expect(screen.getByText("No curated fix pack is available.")).toBeInTheDocument();
  });
});

describe("RemediationDispatchView pack choice", () => {
  it("never picks a pack from the symptom's words", async () => {
    await ready();

    // Regression: these words selected the app pack and offered the escalation.
    fireEvent.change(screen.getByLabelText("Observed symptom"), {
      target: { value: "stuck install; reinstall app needs required assignment" },
    });

    expect(screen.getByText("No fix pack chosen.")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: /Reset Win32 app state/ })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(groupField)).not.toBeInTheDocument();
    expect(build()).toBeDisabled();
    expect(screen.getByText("Choose a fix pack.")).toBeInTheDocument();
  });

  it("starts with no symptom and offers the chosen pack's own", async () => {
    const { view } = await ready();
    expect(screen.getByLabelText("Observed symptom")).toHaveValue("");

    choosePack(appPack.id);

    expect(screen.getByLabelText("Observed symptom")).toHaveValue("stuck install");
    const offered = [...view.container.querySelectorAll("datalist option")].map((option) => option.getAttribute("value"));
    expect(offered).toEqual(["stuck install", "low disk"]);
  });

  it("sends the pack the operator chose, by id", async () => {
    const { create, given } = await ready();
    choosePack(diskPack.id);
    fireEvent.change(screen.getByLabelText("Observed symptom"), { target: { value: "Only 600 MB free" } });
    attestAll();
    fireEvent.click(build());

    await waitFor(() => expect(given.onPlanChange).toHaveBeenCalledWith(created));
    expect(create.mock.calls[0]?.[0]).toBe("Only 600 MB free");
    expect(create.mock.calls[0]?.[3]).toBe("rules");
    expect(create.mock.calls[0]?.[5]).toBe("disk-cleanup");
  });

  it("asks for the app only when the server says the pack acts on one", async () => {
    await ready(dispatchOptions({
      fix_packs: [
        { ...appPack, id: "app-repair", needs_app: true },
        { ...diskPack, id: "win32-grs-reset", needs_app: false },
      ],
    }));

    choosePack("win32-grs-reset");
    expect(screen.queryByLabelText(appField)).not.toBeInTheDocument();
    choosePack("app-repair");
    expect(screen.getByLabelText(appField)).toHaveValue("");
  });

  it("shows the server's refusal as it is", async () => {
    vi.spyOn(portalApi, "remediationDispatchOptions").mockResolvedValue(dispatchOptions());
    vi.spyOn(portalApi, "createRemediationDispatchPlan").mockRejectedValue(new Error("Device is not online."));
    render(<RemediationDispatchView {...props()} />);
    await screen.findByLabelText("Fix pack");
    choosePack(diskPack.id);
    attestAll();
    fireEvent.click(build());

    const alert = await screen.findByText("Device is not online.");
    const bar = alert.closest("[role=alert]") ?? alert.parentElement;
    expect(bar).toHaveTextContent(/Plan creation failed\.\s*Device is not online\.$/);
    expect(bar).not.toHaveTextContent(/Review the selected/);
  });
});

describe("RemediationDispatchView requirements", () => {
  it("reads the licence from the tenant for a device with a user and asks only for the rest", async () => {
    const { create } = await ready();
    choosePack(diskPack.id);

    const group = screen.getByRole("group", { name: "Remediation requirements" });
    expect(within(group).getAllByRole("checkbox")).toHaveLength(2);
    expect(within(group).getByText("Read from the tenant")).toBeInTheDocument();
    expect(within(group).getByText(/Graph reports only the last check-in/)).toBeInTheDocument();
    expect(screen.getByText(/Primary user user1@contoso\.example · last check-in with Intune/)).toBeInTheDocument();
    expect(build()).toBeDisabled();
    expect(screen.getByText("Attest every requirement the tenant can't answer.")).toBeInTheDocument();
    attestAll();
    fireEvent.click(build());

    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]?.[2]).toEqual({
      windows_enterprise_or_education_e3: false,
      intune_management_extension: true,
      device_online: true,
    });
  });

  it("asks for the licence attestation for a device with no primary user", async () => {
    const { create } = await ready(dispatchOptions({ devices: [userlessDevice] }));
    choosePack(diskPack.id);

    expect(screen.getByText(/No primary user in Intune · Intune reports no check-in/)).toBeInTheDocument();
    const group = screen.getByRole("group", { name: "Remediation requirements" });
    expect(within(group).getAllByRole("checkbox")).toHaveLength(3);
    attestAll();
    fireEvent.click(build());

    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]?.[2]).toEqual({
      windows_enterprise_or_education_e3: true,
      intune_management_extension: true,
      device_online: true,
    });
  });
});

describe("RemediationDispatchView pack settings", () => {
  it("shows each setting with its stated default and sends what the operator set", async () => {
    const { create } = await ready();
    choosePack(diskPack.id);

    const free = screen.getByLabelText(/^Minimum free space \(GB\)/);
    expect(free).toHaveValue(5);
    expect(screen.getByText(/Default 5: this pack's default; Microsoft documents no threshold\./)).toBeInTheDocument();
    fireEvent.change(free, { target: { value: "20" } });
    attestAll();
    fireEvent.click(build());

    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]?.[6]).toEqual({ "disk-cleanup": { min_free_gb: 20, min_age_days: 7 } });
  });

  it("refuses a setting that isn't a whole number of at least its minimum", async () => {
    await ready();
    choosePack(diskPack.id);
    attestAll();

    fireEvent.change(screen.getByLabelText(/^Minimum free space \(GB\)/), { target: { value: "0" } });

    expect(build()).toBeDisabled();
    expect(screen.getByText("Set minimum free space to a whole number of at least 1 GB.")).toBeInTheDocument();
  });
});

describe("RemediationDispatchView app and escalation", () => {
  it("escalates to a required assignment only when the operator turns it on", async () => {
    const { create, given } = await ready();
    choosePack(appPack.id);
    expect(screen.queryByLabelText(groupField)).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(appField), { target: { value: ` ${appId} ` } });
    fireEvent.click(screen.getByLabelText("Also assign the app as required to a group"));
    attestAll();
    expect(build()).toBeDisabled();
    expect(screen.getByText("Enter the group the app is assigned to as required.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(groupField), { target: { value: groupId } });
    fireEvent.click(build());

    await waitFor(() => expect(given.onPlanChange).toHaveBeenCalledWith(created));
    expect(create.mock.calls[0]?.[4]).toEqual({ app_id: appId, escalate_to_required: true, target_group_id: groupId });
  });

  it("asks only for the app on a plain retry", async () => {
    const { create } = await ready();
    choosePack(appPack.id);
    attestAll();
    expect(build()).toBeDisabled();
    expect(screen.getByText("Enter the Win32 app's Intune app id.")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(appField), { target: { value: appId } });
    fireEvent.click(build());

    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]?.[4]).toEqual({ app_id: appId });
  });

  it("asks for neither on the disk cleanup pack", async () => {
    const { create } = await ready();
    choosePack(diskPack.id);

    expect(screen.queryByLabelText(appField)).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Also assign the app as required to a group")).not.toBeInTheDocument();
    attestAll();
    fireEvent.click(build());
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0]?.[4]).toEqual({});
  });
});

describe("RemediationDispatchView standing grants", () => {
  it("shows when each grant the server offers expires", async () => {
    await ready(dispatchOptions({
      grants: [{
        class_key: "fix-pack:disk-cleanup",
        granted_by: "admin@contoso.example",
        granted_at: "2026-10-01T00:00:00Z",
        autonomy: "approve_class",
        expires_at: "2026-12-30T00:00:00Z",
        granted_scope: null,
        note: "",
      }],
    }));

    expect(screen.getByText("1 active")).toBeInTheDocument();
    expect(screen.getByText(/Granted by admin@contoso\.example · expires /)).toBeInTheDocument();
  });
});
