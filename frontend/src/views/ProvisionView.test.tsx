import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import type { AutopilotEventSummary } from "../types";
import { ProvisionView } from "./ProvisionView";

const event: AutopilotEventSummary = {
  id: "event-1",
  device: "LAPTOP-01",
  serial: "SERIAL-01",
  upn: "user@contoso.example",
  profile: "Windows standard",
  deployment_state: "failure",
  device_setup: "failure",
  account_setup: "notAttempted",
  total_duration: "PT42M",
  event_at: "2026-10-01T12:00:00Z",
  failure_details: "0x80070005",
};

beforeEach(() => {
  vi.spyOn(portalApi, "provisioningLatest").mockResolvedValue(null);
});
afterEach(() => vi.restoreAllMocks());

describe("ProvisionView states", () => {
  it("renders loading and an actionable empty state", async () => {
    vi.spyOn(portalApi, "provisioningEvents").mockResolvedValue([]);
    render(<ProvisionView />);
    expect(screen.getByText("Loading provisioning events…")).toBeInTheDocument();
    expect(await screen.findByText("No provisioning events")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh events" })).toBeInTheDocument();
  });

  it("retries load errors and renders a sentence-case populated status", async () => {
    const load = vi.spyOn(portalApi, "provisioningEvents")
      .mockRejectedValueOnce(new Error("events unavailable"))
      .mockResolvedValueOnce([event]);
    render(<ProvisionView />);
    expect(await screen.findByRole("alert")).toHaveTextContent("events unavailable");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/LAPTOP-01/)).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("says all succeeded only when every deployment did", async () => {
    vi.spyOn(portalApi, "provisioningEvents").mockResolvedValue([
      { ...event, id: "event-1", deployment_state: "success" },
      { ...event, id: "event-2", device: "LAPTOP-02", deployment_state: "inProgress" },
    ]);
    render(<ProvisionView />);
    expect(await screen.findByText("1 of 2 succeeded")).toBeInTheDocument();
    expect(screen.queryByText("All succeeded")).not.toBeInTheDocument();
  });

  it("says all succeeded when every deployment did, retries included", async () => {
    vi.spyOn(portalApi, "provisioningEvents").mockResolvedValue([
      { ...event, id: "event-1", deployment_state: "success" },
      { ...event, id: "event-2", device: "LAPTOP-02", deployment_state: "successOnRetry" },
    ]);
    render(<ProvisionView />);
    expect(await screen.findByText("All succeeded")).toBeInTheDocument();
  });

  it("shows the last diagnosis when the page opens again, with when it ran and who ran it", async () => {
    vi.spyOn(portalApi, "provisioningEvents").mockResolvedValue([event]);
    vi.spyOn(portalApi, "provisioningLatest").mockResolvedValue({
      subject: "LAPTOP-01",
      subject_device_id: null,
      subject_device_name: "LAPTOP-01",
      subject_aad_device_id: null,
      question: "Why did LAPTOP-01's Autopilot deployment fail?",
      verdict: "The Enrollment Status Page timed out on a required app.",
      findings: [],
      remediation: null,
      generated_at: "2026-10-23T17:40:10Z",
      run_at: "2026-10-23T17:40:10Z",
      run_by: "Rae Approver",
    });
    render(<ProvisionView />);
    expect(await screen.findByText("The Enrollment Status Page timed out on a required app.")).toBeInTheDocument();
    expect(screen.getByText(/Run .* by Rae Approver/)).toBeInTheDocument();
  });
});
