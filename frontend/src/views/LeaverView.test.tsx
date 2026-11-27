import { render } from "../testIdentity";
import { fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import type { LeaverRun, Receipt } from "../types";
import { LeaverView } from "./LeaverView";

const receipt: Receipt = {
  claim: "Remaining direct app-role assignments",
  call: { method: "GET", url: "https://graph.microsoft.com/v1.0/users/id/appRoleAssignments" },
  evidence: [],
  source: "https://learn.microsoft.com/graph/api/user-list-approleassignments?view=graph-rest-1.0",
};

function report(status: "residual" | "clean"): LeaverRun {
  const residual = status === "residual";
  return {
    upn: "user.two@contoso.example",
    display_name: "User Two",
    offboarded_at: "2026-07-01T16:00:00Z",
    status,
    residual_count: residual ? 1 : 0,
    headline: residual ? "1 of 7 access surfaces still need cleanup." : "All 7 checked access surfaces are removed.",
    surfaces: [{
      surface: "app assignments",
      status: residual ? "residual" : "removed",
      summary: residual ? "Application access remains." : "No direct app-role assignments remain.",
      receipt,
    }],
    generated_at: "2026-07-22T12:00:00Z",
    boundary: "Exchange Online mailbox conversion is outside this assurance.",
    notifications: [residual ? "LEAVER RESIDUAL" : "Leaver assurance digest: clean"],
    notify_mode: "digest",
    notifications_recorded: 1,
  };
}

describe("LeaverView", () => {
  beforeEach(() => {
    vi.spyOn(portalApi, "leaverLatest").mockResolvedValue(null);
  });
  afterEach(() => vi.restoreAllMocks());

  it("shows the last run when the page opens again, with when it ran and who ran it", async () => {
    vi.spyOn(portalApi, "leaverUsers").mockResolvedValue([{
      upn: "user.two@contoso.example",
      name: "User Two",
      offboarded_at: "2026-07-01T16:00:00Z",
      hint: "1 residual access surface",
    }]);
    vi.spyOn(portalApi, "leaverLatest").mockResolvedValue({ ...report("residual"), run_at: "2026-10-23T17:40:10Z", run_by: "Rae Approver" });
    render(<LeaverView />);
    expect(await screen.findByText("Residual access")).toBeInTheDocument();
    expect(screen.getByText(/Run .* by Rae Approver/)).toBeInTheDocument();
  });

  it("runs residual assurance, then reruns clean, without offering to change the tenant", async () => {
    vi.spyOn(portalApi, "leaverUsers").mockResolvedValue([{
      upn: "user.two@contoso.example",
      name: "User Two",
      offboarded_at: "2026-07-01T16:00:00Z",
      hint: "1 residual access surface",
    }]);
    vi.spyOn(portalApi, "leaverRun")
      .mockResolvedValueOnce(report("residual"))
      .mockResolvedValueOnce(report("clean"));

    render(<LeaverView />);
    expect(await screen.findByRole("option", { name: /User Two/ })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Run assurance" }));
    expect(await screen.findByText("Residual access")).toBeInTheDocument();
    expect(screen.getByText(/1 notification recorded/)).toBeInTheDocument();
    expect(screen.getAllByRole("button").map((button) => button.textContent)).toEqual(["Run assurance"]);

    fireEvent.click(screen.getByRole("button", { name: "Run assurance" }));
    expect(await screen.findByText("Access removed")).toBeInTheDocument();
  });

  it("renders picker failures as an explicit error state", async () => {
    vi.spyOn(portalApi, "leaverUsers").mockRejectedValue(new Error("picker unavailable"));

    render(<LeaverView />);

    expect(await screen.findByRole("alert")).toHaveTextContent("picker unavailable");
  });

  it("renders a missing subject as neutral information instead of residual access", async () => {
    vi.spyOn(portalApi, "leaverUsers").mockResolvedValue([{
      upn: "missing.user@contoso.example",
      name: "Missing User",
      offboarded_at: "2026-07-01T16:00:00Z",
      hint: "No directory object found",
    }]);
    vi.spyOn(portalApi, "leaverRun").mockResolvedValue({
      ...report("clean"),
      upn: "missing.user@contoso.example",
      display_name: null,
      offboarded_at: null,
      status: "not_found",
      headline: "The user was not found in the directory.",
      surfaces: [],
      notifications: [],
      notifications_recorded: 0,
    });

    render(<LeaverView />);
    expect(await screen.findByRole("option", { name: /Missing User/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run assurance" }));

    expect(await screen.findByText("User not found")).toBeInTheDocument();
    expect(screen.getByText("The user was not found in the directory.")).toBeInTheDocument();
    expect(screen.queryByText("Residual access")).not.toBeInTheDocument();
  });

  it("searches every disabled account the server lists", async () => {
    vi.spyOn(portalApi, "leaverUsers").mockResolvedValue(
      ["alpha", "bravo", "charlie"].map((name) => ({
        upn: `${name}@contoso.example`,
        name: `Leaver ${name}`,
        offboarded_at: "2026-07-01T16:00:00Z",
        hint: "account disabled, no leave date",
      })),
    );
    const run = vi.spyOn(portalApi, "leaverRun").mockResolvedValue(report("clean"));
    render(<LeaverView />);
    const picker = within(await screen.findByRole("combobox", { name: "Offboarded user" }));
    expect(picker.getAllByRole("option")).toHaveLength(3);
    expect(screen.getByText("3 of 3 disabled accounts")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Find an offboarded user"), { target: { value: "char" } });

    expect(picker.getAllByRole("option").map((option) => option.textContent)).toEqual([
      "Leaver charlie · account disabled, no leave date",
    ]);
    expect(screen.getByText("1 of 3 disabled accounts")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run assurance" }));
    expect(run).toHaveBeenCalledWith("charlie@contoso.example", "digest");
  });
});
