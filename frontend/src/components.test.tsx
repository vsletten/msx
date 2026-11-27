import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ErrorNotice, LifecycleRail, LoadingButton, ReceiptCard } from "./components";
import type { Receipt } from "./types";

describe("portal trust surfaces", () => {
  it("marks reached stages done and the next stage current", () => {
    render(<LifecycleRail status="approved" />);

    expect(screen.getByRole("list", { name: "Plan lifecycle" })).toBeInTheDocument();
    expect(screen.getByText("Approved").closest("li")).toHaveClass("done");
    expect(screen.getByText("Dry run").closest("li")).toHaveClass("done");
    expect(screen.getByText("Executed").closest("li")).toHaveAttribute("aria-current", "step");
    expect(screen.getByText("Verified").closest("li")).not.toHaveClass("done");
  });

  it.each([
    ["failed", "Verification failed"],
    ["rejected", "Rejected"],
  ] as const)(
    "renders the %s terminal state without pretending a linear stage is current",
    (status, label) => {
      const { container } = render(<LifecycleRail status={status} />);

      expect(screen.getByRole("list", { name: "Plan lifecycle" })).toBeInTheDocument();
      expect(
        screen.getByRole("status", { name: `Plan terminal status: ${status}` }),
      ).toHaveTextContent(label);
      expect(container.querySelector('[aria-current="step"]')).toBeNull();
    },
  );

  it("renders the full receipt chain with a safe Learn link", () => {
    const receipt: Receipt = {
      claim: "Device is noncompliant",
      call: { method: "GET", url: "https://graph.microsoft.com/v1.0/device" },
      evidence: { complianceState: "noncompliant" },
      source: "https://learn.microsoft.com/graph/api/resources/intune-devices-manageddevice",
    };

    const { container } = render(<ReceiptCard receipt={receipt} />);

    expect(screen.getByText("GET https://graph.microsoft.com/v1.0/device")).toBeInTheDocument();
    expect(screen.getAllByText(/noncompliant/)).toHaveLength(2);
    expect(container.querySelector("details.payload")).not.toHaveAttribute("open");
    expect(screen.getByRole("link", { name: /learn\.microsoft\.com/ })).toHaveAttribute(
      "href",
      receipt.source,
    );
    expect(screen.getByRole("link", { name: /learn\.microsoft\.com/ })).toHaveAttribute(
      "rel",
      "noreferrer noopener",
    );
  });

  it("says which dataset the inventory sync kept a receipt is built from, and when msx asked and read it", () => {
    const kept = { dataset: "devices", produced_at: "2026-10-28T22:30:00Z", produced: "", read_at: "2026-10-28T22:31:00Z" };
    const receipt: Receipt = {
      claim: "Intune devices msx kept (the All devices export)",
      call: { method: "POST", url: "https://graph.microsoft.com/beta/deviceManagement/reports/exportJobs" },
      evidence: [{ Compliance: "Noncompliant" }],
      source: "https://learn.microsoft.com/intune/intune-service/fundamentals/reports-export-graph-available-reports",
      kept,
    };

    render(<ReceiptCard receipt={receipt} />);

    expect(
      screen.getByText(
        `From the devices msx's inventory sync kept: asked ${new Date(kept.produced_at).toLocaleString()}, read ${new Date(kept.read_at).toLocaleString()}.`,
      ),
    ).toBeInTheDocument();
  });

  it("announces a blocked request as an error message bar", () => {
    render(<ErrorNotice message="plan is not approved" />);

    const alert = screen.getByRole("alert");
    expect(alert).toHaveClass("msgbar", "crit");
    expect(alert).toHaveTextContent("Request blocked. plan is not approved");
  });

  it.each([
    ["btn", "primary"],
    ["btn ghost", null],
  ] as const)("maps legacy className %s onto a Button variant", (className, variant) => {
    render(
      <LoadingButton busy={false} className={className}>
        Go
      </LoadingButton>,
    );

    const button = screen.getByRole("button", { name: "Go" });
    expect(button).toHaveClass("btn");
    if (variant) expect(button).toHaveClass(variant);
    else expect(button).not.toHaveClass("primary");
    expect(button).not.toHaveClass("ghost");
  });
});
