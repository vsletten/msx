import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import { cveListOf } from "../test/cveList";
import type { Health } from "../types";
import { RemediateView } from "./RemediateView";

const backends: Health["judgment_backends"] = { rules: true, typesafe: false, ollama: false, anthropic: false };

describe("CVE picker", () => {
  afterEach(() => vi.restoreAllMocks());

  it("lists every CVE the server sends and narrows them as the operator types", () => {
    const cves = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2025-1234"].map((id) => ({
      id,
      severity: "High",
      hint: "1 device exposed",
    }));
    render(<RemediateView cveList={cveListOf(cves)} backends={backends} onPlanChange={() => undefined} onPlansChanged={() => Promise.resolve()} />);
    const chips = () => within(screen.getByRole("group", { name: "CVEs on the tenant's devices" })).getAllByRole("button");

    expect(chips()).toHaveLength(3);
    expect(screen.getByText("3 CVEs on the tenant's devices. Type to narrow the list.")).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("CVE-YYYY-NNNNN"), { target: { value: "2026-" } });

    expect(chips().map((chip) => chip.textContent)).toEqual([
      expect.stringContaining("CVE-2026-0001"),
      expect.stringContaining("CVE-2026-0002"),
    ]);
    expect(screen.getByText("2 of 3 CVEs match.")).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("CVE-YYYY-NNNNN"), { target: { value: "2025-" } });
    expect(screen.getByText("1 of 3 CVEs matches.")).toBeInTheDocument();
  });

  it("counts one CVE as one", () => {
    const cves = [{ id: "CVE-2026-0001", severity: "High", hint: "1 device exposed" }];
    render(<RemediateView cveList={cveListOf(cves)} backends={backends} onPlanChange={() => undefined} onPlansChanged={() => Promise.resolve()} />);
    expect(screen.getByText("1 CVE on the tenant's devices. Type to narrow the list.")).toBeInTheDocument();
  });

  it("asks for the tenant's CVE list when it opens, and says how long the read has run", () => {
    const load = vi.fn();
    render(<RemediateView cveList={cveListOf(null, { load, running: 12 })} backends={backends} onPlanChange={() => undefined} onPlansChanged={() => Promise.resolve()} />);

    expect(load).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("status")).toHaveTextContent("Reading the CVEs Defender found on the tenant's devices — running for 12 s.");
    expect(screen.queryByText(/Defender reports no CVEs/)).not.toBeInTheDocument();
  });

  it("says when the list was read and what it cost, and reads it again on request", () => {
    const readAgain = vi.fn();
    const cveList = cveListOf([{ id: "CVE-2026-0001", severity: "High", hint: "1 device exposed" }], {
      read: { url: "https://api.security.microsoft.com/api/vulnerabilities/machinesVulnerabilities", requests: 3, pages: 3, rows: 25_000, seconds: 87.4 },
      readAt: "2026-10-16T10:00:00Z",
      readAgain,
    });
    render(<RemediateView cveList={cveList} backends={backends} onPlanChange={() => undefined} onPlansChanged={() => Promise.resolve()} />);

    expect(screen.getByText(/25,000 Defender rows in 3 requests, 87\.4 s\./)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Read again" }));
    expect(readAgain).toHaveBeenCalledTimes(1);
  });

  it("keeps a typed CVE working when the list didn't load", async () => {
    const readAgain = vi.fn();
    const loadOptions = vi.spyOn(portalApi, "vulnRemediationOptions").mockResolvedValue({
      cve_id: "CVE-2026-0001",
      fixing_kbs: ["5050001"],
      fixing_release: "2026-10-14T00:00:00Z",
      confirmed: true,
      fixable_by_quality_update: true,
      unfixed_products: [],
      releases: [{ release: "2026-10-14T00:00:00Z", name: "2026.10 B security update", kb: "5050001" }],
      forced_reboot_days: [1, 2, 3, 4, 5, 6, 7],
      target: "2026-10-14T00:00:00Z",
      basis: "Defender names fixing KB 5050001.",
    });
    render(<RemediateView cveList={cveListOf(null, { error: "Microsoft didn't answer in time (ReadTimeout). Try again.", readAgain })} backends={backends} onPlanChange={() => undefined} onPlansChanged={() => Promise.resolve()} />);

    expect(screen.getByText("The CVE list didn't load.")).toBeInTheDocument();
    expect(screen.getByText(/ReadTimeout\)\. Try again\. You can still type a CVE ID\./)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Read again" }));
    expect(readAgain).toHaveBeenCalledTimes(1);
    fireEvent.change(screen.getByPlaceholderText("CVE-YYYY-NNNNN"), { target: { value: "CVE-2026-0001" } });
    expect(loadOptions).toHaveBeenCalledWith("CVE-2026-0001");
    expect(await screen.findByRole("option", { name: "2026.10 B security update (KB5050001)" })).toBeInTheDocument();
  });
});
