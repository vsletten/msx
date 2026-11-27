import { act, fireEvent, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { portalApi } from "../api";
import type { CatalogScenario } from "../types";
import { CatalogView } from "./CatalogView";

const scenario: CatalogScenario = {
  id: "access-diagnosis",
  name: "Access diagnosis",
  kind: "read",
  status: "live",
  summary: "Explain an access block across tenant systems.",
  surfaces: ["Entra", "Intune"],
  grounding: "Microsoft Learn",
  trust: "read-only",
};

afterEach(() => vi.restoreAllMocks());

describe("CatalogView states", () => {
  it("distinguishes loading from an actionable empty registry", async () => {
    vi.spyOn(portalApi, "catalog").mockResolvedValue([]);
    render(<CatalogView onOpenView={() => undefined} />);
    expect(screen.getByText("Loading scenario catalog…")).toBeInTheDocument();
    expect(await screen.findByText("No scenarios are published")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh catalog" })).toBeInTheDocument();
  });

  it("renders an error with retry, then a populated card with sentence-case badges", async () => {
    const catalog = vi.spyOn(portalApi, "catalog")
      .mockRejectedValueOnce(new Error("catalog unavailable"))
      .mockResolvedValueOnce([scenario]);
    render(<CatalogView onOpenView={() => undefined} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("catalog unavailable");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Access diagnosis" })).toBeInTheDocument();
    expect(screen.getByText("Live")).toBeInTheDocument();
    expect(screen.getAllByText("Read only")).toHaveLength(2);
    expect(catalog).toHaveBeenCalledTimes(2);
  });

  it("ignores a late response from an older StrictMode load", async () => {
    let resolveOld!: (value: CatalogScenario[]) => void;
    const staleScenario = { ...scenario, id: "stale-scenario", name: "Stale scenario" };
    const catalog = vi.spyOn(portalApi, "catalog")
      .mockImplementationOnce(() => new Promise((resolve) => { resolveOld = resolve; }))
      .mockResolvedValueOnce([scenario]);

    render(
      <StrictMode>
        <CatalogView onOpenView={() => undefined} />
      </StrictMode>,
    );

    expect(await screen.findByRole("heading", { name: "Access diagnosis" })).toBeInTheDocument();
    await act(async () => {
      resolveOld([staleScenario]);
      await Promise.resolve();
    });

    expect(screen.getByRole("heading", { name: "Access diagnosis" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Stale scenario" })).not.toBeInTheDocument();
    expect(catalog).toHaveBeenCalledTimes(2);
  });
});
