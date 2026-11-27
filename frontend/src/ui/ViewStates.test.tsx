import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { EmptyState, LoadingState, ViewHeader, sentenceCase } from "./ViewStates";

describe("shared view states", () => {
  it("renders summary before the rest of a view", () => {
    render(
      <ViewHeader
        eyebrow="Fleet brief"
        title="What changed?"
        titleId="fleet-heading"
        description="A concise operational summary."
        summary={<span>3 items need review</span>}
      />,
    );

    expect(screen.getByRole("heading", { name: "What changed?" })).toHaveAttribute("id", "fleet-heading");
    expect(screen.getByText("3 items need review")).toBeInTheDocument();
  });

  it("renders explicit loading and actionable empty states", () => {
    const { rerender } = render(<LoadingState title="Loading catalog…">Reading the scenario registry.</LoadingState>);
    expect(screen.getByRole("status")).toHaveAttribute("aria-busy", "true");

    rerender(
      <EmptyState title="No scenarios" action={<button type="button">Refresh catalog</button>}>
        Refresh to check the registry again.
      </EmptyState>,
    );
    expect(screen.getByRole("heading", { name: "No scenarios" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh catalog" })).toBeInTheDocument();
  });

  it("formats machine statuses as sentence case", () => {
    expect(sentenceCase("APPROVED_NOT_EXECUTED")).toBe("Approved not executed");
    expect(sentenceCase("per-event")).toBe("Per event");
    expect(sentenceCase("successOnRetry")).toBe("Success on retry");
  });
});
