import { describe, expect, it } from "vitest";

import { parseHash } from "./portal";

describe("portal routes", () => {
  it("opens a plan from an approval link and keeps when the link lapses", () => {
    const { route, recognized } = parseHash("#/plans/plan-1/approval/2026-10-15T23:27:41Z");
    expect(recognized).toBe(true);
    expect(route).toMatchObject({ kind: "plan", planId: "plan-1", approvalLinkExpiresAt: "2026-10-15T23:27:41Z" });
  });

  it("treats a link whose expiry isn't a timestamp with a zone as unknown", () => {
    expect(parseHash("#/plans/plan-1/approval/tomorrow").recognized).toBe(false);
    expect(parseHash("#/plans/plan-1/approval/2026-10-15T23:27:41").recognized).toBe(false);
  });

  it("opens a plan without an approval link as before", () => {
    const { route } = parseHash("#/plans/plan-1");
    expect(route).toMatchObject({ kind: "plan", planId: "plan-1" });
    expect(route).not.toHaveProperty("approvalLinkExpiresAt");
  });
});
