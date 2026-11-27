import { describe, expect, it } from "vitest";

import { SERVED_PARITY_INVENTORY } from "./parity";

const servedViews = [
  "diagnose",
  "remediate",
  "fix-packs",
  "schedules",
  "monitor",
  "provision",
  "fleet",
  "leaver",
  "watchdog",
  "catalog",
  "patch-intelligence",
  "gates",
  "audit",
] as const;

describe("served-SPA parity inventory", () => {
  it("maps every served view exactly once to a React route, capabilities, and tests", () => {
    expect(SERVED_PARITY_INVENTORY.map((item) => item.servedView)).toEqual(servedViews);
    expect(new Set(SERVED_PARITY_INVENTORY.map((item) => item.servedView)).size).toBe(servedViews.length);
    for (const item of SERVED_PARITY_INVENTORY) {
      expect(item.reactRoute).toMatch(/^#\//);
      expect(item.capabilities.length).toBeGreaterThan(0);
      expect(item.tests.length).toBeGreaterThan(0);
      expect(item.tests.every((test) => test.endsWith(".test.tsx"))).toBe(true);
    }
  });
});
