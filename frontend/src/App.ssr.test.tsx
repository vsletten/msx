// @vitest-environment node

import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { App } from "./App";

describe("portal server rendering", () => {
  it("renders without browser storage globals", () => {
    expect(renderToString(<App />)).toContain("operations portal");
  });
});
