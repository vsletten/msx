// @vitest-environment node

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

describe("responsive portal shell", () => {
  it("collapses the sidebar into a top row at 860px", () => {
    const stylesheet = readFileSync(
      fileURLToPath(new URL("./shell.css", import.meta.url)),
      "utf8",
    );

    expect(stylesheet).toMatch(/@media\s*\(max-width:\s*860px\)/);
    expect(stylesheet).toMatch(/\.portal-shell\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)[^}]*min-width:\s*0/s);
    expect(stylesheet).toMatch(/\.portal-sidebar\s*\{[^}]*flex-direction:\s*row/s);
  });

  it("keeps the top bar on one line: nothing wraps, the page's name ellipsizes", () => {
    const stylesheet = readFileSync(
      fileURLToPath(new URL("./shell.css", import.meta.url)),
      "utf8",
    );

    expect(stylesheet).toMatch(/\.portal-topbar > \*\s*\{[^}]*flex-shrink:\s*0;[^}]*white-space:\s*nowrap/s);
    expect(stylesheet).toMatch(/\.portal-breadcrumbs \[aria-current="page"\]\s*\{[^}]*display:\s*block;[^}]*text-overflow:\s*ellipsis/s);
    expect(stylesheet).toMatch(/@media\s*\(max-width:\s*500px\)\s*\{[^@]*\.portal-role, \.portal-microsoft\s*\{\s*display:\s*none/s);
  });
});
