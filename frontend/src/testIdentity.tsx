import { render as baseRender, type RenderOptions } from "@testing-library/react";
import type { ReactElement } from "react";
import { IdentityContext, type Identity } from "./identity";

export const testIdentity: Identity = { id: "test-person", email: "admin@contoso.example", name: "Ada Admin", role: "admin" };
export function render(ui: ReactElement, options?: RenderOptions) {
  return baseRender(<IdentityContext.Provider value={testIdentity}>{ui}</IdentityContext.Provider>, options);
}
