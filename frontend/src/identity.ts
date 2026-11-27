import { createContext, useContext } from "react";

import type { TenantMode } from "./types";

/** The Microsoft account the app acts as for this person in live mode (D6). */
export interface MicrosoftAccount {
  upn: string;
  display_name: string;
  tenant_id: string;
  connected_at: string;
  last_used_at?: string | null;
  roles: string[];
}

export interface Identity {
  id: string;
  email: string;
  name: string;
  role: "viewer" | "operator" | "approver" | "admin";
  sign_out_url?: string | null;
  mode?: TenantMode;
  /** Why this person isn't live yet (signed_out only). */
  live_blockers?: string[];
  /** The deployment is connected to a Microsoft tenant. */
  live_capable?: boolean;
  microsoft?: MicrosoftAccount | null;
}

export const IdentityContext = createContext<Identity | null>(null);
export const useIdentity = () => useContext(IdentityContext);
export const mayApprove = (identity: Identity | null) => identity?.role === "approver" || identity?.role === "admin";
export const mayOperate = (identity: Identity | null) => identity !== null && identity.role !== "viewer";
/** The tenant this person acts in now: their Microsoft tenant when live, else none (null). */
export const actingTenant = (identity: Identity | null) => (identity?.mode === "live" ? (identity.microsoft?.tenant_id ?? null) : null);
/** A plan is approved, run, verified or rejected only from the tenant it was built for (D7). */
export const actsInPlanTenant = (identity: Identity | null, plan: { tenant_id?: string | null }) => (plan.tenant_id ?? null) === actingTenant(identity);
export const planTenantGap = (plan: { tenant_id?: string | null }) =>
  plan.tenant_id
    ? "This plan acts on a Microsoft tenant. Sign in to Microsoft in that tenant to approve, run, verify or reject it."
    : "This plan wasn't built for a Microsoft tenant, so it can't be approved, run, verified or rejected from one.";
/**
 * Schedules, standing grants and policy gates change how msx operates the tenant. Once the
 * deployment is connected to one, they take a live Entra app role, not only a portal role (D2).
 */
export const mayChangeOperations = (identity: Identity | null) => identity?.live_capable !== true || identity.mode === "live";
export const TENANT_WIDE_GAP = "Sign in to Microsoft with an MSX app role first: this changes how msx operates the Microsoft tenant.";
