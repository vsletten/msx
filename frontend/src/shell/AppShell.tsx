import { useIdentity } from "../identity";
import type { ReactNode } from "react";

import { backendLabel, modelBackends } from "../judgment";
import type { Health } from "../types";

export interface NavCounts {
  approvals: number | string;
  verificationFailed: number | string;
  grantsExpiring: number | string;
  plans: number | string;
}

interface NavItem {
  label: string;
  href: string;
  count?: keyof NavCounts;
}

const navGroups: { label: string; items: NavItem[] }[] = [
  {
    label: "Needs you",
    items: [
      { label: "Awaiting approval", href: "#/needs-you/approvals", count: "approvals" },
      {
        label: "Verification failed",
        href: "#/needs-you/verification-failed",
        count: "verificationFailed",
      },
      { label: "Grants expiring", href: "#/needs-you/grants-expiring", count: "grantsExpiring" },
    ],
  },
  {
    label: "Scenarios",
    items: [
      { label: "Diagnose access", href: "#/scenarios/diagnose" },
      { label: "Vulnerability remediation", href: "#/scenarios/remediate" },
      { label: "Fix packs", href: "#/scenarios/fix-packs" },
      { label: "Notifications", href: "#/scenarios/monitor" },
      { label: "Provisioning", href: "#/scenarios/provision" },
      { label: "Leaver assurance", href: "#/scenarios/leaver" },
      { label: "Fleet brief", href: "#/scenarios/fleet" },
      { label: "Expiry watchdog", href: "#/scenarios/watchdog" },
      { label: "Patch exposure", href: "#/scenarios/patch-intelligence" },
    ],
  },
  {
    label: "Records",
    items: [
      { label: "Plans", href: "#/plans", count: "plans" },
      { label: "Schedules", href: "#/schedules" },
      { label: "Standing grants", href: "#/grants" },
      { label: "Gates", href: "#/gates" },
      { label: "Outbox", href: "#/outbox" },
      { label: "Catalog", href: "#/catalog" },
      { label: "Inventory", href: "#/inventory" },
      { label: "Microsoft connections", href: "#/connections" },
    ],
  },
];

function isCurrent(href: string, currentHash: string): boolean {
  if (href === "#/plans") return currentHash === href || currentHash.startsWith("#/plans/");
  return href === currentHash;
}

function configuredProvidersLabel(health: Health | null): string {
  const backends = health?.judgment_backends;
  if (!backends) return "loading";
  const configured = modelBackends
    .filter((backend) => backends[backend])
    .map((backend) => backendLabel(backend, health.judgment_models));
  return configured.length ? configured.join(", ") : "none";
}

/** The clock standing grants' windows and daily caps are read on, as /api/status reports it. */
function TenantClock({ health }: { health: Health | null }) {
  if (health?.tenant_timezone_set === undefined) return null;
  return health.tenant_timezone ? (
    <>Tenant time zone: {health.tenant_timezone}<br /></>
  ) : (
    <span title={health.tenant_timezone_note ?? undefined}>Tenant time zone: not set<br /></span>
  );
}

/** Where a person signs in to Microsoft for this deployment's tenant. */
export const MICROSOFT_SIGN_IN = "/auth/m365/start?next=/";

/** The sidebar's answer to "which Microsoft tenant is this?" for the status mode. */
export function TenantBadge({ health }: { health: Health | null }) {
  if (!health) {
    return <div className="portal-tenant" aria-busy="true"><span>…</span></div>;
  }
  if (health.mode === "live") {
    return (
      <div className="portal-tenant">
        <span className="led" aria-hidden="true" />
        <span>{health.tenant ?? "Microsoft tenant"}</span>
        <span className="portal-environment">live</span>
      </div>
    );
  }
  if (health.mode === "signed_out") {
    return <div className="portal-tenant off"><a href={MICROSOFT_SIGN_IN}>Not signed in to Microsoft</a></div>;
  }
  return <div className="portal-tenant off"><span>No Microsoft tenant connected</span></div>;
}

interface SidebarProps {
  currentHash: string;
  counts: NavCounts;
  health: Health | null;
}

export function Sidebar({ currentHash, counts, health }: SidebarProps) {
  return (
    <nav className="portal-sidebar" aria-label="Portal">
      <div className="portal-brand">
        <span className="portal-mark" aria-hidden="true">mx</span>
        <strong>msx-agent</strong>
        <small>operations portal</small>
      </div>
      <TenantBadge health={health} />
      {navGroups.map((group) => (
        <section className="portal-nav-group" aria-labelledby={`nav-${group.label.replaceAll(" ", "-")}`} key={group.label}>
          <h2 id={`nav-${group.label.replaceAll(" ", "-")}`}>{group.label}</h2>
          {group.items.map((item) => (
            <a
              href={item.href}
              aria-current={isCurrent(item.href, currentHash) ? "page" : undefined}
              key={`${group.label}-${item.label}`}
            >
              <span>{item.label}</span>
              {item.count ? <span className="count">{counts[item.count]}</span> : null}
            </a>
          ))}
        </section>
      ))}
      <div className="portal-sidebar-footer">
        <TenantClock health={health} />
        Configured providers: {configuredProvidersLabel(health)}
        {health?.judgment_backends.rules ? <><br />rules fallback available</> : null}
      </div>
    </nav>
  );
}

export interface Breadcrumb {
  label: string;
  href?: string;
}

interface TopBarProps {
  breadcrumbs: Breadcrumb[];
  onToggleTheme: () => void;
}

export function TopBar({ breadcrumbs, onToggleTheme }: TopBarProps) {
  const identity = useIdentity();
  return (
    <header className="portal-topbar">
      <nav className="portal-breadcrumbs" aria-label="Breadcrumbs">
        {breadcrumbs.map((crumb, index) => (
          <span key={`${crumb.label}-${index.toString()}`}>
            {crumb.href ? <a href={crumb.href}>{crumb.label}</a> : <span aria-current="page">{crumb.label}</span>}
          </span>
        ))}
      </nav>
      <span className="portal-grow" />
      <button
        type="button"
        className="portal-topbar-button"
        aria-label="Toggle light and dark theme"
        title="Toggle theme"
        onClick={onToggleTheme}
      >
        Theme
      </button>
      <span className="portal-role">You are: {identity?.role ?? "loading"}</span>
      {identity?.microsoft ? (
        <a className="portal-microsoft" href="#/connections" title={`Microsoft tenant ${identity.microsoft.tenant_id}`}>
          Acting as {identity.microsoft.upn}
        </a>
      ) : null}
      <span className="portal-avatar" title={identity?.email} aria-label={`Operator ${identity?.name ?? "loading"}`}>{identity?.name.slice(0, 1).toUpperCase() ?? "?"}</span>
      {identity?.sign_out_url && <form method="post" action={identity.sign_out_url}><button type="submit" className="portal-topbar-button">Sign out</button></form>}
    </header>
  );
}

/** Live only when D7 holds; otherwise the banner says why msx can't reach the tenant. */
export function ModeBanner({ health }: { health: Health | null }) {
  if (!health) return null;
  if (health.mode === "live") {
    return <div className="portal-mode" role="status">Live: {health.tenant ?? "Microsoft tenant"}</div>;
  }
  if (health.mode === "signed_out") {
    const blockers = health.live_blockers ?? [];
    return (
      <div className="portal-mode" role="status">
        {blockers.length ? <>Can't reach the Microsoft tenant: {blockers.join("; ")}.</> : "Not signed in to Microsoft."}{" "}
        <a href={MICROSOFT_SIGN_IN}>Sign in to Microsoft</a>
      </div>
    );
  }
  return (
    <div className="portal-mode" role="status">
      No Microsoft tenant connected: this deployment can't read or change a tenant.
    </div>
  );
}

export function Pane({ children }: { children: ReactNode }) {
  return <main className="portal-pane">{children}</main>;
}

interface AppShellProps extends SidebarProps, TopBarProps {
  children: ReactNode;
}

export function AppShell({
  currentHash,
  counts,
  health,
  breadcrumbs,
  onToggleTheme,
  children,
}: AppShellProps) {
  return (
    <div className="portal-shell">
      <Sidebar currentHash={currentHash} counts={counts} health={health} />
      <Pane>
        <TopBar breadcrumbs={breadcrumbs} onToggleTheme={onToggleTheme} />
        <ModeBanner health={health} />
        {(health?.masked_count ?? 0) > 0 ? <div className="portal-mode" role="status">{health?.masked_count} records are masked in this copy of the database</div> : null}
        <div className="portal-page">{children}</div>
      </Pane>
    </div>
  );
}
