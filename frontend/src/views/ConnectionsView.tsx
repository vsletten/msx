import { useCallback, useEffect, useState } from "react";

import { portalApi } from "../api";
import { useIdentity } from "../identity";
import type { M365Connections } from "../types";
import { Badge, Button, Card, EmptyState, LoadingState, MessageBar, ViewHeader } from "../ui";

const when = (iso: string) => new Date(iso).toLocaleString();

/** Who this deployment can act as in the Microsoft tenant, and since when (PR-7, D6). */
export function ConnectionsView() {
  const identity = useIdentity();
  const [listing, setListing] = useState<M365Connections | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setListing(await portalApi.m365Connections());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Microsoft connections could not be loaded.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Initial async hydration is the external API synchronization for this view.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);

  const mine = identity?.microsoft ?? null;
  const live = identity?.mode === "live";
  const signedOut = identity?.mode === "signed_out";
  const blockers = identity?.live_blockers ?? [];

  return (
    <section className="view-shell" aria-labelledby="connections-title">
      <ViewHeader
        eyebrow="Records · Microsoft tenant"
        title="Microsoft connections"
        titleId="connections-title"
        description="Every Graph and Defender call in live mode runs as a signed-in person's own Microsoft account, so the tenant's roles still decide what is allowed. Standing grants and schedules run as the person who granted them."
        summary={listing?.configured ? <>Tenant <code>{listing.tenant_id}</code> · <strong>{listing.connections.length}</strong> connected</> : undefined}
      />

      <Card title="You" actions={<Badge variant={live ? "success" : signedOut ? "warning" : "neutral"}>{live ? "Live" : signedOut ? "Not signed in" : "No tenant"}</Badge>}>
        {mine ? (
          <p>
            Acting as <strong>{mine.upn}</strong> ({mine.display_name}) in tenant <code>{mine.tenant_id}</code>
            {mine.roles.length ? <> with app roles {mine.roles.join(", ")}</> : <> with no app role (viewer)</>}.
            {" "}Connected {when(mine.connected_at)}
            {mine.last_used_at ? <>, last used {when(mine.last_used_at)}</> : null}.
          </p>
        ) : identity?.live_capable ? (
          <p>You haven't signed in to Microsoft, so msx can't read or change the tenant for you.</p>
        ) : (
          <p>This deployment isn't connected to a Microsoft tenant, so there is nothing to sign in to.</p>
        )}
        {signedOut && blockers.length ? (
          <MessageBar variant="info">Can't reach the tenant for you: {blockers.join("; ")}.</MessageBar>
        ) : null}
        {identity?.live_capable && !live ? (
          <Button variant="primary" onClick={() => window.location.assign("/auth/m365/start?next=/%23/connections")}>Sign in to Microsoft</Button>
        ) : null}
      </Card>

      {loading ? <LoadingState title="Loading Microsoft connections" /> : null}
      {error ? (
        <MessageBar variant="error">
          {error} <Button variant="outline" onClick={() => void load()}>Retry</Button>
        </MessageBar>
      ) : null}
      {!loading && !error && listing && !listing.configured ? (
        <EmptyState title="No tenant is configured" action={null}>
          This deployment has no Entra app registration, so it isn't connected to any Microsoft tenant.
        </EmptyState>
      ) : null}
      {!loading && !error && listing?.configured && listing.connections.length === 0 ? (
        <EmptyState title="Nobody has connected yet" action={null}>
          Each person connects automatically the first time they open the app.
        </EmptyState>
      ) : null}
      {!loading && !error && listing?.configured && listing.connections.length > 0 ? (
        <Card title="Connected people">
          <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Person</th>
                <th scope="col">Microsoft account</th>
                <th scope="col">App roles</th>
                <th scope="col">Connected</th>
                <th scope="col">Last used</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {listing.connections.map((connection) => (
                <tr key={connection.connection_id}>
                  <td>{connection.person_email}</td>
                  <td>{connection.upn}</td>
                  <td>{connection.roles.length ? connection.roles.join(", ") : "none (viewer)"}</td>
                  <td>{when(connection.connected_at)}</td>
                  <td>{connection.last_used_at ? when(connection.last_used_at) : "not yet"}</td>
                  <td>
                    {connection.revoked_at ? (
                      <Badge variant="warning">Signed out</Badge>
                    ) : connection.lapsed ? (
                      <Badge variant="warning">Sign-in lapsed</Badge>
                    ) : connection.tenant_id !== listing.tenant_id ? (
                      <Badge variant="error">Other tenant</Badge>
                    ) : (
                      <Badge variant="success">Connected</Badge>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </Card>
      ) : null}
    </section>
  );
}
