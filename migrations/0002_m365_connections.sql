-- PR-7: one delegated Microsoft connection per person (plan §5, M3).
-- The sealed MSAL token cache has its own column, so a masked copy of the database
-- blanks it with the row; a blank or masked row is no connection at all.
CREATE TABLE m365_connections (
    person_id uuid PRIMARY KEY, connection_id uuid NOT NULL UNIQUE,
    tenant_id uuid NOT NULL, oid uuid NOT NULL,
    connected_at timestamptz NOT NULL, last_used_at timestamptz, revoked_at timestamptz,
    cache bytea NOT NULL, doc jsonb NOT NULL
);
