-- Expand only. JSON documents are authoritative; checks use promoted columns.
CREATE TABLE people (
    id uuid PRIMARY KEY, email text NOT NULL, name text NOT NULL,
    first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, doc jsonb NOT NULL
);
CREATE TABLE plans (
    plan_id text PRIMARY KEY, scenario_id text NOT NULL,
    status text NOT NULL CHECK (status IN ('proposed','dry_run','approved','executed','verified','failed','rejected')),
    revision integer NOT NULL CHECK (revision >= 0),
    approval_kind text CHECK (approval_kind IN ('person','grant')), approved_by uuid,
    approved_entra_oid uuid, approved_at timestamptz, created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL, doc jsonb NOT NULL
);
CREATE TABLE execution_runs (
    run_id text PRIMARY KEY, plan_id text NOT NULL UNIQUE,
    status text NOT NULL CHECK (status IN ('queued','running','executed','verified','failed','uncertain')),
    revision integer NOT NULL, worker_token text, lease_expires_at timestamptz,
    first_write_at timestamptz, completed_at timestamptz, grant_id text, grant_version integer,
    source text NOT NULL CHECK (source IN ('portal','mcp','scheduler','cli','recovery')),
    doc jsonb NOT NULL
);
CREATE TABLE grant_reservations (
    source text NOT NULL CHECK (source IN ('execution','legacy-scheduler')),
    source_id text NOT NULL, grant_id text, grant_version integer,
    local_date date NOT NULL, targets integer NOT NULL CHECK (targets >= 0), doc jsonb NOT NULL,
    PRIMARY KEY (source, source_id)
);
CREATE INDEX grant_reservations_daily ON grant_reservations (grant_id, grant_version, local_date);
CREATE TABLE standing_grants (
    class_key text NOT NULL, version integer NOT NULL CHECK (version > 0), grant_id text NOT NULL,
    granted_by uuid, granted_at timestamptz NOT NULL, expires_at timestamptz,
    daily_cap integer CHECK (daily_cap >= 0), m365_connection_id uuid, doc jsonb NOT NULL,
    PRIMARY KEY (class_key, version), UNIQUE (grant_id, version)
);
CREATE TABLE schedules (
    schedule_id text PRIMARY KEY, status text NOT NULL CHECK (status IN ('enabled','paused')),
    created_by uuid, doc jsonb NOT NULL
);
CREATE TABLE schedule_runs (
    run_id text PRIMARY KEY, schedule_id text NOT NULL, due_at timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('claimed','processing','waiting','proposed','canceled','verified','failed','skipped')),
    execute_after timestamptz, lease_until timestamptz, plan_id text, doc jsonb NOT NULL
);
CREATE INDEX schedule_runs_due ON schedule_runs (status, execute_after, lease_until);
CREATE TABLE outbox (
    id bigserial PRIMARY KEY, dedup_key text NOT NULL UNIQUE, created_at timestamptz NOT NULL,
    channel text NOT NULL CHECK (channel IN ('teams','email','webhook')), scenario text NOT NULL,
    doc jsonb NOT NULL
);
CREATE TABLE docs (
    collection text NOT NULL CHECK (collection IN (
        'diagnoses','fleet','notification_config','rollouts','patch_exposure',
        'gate_policies','gate_drafts','gate_history','replay'
    )), key text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(), doc jsonb NOT NULL,
    PRIMARY KEY (collection, key)
);
CREATE TABLE mock_tenant (
    id integer PRIMARY KEY CHECK (id = 1), revision integer NOT NULL DEFAULT 1, doc jsonb NOT NULL
);
CREATE TABLE worker_heartbeat (
    worker text PRIMARY KEY, ticked_at timestamptz NOT NULL, doc jsonb NOT NULL
);
