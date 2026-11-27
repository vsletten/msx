-- Inventory sync, Defender's datasets (docs/inventory-sync-design.md INV-3, INV-6, INV-9).
-- A read stages what it read a page at a time under its run until the read finishes, so
-- no read holds a whole dataset in memory (Defender's vulnerabilities run past 100,000
-- rows at 1 KB each); the commit then finds the changes and replaces or updates the kept
-- rows in one transaction. A full read stages rows (no change, no at); a changes read
-- stages Defender's changes (its status and EventTimestamp). And a change is kept once:
-- Defender's changes reads overlap, repeating what an earlier read returned. Expand only:
-- a new table and a new index.
CREATE TABLE inventory_staging (
    id bigserial PRIMARY KEY,
    run text NOT NULL,
    tenant text NOT NULL,
    dataset text NOT NULL CHECK (dataset IN ('devices','vulnerabilities','software')),
    key text NOT NULL,
    change text CHECK (change IN ('new','fixed','updated')),
    at timestamptz,
    doc jsonb NOT NULL,
    staged_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((change IS NULL) = (at IS NULL))
);
CREATE UNIQUE INDEX inventory_staging_rows ON inventory_staging (run, key) WHERE change IS NULL;
CREATE UNIQUE INDEX inventory_staging_changes ON inventory_staging (run, key, change, at)
    WHERE change IS NOT NULL;
CREATE INDEX inventory_staging_staged_at ON inventory_staging (staged_at);
CREATE UNIQUE INDEX inventory_changes_once ON inventory_changes (tenant, dataset, key, change, at);
