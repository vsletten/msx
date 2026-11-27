-- Inventory sync (msx_agent.fleet.inventory, docs/inventory-sync-design.md): who syncs
-- each tenant and each dataset's last pass, the rows the last pass kept, and the changes
-- between passes (30 days). Each row's data is in doc, which a masked copy of the
-- database blanks, so a masked copy keeps no inventory. Expand only: new tables, nothing existing changes.
CREATE TABLE inventory_syncs (
    tenant text PRIMARY KEY,
    doc jsonb NOT NULL
);
CREATE TABLE inventory_rows (
    tenant text NOT NULL,
    dataset text NOT NULL CHECK (dataset IN ('devices','vulnerabilities','software')),
    key text NOT NULL,
    doc jsonb NOT NULL,
    PRIMARY KEY (tenant, dataset, key)
);
CREATE TABLE inventory_changes (
    id bigserial PRIMARY KEY,
    tenant text NOT NULL,
    dataset text NOT NULL CHECK (dataset IN ('devices','vulnerabilities','software')),
    key text NOT NULL,
    change text NOT NULL CHECK (change IN ('added','removed','changed','new','fixed','updated')),
    at timestamptz NOT NULL,
    doc jsonb NOT NULL
);
CREATE INDEX inventory_changes_at ON inventory_changes (tenant, at);
