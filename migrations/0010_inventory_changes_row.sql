-- Inventory sync (docs/inventory-sync-design.md INV-10, INV-15). Step 2 kept a changed
-- device's row under "device"; step 3 named it "row", which every reader reads (the API,
-- its filters, the CSV), so a change kept before step 3 answered with no row. Give it
-- "row". Expand only: "device" stays, so a release that reads it still finds it, and no
-- row is added or removed.
UPDATE inventory_changes
SET doc = doc || jsonb_build_object('row', doc -> 'device')
WHERE change = 'changed' AND doc ? 'device' AND NOT doc ? 'row';
