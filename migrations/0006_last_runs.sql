-- Each scenario page's last run (msx_agent.last_runs): a document per page and tenant
-- in the new docs collection last_runs, so a brief, a CVE list, a leaver run, a
-- watchdog run or an Autopilot diagnosis is still there when its page opens again.
-- Widening the collection list keeps every existing row.
ALTER TABLE docs DROP CONSTRAINT docs_collection_check;
ALTER TABLE docs ADD CONSTRAINT docs_collection_check CHECK (collection IN (
    'diagnoses','fleet','notification_config','rollouts','patch_exposure',
    'gate_policies','gate_drafts','gate_history','gate_jobs','replay','last_runs'
));
