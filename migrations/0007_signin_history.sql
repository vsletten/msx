-- The sign-in log, kept a day at a time (msx_agent.fleet.signin_history): who the
-- nightly read acts as on a tenant, and each UTC day's Conditional Access failures, in
-- the new docs collection signin_history, so a fleet brief stops waiting on Microsoft
-- for the days before today. Widening the collection list keeps every existing row.
ALTER TABLE docs DROP CONSTRAINT docs_collection_check;
ALTER TABLE docs ADD CONSTRAINT docs_collection_check CHECK (collection IN (
    'diagnoses','fleet','notification_config','rollouts','patch_exposure',
    'gate_policies','gate_drafts','gate_history','gate_jobs','replay','last_runs',
    'signin_history'
));
