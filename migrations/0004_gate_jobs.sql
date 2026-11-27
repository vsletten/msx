-- Compile and replay on the Gates page run as background jobs (msx_agent.gates.jobs):
-- each job's state is a document in the new docs collection gate_jobs. Widening the
-- collection list keeps every existing row.
ALTER TABLE docs DROP CONSTRAINT docs_collection_check;
ALTER TABLE docs ADD CONSTRAINT docs_collection_check CHECK (collection IN (
    'diagnoses','fleet','notification_config','rollouts','patch_exposure',
    'gate_policies','gate_drafts','gate_history','gate_jobs','replay'
));
