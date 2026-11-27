-- A scheduled run whose plan executed but whose device never reported a result within
-- the tenant's compliance check-in threshold ends as not_reported: neither verified nor
-- failed. Widens the status check; no row changes.
ALTER TABLE schedule_runs DROP CONSTRAINT schedule_runs_status_check;
ALTER TABLE schedule_runs ADD CONSTRAINT schedule_runs_status_check CHECK (
    status IN (
        'claimed','processing','waiting','proposed','canceled','verified','failed','skipped',
        'not_reported'
    )
);
