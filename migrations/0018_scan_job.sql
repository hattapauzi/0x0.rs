-- The job that scans what is already stored. Every table touched stays small or is new in
-- this release (`jobs` keeps 30 days of history, `job_schedules` one row per kind, `scans`
-- is filled by v0.6 only), so the exclusive locks and both index builds take milliseconds.
-- No table of files or links is locked. The job tables are locked in the order a scheduler
-- writes them.
LOCK TABLE fhost.job_schedules, fhost.jobs IN ACCESS EXCLUSIVE MODE;
ALTER TABLE fhost.jobs
    DROP CONSTRAINT jobs_kind_check,
    ADD CONSTRAINT jobs_kind_check CHECK (kind IN
        ('reclaim', 'attribution', 'bans', 'purges', 'housekeeping', 'scans')),
    DROP CONSTRAINT jobs_failure_check,
    ADD CONSTRAINT jobs_failure_check CHECK (failure IN
        ('database', 'storage', 'internal', 'scanner')),
    ADD COLUMN due_after timestamptz CHECK (isfinite(due_after)),
    -- The first claim, then each run of the scans job that ended with more to do and had
    -- a verdict to show for it: what `maintenance status` judges a long pass by.
    ADD COLUMN progress_at timestamptz CHECK (isfinite(progress_at));
ALTER TABLE fhost.job_schedules
    DROP CONSTRAINT job_schedules_kind_check,
    ADD CONSTRAINT job_schedules_kind_check CHECK (kind IN
        ('reclaim', 'attribution', 'bans', 'purges', 'housekeeping', 'scans'));

-- A worker of v0.5 claims whatever job has `run_after` behind it, and fails on a kind it
-- does not know. So the time a pending scans job is due is kept in `due_after`, which only
-- newer workers read, and its `run_after` stays out of reach: a v0.5 worker cannot claim
-- it. It can still take over a running one whose lease has lapsed.
CREATE FUNCTION fhost.hide_scans_job() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.due_after := NEW.run_after;
    NEW.run_after := '9999-01-01+00';
    RETURN NEW;
END
$$;

CREATE TRIGGER jobs_hide_scans BEFORE INSERT OR UPDATE OF run_after ON fhost.jobs
    FOR EACH ROW WHEN (NEW.kind = 'scans' AND NEW.run_after < '9999-01-01+00')
    EXECUTE FUNCTION fhost.hide_scans_job();

-- The revision a failure was found under: a file too large is not tried again before the
-- next one. `next_at` says when the job may take a file up again.
ALTER TABLE fhost.scans ADD COLUMN failed_revision integer;
-- Clean results, oldest first: those of an earlier revision, then those that aged.
CREATE INDEX scans_stale ON fhost.scans (clean_revision, clean_at, digest)
    WHERE clean_at IS NOT NULL AND failure IS NULL;
-- Failures, by the time each may be tried again.
CREATE INDEX scans_failed ON fhost.scans ((coalesce(next_at, '-infinity'::timestamptz)), digest)
    WHERE failure IS NOT NULL;
