-- The job that scores what is already stored. Running jobs take their own row before any
-- generation, so the locks are taken in that order, all up front. Uploads wait while the
-- index on `generations` is built; `media_scores` is new in this release.
LOCK TABLE fhost.job_schedules, fhost.jobs IN ACCESS EXCLUSIVE MODE;
LOCK TABLE fhost.generations IN SHARE MODE;
ALTER TABLE fhost.jobs
    DROP CONSTRAINT jobs_kind_check,
    ADD CONSTRAINT jobs_kind_check CHECK (kind IN
        ('reclaim', 'attribution', 'bans', 'purges', 'housekeeping', 'scans', 'nsfw')),
    DROP CONSTRAINT jobs_failure_check,
    ADD CONSTRAINT jobs_failure_check CHECK (failure IN
        ('database', 'storage', 'internal', 'scanner', 'scorer'));
ALTER TABLE fhost.job_schedules
    DROP CONSTRAINT job_schedules_kind_check,
    ADD CONSTRAINT job_schedules_kind_check CHECK (kind IN
        ('reclaim', 'attribution', 'bans', 'purges', 'housekeeping', 'scans', 'nsfw'));

-- Stored files, newest first: a generation's staging lease began about when its bytes came.
CREATE INDEX generations_newest ON fhost.generations (lease_until, digest)
    WHERE state = 'present';
-- What failed or was put off, by the time each may be tried again.
CREATE INDEX media_scores_retry
    ON fhost.media_scores ((coalesce(next_at, '-infinity'::timestamptz)), digest)
    WHERE failure IS NOT NULL OR next_at IS NOT NULL;
-- What `reject` may have to block, without reading the scores under the threshold.
CREATE INDEX media_scores_flagged ON fhost.media_scores (score, digest)
    WHERE score IS NOT NULL AND allowed_at IS NULL;
