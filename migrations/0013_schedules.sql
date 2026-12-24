-- The latest interval of each kind that a job was queued for.
CREATE TABLE fhost.job_schedules (
    kind text PRIMARY KEY
        CHECK (kind IN ('reclaim', 'attribution', 'bans', 'purges', 'housekeeping')),
    last_interval timestamptz CHECK (isfinite(last_interval))
);
