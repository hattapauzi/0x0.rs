-- The only queue for scheduled work. Rows never hold addresses, names,
-- digests, keys, tokens or driver error text; lease_token fences the owner.
CREATE TABLE fhost.jobs (
    id uuid PRIMARY KEY,
    kind text NOT NULL
        CHECK (kind IN ('reclaim', 'attribution', 'bans', 'purges', 'housekeeping')),
    state text NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'running', 'succeeded', 'failed')),
    run_after timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(run_after)),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_token uuid,
    lease_until timestamptz CHECK (isfinite(lease_until)),
    failure text CHECK (failure IN ('database', 'storage', 'internal')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    CHECK ((state = 'running') = (lease_token IS NOT NULL)),
    CHECK ((state = 'running') = (lease_until IS NOT NULL))
);

-- At most one unfinished job per kind, whichever process asks for it.
CREATE UNIQUE INDEX jobs_active_kind ON fhost.jobs (kind)
    WHERE state IN ('pending', 'running');
