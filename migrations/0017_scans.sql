-- What must be checked before a file gets a link. `0x0 policy apply` appends rows; the
-- newest wins, and no row means that scanning was never configured.
CREATE TABLE fhost.scan_policies (
    revision integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    virus boolean NOT NULL,
    rescan_days integer NOT NULL CHECK (rescan_days BETWEEN 1 AND 30),
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(activated_at))
);

-- One row per digest: the running lease, the last results and the last failure.
CREATE TABLE fhost.scans (
    digest bytea PRIMARY KEY REFERENCES fhost.payloads (digest),
    lease_token uuid,
    lease_until timestamptz CHECK (isfinite(lease_until)),
    clean_at timestamptz CHECK (isfinite(clean_at)),
    clean_revision integer,
    engine text CHECK (engine ~ '^[A-Za-z0-9.+_-]{1,64}$'),
    signatures bigint CHECK (signatures >= 0),
    infected_at timestamptz CHECK (isfinite(infected_at)),
    detection text CHECK (detection ~ '^[A-Za-z0-9._:/+-]{1,128}$'),
    failure text CHECK (failure IN ('scanner', 'limit', 'storage')),
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    next_at timestamptz CHECK (isfinite(next_at)),
    CHECK ((lease_token IS NULL) = (lease_until IS NULL)),
    CHECK (num_nulls(clean_at, clean_revision, engine, signatures) IN (0, 4)),
    CHECK (detection IS NULL OR infected_at IS NOT NULL)
);

-- Holds every server to the policy, including one that predates it: a new or revived
-- link, other bytes for one, or a longer life for one, needs a clean result for its
-- bytes. Freshness, engine and revision are the upload gate's to judge. SQLSTATE ZS001
-- tells the refusal apart.
-- The policy read after the lock sees what `apply` committed because each statement takes
-- its own snapshot under READ COMMITTED, PostgreSQL's default.
CREATE FUNCTION fhost.require_scan() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- SCAN_POLICY_LOCK, as in src/catalog/scan.rs. `policy apply` takes it exclusively,
    -- so this transaction commits before a new policy or is judged by it.
    PERFORM pg_advisory_xact_lock_shared(7418293105912350);
    IF (SELECT virus FROM fhost.scan_policies ORDER BY revision DESC LIMIT 1)
        AND NOT EXISTS (
            SELECT 1 FROM fhost.scans
            WHERE digest = NEW.digest AND clean_at IS NOT NULL
                AND (infected_at IS NULL OR infected_at <= clean_at))
    THEN
        RAISE EXCEPTION 'content has not passed a malware scan' USING ERRCODE = 'ZS001';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER links_publish_scanned BEFORE INSERT ON fhost.links
    FOR EACH ROW WHEN (NEW.state = 'active')
    EXECUTE FUNCTION fhost.require_scan();

-- NULL never expires. Taking access away needs no scan.
CREATE TRIGGER links_update_scanned BEFORE UPDATE ON fhost.links
    FOR EACH ROW WHEN (NEW.state = 'active'
        AND (OLD.state <> 'active' OR NEW.digest <> OLD.digest
            OR coalesce(NEW.expires_at, 'infinity') > coalesce(OLD.expires_at, 'infinity')))
    EXECUTE FUNCTION fhost.require_scan();
