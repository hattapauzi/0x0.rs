-- Whether pictures and videos are scored for NSFW content, and whether a high score keeps
-- them from being published. A table of its own: a new revision of `scan_policies` would
-- make every malware result due again. `0x0 policy apply` appends rows; the newest wins,
-- and no row means off.
CREATE TABLE fhost.nsfw_policies (
    revision integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mode text NOT NULL CHECK (mode IN ('off', 'detect', 'reject')),
    -- `real` on both sides: 0.01 as a double is larger than 0.01 as a real.
    threshold real NOT NULL CHECK (threshold BETWEEN 0.01::real AND 1),
    frame_seconds integer NOT NULL CHECK (frame_seconds BETWEEN 1 AND 600),
    max_frames integer NOT NULL CHECK (max_frames BETWEEN 4 AND 600),
    max_bytes bigint NOT NULL CHECK (max_bytes > 0),
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(activated_at))
);

-- One row per digest: the running lease, the last score, the last failure and whether
-- staff allowed it.
CREATE TABLE fhost.media_scores (
    digest bytea PRIMARY KEY REFERENCES fhost.payloads (digest),
    lease_token uuid,
    lease_until timestamptz CHECK (isfinite(lease_until)),
    model text CHECK (model ~ '^[0-9a-f]{64}$'),
    -- The sampling the score was taken with.
    frame_seconds integer CHECK (frame_seconds BETWEEN 1 AND 600),
    max_frames integer CHECK (max_frames BETWEEN 4 AND 600),
    -- The highest of the frames' scores. NaN is greater than 1 here, so it is refused.
    score real CHECK (score BETWEEN 0 AND 1),
    frames integer CHECK (frames BETWEEN 1 AND 600),
    -- When the flagged frames are on screen, in milliseconds.
    flagged_ms bigint[] CHECK (cardinality(flagged_ms) <= 600 AND array_ndims(flagged_ms) = 1
        AND array_position(flagged_ms, NULL) IS NULL AND 0 <= ALL (flagged_ms)),
    scored_at timestamptz CHECK (isfinite(scored_at)),
    failure text CHECK (failure IN ('scorer', 'decoder', 'unsupported', 'limit', 'storage')),
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    -- The policy revision a failure was found under: a file that is unsupported or too
    -- large waits for the next one.
    failed_revision integer,
    next_at timestamptz CHECK (isfinite(next_at)),
    allowed_at timestamptz CHECK (isfinite(allowed_at)),
    CHECK ((lease_token IS NULL) = (lease_until IS NULL)),
    CHECK (num_nulls(model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
        IN (0, 7))
);

-- What counts as media by a link's name. `nsfw::MEDIA_EXTENSIONS` is the same list.
CREATE FUNCTION fhost.media_extensions() RETURNS text[] LANGUAGE sql IMMUTABLE PARALLEL SAFE
RETURN ARRAY[
    '.jpg', '.jpeg', '.jpe', '.jfif', '.png', '.apng', '.gif', '.webp', '.avif', '.avifs',
    '.heic', '.heics', '.heif', '.heifs', '.jxl', '.jp2', '.bmp', '.ico', '.tif', '.tiff',
    '.mp4', '.m4v', '.webm', '.mkv', '.mov', '.qt', '.avi', '.wmv', '.flv', '.mpg', '.mpeg',
    '.ogv', '.3gp', '.3g2', '.m2ts'
];

-- Media by what inspection detected (the formats of `media::is_media_format_token`, and
-- those only named so that they need a score) or by the last suffix of the name. Either
-- may be unknown.
CREATE FUNCTION fhost.is_media(byte_class text, extension text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
RETURN coalesce(byte_class IN ('jpeg', 'png', 'gif', 'webp', 'mp4', 'webm',
        'ftyp', 'ebml', 'bmp', 'ico', 'tiff', 'jxl'), false)
    OR coalesce(lower(substring(extension FROM '\.[^.]*$')) = ANY (fhost.media_extensions()),
        false);

-- Stored bytes under a link's name: media by the name, by a score, or by what inspection
-- detected in any copy of them. A score keeps content media under any name; a failure does
-- not: a stranger can cause one by uploading another's text under a picture's name. The
-- stored copy may have no facts, and a newer upload's copy is already marked for removal
-- when its link goes in. Publishing and serving both ask here. PL/pgSQL keeps the plan.
CREATE FUNCTION fhost.is_media_content(content bytea, extension text) RETURNS boolean
    LANGUAGE plpgsql STABLE AS $$
BEGIN
    RETURN fhost.is_media(NULL, extension)
        OR EXISTS (SELECT 1 FROM fhost.media_scores s
            WHERE s.digest = content AND s.score IS NOT NULL)
        OR EXISTS (SELECT 1 FROM fhost.generations g
            JOIN fhost.generation_facts f ON f.generation = g.generation
            WHERE g.digest = content AND fhost.is_media(f.byte_class, NULL));
END
$$;

-- Under `reject`, holds every server to the policy, including one that predates it: a new
-- or revived link to media, other bytes or another extension for one, or a longer life,
-- needs a score at or below the threshold taken with the current sampling, an allowance by
-- staff, or a finding under this policy that the file itself cannot be checked. Which
-- model is current only the scorer's client knows. SQLSTATE ZS002.
-- The malware trigger (0017) fires first, by name, and an allowance does not reach it.
CREATE FUNCTION fhost.require_score() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    policy fhost.nsfw_policies;
    known fhost.media_scores;
BEGIN
    -- SCAN_POLICY_LOCK, as in `fhost.require_scan`: `policy apply` takes it exclusively,
    -- so this transaction commits before a new policy or is judged by it.
    PERFORM pg_advisory_xact_lock_shared(7418293105912350);
    SELECT * INTO policy FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1;
    IF policy.mode IS DISTINCT FROM 'reject' THEN
        RETURN NEW;
    END IF;
    SELECT * INTO known FROM fhost.media_scores WHERE digest = NEW.digest;
    IF known.allowed_at IS NULL
        AND (known.score <= policy.threshold AND known.frame_seconds = policy.frame_seconds
            AND known.max_frames = policy.max_frames) IS NOT TRUE
        AND (known.failure IN ('unsupported', 'limit', 'decoder')
            AND known.failed_revision = policy.revision
            -- An older model's score still counts.
            AND (known.score > policy.threshold AND known.frame_seconds = policy.frame_seconds
                AND known.max_frames = policy.max_frames) IS NOT TRUE) IS NOT TRUE
        AND fhost.is_media_content(NEW.digest, NEW.extension)
    THEN
        RAISE EXCEPTION 'content has not passed NSFW scoring' USING ERRCODE = 'ZS002';
    END IF;
    RETURN NEW;
END
$$;

-- As for scans, creating a trigger locks `links` only briefly.
CREATE TRIGGER links_publish_scored BEFORE INSERT ON fhost.links
    FOR EACH ROW WHEN (NEW.state = 'active')
    EXECUTE FUNCTION fhost.require_score();

CREATE TRIGGER links_update_scored BEFORE UPDATE ON fhost.links
    FOR EACH ROW WHEN (NEW.state = 'active'
        AND (OLD.state <> 'active' OR NEW.digest <> OLD.digest OR NEW.extension <> OLD.extension
            OR coalesce(NEW.expires_at, 'infinity') > coalesce(OLD.expires_at, 'infinity')))
    EXECUTE FUNCTION fhost.require_score();
