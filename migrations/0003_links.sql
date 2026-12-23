ALTER TABLE fhost.generations ADD UNIQUE (digest, generation);

CREATE TABLE fhost.payloads (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    size bigint CHECK (size > 0),
    kind text CHECK (kind IN ('text', 'binary')),
    generation uuid,
    blocked boolean NOT NULL DEFAULT false,
    CHECK ((size IS NULL) = (kind IS NULL)),
    CHECK (generation IS NULL OR size IS NOT NULL),
    FOREIGN KEY (digest, generation) REFERENCES fhost.generations (digest, generation)
);

CREATE TABLE fhost.links (
    id text PRIMARY KEY,
    digest bytea NOT NULL REFERENCES fhost.payloads (digest),
    canonical_name text COLLATE "C" NOT NULL,
    extension text COLLATE "C" NOT NULL,
    state text NOT NULL CHECK (state IN ('active', 'expired')),
    restricted boolean NOT NULL DEFAULT false,
    expires_at timestamptz CHECK (isfinite(expires_at))
);

CREATE UNIQUE INDEX links_active_name ON fhost.links (digest, extension, canonical_name)
    WHERE state = 'active';
