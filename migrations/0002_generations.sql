CREATE TABLE fhost.generations (
    generation uuid PRIMARY KEY,
    storage_key text NOT NULL UNIQUE CHECK (storage_key = 'private/' || generation::text),
    zone text NOT NULL,
    state text NOT NULL CHECK (state IN ('pending', 'verified', 'present', 'deleting', 'absent')),
    owner_token uuid NOT NULL,
    lease_until timestamptz NOT NULL CHECK (isfinite(lease_until)),
    digest bytea CHECK (octet_length(digest) = 32),
    size bigint CHECK (size > 0),
    CHECK ((digest IS NULL) = (size IS NULL)),
    CHECK (state NOT IN ('verified', 'present') OR digest IS NOT NULL)
);
