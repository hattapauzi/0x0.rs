-- Ephemeral shared rate-limit state. UNLOGGED tables are truncated on
-- PostgreSQL crash and lazily re-initialized on the next admission.

CREATE UNLOGGED TABLE fhost.rate_epochs (
    epoch bigint PRIMARY KEY CHECK (epoch > 0),
    secret bytea NOT NULL CHECK (octet_length(secret) = 32),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    rotate_after timestamptz NOT NULL CHECK (isfinite(rotate_after)),
    retain_until timestamptz CHECK (retain_until IS NULL OR isfinite(retain_until))
);

CREATE UNIQUE INDEX rate_epochs_current ON fhost.rate_epochs ((1)) WHERE retain_until IS NULL;

CREATE UNLOGGED TABLE fhost.rate_scopes (
    scope smallint PRIMARY KEY,
    key_count integer NOT NULL DEFAULT 0 CHECK (key_count >= 0)
);

CREATE UNLOGGED TABLE fhost.rate_windows (
    scope smallint NOT NULL,
    key_hmac bytea NOT NULL CHECK (octet_length(key_hmac) = 32),
    starts integer NOT NULL CHECK (starts >= 0),
    bytes bigint NOT NULL CHECK (bytes >= 0),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    PRIMARY KEY (scope, key_hmac)
);

CREATE INDEX rate_windows_scope_expiry ON fhost.rate_windows (scope, expires_at);

CREATE UNLOGGED TABLE fhost.rate_leases (
    slot_id uuid PRIMARY KEY,
    scope smallint NOT NULL,
    key_hmac bytea NOT NULL CHECK (octet_length(key_hmac) = 32),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at))
);

CREATE INDEX rate_leases_scope_expiry ON fhost.rate_leases (scope, expires_at);
CREATE INDEX rate_leases_key_expiry ON fhost.rate_leases (scope, key_hmac, expires_at);
