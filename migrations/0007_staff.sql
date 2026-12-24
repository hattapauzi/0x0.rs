CREATE TABLE fhost.staff_accounts (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    role text NOT NULL CHECK (role IN ('admin', 'moderator')),
    password_hash text NOT NULL CHECK (char_length(password_hash) BETWEEN 1 AND 512),
    enabled boolean NOT NULL DEFAULT true,
    auth_revision bigint NOT NULL DEFAULT 1 CHECK (auth_revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(updated_at))
);

CREATE TABLE fhost.staff_sessions (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES fhost.staff_accounts (id),
    verifier_hash bytea NOT NULL UNIQUE CHECK (octet_length(verifier_hash) = 32),
    csrf_token text NOT NULL CHECK (char_length(csrf_token) BETWEEN 32 AND 128),
    auth_revision bigint NOT NULL CHECK (auth_revision > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    revoked_at timestamptz CHECK (revoked_at IS NULL OR isfinite(revoked_at))
);

CREATE INDEX staff_sessions_account_idx
    ON fhost.staff_sessions (account_id)
    WHERE revoked_at IS NULL;

CREATE INDEX staff_sessions_expiry_idx
    ON fhost.staff_sessions (expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE fhost.api_tokens (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    scope text NOT NULL CHECK (scope IN ('fetch')),
    verifier_hash bytea NOT NULL UNIQUE CHECK (octet_length(verifier_hash) = 32),
    created_by uuid NOT NULL REFERENCES fhost.staff_accounts (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    revoked_at timestamptz CHECK (revoked_at IS NULL OR isfinite(revoked_at)),
    revoked_by uuid REFERENCES fhost.staff_accounts (id)
);

CREATE INDEX api_tokens_active_idx
    ON fhost.api_tokens (created_at)
    WHERE revoked_at IS NULL;

CREATE TABLE fhost.staff_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(occurred_at)),
    actor_kind text NOT NULL CHECK (actor_kind IN ('staff', 'system')),
    actor_id uuid,
    subject_id uuid NOT NULL,
    action text NOT NULL CHECK (action ~ '^[a-z][a-z0-9_]{1,63}$'),
    reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{1,63}$'),
    CHECK (
        (actor_kind = 'system' AND actor_id IS NULL)
        OR (actor_kind = 'staff' AND actor_id IS NOT NULL)
    )
);

CREATE INDEX staff_audit_occurred_idx ON fhost.staff_audit (occurred_at DESC, seq DESC);
CREATE INDEX staff_audit_subject_idx ON fhost.staff_audit (subject_id, seq DESC);

CREATE FUNCTION fhost.forbid_staff_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'fhost.staff_audit is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER staff_audit_immutable
    BEFORE UPDATE OR DELETE ON fhost.staff_audit
    FOR EACH ROW EXECUTE FUNCTION fhost.forbid_staff_audit_mutation();
