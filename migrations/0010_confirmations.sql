-- Single-use, short-lived previews shared across replicas. `operation` holds only the
-- action name, opaque IDs and a requested hold: never addresses, names, digests or secrets.
-- `impact_hash` fingerprints the exact affected set the preview reported.
CREATE TABLE fhost.action_confirmations (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES fhost.staff_accounts (id),
    session_id uuid NOT NULL REFERENCES fhost.staff_sessions (id) ON DELETE CASCADE,
    operation text NOT NULL CHECK (char_length(operation) BETWEEN 1 AND 8192),
    reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{1,63}$'),
    hold_until timestamptz CHECK (hold_until IS NULL OR isfinite(hold_until)),
    impact_hash bytea NOT NULL CHECK (octet_length(impact_hash) = 32),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > created_at),
    consumed_at timestamptz CHECK (consumed_at IS NULL OR isfinite(consumed_at))
);

CREATE INDEX action_confirmations_expiry_idx ON fhost.action_confirmations (expires_at);
