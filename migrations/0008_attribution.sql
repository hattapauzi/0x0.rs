CREATE TABLE fhost.network_policy (
    id smallint PRIMARY KEY CHECK (id = 1)
);

INSERT INTO fhost.network_policy (id) VALUES (1);

CREATE TABLE fhost.network_bans (
    id uuid PRIMARY KEY,
    network cidr NOT NULL CHECK (family(network) = 4 OR NOT (network <<= '::ffff:0:0/96'::cidr)),
    reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{1,63}$'),
    created_by uuid NOT NULL REFERENCES fhost.staff_accounts (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    expires_at timestamptz CHECK (expires_at IS NULL OR (isfinite(expires_at) AND expires_at > created_at))
);

CREATE INDEX network_bans_network_idx
    ON fhost.network_bans USING gist (network inet_ops);

CREATE INDEX network_bans_expires_idx
    ON fhost.network_bans (expires_at)
    WHERE expires_at IS NOT NULL;

CREATE TABLE fhost.link_attribution (
    link_id text PRIMARY KEY REFERENCES fhost.links (id) ON DELETE CASCADE,
    client_ip inet NOT NULL CHECK (
        masklen(client_ip) = CASE WHEN family(client_ip) = 4 THEN 32 ELSE 128 END
        AND (family(client_ip) = 4 OR NOT (client_ip <<= '::ffff:0:0/96'::cidr))
    ),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    disclosure_until timestamptz NOT NULL CHECK (isfinite(disclosure_until) AND disclosure_until >= created_at)
);

CREATE INDEX link_attribution_client_ip_idx
    ON fhost.link_attribution USING gist (client_ip inet_ops);

CREATE INDEX link_attribution_expiry_idx
    ON fhost.link_attribution (disclosure_until, created_at, link_id);

CREATE FUNCTION fhost.forbid_link_attribution_update() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'fhost.link_attribution is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER link_attribution_immutable
    BEFORE UPDATE ON fhost.link_attribution
    FOR EACH ROW EXECUTE FUNCTION fhost.forbid_link_attribution_update();
