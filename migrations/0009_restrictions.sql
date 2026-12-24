ALTER TABLE fhost.payloads
    ADD COLUMN subject_id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN purge_pending boolean NOT NULL DEFAULT false;

ALTER TABLE fhost.payloads
    ADD CONSTRAINT payloads_subject_id_unique UNIQUE (subject_id);

ALTER TABLE fhost.links
    ADD COLUMN subject_id uuid NOT NULL DEFAULT gen_random_uuid();

ALTER TABLE fhost.links
    ADD CONSTRAINT links_subject_id_unique UNIQUE (subject_id);

CREATE TABLE fhost.restrictions (
    id uuid PRIMARY KEY,
    scope text NOT NULL CHECK (scope IN ('link', 'digest')),
    source text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'scanner')),
    kind text NOT NULL CHECK (
        (source = 'manual' AND scope = 'link' AND kind IN ('link_remove'))
        OR (source = 'manual' AND scope = 'digest' AND kind IN ('quarantine', 'ban'))
        OR (source = 'scanner' AND scope = 'digest' AND kind IN ('malware', 'nsfw'))
    ),
    digest bytea NOT NULL REFERENCES fhost.payloads (digest),
    link_id text REFERENCES fhost.links (id),
    canonical_name text COLLATE "C",
    extension text COLLATE "C",
    reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{1,63}$'),
    created_by_kind text NOT NULL CHECK (created_by_kind IN ('staff', 'system')),
    created_by uuid REFERENCES fhost.staff_accounts (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    lifted_by_kind text CHECK (lifted_by_kind IS NULL OR lifted_by_kind IN ('staff', 'system')),
    lifted_by uuid REFERENCES fhost.staff_accounts (id),
    lifted_at timestamptz CHECK (lifted_at IS NULL OR (isfinite(lifted_at) AND lifted_at >= created_at)),
    lift_reason text CHECK (lift_reason IS NULL OR lift_reason ~ '^[a-z][a-z0-9_]{1,63}$'),
    CHECK (
        (created_by_kind = 'system' AND created_by IS NULL)
        OR (created_by_kind = 'staff' AND created_by IS NOT NULL)
    ),
    CHECK (
        (lifted_at IS NULL AND lifted_by_kind IS NULL AND lifted_by IS NULL AND lift_reason IS NULL)
        OR (lifted_at IS NOT NULL AND lifted_by_kind IS NOT NULL AND lift_reason IS NOT NULL AND (
            (lifted_by_kind = 'system' AND lifted_by IS NULL)
            OR (lifted_by_kind = 'staff' AND lifted_by IS NOT NULL)
        ))
    ),
    CHECK (
        (scope = 'link' AND link_id IS NOT NULL AND canonical_name IS NOT NULL AND extension IS NOT NULL)
        OR (scope = 'digest' AND link_id IS NULL AND canonical_name IS NULL AND extension IS NULL)
    )
);

CREATE UNIQUE INDEX restrictions_active_link_kind
    ON fhost.restrictions (link_id, kind)
    WHERE lifted_at IS NULL AND scope = 'link';

CREATE UNIQUE INDEX restrictions_active_digest_kind
    ON fhost.restrictions (digest, kind)
    WHERE lifted_at IS NULL AND scope = 'digest';

CREATE INDEX restrictions_digest_active_idx
    ON fhost.restrictions (digest, scope, kind)
    WHERE lifted_at IS NULL;

CREATE INDEX restrictions_link_name_active_idx
    ON fhost.restrictions (digest, extension, canonical_name)
    WHERE lifted_at IS NULL AND scope = 'link';

-- Backfill existing v0.3/v0.4 marked rows as durable restrictions without clearing denials.
INSERT INTO fhost.restrictions (
    id, scope, source, kind, digest, link_id, canonical_name, extension,
    reason, created_by_kind, created_by
)
SELECT
    gen_random_uuid(),
    'link',
    'manual',
    'link_remove',
    l.digest,
    l.id,
    l.canonical_name,
    l.extension,
    'administration',
    'system',
    NULL
FROM fhost.links l
WHERE l.restricted = true;

INSERT INTO fhost.restrictions (
    id, scope, source, kind, digest, link_id, canonical_name, extension,
    reason, created_by_kind, created_by
)
SELECT
    gen_random_uuid(),
    'digest',
    'manual',
    'ban',
    p.digest,
    NULL,
    NULL,
    NULL,
    'administration',
    'system',
    NULL
FROM fhost.payloads p
WHERE p.blocked = true;
