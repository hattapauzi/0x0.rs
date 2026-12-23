CREATE TABLE fhost.generation_facts (
    generation uuid PRIMARY KEY REFERENCES fhost.generations (generation),
    revision integer NOT NULL CHECK (revision > 0),
    byte_kind text NOT NULL CHECK (byte_kind IN ('text', 'binary')),
    byte_class text NOT NULL CHECK (
        byte_class <> 'legacy'
        AND byte_class ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'
        AND (byte_class <> 'text' OR byte_kind = 'text')
        AND (byte_class <> 'binary' OR byte_kind = 'binary')
    ),
    media_kind text CHECK (media_kind IN ('image', 'video', 'audio')),
    media_width integer CHECK (media_width > 0),
    media_height integer CHECK (media_height > 0),
    media_duration_ms bigint CHECK (media_duration_ms >= 0),
    CHECK (
        (media_kind IS NULL AND media_width IS NULL AND media_height IS NULL AND media_duration_ms IS NULL)
        OR (media_kind = 'image' AND media_width IS NOT NULL AND media_height IS NOT NULL AND media_duration_ms IS NULL)
        OR (media_kind = 'video' AND media_width IS NOT NULL AND media_height IS NOT NULL)
        OR (media_kind = 'audio' AND media_width IS NULL AND media_height IS NULL)
    )
);
