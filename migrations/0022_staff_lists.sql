-- Staff file lists (`newest`, `unchecked`, `blocked`), the reviewed mark, and whole-file
-- history.
CREATE TABLE fhost.reviews (
    digest bytea PRIMARY KEY REFERENCES fhost.payloads (digest),
    scan_failure text CHECK (scan_failure IN ('scanner', 'limit', 'storage')),
    nsfw_failure text CHECK (nsfw_failure IN ('scorer', 'decoder', 'unsupported', 'limit', 'storage')),
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(reviewed_at)),
    CHECK (scan_failure IS NOT NULL OR nsfw_failure IS NOT NULL)
);

-- Unchecked files: walk failed scans and scores by digest.
CREATE INDEX scans_failure_digest
    ON fhost.scans (digest)
    WHERE failure IS NOT NULL;

CREATE INDEX media_scores_failure_digest
    ON fhost.media_scores (digest)
    WHERE failure IS NOT NULL;

-- Stored ordinary copies, newest first.
CREATE INDEX generations_newest_ordinary
    ON fhost.generations (lease_until, generation)
    WHERE state = 'present' AND zone = 'ordinary';

-- Active digest restrictions, newest first (`blocked` list).
CREATE INDEX restrictions_active_digest_newest
    ON fhost.restrictions (created_at, id)
    WHERE scope = 'digest' AND lifted_at IS NULL;

-- All restrictions of a digest (lifted too), for file history.
CREATE INDEX restrictions_digest_idx
    ON fhost.restrictions (digest);
