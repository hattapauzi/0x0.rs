-- One row per confirmed purge of a content digest. The digest is the immutable target:
-- while `completed_at` is NULL its block cannot be lifted, so every generation holding
-- those bytes is to be destroyed. `payloads.purge_pending` mirrors the pending row.
CREATE TABLE fhost.purges (
    id uuid PRIMARY KEY,
    digest bytea NOT NULL REFERENCES fhost.payloads (digest),
    initiated_at timestamptz NOT NULL CHECK (isfinite(initiated_at)),
    completed_at timestamptz CHECK (completed_at IS NULL OR isfinite(completed_at))
);

CREATE UNIQUE INDEX purges_pending_digest ON fhost.purges (digest) WHERE completed_at IS NULL;
CREATE INDEX purges_digest_idx ON fhost.purges (digest, initiated_at);

-- A retired public identity: it answers as restricted for good, even once the digest
-- block is lifted, and the retained primary key keeps its ID from being issued again.
ALTER TABLE fhost.links ADD COLUMN purged boolean NOT NULL DEFAULT false;
