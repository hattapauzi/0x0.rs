-- A file list counts each file's links, and until now read all of `links` once per file.
-- Writes to `links` wait while this is built.
CREATE INDEX links_digest ON fhost.links (digest);
