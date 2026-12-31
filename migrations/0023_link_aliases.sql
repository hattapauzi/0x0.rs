-- Other addresses of a link, written by `0x0 import`: old short links, and full links whose
-- content was already here under the same name.
CREATE TABLE fhost.link_aliases (
    alias text COLLATE "C" NOT NULL CHECK (alias ~ '^[A-Za-z0-9_-]{1,64}$'),
    extension text COLLATE "C" NOT NULL CHECK (
        octet_length(extension) <= 9 AND extension ~ '^(\.[A-Za-z0-9_-]+)+$'),
    link_id text NOT NULL REFERENCES fhost.links (id) ON DELETE CASCADE,
    PRIMARY KEY (alias, extension)
);

CREATE INDEX link_aliases_link_idx ON fhost.link_aliases (link_id);
