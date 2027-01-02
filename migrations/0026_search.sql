-- Search by file name. `pg_trgm` comes with PostgreSQL, and a database's owner may add it.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- The names' own collation knows upper and lower case in ASCII only.
CREATE INDEX links_name_search
    ON fhost.links USING gin ((canonical_name COLLATE "default") gin_trgm_ops);
