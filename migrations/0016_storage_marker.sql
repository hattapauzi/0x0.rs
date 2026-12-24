-- The object that marks the configured storage as this database's.
CREATE TABLE fhost.storage_marker (
    id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    marker uuid NOT NULL
);
