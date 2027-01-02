-- The code of `/<type>/<code>`, the address an upload answers with. Links made before this, and
-- imported ones, have none until the same file is uploaded again under the same name.
ALTER TABLE fhost.links ADD COLUMN short_code text COLLATE "C" UNIQUE
    CHECK (short_code ~ '^[A-Za-z0-9][A-Za-z0-9_-]{9}[A-Za-z0-9]$');
