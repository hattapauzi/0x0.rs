-- Ref changes and extensions of protection for digest-bearing rows take the
-- payload lock before the generation lock. NULL means no protection.
ALTER TABLE fhost.generations
    ADD COLUMN hold_until timestamptz CHECK (isfinite(hold_until)),
    ADD COLUMN operation_until timestamptz CHECK (isfinite(operation_until)),
    ADD COLUMN delete_token uuid CHECK (delete_token IS NULL OR state IN ('deleting', 'absent')),
    ADD COLUMN delete_failures smallint NOT NULL DEFAULT 0 CHECK (delete_failures BETWEEN 0 AND 7),
    ADD COLUMN sweep_pending boolean NOT NULL DEFAULT true;

-- For deleting/absent rows lease_until is the next claim or retry time.
CREATE INDEX generations_recovery_lease ON fhost.generations (lease_until, generation)
    WHERE state IN ('pending', 'verified', 'deleting') OR (state = 'absent' AND sweep_pending);
CREATE INDEX generations_present ON fhost.generations (generation) WHERE state = 'present';
CREATE INDEX links_recovery_expiry ON fhost.links (digest, expires_at) WHERE state = 'active';
