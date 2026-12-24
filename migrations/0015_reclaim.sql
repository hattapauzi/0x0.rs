-- Uploads of a running server keep writing while this runs. Take every lock the indexes
-- need before building any, in the order an upload writes (links, then generations), so
-- that the two cannot deadlock. Writers wait until the migration commits; readers do not.
LOCK TABLE fhost.links, fhost.restrictions, fhost.generations IN SHARE MODE;
-- Reclaim pages unfinished generations by primary key; the recovery index is
-- ordered by lease time, which a row changes as it is processed.
CREATE INDEX generations_recovery_id ON fhost.generations (generation)
    WHERE state IN ('pending', 'verified', 'deleting') OR (state = 'absent' AND sweep_pending);
-- Expiring and then forgetting links, oldest first.
CREATE INDEX links_active_expiry ON fhost.links (expires_at) WHERE state = 'active';
CREATE INDEX links_forgettable ON fhost.links (expires_at)
    WHERE state = 'expired' AND NOT purged AND NOT restricted;
-- Each deleted link is checked against every restriction naming it, lifted ones too.
CREATE INDEX restrictions_link_idx ON fhost.restrictions (link_id) WHERE link_id IS NOT NULL;
