-- The scrub's age cutoff; without it a run with nothing to delete reads every row.
CREATE INDEX link_attribution_created_idx
    ON fhost.link_attribution (created_at, link_id);
