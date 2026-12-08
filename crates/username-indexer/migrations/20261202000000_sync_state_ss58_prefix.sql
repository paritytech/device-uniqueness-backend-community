-- SS58 prefix the projection's `account_id_ss58` column was rendered with.
--
-- The prefix used to come from the vendored metadata, so it could only change
-- together with `DUB_NETWORK` — and therefore with the chain, which the
-- genesis guard already rebuilds on. It is now `PEOPLE_SS58_PREFIX`, a setting
-- that can change on its own: correcting a wrong value would match the stored
-- genesis, resume incrementally, and leave every untouched row rendered with
-- the old prefix for good. Stamping the prefix next to the genesis lets boot
-- rebuild the projection when the two disagree.
--
-- Nullable and not backfilled, for the same reason as `genesis_hash`: NULL
-- means "rendered before the guard existed" and is adopted, stamped with the
-- configured prefix, rather than condemning every live projection to a rebuild.
ALTER TABLE sync_state
    ADD COLUMN ss58_prefix INTEGER
    CONSTRAINT sync_state_ss58_prefix_range
    CHECK (ss58_prefix IS NULL OR ss58_prefix BETWEEN 0 AND 16383);
