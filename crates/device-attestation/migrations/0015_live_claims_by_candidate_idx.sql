-- One device name per account: intake answers a claim for a candidate that
-- already holds a live claim (any status but FAILED_TERMINAL) with that claim
-- instead of a second one, and the writer never assigns a People row while
-- another row for the same candidate is ASSIGNED (`outbox::live_claim_of`,
-- `outbox::other_assigned_name`). Both look a candidate up on every claim, so
-- they read this index instead of the table. FAILED_TERMINAL rows never
-- answer for a candidate, so they are left out of it.
--
-- Deliberately not UNIQUE: accounts that already hold two names from before
-- this check would fail the migration, and the intake check runs under a
-- per-candidate advisory lock (`outbox::insert_capped`) anyway.
CREATE INDEX username_reservations_live_by_candidate_idx
    ON username_reservations (candidate_account_id)
    WHERE status <> 'FAILED_TERMINAL';
