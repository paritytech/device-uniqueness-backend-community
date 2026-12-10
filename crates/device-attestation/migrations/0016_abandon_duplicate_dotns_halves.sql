-- One device name per account, for rows stored before the writer enforced it.
--
-- The writer used to read `PeopleLite::AlreadyRegistered` as "this row
-- landed", so a second claim for an account that already had its device name
-- could reach ASSIGNED, and the dotNS lane then reserved its label on Asset
-- Hub as a second name. The writer no longer does that, but a duplicate that
-- reached ASSIGNED before this release and whose dotNS half is still open
-- would still be submitted. This closes those halves, once, at deploy.
--
-- A row's open dotNS half (PENDING or RETRY_AFTER) is ABANDONED when another
-- ASSIGNED row for the same account already holds the account's name on Asset
-- Hub or can still put it there: that row's dotNS half is RESERVED or in
-- flight (SUBMITTING), or it is open too and that row was stored first. People
-- registers a candidate once, and the first claim is the one that registration
-- belongs to. A row whose own dotNS half is dead (FAILED_TERMINAL, EXPIRED,
-- ABANDONED) or absent never closes another's: it will never put a name on
-- Asset Hub, so closing the other would leave the account with none. Rows
-- already reserved are left alone: a second name already on Asset Hub is not
-- something this backend can take back. People `status` is not touched.
UPDATE username_reservations AS r
SET dotns_status = 'ABANDONED',
    dotns_last_error = 'duplicate claim: the candidate already holds a device name; '
        || 'dotNS reservation never attempted',
    dotns_not_before = NULL,
    updated_at = now()
WHERE r.status = 'ASSIGNED'
  AND r.dotns_status IN ('PENDING', 'RETRY_AFTER')
  AND EXISTS (
      SELECT 1 FROM username_reservations AS o
      WHERE o.candidate_key = r.candidate_key
        AND o.id <> r.id
        AND o.status = 'ASSIGNED'
        AND (o.dotns_status IN ('RESERVED', 'SUBMITTING')
             OR (o.dotns_status IN ('PENDING', 'RETRY_AFTER')
                 AND (o.created_at, o.id) < (r.created_at, r.id)))
  );
