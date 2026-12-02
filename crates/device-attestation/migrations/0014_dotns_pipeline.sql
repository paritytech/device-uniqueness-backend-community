-- The pipelined dotNS lane (docs/architecture.md; "The pipelined dotNS lane"
-- in docs/operations.md) keeps several Asset Hub transactions in flight and
-- settles a row whose transaction ended without a verdict from chain evidence
-- alone. That needs, per row, what the evidence is read against:
--
--   dotns_nonce          -> the signer nonce the row's transaction was signed
--                           at. The transaction is decided once the signer's
--                           finalized nonce is past it.
--   dotns_birth_block    -> the block its mortality counts from. It can only be
--                           included in birth .. birth + mortality period, so
--                           that range is where the sweep looks for it.
--   dotns_included_block -> the best block a watch last saw it in, as 0x hex.
--                           A hint for the sweep; cleared at each broadcast.
--   dotns_calls          -> how many reserve_name calls the transaction
--                           carried: 1 is a bare call, more a force_batch. The
--                           sweep reads its verdict accordingly, even after
--                           some of its rows have moved on.
--
-- All four are NULL on rows written before this migration, which the sweep
-- releases by the older rule.
ALTER TABLE username_reservations
    ADD COLUMN dotns_nonce          BIGINT,
    ADD COLUMN dotns_birth_block    BIGINT,
    ADD COLUMN dotns_included_block TEXT,
    ADD COLUMN dotns_calls          SMALLINT;
