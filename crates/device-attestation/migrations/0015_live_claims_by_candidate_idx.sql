-- One device name per account: intake answers a claim for a candidate that
-- already holds a live claim (any status but FAILED_TERMINAL) with that claim
-- instead of a second one (`outbox::live_claim_of`), and on a People runtime
-- without usernames the writer never assigns a People row while another row
-- for the same candidate is ASSIGNED (`outbox::other_assigned_name`).
--
-- An account is matched by its 32 bytes, not by how the client spelled it:
-- SS58 encodes one account differently under every network prefix, and intake
-- accepts any prefix, so comparing `candidate_account_id` as text would let the
-- same account claim twice under two prefixes. `candidate_key` is the account
-- as `0x` + 64 hex digits. A stored value that does not decode as SS58 (only
-- test fixtures write those; intake validates every candidate) keys as itself.
--
-- The decode needs no checksum check (intake checked it), so it is plain
-- base58: a 1-byte network prefix makes 35 bytes, a 2-byte one 36, with the
-- account after the prefix and the 2-byte checksum last. Callers key a
-- candidate through this same function (`COALESCE(ss58_account_key($1), $1)`),
-- so the column and every lookup agree by construction.
CREATE FUNCTION ss58_account_key(address TEXT) RETURNS TEXT
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
    alphabet CONSTANT TEXT := '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    n NUMERIC := 0;
    digit INT;
    raw BYTEA := ''::BYTEA;
    i INT;
BEGIN
    IF length(address) > 64 THEN
        RETURN NULL;
    END IF;
    FOR i IN 1..length(address) LOOP
        digit := strpos(alphabet, substr(address, i, 1)) - 1;
        IF digit < 0 THEN
            RETURN NULL;
        END IF;
        n := n * 58 + digit;
    END LOOP;
    WHILE n > 0 LOOP
        raw := set_byte('\x00'::BYTEA, 0, mod(n, 256)::INT) || raw;
        n := div(n, 256);
    END LOOP;
    -- Each leading '1' is a leading zero byte (network prefix 0).
    i := 1;
    WHILE i <= length(address) AND substr(address, i, 1) = '1' LOOP
        raw := '\x00'::BYTEA || raw;
        i := i + 1;
    END LOOP;
    RETURN CASE length(raw)
        WHEN 35 THEN '0x' || encode(substring(raw FROM 2 FOR 32), 'hex')
        WHEN 36 THEN '0x' || encode(substring(raw FROM 3 FOR 32), 'hex')
    END;
END
$$;

ALTER TABLE username_reservations
    ADD COLUMN candidate_key TEXT NOT NULL GENERATED ALWAYS AS
        (COALESCE(ss58_account_key(candidate_account_id), candidate_account_id)) STORED;

-- Both reads look a candidate up on every claim, so they read this index
-- instead of the table. FAILED_TERMINAL rows never answer for a candidate, so
-- they are left out of it.
--
-- Deliberately not UNIQUE: accounts that already hold two names from before
-- this check would fail the migration, and the intake check runs under a
-- per-candidate advisory lock (`outbox::insert_capped`) anyway.
CREATE INDEX username_reservations_live_by_candidate_idx
    ON username_reservations (candidate_key)
    WHERE status <> 'FAILED_TERMINAL';
