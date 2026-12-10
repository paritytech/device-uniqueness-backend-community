// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;

use device_attestation::chain::outbox::{
    self, InsertError, NewReservation, Status, FAILED_DISCRIMINATOR_HOLD,
};
use sqlx::PgPool;

async fn connect() -> PgPool {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate")
}

fn reservation(base: &str, digits: &str) -> NewReservation {
    NewReservation {
        account_id: "test-subject".to_string(),
        candidate_account_id: "test-candidate".to_string(),
        base: base.to_string(),
        digits: digits.to_string(),
        full_username: format!("{base}.{digits}"),
        candidate_signature: vec![1; 64],
        ring_vrf_key: vec![2; 32],
        proof_of_ownership: vec![3; 64],
        consumer_registration_signature: vec![4; 64],
        identifier_key: vec![5; 65],
        dotns_signature: None,
        dotns_signed_at: None,
        reserved_username: None,
        payload_version: 1,
    }
}

/// Put row `id` in `status`, as last updated `age` ago.
async fn set_status(pool: &PgPool, id: i64, status: Status, age: time::Duration) {
    sqlx::query(
        "UPDATE username_reservations \
         SET status = $1, updated_at = now() - make_interval(secs => $2::float8) \
         WHERE id = $3",
    )
    .bind(status.as_str())
    .bind(age.whole_seconds())
    .bind(id)
    .execute(pool)
    .await
    .expect("set status");
}

async fn clean(pool: &PgPool, base: &str) {
    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(base)
        .execute(pool)
        .await
        .expect("clean test rows");
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn rows_that_can_land_and_recent_failures_stay_allocated() {
    let pool = connect().await;
    let base = format!("allocationtest{}", std::process::id());
    let long_ago = FAILED_DISCRIMINATOR_HOLD * 2;

    for (digits, status, age) in [
        ("10", Status::Queued, long_ago),
        ("11", Status::Reserved, long_ago),
        ("12", Status::Submitting, long_ago),
        ("13", Status::Assigned, long_ago),
        ("14", Status::RetryAfter, long_ago),
        ("15", Status::FailedTerminal, time::Duration::ZERO),
        ("16", Status::FailedTerminal, long_ago),
    ] {
        let id = outbox::insert(&pool, &reservation(&base, digits))
            .await
            .expect("insert");
        set_status(&pool, id, status, age).await;
    }

    let allocated = outbox::allocated_discriminators(&pool, &base)
        .await
        .expect("read allocations");
    assert_eq!(
        allocated,
        BTreeSet::from([10, 11, 12, 13, 14, 15]),
        "a row that can still land holds its digits however old it is; a failed \
         row holds them only for FAILED_DISCRIMINATOR_HOLD"
    );

    clean(&pool, &base).await;
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_failed_row_does_not_block_its_username_being_claimed_again() {
    let pool = connect().await;
    let base = format!("reclaimtest{}", std::process::id());

    let failed = outbox::insert(&pool, &reservation(&base, "21"))
        .await
        .expect("first claim");
    set_status(
        &pool,
        failed,
        Status::FailedTerminal,
        FAILED_DISCRIMINATOR_HOLD * 2,
    )
    .await;

    let reclaimed = outbox::insert(&pool, &reservation(&base, "21"))
        .await
        .expect("a failed row leaves its username free to claim again");
    assert_ne!(reclaimed, failed);

    assert!(
        matches!(
            outbox::insert(&pool, &reservation(&base, "21")).await,
            Err(InsertError::Conflict)
        ),
        "two rows that can both still land never share a username"
    );

    clean(&pool, &base).await;
}

fn cap(n: u16) -> Option<std::num::NonZeroU16> {
    std::num::NonZeroU16::new(n)
}

/// [`reservation`], claimed by `subject`.
/// A claim by `subject` for an account of its own: one device name per
/// account, so claims that share a candidate are answered with the first.
fn claim(subject: &str, base: &str, digits: &str) -> NewReservation {
    NewReservation {
        account_id: subject.to_string(),
        candidate_account_id: format!("{subject}-{base}.{digits}"),
        ..reservation(base, digits)
    }
}

/// A claim by `subject` for the account `candidate`.
fn claim_for(candidate: &str, subject: &str, base: &str, digits: &str) -> NewReservation {
    NewReservation {
        candidate_account_id: candidate.to_string(),
        ..claim(subject, base, digits)
    }
}

async fn clean_subject(pool: &PgPool, subject: &str) {
    sqlx::query("DELETE FROM username_reservations WHERE account_id = $1")
        .bind(subject)
        .execute(pool)
        .await
        .expect("clean test rows");
}

fn is_capped(result: Result<i64, InsertError>) -> bool {
    matches!(result, Err(InsertError::TooManyOpenClaims))
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_subject_takes_no_more_open_claims_than_its_cap() {
    let pool = connect().await;
    let pid = std::process::id();
    let subject = format!("cap-subject-{pid}");
    let (base, other_base) = (format!("captest{pid}"), format!("captestother{pid}"));

    // The cap is the subject's across bases.
    let ids = [
        outbox::insert_capped(&pool, &claim(&subject, &base, "31"), None, cap(3)).await,
        outbox::insert_capped(&pool, &claim(&subject, &base, "32"), Some(1), cap(3)).await,
        outbox::insert_capped(&pool, &claim(&subject, &other_base, "31"), None, cap(3)).await,
    ]
    .map(|id| id.expect("under the cap"));
    assert!(
        is_capped(
            outbox::insert_capped(&pool, &claim(&subject, &other_base, "34"), Some(1), cap(3))
                .await
        ),
        "a fourth open claim is refused, on any base and on the queued lane too"
    );
    assert_eq!(outbox::open_claims(&pool, &subject).await.unwrap(), 3);

    // Somebody else's claims on the same base are unaffected: one subject
    // cannot use up a base's claims for everyone else.
    let bystander = format!("cap-bystander-{pid}");
    outbox::insert_capped(&pool, &claim(&bystander, &base, "40"), None, cap(3))
        .await
        .expect("the cap is per subject, not per base");

    // A claim that lands frees its slot.
    set_status(&pool, ids[0], Status::Assigned, time::Duration::ZERO).await;
    outbox::insert_capped(&pool, &claim(&subject, &base, "34"), None, cap(3))
        .await
        .expect("an assigned claim no longer counts");

    // A claim that fails keeps its slot while it keeps its discriminator, so
    // failing fast does not let one subject cycle more claims through.
    set_status(&pool, ids[1], Status::FailedTerminal, time::Duration::ZERO).await;
    assert!(
        is_capped(outbox::insert_capped(&pool, &claim(&subject, &base, "35"), None, cap(3)).await),
        "a failed claim inside FAILED_DISCRIMINATOR_HOLD still counts"
    );
    assert_eq!(outbox::open_claims(&pool, &subject).await.unwrap(), 3);
    set_status(
        &pool,
        ids[1],
        Status::FailedTerminal,
        FAILED_DISCRIMINATOR_HOLD * 2,
    )
    .await;
    outbox::insert_capped(&pool, &claim(&subject, &base, "35"), Some(1), cap(3))
        .await
        .expect("a failed claim past the hold no longer counts");
    assert!(is_capped(
        outbox::insert_capped(&pool, &claim(&subject, &base, "36"), None, cap(3)).await
    ));

    // No cap means no limit.
    outbox::insert_capped(&pool, &claim(&subject, &base, "36"), None, None)
        .await
        .expect("an uncapped insert ignores the count");

    clean_subject(&pool, &subject).await;
    clean_subject(&pool, &bystander).await;
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn concurrent_claims_never_exceed_the_cap() {
    let pool = connect().await;
    let pid = std::process::id();
    let subject = format!("cap-race-{pid}");
    let base = format!("capracetest{pid}");

    let attempts = (40..60u8).map(|digits| {
        let pool = pool.clone();
        let new = claim(&subject, &base, &digits.to_string());
        tokio::spawn(async move { outbox::insert_capped(&pool, &new, None, cap(5)).await })
    });
    let mut stored = 0;
    let mut refused = 0;
    for attempt in attempts {
        match attempt.await.expect("task") {
            Ok(_) => stored += 1,
            Err(InsertError::TooManyOpenClaims) => refused += 1,
            Err(e) => panic!("unexpected insert error: {e}"),
        }
    }
    assert_eq!((stored, refused), (5, 15));
    assert_eq!(outbox::open_claims(&pool, &subject).await.unwrap(), 5);

    clean_subject(&pool, &subject).await;
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_refused_claim_leaves_the_callers_transaction_usable() {
    let pool = connect().await;
    let pid = std::process::id();
    let subject = format!("cap-tx-{pid}");
    let base = format!("captxtest{pid}");
    outbox::insert_capped(&pool, &claim(&subject, &base, "51"), None, cap(1))
        .await
        .expect("first claim");

    let mut tx = pool.begin().await.expect("begin");
    assert!(is_capped(
        outbox::insert_capped(&mut *tx, &claim(&subject, &base, "52"), None, cap(1)).await
    ));
    // The refusal rolled back only its savepoint.
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut *tx)
        .await
        .expect("the outer transaction is still usable");
    assert_eq!(one, 1);
    tx.commit().await.expect("commit");

    clean_subject(&pool, &subject).await;
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_candidate_with_a_live_claim_is_answered_with_it() {
    let pool = connect().await;
    let pid = std::process::id();
    let (subject, other_subject) = (format!("cand-subject-{pid}"), format!("cand-other-{pid}"));
    let base = format!("candtest{pid}");
    let candidate = format!("cand-account-{pid}");

    let first = outbox::insert_capped(
        &pool,
        &claim_for(&candidate, &subject, &base, "61"),
        None,
        cap(3),
    )
    .await
    .expect("the candidate's first claim");

    // A client re-sending its claim after a lost response, asking for the
    // next digit as an app does after a 409: answered with the first claim.
    let resent = outbox::insert_capped(
        &pool,
        &claim_for(&candidate, &subject, &base, "62"),
        None,
        cap(3),
    )
    .await;
    match resent {
        Err(InsertError::CandidateHasClaim(live)) => {
            assert_eq!(live.id, first);
            assert_eq!(live.full_username, format!("{base}.61"));
            assert_eq!(live.status, Status::Reserved);
        }
        other => panic!("expected the first claim back, got {other:?}"),
    }

    // One name per account, whoever asks, on the queued lane and uncapped too.
    match outbox::insert_capped(
        &pool,
        &claim_for(&candidate, &other_subject, &base, "63"),
        Some(1),
        None,
    )
    .await
    {
        Err(InsertError::CandidateHasClaim(live)) => assert_eq!(live.id, first),
        other => panic!("expected the first claim back, got {other:?}"),
    }

    // A failed claim does not hold the account.
    set_status(&pool, first, Status::FailedTerminal, time::Duration::ZERO).await;
    let second = outbox::insert_capped(
        &pool,
        &claim_for(&candidate, &subject, &base, "64"),
        None,
        cap(3),
    )
    .await
    .expect("a failed claim releases the candidate");

    // A row that reached ASSIGNED is the one reported, over an open one. The
    // unchecked insert stands in for a duplicate stored before the check.
    let landed = outbox::insert(&pool, &claim_for(&candidate, &subject, &base, "65"))
        .await
        .expect("a duplicate from before the check");
    set_status(&pool, landed, Status::Assigned, time::Duration::ZERO).await;
    let live = outbox::live_claim_of(&pool, &candidate)
        .await
        .expect("read")
        .expect("a live claim");
    assert_eq!(live.id, landed, "the assigned row wins");

    // The writer's guard: another row holds the candidate for `second`, none
    // for `landed` itself.
    assert_eq!(
        outbox::other_assigned_name(&pool, &candidate, second)
            .await
            .expect("read"),
        Some(format!("{base}.65"))
    );
    assert_eq!(
        outbox::other_assigned_name(&pool, &candidate, landed)
            .await
            .expect("read"),
        None
    );

    clean(&pool, &base).await;
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn concurrent_claims_for_one_candidate_store_one() {
    let pool = connect().await;
    let pid = std::process::id();
    let base = format!("candracetest{pid}");
    let candidate = format!("cand-race-{pid}");

    // Different subjects, so only the candidate lock serializes them.
    let attempts = (70..80u8).map(|digits| {
        let pool = pool.clone();
        let subject = format!("cand-race-subject-{pid}-{digits}");
        let new = claim_for(&candidate, &subject, &base, &digits.to_string());
        tokio::spawn(async move { outbox::insert_capped(&pool, &new, None, cap(3)).await })
    });
    let mut stored = Vec::new();
    let mut answered = Vec::new();
    for attempt in attempts {
        match attempt.await.expect("task") {
            Ok(id) => stored.push(id),
            Err(InsertError::CandidateHasClaim(live)) => answered.push(live.id),
            Err(e) => panic!("unexpected insert error: {e}"),
        }
    }
    assert_eq!(stored.len(), 1, "one claim per candidate: {stored:?}");
    assert!(
        answered.iter().all(|id| *id == stored[0]),
        "every other claim is answered with the stored one"
    );

    clean(&pool, &base).await;
}

/// Put row `id`'s dotNS half in `dotns_status`.
async fn set_dotns(pool: &PgPool, id: i64, dotns_status: &str) {
    sqlx::query("UPDATE username_reservations SET dotns_status = $1 WHERE id = $2")
        .bind(dotns_status)
        .bind(id)
        .execute(pool)
        .await
        .expect("set dotns status");
}

async fn dotns_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT dotns_status FROM username_reservations WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("dotns status")
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn the_deploy_migration_abandons_only_duplicate_open_dotns_halves() {
    let pool = connect().await;
    let pid = std::process::id();
    let base = format!("dupmigtest{pid}");
    let subject = format!("dupmig-subject-{pid}");
    // Duplicates stored before the check, so through the unchecked insert,
    // each row ASSIGNED as the old writer left them.
    let row = |candidate: &str, digits: &str| claim_for(candidate, &subject, &base, digits);
    let stored = |new: NewReservation| {
        let pool = pool.clone();
        async move {
            let id = outbox::insert(&pool, &new).await.expect("insert");
            set_status(&pool, id, Status::Assigned, time::Duration::ZERO).await;
            id
        }
    };
    let reserved = format!("dupmig-a-{pid}");
    // Account A: its first name is already on Asset Hub, the duplicate is open.
    let a_reserved = stored(row(&reserved, "01")).await;
    let a_open = stored(row(&reserved, "02")).await;
    // Account B: both halves still open; the first stored keeps its name.
    let b = format!("dupmig-c-{pid}");
    let b_first = stored(row(&b, "03")).await;
    let b_second = stored(row(&b, "04")).await;
    // Account C: one claim, nothing to do.
    let c_only = stored(row(&format!("dupmig-d-{pid}"), "05")).await;
    // Account D: the first claim's half is dead, so it never reaches Asset
    // Hub; the later one is the account's only name that still can.
    let d = format!("dupmig-e-{pid}");
    let d_dead = stored(row(&d, "06")).await;
    let d_open = stored(row(&d, "07")).await;
    set_dotns(&pool, a_reserved, "RESERVED").await;
    for id in [a_open, b_first, b_second, d_open] {
        set_dotns(&pool, id, "RETRY_AFTER").await;
    }
    set_dotns(&pool, b_first, "PENDING").await;
    set_dotns(&pool, c_only, "PENDING").await;
    set_dotns(&pool, d_dead, "FAILED_TERMINAL").await;

    sqlx::raw_sql(include_str!(
        "../migrations/0016_abandon_duplicate_dotns_halves.sql"
    ))
    .execute(&pool)
    .await
    .expect("the migration's statement");

    assert_eq!(
        dotns_of(&pool, a_reserved).await,
        "RESERVED",
        "a reserved name stays"
    );
    assert_eq!(
        dotns_of(&pool, a_open).await,
        "ABANDONED",
        "behind a reserved name"
    );
    assert_eq!(
        dotns_of(&pool, b_first).await,
        "PENDING",
        "the first claim keeps its name"
    );
    assert_eq!(
        dotns_of(&pool, b_second).await,
        "ABANDONED",
        "stored after the first"
    );
    assert_eq!(
        dotns_of(&pool, c_only).await,
        "PENDING",
        "no duplicate, untouched"
    );
    assert_eq!(
        dotns_of(&pool, d_open).await,
        "RETRY_AFTER",
        "an older row whose half is dead holds no name to defer to"
    );

    clean(&pool, &base).await;
}

/// `account` in SS58 under network `prefix`, as a wallet would spell it.
fn ss58(account: &[u8; 32], prefix: u16) -> String {
    let mut bytes = match prefix {
        0..=63 => vec![prefix as u8],
        64..=16_383 => vec![
            ((prefix & 0b1111_1100) as u8 >> 2) | 0b0100_0000,
            (prefix >> 8) as u8 | ((prefix & 0b11) as u8) << 6,
        ],
        _ => panic!("prefix {prefix} out of range"),
    };
    bytes.extend_from_slice(account);
    let mut preimage = b"SS58PRE".to_vec();
    preimage.extend_from_slice(&bytes);
    bytes.extend_from_slice(&sp_crypto_hashing::blake2_512(&preimage)[..2]);
    // Base58: repeated division of the big-endian number by 58.
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    for byte in &bytes {
        let mut carry = u32::from(*byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    std::iter::repeat_n(b'1', zeros)
        .chain(
            digits
                .iter()
                .rev()
                .map(|digit| ALPHABET[usize::from(*digit)]),
        )
        .map(char::from)
        .collect()
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn one_account_under_any_ss58_prefix_is_one_candidate() {
    use std::str::FromStr as _;

    let pool = connect().await;
    let pid = std::process::id();
    let base = format!("ss58test{pid}");
    let subject = format!("ss58-subject-{pid}");
    let mut account = [0x5a_u8; 32];
    account[..4].copy_from_slice(&pid.to_be_bytes());
    // Network 0 spells a leading zero byte; 2000 takes the 2-byte prefix.
    let spellings: Vec<String> = [0, 2, 42, 2000].map(|p| ss58(&account, p)).into();
    for spelling in &spellings {
        assert_eq!(
            subxt::utils::AccountId32::from_str(spelling)
                .expect("intake accepts it")
                .0,
            account,
            "{spelling} is the same account"
        );
        let key: String = sqlx::query_scalar("SELECT ss58_account_key($1)")
            .bind(spelling)
            .fetch_one(&pool)
            .await
            .expect("key");
        assert_eq!(key, format!("0x{}", hex::encode(account)), "{spelling}");
    }

    let first = outbox::insert_capped(
        &pool,
        &claim_for(&spellings[0], &subject, &base, "81"),
        None,
        cap(3),
    )
    .await
    .expect("the account's first claim");
    for (spelling, digits) in spellings[1..].iter().zip(["82", "83", "84"]) {
        match outbox::insert_capped(
            &pool,
            &claim_for(spelling, &subject, &base, digits),
            None,
            cap(3),
        )
        .await
        {
            Err(InsertError::CandidateHasClaim(live)) => assert_eq!(live.id, first, "{spelling}"),
            other => panic!("{spelling} claimed the account again: {other:?}"),
        }
    }

    clean(&pool, &base).await;
}

/// [`claim_for`], with a dotNS block, as the old writer's rows carried.
fn claim_with_dotns(candidate: &str, subject: &str, base: &str, digits: &str) -> NewReservation {
    NewReservation {
        dotns_signature: Some(vec![6; 64]),
        dotns_signed_at: Some(1_750_000_000),
        ..claim_for(candidate, subject, base, digits)
    }
}

/// A fresh reservation signature over `base` and the fixtures' other fields.
fn rearm_of<'a>(
    base: &'a str,
    identifier_key: &'a [u8],
    signature: &'a [u8],
    signed_at: i64,
) -> outbox::DotnsRearm<'a> {
    outbox::DotnsRearm {
        base,
        identifier_key,
        reserved_username: None,
        signature,
        signed_at,
    }
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_dead_dotns_half_is_rearmed_for_the_same_name_only() {
    let pool = connect().await;
    let pid = std::process::id();
    let base = format!("rearmtest{pid}");
    let subject = format!("rearm-subject-{pid}");
    let candidate = format!("rearm-account-{pid}");

    let row = outbox::insert(&pool, &claim_with_dotns(&candidate, &subject, &base, "91"))
        .await
        .expect("insert");
    set_status(&pool, row, Status::Assigned, time::Duration::ZERO).await;
    set_dotns(&pool, row, "EXPIRED").await;
    let live = outbox::live_claim_of(&pool, &candidate)
        .await
        .expect("read")
        .expect("the account's claim");
    assert!(live.dotns_dead(), "assigned, no name on Asset Hub");

    let identifier_key = [5; 65];
    let fresh = [7; 64];
    let rearm = |base, signed_at| rearm_of(base, &identifier_key, &fresh, signed_at);
    for (refused, why) in [
        (rearm("someoneelse", 1_760_000_000), "another base"),
        (rearm(&base, 1_700_000_000), "an older signature"),
    ] {
        assert!(
            !outbox::rearm_dotns(&pool, row, &refused)
                .await
                .expect("rearm"),
            "{why} re-arms nothing"
        );
    }
    assert_eq!(dotns_of(&pool, row).await, "EXPIRED");

    assert!(
        outbox::rearm_dotns(&pool, row, &rearm(&base, 1_760_000_000))
            .await
            .expect("rearm")
    );
    let (status, signature, signed_at, attempt): (String, Vec<u8>, i64, i32) = sqlx::query_as(
        "SELECT dotns_status, dotns_signature, dotns_signed_at, dotns_attempt          FROM username_reservations WHERE id = $1",
    )
    .bind(row)
    .fetch_one(&pool)
    .await
    .expect("row");
    assert_eq!(
        (status.as_str(), signature, signed_at, attempt),
        ("PENDING", fresh.to_vec(), 1_760_000_000, 0),
        "re-armed as a new reservation of the same name"
    );
    assert!(
        !outbox::rearm_dotns(&pool, row, &rearm(&base, 1_770_000_000))
            .await
            .expect("rearm"),
        "a live half is not re-armed"
    );

    // A duplicate the old writer assigned, whose half is live: re-arming the
    // dead one would make a second name, and the live one answers instead.
    set_dotns(&pool, row, "FAILED_TERMINAL").await;
    let duplicate = outbox::insert(&pool, &claim_with_dotns(&candidate, &subject, &base, "92"))
        .await
        .expect("insert");
    set_status(&pool, duplicate, Status::Assigned, time::Duration::ZERO).await;
    assert!(
        !outbox::rearm_dotns(&pool, row, &rearm(&base, 1_780_000_000))
            .await
            .expect("rearm"),
        "another row holds a live half"
    );
    let live = outbox::live_claim_of(&pool, &candidate)
        .await
        .expect("read")
        .expect("the account's claim");
    assert_eq!(
        live.id, duplicate,
        "the name that can reach Asset Hub answers"
    );

    clean(&pool, &base).await;
}
