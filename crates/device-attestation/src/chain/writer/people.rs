// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use anyhow::Result;
use chain_types::{PeopleConfig, PeopleExtrinsicParamsBuilder};
use sqlx::PgPool;
use subxt::{
    config::transaction_extensions::CheckMortalityParams, dynamic::Value, tx::DynamicPayload,
    utils::AccountId32,
};
use time::OffsetDateTime;

use super::link::PeopleRuntime;
use super::{
    engine::{parse_candidate, submit_and_finalize, Cx, PARK_BACKOFF_SECS},
    error::{Op, WriterError},
    events::{check_proxied_call, item_results},
    lane::{observe_defer, park_until, row_backoff, Gate, Lane, Outcome},
    link::PeopleLink,
    observe::record_submit_outcome,
    tx::{build_registration_batch_tx, build_registration_tx},
};
use crate::chain::attest::{AttestShape, PayloadVersion};
use crate::chain::{
    lease,
    outbox::{self, Guard, Reservation},
    people::PeopleChain,
};
use crate::signature::{
    verify_candidate_signature, verify_consumer_registration_signature, ConsumerRegistration,
};

/// The gate's verdict on a candidate signature the runtime would reject as
/// `InvalidAttestationSignature`. Terminal: only the client can re-sign.
const BAD_CANDIDATE_SIGNATURE: &str = "candidate signature does not verify";

/// The gate's verdict on a consumer registration signature the runtime would
/// reject, after charging the fee. Terminal: only the client can re-sign.
const BAD_CONSUMER_SIGNATURE: &str = "consumer registration signature does not verify";

/// How long a row signed for a runtime that is not live yet waits before the
/// gate looks again. Long enough not to spin a pass on it, short enough that
/// the row follows an upgrade within a couple of minutes.
const PENDING_RUNTIME_DEFER_SECS: i64 = 60;

/// The payload-version half of the gate: whether a row signed in `declared`
/// can be submitted to a runtime that takes `accepted`, and if so, its format.
///
/// An older format than the runtime takes is terminal: the consumer signature
/// covers fields the call no longer carries, and only the client can re-sign.
/// A newer one waits: it was accepted for a runtime upgrade that is not
/// enacted here yet, and becomes submittable when it is.
fn check_payload_version(
    declared: u16,
    accepted: PayloadVersion,
    now: i64,
) -> Result<PayloadVersion, Gate> {
    let declared = PayloadVersion::try_from(declared)
        .map_err(|_| Gate::Failed(format!("unsupported payload version {declared}")))?;
    match (declared, accepted) {
        (PayloadVersion::V1, PayloadVersion::V1) | (PayloadVersion::V2, PayloadVersion::V2) => {
            Ok(declared)
        }
        (PayloadVersion::V1, PayloadVersion::V2) => Err(Gate::Failed(format!(
            "payload version {declared} is no longer accepted: the runtime takes {accepted}"
        ))),
        (PayloadVersion::V2, PayloadVersion::V1) => Err(Gate::NotYet {
            until: OffsetDateTime::from_unix_timestamp(now + PENDING_RUNTIME_DEFER_SECS)
                .unwrap_or_else(|_| OffsetDateTime::now_utc()),
            reason: format!(
                "payload version {declared} awaits the runtime upgrade: \
                 the runtime takes {accepted}"
            ),
        }),
    }
}

pub(super) struct People;

impl Lane for People {
    type Link = PeopleLink;
    type Chain = PeopleChain;
    type Ctx = PeopleRuntime;
    type Pipe = ();

    const NAME: &'static str = "people";
    const OWNED_ELSEWHERE: &'static str = "username owned by another account";
    const RECONCILED: &'static str = "reconcile: not yet on-chain, re-queued";
    const NONCE_FETCH: &'static str = "nonce fetch";

    fn attempt(r: &Reservation) -> i32 {
        r.attempt
    }

    async fn claim(pool: &PgPool, limit: i64) -> Result<Vec<Reservation>, sqlx::Error> {
        outbox::claim_due(pool, limit).await
    }

    async fn submitting(pool: &PgPool) -> Result<Vec<Reservation>, sqlx::Error> {
        outbox::submitting(pool).await
    }

    /// Checks the row against the runtime at this pass, offline, so a row the
    /// chain would reject never spends an attempt or a fee: its payload
    /// version must be the one `attest`'s shape takes, and its candidate and
    /// consumer registration signatures must verify in the form the runtime
    /// accepts. Intake checks both too; the gate catches rows stored before
    /// it did, and a runtime that changed form since.
    ///
    /// Passing the gate is what lets the transaction builder take the
    /// `attest` shape from the row's payload version.
    fn gate(r: &Reservation, runtime: PeopleRuntime, now: i64) -> Result<[u8; 32], Gate> {
        let version = check_payload_version(
            r.payload_version,
            runtime.attest_shape.payload_version(),
            now,
        )?;
        let candidate = parse_candidate(r)?;
        if !verify_candidate_signature(
            &candidate,
            &r.candidate_signature,
            &r.ring_vrf_key,
            &runtime.signature_form,
        ) {
            return Err(Gate::Failed(BAD_CANDIDATE_SIGNATURE.to_string()));
        }
        let consumer = ConsumerRegistration {
            account: &candidate,
            verifier: &runtime.attester,
            identifier_key: &r.identifier_key,
            // The runtime signs the device name up to its `.`, as `base` is.
            base: r
                .full_username
                .split_once('.')
                .map_or(r.full_username.as_str(), |(base, _)| base),
            reserved_username: r.reserved_username.as_deref(),
        };
        if !verify_consumer_registration_signature(
            version,
            &consumer,
            &r.consumer_registration_signature,
            &runtime.signature_form,
        ) {
            return Err(Gate::Failed(BAD_CONSUMER_SIGNATURE.to_string()));
        }
        Ok(candidate)
    }

    fn tx(
        rows: &[(&Reservation, [u8; 32])],
        proxy_for: Option<&[u8; 32]>,
    ) -> DynamicPayload<Vec<Value>> {
        match rows {
            [(r, candidate)] => build_registration_tx(r, candidate, proxy_for),
            _ => build_registration_batch_tx(rows, proxy_for),
        }
    }

    async fn account_nonce(chain: &PeopleChain, signer: &AccountId32) -> Result<u64> {
        chain.next_nonce(signer).await
    }

    async fn submit_one(
        cx: &Cx<'_>,
        chain: &PeopleChain,
        nonce: u64,
        r: &Reservation,
        candidate: [u8; 32],
    ) -> Result<()> {
        let signed = sign(cx, chain, nonce, &[(r, candidate)]).await?;
        let tx_hash = format!("{:?}", signed.hash());
        mark(cx, r, &tx_hash, nonce).await?;
        tracing::info!(id = r.id, username = %r.full_username, nonce, tx = %tx_hash, "submitting registration");

        let (events, metadata) = submit_and_finalize(cx, chain, &signed).await?;
        check_proxied_call(&events, &metadata)
    }

    async fn submit_batch(
        cx: &Cx<'_>,
        chain: &PeopleChain,
        nonce: u64,
        rows: &[(&Reservation, [u8; 32])],
    ) -> Result<Vec<Result<(), String>>> {
        let signed = sign(cx, chain, nonce, rows).await?;
        let tx_hash = format!("{:?}", signed.hash());
        for (r, _) in rows {
            mark(cx, r, &tx_hash, nonce).await?;
        }
        tracing::info!(
            batch = rows.len(),
            nonce,
            tx = %tx_hash,
            "submitting registration batch"
        );
        metrics::histogram!("dub_chain_batch_items", "lane" => Self::NAME)
            .record(rows.len() as f64);

        let (events, metadata) = submit_and_finalize(cx, chain, &signed).await?;
        check_proxied_call(&events, &metadata)?;
        item_results(&events, &metadata)
    }

    async fn record(
        pool: &PgPool,
        guard: &Guard,
        r: &Reservation,
        outcome: Outcome<'_>,
        _fence: Option<&str>,
        runtime: Option<PeopleRuntime>,
    ) -> Result<(), WriterError> {
        match outcome {
            Outcome::Landed | Outcome::Observed => {
                let mut tx = pool.begin().await?;
                if !lease::fence(&mut tx, &guard.lease_name, &guard.holder_id, guard.epoch).await? {
                    return Err(WriterError::LeaseLost(Op::Landing));
                }
                // A candidate registers once. Whether the chain can say under
                // which row depends on the runtime: one that keeps device names
                // answers "already landed" by the row's own name, so its
                // verdict is this row's and wins over the outbox. One without
                // them only shows that the candidate is registered, so a
                // second row reads as landed too; there the first row assigned
                // holds the registration. With the runtime unknown, the
                // outbox decides: a second name is the worse mistake.
                if !names_tell_rows_apart(runtime) {
                    if let Some(held) =
                        outbox::other_assigned_name(&mut *tx, &r.candidate_account_id, r.id).await?
                    {
                        drop(tx);
                        let reason =
                            format!("{DUPLICATE_CANDIDATE}: the candidate already holds {held}");
                        return fail(pool, guard, r, &reason).await;
                    }
                }
                if !outbox::mark_assigned(&mut *tx, guard, r.id).await? {
                    return Err(WriterError::LeaseLost(Op::Landing));
                }
                // A row a writer before this release assigned on
                // `AlreadyRegistered` may hold the account already; only one
                // of the two names may reach Asset Hub.
                let closed = outbox::settle_duplicate_dotns(&mut tx, r.id).await?;
                crate::widevine::store::consume_for_reservation(&mut *tx, r.id).await?;
                tx.commit().await?;
                if closed > 0 {
                    tracing::warn!(
                        id = r.id,
                        username = %r.full_username,
                        closed,
                        "another row was assigned to this candidate; dotNS halves closed so \
                         the account keeps one name on Asset Hub"
                    );
                }
                record_submit_outcome(Self::NAME, "ok");
                let waited = (OffsetDateTime::now_utc() - r.created_at).as_seconds_f64();
                if outcome == Outcome::Landed {
                    metrics::histogram!("dub_registration_latency_seconds").record(waited.max(0.0));
                }
                tracing::info!(
                    id = r.id,
                    username = %r.full_username,
                    waited_secs = waited,
                    observed = outcome == Outcome::Observed,
                    "registration assigned on-chain"
                );
            }
            Outcome::Retry(reason) => {
                let attempt = r.attempt + 1;
                let backoff = row_backoff(attempt);
                let not_before = OffsetDateTime::now_utc() + backoff;
                if !outbox::mark_retry(pool, guard, r.id, not_before, attempt, reason).await? {
                    return Err(WriterError::LeaseLost(Op::Retrying));
                }
                record_submit_outcome(Self::NAME, "retry");
                tracing::warn!(
                    id = r.id,
                    attempt,
                    backoff_secs = backoff.whole_seconds(),
                    payload_version = r.payload_version,
                    reason,
                    "registration retry scheduled"
                );
            }
            Outcome::Park(reason) => {
                if !outbox::mark_retry(pool, guard, r.id, park_until(), r.attempt, reason).await? {
                    return Err(WriterError::LeaseLost(Op::Parking));
                }
                record_submit_outcome(Self::NAME, "parked");
                tracing::warn!(
                    id = r.id,
                    username = %r.full_username,
                    attempt = r.attempt,
                    backoff_secs = PARK_BACKOFF_SECS,
                    reason,
                    "registration parked without spending an attempt; the signer cannot pay fees, \
                     or the runtime refuses every registration right now (see reason)"
                );
            }
            Outcome::Defer {
                until,
                reason,
                cause,
            } => {
                if !outbox::mark_retry(pool, guard, r.id, until, r.attempt, reason).await? {
                    return Err(WriterError::LeaseLost(Op::Deferring));
                }
                observe_defer(Self::NAME, r, until, reason, cause);
            }
            Outcome::Failed(reason) | Outcome::Expired(reason) => {
                fail(pool, guard, r, reason).await?;
            }
        }
        Ok(())
    }
}

/// Why a row that read as landed was failed instead: its candidate is already
/// registered under another row.
const DUPLICATE_CANDIDATE: &str = "not assigned, candidate already registered";

/// Whether the People runtime's "already landed" reads are keyed by the row's
/// own name (`Resources::UsernameOwnerOf`), so a row they show as landed is the
/// row that holds the candidate's registration. `None`, the runtime unread,
/// reads as no.
fn names_tell_rows_apart(runtime: Option<PeopleRuntime>) -> bool {
    runtime.is_some_and(|runtime| runtime.attest_shape == AttestShape::WithUsername)
}

/// Fail `r` terminally, releasing its Widevine device record with it. Its open
/// dotNS half is closed as `ABANDONED` by the same write.
async fn fail(
    pool: &PgPool,
    guard: &Guard,
    r: &Reservation,
    reason: &str,
) -> Result<(), WriterError> {
    let mut tx = pool.begin().await?;
    if !lease::fence(&mut tx, &guard.lease_name, &guard.holder_id, guard.epoch).await? {
        return Err(WriterError::LeaseLost(Op::Failing));
    }
    if !outbox::mark_failed(&mut *tx, guard, r.id, reason).await? {
        return Err(WriterError::LeaseLost(Op::Failing));
    }
    let released = crate::widevine::store::release_for_reservation(&mut *tx, r.id).await?;
    tx.commit().await?;
    if released {
        tracing::info!(
            id = r.id,
            "widevine device record released with the failed claim"
        );
    }
    record_submit_outcome(People::NAME, "terminal");
    tracing::warn!(
        id = r.id,
        username = %r.full_username,
        payload_version = r.payload_version,
        reason,
        "registration failed terminally"
    );
    Ok(())
}

async fn sign(
    cx: &Cx<'_>,
    chain: &PeopleChain,
    nonce: u64,
    rows: &[(&Reservation, [u8; 32])],
) -> Result<
    subxt::tx::SubmittableTransaction<
        PeopleConfig,
        subxt::client::OnlineClientAtBlockImpl<PeopleConfig>,
    >,
> {
    let payload = People::tx(rows, cx.proxy_for.as_ref());
    let at = chain.online().at_current_block().await?;
    let finalized = (at.block_number(), at.block_hash());
    let (birth_n, birth_hash) = match chain.best_head().await {
        Ok(best) => birth_block(finalized, best),
        Err(error) => {
            tracing::warn!(
                %error,
                "best block unreadable; registration transaction dated from the finalized block"
            );
            finalized
        }
    };
    let params = PeopleExtrinsicParamsBuilder::new()
        .nonce(nonce)
        .mortality(CheckMortalityParams::mortal_from_unchecked(
            super::PEOPLE_TX_MORTALITY_BLOCKS,
            birth_n,
            birth_hash,
        ))
        .build();
    Ok(chain_client::create_signed_v4(&at, &payload, cx.signer, params).await?)
}

/// The block a registration transaction's mortality counts from, given the
/// finalized and best blocks as `(number, hash)`.
///
/// The finalized block is the safe choice: it cannot be reorganised away,
/// which would void the transaction. But the node checks mortality against its
/// best block, so a transaction dated from a finalized block
/// [`PEOPLE_TX_MORTALITY_BLOCKS`](super::PEOPLE_TX_MORTALITY_BLOCKS) or more
/// behind it is dead on arrival, and one dated from a block nearly that far
/// behind dies before it can be included. So while finality keeps up (lag up
/// to half the window) the transaction is dated from the finalized block, and
/// beyond that from the best one. Either way it cannot land more than the
/// window's length past the head the writer saw, which is what
/// [`FAILED_DISCRIMINATOR_HOLD`](crate::chain::outbox::FAILED_DISCRIMINATOR_HOLD)
/// relies on.
fn birth_block<H>(finalized: (u64, H), best: (u64, H)) -> (u64, H) {
    if best.0.saturating_sub(finalized.0) <= super::PEOPLE_TX_MORTALITY_BLOCKS / 2 {
        finalized
    } else {
        best
    }
}

async fn mark(cx: &Cx<'_>, r: &Reservation, tx_hash: &str, nonce: u64) -> Result<(), WriterError> {
    if !outbox::mark_submitting(
        cx.pool,
        cx.guard,
        r.id,
        tx_hash,
        nonce as i64,
        r.attempt + 1,
    )
    .await?
    {
        return Err(WriterError::LeaseLost(Op::Submitting));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::writer::fixtures::{
        reservation, sign_people_consumer, signed_people_reservation, PEOPLE_ATTESTER as ATTESTER,
    };
    use crate::signature::AccountSignatureForm;

    fn runtime(signature_form: AccountSignatureForm) -> PeopleRuntime {
        PeopleRuntime {
            signature_form,
            attest_shape: AttestShape::WithUsername,
            attester: ATTESTER,
        }
    }

    fn upgraded(signature_form: AccountSignatureForm) -> PeopleRuntime {
        PeopleRuntime {
            signature_form,
            attest_shape: AttestShape::WithoutUsername,
            attester: ATTESTER,
        }
    }

    fn failure(gate: Result<[u8; 32], Gate>) -> String {
        match gate {
            Err(Gate::Failed(reason)) => reason,
            Ok(_) => panic!("gate passed"),
            Err(_) => panic!("gate did not fail terminally"),
        }
    }

    #[test]
    fn a_genuinely_signed_registration_passes_the_gate() {
        // Candidate signed the attest message over the plain form.
        let (r, candidate) = signed_people_reservation();

        // The People runtime accepts the plain form.
        assert_eq!(
            People::gate(&r, runtime(AccountSignatureForm::Plain), 0).ok(),
            Some(candidate)
        );
    }

    #[test]
    fn a_registration_the_runtime_would_reject_fails_before_submission() {
        let (r, _) = signed_people_reservation();

        // The runtime moved to the signing context; the plain signature no
        // longer verifies.
        assert_eq!(
            failure(People::gate(
                &r,
                runtime(AccountSignatureForm::InContext([9; 32])),
                0
            )),
            BAD_CANDIDATE_SIGNATURE
        );

        // A tampered signature fails in the form it was made for.
        let mut tampered = r.clone();
        tampered.candidate_signature[0] ^= 1;
        assert_eq!(
            failure(People::gate(
                &tampered,
                runtime(AccountSignatureForm::Plain),
                0
            )),
            BAD_CANDIDATE_SIGNATURE
        );

        // A row without a parseable candidate fails on that first.
        assert_eq!(
            failure(People::gate(
                &reservation(),
                runtime(AccountSignatureForm::Plain),
                0
            )),
            "invalid candidate SS58"
        );
    }

    #[test]
    fn a_transaction_is_dated_from_finality_unless_finality_lags_half_the_window() {
        let half = crate::chain::writer::PEOPLE_TX_MORTALITY_BLOCKS / 2;
        assert_eq!(birth_block((100, 'f'), (100, 'b')), (100, 'f'));
        assert_eq!(
            birth_block((100, 'f'), (100 + half, 'b')),
            (100, 'f'),
            "at least half the window is left after a finalized birth"
        );
        assert_eq!(
            birth_block((100, 'f'), (101 + half, 'b')),
            (101 + half, 'b'),
            "a finality stall must not leave the transaction dead on arrival"
        );
        assert_eq!(
            birth_block((100, 'f'), (99, 'b')),
            (100, 'f'),
            "a best block behind finality (a lagging node) keeps the finalized one"
        );
    }

    #[test]
    fn a_consumer_signature_the_runtime_would_reject_fails_before_submission() {
        let (r, _) = signed_people_reservation();
        let plain = || runtime(AccountSignatureForm::Plain);

        let mut garbage = r.clone();
        garbage.consumer_registration_signature = vec![4; 64];
        assert_eq!(
            failure(People::gate(&garbage, plain(), 0)),
            BAD_CONSUMER_SIGNATURE
        );

        // The base is covered, the discriminator is not: the backend picks it
        // after the client signed.
        let mut other_digits = r.clone();
        other_digits.full_username = "testing.17".to_string();
        assert!(People::gate(&other_digits, plain(), 0).is_ok());
        let mut other_base = r.clone();
        other_base.full_username = "mallory.42".to_string();
        assert_eq!(
            failure(People::gate(&other_base, plain(), 0)),
            BAD_CONSUMER_SIGNATURE
        );

        let mut reserved = r.clone();
        reserved.reserved_username = Some("testing".to_string());
        assert_eq!(
            failure(People::gate(&reserved, plain(), 0)),
            BAD_CONSUMER_SIGNATURE
        );

        // Signed for another attester than the one this writer attests as.
        let other_attester = PeopleRuntime {
            attester: [0xbb; 32],
            ..plain()
        };
        assert_eq!(
            failure(People::gate(&r, other_attester, 0)),
            BAD_CONSUMER_SIGNATURE
        );

        // A format-1 consumer signature stored as format 2.
        let mut relabelled = r.clone();
        relabelled.payload_version = 2;
        assert_eq!(
            failure(People::gate(
                &relabelled,
                upgraded(AccountSignatureForm::Plain),
                0
            )),
            BAD_CONSUMER_SIGNATURE
        );
    }

    #[test]
    fn a_row_in_the_format_the_runtime_takes_passes() {
        let (mut r, candidate) = signed_people_reservation();
        assert_eq!(
            People::gate(&r, runtime(AccountSignatureForm::Plain), 0).ok(),
            Some(candidate),
            "a format-1 row on a runtime that takes the username"
        );

        r.payload_version = 2;
        sign_people_consumer(&mut r);
        assert_eq!(
            People::gate(&r, upgraded(AccountSignatureForm::Plain), 0).ok(),
            Some(candidate),
            "a format-2 row on a runtime without the username"
        );
    }

    #[test]
    fn a_username_signed_row_fails_once_the_runtime_dropped_the_username() {
        let (r, _) = signed_people_reservation();
        assert_eq!(r.payload_version, 1, "the fixture is a format-1 row");

        assert_eq!(
            failure(People::gate(&r, upgraded(AccountSignatureForm::Plain), 0)),
            "payload version 1 is no longer accepted: the runtime takes 2",
            "only the client can re-sign the consumer payload, so retrying is futile"
        );
    }

    #[test]
    fn a_row_signed_ahead_of_the_upgrade_waits_without_failing() {
        let (mut r, _) = signed_people_reservation();
        r.payload_version = 2;
        let now = 1_750_000_000;

        let Err(Gate::NotYet { until, reason }) =
            People::gate(&r, runtime(AccountSignatureForm::Plain), now)
        else {
            panic!("a format-2 row must be deferred on a runtime that takes the username");
        };
        assert_eq!(
            until.unix_timestamp(),
            now + PENDING_RUNTIME_DEFER_SECS,
            "the row is looked at again after the defer interval"
        );
        assert_eq!(
            reason,
            "payload version 2 awaits the runtime upgrade: the runtime takes 1"
        );
    }

    #[test]
    fn an_unknown_stored_payload_version_fails() {
        let (mut r, _) = signed_people_reservation();
        r.payload_version = 9;

        assert_eq!(
            failure(People::gate(&r, runtime(AccountSignatureForm::Plain), 0)),
            "unsupported payload version 9",
            "intake never stores it, so a row carrying one is corrupt"
        );
    }

    #[test]
    fn the_version_is_checked_before_the_signature() {
        let (mut r, _) = signed_people_reservation();
        r.candidate_signature[0] ^= 1;

        assert_eq!(
            failure(People::gate(&r, upgraded(AccountSignatureForm::Plain), 0)),
            "payload version 1 is no longer accepted: the runtime takes 2",
            "a row failing both checks is reported for its version, since re-signing \
             in the old format would not help"
        );
    }
}

/// The duplicate-candidate guard against a real database: [`People::record`]
/// is the only path that writes a People row `ASSIGNED`, so it is driven
/// directly with the outcomes the engine hands it, under each runtime shape.
#[cfg(test)]
mod duplicate_guard_live {
    use std::time::Duration;

    use super::*;
    use crate::chain::outbox::NewReservation;
    use crate::chain::writer::fixtures::{reservation, EXCLUSIVE_LOCK, PEOPLE_ATTESTER};
    use crate::signature::AccountSignatureForm;
    use crate::widevine::store::{self as widevine, PendingDevice};

    fn runtime(attest_shape: AttestShape) -> Option<PeopleRuntime> {
        Some(PeopleRuntime {
            signature_form: AccountSignatureForm::Plain,
            attest_shape,
            attester: PEOPLE_ATTESTER,
        })
    }

    fn new_row(candidate: &str, base: &str, digits: &str) -> NewReservation {
        NewReservation {
            account_id: format!("guard-subject-{digits}"),
            candidate_account_id: candidate.to_string(),
            base: base.to_string(),
            digits: digits.to_string(),
            full_username: format!("{base}.{digits}"),
            candidate_signature: vec![1; 64],
            ring_vrf_key: vec![2; 32],
            proof_of_ownership: vec![3; 64],
            consumer_registration_signature: vec![4; 64],
            identifier_key: vec![5; 65],
            dotns_signature: Some(vec![6; 64]),
            dotns_signed_at: Some(1_750_000_000),
            reserved_username: None,
            payload_version: 1,
        }
    }

    /// The claimed row the engine would hand `record`, for stored row `id`.
    fn claimed(id: i64, new: &NewReservation) -> Reservation {
        Reservation {
            id,
            full_username: new.full_username.clone(),
            candidate_account_id: new.candidate_account_id.clone(),
            created_at: OffsetDateTime::now_utc(),
            ..reservation()
        }
    }

    async fn state(pool: &PgPool, id: i64) -> (String, Option<String>, Option<String>) {
        let row = sqlx::query(
            "SELECT status, last_error, dotns_status FROM username_reservations WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("row");
        use sqlx::Row as _;
        (
            row.get("status"),
            row.get("last_error"),
            row.get("dotns_status"),
        )
    }

    /// A database, a held lease and two stored rows for one candidate, named
    /// apart by `tag`. [`Setup::clean`] removes them. The rows carry a dotNS
    /// half, so the setup holds [`EXCLUSIVE_LOCK`] until it is dropped.
    struct Setup {
        _lock: sqlx::PgConnection,
        pool: PgPool,
        guard: Guard,
        base: String,
        first: (i64, NewReservation),
        second: (i64, NewReservation),
    }

    impl Setup {
        async fn new(tag: &str) -> Self {
            let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
                .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
            let mut lock = <sqlx::PgConnection as sqlx::Connection>::connect(&database_url)
                .await
                .expect("connect for the advisory lock");
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(EXCLUSIVE_LOCK)
                .execute(&mut lock)
                .await
                .expect("take the exclusive test lock");
            let pool = crate::db::connect(&database_url)
                .await
                .expect("connect and migrate");
            let pid = std::process::id();
            let base = format!("guard{tag}{pid}");
            let candidate = format!("guard-candidate-{tag}-{pid}");
            let lease_name = format!("guard-test-{tag}-{pid}");
            let epoch = lease::try_acquire(&pool, &lease_name, "holder", Duration::from_secs(60))
                .await
                .expect("lease")
                .expect("free lease");
            let guard = Guard {
                lease_name,
                holder_id: "holder".to_string(),
                epoch,
            };
            let first_new = new_row(&candidate, &base, "01");
            let first = outbox::insert(&pool, &first_new).await.expect("first row");
            let second_new = new_row(&candidate, &base, "02");
            let second = outbox::insert(&pool, &second_new)
                .await
                .expect("second row");
            Self {
                _lock: lock,
                pool,
                guard,
                base,
                first: (first, first_new),
                second: (second, second_new),
            }
        }

        async fn record(
            &self,
            row: &(i64, NewReservation),
            outcome: Outcome<'_>,
            shape: AttestShape,
        ) {
            People::record(
                &self.pool,
                &self.guard,
                &claimed(row.0, &row.1),
                outcome,
                None,
                runtime(shape),
            )
            .await
            .expect("record");
        }

        async fn clean(self) {
            sqlx::query("DELETE FROM username_reservations WHERE base = $1")
                .bind(&self.base)
                .execute(&self.pool)
                .await
                .expect("clean rows");
            sqlx::query("DELETE FROM writer_lease WHERE name = $1")
                .bind(&self.guard.lease_name)
                .execute(&self.pool)
                .await
                .expect("clean lease");
        }
    }

    #[tokio::test]
    #[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
    async fn without_usernames_a_second_row_for_an_assigned_candidate_fails() {
        let setup = Setup::new("bare").await;
        let (first, second) = (setup.first.0, setup.second.0);
        let pid = std::process::id();
        let device = PendingDevice {
            hmac: [u8::try_from(pid % 251).unwrap(); 32],
        };
        sqlx::query("DELETE FROM widevine_devices WHERE device_hmac = $1")
            .bind(&device.hmac[..])
            .execute(&setup.pool)
            .await
            .expect("pre-clean device");
        widevine::insert_pending(&setup.pool, &device, second)
            .await
            .expect("the second claim's device record");

        // The first claim is the candidate's registration.
        setup
            .record(&setup.first, Outcome::Landed, AttestShape::WithoutUsername)
            .await;
        assert_eq!(state(&setup.pool, first).await.0, "ASSIGNED");

        // The second reads as landed too: on a runtime without device names the
        // chain only shows that the candidate is registered.
        setup
            .record(
                &setup.second,
                Outcome::Observed,
                AttestShape::WithoutUsername,
            )
            .await;
        let (status, last_error, dotns) = state(&setup.pool, second).await;
        assert_eq!(status, "FAILED_TERMINAL");
        let last_error = last_error.expect("a reason");
        assert!(
            last_error.starts_with(DUPLICATE_CANDIDATE)
                && last_error.ends_with(&format!("{}.01", setup.base)),
            "names the holding row: {last_error}"
        );
        assert_eq!(
            dotns.as_deref(),
            Some("ABANDONED"),
            "its label never reaches Asset Hub"
        );
        assert!(
            !widevine::seen(&setup.pool, &device.hmac)
                .await
                .expect("read"),
            "the duplicate's device record is released"
        );
        assert_eq!(
            state(&setup.pool, first).await,
            ("ASSIGNED".to_string(), None, Some("PENDING".to_string())),
            "the first claim is untouched"
        );
        setup.clean().await;
    }

    #[tokio::test]
    #[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
    async fn with_usernames_the_chains_verdict_wins_and_one_name_goes_to_asset_hub() {
        let setup = Setup::new("named").await;
        let (first, second) = (setup.first.0, setup.second.0);

        // A writer before this release assigned the duplicate on
        // `AlreadyRegistered` while the real row was still in flight.
        sqlx::query("UPDATE username_reservations SET status = 'ASSIGNED' WHERE id = $1")
            .bind(second)
            .execute(&setup.pool)
            .await
            .expect("the old writer's duplicate");

        // The real row's own name reads as owned by the candidate.
        setup
            .record(&setup.first, Outcome::Observed, AttestShape::WithUsername)
            .await;
        assert_eq!(
            state(&setup.pool, first).await,
            ("ASSIGNED".to_string(), None, Some("PENDING".to_string())),
            "the row People holds is assigned and its name reserved"
        );
        assert_eq!(
            state(&setup.pool, second).await.2.as_deref(),
            Some("ABANDONED"),
            "the duplicate's label never reaches Asset Hub"
        );
        setup.clean().await;
    }

    #[tokio::test]
    #[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
    async fn with_usernames_a_duplicate_already_on_asset_hub_keeps_the_only_name() {
        let setup = Setup::new("onah").await;
        let (first, second) = (setup.first.0, setup.second.0);
        sqlx::query(
            "UPDATE username_reservations SET status = 'ASSIGNED', dotns_status = 'RESERVED' \
             WHERE id = $1",
        )
        .bind(second)
        .execute(&setup.pool)
        .await
        .expect("the old writer's duplicate, reserved on Asset Hub");

        setup
            .record(&setup.first, Outcome::Observed, AttestShape::WithUsername)
            .await;
        assert_eq!(
            state(&setup.pool, first).await,
            ("ASSIGNED".to_string(), None, Some("ABANDONED".to_string())),
            "assigned, but no second name on Asset Hub"
        );
        assert_eq!(
            state(&setup.pool, second).await.2.as_deref(),
            Some("RESERVED")
        );
        setup.clean().await;
    }

    /// A writer of the previous release, still running after migration 0016,
    /// assigns a duplicate without closing its dotNS half: the dotNS lane
    /// closes it when it claims, and reserves only the first row's name.
    #[tokio::test]
    #[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
    async fn the_dotns_lane_closes_a_duplicate_assigned_after_the_migration() {
        use super::super::dotns::Dotns;

        let setup = Setup::new("late").await;
        let (first, second) = (setup.first.0, setup.second.0);
        sqlx::query("UPDATE username_reservations SET status = 'ASSIGNED' WHERE id = ANY($1)")
            .bind([first, second])
            .execute(&setup.pool)
            .await
            .expect("both rows assigned, as the old writer left them");

        let claimed: Vec<i64> = Dotns::claim(&setup.pool, 1000)
            .await
            .expect("claim")
            .iter()
            .map(|r| r.id)
            .collect();
        assert!(claimed.contains(&first), "the first row's name is reserved");
        assert!(!claimed.contains(&second), "the duplicate is not claimed");
        assert_eq!(
            state(&setup.pool, first).await.2.as_deref(),
            Some("PENDING")
        );
        assert_eq!(
            state(&setup.pool, second).await.2.as_deref(),
            Some("ABANDONED"),
            "the duplicate's label never reaches Asset Hub"
        );
        setup.clean().await;
    }
}
