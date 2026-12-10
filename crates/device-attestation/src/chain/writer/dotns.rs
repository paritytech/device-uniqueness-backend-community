// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use anyhow::Result;
use chain_types::{AssetHubConfig, AssetHubExtrinsicParamsBuilder};
use sqlx::PgPool;
use subxt::{
    config::transaction_extensions::CheckMortalityParams, dynamic::Value, tx::DynamicPayload,
    utils::AccountId32,
};
use time::OffsetDateTime;

use super::{
    engine::{parse_candidate, submit_and_finalize, Cx, Drain, PARK_BACKOFF_SECS},
    error::{Op, WriterError},
    events::{check_proxied_call, item_results},
    lane::{observe_defer, park_until, row_backoff, Gate, Lane, Outcome},
    link::{DotnsLink, Window},
    observe::record_submit_outcome,
    pipeline::Pipeline,
    tx::{build_reserve_name_batch_tx, build_reserve_name_tx},
};
use crate::{
    chain::{
        asset_hub::{AssetHub, ValidityWindow},
        outbox::{self, DotnsSigning, Guard, Reservation},
    },
    dotns,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DotnsReject {
    NotInLane,
    UnbuildableLabel(String),
    UnbuildableReserved(String),
    BadSignature,
    Expired { signed_at: i64, deadline_secs: u64 },
    FutureDated { signed_at: i64, submittable_at: i64 },
}

pub(super) const MAX_LABEL_BYTES: usize = 32;

pub(super) fn check_dotns_submittable(
    r: &Reservation,
    candidate: &[u8; 32],
    ctx: &Window,
    now: i64,
) -> Result<(), DotnsReject> {
    let window = ctx.window;
    let (Some(signature), Some(signed_at)) = (&r.dotns_signature, r.dotns_signed_at) else {
        return Err(DotnsReject::NotInLane);
    };

    let label = &r.full_username;
    if label.len() > MAX_LABEL_BYTES {
        return Err(DotnsReject::UnbuildableLabel(format!(
            "lite label is {} bytes, over BaseLabel's {MAX_LABEL_BYTES}",
            label.len()
        )));
    }
    let base = dotns::lite_base(label);
    if base.len() == label.len() {
        return Err(DotnsReject::UnbuildableLabel(
            "lite label has no digit suffix".to_string(),
        ));
    }
    if let Some(reserved) = &r.reserved_username {
        if reserved.len() > MAX_LABEL_BYTES {
            return Err(DotnsReject::UnbuildableReserved(format!(
                "reservedUsername is {} bytes, over BaseLabel's {MAX_LABEL_BYTES}",
                reserved.len()
            )));
        }
    }

    let max_future_skew = i64::try_from(window.max_future_skew_secs).unwrap_or(i64::MAX);
    if signed_at > now.saturating_add(max_future_skew) {
        return Err(DotnsReject::FutureDated {
            signed_at,
            submittable_at: signed_at.saturating_sub(max_future_skew),
        });
    }

    if dotns::reservation_expired(signed_at, window.max_validity_secs, now) {
        return Err(DotnsReject::Expired {
            signed_at,
            deadline_secs: window.max_validity_secs,
        });
    }

    let signed_at = u64::try_from(signed_at).map_err(|_| DotnsReject::BadSignature)?;
    if !dotns::verify_reservation_signature(
        signature,
        candidate,
        &ctx.attester,
        base.as_bytes(),
        &r.identifier_key,
        r.reserved_username.as_ref().map(|s| s.as_bytes()),
        signed_at,
        &ctx.signature_form,
    ) {
        return Err(DotnsReject::BadSignature);
    }
    Ok(())
}

impl DotnsReject {
    fn gate(self, window: ValidityWindow, now: i64) -> Gate {
        match self {
            DotnsReject::Expired {
                signed_at,
                deadline_secs,
            } => Gate::Expired(format!(
                "reservation signature expired: signed_at={signed_at}, window {deadline_secs}s, \
                 now={now}. Only the client can re-sign."
            )),
            DotnsReject::NotInLane => Gate::Failed("row has no complete dotns block".to_string()),
            DotnsReject::BadSignature => {
                Gate::Failed("dotns signature does not verify".to_string())
            }
            DotnsReject::UnbuildableLabel(why) | DotnsReject::UnbuildableReserved(why) => {
                Gate::Failed(why)
            }
            DotnsReject::FutureDated {
                signed_at,
                submittable_at,
            } => Gate::NotYet {
                until: OffsetDateTime::from_unix_timestamp(submittable_at)
                    .unwrap_or_else(|_| OffsetDateTime::now_utc()),
                reason: format!(
                    "reservation signature is future-dated: signed_at={signed_at}, now={now}, \
                     gateway tolerates {}s of skew. Re-queued until {submittable_at}.",
                    window.max_future_skew_secs
                ),
            },
        }
    }
}

pub(super) struct Dotns;

impl Lane for Dotns {
    type Link = DotnsLink;
    type Chain = AssetHub;
    type Ctx = Window;
    type Pipe = Pipeline;

    const NAME: &'static str = "dotns";
    const OWNED_ELSEWHERE: &'static str = "lite label reserved by another account";
    const RECONCILED: &'static str = "reconcile: not yet on Asset Hub, re-queued";
    const NONCE_FETCH: &'static str = "asset hub nonce fetch";

    async fn pass(drain: &mut Drain<Self>, cx: &Cx<'_>) -> Result<bool, WriterError> {
        super::pipeline::pass(drain, cx).await
    }

    async fn restart(drain: &mut Drain<Self>, cx: &Cx<'_>) -> Result<(), WriterError> {
        super::pipeline::restart(drain, cx).await
    }

    fn aside_ready(drain: &Drain<Self>) -> bool {
        drain.pipe.is_quiet()
    }

    fn attempt(r: &Reservation) -> i32 {
        r.dotns_attempt
    }

    async fn claim(pool: &PgPool, limit: i64) -> Result<Vec<Reservation>, sqlx::Error> {
        // A duplicate can be assigned after migration 0016 ran (by a writer of
        // the previous release), so its half is closed here, before it can be
        // claimed, not only once at deploy.
        let closed = outbox::abandon_duplicate_dotns(pool).await?;
        if closed > 0 {
            tracing::warn!(
                closed,
                "closed dotNS halves of duplicate claims: their account already holds a device name"
            );
        }
        outbox::claim_dotns_due(pool, limit).await
    }

    async fn submitting(pool: &PgPool) -> Result<Vec<Reservation>, sqlx::Error> {
        outbox::dotns_submitting(pool).await
    }

    fn gate(r: &Reservation, ctx: Window, now: i64) -> Result<[u8; 32], Gate> {
        let candidate = parse_candidate(r)?;
        match check_dotns_submittable(r, &candidate, &ctx, now) {
            Ok(()) => Ok(candidate),
            Err(reject) => Err(reject.gate(ctx.window, now)),
        }
    }

    fn tx(
        rows: &[(&Reservation, [u8; 32])],
        proxy_for: Option<&[u8; 32]>,
    ) -> DynamicPayload<Vec<Value>> {
        match rows {
            [(r, candidate)] => build_reserve_name_tx(r, candidate, proxy_for),
            _ => build_reserve_name_batch_tx(rows, proxy_for),
        }
    }

    async fn account_nonce(chain: &AssetHub, signer: &AccountId32) -> Result<u64> {
        chain.next_nonce(signer).await
    }

    async fn submit_one(
        cx: &Cx<'_>,
        chain: &AssetHub,
        nonce: u64,
        r: &Reservation,
        candidate: [u8; 32],
    ) -> Result<()> {
        let (signed, signing) = sign(cx, chain, nonce, &[(r, candidate)]).await?;
        let tx_hash = format!("{:?}", signed.hash());
        mark(cx, r, &tx_hash, signing).await?;
        tracing::info!(
            id = r.id,
            username = %r.full_username,
            nonce,
            tx = %tx_hash,
            "submitting dotns reservation"
        );

        let (events, metadata) = submit_and_finalize(cx, chain, &signed).await?;
        check_proxied_call(&events, &metadata)
    }

    async fn submit_batch(
        cx: &Cx<'_>,
        chain: &AssetHub,
        nonce: u64,
        rows: &[(&Reservation, [u8; 32])],
    ) -> Result<Vec<Result<(), String>>> {
        let (signed, signing) = sign(cx, chain, nonce, rows).await?;
        let tx_hash = format!("{:?}", signed.hash());
        for (r, _) in rows {
            mark(cx, r, &tx_hash, signing).await?;
        }
        tracing::info!(
            batch = rows.len(),
            nonce,
            tx = %tx_hash,
            "submitting dotns reservation batch"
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
        fence: Option<&str>,
        _ctx: Option<Window>,
    ) -> Result<(), WriterError> {
        use outbox::DotnsStatus as S;
        let (status, retry, err, op) = match outcome {
            Outcome::Landed | Outcome::Observed => (S::Reserved, None, None, Op::Landing),
            Outcome::Retry(reason) => {
                let attempt = r.dotns_attempt + 1;
                let not_before = OffsetDateTime::now_utc() + row_backoff(attempt);
                (
                    S::RetryAfter,
                    Some((not_before, attempt)),
                    Some(reason),
                    Op::Retrying,
                )
            }
            Outcome::Park(reason) => (
                S::RetryAfter,
                Some((park_until(), r.dotns_attempt)),
                Some(reason),
                Op::Parking,
            ),
            Outcome::Defer { until, reason, .. } => (
                S::RetryAfter,
                Some((until, r.dotns_attempt)),
                Some(reason),
                Op::Deferring,
            ),
            Outcome::Failed(reason) => (S::FailedTerminal, None, Some(reason), Op::Failing),
            Outcome::Expired(reason) => (S::Expired, None, Some(reason), Op::Expiring),
        };
        let written = match fence {
            Some(tx_hash) => {
                outbox::fenced_dotns_status(pool, guard, r.id, tx_hash, status, retry, err).await?
            }
            None => {
                if outbox::guarded_dotns_status(pool, guard, r.id, status, retry, err).await? {
                    outbox::Fenced::Written
                } else {
                    outbox::Fenced::LeaseLost
                }
            }
        };
        match written {
            outbox::Fenced::Written => {}
            outbox::Fenced::LeaseLost => return Err(WriterError::LeaseLost(op)),
            outbox::Fenced::Moved => {
                metrics::counter!("dub_dotns_fenced_skip_total").increment(1);
                tracing::info!(
                    id = r.id,
                    tx = fence.unwrap_or_default(),
                    "dotns outcome skipped: the row no longer waits on this transaction"
                );
                return Ok(());
            }
        }
        observe(r, outcome);
        Ok(())
    }
}

/// Count and log an outcome once it is written.
fn observe(r: &Reservation, outcome: Outcome<'_>) {
    match outcome {
        Outcome::Landed | Outcome::Observed => {
            record_submit_outcome(Dotns::NAME, "ok");
            tracing::info!(id = r.id, username = %r.full_username, "dotns reserved on-chain");
        }
        Outcome::Retry(reason) => {
            let attempt = r.dotns_attempt + 1;
            record_submit_outcome(Dotns::NAME, "retry");
            tracing::warn!(
                id = r.id,
                attempt,
                backoff_secs = row_backoff(attempt).whole_seconds(),
                reason,
                "dotns reservation retry scheduled"
            );
        }
        Outcome::Park(reason) => {
            record_submit_outcome(Dotns::NAME, "parked");
            tracing::warn!(
                id = r.id,
                username = %r.full_username,
                attempt = r.dotns_attempt,
                backoff_secs = PARK_BACKOFF_SECS,
                reason,
                "dotns reservation parked without spending an attempt; \
                 the signer cannot pay fees"
            );
        }
        Outcome::Defer {
            until,
            reason,
            cause,
        } => observe_defer(Dotns::NAME, r, until, reason, cause),
        Outcome::Failed(reason) => {
            record_submit_outcome(Dotns::NAME, "terminal");
            tracing::warn!(
                id = r.id,
                username = %r.full_username,
                payload_version = r.payload_version,
                reason,
                "dotns reservation failed terminally; the People registration is unaffected"
            );
        }
        Outcome::Expired(reason) => {
            record_submit_outcome(Dotns::NAME, "terminal");
            tracing::warn!(
                id = r.id,
                username = %r.full_username,
                reason,
                "dotns reservation signature expired before submission"
            );
        }
    }
}

/// How many blocks a dotNS transaction stays valid for. The pipelined lane
/// relies on it: a transaction can only be included from its birth block to
/// birth + this, so that range is where the sweep looks for it, and past it
/// the transaction can never land.
pub(super) const DOTNS_TX_MORTALITY_BLOCKS: u64 = 64;

/// A signed `reserve_name` extrinsic.
pub(super) type Signed = subxt::tx::SubmittableTransaction<
    AssetHubConfig,
    subxt::client::OnlineClientAtBlockImpl<AssetHubConfig>,
>;

pub(super) async fn sign(
    cx: &Cx<'_>,
    chain: &AssetHub,
    nonce: u64,
    rows: &[(&Reservation, [u8; 32])],
) -> Result<(Signed, DotnsSigning)> {
    let payload = Dotns::tx(rows, cx.proxy_for.as_ref());
    let at = chain.online().at_current_block().await?;
    let finalized = (at.block_number(), at.block_hash());
    let (birth_n, birth_hash) = match chain.best_head().await {
        Ok(best) => birth_block(finalized, best),
        Err(error) => {
            tracing::warn!(
                %error,
                "Asset Hub best block unreadable; dotns transaction dated from the finalized block"
            );
            finalized
        }
    };
    let params = AssetHubExtrinsicParamsBuilder::new()
        .nonce(nonce)
        .mortality(CheckMortalityParams::mortal_from_unchecked(
            DOTNS_TX_MORTALITY_BLOCKS,
            birth_n,
            birth_hash,
        ))
        .build();
    let signed = chain_client::create_signed_v4(&at, &payload, cx.signer, params).await?;
    Ok((
        signed,
        DotnsSigning {
            nonce,
            birth_block: birth_n,
            calls: u16::try_from(rows.len()).unwrap_or(u16::MAX),
        },
    ))
}

/// The block a dotNS transaction's mortality counts from: the finalized one
/// while finality lags at most half the period, else the best one, for the
/// reasons `people::birth_block` gives.
pub(super) fn birth_block<H>(finalized: (u64, H), best: (u64, H)) -> (u64, H) {
    if best.0.saturating_sub(finalized.0) <= DOTNS_TX_MORTALITY_BLOCKS / 2 {
        finalized
    } else {
        best
    }
}

pub(super) async fn mark(
    cx: &Cx<'_>,
    r: &Reservation,
    tx_hash: &str,
    signing: DotnsSigning,
) -> Result<(), WriterError> {
    if !outbox::mark_dotns_submitting(
        cx.pool,
        cx.guard,
        r.id,
        tx_hash,
        r.dotns_attempt + 1,
        signing,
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
    use crate::chain::writer::fixtures::*;

    #[test]
    fn a_fresh_verified_reservation_passes_the_gates() {
        let (r, candidate, attester) = signed_reservation();
        assert_eq!(
            check_dotns_submittable(&r, &candidate, &ctx(attester), SIGNED_AT + 60),
            Ok(())
        );
    }

    #[test]
    fn a_future_dated_reservation_is_deferred_not_failed() {
        let (r, candidate, attester) = signed_reservation();

        assert_eq!(
            check_dotns_submittable(&r, &candidate, &ctx(attester), SIGNED_AT - SKEW as i64),
            Ok(())
        );

        assert_eq!(
            check_dotns_submittable(&r, &candidate, &ctx(attester), SIGNED_AT - SKEW as i64 - 1),
            Err(DotnsReject::FutureDated {
                signed_at: SIGNED_AT,
                submittable_at: SIGNED_AT - SKEW as i64,
            })
        );

        assert_eq!(
            check_dotns_submittable(&r, &candidate, &ctx([99; 32]), SIGNED_AT - SKEW as i64 - 1),
            Err(DotnsReject::FutureDated {
                signed_at: SIGNED_AT,
                submittable_at: SIGNED_AT - SKEW as i64,
            })
        );

        let absurd = ValidityWindow {
            max_validity_secs: WINDOW,
            max_future_skew_secs: u64::MAX,
        };
        assert_eq!(
            check_dotns_submittable(
                &r,
                &candidate,
                &Window {
                    window: absurd,
                    ..ctx(attester)
                },
                SIGNED_AT
            ),
            Ok(())
        );
    }

    #[test]
    fn each_offline_gate_maps_to_its_own_terminal_state() {
        let (r, candidate, attester) = signed_reservation();

        assert_eq!(
            check_dotns_submittable(
                &r,
                &candidate,
                &ctx(attester),
                SIGNED_AT + WINDOW as i64 + 1
            ),
            Err(DotnsReject::Expired {
                signed_at: SIGNED_AT,
                deadline_secs: WINDOW
            })
        );
        assert_eq!(
            check_dotns_submittable(&r, &candidate, &ctx(attester), SIGNED_AT + WINDOW as i64),
            Ok(())
        );

        assert_eq!(
            check_dotns_submittable(&r, &candidate, &ctx([99; 32]), SIGNED_AT),
            Err(DotnsReject::BadSignature)
        );

        assert_eq!(
            check_dotns_submittable(&reservation(), &candidate, &ctx(attester), SIGNED_AT),
            Err(DotnsReject::NotInLane)
        );

        let mut no_digits = r.clone();
        no_digits.full_username = "testing".to_string();
        assert!(matches!(
            check_dotns_submittable(&no_digits, &candidate, &ctx(attester), SIGNED_AT),
            Err(DotnsReject::UnbuildableLabel(_))
        ));

        let mut long_label = r.clone();
        long_label.full_username = format!("{}.42", "a".repeat(30));
        assert!(matches!(
            check_dotns_submittable(&long_label, &candidate, &ctx(attester), SIGNED_AT),
            Err(DotnsReject::UnbuildableLabel(_))
        ));

        let mut long_reserved = r.clone();
        long_reserved.reserved_username = Some("a".repeat(33));
        assert!(matches!(
            check_dotns_submittable(&long_reserved, &candidate, &ctx(attester), SIGNED_AT),
            Err(DotnsReject::UnbuildableReserved(_))
        ));
    }

    #[test]
    fn expiry_is_reported_ahead_of_a_bad_signature() {
        let (mut r, candidate, attester) = signed_reservation();
        r.dotns_signature = Some(vec![0; 64]);
        assert!(matches!(
            check_dotns_submittable(
                &r,
                &candidate,
                &ctx(attester),
                SIGNED_AT + WINDOW as i64 + 1
            ),
            Err(DotnsReject::Expired { .. })
        ));
    }
}
