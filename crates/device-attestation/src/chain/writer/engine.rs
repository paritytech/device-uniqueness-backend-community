// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! One claimed set of one lane, drained onto its chain.
//!
//! Written once over [`Lane`] and run twice. Everything that decides *how* a
//! row moves is here; everything that decides *where* it is written is the
//! lane's.
//!
//! The invariant this file exists to protect: a row is recorded as landed only
//! when the chain says so — through an item result whose positional mapping was
//! checked against the calls submitted, or through a direct ownership read. A
//! mapping that does not line up is discarded, never guessed at.

use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::Result;
use chain_client::WriterSigner;
use sqlx::PgPool;
use subxt::{
    client::OnlineClientAtBlockT, extrinsics::ExtrinsicEvents, metadata::ArcMetadata,
    tx::TransactionProgress, utils::AccountId32,
};
use time::OffsetDateTime;

use super::{
    error::{Op, WriterError},
    lane::{signer_defer, BatchLane, Defer, Gate, Lane, Outcome},
    link::Link as ChainLink,
};
use crate::chain::registry::Claim;
use crate::chain::{
    lease,
    outbox::{Guard, Reservation},
    registry::NameRegistry as _,
};

/// The shared backoff for rows re-queued by a *reconcile*, as opposed to a
/// whole-batch failure. The batch did submit, so there is no failure run to
/// escalate against; the rows only need long enough for the chain state that
/// decided them to settle.
const BATCH_RECONCILE_BACKOFF: time::Duration = time::Duration::seconds(10);

/// How many `SUBMITTING` rows one reconcile owner read covers. A writer
/// that died mid-drain can leave far more than a batch's worth, and a single
/// unbounded read over all of them is one point of failure for the whole
/// reconcile.
const RECONCILE_READ_CHUNK: usize = 50;

/// Everything a pass needs that is not lane-specific. Borrowed for as long as
/// this process holds one lease, so both lanes share one signer, one lease and
/// one config.
pub(super) struct Cx<'a> {
    pub pool: &'a PgPool,
    pub guard: &'a Guard,
    pub signer: &'a WriterSigner,
    pub signer_account: &'a AccountId32,
    /// The attester authority to proxy for, or `None` when the signer *is* it.
    pub proxy_for: Option<[u8; 32]>,
    pub max_attempts: i32,
    pub finalize_timeout: Duration,
    pub lease_ttl: Duration,
}

impl Cx<'_> {
    /// Renew the lease. `Ok(false)` means another writer holds it now.
    pub(super) async fn heartbeat(&self) -> Result<bool, WriterError> {
        Ok(lease::renew(
            self.pool,
            &self.guard.lease_name,
            &self.guard.holder_id,
            self.guard.epoch,
            self.lease_ttl,
        )
        .await?)
    }

    pub(super) async fn hold(&self) -> Result<(), WriterError> {
        if !self.heartbeat().await? {
            return Err(WriterError::LeaseLost(Op::Draining));
        }
        Ok(())
    }
}

/// Await finalization, renewing the lease while it waits.
///
/// Finalization can outlast the lease TTL, and a writer that let its lease
/// lapse mid-flight would come back to a row a second writer had already moved.
pub(super) async fn finalize<T, C>(
    cx: &Cx<'_>,
    progress: TransactionProgress<T, C>,
) -> Result<(ExtrinsicEvents<T>, ArcMetadata)>
where
    T: subxt::Config,
    C: OnlineClientAtBlockT<T>,
{
    let wait = async {
        let in_block = progress.wait_for_finalized().await?;
        let events = in_block.wait_for_success().await?;
        let metadata = in_block.at().await?.metadata();
        anyhow::Ok((events, metadata))
    };
    let watched = async {
        tokio::pin!(wait);
        let mut renew = tokio::time::interval(cx.lease_ttl / 3);
        renew.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                result = &mut wait => return result,
                _ = renew.tick() => {
                    if !cx.heartbeat().await? {
                        return Err(WriterError::LeaseLost(Op::Finalizing).into());
                    }
                }
            }
        }
    };
    tokio::time::timeout(cx.finalize_timeout, watched)
        .await
        .map_err(|_| anyhow::anyhow!(FINALIZE_TIMEOUT))?
}

/// A claimed row, before or after its candidate account is parsed.
pub(super) trait Row {
    fn reservation(&self) -> &Reservation;
}

impl Row for Reservation {
    fn reservation(&self) -> &Reservation {
        self
    }
}

impl Row for (&Reservation, [u8; 32]) {
    fn reservation(&self) -> &Reservation {
        self.0
    }
}

/// The only gate reconciliation applies: a row already `SUBMITTING` is past
/// every other one, and re-running them would fail rows the chain may well have
/// accepted.
pub(super) fn parse_candidate(r: &Reservation) -> Result<[u8; 32], Gate> {
    use std::str::FromStr as _;

    AccountId32::from_str(&r.candidate_account_id)
        .map(|a| a.0)
        .map_err(|_| Gate::Failed("invalid candidate SS58".to_string()))
}

/// One lane's drain, and the state that persists between its passes.
pub(super) struct Drain<L: Lane> {
    /// This lane's adaptive size and failure run. Deliberately per-lane: the
    /// two chains' weight budgets and call costs are unrelated, so one shared
    /// number would be wrong for both.
    pub(super) batch: BatchLane,
    /// Cached account nonce on this lane's chain. Cleared after any submission
    /// that errored, because the nonce it consumed is then unknown.
    pub(super) nonce: Option<u64>,
    /// This lane's connection and park state.
    pub(super) link: L::Link,
    /// Whether rows a previous run left `SUBMITTING` still need reconciling.
    /// Set by every restart and cleared only once a reconcile has read them,
    /// so a lane that restarts while its chain is unreachable — or whose
    /// reconcile fails on a flaky read — reconciles on the next pass that
    /// reaches it.
    reconcile_due: bool,
    /// Whether a row has reached its chain since [`Drain::take_landed`] last
    /// read it.
    landed: AtomicBool,
    /// Whether the current pass moved any row out of the due set for good.
    pub(super) settled: AtomicBool,
    /// State a lane keeps between passes beyond the above: the dotNS lane's
    /// transactions in flight. Nothing for People.
    pub(super) pipe: L::Pipe,
    /// The transaction the writes being made belong to. While set, every row
    /// write requires the row to still be `SUBMITTING` with this transaction,
    /// so a late result never overwrites a row that has moved on.
    pub(super) fence: Option<String>,
    lane: PhantomData<L>,
}

impl<L: Lane> Drain<L> {
    pub(super) fn new(batch_max: u16, link: L::Link) -> Self {
        Self {
            batch: BatchLane::new(L::NAME, batch_max),
            nonce: None,
            link,
            reconcile_due: true,
            landed: AtomicBool::new(false),
            settled: AtomicBool::new(false),
            pipe: L::Pipe::default(),
            fence: None,
            lane: PhantomData,
        }
    }

    /// One pass of this lane, as the lane runs it.
    pub(super) async fn pass(&mut self, cx: &Cx<'_>) -> Result<bool, WriterError> {
        L::pass(self, cx).await
    }

    /// Bring this lane up from an unknown state, as the lane does it.
    pub(super) async fn restart(&mut self, cx: &Cx<'_>) -> Result<(), WriterError> {
        L::restart(self, cx).await
    }

    /// Bring the lane up from an unknown state: forget the cached nonce (the
    /// failure, or another holder, may have consumed it) and reconcile the
    /// rows left `SUBMITTING` — now if the chain is reachable, otherwise on
    /// the first pass that reaches it. Only a lost lease returns `Err`.
    pub(super) async fn sequential_restart(&mut self, cx: &Cx<'_>) -> Result<(), WriterError> {
        self.nonce = None;
        self.reconcile_due = true;
        if let Some(chain) = self.link.up().await {
            self.reconcile_on(cx, &chain).await?;
        }
        Ok(())
    }

    /// Whether a row reached the chain since the last call.
    pub(super) fn take_landed(&self) -> bool {
        self.landed.swap(false, Ordering::Relaxed)
    }

    /// Run `work` between this lane's passes, against its chain and with its
    /// next account nonce, so a submission that is not a row's never races the
    /// lane's own. `work` says whether it spent the nonce. Skipped while the
    /// lane's chain is unreachable; a failure is logged and forgets the cached
    /// nonce, since the one it was handed may or may not have been used.
    pub(super) async fn aside(
        &mut self,
        cx: &Cx<'_>,
        what: &'static str,
        work: impl AsyncFnOnce(&L::Chain, u64) -> Result<bool>,
    ) {
        if !L::aside_ready(self) {
            return;
        }
        let Some(chain) = self.link.up().await else {
            return;
        };
        let nonce = match self.next_nonce(cx, &chain).await {
            Ok(nonce) => nonce,
            Err(e) => {
                tracing::warn!(lane = L::NAME, what, error = %e, "nonce read failed; skipping");
                return;
            }
        };
        match work(&chain, nonce).await {
            Ok(true) => self.nonce = Some(nonce + 1),
            Ok(false) => {}
            Err(e) => {
                self.nonce = None;
                tracing::warn!(lane = L::NAME, what, error = %e, "work between passes failed");
            }
        }
    }

    /// Run a due reconcile against a reachable chain. Failures other than a
    /// lost lease are logged, not returned, and leave the reconcile due: the
    /// rows a failed read left behind stay `SUBMITTING`, and the next pass
    /// retries them.
    pub(super) async fn reconcile_on(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
    ) -> Result<(), WriterError> {
        if !std::mem::take(&mut self.reconcile_due) {
            return Ok(());
        }
        match self.reconcile_submitting(cx, chain).await {
            Err(e) if e.is_lease_lost() => {
                tracing::error!(
                    error = %e,
                    lane = L::NAME,
                    "reconcile failed terminally"
                );
                Err(e)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    lane = L::NAME,
                    "reconcile failed; retrying on the next pass"
                );
                self.reconcile_due = true;
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// Record one row's outcome, noting whether it landed or left the due
    /// set for good.
    pub(super) async fn record(
        &self,
        cx: &Cx<'_>,
        r: &Reservation,
        outcome: Outcome<'_>,
    ) -> Result<(), WriterError> {
        let (landed, settled) = match outcome {
            Outcome::Landed | Outcome::Observed => (true, true),
            Outcome::Failed(_) | Outcome::Expired(_) => (false, true),
            Outcome::Retry(_) | Outcome::Park(_) | Outcome::Defer { .. } => (false, false),
        };
        L::record(cx.pool, cx.guard, r, outcome, self.fence.as_deref()).await?;
        if landed {
            self.landed.store(true, Ordering::Relaxed);
        }
        if settled {
            self.settled.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Drain one claimed set. `Ok(true)` means the lane should wait before its
    /// next pass: nothing was due, or every claimed row was put back (retried,
    /// parked or deferred) without anything settling. A pass that only puts
    /// rows back must not loop straight into claiming them again.
    ///
    /// Triage decides each row's fate offline and against one batched owner
    /// read; whatever is left is submitted as **one** extrinsic. A single-row
    /// set stays a bare call — one registration should not pay for a
    /// `force_batch` wrapper, and its dispatch result is a genuine per-row
    /// verdict rather than a positional guess.
    pub(super) async fn sequential_pass(&mut self, cx: &Cx<'_>) -> Result<bool, WriterError> {
        let Some(chain) = self.link.up().await else {
            return Ok(true);
        };
        self.reconcile_on(cx, &chain).await?;
        self.settled.store(false, Ordering::Relaxed);
        let due = L::claim(cx.pool, i64::from(self.batch.size)).await?;
        if due.is_empty() {
            return Ok(true);
        }
        cx.hold().await?;
        let chain = &chain;
        let due = &due[..];
        // The context is a chain read, so a failure is the set's, not any
        // row's: re-queued at an unchanged attempt, like a failed owner read.
        let ctx = match self.link.ctx(chain).await {
            Ok(ctx) => ctx,
            Err(e) => {
                let reason = format!("lane context read failed: {e:#}");
                self.link.ctx_failed(&reason);
                self.retry_batch(cx, due, &reason, false).await?;
                return Ok(true);
            }
        };
        // The set was claimed at the size in use before this pass read the
        // chain's cap. Rows past the cap are only read, never touched, so they
        // stay due for the next pass.
        if let Some(cap) = <L::Link as ChainLink>::batch_cap(&ctx) {
            self.batch.cap_at(cap);
        }
        let due = &due[..due.len().min(usize::from(self.batch.size))];
        let submittable = self.triage(cx, chain, ctx, due).await?;
        match submittable.len() {
            0 => {}
            1 => {
                let (r, candidate) = submittable[0];
                self.one(cx, chain, r, candidate).await?;
            }
            _ => self.batch(cx, chain, &submittable).await?,
        }
        Ok(!self.settled.load(Ordering::Relaxed))
    }

    /// Resolve every row decidable without submitting anything, and return the
    /// rest paired with their parsed candidate accounts.
    ///
    /// The offline gates run per row **before** the batch is built, so a row
    /// that cannot be submitted never spends an item slot or a share of the
    /// fee. Survivors are checked against one batched owner read: owned by the
    /// candidate → already landed, owned by anyone else → terminal, unowned →
    /// submit.
    ///
    /// One read covers the whole claimed set, so a bad response is a
    /// whole-batch fault rather than any row's — spending an attempt each would
    /// walk an entire set to terminal over a flapping RPC, and unknown is never
    /// read as free.
    pub(super) async fn triage<'r>(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
        ctx: L::Ctx,
        due: &'r [Reservation],
    ) -> Result<Vec<(&'r Reservation, [u8; 32])>> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut gated = Vec::with_capacity(due.len());
        for r in due {
            match L::gate(r, ctx, now) {
                Ok(candidate) => gated.push((r, candidate)),
                Err(gate) => self.record(cx, r, gate.outcome()).await?,
            }
        }
        if gated.is_empty() {
            return Ok(Vec::new());
        }

        let claims: Vec<Claim<'_>> = gated
            .iter()
            .map(|(r, candidate)| (r.full_username.as_str(), *candidate))
            .collect();
        let owners = match chain.owners(&claims).await {
            Ok(owners) => owners,
            Err(e) => {
                self.retry_batch(cx, &gated, &format!("owner read failed: {e}"), false)
                    .await?;
                return Ok(Vec::new());
            }
        };

        let mut submittable = Vec::with_capacity(gated.len());
        for (r, candidate) in gated {
            match owners.get(&r.full_username) {
                Some(owner) if *owner == candidate => self.record(cx, r, Outcome::Observed).await?,
                Some(_) => {
                    self.record(cx, r, Outcome::Failed(L::OWNED_ELSEWHERE))
                        .await?
                }
                None => submittable.push((r, candidate)),
            }
        }
        Ok(submittable)
    }

    /// Submit one row on its own. Chain failures are recorded on the row; only
    /// a lost lease returns `Err`.
    async fn one(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
        r: &Reservation,
        candidate: [u8; 32],
    ) -> Result<(), WriterError> {
        let nonce = match self.next_nonce(cx, chain).await {
            Ok(n) => n,
            Err(e) => {
                let reason = format!("{}: {e}", L::NONCE_FETCH);
                return self.record(cx, r, Outcome::Retry(&reason)).await;
            }
        };

        match L::submit_one(cx, chain, nonce, r, candidate).await {
            Ok(()) => {
                self.nonce = Some(nonce + 1);
                // A lone row still proves the lane works, so it grows the size
                // back toward the max after a halving search.
                self.batch.succeeded();
                self.record(cx, r, Outcome::Landed).await
            }
            Err(e) => {
                self.nonce = None;
                let reason = e.to_string();
                let observed = chain
                    .owner((r.full_username.as_str(), candidate))
                    .await
                    .ok()
                    .flatten();
                self.settle(cx, r, candidate, observed, &reason).await
            }
        }
    }

    /// Submit a whole claimed set as one extrinsic.
    ///
    /// Everything that can go wrong splits in two, and the split is the point:
    /// a **whole-batch** failure (nonce, signing, transport, a proxy rejection
    /// of the batch itself) is nobody's row's fault and re-queues the set at an
    /// unchanged attempt; a **per-item** failure is that row's own and spends
    /// its attempt budget exactly as a single submission would.
    async fn batch(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
        rows: &[(&Reservation, [u8; 32])],
    ) -> Result<(), WriterError> {
        let nonce = match self.next_nonce(cx, chain).await {
            Ok(n) => n,
            Err(e) => {
                return self
                    .retry_batch(cx, rows, &format!("{}: {e}", L::NONCE_FETCH), false)
                    .await
            }
        };

        match L::submit_batch(cx, chain, nonce, rows).await {
            Ok(items) => {
                self.nonce = Some(nonce + 1);
                self.batch.succeeded();
                self.apply(cx, chain, rows, items).await
            }
            Err(e) => {
                // Reset the cached nonce; re-fetch on the next attempt.
                self.nonce = None;
                let reason = e.to_string();
                let shrink = !is_transport_failure(&e) && shrinks_batch(&reason);
                self.retry_batch(cx, rows, &reason, shrink).await
            }
        }
    }

    /// Decide each row from its own item result.
    ///
    /// The count guard is the safety valve: landed may never be inferred from a
    /// positional mapping that does not line up with the calls submitted,
    /// because that is the one failure mode that would mark a row registered
    /// when it never landed.
    pub(super) async fn apply(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
        rows: &[(&Reservation, [u8; 32])],
        items: Vec<Result<(), String>>,
    ) -> Result<(), WriterError> {
        if items.len() != rows.len() {
            tracing::error!(
                lane = L::NAME,
                items = items.len(),
                calls = rows.len(),
                "force_batch reported a different number of items than calls submitted; \
                 discarding the positional mapping and reconciling against chain state"
            );
            return self
                .reconcile_batch(
                    cx,
                    chain,
                    rows,
                    "batch item events did not match the calls submitted",
                )
                .await;
        }

        // One read for every item the chain rejected: an already-registered
        // name is success, and only chain state can tell that from a failure.
        let failed: Vec<Claim<'_>> = rows
            .iter()
            .zip(&items)
            .filter(|(_, item)| item.is_err())
            .map(|((r, candidate), _)| (r.full_username.as_str(), *candidate))
            .collect();
        metrics::counter!("dub_chain_batch_item_failed_total", "lane" => L::NAME)
            .increment(failed.len() as u64);
        let owners = match chain.owners(&failed).await {
            Ok(owners) => owners,
            Err(e) => {
                // Best-effort, exactly as the single-submit path's reconcile
                // read is: an unread owner simply means the row retries.
                tracing::warn!(
                    lane = L::NAME,
                    error = %e,
                    "post-batch owner read failed; failed items will retry"
                );
                HashMap::new()
            }
        };

        for ((r, candidate), item) in rows.iter().zip(items) {
            let Err(reason) = item else {
                self.record(cx, r, Outcome::Landed).await?;
                continue;
            };
            let observed = owners.get(&r.full_username).copied();
            self.settle(cx, r, *candidate, observed, &reason).await?;
        }
        Ok(())
    }

    /// Record one row's failed submission, from what the chain shows and how
    /// many attempts it has left.
    pub(super) async fn settle(
        &self,
        cx: &Cx<'_>,
        r: &Reservation,
        candidate: [u8; 32],
        observed: Option<[u8; 32]>,
        reason: &str,
    ) -> Result<(), WriterError> {
        match classify_submit_failure(
            reason,
            observed,
            candidate,
            L::attempt(r) + 1,
            cx.max_attempts,
        ) {
            SubmitFailureAction::Assign => self.record(cx, r, Outcome::Landed).await,
            SubmitFailureAction::Park => self.record(cx, r, Outcome::Park(reason)).await,
            SubmitFailureAction::Retry => self.record(cx, r, Outcome::Retry(reason)).await,
            SubmitFailureAction::Defer => self.record(cx, r, signer_defer(reason)).await,
            SubmitFailureAction::Fail => {
                self.record(cx, r, Outcome::Failed(&terminal_reason(reason)))
                    .await
            }
        }
    }

    /// Resolve a batch whose per-item outcomes cannot be trusted, from chain
    /// state alone. Rows the chain shows as owned by their candidate have
    /// landed; the rest are re-queued at an unchanged attempt, because nothing
    /// here is attributable to a row.
    async fn reconcile_batch(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
        rows: &[(&Reservation, [u8; 32])],
        reason: &str,
    ) -> Result<(), WriterError> {
        let claims: Vec<Claim<'_>> = rows
            .iter()
            .map(|(r, candidate)| (r.full_username.as_str(), *candidate))
            .collect();
        let owners = match chain.owners(&claims).await {
            Ok(owners) => owners,
            Err(e) => {
                return self
                    .defer_reconciled(cx, rows, &format!("{reason}; owner read failed: {e}"))
                    .await
            }
        };

        let mut unlanded = Vec::new();
        for (r, candidate) in rows {
            if owners.get(&r.full_username) == Some(candidate) {
                self.record(cx, r, Outcome::Landed).await?;
            } else {
                unlanded.push((*r, *candidate));
            }
        }
        if unlanded.is_empty() {
            return Ok(());
        }
        self.defer_reconciled(cx, &unlanded, reason).await
    }

    /// Re-queue a whole batch **without** spending anyone's attempt, on one
    /// shared backoff, halving the lane's size when `shrink` says the failure
    /// was about size.
    ///
    /// The backoff is shared deliberately: a per-row `2^attempt` would put the
    /// entire set back into the very next pass simultaneously, which is the
    /// same batch failing the same way.
    pub(super) async fn retry_batch(
        &mut self,
        cx: &Cx<'_>,
        rows: &[impl Row],
        reason: &str,
        shrink: bool,
    ) -> Result<(), WriterError> {
        let backoff = self.batch.failed(shrink);
        tracing::warn!(
            lane = L::NAME,
            batch = rows.len(),
            backoff_secs = backoff.whole_seconds(),
            next_batch_size = self.batch.size,
            reason,
            "batch failed as a whole; re-queued without spending an attempt"
        );
        self.defer(cx, rows, backoff, reason).await
    }

    /// Re-queue rows from a batch that **submitted** but whose per-item outcome
    /// had to be read from chain state instead.
    ///
    /// Deliberately not [`Drain::retry_batch`]: this path is only reachable
    /// after a submission returned `Ok` and the lane already recorded a
    /// success, so halving the size and counting a whole-batch failure would
    /// grow and then shrink the lane over one good submission and report a
    /// chain rejection that never happened — exactly the reading
    /// `docs/operations.md` gives `dub_chain_batch_failed_total`.
    async fn defer_reconciled(
        &self,
        cx: &Cx<'_>,
        rows: &[(&Reservation, [u8; 32])],
        reason: &str,
    ) -> Result<(), WriterError> {
        metrics::counter!("dub_chain_batch_reconciled_total", "lane" => L::NAME)
            .increment(rows.len() as u64);
        tracing::warn!(
            lane = L::NAME,
            batch = rows.len(),
            backoff_secs = BATCH_RECONCILE_BACKOFF.whole_seconds(),
            reason,
            "batch reconciled from chain state; \
             rows that did not land re-queued without spending an attempt"
        );
        self.defer(cx, rows, BATCH_RECONCILE_BACKOFF, reason).await
    }

    /// Re-queue a set of rows at an unchanged attempt, on one shared
    /// `not_before`. The lane accounting is the caller's.
    async fn defer(
        &self,
        cx: &Cx<'_>,
        rows: &[impl Row],
        backoff: time::Duration,
        reason: &str,
    ) -> Result<(), WriterError> {
        let until = OffsetDateTime::now_utc() + backoff;
        for r in rows {
            let outcome = Outcome::Defer {
                until,
                reason,
                cause: Defer::Batch,
            };
            self.record(cx, r.reservation(), outcome).await?;
        }
        Ok(())
    }

    pub(super) async fn next_nonce(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
    ) -> Result<u64, WriterError> {
        if let Some(n) = self.nonce {
            return Ok(n);
        }
        let n = L::account_nonce(chain, cx.signer_account).await?;
        self.nonce = Some(n);
        Ok(n)
    }

    /// Drain rows a previous writer left `SUBMITTING`: reconcile each against
    /// chain state — owned by its candidate → landed, otherwise re-queued.
    ///
    /// Chunked, and a failed chunk does not abandon the rest. A writer that
    /// died mid-batch can leave far more than a batch's worth, and one
    /// unbounded read over all of them would make every stuck row hostage to a
    /// single timeout or unanswered key — and the rows it left behind would
    /// wait for the lane's next restart, which a healthy lane may not reach
    /// for a long time.
    ///
    /// Rows in a chunk that could not be read stay `SUBMITTING`: unknown is
    /// never read as not-yet-landed.
    async fn reconcile_submitting(
        &mut self,
        cx: &Cx<'_>,
        chain: &L::Chain,
    ) -> Result<(), WriterError> {
        let stuck = L::submitting(cx.pool).await?;
        let mut parsed = Vec::with_capacity(stuck.len());
        for r in &stuck {
            match parse_candidate(r) {
                Ok(candidate) => parsed.push((r, candidate)),
                Err(gate) => self.record(cx, r, gate.outcome()).await?,
            }
        }
        if parsed.is_empty() {
            return Ok(());
        }

        let mut unread = 0usize;
        for chunk in parsed.chunks(RECONCILE_READ_CHUNK) {
            let claims: Vec<Claim<'_>> = chunk
                .iter()
                .map(|(r, candidate)| (r.full_username.as_str(), *candidate))
                .collect();
            let owners = match chain.owners(&claims).await {
                Ok(owners) => owners,
                Err(e) => {
                    tracing::warn!(
                        lane = L::NAME,
                        error = %e,
                        rows = chunk.len(),
                        "reconcile owner read failed; those rows stay SUBMITTING"
                    );
                    unread += chunk.len();
                    continue;
                }
            };
            for (r, candidate) in chunk {
                if owners.get(&r.full_username) == Some(candidate) {
                    self.record(cx, r, Outcome::Observed).await?;
                } else {
                    self.record(cx, r, Outcome::Retry(L::RECONCILED)).await?;
                }
            }
        }
        if unread > 0 {
            return Err(anyhow::anyhow!(
                "reconcile could not read {unread} of {} SUBMITTING rows",
                parsed.len()
            )
            .into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SubmitFailureAction {
    Assign,
    Park,
    Retry,
    /// Hold the row on a shared backoff at an unchanged `attempt`, because the
    /// failure is the signer's, not the row's. See [`SIGNER_CONTENTION`].
    Defer,
    Fail,
}

/// The one runtime error that *is* success: the username is already registered
/// to the candidate, so the row is on chain and belongs in `ASSIGNED`.
const ALREADY_REGISTERED: &str = "PeopleLite::AlreadyRegistered";

const UNFUNDED_SIGNER: &str = "Inability to pay some fees";

pub(super) const PARK_BACKOFF_SECS: i64 = 300;

/// Node refusals that say *the signer's next nonce is contested* — or that we
/// never got a verdict at all — not *this row is wrong*.
///
/// One writer signs every registration from one account, and the chain serves
/// that account's transactions in strict nonce order. While an earlier
/// transaction of ours is still waiting in a node's pool it owns that nonce:
/// a replacement may only displace it by offering strictly higher priority, and
/// we attach no tip, so every copy ties and every copy loses. Each row that
/// reaches the writer next gets the identical refusal for a condition none of
/// them caused.
///
/// Charging that to the row is the bug this list exists to close: eight rows
/// once went `FAILED_TERMINAL` in three and a half minutes against a perfectly
/// healthy chain, while the transaction they were queued behind was included
/// minutes later. The whole-batch path already refuses to bill a shared fault
/// to its rows; these make the single-row path agree.
const SIGNER_CONTENTION: &[&str] = &[
    // Pool: our own earlier transaction holds this nonce and ties on priority.
    // Three phrasings of one refusal — the pool's own `TooLowPriority`, and the
    // two wordings RPC servers wrap it in.
    "Priority is too low",
    "priority of the transaction is too low",
    "too low priority",
    // Pool: the identical transaction is already queued. Resubmitting cannot
    // improve on that; waiting can. The legacy RPC says "Transaction Already
    // Imported" and `transactionWatch_v1` "Transaction is already imported";
    // matching is case-insensitive, so this covers both.
    "already imported",
    // Pool: the writer's own signature on the transaction does not check
    // (`BadProof`). The row cannot cause this: the signatures it carries are
    // checked by `PeopleLite` at dispatch and fail as `PeopleLite::` errors.
    // What does cause it is the mortality the writer signed. Once a mortal
    // transaction's 64 blocks have passed, the runtime reads its era as
    // starting at a later block, whose hash is not the one signed, so an
    // expired transaction is refused here and not as an ancient birth block.
    // A birth block reorged off the best chain is refused the same way. The
    // next pass signs afresh against the current head.
    "Transaction has a bad signature",
    // Pool: the block the transaction's mortality counts from is out of the
    // node's reach (`AncientBirthBlock`). With a 64-block era this needs a
    // birth block older than the chain keeps hashes for, so it is rare; an
    // expired transaction shows up as a bad signature instead.
    "Transaction has an ancient birth block",
    // Transport, not verdict: the subscription or the socket died while the
    // transaction was in flight. It may already be in a pool holding our nonce,
    // so the row learns nothing from this and everything behind it is refused
    // the same way. Defer and re-read against chain state on the next pass.
    "chainHead_follow emitted 'stop' event during transaction submission",
    "the connection was lost",
];

/// How long a row waits out a contested nonce. Long enough that a jam clears
/// without the writer hammering the node, short enough that a lane recovers in
/// one poll or two once the incumbent lands.
///
/// Unlike a retry backoff this never escalates, because it is not a failure
/// run: it is one shared condition, and every row behind it waits the same.
pub(super) const SIGNER_CONTENTION_BACKOFF_SECS: i64 = 30;

/// The node's refusal of a nonce *below* the signer's current one: the slot
/// was already consumed, by one of our own transactions the nonce read did not
/// see yet or by something else signing from the same account.
pub(super) const STALE_NONCE: &str = "Transaction is outdated";

pub(super) const STALE_NONCE_BACKOFF_SECS: i64 = 6;

/// What [`finalize`] says when `finalize_timeout` runs out.
///
/// It reads like a rejection and is not one: the transaction is still alive in
/// the pool, still holding the signer's nonce, and may well be included a
/// minute later. Giving up on watching it is a signer-wide condition for the
/// same reason a priority tie is — everything behind it will now be refused —
/// which is why it defers instead of spending the row's attempt. A row deferred
/// here is re-read against chain state on its next pass, so one that did land
/// after the writer stopped watching is assigned rather than written off.
pub(super) const FINALIZE_TIMEOUT: &str = "finalization timed out";

/// The pool's refusal of an extrinsic too heavy or too long for a block
/// (`InvalidTransaction::ExhaustsResources`): the one whole-batch failure that
/// is about the batch's size.
const EXHAUSTS_RESOURCES: &str = "Transaction would exhaust the block limits";

/// Whether a failed batch submission should halve the lane's size. Yes when the
/// pool said the batch is too big. No when the signer's nonce is held or spent
/// elsewhere, or finalization was only slow: those fail the same at any size.
/// Anything else halves, as before, so an unrecognised size limit still
/// resolves itself.
pub(super) fn shrinks_batch(reason: &str) -> bool {
    reason.contains(EXHAUSTS_RESOURCES) || !is_signer_contention(reason)
}

/// Pool error codes of the node's JSON-RPC (`sc-rpc-api`'s `author` errors)
/// that reject a transaction at validation, so it was never imported and can
/// never land: 1010, invalid (fees, stale nonce, bad proof, ancient birth
/// block, exhausted resources, …), and 1014, too low priority (a transaction of
/// ours already holds this nonce and this one, tying on priority, was not
/// imported).
///
/// 1013, `already imported`, is deliberately absent: it says an identical
/// transaction *is* in the pool and may still land.
const POOL_REFUSAL_CODES: &[i32] = &[1010, 1014];

/// Whether a failed submission is the pool refusing the transaction, as
/// opposed to an answer, or a lost connection, that leaves its fate unknown.
///
/// On the legacy RPC a refusal is the error of the submission itself, with one
/// of [`POOL_REFUSAL_CODES`]; on the new one it is an `Invalid` status, which
/// subxt hands over as an error when it ends the progress stream. A transport
/// failure is never a refusal: after one, the transaction may well be in a
/// pool. Anything not recognised here is not a refusal either.
pub(super) fn is_pool_refusal(e: &anyhow::Error) -> bool {
    use subxt::error::{
        BackendError, ExtrinsicError, RpcError, TransactionProgressError, TransactionStatusError,
    };
    use subxt::rpcs::Error as Rpc;

    let refusal = |b: &BackendError| {
        matches!(
            b,
            BackendError::Rpc(RpcError::ClientError(Rpc::User(answer)))
                if POOL_REFUSAL_CODES.contains(&answer.code)
        )
    };
    !is_transport_failure(e)
        && e.chain().any(|cause| {
            if let Some(e) = cause.downcast_ref::<ExtrinsicError>() {
                matches!(
                    e,
                    ExtrinsicError::ErrorSubmittingTransaction(b)
                    | ExtrinsicError::TransactionStatusStreamError(b) if refusal(b)
                )
            } else if let Some(e) = cause.downcast_ref::<TransactionProgressError>() {
                match e {
                    TransactionProgressError::CannotGetNextProgressUpdate(b) => refusal(b),
                    TransactionProgressError::TransactionStatusError(
                        TransactionStatusError::Invalid(_),
                    ) => true,
                    _ => false,
                }
            } else if let Some(b) = cause.downcast_ref::<BackendError>() {
                refusal(b)
            } else {
                false
            }
        })
}

/// Whether a failed submission lost its connection to the node rather than
/// getting an answer from it.
fn is_transport_failure(e: &anyhow::Error) -> bool {
    use subxt::error::{
        BackendError, ExtrinsicError, TransactionEventsError, TransactionProgressError,
    };

    e.chain().any(|cause| {
        if let Some(e) = cause.downcast_ref::<ExtrinsicError>() {
            match e {
                ExtrinsicError::ErrorSubmittingTransaction(b)
                | ExtrinsicError::TransactionStatusStreamError(b) => is_transport_backend(b),
                ExtrinsicError::UnexpectedEndOfTransactionStatusStream => true,
                _ => false,
            }
        } else if let Some(e) = cause.downcast_ref::<TransactionProgressError>() {
            match e {
                TransactionProgressError::CannotGetNextProgressUpdate(b) => is_transport_backend(b),
                TransactionProgressError::UnexpectedEndOfTransactionStatusStream => true,
                _ => false,
            }
        } else if let Some(e) = cause.downcast_ref::<TransactionEventsError>() {
            match e {
                TransactionEventsError::CannotFetchBlockBody { error, .. } => {
                    is_transport_backend(error)
                }
                _ => false,
            }
        } else if let Some(b) = cause.downcast_ref::<BackendError>() {
            is_transport_backend(b)
        } else {
            false
        }
    })
}

fn is_transport_backend(e: &subxt::error::BackendError) -> bool {
    use subxt::{
        error::{BackendError, RpcError},
        rpcs::Error as Rpc,
    };

    match e {
        BackendError::Rpc(RpcError::ClientError(Rpc::User(_))) => false,
        BackendError::Rpc(RpcError::ClientError(
            Rpc::Client(_) | Rpc::DisconnectedWillReconnect(_),
        )) => true,
        BackendError::Rpc(RpcError::SubscriptionDropped | RpcError::LimitReached) => true,
        _ => false,
    }
}

fn is_signer_contention(reason: &str) -> bool {
    let lowered = reason.to_lowercase();
    reason.contains(FINALIZE_TIMEOUT)
        || reason.contains(STALE_NONCE)
        || SIGNER_CONTENTION
            .iter()
            .any(|refusal| lowered.contains(&refusal.to_lowercase()))
}

/// The pallets whose dispatch errors are a verdict on the row itself.
///
/// The registration call is `PeopleLite.attest`, and its reservation leg runs
/// in `Resources`. When either pallet rejects the call in an included block,
/// it has checked this row's own payload or candidate: a signature, the ring
/// key, the account, the username, the reservation. Submitting the same bytes
/// again gets the same answer and costs another fee. So by default a row
/// rejected by one of these pallets fails on the first pass, including for
/// errors a future runtime adds, unless the error is listed in
/// [`NOT_THE_ROWS_FAULT`].
///
/// This only covers dispatch errors, which subxt renders as `Pallet::Variant`.
/// Transport and pool errors carry no verdict about the row. They keep the
/// retry budget, or the deferrals above.
const REGISTRATION_PALLETS: &[&str] = &["PeopleLite::", "Resources::"];

/// Errors from [`REGISTRATION_PALLETS`] that are about the attester or the
/// network, not the row. Every row in the outbox would get the same answer, so
/// failing on them would empty the queue: at once on the first pass, or within
/// minutes if they spent the retry budget. They park instead, like an unfunded
/// signer: the row waits [`PARK_BACKOFF_SECS`] at an unchanged attempt and is
/// never failed for it. Unlike an unfunded signer these are dispatch errors,
/// so each parked pass pays one transaction fee for the batch it submitted.
///
/// `PeopleLite::AlreadyRegistered` is not listed. It means success and is
/// handled before this check.
const NOT_THE_ROWS_FAULT: &[&str] = &[
    // The attester has used up its attestation allowance.
    "PeopleLite::NoAttestationAllowance",
    // The paid registrations for the current period are used up.
    "PeopleLite::PaidRegistrationLimitReached",
    // The network-wide `MaxLitePeople` cap is reached.
    "PeopleLite::TooManyLitePeople",
    // The runtime has not set up the lite-people collection yet.
    "PeopleLite::LitePeopleCollectionNotCreated",
];

fn is_attester_condition(reason: &str) -> bool {
    NOT_THE_ROWS_FAULT
        .iter()
        .any(|error| reason.contains(error))
}

fn is_deterministic_rejection(reason: &str) -> bool {
    REGISTRATION_PALLETS
        .iter()
        .any(|pallet| reason.contains(pallet))
        && !is_attester_condition(reason)
}

pub(super) fn terminal_reason(reason: &str) -> String {
    if is_deterministic_rejection(reason) {
        format!("rejected deterministically, not retried: {reason}")
    } else {
        format!("max attempts reached: {reason}")
    }
}

pub(super) fn classify_submit_failure(
    reason: &str,
    observed_owner: Option<[u8; 32]>,
    candidate: [u8; 32],
    completed_attempts: i32,
    max_attempts: i32,
) -> SubmitFailureAction {
    if observed_owner == Some(candidate) || reason.contains(ALREADY_REGISTERED) {
        SubmitFailureAction::Assign
    } else if reason.contains(UNFUNDED_SIGNER) || is_attester_condition(reason) {
        SubmitFailureAction::Park
    } else if is_signer_contention(reason) {
        // Deliberately ahead of the max-attempts check: a row that has already
        // spent its budget on unrelated failures must still not die of somebody
        // else's traffic jam.
        SubmitFailureAction::Defer
    } else if is_deterministic_rejection(reason) || completed_attempts >= max_attempts {
        SubmitFailureAction::Fail
    } else {
        SubmitFailureAction::Retry
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNFUNDED_ERROR: &str = "max attempts reached: Error during transaction progress: \
         The transaction is not valid: Invalid transaction: Inability to pay some fees \
         (e.g. account balance too low)";

    #[test]
    fn pool_refusals_are_told_apart_from_an_unknown_fate() {
        use subxt::{
            error::{
                BackendError, ExtrinsicError, RpcError, TransactionProgressError,
                TransactionStatusError,
            },
            rpcs::{Error as Rpc, UserError},
        };

        let answered = |code: i32, message: &str| {
            BackendError::from(Rpc::User(UserError {
                code,
                message: message.into(),
                data: None,
            }))
        };
        let refused = [
            anyhow::Error::from(ExtrinsicError::ErrorSubmittingTransaction(answered(
                1010,
                "Invalid Transaction: Inability to pay some fees (e.g. account balance too low)",
            ))),
            anyhow::Error::from(ExtrinsicError::ErrorSubmittingTransaction(answered(
                1010,
                "Invalid Transaction: Transaction is outdated",
            ))),
            anyhow::Error::from(ExtrinsicError::ErrorSubmittingTransaction(answered(
                1014,
                "Priority is too low: (5 vs 5)",
            ))),
            anyhow::Error::from(TransactionProgressError::TransactionStatusError(
                TransactionStatusError::Invalid("Inability to pay some fees".into()),
            )),
        ];
        for e in &refused {
            assert!(is_pool_refusal(e), "{e:#}");
        }

        let unknown = [
            // An identical transaction is in the pool and may still land.
            anyhow::Error::from(ExtrinsicError::ErrorSubmittingTransaction(answered(
                1013,
                "Transaction Already Imported",
            ))),
            anyhow::Error::from(ExtrinsicError::ErrorSubmittingTransaction(
                BackendError::from(Rpc::DisconnectedWillReconnect("reset".into())),
            )),
            anyhow::Error::from(ExtrinsicError::UnexpectedEndOfTransactionStatusStream),
            anyhow::Error::from(BackendError::Rpc(RpcError::SubscriptionDropped)),
            anyhow::Error::from(TransactionProgressError::TransactionStatusError(
                TransactionStatusError::Dropped("pool full".into()),
            )),
            // Only the node's typed answer counts, never the text of an error.
            anyhow::anyhow!("{UNFUNDED_ERROR}"),
        ];
        for e in &unknown {
            assert!(!is_pool_refusal(e), "{e:#}");
        }
    }

    #[test]
    fn an_unrecognised_failure_retries_then_fails_without_becoming_assigned() {
        let candidate = [7; 32];
        let reason = "Rpc error: the node answered something unexpected";

        assert_eq!(
            classify_submit_failure(reason, None, candidate, 1, 3),
            SubmitFailureAction::Retry
        );
        assert_eq!(
            classify_submit_failure(reason, None, candidate, 3, 3),
            SubmitFailureAction::Fail
        );
    }

    #[test]
    fn a_rejected_payload_fails_on_the_first_pass() {
        // Garbage that passes intake's shape checks. Every resubmission would
        // get the same verdict and pay another fee.
        let candidate = [7; 32];
        for error in [
            "PeopleLite::InvalidAttestationSignature",
            "PeopleLite::InvalidProofOfOwnership",
            "PeopleLite::InvalidConsumerRegistrationAccount",
            "PeopleLite::KeyAlreadyInUse",
            "PeopleLite::AccountInUse",
            "Resources::InvalidProofOfOwnership",
            "Resources::UsernameTaken",
            // An error a later runtime adds is the row's too, by default.
            "PeopleLite::SomethingNew",
        ] {
            for reason in [error.to_string(), format!("proxied call failed: {error}")] {
                assert_eq!(
                    classify_submit_failure(&reason, None, candidate, 1, 8),
                    SubmitFailureAction::Fail,
                    "{reason} should fail on the first pass"
                );
                assert!(
                    terminal_reason(&reason).starts_with("rejected deterministically"),
                    "{reason} should be reported as a deterministic rejection"
                );
            }
        }
    }

    #[test]
    fn a_registration_error_about_the_attester_parks_and_never_fails_the_row() {
        // Every row would get these, so failing on them, at once or once the
        // budget ran out, would empty the outbox.
        let candidate = [7; 32];
        for error in NOT_THE_ROWS_FAULT {
            let reason = format!("proxied call failed: {error}");
            for completed in [1, 8, 99] {
                assert_eq!(
                    classify_submit_failure(&reason, None, candidate, completed, 8),
                    SubmitFailureAction::Park,
                    "{error} is not the row's fault (attempt {completed})"
                );
            }
            assert_eq!(
                classify_submit_failure(&reason, Some(candidate), candidate, 99, 8),
                SubmitFailureAction::Assign,
                "a row the chain shows as landed is landed"
            );
        }
    }

    #[test]
    fn a_dispatch_error_outside_the_registration_pallets_keeps_the_retry_budget() {
        // A broken proxy or an unauthorised attester is the signer's fault,
        // and every row would get the same answer.
        let candidate = [7; 32];
        for reason in [
            "Proxy::NotProxy",
            "proxied call failed: BadOrigin",
            "Utility::TooManyCalls",
        ] {
            assert_eq!(
                classify_submit_failure(reason, None, candidate, 1, 8),
                SubmitFailureAction::Retry,
                "{reason} is not a verdict on the row"
            );
        }
    }

    #[test]
    fn an_unfunded_signer_parks_and_never_becomes_terminal() {
        let candidate = [7; 32];

        assert_eq!(
            classify_submit_failure(UNFUNDED_ERROR, None, candidate, 1, 3),
            SubmitFailureAction::Park
        );
        assert_eq!(
            classify_submit_failure(UNFUNDED_ERROR, None, candidate, 99, 3),
            SubmitFailureAction::Park
        );
        assert_eq!(
            classify_submit_failure(UNFUNDED_ERROR, Some(candidate), candidate, 99, 3),
            SubmitFailureAction::Assign
        );
    }

    #[test]
    fn a_deterministic_rejection_fails_on_the_first_pass() {
        let candidate = [7; 32];
        let reason = "proxied call failed: Resources::UsernameReservationTaken";

        assert_eq!(
            classify_submit_failure(reason, None, candidate, 1, 8),
            SubmitFailureAction::Fail
        );
        assert_eq!(
            classify_submit_failure(reason, Some(candidate), candidate, 1, 8),
            SubmitFailureAction::Assign
        );
        assert_eq!(
            classify_submit_failure(
                "proxied call failed: Proxy::Whatever",
                None,
                candidate,
                1,
                8
            ),
            SubmitFailureAction::Retry
        );
    }

    #[test]
    fn every_reservation_leg_rejection_fails_on_the_first_pass() {
        let candidate = [7; 32];
        // All three abort `attest` before the lite username is written, and the
        // consumer signature covers `reserved_username`, so no resubmission
        // this writer can build would land. Retrying only spends fees.
        for error in [
            "Resources::UsernameReservationTaken",
            "Resources::QueueFull",
            "Resources::AlreadyHasReservation",
        ] {
            let reason = format!("proxied call failed: {error}");
            assert_eq!(
                classify_submit_failure(&reason, None, candidate, 1, 8),
                SubmitFailureAction::Fail,
                "{error} should not be retried"
            );
            assert!(
                terminal_reason(&reason).starts_with("rejected deterministically, not retried"),
                "{error} should be reported as a deterministic rejection"
            );
        }
    }

    #[test]
    fn a_queue_full_from_another_pallet_still_retries() {
        // The match is a substring test, so the guard is the pallet prefix.
        // Only `Resources`' queue bounds the reservation leg.
        let candidate = [7; 32];
        assert_eq!(
            classify_submit_failure(
                "proxied call failed: DotnsGateway::QueueFull",
                None,
                candidate,
                1,
                8
            ),
            SubmitFailureAction::Retry
        );
    }

    #[test]
    fn terminal_text_names_the_rule_that_ended_the_row() {
        assert!(terminal_reason("Resources::UsernameReservationTaken")
            .starts_with("rejected deterministically, not retried"));
        assert!(terminal_reason("dispatch failed").starts_with("max attempts reached"));
    }

    #[test]
    fn submit_error_assigns_only_after_successful_reconciliation() {
        let candidate = [7; 32];

        assert_eq!(
            classify_submit_failure("finalization timed out", Some(candidate), candidate, 1, 3),
            SubmitFailureAction::Assign
        );
        assert_eq!(
            classify_submit_failure(ALREADY_REGISTERED, None, candidate, 1, 3),
            SubmitFailureAction::Assign
        );
        assert_eq!(
            classify_submit_failure("dispatch failed", Some([8; 32]), candidate, 1, 3),
            SubmitFailureAction::Retry
        );
    }

    /// The refusal that killed eight rows in three and a half minutes against a
    /// healthy chain: the writer's own earlier transaction held the nonce, and
    /// every row queued behind it was billed for the wait.
    const CONTESTED_NONCE: &str = "Error during transaction progress: The transaction is not \
         valid: Invalid transaction: priority of the transaction is too low \
         (pool 278 > current 278)";

    #[test]
    fn a_contested_nonce_defers_and_never_becomes_terminal() {
        let candidate = [7; 32];

        assert_eq!(
            classify_submit_failure(CONTESTED_NONCE, None, candidate, 1, 8),
            SubmitFailureAction::Defer
        );
        // The point of the fix: a row out of attempts still may not die of a
        // queue it did not cause.
        assert_eq!(
            classify_submit_failure(CONTESTED_NONCE, None, candidate, 8, 8),
            SubmitFailureAction::Defer
        );
        assert_eq!(
            classify_submit_failure(CONTESTED_NONCE, Some(candidate), candidate, 99, 8),
            SubmitFailureAction::Assign
        );
    }

    #[test]
    fn every_signer_wide_refusal_defers_rather_than_spending_the_row() {
        let candidate = [7; 32];
        for refusal in SIGNER_CONTENTION
            .iter()
            .chain([&FINALIZE_TIMEOUT, &STALE_NONCE])
        {
            let reason = format!("Error during transaction progress: {refusal}");
            assert_eq!(
                classify_submit_failure(&reason, None, candidate, 8, 8),
                SubmitFailureAction::Defer,
                "{refusal} belongs to the signer, not the row"
            );
        }
    }

    #[test]
    fn a_finalization_timeout_holds_the_row_instead_of_charging_it() {
        // The transaction is still in the pool holding the nonce; the writer
        // only stopped watching. Charging the attempt is what turned rows that
        // later landed into `FAILED_TERMINAL` liars.
        let candidate = [7; 32];
        assert_eq!(
            classify_submit_failure(FINALIZE_TIMEOUT, None, candidate, 1, 3),
            SubmitFailureAction::Defer
        );
        assert_eq!(
            classify_submit_failure(FINALIZE_TIMEOUT, None, candidate, 3, 3),
            SubmitFailureAction::Defer
        );
    }

    #[test]
    fn a_row_level_rejection_still_spends_its_attempt() {
        // The guard on the deferral: only signer-wide refusals skip the budget.
        let candidate = [7; 32];
        assert_eq!(
            classify_submit_failure(
                "Rpc error: the node answered something unexpected",
                None,
                candidate,
                8,
                8
            ),
            SubmitFailureAction::Fail
        );
        assert!(!is_signer_contention("Resources::QueueFull"));
    }

    #[test]
    fn an_already_imported_refusal_is_the_signers_in_either_wording() {
        assert!(is_signer_contention("Transaction Already Imported"));
        assert!(is_signer_contention(
            "Transaction is invalid: Transaction is already imported"
        ));
    }

    #[test]
    fn only_a_size_related_batch_failure_shrinks_the_lane() {
        assert!(shrinks_batch(
            "Transaction is invalid: Invalid transaction: \
             Transaction would exhaust the block limits"
        ));
        assert!(!shrinks_batch(&format!("tx error: {STALE_NONCE}")));
        assert!(!shrinks_batch(FINALIZE_TIMEOUT));
        assert!(!shrinks_batch("Priority is too low: (278 vs 278)"));
        assert!(
            shrinks_batch("an error nothing above recognises"),
            "an unrecognised failure halves, so an unknown size limit still resolves"
        );
    }

    #[test]
    fn a_lost_connection_never_shrinks_the_lane() {
        use subxt::{
            error::{BackendError, ExtrinsicError, RpcError, TransactionProgressError},
            rpcs::{Error as Rpc, UserError},
        };

        let dropped = || BackendError::from(Rpc::DisconnectedWillReconnect("reset".into()));
        let timed_out = || BackendError::from(Rpc::Client("request timeout".into()));
        let lost = [
            anyhow::Error::from(ExtrinsicError::ErrorSubmittingTransaction(timed_out())),
            anyhow::Error::from(ExtrinsicError::TransactionStatusStreamError(dropped())),
            anyhow::Error::from(ExtrinsicError::UnexpectedEndOfTransactionStatusStream),
            anyhow::Error::from(TransactionProgressError::CannotGetNextProgressUpdate(
                dropped(),
            )),
            anyhow::Error::from(BackendError::Rpc(RpcError::SubscriptionDropped))
                .context("submitting the batch"),
        ];
        for e in &lost {
            assert!(is_transport_failure(e), "{e:#}");
        }

        // The node's own JSON-RPC answer, where pool refusals arrive.
        let refused = anyhow::Error::from(ExtrinsicError::ErrorSubmittingTransaction(
            BackendError::from(Rpc::User(UserError {
                code: 1010,
                message: format!("Invalid Transaction: {EXHAUSTS_RESOURCES}"),
                data: None,
            })),
        ));
        assert!(!is_transport_failure(&refused));
        assert!(shrinks_batch(&refused.to_string()));
        assert!(!is_transport_failure(&anyhow::anyhow!("anything else")));
    }

    #[test]
    fn rendered_already_registered_still_assigns() {
        assert_eq!(
            classify_submit_failure(
                "proxied call failed: PeopleLite::AlreadyRegistered",
                None,
                [7; 32],
                1,
                3
            ),
            SubmitFailureAction::Assign
        );
        assert_eq!(
            classify_submit_failure(
                "proxied call failed: DotnsGateway::AlreadyRegistered",
                None,
                [7; 32],
                1,
                3
            ),
            SubmitFailureAction::Retry
        );
    }
}
