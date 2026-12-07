// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! The pipelined dotNS lane.
//!
//! Up to `window` Asset Hub transactions wait for inclusion at once, on
//! consecutive nonces of the one signer; each is followed by a watch until it
//! finalizes. The rule everything here protects: **a row whose transaction
//! ended without a verdict stays `SUBMITTING` until chain evidence settles
//! it.** It is never sent again while its first transaction could still land,
//! and never charged an attempt for a transaction that did not land.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use subxt::events::Phase;
use subxt::tx::{TransactionProgress, TransactionStatus};
use subxt::utils::H256;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::dotns::{mark, sign, Dotns, Signed, DOTNS_TX_MORTALITY_BLOCKS};
use super::engine::{Cx, Drain, FINALIZE_TIMEOUT};
use super::error::{Op, WriterError};
use super::events::{verdict, Verdict};
use super::failure::{self, Failure, Refusal, Refused};
use super::lane::{Defer, Lane as _, Outcome};
use super::link::Link as _;
use crate::chain::asset_hub::{AssetHub, RawEvents};
use crate::chain::outbox::{self, DotnsInFlight, Fenced, Reservation};
use crate::chain::registry::{Claim, NameRegistry as _};

/// How long a broadcast waits for the pool's first answer before treating the
/// transaction as of unknown fate.
const FIRST_STATUS: Duration = Duration::from_secs(12);

/// Consecutive broadcasts of unknown fate after which the lane stops sending
/// and only probes.
const BREAKER_AFTER: u32 = 5;

/// The longest the breaker waits between two probes, however many have gone
/// unanswered.
const PROBE_INTERVAL_MAX: Duration = Duration::from_secs(300);

/// Block bodies the sweep reads per pass, so a backlog cannot push a pass past
/// the lane's stall bound.
const SWEEP_BLOCKS_PER_PASS: usize = 64;

/// Sweeps of one decided transaction, each unable to read a block body of its
/// window, after which its rows stop waiting for that body and are retried at
/// the cost of an attempt.
const UNREADABLE_SWEEPS_BEFORE_RETRY: u32 = 5;

/// How soon a row the sweep found never landed is due again.
const UNLANDED_BACKOFF: time::Duration = time::Duration::seconds(2);

type Progress = TransactionProgress<
    chain_types::AssetHubConfig,
    subxt::client::OnlineClientAtBlockImpl<chain_types::AssetHubConfig>,
>;
type Status = TransactionStatus<
    chain_types::AssetHubConfig,
    subxt::client::OnlineClientAtBlockImpl<chain_types::AssetHubConfig>,
>;

/// A transaction the lane follows, from acceptance to its watch's last message.
struct Followed {
    rows: Vec<(Reservation, [u8; 32])>,
    /// Not yet seen in a best block: holds a slot of the window.
    pending: bool,
    sent: Instant,
}

/// What a watch tells the lane.
enum Msg {
    Included { hash: H256, block: H256 },
    Verdict { hash: H256, verdict: Verdict },
    NoVerdict { hash: H256, reason: String },
}

/// A finalized block body the sweep read: its hash and its extrinsics' hashes.
struct Body {
    hash: H256,
    extrinsics: Vec<H256>,
}

/// The dotNS lane's state between passes.
pub(super) struct Pipeline {
    /// Most transactions pending inclusion at once.
    window: usize,
    /// The lane's poll interval: the longest a pass waits for a watch, and the
    /// least time between two sweeps and between two breaker probes.
    poll: Duration,
    /// Settlement's interval while it is enabled.
    settle_interval: Option<Duration>,
    /// When a pass last returned idle, which is when settlement gets a turn.
    last_idle: Instant,
    /// Bumped by every restart; messages from an older generation are dropped.
    generation: u64,
    tx: mpsc::UnboundedSender<(u64, Msg)>,
    rx: mpsc::UnboundedReceiver<(u64, Msg)>,
    watches: JoinSet<()>,
    /// Which transaction each running watch follows, so a watch that ends
    /// without sending its last message (a panic) is not followed forever.
    watching: HashMap<tokio::task::Id, H256>,
    followed: HashMap<H256, Followed>,
    /// Consecutive broadcasts of unknown fate.
    unknown_run: u32,
    last_probe: Option<Instant>,
    last_sweep: Option<Instant>,
    /// Finalized block bodies the sweep has read. They describe the finalized
    /// chain, not the watches, so a restart keeps them and the next sweep
    /// resumes where the last one stopped.
    bodies: BTreeMap<u64, Body>,
    /// Per decided transaction, how many sweeps in a row could not read a body
    /// of its window. Kept across restarts, like `bodies`.
    unreadable: HashMap<H256, u32>,
    /// Whether a `SUBMITTING` row from before the pipelined lane is unreleased.
    legacy_waiting: bool,
}

impl Default for Pipeline {
    fn default() -> Self {
        Self::new(1, Duration::from_secs(2), None)
    }
}

impl Pipeline {
    pub(super) fn new(window: usize, poll: Duration, settle_interval: Option<Duration>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        metrics::gauge!("dub_dotns_breaker_open").set(0.0);
        Self {
            window: window.max(1),
            poll,
            settle_interval,
            last_idle: Instant::now(),
            generation: 0,
            tx,
            rx,
            watches: JoinSet::new(),
            watching: HashMap::new(),
            followed: HashMap::new(),
            unknown_run: 0,
            last_probe: None,
            last_sweep: None,
            bodies: BTreeMap::new(),
            unreadable: HashMap::new(),
            legacy_waiting: false,
        }
    }

    /// Nothing is pending or included: work outside the lane may borrow the
    /// nonce.
    pub(super) fn is_quiet(&self) -> bool {
        self.followed.is_empty()
    }

    fn pending(&self) -> usize {
        self.followed.values().filter(|f| f.pending).count()
    }

    fn breaker_open(&self) -> bool {
        self.unknown_run >= BREAKER_AFTER
    }

    /// How long the open breaker waits after a probe before the next one.
    /// Never shorter than the probe itself can take to go unanswered, and
    /// doubled by every probe that goes unanswered, up to
    /// [`PROBE_INTERVAL_MAX`].
    fn probe_interval(&self) -> Duration {
        let base = self.poll.max(FIRST_STATUS);
        let unanswered = self.unknown_run.saturating_sub(BREAKER_AFTER).min(16);
        base.saturating_mul(1 << unanswered)
            .min(PROBE_INTERVAL_MAX.max(base))
    }

    /// Forget every watch and everything they followed. Their rows stay
    /// `SUBMITTING`, and the sweep settles them. What the sweep has read of
    /// the finalized chain is kept.
    fn reset(&mut self) {
        self.watches.abort_all();
        self.watching.clear();
        self.followed.clear();
        self.generation += 1;
        while self.rx.try_recv().is_ok() {}
        self.last_sweep = None;
        self.record_gauges();
    }

    fn record_gauges(&self) {
        let pending = self.pending();
        metrics::gauge!("dub_dotns_in_flight", "state" => "pending").set(pending as f64);
        metrics::gauge!("dub_dotns_in_flight", "state" => "included")
            .set((self.followed.len() - pending) as f64);
    }
}

/// Bring the lane up from an unknown state: drop every watch, so none can
/// write under a newer lease, and leave the rows they followed to the sweep.
pub(super) async fn restart(drain: &mut Drain<Dotns>, _cx: &Cx<'_>) -> Result<(), WriterError> {
    drain.nonce = None;
    drain.fence = None;
    drain.pipe.reset();
    metrics::counter!("dub_dotns_nonce_resync_total", "cause" => "restart").increment(1);
    Ok(())
}

/// One pass of the pipelined lane. `Ok(true)` means idle: nothing was due and
/// nothing is in flight.
pub(super) async fn pass(drain: &mut Drain<Dotns>, cx: &Cx<'_>) -> Result<bool, WriterError> {
    let Some(chain) = drain.link.up().await else {
        return Ok(true);
    };
    drain.settled.store(false, Ordering::Relaxed);
    collect(drain, cx, &chain, None).await?;
    sweep(drain, cx, &chain).await?;

    if let Some(why) = hold(drain) {
        tracing::debug!(why, "dotns lane holding new broadcasts");
        return wait_or_idle(drain, cx, &chain).await;
    }

    let due = Dotns::claim(cx.pool, i64::from(drain.batch.size)).await?;
    if due.is_empty() {
        return wait_or_idle(drain, cx, &chain).await;
    }
    if finality_lagging(&chain).await {
        tracing::debug!("dotns lane holding new broadcasts: Asset Hub finality is lagging");
        return wait_or_idle(drain, cx, &chain).await;
    }
    cx.hold().await?;
    let ctx = match drain.link.ctx(&chain).await {
        Ok(ctx) => ctx,
        Err(e) => {
            let reason = format!("lane context read failed: {e:#}");
            drain.link.ctx_failed(&reason);
            drain.retry_batch(cx, &due, &reason, false).await?;
            return Ok(true);
        }
    };
    if let Some(cap) = <super::link::DotnsLink as super::link::Link>::batch_cap(&ctx) {
        drain.batch.cap_at(cap);
    }
    let due = &due[..due.len().min(usize::from(drain.batch.size))];
    let submittable = drain.triage(cx, &chain, ctx, due).await?;
    if submittable.is_empty() {
        return wait_or_idle(drain, cx, &chain).await;
    }
    if drain.pipe.breaker_open() {
        drain.pipe.last_probe = Some(Instant::now());
        tracing::warn!("dotns lane breaker open; sending one probe broadcast");
    }
    broadcast(drain, cx, &chain, &submittable).await?;
    Ok(false)
}

/// Why new broadcasts wait this pass, if they do, of the reasons that need no
/// chain read.
fn hold(drain: &Drain<Dotns>) -> Option<&'static str> {
    let pipe = &drain.pipe;
    if pipe.pending() >= pipe.window {
        return Some("window full");
    }
    if pipe.legacy_waiting {
        return Some("waiting for rows from before the pipelined lane to be released");
    }
    if let Some(interval) = pipe.settle_interval {
        if pipe.last_idle.elapsed() > interval * 2 {
            return Some("settlement overdue");
        }
    }
    if pipe.breaker_open()
        && pipe
            .last_probe
            .is_some_and(|at| at.elapsed() < pipe.probe_interval())
    {
        return Some("breaker open");
    }
    None
}

/// Whether finality lags so far behind the best block that a new transaction
/// would be dated from the best block, which a reorg can void.
async fn finality_lagging(chain: &AssetHub) -> bool {
    match (chain.best_head().await, chain.finalized_head().await) {
        (Ok((best, _)), Ok((finalized, _))) => {
            best.saturating_sub(finalized) > DOTNS_TX_MORTALITY_BLOCKS / 2
        }
        _ => false,
    }
}

/// End a pass that sent nothing: wait for a watch if any is in flight (busy),
/// otherwise report idle, which is settlement's turn.
async fn wait_or_idle(
    drain: &mut Drain<Dotns>,
    cx: &Cx<'_>,
    chain: &AssetHub,
) -> Result<bool, WriterError> {
    if drain.pipe.followed.is_empty() {
        let idle = !drain.settled.load(Ordering::Relaxed);
        if idle {
            // Settlement runs after an idle pass, so only that resets its hold.
            drain.pipe.last_idle = Instant::now();
        }
        return Ok(idle);
    }
    let poll = drain.pipe.poll;
    collect(drain, cx, chain, Some(poll)).await?;
    Ok(false)
}

/// How the pool first answered a broadcast.
enum FirstStatus {
    Accepted(Box<Progress>, Option<Status>),
    /// Refused, and it cannot land: its rows are settled now.
    Refused(String, Refusal),
    /// Refused over a transaction the pool already holds, which may be this
    /// very one: its rows wait for chain evidence, like an unknown fate. The
    /// pool did answer, so the breaker does not count it.
    Held(String),
    /// No answer from the pool: its rows wait for chain evidence.
    Unknown(String),
}

impl FirstStatus {
    fn refused(message: String, refusal: Refusal) -> Self {
        if refusal.may_still_land() {
            FirstStatus::Held(message)
        } else {
            FirstStatus::Refused(message, refusal)
        }
    }

    /// A submission that errored instead of answering with a status. The
    /// legacy RPC reports a pool refusal this way; a transport failure, or
    /// anything else, leaves the transaction's fate unknown.
    async fn from_error(chain: &AssetHub, signed: &Signed, e: anyhow::Error) -> Self {
        let message = e.to_string();
        let e = failure::typed(e, chain, signed.encoded()).await;
        match e.downcast_ref::<Refused>() {
            Some(refused) => FirstStatus::refused(message, refused.refusal.clone()),
            None => FirstStatus::Unknown(message),
        }
    }
}

async fn first_status(chain: &AssetHub, signed: &Signed) -> FirstStatus {
    let mut progress = match signed.submit_and_watch().await {
        Ok(progress) => progress,
        Err(e) => return FirstStatus::from_error(chain, signed, e.into()).await,
    };
    match tokio::time::timeout(FIRST_STATUS, progress.next()).await {
        Err(_) => FirstStatus::Unknown(format!(
            "no transaction status within {}s",
            FIRST_STATUS.as_secs()
        )),
        Ok(None) => FirstStatus::Unknown("status stream ended before the first status".into()),
        Ok(Some(Err(e))) => FirstStatus::from_error(chain, signed, e.into()).await,
        Ok(Some(Ok(status))) => match status {
            // `transactionWatch_v1` reports every refusal this way, the pool's
            // own included; revalidating says which it was.
            TransactionStatus::Invalid { message } => FirstStatus::refused(
                message,
                failure::invalid_status(chain, signed.encoded()).await,
            ),
            TransactionStatus::Error { message } | TransactionStatus::Dropped { message } => {
                FirstStatus::Unknown(message)
            }
            TransactionStatus::Validated
            | TransactionStatus::Broadcasted
            | TransactionStatus::NoLongerInBestBlock => {
                FirstStatus::Accepted(Box::new(progress), None)
            }
            other => FirstStatus::Accepted(Box::new(progress), Some(other)),
        },
    }
}

/// Sign, mark and broadcast `rows` as one extrinsic, and act on the pool's
/// first answer.
async fn broadcast(
    drain: &mut Drain<Dotns>,
    cx: &Cx<'_>,
    chain: &AssetHub,
    rows: &[(&Reservation, [u8; 32])],
) -> Result<(), WriterError> {
    let nonce = match drain.next_nonce(cx, chain).await {
        Ok(nonce) => nonce,
        Err(e) => {
            let reason = format!("{}: {e}", Dotns::NONCE_FETCH);
            return drain.retry_batch(cx, rows, &reason, false).await;
        }
    };
    let (signed, signing) = match sign(cx, chain, nonce, rows).await {
        Ok(signed) => signed,
        Err(e) => {
            drain.nonce = None;
            let reason = format!("signing failed: {e:#}");
            return drain.retry_batch(cx, rows, &reason, false).await;
        }
    };
    let hash = signed.hash();
    let tx_hash = format!("{hash:?}");
    for (r, _) in rows {
        mark(cx, r, &tx_hash, signing).await?;
    }
    tracing::info!(
        batch = rows.len(),
        nonce,
        birth_block = signing.birth_block,
        tx = %tx_hash,
        pending = drain.pipe.pending(),
        included = drain.pipe.followed.len() - drain.pipe.pending(),
        "broadcasting dotns reservation"
    );
    let sent = Instant::now();

    match first_status(chain, &signed).await {
        FirstStatus::Accepted(progress, first) => {
            drain.nonce = Some(nonce + 1);
            drain.batch.succeeded();
            close_breaker(&mut drain.pipe);
            let owned: Vec<(Reservation, [u8; 32])> =
                rows.iter().map(|(r, c)| ((*r).clone(), *c)).collect();
            let single = owned.len() == 1;
            drain.pipe.followed.insert(
                hash,
                Followed {
                    rows: owned,
                    pending: true,
                    sent,
                },
            );
            let tx = drain.pipe.tx.clone();
            let generation = drain.pipe.generation;
            let limit = cx.finalize_timeout;
            let task = drain.pipe.watches.spawn(async move {
                let msg = watch(*progress, first, hash, single, limit, &tx, generation).await;
                let _ = tx.send((generation, msg));
            });
            drain.pipe.watching.insert(task.id(), hash);
            drain.pipe.record_gauges();
            if drain.pipe.window == 1 {
                while drain.pipe.followed.contains_key(&hash) {
                    collect(drain, cx, chain, Some(cx.finalize_timeout)).await?;
                }
            }
            Ok(())
        }
        FirstStatus::Refused(reason, refusal) => {
            drain.nonce = None;
            close_breaker(&mut drain.pipe);
            metrics::counter!("dub_dotns_nonce_resync_total", "cause" => "refused").increment(1);
            let failure = Failure::Refused(refusal);
            drain.fence = Some(tx_hash);
            let done = if let [(r, candidate)] = rows {
                let observed = chain
                    .owner((r.full_username.as_str(), *candidate))
                    .await
                    .ok()
                    .flatten();
                drain
                    .settle(cx, r, *candidate, observed, &failure, &reason)
                    .await
            } else {
                drain
                    .retry_batch(cx, rows, &reason, failure.shrinks_batch())
                    .await
            };
            drain.fence = None;
            done
        }
        FirstStatus::Held(reason) => {
            drain.nonce = None;
            close_breaker(&mut drain.pipe);
            metrics::counter!("dub_dotns_nonce_resync_total", "cause" => "held").increment(1);
            tracing::warn!(
                tx = %tx_hash,
                reason,
                "dotns broadcast refused over a transaction the pool already holds; \
                 its rows wait for chain evidence"
            );
            Ok(())
        }
        FirstStatus::Unknown(reason) => {
            drain.nonce = None;
            metrics::counter!("dub_dotns_nonce_resync_total", "cause" => "unknown").increment(1);
            drain.pipe.unknown_run += 1;
            if drain.pipe.breaker_open() {
                // Timed from the end of the broadcast, which can outlast the
                // probe interval waiting for its first status.
                drain.pipe.last_probe = Some(Instant::now());
            }
            if drain.pipe.unknown_run == BREAKER_AFTER {
                metrics::gauge!("dub_dotns_breaker_open").set(1.0);
                tracing::error!(
                    reason,
                    "dotns lane breaker opened: {BREAKER_AFTER} broadcasts in a row ended \
                     without an answer from the pool; holding broadcasts and probing"
                );
            }
            tracing::warn!(
                tx = %tx_hash,
                reason,
                "dotns broadcast ended without an answer; its rows wait for chain evidence"
            );
            Ok(())
        }
    }
}

fn close_breaker(pipe: &mut Pipeline) {
    if pipe.breaker_open() {
        tracing::info!("dotns lane breaker closed: the pool answered a broadcast");
        metrics::gauge!("dub_dotns_breaker_open").set(0.0);
    }
    pipe.unknown_run = 0;
    pipe.last_probe = None;
}

/// Follow one accepted transaction to its verdict, or to the point where no
/// verdict will come.
async fn watch(
    mut progress: Progress,
    first: Option<Status>,
    hash: H256,
    single: bool,
    limit: Duration,
    lane: &mpsc::UnboundedSender<(u64, Msg)>,
    generation: u64,
) -> Msg {
    let follow = async {
        let mut next = first;
        loop {
            let status = match next.take() {
                Some(status) => status,
                None => match progress.next().await {
                    None => {
                        return Msg::NoVerdict {
                            hash,
                            reason: "transaction status stream ended".into(),
                        }
                    }
                    Some(Err(e)) => {
                        return Msg::NoVerdict {
                            hash,
                            reason: e.to_string(),
                        }
                    }
                    Some(Ok(status)) => status,
                },
            };
            match status {
                TransactionStatus::InBestBlock(in_block) => {
                    let block = in_block.block_hash();
                    let _ = lane.send((generation, Msg::Included { hash, block }));
                }
                TransactionStatus::InFinalizedBlock(in_block) => {
                    let events = match in_block.fetch_events().await {
                        Ok(events) => events,
                        Err(e) => {
                            return Msg::NoVerdict {
                                hash,
                                reason: format!("finalized, events unreadable: {e}"),
                            }
                        }
                    };
                    let metadata = match in_block.at().await {
                        Ok(at) => at.metadata(),
                        Err(e) => {
                            return Msg::NoVerdict {
                                hash,
                                reason: format!("finalized, metadata unreadable: {e}"),
                            }
                        }
                    };
                    return Msg::Verdict {
                        hash,
                        verdict: verdict(events.iter(), &metadata, single),
                    };
                }
                TransactionStatus::Invalid { message }
                | TransactionStatus::Dropped { message }
                | TransactionStatus::Error { message } => {
                    return Msg::NoVerdict {
                        hash,
                        reason: message,
                    }
                }
                TransactionStatus::Validated
                | TransactionStatus::Broadcasted
                | TransactionStatus::NoLongerInBestBlock => {}
            }
        }
    };
    tokio::time::timeout(limit, follow)
        .await
        .unwrap_or_else(|_| Msg::NoVerdict {
            hash,
            reason: FINALIZE_TIMEOUT.to_string(),
        })
}

/// Process what watches have sent: everything queued, after waiting up to
/// `wait` for the first message when given.
async fn collect(
    drain: &mut Drain<Dotns>,
    cx: &Cx<'_>,
    chain: &AssetHub,
    wait: Option<Duration>,
) -> Result<(), WriterError> {
    if let Some(wait) = wait {
        if let Ok(Some(msg)) = tokio::time::timeout(wait, drain.pipe.rx.recv()).await {
            handle(drain, cx, chain, msg).await?;
        }
    }
    while let Ok(msg) = drain.pipe.rx.try_recv() {
        handle(drain, cx, chain, msg).await?;
    }
    reap(drain);
    drain.pipe.record_gauges();
    Ok(())
}

/// Join finished watches. A watch sends its last message before it returns,
/// so one that returned normally has nothing more to say; one that panicked
/// never sent it, and its transaction is treated as ending without a verdict.
fn reap(drain: &mut Drain<Dotns>) {
    while let Some(joined) = drain.pipe.watches.try_join_next_with_id() {
        let (id, panicked) = match joined {
            Ok((id, ())) => (id, None),
            Err(e) => (e.id(), e.is_panic().then(|| e.to_string())),
        };
        let hash = drain.pipe.watching.remove(&id);
        if let (Some(hash), Some(error)) = (hash, panicked) {
            if drain.pipe.followed.remove(&hash).is_some() {
                drain.nonce = None;
                metrics::counter!("dub_dotns_nonce_resync_total", "cause" => "no_verdict")
                    .increment(1);
                tracing::error!(
                    tx = ?hash,
                    error,
                    "dotns watch panicked; its rows wait for chain evidence"
                );
            }
        }
    }
}

async fn handle(
    drain: &mut Drain<Dotns>,
    cx: &Cx<'_>,
    chain: &AssetHub,
    (generation, msg): (u64, Msg),
) -> Result<(), WriterError> {
    if generation != drain.pipe.generation {
        return Ok(());
    }
    match msg {
        Msg::Included { hash, block } => {
            let Some(followed) = drain.pipe.followed.get_mut(&hash) else {
                return Ok(());
            };
            if followed.pending {
                followed.pending = false;
                metrics::histogram!("dub_dotns_inclusion_seconds")
                    .record(followed.sent.elapsed().as_secs_f64());
            }
            let written = outbox::mark_dotns_included(
                cx.pool,
                cx.guard,
                &format!("{hash:?}"),
                &format!("{block:?}"),
            )
            .await?;
            if written == Fenced::LeaseLost {
                return Err(WriterError::LeaseLost(Op::Submitting));
            }
            Ok(())
        }
        Msg::Verdict { hash, verdict } => {
            let Some(followed) = drain.pipe.followed.remove(&hash) else {
                return Ok(());
            };
            metrics::histogram!("dub_dotns_finality_seconds")
                .record(followed.sent.elapsed().as_secs_f64());
            let rows: Vec<(&Reservation, [u8; 32])> =
                followed.rows.iter().map(|(r, c)| (r, *c)).collect();
            record_verdict(drain, cx, chain, hash, &rows, verdict).await
        }
        Msg::NoVerdict { hash, reason } => {
            if drain.pipe.followed.remove(&hash).is_some() {
                drain.nonce = None;
                metrics::counter!("dub_dotns_nonce_resync_total", "cause" => "no_verdict")
                    .increment(1);
                tracing::warn!(
                    tx = ?hash,
                    reason,
                    "dotns transaction ended without a verdict; its rows wait for chain evidence"
                );
            }
            Ok(())
        }
    }
}

/// Record a transaction's verdict on its rows, as the sequential lane would,
/// with every write fenced on the transaction.
async fn record_verdict(
    drain: &mut Drain<Dotns>,
    cx: &Cx<'_>,
    chain: &AssetHub,
    hash: H256,
    rows: &[(&Reservation, [u8; 32])],
    verdict: Verdict,
) -> Result<(), WriterError> {
    drain.fence = Some(format!("{hash:?}"));
    let done = async {
        match verdict {
            Verdict::Single(Ok(())) => {
                for (r, _) in rows {
                    drain.record(cx, r, Outcome::Landed).await?;
                }
                Ok(())
            }
            Verdict::Single(Err(reason)) => {
                for (r, candidate) in rows {
                    let observed = chain
                        .owner((r.full_username.as_str(), *candidate))
                        .await
                        .ok()
                        .flatten();
                    drain
                        .settle(cx, r, *candidate, observed, &Failure::Other, &reason)
                        .await?;
                }
                Ok(())
            }
            Verdict::Batch(Ok(items)) => drain.apply(cx, chain, rows, items).await,
            Verdict::Batch(Err(reason)) => {
                drain
                    .retry_batch(cx, rows, &reason, Failure::Other.shrinks_batch())
                    .await
            }
        }
    }
    .await;
    drain.fence = None;
    done
}

/// What a scan of a transaction's mortality window found.
enum Found {
    At {
        block: H256,
        index: u32,
    },
    Nowhere,
    /// A body could not be read, or the pass's budget ran out.
    Incomplete {
        unreadable: bool,
    },
}

/// How long one sweep may spend reading the chain, as a share of the
/// finalization timeout: the pass's stall bound is twice that timeout, and the
/// rest of the pass can wait up to a full one on a watch.
fn sweep_limit(cx: &Cx<'_>) -> Duration {
    cx.finalize_timeout / 4
}

/// What a sweep read reports when the sweep's time limit runs out first.
const SWEEP_TIMED_OUT: &str = "the sweep's time limit ran out";

/// Run one of the sweep's chain reads, unless it outlasts `deadline`. Only
/// chain reads are bounded this way, never an outbox write, so the sweep is
/// never cut off between a fence and its write.
async fn within<T>(
    deadline: Instant,
    read: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::time::timeout_at(deadline.into(), read)
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!(SWEEP_TIMED_OUT)))
}

/// A block's raw `System.Events`, unless the read outlasts `deadline`.
async fn raw_events_within(chain: &AssetHub, block: H256, deadline: Instant) -> RawEvents {
    tokio::time::timeout_at(deadline.into(), chain.raw_events(block))
        .await
        .unwrap_or_else(|_| RawEvents::Transient(SWEEP_TIMED_OUT.into()))
}

/// The client at `block`, to decode its events with.
async fn at_block(
    chain: &AssetHub,
    block: H256,
) -> anyhow::Result<
    subxt::client::ClientAtBlock<
        chain_types::AssetHubConfig,
        subxt::client::OnlineClientAtBlockImpl<chain_types::AssetHubConfig>,
    >,
> {
    Ok(chain.online().at_block(block).await?)
}

/// Settle `SUBMITTING` rows no watch follows, from chain evidence alone. At
/// most once per poll interval, and for at most [`sweep_limit`]: a slow RPC
/// must not push the pass past the lane's stall bound, which would restart the
/// lane before the sweep got anywhere. What a sweep cut short has read stays
/// cached, so the next one resumes from there.
async fn sweep(drain: &mut Drain<Dotns>, cx: &Cx<'_>, chain: &AssetHub) -> Result<(), WriterError> {
    if drain
        .pipe
        .last_sweep
        .is_some_and(|at| at.elapsed() < drain.pipe.poll)
    {
        return Ok(());
    }
    let started = Instant::now();
    drain.pipe.last_sweep = Some(started);
    let deadline = started + sweep_limit(cx);

    let in_flight = outbox::dotns_in_flight(cx.pool).await?;
    let mut legacy = Vec::new();
    let mut groups: BTreeMap<String, Vec<DotnsInFlight>> = BTreeMap::new();
    for row in in_flight {
        let followed = row
            .tx_hash
            .as_deref()
            .and_then(parse_hash)
            .is_some_and(|hash| drain.pipe.followed.contains_key(&hash));
        if followed {
            continue;
        }
        match (&row.signing, &row.tx_hash) {
            (Some(_), Some(tx_hash)) => groups.entry(tx_hash.clone()).or_default().push(row),
            _ => legacy.push(row),
        }
    }
    drain.pipe.legacy_waiting = !legacy.is_empty();
    let unresolved: usize = groups.values().map(Vec::len).sum::<usize>() + legacy.len();
    metrics::gauge!("dub_dotns_unresolved").set(unresolved as f64);
    if unresolved == 0 {
        drain.pipe.bodies.clear();
        drain.pipe.unreadable.clear();
        return Ok(());
    }
    // A transaction no longer waiting has nothing left to count.
    drain.pipe.unreadable.retain(|hash, _| {
        groups
            .keys()
            .any(|tx_hash| parse_hash(tx_hash) == Some(*hash))
    });

    let (finalized, finalized_nonce) = match within(
        deadline,
        chain.finalized_evidence(cx.signer_account),
    )
    .await
    {
        Ok(evidence) => evidence,
        Err(e) => {
            tracing::warn!(error = %e, "dotns sweep could not read the finalized head; retrying");
            return Ok(());
        }
    };

    let all: Vec<&DotnsInFlight> = groups.values().flatten().chain(legacy.iter()).collect();
    let claims: Vec<Claim<'_>> = all
        .iter()
        .filter_map(|row| {
            super::engine::parse_candidate(&row.reservation)
                .ok()
                .map(|candidate| (row.reservation.full_username.as_str(), candidate))
        })
        .collect();
    let owners = match within(deadline, chain.owners(&claims)).await {
        Ok(owners) => owners,
        Err(e) => {
            tracing::warn!(error = %e, "dotns sweep owner read failed; retrying");
            return Ok(());
        }
    };
    let owned: HashSet<i64> = all
        .iter()
        .filter(|row| {
            super::engine::parse_candidate(&row.reservation).is_ok_and(|candidate| {
                owners.get(&row.reservation.full_username) == Some(&candidate)
            })
        })
        .map(|row| row.reservation.id)
        .collect();

    if !legacy.is_empty() {
        release_legacy(drain, cx, chain, &legacy, finalized_nonce, &owned, deadline).await?;
    }

    let mut budget = SWEEP_BLOCKS_PER_PASS;
    for (tx_hash, rows) in &groups {
        if Instant::now() >= deadline {
            tracing::warn!(
                limit_secs = sweep_limit(cx).as_secs(),
                "dotns sweep stopped at its time limit; the next one resumes from what it read"
            );
            break;
        }
        let Some(hash) = parse_hash(tx_hash) else {
            continue;
        };
        let signing = rows[0].signing.expect("grouped rows carry their signing");
        // Each row's attempt as it was before its broadcast counted one.
        let rows: Vec<(Reservation, [u8; 32])> = rows
            .iter()
            .filter_map(|row| {
                let mut r = row.reservation.clone();
                r.dotns_attempt = r.dotns_attempt.saturating_sub(1);
                super::engine::parse_candidate(&r).ok().map(|c| (r, c))
            })
            .collect();
        let refs: Vec<(&Reservation, [u8; 32])> = rows.iter().map(|(r, c)| (r, *c)).collect();
        drain.fence = Some(tx_hash.clone());
        let done = settle_group(
            drain,
            cx,
            chain,
            hash,
            signing,
            groups[tx_hash][0].included_block.as_deref(),
            &refs,
            (finalized, finalized_nonce),
            &owned,
            &mut budget,
            deadline,
        )
        .await;
        drain.fence = None;
        done?;
    }

    let oldest = groups
        .values()
        .filter_map(|rows| rows[0].signing.map(|s| s.birth_block))
        .min()
        .unwrap_or(finalized);
    drain.pipe.bodies.retain(|number, _| *number >= oldest);
    Ok(())
}

/// Settle one transaction's rows from chain evidence.
#[allow(clippy::too_many_arguments)]
async fn settle_group(
    drain: &mut Drain<Dotns>,
    cx: &Cx<'_>,
    chain: &AssetHub,
    hash: H256,
    signing: outbox::DotnsSigning,
    hint: Option<&str>,
    rows: &[(&Reservation, [u8; 32])],
    (finalized, finalized_nonce): (u64, u64),
    owned: &HashSet<i64>,
    budget: &mut usize,
    deadline: Instant,
) -> Result<(), WriterError> {
    // Whether it was a bare call or a batch is what was signed, not how many of
    // its rows are still waiting: some may have moved on.
    let single = signing.calls == 1;
    // Owned by its candidate: landed, whatever else the evidence says.
    for (r, _) in rows {
        if owned.contains(&r.id) {
            drain.record(cx, r, Outcome::Observed).await?;
            released("landed");
        }
    }
    let rows: Vec<(&Reservation, [u8; 32])> = rows
        .iter()
        .filter(|(r, _)| !owned.contains(&r.id))
        .copied()
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    let rows = &rows[..];
    let decided = finalized_nonce > signing.nonce
        || finalized > signing.birth_block + DOTNS_TX_MORTALITY_BLOCKS;
    if !decided {
        return Ok(());
    }

    let end = (signing.birth_block + DOTNS_TX_MORTALITY_BLOCKS).min(finalized);
    let found = find(
        drain,
        chain,
        hash,
        (signing.birth_block, end),
        hint,
        budget,
        deadline,
    )
    .await;
    if !matches!(found, Found::Incomplete { .. }) {
        drain.pipe.unreadable.remove(&hash);
    }
    match found {
        Found::At { block, index } => match raw_events_within(chain, block, deadline).await {
            RawEvents::Read(bytes) => {
                let at = match within(deadline, at_block(chain, block)).await {
                    Ok(at) => at,
                    Err(e) => {
                        tracing::warn!(tx = ?hash, error = %e, "dotns sweep: metadata unreadable; retrying");
                        return Ok(());
                    }
                };
                let events = at.events().from_bytes(bytes);
                // Only this extrinsic's events decide its verdict. An event
                // that does not decode ends the iteration, so it can belong to
                // any extrinsic: it counts against ours only when it came
                // before our closing `ExtrinsicSuccess`/`ExtrinsicFailed`,
                // and then the verdict is unreadable, not a failure.
                let mut mine = Vec::new();
                let mut closed = false;
                let mut undecodable = None;
                for event in events.iter() {
                    match event {
                        Ok(event) if event.phase() == Phase::ApplyExtrinsic(index) => {
                            closed = event.pallet_name() == "System"
                                && matches!(
                                    event.event_name(),
                                    "ExtrinsicSuccess" | "ExtrinsicFailed"
                                );
                            mine.push(Ok(event));
                            if closed {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            undecodable = Some(e);
                            break;
                        }
                    }
                }
                if let (false, Some(e)) = (closed, undecodable) {
                    tracing::warn!(tx = ?hash, error = %e, "dotns sweep: events undecodable before the transaction's own closed");
                    for (r, _) in rows {
                        drain
                            .record(cx, r, Outcome::Retry("included, verdict unreadable"))
                            .await?;
                    }
                    released("verdict_unreadable");
                    return Ok(());
                }
                let verdict = verdict(mine.into_iter(), &at.metadata(), single);
                released("verdict");
                if single {
                    return record_verdict(drain, cx, chain, hash, rows, verdict).await;
                }
                // A batch's items map onto every row it carried, in order,
                // whatever their status now; rows that moved on are skipped by
                // the fence. If some cannot be found, `apply`'s count guard
                // falls back to ownership alone.
                let carried = match outbox::dotns_rows_of_transaction(cx.pool, &format!("{hash:?}"))
                    .await
                {
                    Ok(carried) => carried,
                    Err(e) => {
                        tracing::warn!(tx = ?hash, error = %e, "dotns sweep: batch rows unreadable; retrying");
                        return Ok(());
                    }
                };
                let carried: Vec<(Reservation, [u8; 32])> = carried
                    .into_iter()
                    .filter_map(|row| {
                        let mut r = row.reservation;
                        r.dotns_attempt = r.dotns_attempt.saturating_sub(1);
                        super::engine::parse_candidate(&r).ok().map(|c| (r, c))
                    })
                    .collect();
                let carried: Vec<(&Reservation, [u8; 32])> =
                    carried.iter().map(|(r, c)| (r, *c)).collect();
                record_verdict(drain, cx, chain, hash, &carried, verdict).await
            }
            RawEvents::Pruned => {
                for (r, _) in rows {
                    drain
                        .record(cx, r, Outcome::Retry("included, verdict unreadable"))
                        .await?;
                }
                released("verdict_unreadable");
                Ok(())
            }
            RawEvents::Transient(e) => {
                tracing::warn!(tx = ?hash, error = %e, "dotns sweep: events read failed; retrying");
                Ok(())
            }
        },
        Found::Nowhere => {
            let until = OffsetDateTime::now_utc() + UNLANDED_BACKOFF;
            let reason = "its transaction never landed: not in any block of its mortality window";
            for (r, _) in rows {
                drain
                    .record(
                        cx,
                        r,
                        Outcome::Defer {
                            until,
                            reason,
                            cause: Defer::Unlanded,
                        },
                    )
                    .await?;
            }
            released("not_included");
            Ok(())
        }
        Found::Incomplete { unreadable: false } => Ok(()),
        Found::Incomplete { unreadable: true } => {
            metrics::counter!("dub_dotns_sweep_unreadable_total").increment(1);
            let runs = drain.pipe.unreadable.entry(hash).or_default();
            *runs += 1;
            if *runs < UNREADABLE_SWEEPS_BEFORE_RETRY {
                tracing::warn!(
                    tx = ?hash,
                    sweeps = *runs,
                    "dotns sweep could not read a block body in the transaction's window; \
                     its rows stay SUBMITTING for now (does the Asset Hub RPC node prune blocks?)"
                );
                return Ok(());
            }
            // The transaction is decided, so it can no longer land, and no row
            // here is owned by its candidate: whatever it did, sending the
            // rows again cannot register a name twice. The attempt its
            // broadcast counted stays spent.
            drain.pipe.unreadable.remove(&hash);
            tracing::warn!(
                tx = ?hash,
                sweeps = UNREADABLE_SWEEPS_BEFORE_RETRY,
                "dotns sweep gave up on an unreadable block body; retrying the transaction's rows"
            );
            for (r, _) in rows {
                drain
                    .record(cx, r, Outcome::Retry("decided, block body unreadable"))
                    .await?;
            }
            released("body_unreadable");
            Ok(())
        }
    }
}

/// Look for `hash` in the finalized blocks `from..=to`, starting with the
/// block a watch last saw it in.
async fn find(
    drain: &mut Drain<Dotns>,
    chain: &AssetHub,
    hash: H256,
    (from, to): (u64, u64),
    hint: Option<&str>,
    budget: &mut usize,
    deadline: Instant,
) -> Found {
    if let Some(block) = hint.and_then(parse_hash) {
        // Only a block on the finalized chain, inside the window, counts.
        if let Ok(Some(number)) = within(deadline, chain.block_number(block)).await {
            let canonical = (from..=to).contains(&number)
                && matches!(
                    within(deadline, chain.canonical_hash(number)).await,
                    Ok(Some(h)) if h == block
                );
            if canonical {
                if let Ok(Some(hashes)) = within(deadline, chain.extrinsic_hashes(block)).await {
                    if let Some(index) = hashes.iter().position(|h| *h == hash) {
                        return Found::At {
                            block,
                            index: index as u32,
                        };
                    }
                }
            }
        }
    }
    let mut unreadable = false;
    for number in from..=to {
        if let std::collections::btree_map::Entry::Vacant(slot) = drain.pipe.bodies.entry(number) {
            if *budget == 0 {
                return Found::Incomplete { unreadable };
            }
            *budget -= 1;
            match read_body(chain, number, deadline).await {
                BodyRead::Read(body) => {
                    slot.insert(body);
                }
                BodyRead::Unreadable => {
                    unreadable = true;
                    continue;
                }
                // Slow is not unreadable: the next sweep reads it again.
                BodyRead::TimedOut => return Found::Incomplete { unreadable },
            }
        }
        let body = &drain.pipe.bodies[&number];
        if let Some(index) = body.extrinsics.iter().position(|h| *h == hash) {
            return Found::At {
                block: body.hash,
                index: index as u32,
            };
        }
    }
    if unreadable {
        Found::Incomplete { unreadable }
    } else {
        Found::Nowhere
    }
}

/// What reading one finalized block body came to.
enum BodyRead {
    Read(Body),
    /// The node did not have it, or the read failed.
    Unreadable,
    /// The sweep's time limit ran out first.
    TimedOut,
}

/// A finalized block's body. A failed read is never cached.
async fn read_body(chain: &AssetHub, number: u64, deadline: Instant) -> BodyRead {
    let read = async {
        let hash = chain.canonical_hash(number).await.ok()??;
        let extrinsics = chain.extrinsic_hashes(hash).await.ok()??;
        Some(Body { hash, extrinsics })
    };
    match tokio::time::timeout_at(deadline.into(), read).await {
        Ok(Some(body)) => BodyRead::Read(body),
        Ok(None) => BodyRead::Unreadable,
        Err(_) => BodyRead::TimedOut,
    }
}

/// Release rows from before the pipelined lane, whose immortal transactions
/// carry no birth block: only once the signer has nothing pending.
async fn release_legacy(
    drain: &mut Drain<Dotns>,
    cx: &Cx<'_>,
    chain: &AssetHub,
    rows: &[DotnsInFlight],
    finalized_nonce: u64,
    owned: &HashSet<i64>,
    deadline: Instant,
) -> Result<(), WriterError> {
    match within(deadline, chain.next_nonce(cx.signer_account)).await {
        Ok(next) if next == finalized_nonce => {}
        Ok(_) => return Ok(()),
        Err(e) => {
            tracing::warn!(error = %e, "dotns sweep: nonce read failed; legacy rows wait");
            return Ok(());
        }
    }
    let until = OffsetDateTime::now_utc() + UNLANDED_BACKOFF;
    for row in rows {
        // Its attempt as it was before its broadcast counted one: a
        // transaction that never landed is not charged to the row.
        let mut reservation = row.reservation.clone();
        reservation.dotns_attempt = reservation.dotns_attempt.saturating_sub(1);
        drain.fence = row.tx_hash.clone();
        let outcome = if owned.contains(&row.reservation.id) {
            Outcome::Observed
        } else {
            Outcome::Defer {
                until,
                reason: "released after the pipelined lane took over; not on Asset Hub",
                cause: Defer::Unlanded,
            }
        };
        let done = drain.record(cx, &reservation, outcome).await;
        drain.fence = None;
        done?;
        released("legacy");
    }
    Ok(())
}

fn released(how: &'static str) {
    metrics::counter!("dub_dotns_released_total", "how" => how).increment(1);
}

fn parse_hash(hex: &str) -> Option<H256> {
    let bytes = hex::decode(hex.trim_start_matches("0x")).ok()?;
    <[u8; 32]>::try_from(bytes).ok().map(H256)
}

#[cfg(test)]
mod scripted;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_round_trip_through_their_stored_form() {
        let hash = H256([7; 32]);
        assert_eq!(parse_hash(&format!("{hash:?}")), Some(hash));
        assert_eq!(parse_hash("0x1234"), None);
        assert_eq!(parse_hash("not hex"), None);
    }

    #[test]
    fn the_window_counts_only_transactions_not_yet_included() {
        let mut pipe = Pipeline::new(2, Duration::from_secs(2), None);
        let followed = |pending| Followed {
            rows: Vec::new(),
            pending,
            sent: Instant::now(),
        };
        pipe.followed.insert(H256([1; 32]), followed(true));
        pipe.followed.insert(H256([2; 32]), followed(false));
        assert_eq!(pipe.pending(), 1);
        assert!(!pipe.is_quiet());
    }

    #[test]
    fn a_restart_forgets_every_watch_and_drops_their_queued_messages() {
        let mut pipe = Pipeline::new(4, Duration::from_secs(2), None);
        pipe.followed.insert(
            H256([1; 32]),
            Followed {
                rows: Vec::new(),
                pending: true,
                sent: Instant::now(),
            },
        );
        let stale = pipe.generation;
        pipe.tx
            .send((
                stale,
                Msg::NoVerdict {
                    hash: H256([1; 32]),
                    reason: String::new(),
                },
            ))
            .unwrap();
        pipe.reset();
        assert!(pipe.is_quiet());
        assert_ne!(pipe.generation, stale);
        assert!(pipe.rx.try_recv().is_err(), "queued messages are dropped");
    }

    #[test]
    fn a_restart_keeps_what_the_sweep_has_read() {
        let mut pipe = Pipeline::new(4, Duration::from_secs(2), None);
        pipe.bodies.insert(
            7,
            Body {
                hash: H256([7; 32]),
                extrinsics: Vec::new(),
            },
        );
        pipe.unreadable.insert(H256([1; 32]), 3);
        pipe.reset();
        assert!(
            pipe.bodies.contains_key(&7),
            "a finalized body read before a restart is not read again"
        );
        assert_eq!(pipe.unreadable.get(&H256([1; 32])), Some(&3));
    }

    #[test]
    fn the_open_breaker_backs_off_its_probes() {
        let mut pipe = Pipeline::new(4, Duration::from_secs(2), None);
        pipe.unknown_run = BREAKER_AFTER;
        assert_eq!(
            pipe.probe_interval(),
            FIRST_STATUS,
            "never shorter than a probe can take to go unanswered"
        );
        pipe.unknown_run += 1;
        assert_eq!(pipe.probe_interval(), FIRST_STATUS * 2);
        pipe.unknown_run += 1;
        assert_eq!(pipe.probe_interval(), FIRST_STATUS * 4);
        pipe.unknown_run = u32::MAX;
        assert_eq!(pipe.probe_interval(), PROBE_INTERVAL_MAX);
    }

    #[test]
    fn an_unanswered_probe_holds_the_lane_past_its_own_length() {
        let link =
            super::super::link::DotnsLink::new("wss://example.invalid".into(), [0; 32], false);
        let mut drain: Drain<Dotns> = Drain::new(3, link);
        drain.pipe = Pipeline::new(4, Duration::from_secs(2), None);
        drain.pipe.unknown_run = BREAKER_AFTER + 1;
        // The probe went unanswered for FIRST_STATUS, longer than `poll`.
        drain.pipe.last_probe = Instant::now().checked_sub(FIRST_STATUS + Duration::from_secs(1));
        assert_eq!(hold(&drain), Some("breaker open"));

        drain.pipe.last_probe = Instant::now().checked_sub(FIRST_STATUS * 2);
        assert_eq!(
            hold(&drain),
            None,
            "the next probe goes out once the wait is over"
        );
    }

    #[tokio::test]
    async fn a_watch_that_panics_is_no_longer_followed() {
        let link =
            super::super::link::DotnsLink::new("wss://example.invalid".into(), [0; 32], false);
        let mut drain: Drain<Dotns> = Drain::new(3, link);
        drain.pipe = Pipeline::new(4, Duration::from_secs(2), None);
        drain.nonce = Some(9);
        let hash = H256([3; 32]);
        drain.pipe.followed.insert(
            hash,
            Followed {
                rows: Vec::new(),
                pending: true,
                sent: Instant::now(),
            },
        );
        let task = drain.pipe.watches.spawn(async { panic!("a watch bug") });
        drain.pipe.watching.insert(task.id(), hash);
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }

        reap(&mut drain);

        assert!(drain.pipe.is_quiet(), "the panicked watch frees its slot");
        assert_eq!(drain.nonce, None, "and its nonce is re-read");
        assert!(drain.pipe.watching.is_empty());
    }

    #[test]
    fn the_breaker_opens_after_consecutive_unknown_endings_and_closes_on_an_answer() {
        let mut pipe = Pipeline::new(4, Duration::from_secs(2), None);
        pipe.unknown_run = BREAKER_AFTER - 1;
        assert!(!pipe.breaker_open());
        pipe.unknown_run += 1;
        assert!(pipe.breaker_open());
        close_breaker(&mut pipe);
        assert!(!pipe.breaker_open());
    }
}
