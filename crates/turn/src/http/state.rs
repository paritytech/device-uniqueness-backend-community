// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::sync::Arc;

use http_common::{rate_limiter::Config as RateLimiterConfig, RateLimiter};

use crate::config::{Config, ProofConfig};
use crate::proof::roots::{spawn_refresher, PersonhoodCollection, RootCaches, RootsConfig};
use crate::source::Source;

/// No database; the only chain-facing state is the proof root cache, refreshed
/// by a background task and absent when the proof feature is off.
#[derive(Clone)]
pub struct AppState {
    /// The credential source named by `TURN_PROVIDER`: Cloudflare Realtime
    /// TURN, or a self-hosted coturn relay's shared secret.
    pub source: Arc<Source>,
    pub verifier: Arc<jwt_verify::Verifier>,
    pub config: Arc<Config>,
    /// Per-subject rate limiter for the authenticated route.
    pub limiter: RateLimiter,
    /// Proof-authorized issuance state; `None` when `TURN_PROOF_ENABLED` is off.
    pub proof: Option<Arc<ProofState>>,
}

pub struct ProofState {
    pub freshness: crate::proof::message::Freshness,
    /// Accepted product id → the context proofs for it must be made under.
    pub contexts: std::collections::BTreeMap<String, [u8; 32]>,
    /// Latest accepted ring roots, isolated by canonical collection.
    pub roots: RootCaches,
    /// Post-verification per-alias limiter (alias = in-memory key only). The
    /// alias is context-derived, so this budget is already per person *and*
    /// product.
    pub alias_limiter: RateLimiter,
    /// Bounded ring-VRF verification slots; excess requests queue for one.
    pub permits: Arc<tokio::sync::Semaphore>,
    /// Bounds requests queued for a verification slot (`max_waiters`).
    pub waiters: Arc<tokio::sync::Semaphore>,
    /// How long a queued request waits for a slot before receiving 503.
    pub max_wait: std::time::Duration,
    /// Size of `permits`, for the saturation warning.
    concurrency: usize,
    /// Size of `waiters`, for the saturation warning.
    max_waiters: usize,
    /// Throttles the saturation warning to one line per interval.
    busy_log: BusyLog,
}

/// Why a proof request found no verification slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusyReason {
    /// The queue for a slot was already at `max_waiters`.
    QueueFull,
    /// The request queued for `max_wait` without a slot coming free.
    WaitTimeout,
}

impl BusyReason {
    fn label(self) -> &'static str {
        match self {
            BusyReason::QueueFull => "queue_full",
            BusyReason::WaitTimeout => "wait_timeout",
        }
    }
}

/// At most one saturation warning per this long, per process. A burst turns
/// away thousands of requests in seconds; one line per request would bury the
/// rest of the log, and the counter carries the exact number.
const BUSY_LOG_INTERVAL_SECS: u64 = 5;

/// One `warn` per [`BUSY_LOG_INTERVAL_SECS`], carrying how many requests were
/// turned away since the previous line.
#[derive(Default)]
struct BusyLog {
    /// Seconds since `UNIX_EPOCH` when the last line was written (0: never).
    last_logged: std::sync::atomic::AtomicU64,
    /// Requests turned away since the last line, including this one.
    rejected: std::sync::atomic::AtomicU64,
}

impl BusyLog {
    fn record(&self, reason: BusyReason, concurrency: usize, max_waiters: usize) {
        use std::sync::atomic::Ordering;
        self.rejected.fetch_add(1, Ordering::Relaxed);
        let now = super::now_unix();
        let last = self.last_logged.load(Ordering::Relaxed);
        if now.saturating_sub(last) < BUSY_LOG_INTERVAL_SECS {
            return;
        }
        if self
            .last_logged
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let rejected = self.rejected.swap(0, Ordering::Relaxed);
        tracing::warn!(
            reason = reason.label(),
            rejected,
            concurrency,
            max_waiters,
            "proof verification saturated; answering 503"
        );
    }
}

impl ProofState {
    /// Assemble proof state over an externally owned root cache (the caller
    /// decides whether a chain refresher feeds it — [`AppState::start`] does,
    /// tests don't).
    pub fn new(
        config: &ProofConfig,
        roots: RootCaches,
        alias_limit: u32,
        rate_window: std::time::Duration,
    ) -> Self {
        let alias_limiter: RateLimiter = RateLimiter::new(
            RateLimiterConfig::default()
                .set_window_secs(rate_window.as_secs())
                .set_max_burst(alias_limit),
        )
        .expect("rate limiter config validated during startup");
        Self {
            freshness: crate::proof::message::Freshness::new(crate::config::PROOF_MAX_SKEW_SECS),
            contexts: config.contexts.clone(),
            roots,
            alias_limiter,
            permits: Arc::new(tokio::sync::Semaphore::new(config.concurrency)),
            waiters: Arc::new(tokio::sync::Semaphore::new(config.max_waiters)),
            max_wait: config.max_wait,
            concurrency: config.concurrency,
            max_waiters: config.max_waiters,
            busy_log: BusyLog::default(),
        }
    }

    /// Count and log a request turned away for want of a verification slot,
    /// and return the 503 it is answered with.
    pub fn busy(&self, reason: BusyReason) -> super::error::AppError {
        metrics::counter!("dub_turn_proof_busy_total", "reason" => reason.label()).increment(1);
        self.busy_log
            .record(reason, self.concurrency, self.max_waiters);
        super::error::AppError::ProofBusy
    }
}

impl AppState {
    /// For tests: the proof root caches stay empty. A process serves [`AppState::start`].
    pub fn new(config: Config) -> Self {
        let limiter: RateLimiter = RateLimiter::new(
            RateLimiterConfig::default()
                .set_window_secs(config.rate_window.as_secs())
                .set_max_burst(config.rate_limit),
        )
        .expect("rate limiter config validated during startup");

        // Only a reqwest builder failure can fail here, which would mean a
        // broken TLS backend — not something a running process recovers from.
        let source = Source::new(&config.provider, config.ttl_secs).expect("HTTP client builds");
        let proof = if let Some(ref proof_config) = config.proof {
            Some(Arc::new(ProofState::new(
                proof_config,
                RootCaches::empty(),
                config.rate_limit,
                config.rate_window,
            )))
        } else {
            None
        };
        Self {
            source: Arc::new(source),
            verifier: Arc::new(config.jwt_verifier.clone()),
            config: Arc::new(config),
            limiter,
            proof,
        }
    }

    /// [`AppState::new`] plus the background refresh of the proof root caches,
    /// without which every proof gets 503. Returns at once, whether or not the
    /// chain is reachable. Requires a Tokio runtime.
    pub fn start(config: Config) -> Self {
        let state = Self::new(config);
        if let (Some(proof_state), Some(proof_config)) = (&state.proof, &state.config.proof) {
            for collection in PersonhoodCollection::ALL {
                spawn_refresher(
                    proof_state.roots.get(collection),
                    RootsConfig {
                        rpc_url: proof_config.rpc_url.clone(),
                        collection: collection.id(),
                        genesis: proof_config.genesis,
                        refresh: crate::config::PROOF_ROOT_REFRESH,
                    },
                );
            }
            tracing::info!("proof-authorized issuance enabled; root refreshers started");
        }
        state
    }
}

impl http_common::HasJwtVerifier for AppState {
    fn jwt_verifier(&self) -> &jwt_verify::Verifier {
        &self.verifier
    }
}
