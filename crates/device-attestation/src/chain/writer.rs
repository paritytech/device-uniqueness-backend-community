// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};
use sqlx::PgPool;
use subxt::utils::AccountId32;

use chain_client::WriterSigner;

use super::{contract, lease, outbox::Guard, people::PeopleChain};
use crate::config::ConfigError;
mod dotns;
mod engine;
mod error;
mod events;
mod failure;
#[cfg(test)]
mod fixtures;
mod lane;
mod link;
mod observe;
mod passes;
mod people;
mod pipeline;
mod settle;
mod supervise;
mod tx;

use dotns::Dotns;
use engine::{Cx, Drain};
pub use error::WriterError;
use lane::Lane;
use link::{DotnsLink, PeopleLink};
use observe::{record_writer_info, zero_init_submit_outcomes};
use passes::Passes;
use people::People;
use settle::{SettleConfig, Settler};
use supervise::{drive, every, hold_lease, sleep_or_wake, supervise, until_lease_lost};

/// The claim size the People lane uses when `CHAIN_WRITER_BATCH_SIZE` is unset
/// or unusable. Also the AIMD ceiling that lane climbs back to.
const DEFAULT_BATCH_SIZE: u16 = 25;

/// The same, for the dotNS (Asset Hub) lane and `CHAIN_WRITER_DOTNS_BATCH_SIZE`.
/// Deliberately small.
const DEFAULT_DOTNS_BATCH_SIZE: u16 = 3;

/// Most dotNS transactions pending inclusion at once when
/// `CHAIN_WRITER_DOTNS_IN_FLIGHT` is unset: 1, the sequential pace, until a
/// wider window's gain has been measured on a live Asset Hub.
const DEFAULT_DOTNS_IN_FLIGHT: u16 = 1;

/// How many blocks a People registration transaction stays valid after the
/// block it is dated from (see `people::birth_block`): the finalized block, or
/// the best one while finality lags.
///
/// Mortality is what puts a bound on a failed row: once this many blocks have
/// passed, nothing the writer signed for it can still land, so
/// [`outbox::FAILED_DISCRIMINATOR_HOLD`](super::outbox::FAILED_DISCRIMINATOR_HOLD)
/// can safely release its discriminator. An immortal transaction would stay
/// valid until its nonce was spent, with no such bound.
pub const PEOPLE_TX_MORTALITY_BLOCKS: u64 = 64;

/// Chain-writer configuration, loaded from the environment.
#[derive(Debug, Clone)]
pub struct WriterConfig {
    /// password, so it is a secret.
    pub database_url: SecretString,
    pub people_rpc_url: String,
    /// SURI of the hot signing key (the proxy key, or the primary in dev).
    pub signer_suri: SecretString,
    /// Attester authority (`ATTESTER_ACCOUNT`), the account device-attestation-api also
    /// publishes. Proxying is derived from it — see
    /// [`WriterSigner::proxy_for`].
    pub attester: [u8; 32],
    pub holder_id: String,
    /// Lease row name (all writers of one account share it).
    pub lease_name: String,
    /// Lease TTL / heartbeat expiry.
    pub lease_ttl: Duration,
    /// The writer's one pacing interval, used wherever it waits with nothing
    /// better to do:
    /// - a lane's wait after a pass that settles nothing: nothing was due, or
    ///   every claimed row was etried, parked or deferred, so a
    ///   row that is not yet submittable cannot spin it. An idle dotNS lane is
    ///   also woken early when a People pass lands.
    /// - the backoff before a failed lane restarts.
    /// - the cadence of the periodic checks that run beside the lanes. With
    ///   the queue disabled its janitor drain runs on every one; the attester
    ///   resource reads and the stranded-queue warning run only when their own
    ///   interval is also due;
    /// - the retry while another instance holds the lease, and the pause
    ///   before re-acquiring a lost one.
    pub poll_interval: Duration,
    /// **Maximum** rows claimed per scan, and the ceiling the adaptive batch
    /// size climbs back to. Not a fixed claim size: a whole-batch failure
    /// halves the size in use, a success grows it by one, floor 1.
    pub batch_size: u16,
    /// The same, for the dotNS (Asset Hub) lane, whose per-extrinsic weight
    /// budget is a different and much tighter one
    pub dotns_batch_size: u16,
    /// Most dotNS transactions pending inclusion at once
    /// (`CHAIN_WRITER_DOTNS_IN_FLIGHT`). 1 keeps the lane's sequential pass
    /// structure; see `chain::writer::pipeline`.
    pub dotns_in_flight: u16,
    /// Per-submit finalization timeout.
    pub finalize_timeout: Duration,
    /// Max submit attempts before a row is failed terminally.
    pub max_attempts: i32,
    /// Whether the registration queue is enabled (`QUEUE_ENABLED` — must
    /// match device-attestation-api's value). On: `QUEUED` rows are never drained here;
    /// a dead advancer only raises the stranded-queue warning, keeping the
    /// free lane's throttle intact. Off: this writer is the janitor that
    /// drains leftover `QUEUED` rows so retiring the queue strands nothing.
    pub queue_enabled: bool,
    /// Janitor grace (queue disabled only): how long the advancer's lease may
    /// be expired before leftover `QUEUED` rows are drained — the window that
    /// lets a live advancer finish a fair drain during the retire sequence.
    /// Doubles as the warning cadence while the queue is enabled.
    pub queue_fallback_after: Duration,
    /// Cadence of the attester-resources pass: read the attestation allowance
    /// and the account balances that registration silently dies without.
    pub resource_poll_interval: Duration,
    /// WARN below this many remaining attestations.
    pub allowance_floor: u32,
    /// WARN below this signer free balance, in planck (transaction fees come
    /// from the signer, not the proxied primary).
    pub signer_balance_floor_planck: u128,
    /// Asset Hub RPC endpoint. Required.
    pub asset_hub_rpc_url: String,
    /// Settling dotNS pending claims from the signer. Off unless
    /// `DOTNS_SETTLE_ENABLED` is set: the signer pays every settled account's
    /// `LabelStore` deposit.
    settle: SettleConfig,
}

impl WriterConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = http_common::config::required_var("DEVICE_ATTESTATION_DATABASE_URL")?;
        let signer_suri = http_common::config::required_var("CHAIN_WRITER_SIGNER_SURI")?;
        let attester = crate::config::attester_account_from_env()?;
        let people_rpc_url = crate::config::people_rpc_url_from_env()?;
        let holder_id = match std::env::var("CHAIN_WRITER_HOLDER_ID") {
            Ok(value) if !value.trim().is_empty() => value,
            _ => format!(
                "writer-{}-{:08x}",
                std::process::id(),
                rand::random::<u32>()
            ),
        };

        Ok(Self {
            database_url: SecretString::from(database_url),
            people_rpc_url,
            signer_suri: SecretString::from(signer_suri),
            attester,
            holder_id,
            lease_name: std::env::var("CHAIN_WRITER_LEASE_NAME")
                .unwrap_or_else(|_| "people-chain-writer".to_string()),
            lease_ttl: Duration::from_secs(env_u64("CHAIN_WRITER_LEASE_TTL_SECS", 30)),
            poll_interval: Duration::from_secs(env_u64("CHAIN_WRITER_POLL_SECS", 2)),
            batch_size: env_u16("CHAIN_WRITER_BATCH_SIZE", DEFAULT_BATCH_SIZE),
            dotns_batch_size: env_u16("CHAIN_WRITER_DOTNS_BATCH_SIZE", DEFAULT_DOTNS_BATCH_SIZE),
            dotns_in_flight: env_u16("CHAIN_WRITER_DOTNS_IN_FLIGHT", DEFAULT_DOTNS_IN_FLIGHT)
                .max(1),
            finalize_timeout: Duration::from_secs(env_u64("CHAIN_WRITER_FINALIZE_SECS", 120)),
            max_attempts: env_u64("CHAIN_WRITER_MAX_ATTEMPTS", 8) as i32,
            queue_enabled: crate::config::env_bool("QUEUE_ENABLED", false)?,
            queue_fallback_after: Duration::from_secs(strict("QUEUE_FALLBACK_AFTER_SECS", 60)?),
            resource_poll_interval: Duration::from_secs(strict("ATTESTER_RESOURCE_POLL_SECS", 60)?),
            allowance_floor: u32::try_from(strict("ATTESTER_ALLOWANCE_FLOOR", 100)?).map_err(
                |_| ConfigError::Invalid {
                    key: "ATTESTER_ALLOWANCE_FLOOR",
                    reason: "must fit a u32".to_string(),
                },
            )?,
            signer_balance_floor_planck: u128::from(strict(
                "ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK",
                10_000_000_000,
            )?),
            asset_hub_rpc_url: http_common::config::required_var("ASSET_HUB_RPC_URL")?,
            settle: SettleConfig {
                enabled: crate::config::env_bool("DOTNS_SETTLE_ENABLED", false)?,
                interval: Duration::from_secs(strict("DOTNS_SETTLE_INTERVAL_SECS", 60)?),
                claim_limit: strict("DOTNS_SETTLE_CLAIM_LIMIT", 10)?,
                max_accounts: strict("DOTNS_SETTLE_MAX_ACCOUNTS", 5)?,
            },
        })
    }
}

pub async fn run(config: WriterConfig) -> Result<(), WriterError> {
    tracing::info!(
        people_rpc = %config.people_rpc_url,
        attester = %hex_account(&config.attester),
        holder = %config.holder_id,
        "starting device-attestation-chain-writer"
    );
    let pool = crate::db::connect(config.database_url.expose_secret()).await?;
    let chain = PeopleChain::connect(&config.people_rpc_url, &[contract::WRITER_PEOPLE]).await?;
    let signer = WriterSigner::from_secret(config.signer_suri.expose_secret())?;
    let signer_account = AccountId32(signer.public_bytes());
    let proxy_for = signer
        .proxy_for(AccountId32(config.attester))
        .map(|primary| primary.0);

    tracing::info!(
        asset_hub_rpc = %config.asset_hub_rpc_url,
        settle = config.settle.enabled,
        "dotns lane connects on the first pass"
    );
    tracing::info!(
        signer = %hex_account(&signer_account.0),
        attester = %hex_account(&config.attester),
        mode = if proxy_for.is_some() { "proxy" } else { "direct" },
        "device-attestation-chain-writer connected"
    );
    record_writer_info(&config, &signer_account);
    zero_init_submit_outcomes();
    http_common::metrics::spawn_readiness_probe(
        "device-attestation-chain-writer",
        (pool.clone(), chain.clone()),
        |(p, c)| crate::http::health::probe(p, c),
    );

    let batch_max = config.batch_size;
    let dotns_batch_max = config.dotns_batch_size;
    let chain_for_lane = chain.clone();
    let config_attester = config.attester;
    let asset_hub_rpc = config.asset_hub_rpc_url.clone();
    let dotns_link = DotnsLink::new(asset_hub_rpc, config_attester, config.settle.enabled);
    let passes = Passes::new(&config, dotns_link.subscribe());
    let settler = Settler::new(config.settle, config.signer_balance_floor_planck);
    let mut dotns = Drain::new(dotns_batch_max, dotns_link);
    dotns.pipe = pipeline::Pipeline::new(
        usize::from(config.dotns_in_flight),
        config.poll_interval,
        config.settle.enabled.then_some(config.settle.interval),
    );
    let mut writer = Writer {
        pool,
        chain,
        signer,
        signer_account,
        proxy_for,
        config,
        people: Drain::new(batch_max, PeopleLink(chain_for_lane, config_attester)),
        dotns,
        passes,
        settler,
    };
    writer.run_forever().await
}

struct Writer {
    pool: PgPool,
    chain: PeopleChain,
    signer: WriterSigner,
    signer_account: AccountId32,
    proxy_for: Option<[u8; 32]>,
    config: WriterConfig,
    people: Drain<People>,
    dotns: Drain<Dotns>,
    /// The periodic work this process hosts because it holds the lease; it
    /// runs only while the lease heartbeat holds.
    passes: Passes,
    /// Settles dotNS pending claims between the dotNS lane's passes.
    settler: Settler,
}

impl Writer {
    async fn run_forever(&mut self) -> Result<(), WriterError> {
        loop {
            let guard = self.acquire_lease().await?;
            tracing::info!(epoch = guard.epoch, "acquired writer lease");
            let e = self.active_loop(&guard).await;
            tracing::warn!(error = %e, "writer lease lost; re-acquiring it");
            tokio::time::sleep(self.config.poll_interval).await;
        }
    }

    async fn acquire_lease(&self) -> Result<Guard, WriterError> {
        loop {
            let epoch = lease::try_acquire(
                &self.pool,
                &self.config.lease_name,
                &self.config.holder_id,
                self.config.lease_ttl,
            )
            .await?;
            if let Some(epoch) = epoch {
                return Ok(Guard {
                    lease_name: self.config.lease_name.clone(),
                    holder_id: self.config.holder_id.clone(),
                    epoch,
                });
            }
            tracing::info!("writer lease held by another instance; waiting");
            tokio::time::sleep(self.config.poll_interval).await;
        }
    }

    /// Drive both lanes, and the periodic passes beside them, under one lease
    /// heartbeat until the lease is lost. A lane that fails otherwise restarts
    /// on its own, without the other noticing.
    async fn active_loop(&mut self, guard: &Guard) -> WriterError {
        let Writer {
            pool,
            chain,
            signer,
            signer_account,
            proxy_for,
            config,
            people,
            dotns,
            passes,
            settler,
        } = self;
        let (pool, chain, signer_account, config) = (&*pool, &*chain, &*signer_account, &*config);
        let proxy_for = *proxy_for;
        let cx = &cx_of(pool, guard, signer, signer_account, proxy_for, config);
        let landed = tokio::sync::Notify::new();

        let lease = hold_lease(async || cx.heartbeat().await, config.lease_ttl);
        // People wakes dotNS whenever a row lands, since that row may be one
        // dotNS is waiting on.
        let people_lane = run_lane(
            people,
            cx,
            config,
            async || tokio::time::sleep(config.poll_interval).await,
            |drain| {
                if drain.take_landed() {
                    landed.notify_one();
                }
            },
            async |_| {},
        );
        // Settlement shares the dotNS lane's signer nonce, so it runs inside
        // that lane, after a pass with nothing left to do.
        let dotns_lane = run_lane(
            dotns,
            cx,
            config,
            async || sleep_or_wake(config.poll_interval, &landed).await,
            |_| {},
            async |drain| settler.step(drain, cx).await,
        );
        let periodic = every(
            async || {
                passes
                    .tick(pool, chain, signer_account, proxy_for, config)
                    .await
            },
            async || tokio::time::sleep(config.poll_interval).await,
        );
        until_lease_lost(lease, people_lane, dotns_lane, periodic).await
    }
}

/// Supervise one lane: restart it, run its passes, and restart it again after
/// any failure but a lost lease. `after_pass` sees the drain after every pass,
/// and `between` gets it after a pass that left nothing to do, before the lane
/// idles.
async fn run_lane<L: Lane>(
    drain: &mut Drain<L>,
    cx: &Cx<'_>,
    config: &WriterConfig,
    mut idle: impl AsyncFnMut(),
    mut after_pass: impl FnMut(&Drain<L>),
    mut between: impl AsyncFnMut(&mut Drain<L>),
) -> WriterError {
    supervise(
        L::NAME,
        drain,
        async |drain| drain.restart(cx).await,
        async |drain| {
            drive(
                async || {
                    let idle = drain.pass(cx).await;
                    after_pass(drain);
                    if matches!(idle, Ok(true)) {
                        between(drain).await;
                    }
                    idle
                },
                &mut idle,
                lane_stall(config),
            )
            .await
        },
        async || tokio::time::sleep(config.poll_interval).await,
        lane_stall(config),
    )
    .await
}

/// How long one lane pass or restart may run before it counts as hung. A pass
/// can await finalization for up to `finalize_timeout` on top of its claim,
/// reads and records, so twice that leaves a healthy pass ample room.
fn lane_stall(config: &WriterConfig) -> Duration {
    config.finalize_timeout * 2
}

fn hex_account(bytes: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// [`crate::queue::env_u64_strict`] in this module's error vocabulary. That
/// helper still returns `anyhow` and is shared with the queue role, so the
/// mapping lives here rather than being pushed onto its other caller.
fn strict(key: &'static str, default: u64) -> Result<u64, ConfigError> {
    crate::queue::env_u64_strict(key, default).map_err(|e| ConfigError::Invalid {
        key,
        reason: e.to_string(),
    })
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u16(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn cx_of<'a>(
    pool: &'a PgPool,
    guard: &'a Guard,
    signer: &'a WriterSigner,
    signer_account: &'a AccountId32,
    proxy_for: Option<[u8; 32]>,
    config: &WriterConfig,
) -> Cx<'a> {
    Cx {
        pool,
        guard,
        signer,
        signer_account,
        proxy_for,
        max_attempts: config.max_attempts,
        finalize_timeout: config.finalize_timeout,
        lease_ttl: config.lease_ttl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_row_is_held_well_past_its_last_transaction_dying() {
        // A People block time no network this backend serves exceeds.
        const SLOWEST_BLOCK_SECS: i64 = 12;
        let mortality_window = time::Duration::seconds(
            i64::try_from(PEOPLE_TX_MORTALITY_BLOCKS).unwrap() * SLOWEST_BLOCK_SECS,
        );
        assert!(
            super::super::outbox::FAILED_DISCRIMINATOR_HOLD >= mortality_window * 2,
            "the hold must cover the mortality window twice over, for a stalled chain"
        );
    }

    const FROM_ENV_VARS: &[&str] = &[
        "DEVICE_ATTESTATION_DATABASE_URL",
        "PEOPLE_RPC_URL",
        "CHAIN_WRITER_SIGNER_SURI",
        "ATTESTER_ACCOUNT",
        "CHAIN_WRITER_HOLDER_ID",
        "CHAIN_WRITER_LEASE_NAME",
        "CHAIN_WRITER_LEASE_TTL_SECS",
        "CHAIN_WRITER_POLL_SECS",
        "CHAIN_WRITER_BATCH_SIZE",
        "CHAIN_WRITER_DOTNS_BATCH_SIZE",
        "CHAIN_WRITER_DOTNS_IN_FLIGHT",
        "CHAIN_WRITER_FINALIZE_SECS",
        "CHAIN_WRITER_MAX_ATTEMPTS",
        "QUEUE_ENABLED",
        "QUEUE_FALLBACK_AFTER_SECS",
        "ATTESTER_RESOURCE_POLL_SECS",
        "ATTESTER_ALLOWANCE_FLOOR",
        "ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK",
        "ASSET_HUB_RPC_URL",
        "DOTNS_SETTLE_ENABLED",
        "DOTNS_SETTLE_INTERVAL_SECS",
        "DOTNS_SETTLE_CLAIM_LIMIT",
        "DOTNS_SETTLE_MAX_ACCOUNTS",
    ];

    const REQUIRED_ENV: &[(&str, &str)] = &[
        (
            "DEVICE_ATTESTATION_DATABASE_URL",
            "postgres://writer:pw@localhost/device_attestation",
        ),
        ("CHAIN_WRITER_SIGNER_SURI", "//Writer"),
        ("ATTESTER_ACCOUNT", ALICE_SS58),
        ("PEOPLE_RPC_URL", "wss://people.invalid"),
        ("ASSET_HUB_RPC_URL", "wss://asset-hub.invalid"),
    ];

    const ALICE_SS58: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

    const ALICE_HEX: &str = "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d";

    fn from_env_with(vars: &[(&str, &str)]) -> Result<WriterConfig, ConfigError> {
        for key in FROM_ENV_VARS {
            std::env::remove_var(key);
        }
        for (key, value) in vars {
            std::env::set_var(key, value);
        }
        let result = WriterConfig::from_env();
        for key in FROM_ENV_VARS {
            std::env::remove_var(key);
        }
        result
    }

    #[test]
    fn from_env_reads_and_validates_the_environment() {
        let _guard = crate::ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let config = from_env_with(&[
            (
                "DEVICE_ATTESTATION_DATABASE_URL",
                "postgres://writer:pw@localhost/device_attestation",
            ),
            ("PEOPLE_RPC_URL", "wss://people.example"),
            ("CHAIN_WRITER_SIGNER_SURI", "//Writer"),
            ("ATTESTER_ACCOUNT", ALICE_SS58),
            ("CHAIN_WRITER_HOLDER_ID", "writer-test-1"),
            ("CHAIN_WRITER_LEASE_NAME", "custom-lease"),
            ("CHAIN_WRITER_LEASE_TTL_SECS", "45"),
            ("CHAIN_WRITER_POLL_SECS", "3"),
            ("CHAIN_WRITER_BATCH_SIZE", "50"),
            ("CHAIN_WRITER_DOTNS_BATCH_SIZE", "5"),
            ("CHAIN_WRITER_DOTNS_IN_FLIGHT", "4"),
            ("CHAIN_WRITER_FINALIZE_SECS", "90"),
            ("CHAIN_WRITER_MAX_ATTEMPTS", "4"),
            ("QUEUE_ENABLED", "yes"),
            ("QUEUE_FALLBACK_AFTER_SECS", " 90 "),
            ("ATTESTER_RESOURCE_POLL_SECS", "120"),
            ("ATTESTER_ALLOWANCE_FLOOR", "250"),
            ("ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK", "123456789012"),
            ("ASSET_HUB_RPC_URL", "wss://asset-hub.example"),
            ("DOTNS_SETTLE_ENABLED", "true"),
            ("DOTNS_SETTLE_INTERVAL_SECS", "30"),
            ("DOTNS_SETTLE_CLAIM_LIMIT", "4"),
            ("DOTNS_SETTLE_MAX_ACCOUNTS", "2"),
        ])
        .unwrap();
        assert_eq!(
            config.database_url.expose_secret(),
            "postgres://writer:pw@localhost/device_attestation"
        );
        assert_eq!(config.people_rpc_url, "wss://people.example");
        assert_eq!(config.asset_hub_rpc_url, "wss://asset-hub.example");
        assert_eq!(config.signer_suri.expose_secret(), "//Writer");
        let alice: [u8; 32] = hex::decode(ALICE_HEX).unwrap().try_into().unwrap();
        assert_eq!(config.attester, alice);
        assert_eq!(config.holder_id, "writer-test-1");
        assert_eq!(config.lease_name, "custom-lease");
        assert_eq!(config.lease_ttl, Duration::from_secs(45));
        assert_eq!(config.poll_interval, Duration::from_secs(3));
        assert_eq!(config.batch_size, 50);
        assert_eq!(config.dotns_batch_size, 5);
        assert_eq!(config.dotns_in_flight, 4);
        assert_eq!(config.finalize_timeout, Duration::from_secs(90));
        assert_eq!(config.max_attempts, 4);
        assert!(config.queue_enabled);
        assert_eq!(config.queue_fallback_after, Duration::from_secs(90));
        assert_eq!(config.resource_poll_interval, Duration::from_secs(120));
        assert_eq!(config.allowance_floor, 250);
        assert_eq!(config.signer_balance_floor_planck, 123_456_789_012);
        assert_eq!(
            config.settle,
            SettleConfig {
                enabled: true,
                interval: Duration::from_secs(30),
                claim_limit: 4,
                max_accounts: 2,
            },
            "every settlement knob is read"
        );

        let config = from_env_with(REQUIRED_ENV).unwrap();
        assert_eq!(config.people_rpc_url, "wss://people.invalid");
        assert!(
            config
                .holder_id
                .starts_with(&format!("writer-{}-", std::process::id())),
            "unexpected default holder id {:?}",
            config.holder_id
        );
        assert_eq!(config.lease_name, "people-chain-writer");
        assert_eq!(config.lease_ttl, Duration::from_secs(30));
        assert_eq!(config.poll_interval, Duration::from_secs(2));
        assert_eq!(config.batch_size, 25);
        assert_eq!(
            config.dotns_batch_size, 3,
            "the dotNS lane's default is its own, and far below the People lane's"
        );
        assert_eq!(
            config.dotns_in_flight, 1,
            "the pipelined window is opt-in until its gain is measured"
        );
        assert_eq!(config.finalize_timeout, Duration::from_secs(120));
        assert_eq!(config.max_attempts, 8);
        assert!(!config.queue_enabled);
        assert_eq!(config.queue_fallback_after, Duration::from_secs(60));
        assert_eq!(config.resource_poll_interval, Duration::from_secs(60));
        assert_eq!(config.allowance_floor, 100);
        assert_eq!(config.signer_balance_floor_planck, 10_000_000_000);
        assert_eq!(
            config.settle,
            SettleConfig {
                enabled: false,
                interval: Duration::from_secs(60),
                claim_limit: 10,
                max_accounts: 5,
            },
            "settlement spends the signer's funds, so it is off unless asked for"
        );

        let mut vars = REQUIRED_ENV.to_vec();
        vars.push(("CHAIN_WRITER_HOLDER_ID", "   "));
        let config = from_env_with(&vars).unwrap();
        assert!(config.holder_id.starts_with("writer-"));

        let err = from_env_with(&[("CHAIN_WRITER_SIGNER_SURI", "//Writer")]).unwrap_err();
        assert!(
            err.to_string().contains("DEVICE_ATTESTATION_DATABASE_URL"),
            "{err}"
        );
        let err =
            from_env_with(&[("DEVICE_ATTESTATION_DATABASE_URL", "postgres://x")]).unwrap_err();
        assert!(
            err.to_string().contains("CHAIN_WRITER_SIGNER_SURI"),
            "{err}"
        );

        let mut vars = vec![
            (
                "DEVICE_ATTESTATION_DATABASE_URL",
                "postgres://writer:pw@localhost/device_attestation",
            ),
            ("CHAIN_WRITER_SIGNER_SURI", "//Writer"),
        ];
        vars.push(("ATTESTER_ACCOUNT", "not-an-account"));
        let err = from_env_with(&vars).unwrap_err();
        assert!(err.to_string().contains("ATTESTER_ACCOUNT"), "{err}");

        // No built-in chain: an unset or empty PEOPLE_RPC_URL fails at boot
        // instead of silently reaching a public network.
        let vars: Vec<_> = REQUIRED_ENV
            .iter()
            .copied()
            .filter(|(key, _)| *key != "PEOPLE_RPC_URL")
            .collect();
        let err = from_env_with(&vars).unwrap_err();
        assert!(
            matches!(err, ConfigError::Missing("PEOPLE_RPC_URL")),
            "{err}"
        );
        let mut empty = vars.clone();
        empty.push(("PEOPLE_RPC_URL", "  "));
        let err = from_env_with(&empty).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    key: "PEOPLE_RPC_URL",
                    ..
                }
            ),
            "{err}"
        );

        let mut vars = REQUIRED_ENV.to_vec();
        vars.push(("QUEUE_ENABLED", "maybe"));
        let err = from_env_with(&vars).unwrap_err();
        assert!(err.to_string().contains("QUEUE_ENABLED"), "{err}");

        for key in [
            "QUEUE_FALLBACK_AFTER_SECS",
            "ATTESTER_RESOURCE_POLL_SECS",
            "ATTESTER_SIGNER_BALANCE_FLOOR_PLANCK",
        ] {
            let mut vars = REQUIRED_ENV.to_vec();
            vars.push((key, "30s"));
            let err = from_env_with(&vars).unwrap_err();
            assert!(err.to_string().contains(key), "{key}: {err}");
        }

        let mut vars = REQUIRED_ENV.to_vec();
        vars.push(("ATTESTER_ALLOWANCE_FLOOR", "4294967296"));
        let err = from_env_with(&vars).unwrap_err();
        let err = err.to_string();
        assert!(err.contains("ATTESTER_ALLOWANCE_FLOOR"), "{err}");
        assert!(err.contains("must fit a u32"), "{err}");

        let mut vars = REQUIRED_ENV.to_vec();
        vars.push(("CHAIN_WRITER_LEASE_TTL_SECS", "garbage"));
        vars.push(("CHAIN_WRITER_BATCH_SIZE", "lots"));
        let config = from_env_with(&vars).unwrap();
        assert_eq!(config.lease_ttl, Duration::from_secs(30));
        assert_eq!(config.batch_size, 25);
    }
}
