// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! The pipelined lane against a scripted Asset Hub: a mock RPC over subxt's
//! legacy backend, with blocks, finality, the signer's nonce, block bodies and
//! `System.Events` it controls, and a script for what becomes of each
//! submitted transaction. The outbox is real Postgres.
//!
//! The rows are broadcast, watched and swept exactly as in production; only
//! the dial and the claim's chain context are bypassed, by calling
//! `broadcast`, `collect` and `sweep` directly.
//!
//! Besides what becomes of each transaction, the script can make the RPC fail:
//! block bodies that answer with an error or never answer, a finalized head
//! that cannot be read, a status subscription that drops, a broadcast that is
//! never answered, and a pool that refuses outright.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value as Json};
use subxt::dynamic::Value;
use subxt::ext::codec::{Compact, Encode as _};
use subxt::ext::scale_encode::EncodeAsType as _;
use subxt::utils::{AccountId32, H256};
use subxt_rpcs::client::mock_rpc_client::Json as MockJson;
use subxt_rpcs::client::{MockRpcClient, RpcClient};

use super::*;
use crate::chain::lease;
use crate::chain::outbox::{Guard, NewReservation};

/// The scripted chain runs [`chain_fixtures::AssetHub::NextAssetHubPaseo3006000`].
const SPEC_VERSION: u32 = chain_fixtures::AssetHub::NextAssetHubPaseo3006000.spec_version();
const TRANSACTION_VERSION: u32 = 22;
const LEASE: &str = "pipeline-scripted-test-writer";
/// The same advisory lock `tests/dotns_live.rs` takes: both clear dotNS rows.
const EXCLUSIVE_LOCK: i64 = 0x0d07_1553;

/// What becomes of one submitted transaction.
#[derive(Clone, Copy)]
enum Fate {
    /// Included in block `n` and finalized there; the watch sees it all.
    Lands(u64),
    /// Included in block `n` from another node's pool, while the pool this
    /// writer talks to reports it invalid after accepting it.
    LandsElsewhere(u64),
    /// Accepted, then invalid, and never included anywhere.
    Lost,
    /// Accepted, then the connection drops before any other status; included
    /// in block `n` if given.
    Dropped(Option<u64>),
    /// No status at all; included in block `n` if given.
    Unanswered(Option<u64>),
    /// The pool refuses it: legacy RPC error 1010.
    Refused,
}

#[derive(Default)]
struct Block {
    extrinsics: Vec<Vec<u8>>,
}

struct State {
    blocks: BTreeMap<u64, Block>,
    best: u64,
    finalized: u64,
    /// The signer's nonce in `System::Account` at the finalized block.
    finalized_nonce: u32,
    /// What `system_accountNextIndex` answers.
    next_index: u64,
    fates: VecDeque<Fate>,
    submitted: Vec<Vec<u8>>,
    /// Block numbers whose body read answers with an error.
    failing_bodies: HashSet<u64>,
    /// Block numbers whose body read never answers.
    stalled_bodies: HashSet<u64>,
    /// Whether reading the finalized head answers with an error.
    finalized_head_fails: bool,
    /// What `TaggedTransactionQueue_validate_transaction` answers.
    validity: Validity,
}

/// The runtime's verdict on any transaction it is asked to validate.
#[derive(Clone, Copy)]
enum Validity {
    /// Invalid, with this `InvalidTransaction` variant index: 1 is
    /// `Payment`, 3 is `Stale`.
    Invalid(u8),
    Valid,
}

impl Validity {
    /// The runtime API's SCALE answer: a `TransactionValidity`.
    fn encode(self) -> Vec<u8> {
        match self {
            Validity::Invalid(index) => vec![1, 0, index],
            Validity::Valid => {
                let valid = (
                    0_u64,
                    Vec::<Vec<u8>>::new(),
                    Vec::<Vec<u8>>::new(),
                    64_u64,
                    true,
                );
                [vec![0], valid.encode()].concat()
            }
        }
    }
}

impl State {
    /// Blocks 0..=90 exist; the writer signs at finalized 10, best 12.
    fn new(fates: impl IntoIterator<Item = Fate>) -> Self {
        Self {
            blocks: (0..=90).map(|n| (n, Block::default())).collect(),
            best: 12,
            finalized: 10,
            finalized_nonce: 0,
            next_index: 0,
            fates: fates.into_iter().collect(),
            submitted: Vec::new(),
            failing_bodies: HashSet::new(),
            stalled_bodies: HashSet::new(),
            finalized_head_fails: false,
            validity: Validity::Invalid(3),
        }
    }
}

/// A request that timed out, as the RPC client reports it.
fn timed_out() -> subxt_rpcs::Error {
    subxt_rpcs::Error::Client("request timeout".into())
}

fn block_hash(number: u64) -> H256 {
    H256(sp_crypto_hashing::blake2_256(&number.to_le_bytes()))
}

fn hex_of(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn header(number: u64) -> Json {
    json!({
        "parentHash": format!("{:?}", block_hash(number.saturating_sub(1))),
        "number": format!("0x{number:x}"),
        "stateRoot": format!("{:?}", H256::zero()),
        "extrinsicsRoot": format!("{:?}", H256::zero()),
        "digest": { "logs": [] },
    })
}

fn param<T: serde::de::DeserializeOwned>(
    params: &Option<Box<serde_json::value::RawValue>>,
    index: usize,
) -> Option<T> {
    let all: Vec<Json> = serde_json::from_str(params.as_ref()?.get()).ok()?;
    serde_json::from_value(all.get(index)?.clone()).ok()
}

fn number_of(state: &State, hash: H256) -> Option<u64> {
    state
        .blocks
        .keys()
        .copied()
        .find(|number| block_hash(*number) == hash)
}

/// `System.Events` for a block: an `ExtrinsicSuccess` per extrinsic, at its
/// own index, encoded against the vendored metadata.
fn events(metadata: &subxt::Metadata, extrinsics: usize) -> Vec<u8> {
    let event_ty = metadata.outer_enums().event_enum_ty();
    let mut bytes = Compact(u32::try_from(extrinsics).unwrap()).encode();
    for index in 0..extrinsics {
        bytes.push(0); // Phase::ApplyExtrinsic
        u32::try_from(index).unwrap().encode_to(&mut bytes);
        Value::unnamed_variant(
            "System",
            [Value::named_variant(
                "ExtrinsicSuccess",
                [(
                    "dispatch_info",
                    Value::named_composite([
                        (
                            "weight",
                            Value::named_composite([
                                ("ref_time", Value::u128(0)),
                                ("proof_size", Value::u128(0)),
                            ]),
                        ),
                        ("class", Value::unnamed_variant("Normal", [])),
                        ("pays_fee", Value::unnamed_variant("Yes", [])),
                    ]),
                )],
            )],
        )
        .encode_as_type_to(event_ty, metadata.types(), &mut bytes)
        .expect("ExtrinsicSuccess encodes against the vendored metadata");
        Compact(0_u32).encode_to(&mut bytes); // topics
    }
    bytes
}

/// `System::Account` with `nonce` and nothing else.
fn account_info(nonce: u32) -> Vec<u8> {
    let mut bytes = nonce.encode();
    bytes.extend_from_slice(&[0; 3 * 4 + 4 * 16]);
    bytes
}

fn runtime_version() -> Vec<u8> {
    (
        "next-asset-hub-paseo".to_string(),
        "next-asset-hub-paseo".to_string(),
        1_u32,
        SPEC_VERSION,
        0_u32,
        Vec::<([u8; 8], u32)>::new(),
        TRANSACTION_VERSION,
        1_u8,
    )
        .encode()
}

async fn scripted_chain(state: Arc<Mutex<State>>) -> AssetHub {
    let metadata = chain_fixtures::AssetHub::NextAssetHubPaseo3006000.metadata();
    let account_prefix = [
        sp_crypto_hashing::twox_128(b"System"),
        sp_crypto_hashing::twox_128(b"Account"),
    ]
    .concat();
    let events_key = [
        sp_crypto_hashing::twox_128(b"System"),
        sp_crypto_hashing::twox_128(b"Events"),
    ]
    .concat();

    let s = state.clone();
    let hash_of = move |params| {
        let s = s.lock().unwrap();
        let number = param::<Option<u64>>(&params, 0).flatten().unwrap_or(s.best);
        let hash = s.blocks.contains_key(&number).then(|| block_hash(number));
        async move { MockJson(hash.map(|h| format!("{h:?}"))) }
    };
    let s = state.clone();
    let finalized_head = move |_| {
        let s = s.lock().unwrap();
        let head = if s.finalized_head_fails {
            Err(timed_out())
        } else {
            Ok(MockJson(format!("{:?}", block_hash(s.finalized))))
        };
        async move { head }
    };
    let s = state.clone();
    let get_header = move |params| {
        let s = s.lock().unwrap();
        let number = match param::<Option<H256>>(&params, 0).flatten() {
            Some(hash) => number_of(&s, hash),
            None => Some(s.best),
        };
        let header = number.map(header);
        async move { MockJson(header) }
    };
    let s = state.clone();
    let get_block = move |params| {
        let s = s.lock().unwrap();
        let number = param::<H256>(&params, 0).and_then(|hash| number_of(&s, hash));
        let stalls = number.is_some_and(|n| s.stalled_bodies.contains(&n));
        let fails = number.is_some_and(|n| s.failing_bodies.contains(&n));
        let block = number.map(|number| {
            json!({
                "block": {
                    "header": header(number),
                    "extrinsics": s.blocks[&number]
                        .extrinsics
                        .iter()
                        .map(|e| hex_of(e))
                        .collect::<Vec<_>>(),
                },
                "justifications": null,
            })
        });
        async move {
            if stalls {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
            if fails {
                Err(timed_out())
            } else {
                Ok(MockJson(block))
            }
        }
    };
    let s = state.clone();
    let state_call = move |params| {
        let method: Option<String> = param(&params, 0);
        let validity = s.lock().unwrap().validity;
        async move {
            match method.as_deref() {
                Some("Core_version") => Ok(MockJson(hex_of(&runtime_version()))),
                // Read by subxt while signing; the writer's own nonce wins.
                Some("AccountNonceApi_account_nonce") => Ok(MockJson(hex_of(&0_u32.encode()))),
                Some("TaggedTransactionQueue_validate_transaction") => {
                    Ok(MockJson(hex_of(&validity.encode())))
                }
                _ => Err(subxt_rpcs::Error::User(
                    subxt_rpcs::UserError::method_not_found(),
                )),
            }
        }
    };
    let s = state.clone();
    let events_metadata = metadata.clone();
    let get_storage = move |params| {
        let s = s.lock().unwrap();
        let key: Vec<u8> = param::<String>(&params, 0)
            .and_then(|k| hex::decode(k.trim_start_matches("0x")).ok())
            .unwrap_or_default();
        let at = param::<Option<H256>>(&params, 1)
            .flatten()
            .and_then(|hash| number_of(&s, hash));
        let value = if key == events_key {
            at.map(|n| events(&events_metadata, s.blocks[&n].extrinsics.len()))
        } else if key.starts_with(&account_prefix) {
            Some(account_info(s.finalized_nonce))
        } else {
            None
        };
        async move { MockJson(value.map(|v| hex_of(&v))) }
    };
    let query_storage_at = move |params| {
        let keys: Vec<String> = param(&params, 0).unwrap_or_default();
        let at: Option<String> = param(&params, 1);
        async move {
            MockJson(json!([{
                "block": at,
                "changes": keys.iter().map(|k| json!([k, null])).collect::<Vec<_>>(),
            }]))
        }
    };
    let s = state.clone();
    let next_index = move |_| {
        let next = s.lock().unwrap().next_index;
        async move { MockJson(next) }
    };
    let s = state.clone();
    let submit = move |params, _unsub| {
        let mut s = s.lock().unwrap();
        let bytes = param::<String>(&params, 0)
            .and_then(|x| hex::decode(x.trim_start_matches("0x")).ok())
            .expect("a submitted extrinsic");
        s.submitted.push(bytes.clone());
        let fate = s.fates.pop_front().expect("a fate for every submission");
        let mut include = |n: u64| s.blocks.get_mut(&n).unwrap().extrinsics.push(bytes.clone());
        let statuses: Vec<Result<Json, subxt_rpcs::Error>> = match fate {
            Fate::Lands(n) => {
                include(n);
                let hash = format!("{:?}", block_hash(n));
                vec![
                    Ok(json!("ready")),
                    Ok(json!({ "inBlock": hash })),
                    Ok(json!({ "finalized": hash })),
                ]
            }
            Fate::LandsElsewhere(n) => {
                include(n);
                vec![Ok(json!("ready")), Ok(json!("invalid"))]
            }
            Fate::Lost => vec![Ok(json!("ready")), Ok(json!("invalid"))],
            Fate::Dropped(n) => {
                n.map(include);
                vec![
                    Ok(json!("ready")),
                    Err(subxt_rpcs::Error::DisconnectedWillReconnect(
                        "connection reset".into(),
                    )),
                ]
            }
            Fate::Unanswered(n) => {
                n.map(include);
                Vec::new()
            }
            Fate::Refused => {
                let refusal = subxt_rpcs::Error::User(subxt_rpcs::UserError {
                    code: 1010,
                    message: "Invalid Transaction: Transaction is outdated".into(),
                    data: None,
                });
                return std::future::ready(Err(refusal));
            }
        };
        std::future::ready(Ok((statuses, "watch-id")))
    };

    let mock = MockRpcClient::builder()
        .method_handler("chain_getBlockHash", hash_of)
        .method_handler("chain_getFinalizedHead", finalized_head)
        .method_handler("chain_getHeader", get_header)
        .method_handler("chain_getBlock", get_block)
        .method_handler("state_call", state_call)
        .method_handler("state_getStorage", get_storage)
        .method_handler("state_queryStorageAt", query_storage_at)
        .method_handler("system_accountNextIndex", next_index)
        .method_handler("author_unwatchExtrinsic", |_| async { MockJson(true) })
        .subscription_handler("author_submitAndWatchExtrinsic", submit)
        .build();
    let rpc = RpcClient::new(mock);
    let backend = subxt::backend::LegacyBackend::builder().build(rpc.clone());
    let config = chain_types::AssetHubConfig::default();
    subxt::Config::set_metadata_for_spec_version(&config, SPEC_VERSION, metadata);
    let client = subxt::OnlineClient::from_backend_with_config(config, Arc::new(backend))
        .await
        .expect("a client over the scripted chain");
    AssetHub::from_parts(client, rpc)
}

/// One scripted run: the exclusive test lock, `rows` claimed dotNS rows, a
/// lease, a signer, and a scripted Asset Hub that answers by `fates`.
struct Fixture {
    _lock: sqlx::PgConnection,
    pool: sqlx::PgPool,
    base: String,
    ids: Vec<i64>,
    rows: Vec<Reservation>,
    guard: Guard,
    signer: chain_client::WriterSigner,
    signer_account: AccountId32,
    state: Arc<Mutex<State>>,
    chain: AssetHub,
}

impl Fixture {
    async fn new(tag: &str, rows: usize, fates: impl IntoIterator<Item = Fate>) -> Self {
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
        let base = format!("pipetest{tag}{}", std::process::id());
        sqlx::query("DELETE FROM username_reservations WHERE dotns_status IS NOT NULL")
            .execute(&pool)
            .await
            .expect("pre-clean dotns rows");
        sqlx::query("DELETE FROM writer_lease WHERE name = $1")
            .bind(LEASE)
            .execute(&pool)
            .await
            .expect("pre-clean lease");

        let mut ids = Vec::new();
        for n in 0..rows {
            let digits = format!("{}", 51 + n);
            let candidate = AccountId32([u8::try_from(n).unwrap() + 1; 32]);
            let id = outbox::insert(
                &pool,
                &NewReservation {
                    account_id: format!("pipeline-subject-{digits}"),
                    candidate_account_id: candidate.to_string(),
                    base: base.clone(),
                    digits: digits.clone(),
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
                },
            )
            .await
            .expect("insert a dotns row");
            ids.push(id);
        }
        sqlx::query("UPDATE username_reservations SET status = 'ASSIGNED' WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&pool)
            .await
            .expect("assign on People");
        let mut claimed = outbox::claim_dotns_due(&pool, 100).await.expect("claim");
        assert_eq!(claimed.len(), rows);
        claimed.sort_by_key(|r| ids.iter().position(|id| *id == r.id));

        let epoch = lease::try_acquire(&pool, LEASE, "holder-a", Duration::from_secs(60))
            .await
            .expect("acquire lease")
            .expect("lease is free");
        let guard = Guard {
            lease_name: LEASE.to_string(),
            holder_id: "holder-a".to_string(),
            epoch,
        };
        let signer = chain_client::WriterSigner::from_secret("//pipeline-test").expect("signer");
        let signer_account = AccountId32(signer.public_bytes());
        let state = Arc::new(Mutex::new(State::new(fates)));
        let chain = scripted_chain(state.clone()).await;
        Self {
            _lock: lock,
            pool,
            base,
            ids,
            rows: claimed,
            guard,
            signer,
            signer_account,
            state,
            chain,
        }
    }

    /// The lane's context. `finalize_timeout` also sets the sweep's time
    /// limit, a quarter of it.
    fn cx(&self, finalize_timeout: Duration) -> Cx<'_> {
        Cx {
            pool: &self.pool,
            guard: &self.guard,
            signer: &self.signer,
            signer_account: &self.signer_account,
            proxy_for: None,
            max_attempts: 8,
            finalize_timeout,
            lease_ttl: Duration::from_secs(60),
        }
    }

    fn drain(window: usize) -> Drain<Dotns> {
        let link =
            super::super::link::DotnsLink::new("wss://example.invalid".into(), [0; 32], false);
        let mut drain: Drain<Dotns> = Drain::new(3, link);
        drain.pipe = Pipeline::new(window, Duration::from_millis(1), None);
        drain
    }

    fn row(&self, i: usize) -> (&Reservation, [u8; 32]) {
        let r = &self.rows[i];
        let candidate = super::super::engine::parse_candidate(r)
            .ok()
            .expect("candidate");
        (r, candidate)
    }

    /// Broadcast row `i` alone.
    async fn broadcast(&self, drain: &mut Drain<Dotns>, cx: &Cx<'_>, i: usize) {
        broadcast(drain, cx, &self.chain, &[self.row(i)])
            .await
            .expect("broadcast");
    }

    /// Collect until every watch has reported.
    async fn settle_watches(&self, drain: &mut Drain<Dotns>, cx: &Cx<'_>) {
        for _ in 0..50 {
            if drain.pipe.followed.is_empty() {
                break;
            }
            collect(drain, cx, &self.chain, Some(Duration::from_millis(100)))
                .await
                .expect("collect");
        }
        assert!(drain.pipe.is_quiet(), "every watch reported");
    }

    /// One sweep, regardless of when the last one ran.
    async fn sweep(&self, drain: &mut Drain<Dotns>, cx: &Cx<'_>) {
        drain.pipe.last_sweep = None;
        sweep(drain, cx, &self.chain).await.expect("sweep");
    }

    /// Sweep until row `i` leaves `SUBMITTING`, at most `passes` times.
    async fn sweep_until_released(
        &self,
        drain: &mut Drain<Dotns>,
        cx: &Cx<'_>,
        i: usize,
        passes: usize,
    ) {
        for _ in 0..passes {
            if self.status(i).await.0 != "SUBMITTING" {
                return;
            }
            self.sweep(drain, cx).await;
        }
    }

    fn chain_at(&self, finalized: u64, finalized_nonce: u32) {
        let mut s = self.state.lock().unwrap();
        s.finalized = finalized;
        s.best = s.best.max(finalized);
        s.finalized_nonce = finalized_nonce;
    }

    async fn status(&self, i: usize) -> (String, i32) {
        use sqlx::Row as _;
        let row = sqlx::query(
            "SELECT dotns_status, dotns_attempt FROM username_reservations WHERE id = $1",
        )
        .bind(self.ids[i])
        .fetch_one(&self.pool)
        .await
        .expect("read the row");
        (row.get("dotns_status"), row.get("dotns_attempt"))
    }

    async fn clean_up(self) {
        sqlx::query("DELETE FROM username_reservations WHERE base = $1")
            .bind(&self.base)
            .execute(&self.pool)
            .await
            .expect("clean up");
    }
}

fn status(s: &str, attempt: i32) -> (String, i32) {
    (s.to_string(), attempt)
}

const SUBMITTING: &str = "SUBMITTING";
const RESERVED: &str = "RESERVED";
const RETRY_AFTER: &str = "RETRY_AFTER";

/// Three transactions in one window: one lands and the watch settles it; one
/// lands from another pool while ours calls it invalid, and the sweep finds it
/// by hash; one never lands, and the sweep releases it without spending an
/// attempt once its whole mortality window has been read.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn the_sweep_settles_what_the_watches_could_not() {
    let f = Fixture::new(
        "settles",
        3,
        [Fate::Lands(11), Fate::LandsElsewhere(13), Fate::Lost],
    )
    .await;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);

    for i in 0..3 {
        f.broadcast(&mut drain, &cx, i).await;
    }
    assert_eq!(drain.pipe.followed.len(), 3, "all three were accepted");
    assert_eq!(drain.nonce, Some(3), "consecutive nonces 0, 1, 2");

    f.settle_watches(&mut drain, &cx).await;
    assert_eq!(
        drain.nonce, None,
        "a watch without a verdict clears the nonce"
    );
    assert_eq!(f.status(0).await.0, RESERVED, "the watch's verdict");
    assert_eq!(f.status(1).await.0, SUBMITTING);
    assert_eq!(f.status(2).await.0, SUBMITTING);

    // While the third transaction can still land, the sweep leaves it alone.
    f.chain_at(20, 2);
    f.sweep(&mut drain, &cx).await;
    assert_eq!(
        f.status(1).await,
        status(RESERVED, 1),
        "found by its hash in block 13, with the verdict read from that block's events"
    );
    assert_eq!(f.status(2).await.0, SUBMITTING, "still includable");

    // Past its mortality the window is 65 blocks, more than one pass reads
    // when none of them is cached yet.
    f.state.lock().unwrap().finalized = 80;
    drain.pipe.bodies.clear();
    f.sweep(&mut drain, &cx).await;
    assert_eq!(f.status(2).await.0, SUBMITTING, "window not fully read");
    f.sweep(&mut drain, &cx).await;
    assert_eq!(
        f.status(2).await,
        status(RETRY_AFTER, 0),
        "never landed: re-queued without spending an attempt"
    );

    // The sweep matched what was submitted against the block bodies by hash,
    // so the hash it computes is the one the writer signed.
    assert_eq!(f.state.lock().unwrap().submitted.len(), 3);
    f.clean_up().await;
}

/// A sweep against an RPC that stalls stops at its time limit, well inside
/// the lane's stall bound, and leaves its rows `SUBMITTING`. A finalized head
/// that cannot be read stops it too. What it read survives a restart, and the
/// next sweep resumes from there instead of starting over.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_stalled_sweep_stops_at_its_time_limit_and_resumes_after_a_restart() {
    let f = Fixture::new("stall", 1, [Fate::Lost]).await;
    // A sweep limit of 500 ms; the lane's stall bound would be 4 s.
    let cx = f.cx(Duration::from_secs(2));
    let mut drain = Fixture::drain(4);
    f.broadcast(&mut drain, &cx, 0).await;
    f.settle_watches(&mut drain, &cx).await;
    assert_eq!(f.status(0).await.0, SUBMITTING);

    // Past its mortality (born at 10, valid to 74), so the window is read.
    f.chain_at(80, 0);

    // A finalized head that times out: nothing is decided.
    f.state.lock().unwrap().finalized_head_fails = true;
    f.sweep(&mut drain, &cx).await;
    assert_eq!(f.status(0).await.0, SUBMITTING);
    assert!(drain.pipe.bodies.is_empty(), "nothing read without a head");
    f.state.lock().unwrap().finalized_head_fails = false;

    // Block 40's body never answers.
    f.state.lock().unwrap().stalled_bodies.insert(40);
    let started = std::time::Instant::now();
    f.sweep(&mut drain, &cx).await;
    let took = started.elapsed();
    assert!(
        took < cx.finalize_timeout,
        "the sweep stopped at its limit, not the RPC's: took {took:?}"
    );
    assert_eq!(f.status(0).await.0, SUBMITTING, "a stall decides nothing");
    assert!(drain.pipe.bodies.contains_key(&39), "read up to the stall");
    assert!(!drain.pipe.bodies.contains_key(&40));
    assert!(
        drain.pipe.unreadable.is_empty(),
        "a slow body is not an unreadable one"
    );

    // A restart keeps what was read.
    restart(&mut drain, &cx).await.expect("restart");
    assert!(drain.pipe.bodies.contains_key(&39));

    // The RPC recovers: the next sweep reads only the rest of the window,
    // which fits in one pass because the start is cached.
    f.state.lock().unwrap().stalled_bodies.clear();
    f.sweep(&mut drain, &cx).await;
    assert_eq!(
        f.status(0).await,
        status(RETRY_AFTER, 0),
        "never landed: re-queued without spending an attempt"
    );
    f.clean_up().await;
}

/// A body the node keeps failing to return holds its transaction's rows for a
/// few sweeps, then they are retried at the cost of an attempt: the
/// transaction is decided and the name is not the candidate's, so the retry
/// cannot register it twice.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_body_that_stays_unreadable_is_retried_at_the_cost_of_an_attempt() {
    let f = Fixture::new("unreadable", 1, [Fate::Lost]).await;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);
    f.broadcast(&mut drain, &cx, 0).await;
    f.settle_watches(&mut drain, &cx).await;

    f.chain_at(30, 1); // decided by the nonce
    f.state.lock().unwrap().failing_bodies.insert(20);
    for sweep in 1..UNREADABLE_SWEEPS_BEFORE_RETRY {
        f.sweep(&mut drain, &cx).await;
        assert_eq!(
            f.status(0).await,
            status(SUBMITTING, 1),
            "sweep {sweep}: still waiting for the body"
        );
    }
    f.sweep(&mut drain, &cx).await;
    assert_eq!(
        f.status(0).await,
        status(RETRY_AFTER, 1),
        "retried, and its broadcast's attempt stays spent"
    );
    assert!(drain.pipe.unreadable.is_empty());
    f.clean_up().await;
}

/// The connection drops with three transactions in flight. Every watch ends
/// without a verdict, nothing is resent, and the sweep settles each from the
/// chain: the two that landed by their real verdict, the one that did not
/// once it can no longer land.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_connection_drop_leaves_every_transaction_in_flight_to_the_sweep() {
    let f = Fixture::new(
        "dropped",
        3,
        [
            Fate::Dropped(Some(11)),
            Fate::Dropped(Some(12)),
            Fate::Dropped(None),
        ],
    )
    .await;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);
    for i in 0..3 {
        f.broadcast(&mut drain, &cx, i).await;
    }
    assert_eq!(drain.pipe.followed.len(), 3, "all three were accepted");

    f.settle_watches(&mut drain, &cx).await;
    assert_eq!(drain.nonce, None, "the nonce is re-read after a drop");
    for i in 0..3 {
        assert_eq!(f.status(i).await, status(SUBMITTING, 1), "row {i}");
    }

    // Nonces 0 and 1 landed; nonce 2 could still.
    f.chain_at(20, 2);
    f.sweep(&mut drain, &cx).await;
    assert_eq!(f.status(0).await, status(RESERVED, 1));
    assert_eq!(f.status(1).await, status(RESERVED, 1));
    assert_eq!(f.status(2).await.0, SUBMITTING, "still includable");

    f.chain_at(80, 2);
    f.sweep_until_released(&mut drain, &cx, 2, 3).await;
    assert_eq!(f.status(2).await, status(RETRY_AFTER, 0));
    assert_eq!(
        f.state.lock().unwrap().submitted.len(),
        3,
        "nothing was sent again while it could still land"
    );
    f.clean_up().await;
}

/// A broadcast the pool never answers is of unknown fate: its row waits, and
/// the sweep finds it in a block. Five in a row open the breaker. Each one
/// after the first re-reads the nonce and gets the same one, so only one of
/// them can land, and the sweep releases the others without an attempt.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn an_unanswered_broadcast_that_landed_is_found_by_the_sweep() {
    let f = Fixture::new(
        "unanswered",
        BREAKER_AFTER as usize,
        std::iter::once(Fate::Unanswered(Some(11)))
            .chain(std::iter::repeat(Fate::Unanswered(None)))
            .take(BREAKER_AFTER as usize),
    )
    .await;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(8);

    f.broadcast(&mut drain, &cx, 0).await;
    assert!(
        drain.pipe.is_quiet(),
        "an unanswered broadcast is not followed"
    );
    assert_eq!(drain.nonce, None);
    assert_eq!(drain.pipe.unknown_run, 1);
    assert_eq!(f.status(0).await, status(SUBMITTING, 1));

    for i in 1..BREAKER_AFTER as usize {
        f.broadcast(&mut drain, &cx, i).await;
    }
    assert!(drain.pipe.breaker_open());
    assert_eq!(
        hold(&drain),
        Some("breaker open"),
        "the breaker holds right after its last probe went unanswered"
    );

    // All five were signed at nonce 0; the first landed and spent it.
    f.chain_at(20, 1);
    f.sweep(&mut drain, &cx).await;
    assert_eq!(
        f.status(0).await,
        status(RESERVED, 1),
        "found in block 11, with its verdict from that block's events"
    );
    for i in 1..BREAKER_AFTER as usize {
        f.sweep_until_released(&mut drain, &cx, i, 2).await;
        assert_eq!(f.status(i).await, status(RETRY_AFTER, 0), "row {i}");
    }
    f.clean_up().await;
}

/// The pool's own refusal is an answer: the runtime, asked again at the best
/// block, says why, and the row is settled by that reason at once. The breaker
/// does not count it. A broadcast nobody answers is not an answer: its row
/// waits.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_pool_refusal_is_told_apart_from_an_unanswered_broadcast() {
    let f = Fixture::new("refused", 2, [Fate::Refused, Fate::Unanswered(None)]).await;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);

    // The runtime calls it stale: the signer's condition, so no attempt.
    f.broadcast(&mut drain, &cx, 0).await;
    assert_eq!(drain.pipe.unknown_run, 0, "a refusal is an answer");
    assert_eq!(
        f.status(0).await,
        status(RETRY_AFTER, 0),
        "settled from the runtime's reason, a stale nonce, without an attempt"
    );

    f.broadcast(&mut drain, &cx, 1).await;
    assert_eq!(drain.pipe.unknown_run, 1);
    assert_eq!(f.status(1).await.0, SUBMITTING, "waits for chain evidence");
    f.clean_up().await;
}

/// A refusal the runtime does not share: valid at the best block, so the pool
/// turned it away over a transaction it already holds, which may be this one.
/// Its row waits for chain evidence, and the breaker does not count it.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_refusal_the_runtime_accepts_waits_for_chain_evidence() {
    let f = Fixture::new("held", 1, [Fate::Refused]).await;
    f.state.lock().unwrap().validity = Validity::Valid;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);

    f.broadcast(&mut drain, &cx, 0).await;
    assert_eq!(drain.pipe.unknown_run, 0, "the pool answered");
    assert_eq!(drain.nonce, None, "the nonce is re-read");
    assert!(drain.pipe.is_quiet(), "nothing to watch");
    assert_eq!(
        f.status(0).await,
        status(SUBMITTING, 1),
        "waits for evidence"
    );

    // It never landed: released once decided, without an attempt.
    f.chain_at(80, 0);
    f.sweep_until_released(&mut drain, &cx, 0, 3).await;
    assert_eq!(f.status(0).await, status(RETRY_AFTER, 0));
    f.clean_up().await;
}

/// A refusal over fees parks the row: the signer cannot pay, which no retry of
/// the row fixes.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn an_unfunded_signer_parks_the_row() {
    let f = Fixture::new("unfunded", 1, [Fate::Refused]).await;
    f.state.lock().unwrap().validity = Validity::Invalid(1);
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);

    f.broadcast(&mut drain, &cx, 0).await;
    assert_eq!(
        f.status(0).await,
        status(RETRY_AFTER, 0),
        "parked at an unchanged attempt"
    );
    f.clean_up().await;
}

/// Nonce 1 is lost mid-window, so nonce 2, behind it, cannot land until the
/// gap is filled. Neither row is resent while it could still land. The lane
/// re-reads the nonce and fills the gap with new work; the sweep then releases
/// the lost one, and the one behind it once its mortality runs out.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_nonce_gap_mid_window_holds_the_rows_behind_it_until_they_are_decided() {
    let f = Fixture::new(
        "gap",
        4,
        [
            Fate::Lands(11),
            Fate::Lost,
            Fate::Dropped(None),
            Fate::Lands(41),
        ],
    )
    .await;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);
    for i in 0..3 {
        f.broadcast(&mut drain, &cx, i).await;
    }
    f.settle_watches(&mut drain, &cx).await;
    assert_eq!(f.status(0).await, status(RESERVED, 1));
    assert_eq!(f.status(1).await.0, SUBMITTING);
    assert_eq!(f.status(2).await.0, SUBMITTING);

    // Only nonce 0 is on chain; 1 and 2 could still land.
    f.chain_at(40, 1);
    f.sweep(&mut drain, &cx).await;
    assert_eq!(f.status(1).await.0, SUBMITTING, "nonce 1 not yet decided");
    assert_eq!(f.status(2).await.0, SUBMITTING, "nonce 2 not yet decided");

    // The pool says nonce 1 is free: the next broadcast fills the gap.
    f.state.lock().unwrap().next_index = 1;
    f.broadcast(&mut drain, &cx, 3).await;
    assert_eq!(drain.nonce, Some(2), "signed at nonce 1");
    f.settle_watches(&mut drain, &cx).await;
    assert_eq!(f.status(3).await, status(RESERVED, 1));

    // Nonce 1 is spent by the new transaction: the lost one is decided and
    // released without an attempt. Nonce 2 is still open.
    f.chain_at(45, 2);
    f.sweep(&mut drain, &cx).await;
    assert_eq!(f.status(1).await, status(RETRY_AFTER, 0));
    assert_eq!(f.status(2).await.0, SUBMITTING, "nonce 2 could still land");

    // Its mortality runs out.
    f.chain_at(80, 2);
    f.sweep_until_released(&mut drain, &cx, 2, 3).await;
    assert_eq!(f.status(2).await, status(RETRY_AFTER, 0));
    assert_eq!(f.state.lock().unwrap().submitted.len(), 4, "nothing resent");
    f.clean_up().await;
}

/// The lane restarts with three transactions in flight, before their watches
/// have been heard. Their messages are dropped, no row is resent, and the
/// sweep settles all three from the chain.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_restart_mid_flight_hands_every_transaction_to_the_sweep() {
    let f = Fixture::new("restart", 3, [Fate::Lands(11), Fate::Lands(12), Fate::Lost]).await;
    let cx = f.cx(Duration::from_secs(10));
    let mut drain = Fixture::drain(4);
    for i in 0..3 {
        f.broadcast(&mut drain, &cx, i).await;
    }
    assert_eq!(drain.pipe.followed.len(), 3);

    restart(&mut drain, &cx).await.expect("restart");
    assert!(drain.pipe.is_quiet());
    assert_eq!(drain.nonce, None);
    // Whatever the old watches sent is from an older generation.
    tokio::time::sleep(Duration::from_millis(100)).await;
    collect(&mut drain, &cx, &f.chain, Some(Duration::from_millis(100)))
        .await
        .expect("collect");
    for i in 0..3 {
        assert_eq!(f.status(i).await, status(SUBMITTING, 1), "row {i}");
    }

    f.chain_at(20, 2);
    f.sweep(&mut drain, &cx).await;
    assert_eq!(f.status(0).await, status(RESERVED, 1));
    assert_eq!(f.status(1).await, status(RESERVED, 1));
    assert_eq!(f.status(2).await.0, SUBMITTING, "nonce 2 could still land");

    f.chain_at(80, 2);
    f.sweep_until_released(&mut drain, &cx, 2, 3).await;
    assert_eq!(f.status(2).await, status(RETRY_AFTER, 0));
    assert_eq!(f.state.lock().unwrap().submitted.len(), 3, "nothing resent");
    f.clean_up().await;
}
