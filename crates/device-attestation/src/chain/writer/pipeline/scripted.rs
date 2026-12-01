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

use std::collections::{BTreeMap, VecDeque};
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

const SPEC_VERSION: u32 = 3_006_000;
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
    let metadata = chain_types::asset_hub::metadata_arc();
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
        let hash = block_hash(s.lock().unwrap().finalized);
        async move { MockJson(format!("{hash:?}")) }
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
        let block = param::<H256>(&params, 0)
            .and_then(|hash| number_of(&s, hash))
            .map(|number| {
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
        async move { MockJson(block) }
    };
    let state_call = move |params| {
        let method: Option<String> = param(&params, 0);
        async move {
            match method.as_deref() {
                Some("Core_version") => Ok(MockJson(hex_of(&runtime_version()))),
                // Read by subxt while signing; the writer's own nonce wins.
                Some("AccountNonceApi_account_nonce") => Ok(MockJson(hex_of(&0_u32.encode()))),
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
        let statuses: Vec<Json> = match fate {
            Fate::Lands(n) => {
                s.blocks.get_mut(&n).unwrap().extrinsics.push(bytes);
                let hash = format!("{:?}", block_hash(n));
                vec![
                    json!("ready"),
                    json!({ "inBlock": hash }),
                    json!({ "finalized": hash }),
                ]
            }
            Fate::LandsElsewhere(n) => {
                s.blocks.get_mut(&n).unwrap().extrinsics.push(bytes);
                vec![json!("ready"), json!("invalid")]
            }
            Fate::Lost => vec![json!("ready"), json!("invalid")],
        };
        async move { (statuses, "watch-id") }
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

async fn dotns_row(pool: &sqlx::PgPool, id: i64) -> (String, i32) {
    use sqlx::Row as _;
    let row =
        sqlx::query("SELECT dotns_status, dotns_attempt FROM username_reservations WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read the row");
    (row.get("dotns_status"), row.get("dotns_attempt"))
}

/// Three transactions in one window: one lands and the watch settles it; one
/// lands from another pool while ours calls it invalid, and the sweep finds it
/// by hash; one never lands, and the sweep releases it without spending an
/// attempt once its whole mortality window has been read.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn the_sweep_settles_what_the_watches_could_not() {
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
    let base = format!("pipetest{}", std::process::id());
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
    for (n, digits) in ["51", "52", "53"].into_iter().enumerate() {
        let candidate = AccountId32([u8::try_from(n).unwrap() + 1; 32]);
        let id = outbox::insert(
            &pool,
            &NewReservation {
                account_id: format!("pipeline-subject-{digits}"),
                candidate_account_id: candidate.to_string(),
                base: base.clone(),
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
    let rows = outbox::claim_dotns_due(&pool, 10).await.expect("claim");
    assert_eq!(rows.len(), 3);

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
    let cx = Cx {
        pool: &pool,
        guard: &guard,
        signer: &signer,
        signer_account: &signer_account,
        proxy_for: None,
        max_attempts: 8,
        finalize_timeout: Duration::from_secs(10),
        lease_ttl: Duration::from_secs(60),
    };

    // Blocks 0..=90 exist; the writer signs at finalized 10, best 12.
    let state = Arc::new(Mutex::new(State {
        blocks: (0..=90).map(|n| (n, Block::default())).collect(),
        best: 12,
        finalized: 10,
        finalized_nonce: 0,
        next_index: 0,
        fates: VecDeque::from([Fate::Lands(11), Fate::LandsElsewhere(13), Fate::Lost]),
        submitted: Vec::new(),
    }));
    let chain = scripted_chain(state.clone()).await;

    let link = super::super::link::DotnsLink::new("wss://example.invalid".into(), [0; 32]);
    let mut drain: Drain<Dotns> = Drain::new(3, link);
    drain.pipe = Pipeline::new(4, Duration::from_millis(1), None);

    for (r, candidate) in rows.iter().map(|r| {
        let candidate = super::super::engine::parse_candidate(r)
            .ok()
            .expect("candidate");
        (r, candidate)
    }) {
        broadcast(&mut drain, &cx, &chain, &[(r, candidate)])
            .await
            .expect("broadcast");
    }
    assert_eq!(drain.pipe.followed.len(), 3, "all three were accepted");
    assert_eq!(drain.nonce, Some(3), "consecutive nonces 0, 1, 2");

    for _ in 0..50 {
        if drain.pipe.followed.is_empty() {
            break;
        }
        collect(&mut drain, &cx, &chain, Some(Duration::from_millis(100)))
            .await
            .expect("collect");
    }
    assert!(drain.pipe.is_quiet(), "every watch reported");
    assert_eq!(
        drain.nonce, None,
        "a watch without a verdict clears the nonce"
    );
    assert_eq!(
        dotns_row(&pool, ids[0]).await.0,
        "RESERVED",
        "the watch's verdict"
    );
    assert_eq!(dotns_row(&pool, ids[1]).await.0, "SUBMITTING");
    assert_eq!(dotns_row(&pool, ids[2]).await.0, "SUBMITTING");

    // While the third transaction can still land, the sweep leaves it alone.
    {
        let mut s = state.lock().unwrap();
        s.finalized = 20;
        s.finalized_nonce = 2;
    }
    drain.pipe.last_sweep = None;
    sweep(&mut drain, &cx, &chain).await.expect("sweep");
    assert_eq!(
        dotns_row(&pool, ids[1]).await,
        ("RESERVED".to_string(), 1),
        "found by its hash in block 13, with the verdict read from that block's events"
    );
    assert_eq!(
        dotns_row(&pool, ids[2]).await.0,
        "SUBMITTING",
        "still includable"
    );

    // Past its mortality the window is 65 blocks, more than one pass reads
    // when none of them is cached yet.
    state.lock().unwrap().finalized = 80;
    drain.pipe.bodies.clear();
    drain.pipe.last_sweep = None;
    sweep(&mut drain, &cx, &chain).await.expect("sweep");
    assert_eq!(
        dotns_row(&pool, ids[2]).await.0,
        "SUBMITTING",
        "window not fully read"
    );
    drain.pipe.last_sweep = None;
    sweep(&mut drain, &cx, &chain).await.expect("sweep");
    assert_eq!(
        dotns_row(&pool, ids[2]).await,
        ("RETRY_AFTER".to_string(), 0),
        "never landed: re-queued without spending an attempt"
    );

    // The sweep matched what was submitted against the block bodies by hash,
    // so the hash it computes is the one the writer signed.
    assert_eq!(state.lock().unwrap().submitted.len(), 3);

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}
