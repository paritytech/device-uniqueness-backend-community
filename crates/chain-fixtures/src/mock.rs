// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! An `OnlineClient` that runs offline, over a mock RPC serving a chain of one
//! finalized block at a fixture's runtime.
//!
//! [`client`] answers what subxt itself asks for (block hashes, the finalized
//! head, its header, the runtime version and the metadata) and takes a closure
//! to add or replace handlers for whatever the test reads. A handler added
//! there replaces the default of the same name. [`storage`] adds a chain state
//! to read, keyed as [`storage_key`] builds the keys.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, value::RawValue, Value};
use subxt::ext::codec::Encode as _;
use subxt::utils::H256;
use subxt::{Metadata, OnlineClient};
pub use subxt_rpcs::client::mock_rpc_client::{Json, MockRpcClientBuilder};
pub use subxt_rpcs::client::{MockRpcClient, RpcClient};

use crate::RuntimeVersion;

/// The one block the mock chain has, finalized.
pub const BLOCK_NUMBER: u64 = 1;

/// The genesis block's hash.
pub const GENESIS_HASH: H256 = H256([0; 32]);

/// [`BLOCK_NUMBER`]'s hash.
pub const BLOCK_HASH: H256 = H256([1; 32]);

/// A client over a mock chain at the runtime `metadata_bytes` describes, and
/// the RPC client it was built on.
///
/// `metadata_bytes` is a fixture's [`crate::People::bytes`] or
/// [`crate::AssetHub::bytes`]. `extend` adds handlers to the defaults, or
/// replaces them.
///
/// # Panics
///
/// When the bytes are not metadata, or subxt cannot build a client over the
/// mock: both are a broken test.
pub async fn client<T>(
    metadata_bytes: Vec<u8>,
    extend: impl FnOnce(MockRpcClientBuilder) -> MockRpcClientBuilder,
) -> (OnlineClient<T>, RpcClient)
where
    T: subxt::Config + Default,
{
    let metadata = Metadata::decode_from(&metadata_bytes[..]).expect("fixture metadata decodes");
    let version = RuntimeVersion::of(&metadata);
    let mock = extend(defaults(&version, &metadata_bytes)).build();
    let rpc = RpcClient::new(mock);
    let backend = subxt::backend::LegacyBackend::builder().build(rpc.clone());
    let config = T::default();
    subxt::Config::set_metadata_for_spec_version(&config, version.spec_version, Arc::new(metadata));
    let client = OnlineClient::from_backend_with_config(config, Arc::new(backend))
        .await
        .expect("a client over the mock chain");
    (client, rpc)
}

/// A client at the runtime `metadata_bytes` describes, over an RPC that
/// answers only the genesis hash subxt asks for when it builds the client:
/// every chain read fails. For tests of what a service does while its chain
/// is unreachable.
///
/// # Panics
///
/// As [`client`].
pub async fn unreachable<T>(metadata_bytes: Vec<u8>) -> (OnlineClient<T>, RpcClient)
where
    T: subxt::Config + Default,
{
    let metadata = Metadata::decode_from(&metadata_bytes[..]).expect("fixture metadata decodes");
    let version = RuntimeVersion::of(&metadata);
    let mock = MockRpcClient::builder()
        .method_handler("chain_getBlockHash", |_| async {
            Json(format!("{GENESIS_HASH:?}"))
        })
        .build();
    let rpc = RpcClient::new(mock);
    let backend = subxt::backend::LegacyBackend::builder().build(rpc.clone());
    let config = T::default();
    subxt::Config::set_metadata_for_spec_version(&config, version.spec_version, Arc::new(metadata));
    let client = OnlineClient::from_backend_with_config(config, Arc::new(backend))
        .await
        .expect("a client over the mock chain");
    (client, rpc)
}

/// The handlers [`client`] starts from.
fn defaults(version: &RuntimeVersion, metadata_bytes: &[u8]) -> MockRpcClientBuilder {
    let core_version = hex_of(&core_version(version));
    let runtime_version = json!({
        "specName": version.spec_name,
        "implName": version.spec_name,
        "authoringVersion": 1,
        "specVersion": version.spec_version,
        "implVersion": 0,
        "apis": [],
        "transactionVersion": version.transaction_version,
        "stateVersion": 1,
    });
    let metadata_hex = hex_of(metadata_bytes);
    let metadata_at_version = hex_of(&Some(metadata_bytes.to_vec()).encode());
    let metadata_versions = hex_of(&vec![14_u32, 15, 16].encode());

    MockRpcClient::builder()
        .method_handler("chain_getBlockHash", |params| {
            let answer = block_number(&params).map(|number| {
                let hash = match number {
                    Some(0) => Some(GENESIS_HASH),
                    None | Some(BLOCK_NUMBER) => Some(BLOCK_HASH),
                    Some(_) => None,
                };
                Json(hash.map(|hash| format!("{hash:?}")))
            });
            async move {
                answer.ok_or_else(|| {
                    subxt_rpcs::Error::User(subxt_rpcs::UserError {
                        code: -32602,
                        message: "invalid block number".to_owned(),
                        data: None,
                    })
                })
            }
        })
        .method_handler("chain_getFinalizedHead", |_| async {
            Json(format!("{BLOCK_HASH:?}"))
        })
        .method_handler("chain_getHeader", |_| async { Json(header()) })
        .method_handler("state_getRuntimeVersion", move |_| {
            let version = runtime_version.clone();
            async move { Json(version) }
        })
        .method_handler("state_getMetadata", move |_| {
            let metadata = metadata_hex.clone();
            async move { Json(metadata) }
        })
        .method_handler("state_call", move |params| {
            let answer = match param::<String>(&params, 0).as_deref() {
                Some("Core_version") => Some(core_version.clone()),
                Some("Metadata_metadata_at_version") => Some(metadata_at_version.clone()),
                Some("Metadata_metadata_versions") => Some(metadata_versions.clone()),
                _ => None,
            };
            async move {
                answer.map(Json).ok_or_else(|| {
                    subxt_rpcs::Error::User(subxt_rpcs::UserError::method_not_found())
                })
            }
        })
}

/// `Core_version`'s answer for `version`, SCALE-encoded.
#[must_use]
pub fn core_version(version: &RuntimeVersion) -> Vec<u8> {
    (
        version.spec_name.clone(),
        version.spec_name.clone(),
        1_u32,
        version.spec_version,
        0_u32,
        Vec::<([u8; 8], u32)>::new(),
        version.transaction_version,
        1_u8,
    )
        .encode()
}

/// [`BLOCK_NUMBER`]'s header, as `chain_getHeader` returns it.
#[must_use]
pub fn header() -> Value {
    json!({
        "parentHash": format!("{GENESIS_HASH:?}"),
        "number": format!("0x{BLOCK_NUMBER:x}"),
        "stateRoot": format!("{:?}", H256::zero()),
        "extrinsicsRoot": format!("{:?}", H256::zero()),
        "digest": { "logs": [] },
    })
}

/// Serves `entries`, storage key to value, as the state at [`BLOCK_HASH`]:
/// `state_getStorage` for a single read, `state_queryStorageAt` for a batched
/// one. Any other key is absent.
#[must_use]
pub fn storage(
    builder: MockRpcClientBuilder,
    entries: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) -> MockRpcClientBuilder {
    let state: Arc<HashMap<String, String>> = Arc::new(
        entries
            .into_iter()
            .map(|(key, value)| (hex_of(&key), hex_of(&value)))
            .collect(),
    );
    let single = Arc::clone(&state);
    builder
        .method_handler("state_getStorage", move |params| {
            let value = param::<String>(&params, 0).and_then(|key| single.get(&key).cloned());
            async move { Json(value) }
        })
        .method_handler("state_queryStorageAt", move |params| {
            let keys = param::<Vec<String>>(&params, 0).unwrap_or_default();
            let changes: Vec<(String, Option<String>)> = keys
                .into_iter()
                .map(|key| {
                    let value = state.get(&key).cloned();
                    (key, value)
                })
                .collect();
            async move { Json(json!([{ "block": format!("{BLOCK_HASH:?}"), "changes": changes }])) }
        })
}

/// The storage key of `pallet::entry` at `keys` in `metadata`'s runtime,
/// built from the metadata's hashers and key types, for [`storage`].
///
/// # Panics
///
/// When the runtime has no such entry, or `keys` does not encode as its keys:
/// both are a broken test.
#[must_use]
pub fn storage_key<Keys>(metadata: &Metadata, pallet: &str, entry: &str, keys: Keys) -> Vec<u8>
where
    Keys: subxt::ext::frame_decode::storage::IntoEncodableValues,
{
    subxt::ext::frame_decode::storage::encode_storage_key(
        pallet,
        entry,
        keys,
        metadata,
        metadata.types(),
    )
    .unwrap_or_else(|error| panic!("{pallet}::{entry}: {error}"))
}

/// `bytes` as the `0x`-prefixed hex the RPC speaks.
#[must_use]
pub fn hex_of(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// `chain_getBlockHash`'s block number: `Some(None)` when it is absent or
/// null (the head), `Some(Some(n))` for a number or a `0x` hex string, and
/// `None` for anything else, which the node refuses.
fn block_number(params: &Option<Box<RawValue>>) -> Option<Option<u64>> {
    let Some(params) = params else {
        return Some(None);
    };
    let all: Vec<Value> = serde_json::from_str(params.get()).ok()?;
    match all.first() {
        None | Some(Value::Null) => Some(None),
        Some(Value::Number(number)) => number.as_u64().map(Some),
        Some(Value::String(hex)) => {
            let digits = hex.strip_prefix("0x")?;
            u64::from_str_radix(digits, 16).ok().map(Some)
        }
        Some(_) => None,
    }
}

/// The `index`th positional parameter of a request, if it parses as `T`.
#[must_use]
pub fn param<T: serde::de::DeserializeOwned>(
    params: &Option<Box<RawValue>>,
    index: usize,
) -> Option<T> {
    let all: Vec<Value> = serde_json::from_str(params.as_ref()?.get()).ok()?;
    serde_json::from_value(all.get(index)?.clone()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AssetHub, People};

    #[tokio::test]
    async fn a_client_reaches_the_finalized_block_at_the_fixtures_runtime() {
        for fixture in People::ALL {
            let (client, _rpc) =
                client::<subxt::PolkadotConfig>(fixture.bytes(), |builder| builder).await;
            let at = client.at_current_block().await.expect("the mock's block");
            assert_eq!(at.block_number(), BLOCK_NUMBER);
            assert_eq!(at.spec_version(), fixture.spec_version(), "{fixture:?}");
            assert!(at.metadata_ref().pallet_by_name("PeopleLite").is_some());
        }
        for fixture in AssetHub::ALL {
            let (client, _rpc) =
                client::<subxt::PolkadotConfig>(fixture.bytes(), |builder| builder).await;
            let at = client.at_current_block().await.expect("the mock's block");
            assert_eq!(at.spec_version(), fixture.spec_version(), "{fixture:?}");
            assert!(at.metadata_ref().pallet_by_name("DotnsGateway").is_some());
        }
    }

    #[tokio::test]
    async fn block_hash_reads_the_number_in_any_form_the_rpc_takes() {
        use subxt_rpcs::client::RpcParams;

        let (_client, rpc) =
            client::<subxt::PolkadotConfig>(People::NextPeoplePaseo3006000.bytes(), |b| b).await;
        let hash_of = |number: Option<Value>| {
            let rpc = rpc.clone();
            async move {
                let mut params = RpcParams::new();
                if let Some(number) = number {
                    params.push(number).unwrap();
                }
                rpc.request::<Option<H256>>("chain_getBlockHash", params)
                    .await
            }
        };

        assert_eq!(hash_of(None).await.unwrap(), Some(BLOCK_HASH));
        assert_eq!(hash_of(Some(Value::Null)).await.unwrap(), Some(BLOCK_HASH));
        assert_eq!(hash_of(Some(json!(0))).await.unwrap(), Some(GENESIS_HASH));
        assert_eq!(
            hash_of(Some(json!("0x0"))).await.unwrap(),
            Some(GENESIS_HASH)
        );
        assert_eq!(hash_of(Some(json!("0x1"))).await.unwrap(), Some(BLOCK_HASH));
        assert_eq!(hash_of(Some(json!(7))).await.unwrap(), None);
        assert!(hash_of(Some(json!("zero"))).await.is_err());
        assert!(hash_of(Some(json!(-1))).await.is_err());
    }

    #[tokio::test]
    async fn an_unreachable_chain_answers_no_read() {
        let (client, _rpc) =
            unreachable::<subxt::PolkadotConfig>(People::NextPeoplePaseo3006000.bytes()).await;
        assert!(client.at_current_block().await.is_err());
    }

    #[tokio::test]
    async fn storage_serves_single_and_batched_reads() {
        let fixture = People::NextPeoplePaseo3006000;
        let metadata = fixture.metadata();
        let present = storage_key(&metadata, "System", "Account", ([1_u8; 32],));
        let absent = storage_key(&metadata, "System", "Account", ([2_u8; 32],));
        let (_client, rpc) = client::<subxt::PolkadotConfig>(fixture.bytes(), |builder| {
            storage(builder, [(present.clone(), vec![7])])
        })
        .await;
        let rpc =
            subxt_rpcs::LegacyRpcMethods::<subxt::config::RpcConfigFor<subxt::PolkadotConfig>>::new(
                rpc,
            );

        let value = rpc
            .state_get_storage(&present, Some(BLOCK_HASH))
            .await
            .unwrap();
        assert_eq!(value.as_deref(), Some(&[7][..]));
        assert!(rpc
            .state_get_storage(&absent, Some(BLOCK_HASH))
            .await
            .unwrap()
            .is_none());

        let [set] = <[_; 1]>::try_from(
            rpc.state_query_storage_at([present.as_slice(), absent.as_slice()], Some(BLOCK_HASH))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(set.block, BLOCK_HASH);
        let values: Vec<Option<Vec<u8>>> = set
            .changes
            .into_iter()
            .map(|(_, value)| value.map(|value| value.0))
            .collect();
        assert_eq!(values, [Some(vec![7]), None]);
    }

    #[tokio::test]
    async fn a_test_handler_replaces_the_default() {
        let (_client, rpc) =
            client::<subxt::PolkadotConfig>(People::NextPeoplePaseo3006000.bytes(), |builder| {
                builder.method_handler("chain_getFinalizedHead", |_| async {
                    Json(format!("{:?}", H256([9; 32])))
                })
            })
            .await;
        let head: H256 = rpc
            .request(
                "chain_getFinalizedHead",
                subxt_rpcs::client::RpcParams::new(),
            )
            .await
            .expect("the test's handler answers");
        assert_eq!(head, H256([9; 32]));
    }
}
