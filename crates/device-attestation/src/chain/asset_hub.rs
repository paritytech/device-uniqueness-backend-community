// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use anyhow::Context as _;
use chain_client::{storage, BackendDriver, Connection};
use chain_types::AssetHubConfig;
use subxt::config::RpcConfigFor;
use subxt::dynamic::{At as _, Value};
use subxt::ext::scale_decode::DecodeAsType;
use subxt::ext::scale_value::ValueDef;
use subxt::utils::{AccountId32, H256};
use subxt::OnlineClient;
use subxt_rpcs::{LegacyRpcMethods, RpcClient};
use tokio::sync::OnceCell;

use crate::chain::dotns::revive_address;
use crate::chain::dotns::AssetHubAt;
use crate::chain::dotns::Contracts;
use crate::chain::people::ReservationState;
use crate::chain::people::DISCRIMINATORS;
use crate::{check_pallet_call_args, Pallet};

const PALLET: &str = "DotnsGateway";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidityWindow {
    pub max_validity_secs: u64,
    pub max_future_skew_secs: u64,
}

/// A `Weight`, as `(ref_time, proof_size)`.
pub type Weight = (u64, u64);

/// What the gateway enforces on `reserve_name`, whichever shape the runtime
/// keeps it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayLimits {
    /// The signature freshness bounds `reserve_name` checks `signed_at` against.
    pub window: ValidityWindow,
    /// The contract-call weight each `reserve_name` is charged up front.
    ///
    /// On a runtime with `Limits` storage this is the `MaxLimits` bound, not
    /// the live `Limits` value: `reserve_name`'s `#[pallet::weight]` adds
    /// `T::MaxLimits::get().contract_call_weight`, and the live value only caps
    /// the contract call itself. So `set_limits` does not move the batch cap.
    pub contract_call_weight: Weight,
}

/// Why the gateway limits or the block weights could not be read.
#[derive(Debug, thiserror::Error)]
pub enum LimitsError {
    /// The runtime has no `DotnsGateway` pallet.
    #[error("the runtime has no {PALLET} pallet")]
    NoPallet,
    /// The pallet keeps its limits in a shape this backend does not know.
    #[error(
        "{PALLET} has neither {LIMITS} storage with {MAX_LIMITS} nor the \
         {MAX_VALIDITY_SECONDS}, {MAX_FUTURE_SKEW_SECONDS} and \
         {MAX_CONTRACT_CALL_WEIGHT} constants; this backend does not know \
         where this runtime keeps the gateway limits"
    )]
    UnknownShape,
    /// A value is missing from, or malformed in, what the runtime declares.
    #[error("{0}")]
    Shape(&'static str),
    /// A chain read or decode failed.
    #[error("{what}")]
    Read {
        /// What was being read.
        what: &'static str,
        /// The underlying failure.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

impl LimitsError {
    fn read<E: std::error::Error + Send + Sync + 'static>(
        what: &'static str,
    ) -> impl FnOnce(E) -> Self {
        move |source| Self::Read {
            what,
            source: Box::new(source),
        }
    }
}

const LIMITS: &str = "Limits";
const MAX_LIMITS: &str = "MaxLimits";
const MAX_CONTRACT_CALL_WEIGHT: &str = "MaxContractCallWeight";
const MAX_VALIDITY_SECONDS: &str = "MaxValiditySeconds";
const MAX_FUTURE_SKEW_SECONDS: &str = "MaxFutureSkewSeconds";

/// Where a runtime keeps the gateway limits.
///
/// Decided from the metadata alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitsSource {
    /// `DotnsGateway::Limits` storage, changed by `set_limits`, bounded by the
    /// `MaxLimits` constant
    Storage,
    /// The `MaxValiditySeconds`, `MaxFutureSkewSeconds` and
    /// `MaxContractCallWeight` constants.
    ///
    /// Read from the metadata the client fetched when it connected. Where the
    /// runtime backs them with `pallet-parameters`, a governance change shows
    /// only once the lane reconnects or the runtime upgrades;
    /// `docs/operations.md` tells operators to restart the writer after one.
    Constants,
}

impl LimitsSource {
    fn of(metadata: &subxt::Metadata) -> Result<Self, LimitsError> {
        let pallet = metadata
            .pallet_by_name(PALLET)
            .ok_or(LimitsError::NoPallet)?;
        let has_storage = pallet
            .storage()
            .and_then(|storage| storage.entry_by_name(LIMITS))
            .is_some();
        let has_constant = |name| pallet.constant_by_name(name).is_some();
        Self::choose(
            has_storage && has_constant(MAX_LIMITS),
            [
                MAX_VALIDITY_SECONDS,
                MAX_FUTURE_SKEW_SECONDS,
                MAX_CONTRACT_CALL_WEIGHT,
            ]
            .into_iter()
            .all(has_constant),
        )
    }

    fn choose(storage: bool, constants: bool) -> Result<Self, LimitsError> {
        match (storage, constants) {
            (true, _) => Ok(Self::Storage),
            (false, true) => Ok(Self::Constants),
            (false, false) => Err(LimitsError::UnknownShape),
        }
    }
}

/// `GatewayLimits` as the pallet declares it; read by field name.
#[derive(Debug, Clone, Copy, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
struct RawLimits {
    contract_call_weight: RawWeight,
    signature_validity_seconds: u64,
    future_skew_seconds: u64,
}

#[derive(Debug, Clone, Copy, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
struct RawWeight {
    ref_time: u64,
    proof_size: u64,
}

impl From<RawWeight> for Weight {
    fn from(weight: RawWeight) -> Self {
        (weight.ref_time, weight.proof_size)
    }
}

/// What one `reserve_name` costs on top of its contract-call budget: the
/// pallet's own benchmarked weight, plus the
/// `force_batch` item overhead. The next-asset-hub-paseo benchmark is under
/// 1 ms of compute and 3,713 bytes of proof; the margin keeps this an
/// overestimate across runtime upgrades.
pub const RESERVE_NAME_OVERHEAD: Weight = (5_000_000_000, 64 * 1024);

/// How many `reserve_name` calls fit in one extrinsic of at most
/// `max_extrinsic`, each charged `contract_call_weight` plus
/// [`RESERVE_NAME_OVERHEAD`]. Never below 1: a lone call that does not fit is
/// the chain's to reject, and the lane reports it.
#[must_use]
pub fn reserve_name_batch_cap(max_extrinsic: Weight, contract_call_weight: Weight) -> u16 {
    let per_call = (
        contract_call_weight
            .0
            .saturating_add(RESERVE_NAME_OVERHEAD.0),
        contract_call_weight
            .1
            .saturating_add(RESERVE_NAME_OVERHEAD.1),
    );
    let fit = |limit: u64, cost: u64| limit.checked_div(cost).unwrap_or(u64::MAX);
    let calls = fit(max_extrinsic.0, per_call.0).min(fit(max_extrinsic.1, per_call.1));
    u16::try_from(calls).unwrap_or(u16::MAX).max(1)
}

#[derive(Clone)]
pub struct AssetHub {
    client: OnlineClient<AssetHubConfig>,
    rpc: LegacyRpcMethods<RpcConfigFor<AssetHubConfig>>,
    /// The dotNS contracts, resolved on first use and kept for the process's
    /// life: a governance change to `DotnsGateway::DispatcherAddress` is
    /// picked up on restart.
    dotns: Arc<OnceCell<Contracts>>,
    /// Owns the connection: the websocket closes when the last clone of this
    /// client is dropped. `None` for a client built with [`Self::from_parts`].
    _driver: Option<BackendDriver>,
}

impl AssetHub {
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        let this = Self::from_connection(chain_client::connect_asset_hub_with_rpc(url).await?);
        this.check_reserve_name_shape()
            .await
            .with_context(|| format!("Asset Hub at {url}"))?;
        Ok(this)
    }

    /// Connects for reads only, without the `reserve_name` shape check
    /// [`Self::connect`] makes. For `device-attestation-api`, which reads
    /// `LiteLabelOwner` for availability and never submits.
    pub async fn connect_for_reads(url: &str) -> anyhow::Result<Self> {
        Ok(Self::from_connection(
            chain_client::connect_asset_hub_with_rpc(url).await?,
        ))
    }

    fn from_connection(connection: Connection<AssetHubConfig>) -> Self {
        Self {
            _driver: Some(connection.driver),
            ..Self::from_parts(connection.client, connection.rpc)
        }
    }

    /// Wraps an already-constructed online client and the RPC client it was
    /// built on. For offline replay tests.
    pub fn from_parts(client: OnlineClient<AssetHubConfig>, rpc: RpcClient) -> Self {
        Self {
            client,
            rpc: LegacyRpcMethods::new(rpc),
            dotns: Arc::new(OnceCell::new()),
            _driver: None,
        }
    }

    pub fn online(&self) -> &OnlineClient<AssetHubConfig> {
        &self.client
    }

    pub async fn health(&self) -> anyhow::Result<()> {
        self.client
            .at_current_block()
            .await
            .context("Asset Hub unreachable")?;
        Ok(())
    }

    async fn check_reserve_name_shape(&self) -> anyhow::Result<()> {
        check_pallet_call_args(
            &chain_types::asset_hub::metadata_arc(),
            &self.client.at_current_block().await?.metadata(),
            Pallet::DotnsGateway,
            PALLET,
            "reserve_name",
        )
    }

    pub async fn lite_label_owner(&self, lite_label: &str) -> anyhow::Result<Option<[u8; 32]>> {
        let at = self.client.at_current_block().await?;
        let address = subxt::dynamic::storage::<_, AccountId32>(PALLET, "LiteLabelOwner");
        let owner = at
            .storage()
            .try_fetch(address, (label_key(lite_label),))
            .await?;
        match owner {
            Some(value) => Ok(Some(value.decode()?.0)),
            None => Ok(None),
        }
    }

    /// The device name `DotnsGateway::AccountNames` records for `account`, if
    /// any: the lite label the gateway reserved for it.
    ///
    /// Intake reads it so a claim for an account that already has a device
    /// name on Asset Hub is answered with that name, not given a second one.
    /// The pallet only rejects a second label itself from the runtime that
    /// added `AccountAlreadyHasDeviceName`. The map is written by
    /// `reserve_name`, so it holds every device name the gateway issued.
    pub async fn device_name_of(&self, account: [u8; 32]) -> anyhow::Result<Option<String>> {
        let at = self.client.at_current_block().await?;
        let address = subxt::dynamic::storage::<_, AccountNameRecord>(PALLET, "AccountNames");
        let record = at
            .storage()
            .try_fetch(address, (AccountId32(account),))
            .await?;
        let Some(record) = record else {
            return Ok(None);
        };
        let record = record
            .decode()
            .context("decoding DotnsGateway::AccountNames")?;
        record
            .lite
            .map(|entry| {
                String::from_utf8(entry.label).context("DotnsGateway::AccountNames lite label")
            })
            .transpose()
    }

    /// The discriminators `00..=99` whose `base.NN` lite label is in
    /// `DotnsGateway::LiteLabelOwner`, in one batched read. Every lite label
    /// is there, since only the gateway issues them.
    pub async fn taken_discriminators(&self, base: &str) -> anyhow::Result<BTreeSet<u8>> {
        let at = self.client.at_current_block().await?;
        let entry = at
            .storage()
            .entry(subxt::dynamic::storage::<_, AccountId32>(
                PALLET,
                "LiteLabelOwner",
            ))?;
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(usize::from(DISCRIMINATORS));
        for discriminator in 0..DISCRIMINATORS {
            let label = format!("{base}.{discriminator:02}");
            keys.push(entry.fetch_key((label_key(&label),))?);
        }

        let present = storage::fetch_present(&self.rpc, &keys, at.block_hash())
            .await
            .context("reading dotNS lite label owners")?;
        Ok(discriminators_of(present))
    }

    /// The reservation state of the bare personhood name `name` on the dotNS
    /// contracts: whether it exists on `DotnsRegistrar` or holds a live grant
    /// on the name whitelist, and how full its `DotnsPopController`
    /// reservation queue is. A claim reserving a name any of them rejects
    /// reverts on chain, device name included.
    pub async fn personhood_reservation(&self, name: &str) -> anyhow::Result<ReservationState> {
        let at = self.client.at_current_block().await?;
        let contracts = self.dotns_contracts(&at).await?;
        contracts
            .reservation(&at, name)
            .await
            .with_context(|| format!("reading the dotNS reservation state of {name}"))
    }

    /// The dotNS contracts, resolved at `at` on first use.
    pub(crate) async fn dotns_contracts(&self, at: &AssetHubAt) -> anyhow::Result<Contracts> {
        let contracts = self
            .dotns
            .get_or_try_init(|| Contracts::resolve(at))
            .await
            .context("resolving the dotNS contracts from DotnsGateway::DispatcherAddress")?;
        Ok(*contracts)
    }

    /// Whether pallet-revive has `account` mapped, which a signed origin needs
    /// before it can call a contract.
    pub async fn is_revive_mapped(&self, account: &[u8; 32]) -> anyhow::Result<bool> {
        if account[20..] == [0xee; 12] {
            // Ethereum-derived accounts are mapped without a storage entry.
            return Ok(true);
        }
        let address = revive_address(account);
        let at = self.client.at_current_block().await?;
        let entry = subxt::dynamic::storage::<_, AccountId32>("Revive", "OriginalAccount");
        let original = at.storage().try_fetch(entry, (address,)).await?;
        Ok(original.is_some())
    }

    pub async fn lite_label_owners(
        &self,
        labels: &[&str],
    ) -> anyhow::Result<HashMap<String, [u8; 32]>> {
        if labels.is_empty() {
            return Ok(HashMap::new());
        }
        let unique: BTreeSet<&str> = labels.iter().copied().collect();

        let at = self.client.at_current_block().await?;
        let block_hash = at.block_hash();
        let entry = at
            .storage()
            .entry(subxt::dynamic::storage::<_, AccountId32>(
                PALLET,
                "LiteLabelOwner",
            ))?;
        let keys = unique
            .iter()
            .map(|label| entry.fetch_key((label_key(label),)))
            .collect::<Result<Vec<_>, _>>()?;

        let values = storage::fetch_many(&self.rpc, &keys, block_hash)
            .await
            .context("reading dotNS lite label owners")?;
        Ok(storage::owners_by_name(&unique, values)?)
    }

    pub async fn attestation_allowance(&self, account: [u8; 32]) -> anyhow::Result<u32> {
        let at = self.client.at_current_block().await?;
        let address = subxt::dynamic::storage::<_, u32>(PALLET, "AttestationAllowance");
        let allowance = at
            .storage()
            .try_fetch(address, (AccountId32(account),))
            .await?;
        match allowance {
            Some(value) => Ok(value.decode()?),
            None => Ok(0),
        }
    }

    pub async fn free_balance(&self, account: [u8; 32]) -> anyhow::Result<u128> {
        let at = self.client.at_current_block().await?;
        let address = subxt::dynamic::storage::<_, Value>("System", "Account");
        let info = at
            .storage()
            .try_fetch(address, (AccountId32(account),))
            .await?;
        let Some(info) = info else { return Ok(0) };
        let value = info.decode()?;
        let free = value
            .at("data")
            .and_then(|data| data.at("free"))
            .and_then(|free| free.as_u128())
            .context("System::Account has no data.free field")?;
        Ok(free)
    }

    /// The gateway limits in force at the current block. Read per pass rather
    /// than once at connect: governance can change them and
    /// a runtime upgrade can move them from constants to storage.
    pub async fn gateway_limits(&self) -> Result<GatewayLimits, LimitsError> {
        let at = self
            .client
            .at_current_block()
            .await
            .map_err(LimitsError::read("resolving the current Asset Hub block"))?;
        Self::gateway_limits_at(&at).await
    }

    /// The gateway limits in force at `at`, so one pass can read them and the
    /// block weights from the same runtime.
    pub(crate) async fn gateway_limits_at(at: &AssetHubAt) -> Result<GatewayLimits, LimitsError> {
        let source = LimitsSource::of(at.metadata_ref())?;
        let constants = at.constants();
        match source {
            LimitsSource::Storage => {
                let limits: RawLimits = at
                    .storage()
                    .entry(subxt::dynamic::storage::<(), RawLimits>(PALLET, LIMITS))
                    .map_err(LimitsError::read("reading DotnsGateway::Limits"))?
                    .fetch(())
                    .await
                    .map_err(LimitsError::read("reading DotnsGateway::Limits"))?
                    .decode()
                    .map_err(LimitsError::read("decoding DotnsGateway::Limits"))?;
                let max: RawLimits = constants
                    .entry(subxt::dynamic::constant::<RawLimits>(PALLET, MAX_LIMITS))
                    .map_err(LimitsError::read("reading DotnsGateway::MaxLimits"))?;
                Ok(GatewayLimits {
                    window: ValidityWindow {
                        max_validity_secs: limits.signature_validity_seconds,
                        max_future_skew_secs: limits.future_skew_seconds,
                    },
                    // What `reserve_name`'s weight charges; see the field doc.
                    contract_call_weight: max.contract_call_weight.into(),
                })
            }
            LimitsSource::Constants => {
                let constant = |name: &'static str, what: &'static str| {
                    constants
                        .entry(subxt::dynamic::constant::<u64>(PALLET, name))
                        .map_err(LimitsError::read(what))
                };
                let weight: RawWeight = constants
                    .entry(subxt::dynamic::constant::<RawWeight>(
                        PALLET,
                        MAX_CONTRACT_CALL_WEIGHT,
                    ))
                    .map_err(LimitsError::read(
                        "reading DotnsGateway::MaxContractCallWeight",
                    ))?;
                Ok(GatewayLimits {
                    window: ValidityWindow {
                        max_validity_secs: constant(
                            MAX_VALIDITY_SECONDS,
                            "reading DotnsGateway::MaxValiditySeconds",
                        )?,
                        max_future_skew_secs: constant(
                            MAX_FUTURE_SKEW_SECONDS,
                            "reading DotnsGateway::MaxFutureSkewSeconds",
                        )?,
                    },
                    contract_call_weight: weight.into(),
                })
            }
        }
    }

    /// The `(ref_time, proof_size)` weight one normal extrinsic may use:
    /// `System::BlockWeights.per_class.normal.max_extrinsic`.
    pub async fn max_extrinsic_weight(&self) -> Result<Weight, LimitsError> {
        let at = self
            .client
            .at_current_block()
            .await
            .map_err(LimitsError::read("resolving the current Asset Hub block"))?;
        Self::max_extrinsic_weight_at(&at)
    }

    /// [`Self::max_extrinsic_weight`] at `at`.
    pub(crate) fn max_extrinsic_weight_at(at: &AssetHubAt) -> Result<Weight, LimitsError> {
        let weights: Value = at
            .constants()
            .entry(subxt::dynamic::constant::<Value>("System", "BlockWeights"))
            .map_err(LimitsError::read("reading System::BlockWeights"))?;
        let max = weights
            .at("per_class")
            .and_then(|classes| classes.at("normal"))
            .and_then(|normal| normal.at("max_extrinsic"))
            .ok_or(LimitsError::Shape(
                "BlockWeights has no per_class.normal.max_extrinsic",
            ))?;
        let ValueDef::Variant(max) = &max.value else {
            return Err(LimitsError::Shape("max_extrinsic is not an Option"));
        };
        let weight = max.values.values().next().ok_or(LimitsError::Shape(
            "normal extrinsics have no max_extrinsic",
        ))?;
        let part = |name: &str, missing: &'static str| {
            weight
                .at(name)
                .and_then(Value::as_u128)
                .and_then(|part| u64::try_from(part).ok())
                .ok_or(LimitsError::Shape(missing))
        };
        Ok((
            part("ref_time", "max_extrinsic has no ref_time")?,
            part("proof_size", "max_extrinsic has no proof_size")?,
        ))
    }

    /// The finalized head, as `(number, hash)`.
    pub async fn finalized_head(&self) -> anyhow::Result<(u64, H256)> {
        let at = self.client.at_current_block().await?;
        Ok((at.block_number(), at.block_hash()))
    }

    /// The best head, as `(number, hash)`.
    pub async fn best_head(&self) -> anyhow::Result<(u64, H256)> {
        use subxt::config::Header as _;
        let header = self
            .rpc
            .chain_get_header(None)
            .await?
            .context("the node has no best block")?;
        let number = header.number();
        let hash = self
            .rpc
            .chain_get_block_hash(Some(number.into()))
            .await?
            .with_context(|| format!("no canonical block at best number {number}"))?;
        Ok((number, hash))
    }

    /// The finalized block's number and `account`'s nonce at that same block:
    /// how many of its transactions are final, whoever sent them. Read at one
    /// block, so the nonce never runs ahead of the number it is judged with.
    pub async fn finalized_evidence(&self, account: &AccountId32) -> anyhow::Result<(u64, u64)> {
        let at = self.client.at_current_block().await?;
        let number = at.block_number();
        let info = at
            .storage()
            .try_fetch(
                subxt::dynamic::storage::<_, Value>("System", "Account"),
                (*account,),
            )
            .await?;
        let Some(info) = info else {
            return Ok((number, 0));
        };
        let value = info.decode()?;
        let nonce = value
            .at("nonce")
            .and_then(Value::as_u128)
            .and_then(|nonce| u64::try_from(nonce).ok())
            .context("System::Account has no nonce field")?;
        Ok((number, nonce))
    }

    /// The number of block `hash`, read through the legacy methods. `None`
    /// when the node does not know the block.
    pub async fn block_number(&self, hash: H256) -> anyhow::Result<Option<u64>> {
        use subxt::config::Header as _;
        Ok(self
            .rpc
            .chain_get_header(Some(hash))
            .await?
            .map(|header| header.number()))
    }

    /// The hash of the canonical block at `number`, read through the legacy
    /// methods. `None` when the node knows no block there.
    pub async fn canonical_hash(&self, number: u64) -> anyhow::Result<Option<H256>> {
        Ok(self.rpc.chain_get_block_hash(Some(number.into())).await?)
    }

    /// The hashes of a block's extrinsics, in order, read through the legacy
    /// methods. `None` when the node no longer has the body.
    pub async fn extrinsic_hashes(&self, block: H256) -> anyhow::Result<Option<Vec<H256>>> {
        Ok(self.rpc.chain_get_block(Some(block)).await?.map(|details| {
            details
                .block
                .extrinsics
                .iter()
                .map(|ext| H256(sp_crypto_hashing::blake2_256(&ext.0)))
                .collect()
        }))
    }

    /// `System::Events` at `block`, raw, read through the legacy methods so an
    /// absent or pruned state is never mistaken for "no events".
    pub async fn raw_events(&self, block: H256) -> RawEvents {
        match self.rpc.state_get_storage(&events_key(), Some(block)).await {
            Ok(Some(bytes)) => RawEvents::Read(bytes),
            Ok(None) => RawEvents::Pruned,
            Err(e) => {
                let message = e.to_string();
                if is_pruned_state(&message) {
                    RawEvents::Pruned
                } else {
                    RawEvents::Transient(message)
                }
            }
        }
    }

    pub async fn next_nonce(&self, account: &AccountId32) -> anyhow::Result<u64> {
        self.rpc
            .system_account_next_index(account)
            .await
            .context("system_accountNextIndex on Asset Hub")
    }
}

/// What a read of `System::Events` at a past block returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawEvents {
    Read(Vec<u8>),
    /// The node no longer has the block's state. A block that holds an
    /// extrinsic always has events, so an empty answer means the same.
    Pruned,
    /// Anything else, which a later read may not repeat.
    Transient(String),
}

/// The storage key of `System::Events`.
fn events_key() -> Vec<u8> {
    let mut key = sp_crypto_hashing::twox_128(b"System").to_vec();
    key.extend_from_slice(&sp_crypto_hashing::twox_128(b"Events"));
    key
}

/// Whether a node's error for a state read says the state is gone. Substrate
/// answers a read at a pruned block with `UnknownBlock("State already discarded
/// for 0x…")`, wrapped by the RPC layer, so the phrase is searched for anywhere
/// in the message.
///
/// A bare `UnknownBlock` is not enough: a node that is behind, or another node
/// behind the same load balancer, answers that for a block it has not imported
/// yet, and a later read succeeds. Reading that as pruned would re-queue a
/// transaction the sweep just found in a finalized block.
fn is_pruned_state(message: &str) -> bool {
    message.contains("State already discarded")
}

/// The discriminators at the positions of `present`, which index keys built
/// for `00..DISCRIMINATORS` in order.
#[must_use]
fn discriminators_of(present: BTreeSet<usize>) -> BTreeSet<u8> {
    present
        .into_iter()
        .filter_map(|index| u8::try_from(index).ok())
        .collect()
}

/// `DotnsGateway::AccountNames`'s value, naming only the field intake reads.
#[derive(Debug, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
struct AccountNameRecord {
    /// The account's device name, `<base>.<digits>`.
    lite: Option<LiteEntry>,
}

/// One label in [`AccountNameRecord`], naming only its bytes.
#[derive(Debug, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
struct LiteEntry {
    label: Vec<u8>,
}

fn label_key(lite_label: &str) -> Value {
    Value::from_bytes(lite_label.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record `reserve_name` writes for an account with one device name.
    fn account_names_value(label: &str) -> Value {
        let lite = Value::named_composite([
            ("label", Value::from_bytes(label.as_bytes())),
            ("chat", Value::unnamed_variant("None", [])),
        ]);
        Value::named_composite([
            ("lite", Value::unnamed_variant("Some", [lite])),
            ("full", Value::unnamed_variant("None", [])),
        ])
    }

    #[test]
    fn the_device_name_reads_out_of_account_names_on_the_vendored_runtime() {
        use subxt::ext::scale_encode::EncodeAsType as _;

        let metadata = chain_types::asset_hub::metadata_arc();
        let ty = metadata
            .pallet_by_name(PALLET)
            .and_then(|pallet| pallet.storage())
            .and_then(|storage| storage.entry_by_name("AccountNames"))
            .unwrap_or_else(|| panic!("no {PALLET}::AccountNames"))
            .value_ty();
        let bytes = account_names_value("alicex.07")
            .encode_as_type(ty, metadata.types())
            .expect("encodes as the AccountNames value");
        let record = AccountNameRecord::decode_as_type(&mut &bytes[..], ty, metadata.types())
            .expect("decodes as AccountNameRecord");
        assert_eq!(
            record.lite.map(|entry| entry.label),
            Some(b"alicex.07".to_vec())
        );
    }

    /// `System::BlockWeights.per_class.normal.max_extrinsic` on next-asset-hub-paseo
    /// 3004000 and 3006000.
    const MAX_EXTRINSIC: Weight = (1_599_875_000_000, 8_388_608);

    #[test]
    fn only_discarded_state_reads_as_pruned() {
        assert!(is_pruned_state(
            "RPC error: UnknownBlock: State already discarded for 0x1234"
        ));
        // A node that has not imported the block yet: transient, not pruned.
        assert!(!is_pruned_state(
            "RPC error: UnknownBlock: Header was not found in the database: 0x1234"
        ));
        assert!(!is_pruned_state("connection reset"));
    }

    #[test]
    fn three_reservations_fit_before_the_gateway_limits_moved_and_one_after() {
        // `MaxContractCallWeight`, on a runtime with the limits as constants.
        assert_eq!(
            reserve_name_batch_cap(MAX_EXTRINSIC, (100_000_000_000, 2 * 1024 * 1024)),
            3
        );
        // `MaxLimits.contract_call_weight`, on a runtime with the limits in storage.
        assert_eq!(
            reserve_name_batch_cap(MAX_EXTRINSIC, (128_000_000_000, 4 * 1024 * 1024)),
            1
        );
    }

    #[test]
    fn a_call_too_heavy_for_any_extrinsic_still_caps_at_one() {
        assert_eq!(
            reserve_name_batch_cap(MAX_EXTRINSIC, (u64::MAX, u64::MAX)),
            1,
            "the chain rejects it, and the lane reports that"
        );
        assert_eq!(reserve_name_batch_cap((0, 0), (0, 0)), 1);
    }

    #[test]
    fn the_limits_source_follows_what_the_metadata_declares() {
        assert_eq!(
            LimitsSource::choose(true, false).unwrap(),
            LimitsSource::Storage
        );
        assert_eq!(
            LimitsSource::choose(true, true).unwrap(),
            LimitsSource::Storage,
            "a runtime carrying both is read from storage, which governance changes"
        );
        assert_eq!(
            LimitsSource::choose(false, true).unwrap(),
            LimitsSource::Constants
        );
        let neither = LimitsSource::choose(false, false).unwrap_err().to_string();
        assert!(neither.contains("does not know"), "{neither}");
    }

    #[test]
    fn the_vendored_runtime_declares_its_limits_in_a_known_place() {
        let metadata = chain_types::asset_hub::metadata_arc();
        let pallet = metadata.pallet_by_name(PALLET).unwrap();
        let (weight, expected) = match LimitsSource::of(&metadata).unwrap() {
            LimitsSource::Constants => {
                let constant = pallet.constant_by_name(MAX_CONTRACT_CALL_WEIGHT).unwrap();
                let weight = RawWeight::decode_as_type(
                    &mut constant.value(),
                    constant.ty(),
                    metadata.types(),
                )
                .expect("MaxContractCallWeight decodes as a Weight");
                (weight, (100_000_000_000, 2 * 1024 * 1024))
            }
            LimitsSource::Storage => {
                let constant = pallet.constant_by_name(MAX_LIMITS).unwrap();
                let weight = RawLimits::decode_as_type(
                    &mut constant.value(),
                    constant.ty(),
                    metadata.types(),
                )
                .expect("MaxLimits decodes as GatewayLimits")
                .contract_call_weight;
                (weight, (128_000_000_000, 4 * 1024 * 1024))
            }
        };
        assert_eq!(Weight::from(weight), expected);
    }

    /// `GatewayLimits` as a runtime with the limits in storage declares it, with
    /// `Weight`'s compact fields, built by hand because no fixture runs that
    /// runtime yet.
    mod limits_253 {
        use scale_info::build::Fields;
        use scale_info::{meta_type, Path, PortableRegistry, Registry, Type, TypeInfo};
        use subxt::ext::codec::Compact;

        pub struct Weight;
        impl TypeInfo for Weight {
            type Identity = Self;
            fn type_info() -> Type {
                Type::builder()
                    .path(Path::new("Weight", "sp_weights::weight_v2"))
                    .composite(
                        Fields::named()
                            .field(|f| f.ty::<Compact<u64>>().name("ref_time"))
                            .field(|f| f.ty::<Compact<u64>>().name("proof_size")),
                    )
            }
        }

        pub struct GatewayLimits;
        impl TypeInfo for GatewayLimits {
            type Identity = Self;
            fn type_info() -> Type {
                Type::builder()
                    .path(Path::new(
                        "GatewayLimits",
                        "indiv_pallet_dotns_gateway::types",
                    ))
                    .composite(
                        Fields::named()
                            .field(|f| f.ty::<Weight>().name("contract_call_weight"))
                            .field(|f| f.ty::<u64>().name("signature_validity_seconds"))
                            .field(|f| f.ty::<u64>().name("future_skew_seconds")),
                    )
            }
        }

        pub fn registry() -> (u32, PortableRegistry) {
            let mut registry = Registry::new();
            let id = registry.register_type(&meta_type::<GatewayLimits>()).id;
            (id, registry.into())
        }
    }

    #[test]
    fn the_limits_storage_value_decodes_by_field_name() {
        use subxt::ext::codec::{Compact, Encode as _};

        let (id, types) = limits_253::registry();
        // `DotnsMaxLimits` in next-asset-hub-paseo.
        let bytes = (
            Compact(128_000_000_000u64),
            Compact(4_194_304u64),
            86_400u64,
            300u64,
        )
            .encode();
        let limits =
            RawLimits::decode_as_type(&mut &bytes[..], id, &types).expect("GatewayLimits decodes");
        assert_eq!(
            Weight::from(limits.contract_call_weight),
            (128_000_000_000, 4_194_304)
        );
        assert_eq!(limits.signature_validity_seconds, 86_400);
        assert_eq!(limits.future_skew_seconds, 300);
    }

    #[test]
    fn present_keys_map_back_to_their_discriminators() {
        assert_eq!(
            discriminators_of(BTreeSet::from([0, 7, 99])),
            BTreeSet::from([0, 7, 99]),
            "key i was built for base.{{i:02}}"
        );
    }
}
