// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use anyhow::Context as _;
use chain_client::WriterSigner;
use chain_types::contract::{
    all_checks, storage_key_takes, storage_value_reads_as, Contract, ContractError, Item,
    Requirement, ACCOUNT_TYPES, PEOPLE_SIGNING,
};
use chain_types::{PeopleConfig, PeopleExtrinsicParamsBuilder};
use subxt::dynamic::Value;
use subxt::tx::{DynamicPayload, TransactionStatus};
use subxt::utils::AccountId32;
use subxt::OnlineClient;

use crate::tickets::Dim;

/// What the pool relies on in the People runtime whatever DIMs it mints (see
/// [`chain_types::contract`]).
const POOL: Contract = Contract {
    chain: "People",
    requirements: &[
        PEOPLE_SIGNING,
        Requirement::One(Item::call("Utility", "force_batch", &["calls"])),
        Requirement::One(Item::call(
            "Proxy",
            "proxy",
            &["real", "force_proxy_type", "call"],
        )),
        Requirement::One(Item::storage("System", "Account", 1)),
        ACCOUNT_TYPES,
        BATCH_ENCODES,
        Requirement::One(Item::event("System", "ExtrinsicFailed")),
        Requirement::One(Item::event("Utility", "ItemCompleted")),
        Requirement::One(Item::event("Utility", "ItemFailed")),
        Requirement::One(Item::runtime_api("AccountNonceApi", "account_nonce")),
    ],
};

/// What minting ProofOfInk tickets relies on: the inviter's quota and the call
/// that registers a ticket.
const PROOF_OF_INK: Contract = Contract {
    chain: "People",
    requirements: &[
        Requirement::One(Item::storage("ProofOfInk", "AvailableInvites", 1)),
        Requirement::One(Item::call("ProofOfInk", "set_invite_ticket", &["ticket"])),
        PROOF_OF_INK_TYPES,
    ],
};

// The types the pool reads and encodes these items with. An item the runtime
// lacks passes here: the item itself reports it.

/// An account, as the checks below encode one.
const SAMPLE_ACCOUNT: AccountId32 = AccountId32([0; 32]);

/// The batch [`ticket_batch_tx`] builds encodes against the live calls: a
/// `Utility.force_batch`, alone or wrapped in `Proxy.proxy` for an account with
/// `force_proxy_type` `Some(Any)`. Checked empty: [`PROOF_OF_INK_TYPES`] checks
/// the calls it carries.
const BATCH_ENCODES: Requirement = Requirement::Check {
    name: "ticket batch encoding",
    check: |metadata| {
        let has = |pallet| metadata.pallet_by_name(pallet).is_some();
        let direct =
            has("Utility").then(|| encodes(metadata, &ticket_batch_tx(&[], Dim::ProofOfInk, None)));
        let proxied = (has("Utility") && has("Proxy")).then(|| {
            encodes(
                metadata,
                &ticket_batch_tx(&[], Dim::ProofOfInk, Some(&SAMPLE_ACCOUNT)),
            )
        });
        all_checks(direct.into_iter().chain(proxied))
    },
};

/// `ProofOfInk::AvailableInvites` is keyed by account and read as a `u32`, and
/// a batch of `set_invite_ticket` calls for an account encodes.
const PROOF_OF_INK_TYPES: Requirement = Requirement::Check {
    name: "ProofOfInk types",
    check: |metadata| {
        let has = |pallet| metadata.pallet_by_name(pallet).is_some();
        let ticket = (has("ProofOfInk") && has("Utility")).then(|| {
            encodes(
                metadata,
                &ticket_batch_tx(&[SAMPLE_ACCOUNT], Dim::ProofOfInk, None),
            )
        });
        all_checks(
            [
                storage_key_takes(metadata, "ProofOfInk", "AvailableInvites", &SAMPLE_ACCOUNT),
                storage_value_reads_as(metadata, "ProofOfInk", "AvailableInvites", &0_u32),
            ]
            .into_iter()
            .chain(ticket),
        )
    },
};

/// Why `payload` does not encode against `metadata`'s calls.
fn encodes(metadata: &subxt::Metadata, payload: &DynamicPayload<Vec<Value>>) -> Result<(), String> {
    subxt::ext::frame_decode::extrinsics::encode_call_data(
        payload.pallet_name(),
        payload.call_name(),
        payload.call_data(),
        metadata,
        metadata.types(),
    )
    .map(drop)
    .map_err(|error| {
        format!(
            "{}::{} does not encode as the code builds it: {error}",
            payload.pallet_name(),
            payload.call_name()
        )
    })
}

/// What the pool relies on in the People runtime when it mints `dims`.
#[must_use]
pub fn contracts(dims: &[Dim]) -> Vec<Contract> {
    std::iter::once(POOL)
        .chain(dims.iter().map(|dim| match dim {
            Dim::ProofOfInk => PROOF_OF_INK,
        }))
        .collect()
}

/// What `invite-tickets-api` relies on in the People runtime. It reads nothing
/// from the chain while it serves, but every ticket it hands out is a
/// ProofOfInk invite, which a runtime without ProofOfInk cannot redeem: on such
/// a chain the role refuses to boot rather than serve claims nobody can use.
pub const API: Contract = PROOF_OF_INK;

/// Why [`check_api`] did not pass a People runtime.
#[derive(Debug, thiserror::Error)]
pub enum ApiCheckError {
    /// The runtime could not be read, so whether it meets [`API`] is unknown.
    #[error("reading the People runtime")]
    Unreadable(#[source] subxt::error::OnlineClientAtBlockError),
    /// The runtime answered and lacks [`API`]: its tickets cannot be redeemed.
    #[error(transparent)]
    Contract(#[from] ContractError),
}

/// Refuse a People runtime, as `client` sees it now, that lacks [`API`], naming
/// every item that failed. A runtime that cannot be read is
/// [`ApiCheckError::Unreadable`], kept apart so a caller can tell "unknown"
/// from "refused".
pub async fn check_api(client: &OnlineClient<PeopleConfig>) -> Result<(), ApiCheckError> {
    let at = client
        .at_current_block()
        .await
        .map_err(ApiCheckError::Unreadable)?;
    chain_types::contract::check_all(at.metadata_ref(), &[API])?;
    Ok(())
}

/// Connected People Chain client (cheap to clone; shares one connection).
#[derive(Clone)]
pub struct PeopleChain {
    client: OnlineClient<PeopleConfig>,
}

impl PeopleChain {
    /// Connect to the People Chain RPC (auto-reconnecting), load its metadata,
    /// and refuse a runtime that lacks what minting `dims` relies on
    /// ([`contracts`]), naming every item that failed.
    pub async fn connect(url: &str, dims: &[Dim]) -> anyhow::Result<Self> {
        let client = chain_client::connect(url).await?;
        let at = client.at_current_block().await?;
        chain_types::contract::check_all(at.metadata_ref(), &contracts(dims))
            .with_context(|| format!("People at {url}"))?;
        Ok(Self { client })
    }

    /// Wrap an already-constructed client — the mock seam the offline tests
    /// use (same shape as username-indexer).
    pub fn from_online(client: OnlineClient<PeopleConfig>) -> Self {
        Self { client }
    }

    pub async fn health(&self) -> anyhow::Result<()> {
        self.client
            .at_current_block()
            .await
            .context("People Chain unreachable")?;
        Ok(())
    }

    /// The inviter's remaining `AvailableInvites` for `dim` (`0` when the key
    /// is absent — an unfunded inviter has no invites). This is the budget
    /// every minted ticket spends.
    pub async fn available_invites(&self, dim: Dim, inviter: &AccountId32) -> anyhow::Result<u32> {
        let at = self.client.at_current_block().await?;
        let available = match dim {
            Dim::ProofOfInk => {
                let address = subxt::dynamic::storage::<_, u32>("ProofOfInk", "AvailableInvites");
                at.storage()
                    .try_fetch(address, (*inviter,))
                    .await?
                    .map(|value| value.decode())
                    .transpose()?
            }
        };
        Ok(available.unwrap_or(0))
    }

    /// Free balance of `account` (`0` when the account does not exist). A
    /// second, independent budget from the invite quota: the quota authorises
    /// the ticket, the balance pays the fee.
    pub async fn free_balance(&self, account: &AccountId32) -> anyhow::Result<u128> {
        chain_client::free_balance(&self.client, account.0).await
    }

    /// Sign and submit one `Utility.force_batch` of `set_invite_ticket` calls
    /// and wait for finalization, returning the ordered per-item outcomes.
    ///
    /// `Utility.force_batch` keeps executing after an inner-call failure, so
    /// the extrinsic itself succeeds and per-item results arrive as ordered
    /// `Utility.ItemCompleted` / `Utility.ItemFailed` events.
    pub async fn submit_ticket_batch(
        &self,
        tickets: &[AccountId32],
        dim: Dim,
        signer: &WriterSigner,
        proxy_for: Option<&AccountId32>,
    ) -> anyhow::Result<FinalizedBatch> {
        // Nonce comes from the chain at sign time: this maintainer submits
        // one extrinsic at a time, so there is no in-flight lane to track.
        let params = PeopleExtrinsicParamsBuilder::new().build();
        let payload = ticket_batch_tx(tickets, dim, proxy_for);
        let signed = self
            .client
            .tx()
            .await?
            .create_signed(&payload, signer, params)
            .await?;
        let tx_hash = format!("{:?}", signed.hash());
        tracing::info!(batch = tickets.len(), dim = dim.as_str(), tx = %tx_hash, "submitting ticket batch");

        let mut progress = signed.submit_and_watch().await?;
        loop {
            match progress.next().await {
                Some(status) => match status? {
                    TransactionStatus::InFinalizedBlock(in_block) => {
                        let events = in_block.wait_for_success().await?;
                        let items = chain_client::batch_item_results(
                            events.iter().filter_map(|event| event.ok()),
                            |event| (event.pallet_name(), event.event_name()),
                        )
                        .into_iter()
                        .map(|item| item.is_ok())
                        .collect();
                        let block_hash = format!("{:?}", in_block.block_hash());
                        return Ok(FinalizedBatch { items, block_hash });
                    }
                    TransactionStatus::Error { message } => {
                        anyhow::bail!("tx error: {message}")
                    }
                    TransactionStatus::Invalid { message } => {
                        anyhow::bail!("tx invalid: {message}")
                    }
                    TransactionStatus::Dropped { message } => {
                        anyhow::bail!("tx dropped: {message}")
                    }
                    _ => {}
                },
                None => anyhow::bail!("tx status stream ended before finalization"),
            }
        }
    }
}

/// A finalized `force_batch`: ordered item outcomes plus its block hash.
#[derive(Debug)]
pub struct FinalizedBatch {
    /// Ordered `ItemCompleted` (`true`) / `ItemFailed` (`false`) events;
    /// index = inner-call index.
    pub items: Vec<bool>,
    /// Finalized block hash (`0x…`).
    pub block_hash: String,
}

/// The extrinsic that registers `tickets` for `dim`: a `Utility.force_batch`
/// of `set_invite_ticket` calls, wrapped in `Proxy.proxy` for `proxy_for`
/// when the inviter signs as its proxy. Encoded by name against the live
/// runtime.
fn ticket_batch_tx(
    tickets: &[AccountId32],
    dim: Dim,
    proxy_for: Option<&AccountId32>,
) -> DynamicPayload<Vec<Value>> {
    let calls = Value::unnamed_composite(
        tickets
            .iter()
            .map(|ticket| set_invite_ticket_call(dim, ticket))
            .collect::<Vec<_>>(),
    );
    match proxy_for {
        Some(real) => subxt::dynamic::tx(
            "Proxy",
            "proxy",
            vec![
                Value::unnamed_variant("Id", [Value::from_bytes(real.0)]),
                // force_proxy_type = Some(Any), as the pool has always signed.
                Value::unnamed_variant("Some", [Value::unnamed_variant("Any", [])]),
                Value::unnamed_variant("Utility", [Value::unnamed_variant("force_batch", [calls])]),
            ],
        ),
        None => subxt::dynamic::tx("Utility", "force_batch", vec![calls]),
    }
}

/// One `set_invite_ticket` call for `dim`, as a `RuntimeCall` variant.
fn set_invite_ticket_call(dim: Dim, ticket: &AccountId32) -> Value {
    match dim {
        Dim::ProofOfInk => Value::unnamed_variant(
            "ProofOfInk",
            [Value::unnamed_variant(
                "set_invite_ticket",
                [Value::from_bytes(ticket.0)],
            )],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_runtime_with_invites_meets_the_contract_for_every_dim() {
        for fixture in runtimes_with_invites() {
            chain_types::contract::check_all(&fixture.metadata(), &contracts(&[Dim::ProofOfInk]))
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
    }

    #[tokio::test]
    async fn the_api_boots_only_where_tickets_can_be_redeemed() {
        let mut refused = 0;
        for fixture in chain_fixtures::People::ALL {
            let (client, _) =
                chain_fixtures::mock::client::<PeopleConfig>(fixture.bytes(), |builder| builder)
                    .await;
            let has_invites = fixture.metadata().pallet_by_name("ProofOfInk").is_some();
            match check_api(&client).await {
                Ok(()) => assert!(has_invites, "{fixture:?} boots without ProofOfInk"),
                Err(ApiCheckError::Contract(error)) => {
                    assert!(!has_invites, "{fixture:?}: {error:#}");
                    assert!(format!("{error:#}").contains("ProofOfInk"), "{error:#}");
                    refused += 1;
                }
                Err(error) => panic!("{fixture:?}: {error:#}"),
            }
        }
        assert!(refused > 0, "no recorded runtime lacks ProofOfInk");
    }

    /// The recorded runtimes that have `ProofOfInk`.
    fn runtimes_with_invites() -> Vec<chain_fixtures::People> {
        chain_fixtures::People::ALL
            .into_iter()
            .filter(|fixture| fixture.metadata().pallet_by_name("ProofOfInk").is_some())
            .collect()
    }

    /// `call`'s first two bytes in `metadata`: its pallet's index and its own.
    fn call_index(metadata: &subxt::Metadata, pallet: &str, call: &str) -> [u8; 2] {
        let pallet = metadata.pallet_by_name(pallet).unwrap();
        [
            pallet.call_index(),
            pallet.call_variant_by_name(call).unwrap().index,
        ]
    }

    /// The index of `variant` in the enum type `ty`.
    fn variant_index(metadata: &subxt::Metadata, ty: u32, variant: &str) -> u8 {
        let scale_info::TypeDef::Variant(def) = &metadata.types().resolve(ty).unwrap().type_def
        else {
            panic!("type {ty} is not an enum");
        };
        def.variants
            .iter()
            .find(|v| v.name == variant)
            .unwrap_or_else(|| panic!("no {variant} in type {ty}"))
            .index
    }

    /// The type of `Proxy.proxy`'s argument at `field`.
    fn proxy_arg_ty(metadata: &subxt::Metadata, field: usize) -> u32 {
        metadata
            .pallet_by_name("Proxy")
            .unwrap()
            .call_variant_by_name("proxy")
            .unwrap()
            .fields[field]
            .ty
            .id
    }

    /// The `T` of the `Option<T>` type `ty`.
    fn option_inner(metadata: &subxt::Metadata, ty: u32) -> u32 {
        let scale_info::TypeDef::Variant(def) = &metadata.types().resolve(ty).unwrap().type_def
        else {
            panic!("type {ty} is not an Option");
        };
        def.variants
            .iter()
            .find(|v| v.name == "Some")
            .unwrap()
            .fields[0]
            .ty
            .id
    }

    fn encoded(payload: &DynamicPayload<Vec<Value>>, metadata: &subxt::Metadata) -> Vec<u8> {
        subxt::ext::frame_decode::extrinsics::encode_call_data(
            payload.pallet_name(),
            payload.call_name(),
            payload.call_data(),
            metadata,
            metadata.types(),
        )
        .unwrap()
    }

    #[test]
    fn a_ticket_batch_encodes_as_a_force_batch_of_set_invite_ticket_calls() {
        use subxt::ext::codec::{Compact, Encode as _};

        let tickets = [AccountId32([1; 32]), AccountId32([2; 32])];
        let inviter = AccountId32([9; 32]);
        for fixture in runtimes_with_invites() {
            let metadata = fixture.metadata();
            let mut batch = call_index(&metadata, "Utility", "force_batch").to_vec();
            Compact(tickets.len() as u32).encode_to(&mut batch);
            for ticket in &tickets {
                batch.extend(call_index(&metadata, "ProofOfInk", "set_invite_ticket"));
                batch.extend(ticket.0);
            }

            assert_eq!(
                encoded(&ticket_batch_tx(&tickets, Dim::ProofOfInk, None), &metadata),
                batch,
                "{fixture:?}"
            );

            let mut proxied = call_index(&metadata, "Proxy", "proxy").to_vec();
            proxied.push(variant_index(&metadata, proxy_arg_ty(&metadata, 0), "Id"));
            proxied.extend(inviter.0);
            let force_proxy_type = proxy_arg_ty(&metadata, 1);
            proxied.push(variant_index(&metadata, force_proxy_type, "Some"));
            proxied.push(variant_index(
                &metadata,
                option_inner(&metadata, force_proxy_type),
                "Any",
            ));
            proxied.extend(&batch);

            assert_eq!(
                encoded(
                    &ticket_batch_tx(&tickets, Dim::ProofOfInk, Some(&inviter)),
                    &metadata
                ),
                proxied,
                "{fixture:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_invite_quota_and_the_balance_are_read_by_account() {
        use chain_fixtures::mock::{self, storage_key};
        use subxt::ext::codec::Encode as _;

        let (funded, unknown) = (AccountId32([1; 32]), AccountId32([2; 32]));
        for fixture in runtimes_with_invites() {
            let metadata = fixture.metadata();
            // `AccountInfo { nonce, consumers, providers, sufficients,
            // data: AccountData { free, reserved, frozen, flags } }`.
            let info = (
                3_u32,
                0_u32,
                1_u32,
                0_u32,
                (5_000_u128, 0_u128, 0_u128, 1_u128 << 127),
            )
                .encode();
            let state = vec![
                (
                    storage_key(&metadata, "ProofOfInk", "AvailableInvites", (funded,)),
                    12_u32.encode(),
                ),
                (storage_key(&metadata, "System", "Account", (funded,)), info),
            ];
            let (client, _rpc) = mock::client::<PeopleConfig>(fixture.bytes(), |builder| {
                mock::storage(builder, state)
            })
            .await;
            let chain = PeopleChain::from_online(client);

            assert_eq!(
                chain
                    .available_invites(Dim::ProofOfInk, &funded)
                    .await
                    .unwrap(),
                12,
                "{fixture:?}"
            );
            assert_eq!(
                chain
                    .available_invites(Dim::ProofOfInk, &unknown)
                    .await
                    .unwrap(),
                0,
                "{fixture:?}"
            );
            assert_eq!(
                chain.free_balance(&funded).await.unwrap(),
                5_000,
                "{fixture:?}"
            );
            assert_eq!(
                chain.free_balance(&unknown).await.unwrap(),
                0,
                "{fixture:?}"
            );
        }
    }

    #[test]
    fn every_people_runtime_meets_the_pool_contract() {
        for fixture in chain_fixtures::People::ALL {
            chain_types::contract::check_all(&fixture.metadata(), &[POOL])
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
    }

    /// `fixture`'s runtime with `edit` applied to its metadata.
    fn reshaped(
        fixture: chain_fixtures::People,
        edit: impl FnOnce(&mut subxt::ext::frame_metadata::v16::RuntimeMetadataV16),
    ) -> subxt::Metadata {
        use subxt::ext::codec::{Decode as _, Encode as _};
        use subxt::ext::frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};

        let mut prefixed = RuntimeMetadataPrefixed::decode(&mut &fixture.bytes()[..]).unwrap();
        let RuntimeMetadata::V16(metadata) = &mut prefixed.1 else {
            panic!("{fixture:?}: fixtures are V16 metadata");
        };
        edit(metadata);
        subxt::Metadata::decode_from(&prefixed.encode()[..]).unwrap()
    }

    /// A runtime that keeps every item the pool uses, by name, but declares
    /// one with types the pool cannot read or encode is refused at connect, by
    /// the type check that covers that item and no other.
    #[test]
    fn a_runtime_with_items_of_other_types_is_refused_by_each_type_check() {
        use scale_info::{form::PortableForm, TypeDef, TypeDefPrimitive};
        use subxt::ext::frame_metadata::v16::{PalletMetadata, StorageEntryType};

        fn primitive(
            metadata: &subxt::ext::frame_metadata::v16::RuntimeMetadataV16,
            want: TypeDefPrimitive,
        ) -> u32 {
            metadata
                .types
                .types
                .iter()
                .find(|ty| ty.ty.type_def == TypeDef::Primitive(want.clone()))
                .expect("the registry has the primitive")
                .id
        }
        fn pallet<'a>(
            metadata: &'a mut subxt::ext::frame_metadata::v16::RuntimeMetadataV16,
            name: &str,
        ) -> &'a mut PalletMetadata<PortableForm> {
            metadata
                .pallets
                .iter_mut()
                .find(|pallet| pallet.name == name)
                .unwrap_or_else(|| panic!("no pallet {name}"))
        }
        fn set_value(
            metadata: &mut subxt::ext::frame_metadata::v16::RuntimeMetadataV16,
            pallet_name: &str,
            entry: &str,
            to: u32,
        ) {
            let entry = pallet(metadata, pallet_name)
                .storage
                .as_mut()
                .unwrap()
                .entries
                .iter_mut()
                .find(|item| item.name == entry)
                .unwrap();
            let StorageEntryType::Map { value, .. } = &mut entry.ty else {
                panic!("{pallet_name}::{} is a map", entry.name);
            };
            *value = to.into();
        }
        /// Repoints `call`'s first argument at `to`. The call enum belongs to
        /// its pallet alone, so nothing else changes.
        fn set_argument(
            metadata: &mut subxt::ext::frame_metadata::v16::RuntimeMetadataV16,
            pallet_name: &str,
            call: &str,
            to: u32,
        ) {
            let calls = pallet(metadata, pallet_name).calls.as_ref().unwrap().ty.id;
            let ty = metadata
                .types
                .types
                .iter_mut()
                .find(|ty| ty.id == calls)
                .unwrap();
            let TypeDef::Variant(variants) = &mut ty.ty.type_def else {
                panic!("{pallet_name}'s calls are an enum");
            };
            variants
                .variants
                .iter_mut()
                .find(|variant| variant.name == call)
                .unwrap()
                .fields[0]
                .ty = to.into();
        }

        type Edit = fn(&mut subxt::ext::frame_metadata::v16::RuntimeMetadataV16);
        let cases: [(&str, Edit, &[&str]); 4] = [
            (
                "System::Account without data.free",
                |metadata| {
                    let to = primitive(metadata, TypeDefPrimitive::U32);
                    set_value(metadata, "System", "Account", to);
                },
                &["System::Account types"],
            ),
            (
                "force_batch taking a u32",
                |metadata| {
                    let to = primitive(metadata, TypeDefPrimitive::U32);
                    set_argument(metadata, "Utility", "force_batch", to);
                },
                // The ticket check encodes its ticket inside a batch too.
                &["ticket batch encoding", "ProofOfInk types"],
            ),
            (
                "AvailableInvites holding a bool",
                |metadata| {
                    let to = primitive(metadata, TypeDefPrimitive::Bool);
                    set_value(metadata, "ProofOfInk", "AvailableInvites", to);
                },
                &["ProofOfInk types"],
            ),
            (
                "set_invite_ticket taking a u32",
                |metadata| {
                    let to = primitive(metadata, TypeDefPrimitive::U32);
                    set_argument(metadata, "ProofOfInk", "set_invite_ticket", to);
                },
                &["ProofOfInk types"],
            ),
        ];
        for fixture in runtimes_with_invites() {
            for (shape, edit, checks) in cases {
                let metadata = reshaped(fixture, edit);
                let error =
                    chain_types::contract::check_all(&metadata, &contracts(&[Dim::ProofOfInk]))
                        .unwrap_err();
                let failed: Vec<&str> = error
                    .failures
                    .iter()
                    .map(|line| line.split(": ").next().unwrap())
                    .collect();
                assert_eq!(failed, checks, "{fixture:?}, {shape}: {error}");
            }
        }
    }

    #[test]
    fn a_runtime_without_proof_of_ink_is_refused_naming_it() {
        for fixture in [
            chain_fixtures::People::PeoplePolkadot2007001,
            chain_fixtures::People::PeoplePolkadot2005003,
        ] {
            let error =
                chain_types::contract::check_all(&fixture.metadata(), &[PROOF_OF_INK]).unwrap_err();
            assert_eq!(
                error.failures,
                [
                    "ProofOfInk::AvailableInvites (storage): the runtime has no such pallet",
                    "ProofOfInk::set_invite_ticket (call): the runtime has no such pallet",
                ],
                "{fixture:?}"
            );
        }
    }
}
