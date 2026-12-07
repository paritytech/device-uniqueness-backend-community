// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use anyhow::Context as _;
use chain_client::WriterSigner;
use chain_types::contract::{
    all_generated, generated_call, generated_storage, Contract, Item, Requirement, PEOPLE_SIGNING,
};
use chain_types::people;
use chain_types::people::runtime_types::next_people_paseo_runtime::{ProxyType, RuntimeCall};
use chain_types::people::runtime_types::{indiv_pallet_proof_of_ink, pallet_utility};
use chain_types::{PeopleConfig, PeopleExtrinsicParamsBuilder};
use subxt::tx::TransactionStatus;
use subxt::utils::{AccountId32, MultiAddress};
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
        Requirement::One(Item::event("System", "ExtrinsicFailed")),
        Requirement::One(Item::event("Utility", "ItemCompleted")),
        Requirement::One(Item::event("Utility", "ItemFailed")),
        Requirement::One(Item::runtime_api("AccountNonceApi", "account_nonce")),
        Requirement::Check {
            name: "generated API",
            check: |metadata| {
                let batch = || {
                    RuntimeCall::Utility(pallet_utility::pallet::Call::force_batch {
                        calls: vec![],
                    })
                };
                all_generated([
                    generated_call(metadata, &people::tx().utility().force_batch(vec![])),
                    generated_call(
                        metadata,
                        &people::tx().proxy().proxy(
                            MultiAddress::Id(AccountId32([0; 32])),
                            None,
                            batch(),
                        ),
                    ),
                    generated_storage(metadata, &people::storage().system().account()),
                ])
            },
        },
    ],
};

/// What minting ProofOfInk tickets relies on: the inviter's quota and the call
/// that registers a ticket. The call is encoded inside `force_batch`, so the
/// pool's generated-API check covers its types.
const PROOF_OF_INK: Contract = Contract {
    chain: "People",
    requirements: &[
        Requirement::One(Item::storage("ProofOfInk", "AvailableInvites", 1)),
        Requirement::One(Item::call("ProofOfInk", "set_invite_ticket", &["ticket"])),
        Requirement::Check {
            name: "generated API",
            check: |metadata| {
                generated_storage(
                    metadata,
                    &people::storage().proof_of_ink().available_invites(),
                )
            },
        },
    ],
};

/// What the pool relies on in the People runtime when it mints `dims`.
#[must_use]
pub fn contracts(dims: &[Dim]) -> Vec<Contract> {
    std::iter::once(POOL)
        .chain(dims.iter().map(|dim| match dim {
            Dim::ProofOfInk => PROOF_OF_INK,
        }))
        .collect()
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
                let address = people::storage().proof_of_ink().available_invites();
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
        let at = self.client.at_current_block().await?;
        let address = people::storage().system().account();
        let info = at.storage().try_fetch(address, (*account,)).await?;
        match info {
            Some(value) => Ok(value.decode()?.data.free),
            None => Ok(0),
        }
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
        let calls: Vec<RuntimeCall> = tickets
            .iter()
            .map(|ticket| set_invite_ticket_call(dim, *ticket))
            .collect();
        // Nonce comes from the chain at sign time: this maintainer submits
        // one extrinsic at a time, so there is no in-flight lane to track.
        let params = PeopleExtrinsicParamsBuilder::new().build();
        let mut tx_client = self.client.tx().await?;

        // The proxy wrap changes the payload's static type, so sign per branch.
        let signed = match proxy_for {
            Some(real) => {
                let inner =
                    RuntimeCall::Utility(pallet_utility::pallet::Call::force_batch { calls });
                let payload = people::tx().proxy().proxy(
                    MultiAddress::Id(*real),
                    // Legacy signed with force_proxy_type = Any.
                    Some(ProxyType::Any),
                    inner,
                );
                tx_client.create_signed(&payload, signer, params).await?
            }
            None => {
                let payload = people::tx().utility().force_batch(calls);
                tx_client.create_signed(&payload, signer, params).await?
            }
        };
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

/// One `ProofOfInk.set_invite_ticket` inner call.
fn set_invite_ticket_call(dim: Dim, ticket: AccountId32) -> RuntimeCall {
    match dim {
        Dim::ProofOfInk => {
            RuntimeCall::ProofOfInk(indiv_pallet_proof_of_ink::pallet::Call::set_invite_ticket {
                ticket,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_runtime_with_invites_meets_the_contract_for_every_dim() {
        chain_types::contract::check_all(
            &chain_fixtures::People::NextPeoplePaseo3006000.metadata(),
            &contracts(&[Dim::ProofOfInk]),
        )
        .unwrap();
    }

    /// The `polkadot` People runtime: the calls the pool encodes through the
    /// generated API take a `RuntimeCall` that differs there, so the pool is
    /// refused at connect rather than on its first refill.
    #[test]
    fn a_runtime_the_generated_api_was_not_built_from_is_refused() {
        let other = chain_fixtures::People::PeoplePolkadot2007001.metadata();
        let error = chain_types::contract::check_all(&other, &[POOL]).unwrap_err();
        let generated = error
            .failures
            .iter()
            .find(|line| line.starts_with("generated API: "))
            .expect("the generated-API check fails");
        assert!(
            generated.contains("Utility::force_batch (call)"),
            "{generated}"
        );
        assert!(generated.contains("Proxy::proxy (call)"), "{generated}");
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
