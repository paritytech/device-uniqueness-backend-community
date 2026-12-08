// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeSet, HashMap};

use anyhow::Context as _;
use chain_client::storage;
use chain_types::PeopleConfig;
use subxt::dynamic::{At as _, Value};
use subxt::{config::RpcConfigFor, utils::AccountId32, OnlineClient};
use subxt_rpcs::{LegacyRpcMethods, RpcClient};

use crate::chain::attest::AttestShape;
use crate::chain::registry::Claim;
use chain_types::contract::Contract;

/// The People Chain client pinned to one block.
pub type PeopleAt = subxt::client::ClientAtBlock<
    PeopleConfig,
    subxt::client::OnlineClientAtBlockImpl<PeopleConfig>,
>;

/// How many `.NN` suffixes a base has, `00` included: the keys an
/// availability read asks for.
pub(crate) const DISCRIMINATORS: u8 = 100;

const PALLET: &str = "PeopleLite";

/// The pallet that keeps device names, reservations and consumer records.
const RESOURCES_PALLET: &str = "Resources";

/// `Resources::UsernameOwnerOf`: a registered name's owner.
const USERNAME_OWNER_OF: &str = "UsernameOwnerOf";

/// `Resources::UsernameReservationQueue`: the accounts queued for a bare name.
const USERNAME_RESERVATION_QUEUE: &str = "UsernameReservationQueue";

/// `Resources::MaxReservationQueueLength`: the most accounts a queue takes.
const MAX_RESERVATION_QUEUE_LENGTH: &str = "MaxReservationQueueLength";

/// The account whose `PeopleLite::AttestationAllowance` key `/readyz` asks
/// for. Any account works: the probe needs the read served, not a value.
const HEALTH_PROBE_ACCOUNT: [u8; 32] = [0; 32];

/// The key of a name in `UsernameOwnerOf` and `UsernameReservationQueue`: its
/// bytes, which encode as the runtime's bounded byte vector.
fn owner_key(username: impl AsRef<[u8]>) -> Vec<u8> {
    username.as_ref().to_vec()
}

/// A `Resources` entry keyed by name, for batched reads that only ask whether
/// a key is present and decode no value.
fn names_entry(entry: &str) -> subxt::storage::DynamicAddress<(Vec<u8>,), Value> {
    subxt::dynamic::storage(RESOURCES_PALLET, entry)
}

/// `Resources::MaxReservationQueueLength` at `at`.
fn queue_capacity(at: &PeopleAt) -> anyhow::Result<u32> {
    at.constants()
        .entry(subxt::dynamic::constant::<u32>(
            RESOURCES_PALLET,
            MAX_RESERVATION_QUEUE_LENGTH,
        ))
        .context("reading Resources::MaxReservationQueueLength")
}

/// Whether one chain would take a reservation of a bare personhood name: on
/// People's `Resources`, or on the dotNS contracts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReservationState {
    /// The bare name cannot be reserved: it is already registered as a
    /// personhood name, or, on dotNS, it holds a live name-whitelist grant.
    pub personhood_name_unavailable: bool,
    /// Accounts queued for the bare name.
    pub queue_len: u32,
    /// The most accounts the queue takes.
    pub queue_capacity: u32,
}

impl ReservationState {
    /// Whether the queue holds as many accounts as it takes.
    #[must_use]
    pub fn queue_full(&self) -> bool {
        self.queue_len >= self.queue_capacity
    }

    /// Whether a claim reserving the name would be rejected.
    #[must_use]
    pub fn rejects(&self) -> bool {
        self.personhood_name_unavailable || self.queue_full()
    }
}

/// Everything under one base username that decides whether a claim can land, checked at a
/// single block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaseState {
    /// Discriminators `00..=99` already owned under this base.
    pub taken: BTreeSet<u8>,
    /// The bare base is owned as a personhood username.
    pub full_name_owned: bool,
    /// Accounts queued for the bare base.
    pub queue_len: u32,
    pub queue_capacity: u32,
}

impl BaseState {
    pub fn reservation(&self) -> ReservationState {
        ReservationState {
            personhood_name_unavailable: self.full_name_owned,
            queue_len: self.queue_len,
            queue_capacity: self.queue_capacity,
        }
    }

    pub fn reservation_queue_full(&self) -> bool {
        self.reservation().queue_full()
    }

    pub fn rejects_reservations(&self) -> bool {
        self.reservation().rejects()
    }
}

fn decode_queue_len(bytes: &[u8]) -> anyhow::Result<u32> {
    use subxt::ext::codec::{Compact, Decode as _};

    let mut input = bytes;
    let Compact(len) = Compact::<u32>::decode(&mut input)
        .context("decoding Resources::UsernameReservationQueue length")?;
    Ok(len)
}

#[derive(Clone)]
pub struct PeopleChain {
    client: OnlineClient<PeopleConfig>,
    rpc: LegacyRpcMethods<RpcConfigFor<PeopleConfig>>,
    _driver: Option<chain_client::BackendDriver>,
}

impl PeopleChain {
    /// Connects, and refuses a runtime that lacks anything in `contracts`
    /// (see [`crate::chain::contract`]), naming every item that failed.
    pub async fn connect(url: &str, contracts: &[Contract]) -> anyhow::Result<Self> {
        let connection = chain_client::connect_with_rpc(url).await?;
        let self_ = Self {
            _driver: Some(connection.driver),
            ..Self::from_parts(connection.client, connection.rpc)
        };
        let at = self_.client.at_current_block().await?;
        chain_types::contract::check_all(at.metadata_ref(), contracts)
            .with_context(|| format!("People at {url}"))?;
        // Which shape is live is read again per pass, since the runtime can
        // upgrade while we run.
        if let Ok(shape) = AttestShape::try_from(at.metadata_ref()) {
            tracing::info!(
                ?shape,
                payload_version = %shape.payload_version(),
                "connected People runtime's attest shape"
            );
        }
        Ok(self_)
    }

    pub fn from_parts(client: OnlineClient<PeopleConfig>, rpc: RpcClient) -> Self {
        Self {
            client,
            rpc: LegacyRpcMethods::new(rpc),
            _driver: None,
        }
    }

    /// Proves the node serves `state_queryStorageAt`, which every batched read
    /// here relies on. The key is `PeopleLite::AttestationAllowance`, which
    /// exists before and after the username removal.
    pub async fn health(&self) -> anyhow::Result<()> {
        let at = self
            .client
            .at_current_block()
            .await
            .context("People Chain unreachable")?;
        let address = subxt::dynamic::storage::<_, u32>(PALLET, "AttestationAllowance");
        let key = at
            .storage()
            .entry(address)?
            .fetch_key((AccountId32(HEALTH_PROBE_ACCOUNT),))?;
        self.rpc
            .state_query_storage_at([key.as_slice()], Some(at.block_hash()))
            .await
            .context("People Chain does not serve state_queryStorageAt")?;
        Ok(())
    }

    pub fn online(&self) -> &OnlineClient<PeopleConfig> {
        &self.client
    }

    /// The node's best block: its number and its canonical hash at that
    /// number. Read over the legacy RPC, since the client works at finalized
    /// blocks only.
    pub async fn best_block(&self) -> anyhow::Result<(u64, subxt::utils::H256)> {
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

    pub async fn username_owner(&self, full_username: &str) -> anyhow::Result<Option<[u8; 32]>> {
        let at = self.client.at_current_block().await?;
        let address =
            subxt::dynamic::storage::<_, AccountId32>(RESOURCES_PALLET, USERNAME_OWNER_OF);
        let owner = at
            .storage()
            .try_fetch(address, (owner_key(full_username),))
            .await?;
        match owner {
            Some(value) => Ok(Some(value.decode()?.0)),
            None => Ok(None),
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
        info.decode()?
            .at("data")
            .and_then(|data| data.at("free"))
            .and_then(|free| free.as_u128())
            .context("System::Account has no data.free field")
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

    pub async fn taken_discriminators(&self, base: &str) -> anyhow::Result<BTreeSet<u8>> {
        Ok(self.base_state(base).await?.taken)
    }

    pub async fn taken_discriminators_at(
        &self,
        base: &str,
        at: &PeopleAt,
    ) -> anyhow::Result<BTreeSet<u8>> {
        Ok(self.base_state_at(base, at).await?.taken)
    }

    pub async fn base_state(&self, base: &str) -> anyhow::Result<BaseState> {
        let at = self.client.at_current_block().await?;
        self.base_state_at(base, &at).await
    }

    pub async fn base_state_at(&self, base: &str, at: &PeopleAt) -> anyhow::Result<BaseState> {
        let block_hash = at.block_hash();
        let owners = at.storage().entry(names_entry(USERNAME_OWNER_OF))?;
        let queue = at
            .storage()
            .entry(names_entry(USERNAME_RESERVATION_QUEUE))?;

        let mut keys = (0..DISCRIMINATORS)
            .map(|discriminator| {
                owners.fetch_key((owner_key(format!("{base}.{discriminator:02}")),))
            })
            .collect::<Result<Vec<_>, _>>()?;
        keys.push(owners.fetch_key((owner_key(base),))?);
        keys.push(queue.fetch_key((owner_key(base),))?);

        let values = storage::fetch_many(&self.rpc, &keys, block_hash)
            .await
            .context("reading username owners")?;
        let [discriminators @ .., full_name, reservation_queue] = values.as_slice() else {
            anyhow::bail!("batched base-state read returned too few values");
        };

        Ok(BaseState {
            taken: storage::present_of(discriminators.to_vec())
                .into_iter()
                .map(|i| i as u8)
                .collect(),
            full_name_owned: full_name.is_some(),
            queue_len: match reservation_queue {
                Some(bytes) => decode_queue_len(bytes)?,
                None => 0,
            },
            queue_capacity: queue_capacity(at)?,
        })
    }

    /// The reservation state of one bare personhood name.
    pub async fn reservation_state(&self, name: &str) -> anyhow::Result<ReservationState> {
        let at = self.client.at_current_block().await?;
        let block_hash = at.block_hash();
        let owners = at.storage().entry(names_entry(USERNAME_OWNER_OF))?;
        let queue = at
            .storage()
            .entry(names_entry(USERNAME_RESERVATION_QUEUE))?;
        let keys = [
            owners.fetch_key((owner_key(name),))?,
            queue.fetch_key((owner_key(name),))?,
        ];

        let values = storage::fetch_many(&self.rpc, &keys, block_hash)
            .await
            .context("reading username reservation state")?;
        let [full_name, reservation_queue] = values.as_slice() else {
            anyhow::bail!("batched reservation-state read returned too few values");
        };

        Ok(ReservationState {
            personhood_name_unavailable: full_name.is_some(),
            queue_len: match reservation_queue {
                Some(bytes) => decode_queue_len(bytes)?,
                None => 0,
            },
            queue_capacity: queue_capacity(&at)?,
        })
    }

    pub async fn username_owners(
        &self,
        names: &[&str],
    ) -> anyhow::Result<HashMap<String, [u8; 32]>> {
        if names.is_empty() {
            return Ok(HashMap::new());
        }
        let at = self.client.at_current_block().await?;
        self.username_owners_at(names, &at).await
    }

    /// The owners of those of `names` registered in
    /// `Resources::UsernameOwnerOf` at `at`, in one batched read.
    async fn username_owners_at(
        &self,
        names: &[&str],
        at: &PeopleAt,
    ) -> anyhow::Result<HashMap<String, [u8; 32]>> {
        let unique: BTreeSet<&str> = names.iter().copied().collect();
        let entry = at.storage().entry(names_entry(USERNAME_OWNER_OF))?;
        let keys = unique
            .iter()
            .map(|name| entry.fetch_key((owner_key(name),)))
            .collect::<Result<Vec<_>, _>>()?;

        let values = storage::fetch_many(&self.rpc, &keys, at.block_hash())
            .await
            .context("reading username owners")?;
        Ok(storage::owners_by_name(&unique, values)?)
    }

    /// Which of `claims` the People Chain shows as registered to their
    /// candidate, keyed by name, at the current block. The writer's "already
    /// landed" read.
    ///
    /// A runtime whose `attest` takes the username records it in
    /// `Resources::UsernameOwnerOf`, so the name is the key and its owner may
    /// be someone else. One without it records only the consumer, so a claim
    /// has landed once its candidate is in `Resources::Consumers`. The shape
    /// is read at the same block as the storage, so a read that straddles the
    /// runtime upgrade still asks the storage that block has.
    ///
    /// The account-keyed read only tests for presence, so it is right while
    /// the stepped migration is still translating `Consumers` records.
    pub async fn registered_owners(
        &self,
        claims: &[Claim<'_>],
    ) -> anyhow::Result<HashMap<String, [u8; 32]>> {
        if claims.is_empty() {
            return Ok(HashMap::new());
        }
        let at = self.client.at_current_block().await?;
        match AttestShape::try_from(at.metadata_ref())? {
            AttestShape::WithUsername => {
                let names: Vec<&str> = claims.iter().map(|(name, _)| *name).collect();
                self.username_owners_at(&names, &at).await
            }
            AttestShape::WithoutUsername => self.registered_consumers_at(claims, &at).await,
        }
    }

    /// Each of `claims` whose candidate has a `Resources::Consumers` record at
    /// `at`, as `name -> candidate`, in one batched read.
    async fn registered_consumers_at(
        &self,
        claims: &[Claim<'_>],
        at: &PeopleAt,
    ) -> anyhow::Result<HashMap<String, [u8; 32]>> {
        let address = subxt::dynamic::storage::<_, Value>(RESOURCES_PALLET, "Consumers");
        let entry = at.storage().entry(address)?;
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(claims.len());
        for (_, candidate) in claims {
            keys.push(entry.fetch_key((AccountId32(*candidate),))?);
        }

        let present = storage::fetch_present(&self.rpc, &keys, at.block_hash())
            .await
            .context("reading consumer records")?;
        Ok(owners_of_registered(claims, &present))
    }

    pub async fn next_nonce(&self, account: &AccountId32) -> anyhow::Result<u64> {
        self.rpc
            .system_account_next_index(account)
            .await
            .context("system_accountNextIndex on People Chain")
    }
}

/// Each claim whose candidate's key is in `present`, as `name -> candidate`.
#[must_use]
fn owners_of_registered(
    claims: &[Claim<'_>],
    present: &BTreeSet<usize>,
) -> HashMap<String, [u8; 32]> {
    claims
        .iter()
        .enumerate()
        .filter(|(index, _)| present.contains(index))
        .map(|(_, (name, candidate))| ((*name).to_owned(), *candidate))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use subxt::ext::codec::Encode as _;

    fn queue(entries: usize) -> Vec<u8> {
        (0..entries)
            .map(|i| ([i as u8; 32], 1_750_000_000u64 + i as u64))
            .collect::<Vec<_>>()
            .encode()
    }

    #[test]
    fn a_claim_whose_candidate_is_a_consumer_reads_as_owned_by_it() {
        let claims: [Claim<'_>; 3] = [
            ("alice.01", [1; 32]),
            ("bob.02", [2; 32]),
            ("carol.03", [3; 32]),
        ];
        let present = BTreeSet::from([0, 2]);

        let owners = owners_of_registered(&claims, &present);

        assert_eq!(
            owners,
            HashMap::from([
                ("alice.01".to_owned(), [1; 32]),
                ("carol.03".to_owned(), [3; 32])
            ]),
            "only the claims whose consumer record exists have landed, each to its own candidate"
        );
    }

    #[test]
    fn no_consumer_record_means_nothing_landed() {
        let claims: [Claim<'_>; 1] = [("alice.01", [1; 32])];

        assert!(
            owners_of_registered(&claims, &BTreeSet::new()).is_empty(),
            "an absent consumer record must leave the claim submittable"
        );
    }

    #[test]
    fn queue_length_is_read_without_decoding_the_entries() {
        for entries in [0usize, 1, 9, 10, 64] {
            assert_eq!(decode_queue_len(&queue(entries)).unwrap(), entries as u32);
        }
    }

    #[test]
    fn a_truncated_queue_value_is_an_error_not_a_zero() {
        assert!(decode_queue_len(&[]).is_err());
    }

    /// Reads against each recorded People runtime, over a mock chain holding
    /// values encoded as the runtime stores them.
    mod reads {
        use super::*;
        use chain_fixtures::mock::{self, storage_key};
        use chain_fixtures::People;

        const ALICE: [u8; 32] = [1; 32];
        const BOB: [u8; 32] = [2; 32];

        /// The runtimes that keep device names in `Resources`.
        const WITH_NAMES: [People; 3] = [
            People::NextPeoplePaseo3006000,
            People::PeoplePolkadot2007001,
            People::PeoplePolkadot2005003,
        ];

        async fn chain(fixture: People, state: Vec<(Vec<u8>, Vec<u8>)>) -> PeopleChain {
            let (client, rpc) = mock::client::<PeopleConfig>(fixture.bytes(), |builder| {
                mock::storage(builder, state)
            })
            .await;
            PeopleChain::from_parts(client, rpc)
        }

        fn owner(fixture: People, name: &str, account: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
            let key = storage_key(
                &fixture.metadata(),
                RESOURCES_PALLET,
                USERNAME_OWNER_OF,
                (name.as_bytes().to_vec(),),
            );
            (key, account.to_vec())
        }

        fn queued(fixture: People, name: &str, entries: usize) -> (Vec<u8>, Vec<u8>) {
            let key = storage_key(
                &fixture.metadata(),
                RESOURCES_PALLET,
                USERNAME_RESERVATION_QUEUE,
                (name.as_bytes().to_vec(),),
            );
            (key, queue(entries))
        }

        fn capacity(fixture: People) -> u32 {
            let metadata = fixture.metadata();
            let constant = metadata
                .pallet_by_name(RESOURCES_PALLET)
                .and_then(|pallet| pallet.constant_by_name(MAX_RESERVATION_QUEUE_LENGTH))
                .unwrap();
            subxt::ext::codec::Decode::decode(&mut constant.value()).unwrap()
        }

        #[tokio::test]
        async fn a_names_owner_is_read_from_username_owner_of() {
            for fixture in WITH_NAMES {
                let chain = chain(fixture, vec![owner(fixture, "alice.01", ALICE)]).await;

                assert_eq!(
                    chain.username_owner("alice.01").await.unwrap(),
                    Some(ALICE),
                    "{fixture:?}"
                );
                assert_eq!(chain.username_owner("bob.01").await.unwrap(), None);
                assert_eq!(
                    chain
                        .username_owners(&["alice.01", "bob.01"])
                        .await
                        .unwrap(),
                    HashMap::from([("alice.01".to_owned(), ALICE)]),
                    "{fixture:?}"
                );
            }
        }

        #[tokio::test]
        async fn a_base_state_reads_its_discriminators_full_name_and_queue() {
            for fixture in WITH_NAMES {
                let chain = chain(
                    fixture,
                    vec![
                        owner(fixture, "alice.00", ALICE),
                        owner(fixture, "alice.42", BOB),
                        owner(fixture, "alice", ALICE),
                        queued(fixture, "alice", 3),
                        owner(fixture, "bob.07", BOB),
                    ],
                )
                .await;

                assert_eq!(
                    chain.base_state("alice").await.unwrap(),
                    BaseState {
                        taken: BTreeSet::from([0, 42]),
                        full_name_owned: true,
                        queue_len: 3,
                        queue_capacity: capacity(fixture),
                    },
                    "{fixture:?}"
                );
                assert_eq!(
                    chain.reservation_state("alice").await.unwrap(),
                    ReservationState {
                        personhood_name_unavailable: true,
                        queue_len: 3,
                        queue_capacity: capacity(fixture),
                    },
                    "{fixture:?}"
                );
                assert_eq!(
                    chain.reservation_state("carol").await.unwrap(),
                    ReservationState {
                        personhood_name_unavailable: false,
                        queue_len: 0,
                        queue_capacity: capacity(fixture),
                    },
                    "{fixture:?}"
                );
            }
        }

        #[tokio::test]
        async fn a_landed_claim_is_read_where_the_runtime_records_it() {
            let claims: [Claim<'_>; 2] = [("alice.01", ALICE), ("bob.01", BOB)];
            for fixture in WITH_NAMES {
                let chain = chain(fixture, vec![owner(fixture, "alice.01", BOB)]).await;
                assert_eq!(
                    chain.registered_owners(&claims).await.unwrap(),
                    HashMap::from([("alice.01".to_owned(), BOB)]),
                    "{fixture:?}: the name's owner, whoever it is"
                );
            }

            let fixture = People::ConsumersOnly;
            let consumer = storage_key(
                &fixture.metadata(),
                RESOURCES_PALLET,
                "Consumers",
                (AccountId32(BOB),),
            );
            let chain = chain(fixture, vec![(consumer, vec![0])]).await;
            assert_eq!(
                chain.registered_owners(&claims).await.unwrap(),
                HashMap::from([("bob.01".to_owned(), BOB)]),
                "a candidate with a consumer record"
            );
        }

        #[tokio::test]
        async fn balance_and_allowance_are_read_by_account() {
            use subxt::ext::codec::Encode as _;

            for fixture in People::ALL {
                let metadata = fixture.metadata();
                // `AccountInfo { nonce, consumers, providers, sufficients,
                // data: AccountData { free, reserved, frozen, flags } }`.
                let info = (
                    5_u32,
                    0_u32,
                    1_u32,
                    0_u32,
                    (1_234_u128, 0_u128, 0_u128, 1_u128 << 127),
                )
                    .encode();
                let account = storage_key(&metadata, "System", "Account", (AccountId32(ALICE),));
                let allowance = storage_key(
                    &metadata,
                    PALLET,
                    "AttestationAllowance",
                    (AccountId32(ALICE),),
                );
                let chain =
                    chain(fixture, vec![(account, info), (allowance, 7_u32.encode())]).await;

                assert_eq!(
                    chain.free_balance(ALICE).await.unwrap(),
                    1_234,
                    "{fixture:?}"
                );
                assert_eq!(chain.free_balance(BOB).await.unwrap(), 0, "{fixture:?}");
                assert_eq!(
                    chain.attestation_allowance(ALICE).await.unwrap(),
                    7,
                    "{fixture:?}"
                );
                assert_eq!(
                    chain.attestation_allowance(BOB).await.unwrap(),
                    0,
                    "{fixture:?}"
                );
            }
        }
    }

    #[test]
    fn a_full_queue_rejects_reservations_and_a_free_one_does_not() {
        let state = |queue_len, full_name_owned| BaseState {
            taken: BTreeSet::new(),
            full_name_owned,
            queue_len,
            queue_capacity: 10,
        };

        assert!(!state(9, false).rejects_reservations());
        assert!(state(10, false).rejects_reservations());
        assert!(state(11, false).rejects_reservations());
        assert!(state(0, true).rejects_reservations());
    }

    #[test]
    fn the_reservation_half_of_a_base_state_matches_a_standalone_read() {
        for (queue_len, full_name_owned) in
            [(0, false), (9, false), (10, false), (11, false), (0, true)]
        {
            let base = BaseState {
                taken: BTreeSet::from([1, 2, 3]),
                full_name_owned,
                queue_len,
                queue_capacity: 10,
            };
            let standalone = ReservationState {
                personhood_name_unavailable: full_name_owned,
                queue_len,
                queue_capacity: 10,
            };

            assert_eq!(base.reservation(), standalone);
            assert_eq!(base.rejects_reservations(), standalone.rejects());
            assert_eq!(base.reservation_queue_full(), standalone.queue_full());
        }
    }
}
