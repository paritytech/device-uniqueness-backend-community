// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chain_types::contract::{
    all_generated, field_type, storage_key_takes, storage_value_type, variants_include, Contract,
    Item, Requirement,
};
use chain_types::PeopleConfig;
use subxt::ext::codec::Decode as _;
use subxt::ext::scale_decode::DecodeAsType;
use verifiable::ring::bandersnatch::BandersnatchVrfVerifiable;
use verifiable::ring::RingDomainSize;

/// What the root refresher relies on in the People runtime (see
/// [`chain_types::contract`]): a collection's ring size, its current ring, and
/// each ring's root and retained previous roots, read with the keys
/// [`refresh`] builds.
pub const CONTRACT: Contract = Contract {
    chain: "People",
    requirements: &[
        Requirement::One(Item::storage("Members", "Collections", 1)),
        COLLECTIONS_TYPES,
        Requirement::One(Item::storage("Members", "CurrentRingIndex", 1)),
        Requirement::One(Item::storage("Members", "Root", 2)),
        Requirement::One(Item::storage("Members", "OldRoots", 3)),
    ],
};

/// `Members::Collections` is keyed by a collection id, and its value has a
/// `ring_size` field that decodes as [`RingExponent`]: [`ring_size`] reads it
/// by name and skips the rest of the record.
const COLLECTIONS_TYPES: Requirement = Requirement::Check {
    name: "Members::Collections types",
    check: |metadata| {
        let key = storage_key_takes(metadata, "Members", "Collections", &[0_u8; 32]);
        let ring_size =
            storage_value_type(metadata, "Members", "Collections").map_or(Ok(()), |value| {
                let ring_size = field_type(metadata.types(), value, &["ring_size"])?;
                variants_include(metadata.types(), ring_size, RingExponent::NAMES)
                    .map_err(|error| format!("Members::Collections' ring_size: {error}"))
            });
        all_generated([key, ring_size])
    },
};

/// The People Chain client pinned to one block.
pub type PeopleAt = subxt::client::ClientAtBlock<
    PeopleConfig,
    subxt::client::OnlineClientAtBlockImpl<PeopleConfig>,
>;

/// A collection's ring size, as `Members::Collections` declares it. Decoded by
/// variant name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
pub enum RingExponent {
    /// 2^9 members.
    R2e9,
    /// 2^10 members.
    R2e10,
    /// 2^14 members.
    R2e14,
}

impl RingExponent {
    /// The variant names the runtime must declare, as [`RingExponent`] decodes
    /// them.
    const NAMES: &[&str] = &["R2e9", "R2e10", "R2e14"];

    /// The verifier's domain for a ring of this size.
    #[must_use]
    pub const fn domain(self) -> RingDomainSize {
        match self {
            Self::R2e9 => RingDomainSize::Domain11,
            Self::R2e10 => RingDomainSize::Domain12,
            Self::R2e14 => RingDomainSize::Domain16,
        }
    }
}

/// The one field of `Members::Collections`' value the refresher reads. The
/// others (the owner, the ring mode, the inclusion delay) are skipped by name.
#[derive(Debug, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
struct CollectionInfo {
    ring_size: RingExponent,
}

/// `collection`'s ring size at `at`, or `None` when the chain has no such
/// collection.
pub async fn ring_size(
    at: &PeopleAt,
    collection: [u8; 32],
) -> anyhow::Result<Option<RingExponent>> {
    let address = subxt::dynamic::storage::<([u8; 32],), CollectionInfo>("Members", "Collections");
    let Some(value) = at.storage().try_fetch(address, (collection,)).await? else {
        return Ok(None);
    };
    Ok(Some(value.decode()?.ring_size))
}

/// Canonical personhood collections accepted by proof-authorized issuance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonhoodCollection {
    PeopleLite,
    People,
}

impl PersonhoodCollection {
    pub const ALL: [Self; 2] = [Self::PeopleLite, Self::People];

    /// The canonical 32-byte on-chain collection id.
    pub const fn id(self) -> [u8; 32] {
        match self {
            Self::PeopleLite => *b"pop:polkadot.network/people-lite",
            Self::People => *b"pop:polkadot.network/people     ",
        }
    }

    /// Parse a hex-encoded collection id, accepting only the canonical pair.
    pub fn from_hex(raw: &str) -> Option<Self> {
        let id: [u8; 32] = hex::decode(raw.trim().trim_start_matches("0x"))
            .ok()?
            .try_into()
            .ok()?;
        Self::ALL
            .into_iter()
            .find(|collection| collection.id() == id)
    }
}

/// The ring commitment type proofs are validated against.
pub type Members = <BandersnatchVrfVerifiable as verifiable::GenerateVerifiable>::Members;

/// One root a proof may be verified against.
#[derive(Clone)]
pub struct AcceptedRoot {
    pub ring_index: u32,
    pub revision: u32,
    pub members: Members,
}

/// Accepted roots from one refresh.
#[derive(Clone)]
pub struct Snapshot {
    /// Ring domain from the collection's configured `RingExponent`.
    pub domain: RingDomainSize,
    /// Accepted roots, current revision before previous, ring-ascending.
    pub roots: Arc<Vec<AcceptedRoot>>,
}

/// Thread-safe latest snapshot, with the time it was observed.
///
/// An RPC outage deliberately preserves the last snapshot so issuance survives
/// a blip, but membership is revocable: a member removed from the ring would
/// keep verifying for as long as the outage lasted. Readers therefore ask for
/// a maximum age and fail closed past it.
pub struct RootCache {
    inner: RwLock<Option<(Snapshot, Instant)>>,
}

impl RootCache {
    pub fn empty() -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(None),
        })
    }

    /// Replace the snapshot, stamping it with the current time.
    pub fn set(&self, snapshot: Snapshot) {
        *self.inner.write().expect("root cache lock") = Some((snapshot, Instant::now()));
    }

    /// Clear the snapshot immediately, causing subsequent verification to fail
    /// closed (503).
    pub fn clear(&self) {
        *self.inner.write().expect("root cache lock") = None;
    }

    /// Return the latest snapshot if it was observed within `max_age`.
    ///
    /// `None` means either "never refreshed" or "too old to trust"; both are
    /// the same 503 to a caller, and neither may verify a proof.
    pub fn snapshot(&self, max_age: Duration) -> Option<Snapshot> {
        let guard = self.inner.read().expect("root cache lock");
        let (snapshot, observed_at) = guard.as_ref()?;
        (observed_at.elapsed() <= max_age).then(|| snapshot.clone())
    }
}

/// One independently refreshed cache for each accepted personhood collection.
#[derive(Clone)]
pub struct RootCaches {
    people_lite: Arc<RootCache>,
    people: Arc<RootCache>,
}

impl RootCaches {
    pub fn empty() -> Self {
        Self {
            people_lite: RootCache::empty(),
            people: RootCache::empty(),
        }
    }

    /// Select exactly the cache named by the request's allowlisted collection.
    pub fn get(&self, collection: PersonhoodCollection) -> Arc<RootCache> {
        match collection {
            PersonhoodCollection::PeopleLite => self.people_lite.clone(),
            PersonhoodCollection::People => self.people.clone(),
        }
    }
}

/// Chain-facing configuration for the refresher.
#[derive(Clone)]
pub struct RootsConfig {
    pub rpc_url: String,
    /// Collection whose rings are accepted, such as `people-lite`.
    pub collection: [u8; 32],
    /// Expected genesis hash; mismatches fail closed.
    pub genesis: [u8; 32],
    pub refresh: Duration,
}

/// Spawn the background refresher without blocking the listener.
pub fn spawn_refresher(cache: Arc<RootCache>, config: RootsConfig) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(config.refresh);
        let api = loop {
            interval.tick().await;
            match chain_client::connect(&config.rpc_url).await {
                Ok(api) => break api,
                Err(error) => tracing::warn!(
                    collection = %hex::encode(config.collection),
                    %error,
                    "proof root refresher: People chain connection failed; retrying"
                ),
            }
        };
        interval.reset_immediately();
        loop {
            let api = match api.at_current_block().await {
                Ok(api) => api,
                Err(error) => {
                    tracing::warn!(
                        collection = %hex::encode(config.collection),
                        %error,
                        "proof root refresher: reading the current block failed; retrying"
                    );
                    interval.tick().await;
                    continue;
                }
            };
            let genesis = api.genesis_hash();
            if genesis.is_some_and(|genesis| genesis.0 != config.genesis) {
                tracing::error!(
                    collection = %hex::encode(config.collection),
                    chain_genesis = %hex::encode(genesis.unwrap_or_default()),
                    configured = %hex::encode(config.genesis),
                    "proof root refresher: genesis mismatch — refusing to serve roots"
                );
                interval.tick().await;
                cache.clear();
                continue;
            }
            // Checked each time the refresher (re)connects, like the genesis, so
            // a runtime upgrade that drops an item stops serving roots until one
            // that has it again.
            if let Err(error) = CONTRACT.check(api.metadata_ref()) {
                tracing::error!(
                    collection = %hex::encode(config.collection),
                    %error,
                    "proof root refresher: the runtime lacks what the refresher reads — refusing to serve roots"
                );
                interval.tick().await;
                cache.clear();
                continue;
            }
            loop {
                interval.tick().await;
                match refresh(&api.online_client(), config.collection).await {
                    Ok(snapshot) => {
                        tracing::debug!(
                            collection = %hex::encode(config.collection),
                            roots = snapshot.roots.len(),
                            "proof roots refreshed"
                        );
                        cache.set(snapshot);
                    }
                    Err(error) => {
                        tracing::warn!(
                            collection = %hex::encode(config.collection),
                            %error,
                            "proof root refresh failed; retrying and re-verifying genesis"
                        );
                        break;
                    }
                }
            }
        }
    });
}

/// Read every ring's current and retained previous root.
async fn refresh(
    api: &subxt::OnlineClient<PeopleConfig>,
    collection: [u8; 32],
) -> anyhow::Result<Snapshot> {
    use anyhow::Context as _;

    let at = api.at_current_block().await?;

    let domain = ring_size(&at, collection)
        .await?
        .context("collection not found on chain")?
        .domain();

    let current_ring = at
        .storage()
        .try_fetch(
            subxt::dynamic::storage::<([u8; 32],), subxt::ext::scale_value::Value>(
                "Members",
                "CurrentRingIndex",
            ),
            (collection,),
        )
        .await?
        .map(|value| u32::decode(&mut value.bytes()))
        .transpose()?
        .unwrap_or(0);

    let mut roots = Vec::new();
    for ring_index in 0..=current_ring {
        let Some(value) = at
            .storage()
            .try_fetch(
                subxt::dynamic::storage::<([u8; 32], u32), subxt::ext::scale_value::Value>(
                    "Members", "Root",
                ),
                (collection, ring_index),
            )
            .await?
        else {
            continue;
        };
        let mut cursor = value.bytes();
        let members = Members::decode(&mut cursor).map_err(|e| {
            anyhow::anyhow!("ring {ring_index} root is not the pinned encoding: {e}")
        })?;
        let revision = u32::decode(&mut cursor)?;
        roots.push(AcceptedRoot {
            ring_index,
            revision,
            members,
        });

        // Accept the previous revision too (root rotation window), if kept.
        let Some(previous) = revision.checked_sub(1) else {
            continue;
        };
        let old = at
            .storage()
            .try_fetch(
                subxt::dynamic::storage::<([u8; 32], u32, [u8; 4]), subxt::ext::scale_value::Value>(
                    "Members", "OldRoots",
                ),
                (collection, ring_index, previous.to_be_bytes()),
            )
            .await?;
        if let Some(old) = old {
            let members = Members::decode(&mut old.bytes()).map_err(|e| {
                anyhow::anyhow!("ring {ring_index} old root {previous} does not decode: {e}")
            })?;
            roots.push(AcceptedRoot {
                ring_index,
                revision: previous,
                members,
            });
        }
    }

    Ok(Snapshot {
        domain,
        roots: Arc::new(roots),
    })
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    #[test]
    fn every_people_runtime_meets_the_contract() {
        for fixture in chain_fixtures::People::ALL {
            CONTRACT
                .check(&fixture.metadata())
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
        CONTRACT
            .check(&chain_types::metadata_arc())
            .unwrap_or_else(|error| panic!("vendored: {error}"));
    }

    /// The type check refuses a runtime whose `Members::Collections` the
    /// refresher would read with the wrong types: here, each recorded runtime
    /// held to the wrong types.
    #[test]
    fn a_collection_type_the_code_does_not_read_is_refused() {
        for fixture in chain_fixtures::People::ALL {
            let metadata = fixture.metadata();
            let types = metadata.types();
            let value = storage_value_type(&metadata, "Members", "Collections")
                .unwrap_or_else(|| panic!("{fixture:?}: no Members::Collections"));
            let ring_size = field_type(types, value, &["ring_size"])
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));

            assert!(
                field_type(types, value, &["ring_sizes"]).is_err(),
                "{fixture:?}"
            );
            assert!(
                variants_include(types, ring_size, &["R2e9", "R2e15"]).is_err(),
                "{fixture:?}: a variant the runtime lacks"
            );
            assert!(
                variants_include(types, value, RingExponent::NAMES).is_err(),
                "{fixture:?}: a record is not an enum"
            );
            assert!(
                storage_key_takes(&metadata, "Members", "Collections", &0_u32).is_err(),
                "{fixture:?}"
            );
        }
    }
}

#[cfg(test)]
mod ring_size_tests {
    use super::*;
    use chain_fixtures::mock::{self, storage_key};
    use chain_fixtures::People;
    use subxt::dynamic::Value;
    use subxt::ext::scale_encode::EncodeAsType as _;

    const COLLECTION: [u8; 32] = PersonhoodCollection::PeopleLite.id();

    /// A `CollectionInfo` with every field set, encoded as `fixture`'s runtime
    /// stores it.
    fn collection_info(fixture: People, ring_size: &str) -> Vec<u8> {
        let metadata = fixture.metadata();
        let ty = metadata
            .pallet_by_name("Members")
            .and_then(|pallet| pallet.storage())
            .and_then(|storage| storage.entry_by_name("Collections"))
            .unwrap()
            .value_ty();
        Value::named_composite([
            (
                "owner",
                Value::unnamed_variant("Local", [Value::from_bytes([7; 32])]),
            ),
            ("mode", Value::unnamed_variant("AppendOnly", [])),
            ("ring_size", Value::unnamed_variant(ring_size, [])),
            (
                "self_inclusion_delay",
                Value::unnamed_variant("Some", [Value::u128(10)]),
            ),
        ])
        .encode_as_type(ty, metadata.types())
        .unwrap_or_else(|error| panic!("{fixture:?}: {error}"))
    }

    #[tokio::test]
    async fn the_ring_size_is_read_by_field_name_on_every_runtime() {
        for fixture in People::ALL {
            for (name, expected) in [
                ("R2e9", RingExponent::R2e9),
                ("R2e10", RingExponent::R2e10),
                ("R2e14", RingExponent::R2e14),
            ] {
                let key = storage_key(&fixture.metadata(), "Members", "Collections", (COLLECTION,));
                let value = collection_info(fixture, name);
                let (client, _rpc) = mock::client::<PeopleConfig>(fixture.bytes(), |builder| {
                    mock::storage(builder, [(key, value)])
                })
                .await;
                let at = client.at_current_block().await.unwrap();

                assert_eq!(
                    ring_size(&at, COLLECTION).await.unwrap(),
                    Some(expected),
                    "{fixture:?}"
                );
                assert_eq!(
                    ring_size(&at, PersonhoodCollection::People.id())
                        .await
                        .unwrap(),
                    None,
                    "{fixture:?}: a collection the chain lacks"
                );
            }
        }
    }

    #[test]
    fn each_ring_size_has_its_domain() {
        assert_eq!(RingExponent::R2e9.domain(), RingDomainSize::Domain11);
        assert_eq!(RingExponent::R2e10.domain(), RingDomainSize::Domain12);
        assert_eq!(RingExponent::R2e14.domain(), RingDomainSize::Domain16);
    }
}
