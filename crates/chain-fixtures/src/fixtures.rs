// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! The fixtures: one per runtime shape, recorded or derived.

use subxt::metadata::ArcMetadata;
use subxt::Metadata;

use crate::derive::{consumers_only, derive, limits_in_storage};

/// A People runtime shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum People {
    /// `next-people-paseo` 3007000 (individuality v0.3.7). As 3006000, but
    /// `Game` no longer hands out invites, and with them the `GameAsInvited`
    /// transaction extension is gone.
    NextPeoplePaseo3007000,
    /// `next-people-paseo` 3006000. `attest` carries the device name;
    /// `PeopleLite` exposes its `SigningContext`; `ProofOfInk` and `Game` are
    /// there, and `Game` still hands out invites.
    NextPeoplePaseo3006000,
    /// `people-polkadot` 2007001, run by polkadot-test. `PeopleLite` exposes
    /// its `SigningContext`; there is no `ProofOfInk` or `Game`.
    PeoplePolkadot2007001,
    /// `people-polkadot` 2005003. `PeopleLite` has no `SigningContext`, so
    /// accounts sign plain.
    PeoplePolkadot2005003,
    /// [`Self::NextPeoplePaseo3006000`] with `attest`'s consumer registration
    /// reduced to `{ signature, account, identifier_key }`: a runtime that
    /// keeps consumers only, with no device name in `attest`.
    ConsumersOnly,
}

impl People {
    /// Every People fixture.
    pub const ALL: [Self; 5] = [
        Self::NextPeoplePaseo3007000,
        Self::NextPeoplePaseo3006000,
        Self::PeoplePolkadot2007001,
        Self::PeoplePolkadot2005003,
        Self::ConsumersOnly,
    ];

    /// The runtime's `spec_name`.
    #[must_use]
    pub const fn spec_name(self) -> &'static str {
        match self {
            Self::NextPeoplePaseo3007000 | Self::NextPeoplePaseo3006000 | Self::ConsumersOnly => {
                "next-people-paseo"
            }
            Self::PeoplePolkadot2007001 | Self::PeoplePolkadot2005003 => "people-polkadot",
        }
    }

    /// The runtime's `spec_version`.
    #[must_use]
    pub const fn spec_version(self) -> u32 {
        match self {
            Self::NextPeoplePaseo3007000 => 3_007_000,
            Self::NextPeoplePaseo3006000 | Self::ConsumersOnly => 3_006_000,
            Self::PeoplePolkadot2007001 => 2_007_001,
            Self::PeoplePolkadot2005003 => 2_005_003,
        }
    }

    /// The metadata, SCALE-encoded with its prefix, as `state_getMetadata`
    /// returns it.
    #[must_use]
    pub fn bytes(self) -> Vec<u8> {
        match self {
            Self::NextPeoplePaseo3007000 => NEXT_PEOPLE_PASEO_3007000.to_vec(),
            Self::NextPeoplePaseo3006000 => NEXT_PEOPLE_PASEO_3006000.to_vec(),
            Self::PeoplePolkadot2007001 => PEOPLE_POLKADOT_2007001.to_vec(),
            Self::PeoplePolkadot2005003 => PEOPLE_POLKADOT_2005003.to_vec(),
            Self::ConsumersOnly => derive(NEXT_PEOPLE_PASEO_3006000, consumers_only),
        }
    }

    /// The decoded metadata.
    #[must_use]
    pub fn metadata(self) -> ArcMetadata {
        std::sync::Arc::new(decode(&self.bytes()))
    }
}

/// An Asset Hub runtime shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetHub {
    /// `next-asset-hub-paseo` 3007000 (individuality v0.3.7). The gateway
    /// limits are in storage: `DotnsGateway::Limits`, a `Default` entry that
    /// falls back to the `DefaultLimits` constant, bounded by `MinLimits` and
    /// `MaxLimits`.
    NextAssetHubPaseo3007000,
    /// `next-asset-hub-paseo` 3006000. The gateway limits are constants;
    /// `DotnsGateway` exposes its `SigningContext`.
    NextAssetHubPaseo3006000,
    /// `statemint` 2007000, run by polkadot-test. The gateway limits are
    /// constants; `DotnsGateway` exposes its `SigningContext`.
    Statemint2007000,
    /// `statemint` 2005003. The gateway limits are constants; `DotnsGateway`
    /// has no `SigningContext`, so accounts sign plain.
    Statemint2005003,
    /// [`Self::NextAssetHubPaseo3006000`] with the gateway limits in storage:
    /// the three limit constants are replaced by `DotnsGateway::Limits`
    /// storage (unset) and a `MaxLimits` constant of 128 ms and 4 MiB of proof
    /// per contract call, 24 h of signature validity and 5 min of skew.
    /// Unlike [`Self::NextAssetHubPaseo3007000`], `Limits` is `Optional` and
    /// has no default to fall back to.
    LimitsInStorage,
}

impl AssetHub {
    /// Every Asset Hub fixture.
    pub const ALL: [Self; 5] = [
        Self::NextAssetHubPaseo3007000,
        Self::NextAssetHubPaseo3006000,
        Self::Statemint2007000,
        Self::Statemint2005003,
        Self::LimitsInStorage,
    ];

    /// The runtime's `spec_name`.
    #[must_use]
    pub const fn spec_name(self) -> &'static str {
        match self {
            Self::NextAssetHubPaseo3007000
            | Self::NextAssetHubPaseo3006000
            | Self::LimitsInStorage => "next-asset-hub-paseo",
            Self::Statemint2007000 | Self::Statemint2005003 => "statemint",
        }
    }

    /// The runtime's `spec_version`.
    #[must_use]
    pub const fn spec_version(self) -> u32 {
        match self {
            Self::NextAssetHubPaseo3007000 => 3_007_000,
            Self::NextAssetHubPaseo3006000 | Self::LimitsInStorage => 3_006_000,
            Self::Statemint2007000 => 2_007_000,
            Self::Statemint2005003 => 2_005_003,
        }
    }

    /// The metadata, SCALE-encoded with its prefix, as `state_getMetadata`
    /// returns it.
    #[must_use]
    pub fn bytes(self) -> Vec<u8> {
        match self {
            Self::NextAssetHubPaseo3007000 => NEXT_ASSET_HUB_PASEO_3007000.to_vec(),
            Self::NextAssetHubPaseo3006000 => NEXT_ASSET_HUB_PASEO_3006000.to_vec(),
            Self::Statemint2007000 => STATEMINT_2007000.to_vec(),
            Self::Statemint2005003 => STATEMINT_2005003.to_vec(),
            Self::LimitsInStorage => derive(NEXT_ASSET_HUB_PASEO_3006000, limits_in_storage),
        }
    }

    /// The decoded metadata.
    #[must_use]
    pub fn metadata(self) -> ArcMetadata {
        std::sync::Arc::new(decode(&self.bytes()))
    }
}

static NEXT_PEOPLE_PASEO_3007000: &[u8] =
    include_bytes!("../metadata/people-next-people-paseo-3007000.scale");
static NEXT_PEOPLE_PASEO_3006000: &[u8] =
    include_bytes!("../metadata/people-next-people-paseo-3006000.scale");
static PEOPLE_POLKADOT_2007001: &[u8] =
    include_bytes!("../metadata/people-people-polkadot-2007001.scale");
static PEOPLE_POLKADOT_2005003: &[u8] =
    include_bytes!("../metadata/people-people-polkadot-2005003.scale");
static NEXT_ASSET_HUB_PASEO_3007000: &[u8] =
    include_bytes!("../metadata/asset-hub-next-asset-hub-paseo-3007000.scale");
static NEXT_ASSET_HUB_PASEO_3006000: &[u8] =
    include_bytes!("../metadata/asset-hub-next-asset-hub-paseo-3006000.scale");
static STATEMINT_2007000: &[u8] = include_bytes!("../metadata/asset-hub-statemint-2007000.scale");
static STATEMINT_2005003: &[u8] = include_bytes!("../metadata/asset-hub-statemint-2005003.scale");

fn decode(bytes: &[u8]) -> Metadata {
    Metadata::decode_from(bytes).expect("fixture metadata decodes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RuntimeVersion;

    #[test]
    fn each_fixture_is_the_runtime_its_name_says() {
        for fixture in People::ALL {
            let version = RuntimeVersion::of(&fixture.metadata());
            assert_eq!(version.spec_name, fixture.spec_name(), "{fixture:?}");
            assert_eq!(version.spec_version, fixture.spec_version(), "{fixture:?}");
        }
        for fixture in AssetHub::ALL {
            let version = RuntimeVersion::of(&fixture.metadata());
            assert_eq!(version.spec_name, fixture.spec_name(), "{fixture:?}");
            assert_eq!(version.spec_version, fixture.spec_version(), "{fixture:?}");
        }
    }
}
