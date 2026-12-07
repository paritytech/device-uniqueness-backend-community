// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! Recorded People and Asset Hub runtime metadata for offline tests, one per
//! runtime shape the services branch on, and an offline client over a mock RPC
//! ([`mock`]).
//!
//! A test that depends on a runtime's shape names the fixture with that shape,
//! or runs once per fixture over [`People::ALL`] / [`AssetHub::ALL`], instead
//! of reading the metadata a build is generated from. Each fixture is named by
//! its `spec_name` and `spec_version`, and a test checks the blob says the same.
//!
//! The blobs in `metadata/` are recorded from live chains and trimmed to the
//! pallets and runtime APIs the services use, with:
//!
//! ```text
//! subxt metadata --url <rpc> -f bytes -o <file> \
//!   --pallets System,Balances,Utility,Proxy,People,PeopleLite,Resources,Members[,ProofOfInk,Game] \
//!   --runtime-apis Core,Metadata,AccountNonceApi,TaggedTransactionQueue
//! subxt metadata --url <rpc> -f bytes -o <file> \
//!   --pallets System,Balances,Utility,Proxy,DotnsGateway,Revive \
//!   --runtime-apis Core,Metadata,AccountNonceApi,TaggedTransactionQueue,ReviveApi
//! ```
//!
//! Two shapes no chain runs yet are derived from a recorded blob in code, so
//! what differs is written down beside them: [`People::ConsumersOnly`] and
//! [`AssetHub::LimitsInStorage`]. Add a fixture only when a test needs a shape
//! the others lack.

pub mod mock;

use subxt::ext::codec::{Compact, Decode as _, Encode as _};
use subxt::ext::frame_metadata::v16::{
    ItemDeprecationInfo, PalletConstantMetadata, RuntimeMetadataV16, StorageEntryMetadata,
    StorageEntryModifier, StorageEntryType,
};
use subxt::ext::frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
use subxt::metadata::ArcMetadata;
use subxt::Metadata;

use scale_info::form::PortableForm;
use scale_info::{Field, Path, PortableType, Type, TypeDef, TypeDefComposite, TypeDefPrimitive};

/// A People runtime shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum People {
    /// `next-people-paseo` 3006000, run by paseo-next-v2 and previewnet.
    /// `attest` carries the device name; `PeopleLite` exposes its
    /// `SigningContext`; `ProofOfInk` and `Game` are there.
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
    pub const ALL: [Self; 4] = [
        Self::NextPeoplePaseo3006000,
        Self::PeoplePolkadot2007001,
        Self::PeoplePolkadot2005003,
        Self::ConsumersOnly,
    ];

    /// The runtime's `spec_name`.
    #[must_use]
    pub const fn spec_name(self) -> &'static str {
        match self {
            Self::NextPeoplePaseo3006000 | Self::ConsumersOnly => "next-people-paseo",
            Self::PeoplePolkadot2007001 | Self::PeoplePolkadot2005003 => "people-polkadot",
        }
    }

    /// The runtime's `spec_version`.
    #[must_use]
    pub const fn spec_version(self) -> u32 {
        match self {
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
    /// `next-asset-hub-paseo` 3006000, run by paseo-next-v2 and previewnet.
    /// The gateway limits are constants; `DotnsGateway` exposes its
    /// `SigningContext`.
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
    LimitsInStorage,
}

impl AssetHub {
    /// Every Asset Hub fixture.
    pub const ALL: [Self; 4] = [
        Self::NextAssetHubPaseo3006000,
        Self::Statemint2007000,
        Self::Statemint2005003,
        Self::LimitsInStorage,
    ];

    /// The runtime's `spec_name`.
    #[must_use]
    pub const fn spec_name(self) -> &'static str {
        match self {
            Self::NextAssetHubPaseo3006000 | Self::LimitsInStorage => "next-asset-hub-paseo",
            Self::Statemint2007000 | Self::Statemint2005003 => "statemint",
        }
    }

    /// The runtime's `spec_version`.
    #[must_use]
    pub const fn spec_version(self) -> u32 {
        match self {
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

/// The runtime's `spec_name`, `spec_version` and `transaction_version`, from
/// its `System::Version` constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeVersion {
    /// `spec_name`.
    pub spec_name: String,
    /// `spec_version`.
    pub spec_version: u32,
    /// `transaction_version`.
    pub transaction_version: u32,
}

impl RuntimeVersion {
    /// Read from `metadata`'s `System::Version` constant.
    ///
    /// # Panics
    ///
    /// When the metadata has no `System::Version`, or it is not a
    /// `RuntimeVersion`: a fixture always has one.
    #[must_use]
    pub fn of(metadata: &Metadata) -> Self {
        let value = metadata
            .pallet_by_name("System")
            .and_then(|system| system.constant_by_name("Version"))
            .expect("a runtime declares System::Version")
            .value();
        let mut input = value;
        let spec_name = String::decode(&mut input).expect("spec_name");
        let _impl_name = String::decode(&mut input).expect("impl_name");
        let _authoring_version = u32::decode(&mut input).expect("authoring_version");
        let spec_version = u32::decode(&mut input).expect("spec_version");
        let _impl_version = u32::decode(&mut input).expect("impl_version");
        let _apis = Vec::<([u8; 8], u32)>::decode(&mut input).expect("apis");
        let transaction_version = u32::decode(&mut input).expect("transaction_version");
        Self {
            spec_name,
            spec_version,
            transaction_version,
        }
    }
}

static NEXT_PEOPLE_PASEO_3006000: &[u8] =
    include_bytes!("../metadata/people-next-people-paseo-3006000.scale");
static PEOPLE_POLKADOT_2007001: &[u8] =
    include_bytes!("../metadata/people-people-polkadot-2007001.scale");
static PEOPLE_POLKADOT_2005003: &[u8] =
    include_bytes!("../metadata/people-people-polkadot-2005003.scale");
static NEXT_ASSET_HUB_PASEO_3006000: &[u8] =
    include_bytes!("../metadata/asset-hub-next-asset-hub-paseo-3006000.scale");
static STATEMINT_2007000: &[u8] = include_bytes!("../metadata/asset-hub-statemint-2007000.scale");
static STATEMINT_2005003: &[u8] = include_bytes!("../metadata/asset-hub-statemint-2005003.scale");

fn decode(bytes: &[u8]) -> Metadata {
    Metadata::decode_from(bytes).expect("fixture metadata decodes")
}

/// `recorded` with `edit` applied, re-encoded.
fn derive(recorded: &[u8], edit: fn(&mut RuntimeMetadataV16)) -> Vec<u8> {
    let mut prefixed =
        RuntimeMetadataPrefixed::decode(&mut &recorded[..]).expect("fixture metadata decodes");
    let RuntimeMetadata::V16(metadata) = &mut prefixed.1 else {
        panic!("fixtures are V16 metadata");
    };
    edit(metadata);
    prefixed.encode()
}

/// Drops `username` and `reserved_username` from `attest`'s consumer
/// registration struct.
fn consumers_only(metadata: &mut RuntimeMetadataV16) {
    let calls = pallet(metadata, "PeopleLite")
        .calls
        .as_ref()
        .expect("PeopleLite has calls")
        .ty
        .id;
    let TypeDef::Variant(calls) = &ty(metadata, calls).type_def else {
        panic!("a call enum is a variant");
    };
    let attest = calls
        .variants
        .iter()
        .find(|call| call.name == "attest")
        .expect("PeopleLite::attest");
    let option = attest.fields.last().expect("attest takes arguments").ty.id;
    let TypeDef::Variant(option) = &ty(metadata, option).type_def else {
        panic!("the consumer registration is an Option");
    };
    let params = option
        .variants
        .iter()
        .find(|variant| variant.name == "Some")
        .and_then(|some| some.fields.first())
        .expect("Some carries the registration")
        .ty
        .id;
    let TypeDef::Composite(params) = &mut ty_mut(metadata, params).type_def else {
        panic!("the consumer registration is a struct");
    };
    params.fields.retain(|field| {
        !matches!(
            field.name.as_deref(),
            Some("username" | "reserved_username")
        )
    });
}

/// Replaces `DotnsGateway`'s three limit constants with `Limits` storage and a
/// `MaxLimits` constant.
fn limits_in_storage(metadata: &mut RuntimeMetadataV16) {
    const REMOVED: [&str; 3] = [
        "MaxValiditySeconds",
        "MaxFutureSkewSeconds",
        "MaxContractCallWeight",
    ];
    let gateway = pallet(metadata, "DotnsGateway");
    let weight = gateway
        .constants
        .iter()
        .find(|constant| constant.name == "MaxContractCallWeight")
        .expect("DotnsGateway::MaxContractCallWeight")
        .ty
        .id;
    let u64_ty = metadata
        .types
        .types
        .iter()
        .find(|ty| matches!(ty.ty.type_def, TypeDef::Primitive(TypeDefPrimitive::U64)))
        .expect("the registry has u64")
        .id;

    let limits = u32::try_from(metadata.types.types.len()).expect("type ids fit u32");
    let field = |name: &str, ty: u32| Field::<PortableForm> {
        name: Some(name.to_owned()),
        ty: ty.into(),
        type_name: None,
        docs: Vec::new(),
    };
    metadata.types.types.push(PortableType::new(
        limits,
        Type {
            path: Path::from_segments_unchecked(
                ["pallet_dotns_gateway", "Limits"].map(String::from),
            ),
            type_params: Vec::new(),
            type_def: TypeDef::Composite(TypeDefComposite {
                fields: vec![
                    field("contract_call_weight", weight),
                    field("signature_validity_seconds", u64_ty),
                    field("future_skew_seconds", u64_ty),
                ],
            }),
            docs: Vec::new(),
        },
    ));

    let max_limits = (
        Compact(128_000_000_000_u64),
        Compact(4_u64 * 1024 * 1024),
        86_400_u64,
        300_u64,
    )
        .encode();
    let gateway = pallet_mut(metadata, "DotnsGateway");
    gateway
        .constants
        .retain(|constant| !REMOVED.contains(&constant.name.as_str()));
    gateway.constants.push(PalletConstantMetadata {
        name: "MaxLimits".to_owned(),
        ty: limits.into(),
        value: max_limits,
        docs: Vec::new(),
        deprecation_info: ItemDeprecationInfo::NotDeprecated,
    });
    gateway
        .storage
        .as_mut()
        .expect("DotnsGateway has storage")
        .entries
        .push(StorageEntryMetadata {
            name: "Limits".to_owned(),
            modifier: StorageEntryModifier::Optional,
            ty: StorageEntryType::Plain(limits.into()),
            default: vec![0],
            docs: Vec::new(),
            deprecation_info: ItemDeprecationInfo::NotDeprecated,
        });
}

fn pallet<'a>(
    metadata: &'a RuntimeMetadataV16,
    name: &str,
) -> &'a subxt::ext::frame_metadata::v16::PalletMetadata<PortableForm> {
    metadata
        .pallets
        .iter()
        .find(|pallet| pallet.name == name)
        .unwrap_or_else(|| panic!("the fixture has {name}"))
}

fn pallet_mut<'a>(
    metadata: &'a mut RuntimeMetadataV16,
    name: &str,
) -> &'a mut subxt::ext::frame_metadata::v16::PalletMetadata<PortableForm> {
    metadata
        .pallets
        .iter_mut()
        .find(|pallet| pallet.name == name)
        .unwrap_or_else(|| panic!("the fixture has {name}"))
}

fn ty(metadata: &RuntimeMetadataV16, id: u32) -> &Type<PortableForm> {
    &metadata
        .types
        .types
        .iter()
        .find(|ty| ty.id == id)
        .expect("the type is in the registry")
        .ty
}

fn ty_mut(metadata: &mut RuntimeMetadataV16, id: u32) -> &mut Type<PortableForm> {
    &mut metadata
        .types
        .types
        .iter_mut()
        .find(|ty| ty.id == id)
        .expect("the type is in the registry")
        .ty
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn consumer_fields(fixture: People) -> Vec<String> {
        let metadata = fixture.metadata();
        let attest = metadata
            .pallet_by_name("PeopleLite")
            .and_then(|pallet| pallet.call_variant_by_name("attest"))
            .expect("PeopleLite::attest");
        let types = metadata.types();
        let TypeDef::Variant(option) = &types
            .resolve(attest.fields.last().unwrap().ty.id)
            .unwrap()
            .type_def
        else {
            panic!()
        };
        let some = option.variants.iter().find(|v| v.name == "Some").unwrap();
        let TypeDef::Composite(params) = &types.resolve(some.fields[0].ty.id).unwrap().type_def
        else {
            panic!()
        };
        params
            .fields
            .iter()
            .map(|f| f.name.clone().unwrap())
            .collect()
    }

    #[test]
    fn consumers_only_drops_the_device_name_from_attest() {
        assert_eq!(
            consumer_fields(People::NextPeoplePaseo3006000),
            [
                "signature",
                "account",
                "identifier_key",
                "username",
                "reserved_username"
            ]
        );
        assert_eq!(
            consumer_fields(People::ConsumersOnly),
            ["signature", "account", "identifier_key"]
        );
    }

    #[test]
    fn limits_in_storage_moves_the_limits_out_of_the_constants() {
        let metadata = AssetHub::LimitsInStorage.metadata();
        let gateway = metadata.pallet_by_name("DotnsGateway").unwrap();
        for removed in [
            "MaxValiditySeconds",
            "MaxFutureSkewSeconds",
            "MaxContractCallWeight",
        ] {
            assert!(gateway.constant_by_name(removed).is_none(), "{removed}");
        }
        let entry = gateway.storage().unwrap().entry_by_name("Limits").unwrap();
        assert_eq!(entry.keys().len(), 0);
        let max = gateway.constant_by_name("MaxLimits").unwrap();
        assert_eq!(max.ty(), entry.value_ty());
    }
}
