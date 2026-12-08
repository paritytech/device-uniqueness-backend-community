// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! The shapes no chain runs yet, derived from a recorded blob.
//!
//! An edit adds what it changes as new types instead of rewriting a type in
//! place: a registry type can be shared by other calls, events and storage,
//! and only the one item the shape is about may change.

use subxt::ext::codec::{Compact, Decode as _, Encode as _};
use subxt::ext::frame_metadata::v16::{
    ItemDeprecationInfo, PalletConstantMetadata, PalletMetadata, RuntimeMetadataV16,
    StorageEntryMetadata, StorageEntryModifier, StorageEntryType,
};
use subxt::ext::frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};

use scale_info::form::PortableForm;
use scale_info::{Field, Path, PortableType, Type, TypeDef, TypeDefComposite, TypeDefPrimitive};

/// `recorded` with `edit` applied, re-encoded.
pub(crate) fn derive(recorded: &[u8], edit: fn(&mut RuntimeMetadataV16)) -> Vec<u8> {
    let mut prefixed =
        RuntimeMetadataPrefixed::decode(&mut &recorded[..]).expect("fixture metadata decodes");
    let RuntimeMetadata::V16(metadata) = &mut prefixed.1 else {
        panic!("fixtures are V16 metadata");
    };
    edit(metadata);
    prefixed.encode()
}

/// Points `attest`'s consumer registration at a copy of its struct without
/// `username` and `reserved_username`. The recorded `Option` and struct stay
/// as they are for anything else that uses them.
pub(crate) fn consumers_only(metadata: &mut RuntimeMetadataV16) {
    let calls = pallet(metadata, "PeopleLite")
        .calls
        .as_ref()
        .expect("PeopleLite has calls")
        .ty
        .id;
    let option = attest_registration(ty_mut(metadata, calls)).ty.id;
    let TypeDef::Variant(recorded_option) = &ty(metadata, option).type_def else {
        panic!("the consumer registration is an Option");
    };
    let params = recorded_option
        .variants
        .iter()
        .find(|variant| variant.name == "Some")
        .and_then(|some| some.fields.first())
        .expect("Some carries the registration")
        .ty
        .id;

    let mut new_params = ty(metadata, params).clone();
    let TypeDef::Composite(composite) = &mut new_params.type_def else {
        panic!("the consumer registration is a struct");
    };
    composite.fields.retain(|field| {
        !matches!(
            field.name.as_deref(),
            Some("username" | "reserved_username")
        )
    });
    let new_params = push_type(metadata, new_params);

    let mut new_option = ty(metadata, option).clone();
    let TypeDef::Variant(variants) = &mut new_option.type_def else {
        unreachable!("checked above");
    };
    variants
        .variants
        .iter_mut()
        .find(|variant| variant.name == "Some")
        .and_then(|some| some.fields.first_mut())
        .expect("Some carries the registration")
        .ty = new_params.into();
    let new_option = push_type(metadata, new_option);

    attest_registration(ty_mut(metadata, calls)).ty = new_option.into();
}

/// `attest`'s last argument, its consumer registration, in the `PeopleLite`
/// call enum `calls`.
fn attest_registration(calls: &mut Type<PortableForm>) -> &mut Field<PortableForm> {
    let TypeDef::Variant(calls) = &mut calls.type_def else {
        panic!("a call enum is a variant");
    };
    calls
        .variants
        .iter_mut()
        .find(|call| call.name == "attest")
        .expect("PeopleLite::attest")
        .fields
        .last_mut()
        .expect("attest takes arguments")
}

/// Replaces `DotnsGateway`'s three limit constants with `Limits` storage and a
/// `MaxLimits` constant.
pub(crate) fn limits_in_storage(metadata: &mut RuntimeMetadataV16) {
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

    let field = |name: &str, ty: u32| Field::<PortableForm> {
        name: Some(name.to_owned()),
        ty: ty.into(),
        type_name: None,
        docs: Vec::new(),
    };
    let limits = push_type(
        metadata,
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
    );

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

/// Adds `ty` to the registry under an id no type has, and returns the id.
/// Recorded ids need not run `0..len`, so the id is one past the largest.
fn push_type(metadata: &mut RuntimeMetadataV16, ty: Type<PortableForm>) -> u32 {
    let id = metadata
        .types
        .types
        .iter()
        .map(|ty| ty.id)
        .max()
        .map_or(0, |max| max.checked_add(1).expect("type ids fit u32"));
    metadata.types.types.push(PortableType::new(id, ty));
    id
}

fn pallet<'a>(metadata: &'a RuntimeMetadataV16, name: &str) -> &'a PalletMetadata<PortableForm> {
    metadata
        .pallets
        .iter()
        .find(|pallet| pallet.name == name)
        .unwrap_or_else(|| panic!("the fixture has {name}"))
}

fn pallet_mut<'a>(
    metadata: &'a mut RuntimeMetadataV16,
    name: &str,
) -> &'a mut PalletMetadata<PortableForm> {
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
    use crate::{AssetHub, People};

    /// `attest`'s consumer registration struct in `fixture`: its type id and
    /// field names.
    fn consumer_registration(fixture: People) -> (u32, Vec<String>) {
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
        let id = some.fields[0].ty.id;
        let TypeDef::Composite(params) = &types.resolve(id).unwrap().type_def else {
            panic!()
        };
        let names = params
            .fields
            .iter()
            .map(|f| f.name.clone().unwrap())
            .collect();
        (id, names)
    }

    fn field_names(metadata: &subxt::Metadata, id: u32) -> Vec<String> {
        let TypeDef::Composite(composite) = &metadata.types().resolve(id).unwrap().type_def else {
            panic!()
        };
        composite
            .fields
            .iter()
            .map(|f| f.name.clone().unwrap())
            .collect()
    }

    #[test]
    fn consumers_only_drops_the_device_name_from_attest() {
        let (recorded, recorded_fields) = consumer_registration(People::NextPeoplePaseo3006000);
        assert_eq!(
            recorded_fields,
            [
                "signature",
                "account",
                "identifier_key",
                "username",
                "reserved_username"
            ]
        );
        let (derived, derived_fields) = consumer_registration(People::ConsumersOnly);
        assert_eq!(derived_fields, ["signature", "account", "identifier_key"]);

        assert_ne!(derived, recorded, "attest points at a new struct");
        assert_eq!(
            field_names(&People::ConsumersOnly.metadata(), recorded),
            recorded_fields,
            "the recorded struct is unchanged for anything else that uses it"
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
        assert_eq!(
            field_names(&metadata, max.ty()),
            [
                "contract_call_weight",
                "signature_validity_seconds",
                "future_skew_seconds"
            ]
        );
    }

    #[test]
    fn a_pushed_type_takes_the_id_past_the_largest_even_with_gaps() {
        let mut prefixed =
            RuntimeMetadataPrefixed::decode(&mut &People::NextPeoplePaseo3006000.bytes()[..])
                .unwrap();
        let RuntimeMetadata::V16(metadata) = &mut prefixed.1 else {
            panic!()
        };
        let max = metadata.types.types.iter().map(|ty| ty.id).max().unwrap();
        // Leave a gap: drop a type below the largest id.
        let gap = metadata
            .types
            .types
            .iter()
            .position(|ty| ty.id < max)
            .unwrap();
        let unit = metadata.types.types.remove(gap).ty;
        let id = push_type(metadata, unit);
        assert_eq!(id, max + 1);
        assert_eq!(
            metadata.types.types.iter().filter(|ty| ty.id == id).count(),
            1
        );
    }
}
