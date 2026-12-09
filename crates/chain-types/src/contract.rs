// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! What a role relies on in a chain's runtime, checked against the live
//! metadata when the role connects.
//!
//! Each role lists the pallets' calls, storage entries, constants and events it
//! uses, as a [`Contract`], and refuses to start when the connected runtime
//! lacks one, naming every item that failed. The list is written by hand, not
//! derived from vendored metadata, so it states what the code needs whatever
//! runtime it meets.
//!
//! An item states only what the code depends on by name: a call's argument
//! names in order (calls are encoded by name against the live types), a storage
//! entry's number of keys, and that a constant or an event exists. Where
//! runtimes differ, a [`Requirement::AnyOf`] lists the shapes the code knows;
//! which one is live is still read where it is used (`AttestShape`, the gateway
//! limits), since a runtime can upgrade while a role runs.
//!
//! [`check_extensions`] does the same for the transaction extensions a signed
//! transaction must carry.
//!
//! An item the code still reads or calls through the generated API is held to
//! more than its name: subxt refuses it unless the live runtime declares it
//! exactly as the vendored metadata does, types included. A call that takes a
//! `RuntimeCall` (`Utility::force_batch`, `Proxy::proxy`) covers every call of
//! every pallet, so it no longer matches after almost any runtime upgrade. A
//! role lists those items in a [`Requirement::Check`] built from
//! [`generated_call`], [`generated_storage`] and [`generated_constant`], so
//! such a runtime is refused when the role connects, not on the first use.
//!
//! An item the code reads dynamically is held to the types it reads it with
//! instead: a [`Requirement::Check`] built from [`storage_key_takes`],
//! [`storage_value_reads_as`] and [`constant_reads_as`] (or [`field_type`],
//! [`is_unsigned`], [`is_sequence`] and [`variants_include`], for a value read
//! field by field) refuses a runtime whose keys or values the code would fail
//! to encode or decode.

use std::fmt;

use scale_info::form::PortableForm;
use scale_info::{PortableRegistry, TypeDef};
use subxt::ext::scale_decode::DecodeAsType;
use subxt::ext::scale_encode::EncodeAsType;
use subxt::Metadata;

/// One thing a role uses in one pallet, or one runtime API method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    /// The pallet that declares it, or the runtime API trait for a
    /// [`Kind::RuntimeApi`].
    pub pallet: &'static str,
    /// What it is, and the shape the code relies on.
    pub kind: Kind,
}

/// What an [`Item`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A call, with its arguments' names in the order the code encodes them.
    Call {
        /// The call's name.
        name: &'static str,
        /// Its arguments' names, in order.
        args: &'static [&'static str],
    },
    /// A storage entry, read with this many keys.
    Storage {
        /// The entry's name.
        name: &'static str,
        /// How many keys it is read with: 0 for a plain value.
        keys: usize,
    },
    /// A constant.
    Constant {
        /// The constant's name.
        name: &'static str,
    },
    /// An event the code matches by name.
    Event {
        /// The event's name.
        name: &'static str,
    },
    /// A runtime API method, of the trait named in [`Item::pallet`].
    RuntimeApi {
        /// The method's name.
        name: &'static str,
    },
}

impl Item {
    /// A call taking `args`, by name and in order.
    #[must_use]
    pub const fn call(
        pallet: &'static str,
        name: &'static str,
        args: &'static [&'static str],
    ) -> Self {
        Self {
            pallet,
            kind: Kind::Call { name, args },
        }
    }

    /// A storage entry read with `keys` keys.
    #[must_use]
    pub const fn storage(pallet: &'static str, name: &'static str, keys: usize) -> Self {
        Self {
            pallet,
            kind: Kind::Storage { name, keys },
        }
    }

    /// A constant.
    #[must_use]
    pub const fn constant(pallet: &'static str, name: &'static str) -> Self {
        Self {
            pallet,
            kind: Kind::Constant { name },
        }
    }

    /// An event.
    #[must_use]
    pub const fn event(pallet: &'static str, name: &'static str) -> Self {
        Self {
            pallet,
            kind: Kind::Event { name },
        }
    }

    /// A runtime API method of `api`.
    #[must_use]
    pub const fn runtime_api(api: &'static str, name: &'static str) -> Self {
        Self {
            pallet: api,
            kind: Kind::RuntimeApi { name },
        }
    }

    /// Why the runtime in `metadata` does not satisfy this item, if it does
    /// not.
    #[must_use]
    pub fn mismatch(&self, metadata: &Metadata) -> Option<String> {
        if let Kind::RuntimeApi { name } = self.kind {
            let Some(api) = metadata.runtime_api_trait_by_name(self.pallet) else {
                return Some("the runtime has no such runtime API".to_owned());
            };
            return api
                .method_by_name(name)
                .is_none()
                .then(|| "no such method".to_owned());
        }
        let Some(pallet) = metadata.pallet_by_name(self.pallet) else {
            return Some("the runtime has no such pallet".to_owned());
        };
        match self.kind {
            Kind::Call { name, args } => {
                let Some(call) = pallet.call_variant_by_name(name) else {
                    return Some("no such call".to_owned());
                };
                let found: Vec<&str> = call
                    .fields
                    .iter()
                    .map(|field| field.name.as_deref().unwrap_or("<unnamed>"))
                    .collect();
                (found != args).then(|| {
                    format!(
                        "takes [{}], the code encodes [{}]",
                        found.join(", "),
                        args.join(", ")
                    )
                })
            }
            Kind::Storage { name, keys } => {
                let Some(entry) = pallet
                    .storage()
                    .and_then(|storage| storage.entry_by_name(name))
                else {
                    return Some("no such storage entry".to_owned());
                };
                let found = entry.keys().len();
                (found != keys)
                    .then(|| format!("has {found} key(s), the code reads it with {keys}"))
            }
            Kind::Constant { name } => pallet
                .constant_by_name(name)
                .is_none()
                .then(|| "no such constant".to_owned()),
            Kind::Event { name } => pallet
                .event_variants()
                .is_none_or(|events| events.iter().all(|event| event.name != name))
                .then(|| "no such event".to_owned()),
            Kind::RuntimeApi { .. } => unreachable!("handled above"),
        }
    }
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, name) = match self.kind {
            Kind::Call { name, .. } => ("call", name),
            Kind::Storage { name, .. } => ("storage", name),
            Kind::Constant { name } => ("constant", name),
            Kind::Event { name } => ("event", name),
            Kind::RuntimeApi { name } => ("runtime API", name),
        };
        write!(f, "{}::{name} ({what})", self.pallet)
    }
}

/// One entry of a [`Contract`].
#[derive(Debug, Clone, Copy)]
pub enum Requirement {
    /// The runtime must have this item.
    One(Item),
    /// The runtime must have every item of at least one of these shapes. Each
    /// shape is named, for the error.
    AnyOf(&'static [Shape]),
    /// A check written in code, for what names alone do not capture: the shape
    /// of a call's argument, the transaction extensions, or the items used
    /// through the generated API.
    Check {
        /// What it checks, for the error.
        name: &'static str,
        /// Why the runtime fails the check, if it does.
        check: fn(&Metadata) -> Result<(), String>,
    },
}

/// One of the shapes a [`Requirement::AnyOf`] accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// What the shape is, as an operator would recognise it.
    pub name: &'static str,
    /// Everything the shape has.
    pub items: &'static [Item],
}

/// What a role relies on in one chain's runtime.
#[derive(Debug, Clone, Copy)]
pub struct Contract {
    /// The chain, for the error: `People` or `Asset Hub`.
    pub chain: &'static str,
    /// Everything the role uses there.
    pub requirements: &'static [Requirement],
}

/// The runtime lacks something a role relies on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the connected {chain} runtime lacks what this role relies on:\n  {}",
    .failures.join("\n  ")
)]
pub struct ContractError {
    /// The chain the contract is for.
    pub chain: &'static str,
    /// One line per requirement that failed, naming the item.
    pub failures: Vec<String>,
}

impl Contract {
    /// Checks every requirement against `metadata`, and reports all that fail.
    ///
    /// # Errors
    ///
    /// [`ContractError`] naming each failed item.
    pub fn check(&self, metadata: &Metadata) -> Result<(), ContractError> {
        let failures: Vec<String> = self
            .requirements
            .iter()
            .filter_map(|requirement| requirement_failure(requirement, metadata))
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(ContractError {
                chain: self.chain,
                failures,
            })
        }
    }

    /// Every item the contract names, in every shape.
    #[must_use]
    pub fn items(&self) -> Vec<&'static Item> {
        let mut items = Vec::new();
        for requirement in self.requirements {
            match requirement {
                Requirement::One(item) => items.push(item),
                Requirement::AnyOf(shapes) => {
                    items.extend(shapes.iter().flat_map(|shape| shape.items.iter()));
                }
                Requirement::Check { .. } => {}
            }
        }
        items
    }
}

/// Checks every contract in `contracts`, all for the same chain, and reports
/// every failure once.
///
/// # Errors
///
/// [`ContractError`] naming each failed item.
pub fn check_all(metadata: &Metadata, contracts: &[Contract]) -> Result<(), ContractError> {
    let mut failures: Vec<String> = Vec::new();
    for contract in contracts {
        if let Err(error) = contract.check(metadata) {
            for failure in error.failures {
                if !failures.contains(&failure) {
                    failures.push(failure);
                }
            }
        }
    }
    match contracts.first() {
        Some(first) if !failures.is_empty() => Err(ContractError {
            chain: first.chain,
            failures,
        }),
        _ => Ok(()),
    }
}

fn requirement_failure(requirement: &Requirement, metadata: &Metadata) -> Option<String> {
    match requirement {
        Requirement::One(item) => item.mismatch(metadata).map(|why| format!("{item}: {why}")),
        Requirement::AnyOf(shapes) => {
            let mut why_not = Vec::with_capacity(shapes.len());
            for shape in *shapes {
                let missing: Vec<String> = shape
                    .items
                    .iter()
                    .filter_map(|item| item.mismatch(metadata).map(|why| format!("{item}: {why}")))
                    .collect();
                if missing.is_empty() {
                    return None;
                }
                why_not.push(format!("{}: {}", shape.name, missing.join("; ")));
            }
            Some(format!(
                "none of the known shapes matches ({})",
                why_not.join(" | ")
            ))
        }
        Requirement::Check { name, check } => {
            check(metadata).err().map(|why| format!("{name}: {why}"))
        }
    }
}

/// The transaction extensions of a People runtime are all ones
/// [`crate::PeopleTransactionExtensions`] can encode. For roles that sign on
/// People.
pub const PEOPLE_SIGNING: Requirement = Requirement::Check {
    name: "transaction extensions",
    check: |metadata| crate::check_people_extensions(metadata).map_err(|error| error.to_string()),
};

/// The transaction extensions of an Asset Hub runtime are all ones
/// [`crate::AssetHubTransactionExtensions`] can encode. For roles that sign on
/// Asset Hub.
pub const ASSET_HUB_SIGNING: Requirement = Requirement::Check {
    name: "transaction extensions",
    check: |metadata| {
        crate::check_asset_hub_extensions(metadata).map_err(|error| error.to_string())
    },
};

/// Why `metadata` refuses `payload`, a call built with the generated API:
/// the runtime declares the call with other types than the vendored metadata
/// does. `Ok` for a call the runtime lacks, which the contract's
/// [`Item::call`] reports.
pub fn generated_call(
    metadata: &Metadata,
    payload: &impl subxt::tx::Payload,
) -> Result<(), String> {
    let Some(details) = payload.validation_details() else {
        return Ok(());
    };
    let live = metadata
        .pallet_by_name(details.pallet_name)
        .and_then(|pallet| pallet.call_hash(details.call_name));
    generated(
        live,
        details.hash,
        format_args!("{}::{} (call)", details.pallet_name, details.call_name),
    )
}

/// [`generated_call`] for a storage entry read through the generated API.
pub fn generated_storage(
    metadata: &Metadata,
    address: &impl subxt::storage::Address,
) -> Result<(), String> {
    let Some(hash) = address.validation_hash() else {
        return Ok(());
    };
    let live = metadata
        .pallet_by_name(address.pallet_name())
        .and_then(|pallet| pallet.storage_hash(address.entry_name()));
    generated(
        live,
        hash,
        format_args!(
            "{}::{} (storage)",
            address.pallet_name(),
            address.entry_name()
        ),
    )
}

/// [`generated_call`] for a constant read through the generated API.
pub fn generated_constant(
    metadata: &Metadata,
    address: &impl subxt::constants::Address,
) -> Result<(), String> {
    let Some(hash) = address.validation_hash() else {
        return Ok(());
    };
    let live = metadata
        .pallet_by_name(address.pallet_name())
        .and_then(|pallet| pallet.constant_hash(address.constant_name()));
    generated(
        live,
        hash,
        format_args!(
            "{}::{} (constant)",
            address.pallet_name(),
            address.constant_name()
        ),
    )
}

/// Joins the failures of several checks (`generated_*` or type checks) into
/// one, for a [`Requirement::Check`].
pub fn all_generated(checks: impl IntoIterator<Item = Result<(), String>>) -> Result<(), String> {
    let failures: Vec<String> = checks.into_iter().filter_map(Result::err).collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// The type ids of `pallet::entry`'s keys and value, or `None` for an entry
/// the runtime lacks, which [`Item::storage`] reports.
fn storage_types(metadata: &Metadata, pallet: &str, entry: &str) -> Option<(Vec<u32>, u32)> {
    let entry = metadata
        .pallet_by_name(pallet)?
        .storage()?
        .entry_by_name(entry)?;
    Some((
        entry.keys().map(|key| key.key_id).collect(),
        entry.value_ty(),
    ))
}

/// Why `pallet::entry`'s only key does not take `sample`, a key as the code
/// passes it to a dynamic read. `Ok` for an entry the runtime lacks, which
/// [`Item::storage`] reports.
pub fn storage_key_takes(
    metadata: &Metadata,
    pallet: &str,
    entry: &str,
    sample: &impl EncodeAsType,
) -> Result<(), String> {
    let Some((keys, _)) = storage_types(metadata, pallet, entry) else {
        return Ok(());
    };
    let [key] = keys[..] else {
        return Err(format!(
            "{pallet}::{entry} has {} key(s), the code reads it with 1",
            keys.len()
        ));
    };
    sample
        .encode_as_type(key, metadata.types())
        .map(drop)
        .map_err(|error| format!("{pallet}::{entry}'s key does not take the code's: {error}"))
}

/// Why `pallet::entry`'s value does not read as `T`, the type the code decodes
/// it into: `sample` must encode as the runtime's value type and decode back.
/// `Ok` for an entry the runtime lacks, which [`Item::storage`] reports.
pub fn storage_value_reads_as<T: EncodeAsType + DecodeAsType>(
    metadata: &Metadata,
    pallet: &str,
    entry: &str,
    sample: &T,
) -> Result<(), String> {
    let Some((_, value)) = storage_types(metadata, pallet, entry) else {
        return Ok(());
    };
    let types = metadata.types();
    sample
        .encode_as_type(value, types)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            T::decode_as_type(&mut &bytes[..], value, types).map_err(|error| error.to_string())
        })
        .map(drop)
        .map_err(|error| format!("{pallet}::{entry}'s value does not read as the code's: {error}"))
}

/// The type id of `pallet::entry`'s value, for a check of its shape that
/// [`storage_value_reads_as`] cannot express, such as a field the code reads
/// out of a dynamic value. `None` for an entry the runtime lacks.
#[must_use]
pub fn storage_value_type(metadata: &Metadata, pallet: &str, entry: &str) -> Option<u32> {
    storage_types(metadata, pallet, entry).map(|(_, value)| value)
}

/// Why the constant `pallet::name` does not decode as `T`, the type the code
/// reads it as. `Ok` for a constant the runtime lacks, which
/// [`Item::constant`] reports.
pub fn constant_reads_as<T: DecodeAsType>(
    metadata: &Metadata,
    pallet: &str,
    name: &str,
) -> Result<(), String> {
    let Some(constant) = metadata
        .pallet_by_name(pallet)
        .and_then(|pallet| pallet.constant_by_name(name))
    else {
        return Ok(());
    };
    let mut value = constant.value();
    T::decode_as_type(&mut value, constant.ty(), metadata.types())
        .map(drop)
        .map_err(|error| format!("{pallet}::{name} does not decode as the code's type: {error}"))
}

/// Resolves `type_id` through composites of one field (newtypes such as
/// `BoundedVec`) to the type they wrap.
fn unwrap_newtypes(types: &PortableRegistry, mut type_id: u32) -> u32 {
    while let Some(TypeDef::Composite(composite)) = types.resolve(type_id).map(|ty| &ty.type_def) {
        let [field] = &composite.fields[..] else {
            break;
        };
        type_id = field.ty.id;
    }
    type_id
}

/// The type of the field `path` names inside `type_id`, one named field per
/// step, newtypes looked through.
pub fn field_type(types: &PortableRegistry, type_id: u32, path: &[&str]) -> Result<u32, String> {
    let mut current = type_id;
    for (depth, step) in path.iter().enumerate() {
        let missing = || format!("no field {}", path[..=depth].join("."));
        let Some(TypeDef::Composite(composite)) = types
            .resolve(unwrap_newtypes(types, current))
            .map(|ty| &ty.type_def)
        else {
            return Err(missing());
        };
        current = composite
            .fields
            .iter()
            .find(|field| field.name.as_deref() == Some(*step))
            .map(|field| field.ty.id)
            .ok_or_else(missing)?;
    }
    Ok(current)
}

/// Whether `type_id` is an unsigned integer, compact or not, newtypes looked
/// through: what a dynamic value's `as_u128` reads.
#[must_use]
pub fn is_unsigned(types: &PortableRegistry, type_id: u32) -> bool {
    use scale_info::TypeDefPrimitive as P;
    match types
        .resolve(unwrap_newtypes(types, type_id))
        .map(|ty| &ty.type_def)
    {
        Some(TypeDef::Primitive(P::U8 | P::U16 | P::U32 | P::U64 | P::U128)) => true,
        Some(TypeDef::Compact(compact)) => is_unsigned(types, compact.type_param.id),
        _ => false,
    }
}

/// Whether `type_id` is a sequence, newtypes looked through: a value that
/// starts with its compact length.
#[must_use]
pub fn is_sequence(types: &PortableRegistry, type_id: u32) -> bool {
    matches!(
        types
            .resolve(unwrap_newtypes(types, type_id))
            .map(|ty| &ty.type_def),
        Some(TypeDef::Sequence(_))
    )
}

/// Why `type_id` is not an enum with a field-less variant of each of `names`,
/// newtypes looked through: what a unit enum the code decodes by variant name
/// needs. Other variants the runtime declares are ignored.
pub fn variants_include(
    types: &PortableRegistry,
    type_id: u32,
    names: &[&str],
) -> Result<(), String> {
    let Some(TypeDef::Variant(variant)) = types
        .resolve(unwrap_newtypes(types, type_id))
        .map(|ty| &ty.type_def)
    else {
        return Err("not an enum".to_owned());
    };
    let missing: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| {
            !variant
                .variants
                .iter()
                .any(|declared| declared.name == *name && declared.fields.is_empty())
        })
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("no field-less variant {}", missing.join(", ")))
    }
}

fn generated(
    live: Option<[u8; 32]>,
    built: [u8; 32],
    item: fmt::Arguments<'_>,
) -> Result<(), String> {
    match live {
        Some(live) if live != built => Err(format!(
            "{item} is declared with other types than in the vendored metadata the code is built from"
        )),
        _ => Ok(()),
    }
}

/// The names of the transaction extensions a tuple of them can encode.
pub trait ExtensionNames {
    /// Each element's `NAME`, in order.
    fn names() -> Vec<&'static str>;
}

macro_rules! impl_extension_names {
    ($($ty:ident),+) => {
        impl<$($ty),+> ExtensionNames for ($($ty,)+)
        where
            $($ty: subxt::ext::frame_decode::extrinsics::TransactionExtension<PortableRegistry>,)+
        {
            fn names() -> Vec<&'static str> {
                vec![$($ty::NAME),+]
            }
        }
    };
}

#[rustfmt::skip]
const _: () = {
    impl_extension_names!(A);
    impl_extension_names!(A, B);
    impl_extension_names!(A, B, C);
    impl_extension_names!(A, B, C, D);
    impl_extension_names!(A, B, C, D, E);
    impl_extension_names!(A, B, C, D, E, F);
    impl_extension_names!(A, B, C, D, E, F, G);
    impl_extension_names!(A, B, C, D, E, F, G, H);
    impl_extension_names!(A, B, C, D, E, F, G, H, I);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X, Y);
    impl_extension_names!(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X, Y, Z);
};

/// The runtime's transaction extensions include ones a signed transaction must
/// carry and this build cannot encode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the connected {chain} runtime declares transaction extensions this build \
     cannot encode: {}. Every transaction this role signs would be refused.",
    .missing.join(", ")
)]
pub struct ExtensionsError {
    /// The chain checked.
    pub chain: &'static str,
    /// The runtime's extensions the tuple has no element for.
    pub missing: Vec<String>,
}

/// Checks that `Extensions` covers every transaction extension a v4 signed
/// transaction must carry on the runtime in `metadata`: those of extension
/// version 0, which a v4 extrinsic is decoded with.
///
/// Mirrors what subxt does when it encodes: an extension whose value and
/// implicit are both empty needs nothing, and one whose value is an `Option`
/// and whose implicit is empty is encoded as `None`. Any other extension the
/// tuple does not name fails every signing, so it fails here first.
///
/// # Errors
///
/// [`ExtensionsError`] naming each extension the tuple lacks.
pub fn check_extensions<Extensions: ExtensionNames>(
    chain: &'static str,
    metadata: &Metadata,
) -> Result<(), ExtensionsError> {
    let ours = Extensions::names();
    let types = metadata.types();
    let missing: Vec<String> = metadata
        .extrinsic()
        .transaction_extensions_by_version(0)
        .into_iter()
        .flatten()
        .filter(|extension| !ours.contains(&extension.identifier()))
        .filter(|extension| {
            let implicit_empty = is_empty(types, extension.additional_ty());
            let value = extension.extra_ty();
            !(implicit_empty && (is_empty(types, value) || is_option(types, value)))
        })
        .map(|extension| extension.identifier().to_owned())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(ExtensionsError { chain, missing })
    }
}

/// Whether the type encodes to no bytes.
fn is_empty(types: &PortableRegistry, id: u32) -> bool {
    let Some(ty) = types.resolve(id) else {
        return false;
    };
    match &ty.type_def {
        TypeDef::Composite(composite) => composite
            .fields
            .iter()
            .all(|field| is_empty(types, field.ty.id)),
        TypeDef::Tuple(tuple) => tuple.fields.iter().all(|field| is_empty(types, field.id)),
        TypeDef::Array(array) => array.len == 0 || is_empty(types, array.type_param.id),
        _ => false,
    }
}

/// Whether the type is an `Option`.
fn is_option(types: &PortableRegistry, id: u32) -> bool {
    types
        .resolve(id)
        .is_some_and(|ty: &scale_info::Type<PortableForm>| {
            ty.path.segments.last().map(String::as_str) == Some("Option")
                && matches!(ty.type_def, TypeDef::Variant(_))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Noop, PeopleConfig, PeopleTransactionExtensions};

    /// The People runtime these tests check against.
    fn runtime() -> subxt::metadata::ArcMetadata {
        chain_fixtures::People::NextPeoplePaseo3006000.metadata()
    }

    const BATCH: Item = Item::call("Utility", "force_batch", &["calls"]);
    const ACCOUNT: Item = Item::storage("System", "Account", 1);
    const VERSION: Item = Item::constant("System", "Version");
    const ITEM_COMPLETED: Item = Item::event("Utility", "ItemCompleted");
    const NONCE: Item = Item::runtime_api("AccountNonceApi", "account_nonce");

    /// The People blob of the other network: a runtime the generated API was
    /// not built from.
    fn other_runtime() -> Metadata {
        let bytes: &[u8] = if crate::NETWORK == "testnet" {
            include_bytes!("../metadata/metadata.polkadot.scale")
        } else {
            include_bytes!("../metadata/metadata.testnet.scale")
        };
        Metadata::decode_from(bytes).unwrap()
    }

    fn generated_items(metadata: &Metadata) -> Vec<Result<(), String>> {
        vec![
            generated_call(metadata, &crate::people::tx().utility().force_batch(vec![])),
            generated_storage(metadata, &crate::people::storage().system().account()),
            generated_constant(metadata, &crate::people::constants().system().version()),
        ]
    }

    #[test]
    fn the_generated_api_matches_the_vendored_metadata() {
        for result in generated_items(&crate::metadata_arc()) {
            result.unwrap();
        }
    }

    #[test]
    fn a_call_that_takes_a_runtime_call_differs_on_another_runtime() {
        let failure = generated_call(
            &other_runtime(),
            &crate::people::tx().utility().force_batch(vec![]),
        )
        .unwrap_err();
        assert_eq!(
            failure,
            "Utility::force_batch (call) is declared with other types than in the vendored \
             metadata the code is built from"
        );
    }

    #[test]
    fn all_generated_reports_every_failure() {
        assert_eq!(all_generated([Ok(()), Ok(())]), Ok(()));
        assert_eq!(
            all_generated([Err("a".to_owned()), Ok(()), Err("b".to_owned())]),
            Err("a; b".to_owned())
        );
    }

    /// The `polkadot` runtime has no `ProofOfInk`: its absence is the
    /// contract's [`Item::storage`] to report.
    #[cfg(invite_tickets)]
    #[test]
    fn an_item_the_runtime_lacks_is_left_to_the_contract() {
        generated_storage(
            &other_runtime(),
            &crate::people::storage().proof_of_ink().available_invites(),
        )
        .unwrap();
    }

    const fn people(requirements: &'static [Requirement]) -> Contract {
        Contract {
            chain: "People",
            requirements,
        }
    }

    #[test]
    fn a_runtime_with_every_item_passes() {
        const CONTRACT: Contract = people(&[
            Requirement::One(BATCH),
            Requirement::One(ACCOUNT),
            Requirement::One(VERSION),
            Requirement::One(ITEM_COMPLETED),
            Requirement::One(NONCE),
        ]);
        CONTRACT.check(&runtime()).unwrap();
    }

    #[test]
    fn each_failed_item_is_named() {
        const CONTRACT: Contract = people(&[
            Requirement::One(Item::call("Utility", "force_batch", &["calls", "extra"])),
            Requirement::One(Item::storage("System", "Account", 2)),
            Requirement::One(Item::constant("System", "NoSuchConstant")),
            Requirement::One(Item::event("Utility", "NoSuchEvent")),
            Requirement::One(Item::call("NoSuchPallet", "anything", &[])),
            Requirement::One(Item::runtime_api("AccountNonceApi", "nonce")),
            Requirement::One(Item::runtime_api("NoSuchApi", "anything")),
            Requirement::One(BATCH),
        ]);
        let error = CONTRACT.check(&runtime()).unwrap_err();
        assert_eq!(
            error.failures,
            [
                "Utility::force_batch (call): takes [calls], the code encodes [calls, extra]",
                "System::Account (storage): has 1 key(s), the code reads it with 2",
                "System::NoSuchConstant (constant): no such constant",
                "Utility::NoSuchEvent (event): no such event",
                "NoSuchPallet::anything (call): the runtime has no such pallet",
                "AccountNonceApi::nonce (runtime API): no such method",
                "NoSuchApi::anything (runtime API): the runtime has no such runtime API",
            ]
        );
        assert!(error
            .to_string()
            .starts_with("the connected People runtime lacks"));
    }

    #[test]
    fn any_of_passes_when_one_shape_is_complete() {
        const CONTRACT: Contract = people(&[Requirement::AnyOf(&[
            Shape {
                name: "old",
                items: &[Item::constant("System", "NoSuchConstant")],
            },
            Shape {
                name: "new",
                items: &[VERSION, ACCOUNT],
            },
        ])]);
        CONTRACT.check(&runtime()).unwrap();
    }

    #[test]
    fn any_of_names_what_each_shape_lacks() {
        const CONTRACT: Contract = people(&[Requirement::AnyOf(&[
            Shape {
                name: "old",
                items: &[VERSION, Item::constant("System", "Gone")],
            },
            Shape {
                name: "new",
                items: &[Item::storage("System", "Gone", 0)],
            },
        ])]);
        let error = CONTRACT.check(&runtime()).unwrap_err();
        assert_eq!(
            error.failures,
            [
                "none of the known shapes matches (old: System::Gone (constant): no such \
              constant | new: System::Gone (storage): no such storage entry)"
            ]
        );
    }

    #[test]
    fn a_failed_check_is_named() {
        const CONTRACT: Contract = people(&[
            Requirement::Check {
                name: "always fine",
                check: |_| Ok(()),
            },
            Requirement::Check {
                name: "never fine",
                check: |_| Err("because".to_owned()),
            },
        ]);
        let error = CONTRACT.check(&runtime()).unwrap_err();
        assert_eq!(error.failures, ["never fine: because"]);
    }

    #[test]
    fn check_all_reports_each_failure_once() {
        const A: Contract = people(&[
            Requirement::One(BATCH),
            Requirement::One(Item::constant("System", "Gone")),
        ]);
        const B: Contract = people(&[Requirement::One(Item::constant("System", "Gone"))]);
        let error = check_all(&runtime(), &[A, B]).unwrap_err();
        assert_eq!(
            error.failures,
            ["System::Gone (constant): no such constant"]
        );
        check_all(&runtime(), &[]).unwrap();
    }

    #[test]
    fn items_lists_every_shape() {
        const CONTRACT: Contract = Contract {
            chain: "People",
            requirements: &[
                Requirement::One(BATCH),
                Requirement::AnyOf(&[
                    Shape {
                        name: "a",
                        items: &[ACCOUNT],
                    },
                    Shape {
                        name: "b",
                        items: &[VERSION, ITEM_COMPLETED],
                    },
                ]),
            ],
        };
        assert_eq!(
            CONTRACT.items(),
            [&BATCH, &ACCOUNT, &VERSION, &ITEM_COMPLETED]
        );
    }

    #[test]
    fn the_people_tuple_covers_every_people_runtime() {
        for fixture in chain_fixtures::People::ALL {
            crate::check_people_extensions(&fixture.metadata())
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
        crate::check_people_extensions(&crate::metadata_arc())
            .unwrap_or_else(|error| panic!("vendored: {error}"));
    }

    #[test]
    fn the_asset_hub_tuple_covers_every_asset_hub_runtime() {
        for fixture in chain_fixtures::AssetHub::ALL {
            crate::check_asset_hub_extensions(&fixture.metadata())
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
        crate::check_asset_hub_extensions(&crate::asset_hub::metadata_arc())
            .unwrap_or_else(|error| panic!("vendored: {error}"));
    }

    #[test]
    fn a_tuple_lacking_a_required_extension_is_refused() {
        // Only the signature: CheckNonce, CheckMortality and the rest that carry
        // a value are missing, while the empty ones (CheckWeight, ...) are not
        // reported.
        type OnlySignature =
            (subxt::config::transaction_extensions::VerifySignature<PeopleConfig>,);
        let error = check_extensions::<OnlySignature>("People", &runtime()).unwrap_err();
        for required in [
            "CheckNonce",
            "CheckMortality",
            "CheckSpecVersion",
            "CheckGenesis",
        ] {
            assert!(error.missing.iter().any(|m| m == required), "{error}");
        }
        for empty in ["CheckWeight", "CheckNonZeroSender", "StorageWeightReclaim"] {
            assert!(!error.missing.iter().any(|m| m == empty), "{error}");
        }
    }

    #[test]
    fn extension_names_follow_the_tuple() {
        let names = <PeopleTransactionExtensions<PeopleConfig> as ExtensionNames>::names();
        assert_eq!(names.first(), Some(&"UnitTransactionExtension"));
        assert!(names.contains(&"VerifyMultiSignature"));
        assert_eq!(
            <(Noop<crate::CheckWeight>,) as ExtensionNames>::names(),
            ["CheckWeight"]
        );
    }
}
