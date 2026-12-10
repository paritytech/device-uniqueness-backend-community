// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! What each device-attestation role relies on in the People and Asset Hub
//! runtimes, checked when it connects (see [`chain_types::contract`]).
//!
//! Calls list their arguments in the order [`super::writer::tx`] encodes them.
//! Which `attest` shape and which gateway-limits shape is live is still read
//! where it is used, per block: the contract only refuses a runtime that has
//! neither.

use chain_types::contract::{
    constant_reads_as, field_type, is_sequence, storage_key_takes, storage_value_reads_as,
    storage_value_type, Contract, Item, Requirement, Shape, ACCOUNT_TYPES, ASSET_HUB_SIGNING,
    PEOPLE_SIGNING,
};
use scale_info::{PortableRegistry, TypeDef};
use subxt::{
    ext::{scale_decode::DecodeAsType, scale_encode::EncodeAsType},
    utils::AccountId32,
};

use super::attest::AttestShape;

const PEOPLE: &str = "People";
const ASSET_HUB: &str = "Asset Hub";

// People.

const ATTEST: Item = Item::call(
    "PeopleLite",
    "attest",
    &[
        "candidate",
        "candidate_signature",
        "ring_vrf_key",
        "proof_of_ownership",
        "consumer_registration",
    ],
);
/// `attest`'s consumer registration is one of the two shapes
/// [`AttestShape`] knows.
const ATTEST_SHAPE: Requirement = Requirement::Check {
    name: "PeopleLite::attest consumer registration",
    check: |metadata| {
        AttestShape::try_from(metadata)
            .map(drop)
            .map_err(|error| format!("{error:#}"))
    },
};
const ATTESTATION_ALLOWANCE: Item = Item::storage("PeopleLite", "AttestationAllowance", 1);

/// Where People keeps registered names, by `attest` shape
/// ([`super::attest::AttestShape`]): its device-name items, or
/// `Resources::Consumers` on a runtime that keeps consumers only.
const REGISTERED_NAMES: Requirement = Requirement::AnyOf(&[
    Shape {
        name: "People keeps device names",
        items: &[
            Item::storage("Resources", "UsernameOwnerOf", 1),
            Item::storage("Resources", "UsernameReservationQueue", 1),
            Item::constant("Resources", "MaxReservationQueueLength"),
        ],
    },
    Shape {
        name: "People keeps consumers only",
        items: &[Item::storage("Resources", "Consumers", 1)],
    },
]);

// The types [`super::people`] reads these People items with. An item the
// runtime lacks passes here: the item itself reports it.

/// A key or value of the code's type, for the checks below to encode.
const SAMPLE_ACCOUNT: AccountId32 = AccountId32([0; 32]);
const SAMPLE_NAME: &[u8] = b"name.00";

/// Joins the failures of several checks into one.
fn all<const N: usize>(checks: [Result<(), String>; N]) -> Result<(), String> {
    let failures: Vec<String> = checks.into_iter().filter_map(Result::err).collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// `AttestationAllowance` is keyed by account and read as a `u32`.
const ALLOWANCE_TYPES: Requirement = Requirement::Check {
    name: "PeopleLite::AttestationAllowance types",
    check: |metadata| {
        all([
            storage_key_takes(
                metadata,
                "PeopleLite",
                "AttestationAllowance",
                &SAMPLE_ACCOUNT,
            ),
            storage_value_reads_as(metadata, "PeopleLite", "AttestationAllowance", &0_u32),
        ])
    },
};

/// The name items are keyed by the name's bytes; an owner reads as an
/// account, a reservation queue as a sequence (the code reads only its length)
/// and the queue capacity as a `u32`. A consumer record is keyed by account.
const NAMES_TYPES: Requirement = Requirement::Check {
    name: "Resources name types",
    check: |metadata| {
        let name = SAMPLE_NAME.to_vec();
        let queue = storage_value_type(metadata, "Resources", "UsernameReservationQueue").map_or(
            Ok(()),
            |value| {
                if is_sequence(metadata.types(), value) {
                    Ok(())
                } else {
                    Err("Resources::UsernameReservationQueue's value is not a sequence".to_owned())
                }
            },
        );
        all([
            storage_key_takes(metadata, "Resources", "UsernameOwnerOf", &name),
            storage_value_reads_as(metadata, "Resources", "UsernameOwnerOf", &SAMPLE_ACCOUNT),
            storage_key_takes(metadata, "Resources", "UsernameReservationQueue", &name),
            queue,
            constant_reads_as::<u32>(metadata, "Resources", "MaxReservationQueueLength"),
            storage_key_takes(metadata, "Resources", "Consumers", &SAMPLE_ACCOUNT),
        ])
    },
};

// Either chain.

const SYSTEM_ACCOUNT: Item = Item::storage("System", "Account", 1);
const FORCE_BATCH: Item = Item::call("Utility", "force_batch", &["calls"]);
const PROXY: Item = Item::call("Proxy", "proxy", &["real", "force_proxy_type", "call"]);
const NONCE_API: Item = Item::runtime_api("AccountNonceApi", "account_nonce");
const VALIDATE_API: Item = Item::runtime_api("TaggedTransactionQueue", "validate_transaction");
const EXTRINSIC_FAILED: Item = Item::event("System", "ExtrinsicFailed");
const PROXY_EXECUTED: Item = Item::event("Proxy", "ProxyExecuted");
const ITEM_COMPLETED: Item = Item::event("Utility", "ItemCompleted");
const ITEM_FAILED: Item = Item::event("Utility", "ItemFailed");

// Asset Hub.

const LITE_LABEL_OWNER: Item = Item::storage("DotnsGateway", "LiteLabelOwner", 1);
const ACCOUNT_NAMES: Item = Item::storage("DotnsGateway", "AccountNames", 1);

// The types [`super::asset_hub`] reads these Asset Hub items with.

/// `AccountNames` is keyed by account. Intake reads only `lite.label` out of
/// its value (`AccountNameRecord`), an `Option` of a struct whose `label` is
/// bytes, so that path is what is checked, not the fields beside it.
const ACCOUNT_NAMES_TYPES: Requirement = Requirement::Check {
    name: "DotnsGateway::AccountNames types",
    check: |metadata| {
        let label = storage_value_type(metadata, "DotnsGateway", "AccountNames")
            .map_or(Ok(()), |value| lite_label_reads(metadata.types(), value))
            .map_err(|error| format!("DotnsGateway::AccountNames's value: {error}"));
        all([
            storage_key_takes(metadata, "DotnsGateway", "AccountNames", &SAMPLE_ACCOUNT),
            label,
        ])
    },
};

/// Why `lite.label` inside `record` does not read as the bytes the code
/// decodes it into.
fn lite_label_reads(types: &PortableRegistry, record: u32) -> Result<(), String> {
    let lite = field_type(types, record, &["lite"])?;
    let entry = option_inner(types, lite).ok_or("lite is not an Option of one value")?;
    let label = field_type(types, entry, &["label"]).map_err(|error| format!("lite: {error}"))?;
    SAMPLE_NAME
        .to_vec()
        .encode_as_type(label, types)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            Vec::<u8>::decode_as_type(&mut &bytes[..], label, types)
                .map_err(|error| error.to_string())
        })
        .map(drop)
        .map_err(|error| format!("lite.label does not read as bytes: {error}"))
}

/// The type an `Option` whose type is `option` holds, or `None` when it is not
/// an enum with a `Some` of one field.
fn option_inner(types: &PortableRegistry, option: u32) -> Option<u32> {
    let TypeDef::Variant(variants) = &types.resolve(option)?.type_def else {
        return None;
    };
    let some = variants
        .variants
        .iter()
        .find(|variant| variant.name == "Some")?;
    let [inner] = some.fields.as_slice() else {
        return None;
    };
    Some(inner.ty.id)
}
const DISPATCHER_ADDRESS: Item = Item::storage("DotnsGateway", "DispatcherAddress", 0);
const REVIVE_CALL_API: Item = Item::runtime_api("ReviveApi", "call");

/// Where the gateway keeps its limits: in storage, bounded by `MaxLimits`, or
/// as three constants.
const GATEWAY_LIMITS: Requirement = Requirement::AnyOf(&[
    Shape {
        name: "limits in storage",
        items: &[
            Item::storage("DotnsGateway", "Limits", 0),
            Item::constant("DotnsGateway", "MaxLimits"),
        ],
    },
    Shape {
        name: "limits as constants",
        items: &[
            Item::constant("DotnsGateway", "MaxValiditySeconds"),
            Item::constant("DotnsGateway", "MaxFutureSkewSeconds"),
            Item::constant("DotnsGateway", "MaxContractCallWeight"),
        ],
    },
]);

/// `device-attestation-api` on People: name availability, registration
/// intake and the readiness probe.
pub const API_PEOPLE: Contract = Contract {
    chain: PEOPLE,
    requirements: &[
        Requirement::One(ATTEST),
        ATTEST_SHAPE,
        Requirement::One(ATTESTATION_ALLOWANCE),
        ALLOWANCE_TYPES,
        REGISTERED_NAMES,
        NAMES_TYPES,
    ],
};

/// `device-attestation-api` on People, with `QUEUE_ENABLED`: the signer balance
/// the queue's free lane reads.
pub const API_PEOPLE_QUEUE: Contract = Contract {
    chain: PEOPLE,
    requirements: &[Requirement::One(SYSTEM_ACCOUNT), ACCOUNT_TYPES],
};

/// What `device-attestation-api` relies on in People: [`API_PEOPLE`], plus
/// [`API_PEOPLE_QUEUE`] when the registration queue is enabled.
#[must_use]
pub fn api_people(queue_enabled: bool) -> Vec<Contract> {
    let mut contracts = vec![API_PEOPLE];
    if queue_enabled {
        contracts.push(API_PEOPLE_QUEUE);
    }
    contracts
}

/// `device-attestation-api` on Asset Hub: lite-label availability, the device
/// name an account already holds, and the dotNS contract reads.
pub const API_ASSET_HUB: Contract = Contract {
    chain: ASSET_HUB,
    requirements: &[
        Requirement::One(LITE_LABEL_OWNER),
        Requirement::One(ACCOUNT_NAMES),
        ACCOUNT_NAMES_TYPES,
        Requirement::One(DISPATCHER_ADDRESS),
        Requirement::One(REVIVE_CALL_API),
    ],
};

/// `registration-queue` on People: the balances it groups claims by, and the
/// readiness probe.
pub const QUEUE_PEOPLE: Contract = Contract {
    chain: PEOPLE,
    requirements: &[
        Requirement::One(SYSTEM_ACCOUNT),
        ACCOUNT_TYPES,
        Requirement::One(ATTESTATION_ALLOWANCE),
        ALLOWANCE_TYPES,
    ],
};

/// `device-attestation-chain-writer` on People: the registration lane.
pub const WRITER_PEOPLE: Contract = Contract {
    chain: PEOPLE,
    requirements: &[
        Requirement::One(ATTEST),
        ATTEST_SHAPE,
        PEOPLE_SIGNING,
        Requirement::One(FORCE_BATCH),
        Requirement::One(PROXY),
        Requirement::One(ATTESTATION_ALLOWANCE),
        ALLOWANCE_TYPES,
        Requirement::One(SYSTEM_ACCOUNT),
        ACCOUNT_TYPES,
        REGISTERED_NAMES,
        NAMES_TYPES,
        Requirement::One(EXTRINSIC_FAILED),
        Requirement::One(PROXY_EXECUTED),
        Requirement::One(ITEM_COMPLETED),
        Requirement::One(ITEM_FAILED),
        Requirement::One(NONCE_API),
        Requirement::One(VALIDATE_API),
    ],
};

/// `device-attestation-chain-writer` on Asset Hub: the dotNS lane, checked each
/// time it dials.
pub const WRITER_ASSET_HUB: Contract = Contract {
    chain: ASSET_HUB,
    requirements: &[
        Requirement::One(Item::call(
            "DotnsGateway",
            "reserve_name",
            &[
                "candidate",
                "candidate_signature",
                "lite_label",
                "chat_key",
                "reserved_base_label",
                "signed_at",
            ],
        )),
        ASSET_HUB_SIGNING,
        Requirement::One(FORCE_BATCH),
        Requirement::One(PROXY),
        Requirement::One(LITE_LABEL_OWNER),
        Requirement::One(Item::storage("DotnsGateway", "AttestationAllowance", 1)),
        Requirement::One(SYSTEM_ACCOUNT),
        Requirement::One(Item::storage("System", "Events", 0)),
        Requirement::One(Item::constant("System", "BlockWeights")),
        GATEWAY_LIMITS,
        Requirement::One(EXTRINSIC_FAILED),
        Requirement::One(Item::event("System", "ExtrinsicSuccess")),
        Requirement::One(PROXY_EXECUTED),
        Requirement::One(ITEM_COMPLETED),
        Requirement::One(ITEM_FAILED),
        Requirement::One(NONCE_API),
        Requirement::One(VALIDATE_API),
    ],
};

/// `device-attestation-chain-writer` on Asset Hub, with `DOTNS_SETTLE_ENABLED`:
/// mapping the signer and settling pending claims through the dotNS contracts.
pub const WRITER_ASSET_HUB_SETTLE: Contract = Contract {
    chain: ASSET_HUB,
    requirements: &[
        Requirement::One(Item::storage("Revive", "OriginalAccount", 1)),
        Requirement::One(Item::call("Revive", "map_account", &[])),
        Requirement::One(Item::call(
            "Revive",
            "call",
            &[
                "dest",
                "value",
                "weight_limit",
                "storage_deposit_limit",
                "data",
            ],
        )),
        Requirement::One(DISPATCHER_ADDRESS),
        Requirement::One(REVIVE_CALL_API),
    ],
};

#[cfg(test)]
mod tests {
    use chain_fixtures::{AssetHub, People};
    use chain_types::contract::field_type;

    use super::*;

    const PEOPLE_CONTRACTS: [Contract; 4] =
        [API_PEOPLE, API_PEOPLE_QUEUE, QUEUE_PEOPLE, WRITER_PEOPLE];
    const ASSET_HUB_CONTRACTS: [Contract; 3] =
        [API_ASSET_HUB, WRITER_ASSET_HUB, WRITER_ASSET_HUB_SETTLE];

    #[test]
    fn every_people_runtime_meets_every_people_contract() {
        for fixture in People::ALL {
            chain_types::contract::check_all(&fixture.metadata(), &PEOPLE_CONTRACTS)
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
        chain_types::contract::check_all(&chain_types::metadata_arc(), &PEOPLE_CONTRACTS)
            .unwrap_or_else(|error| panic!("vendored: {error}"));
    }

    #[test]
    fn every_asset_hub_runtime_meets_every_asset_hub_contract() {
        for fixture in AssetHub::ALL {
            chain_types::contract::check_all(&fixture.metadata(), &ASSET_HUB_CONTRACTS)
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
        chain_types::contract::check_all(
            &chain_types::asset_hub::metadata_arc(),
            &ASSET_HUB_CONTRACTS,
        )
        .unwrap_or_else(|error| panic!("vendored: {error}"));
    }

    /// The type checks refuse a runtime whose items the code would read with
    /// the wrong types: here, each recorded runtime held to the wrong types.
    #[test]
    fn a_type_the_code_does_not_read_is_refused() {
        let mut checked = 0;
        for fixture in People::ALL {
            let metadata = fixture.metadata();
            let account = storage_value_type(&metadata, "System", "Account")
                .unwrap_or_else(|| panic!("{fixture:?}: no System::Account"));
            assert!(
                field_type(metadata.types(), account, &["data", "nope"]).is_err(),
                "{fixture:?}"
            );
            assert!(!is_sequence(metadata.types(), account), "{fixture:?}");
            assert!(
                storage_key_takes(&metadata, "System", "Account", &SAMPLE_NAME.to_vec()).is_err(),
                "{fixture:?}"
            );
            assert!(
                storage_value_reads_as(
                    &metadata,
                    "PeopleLite",
                    "AttestationAllowance",
                    &SAMPLE_ACCOUNT
                )
                .is_err(),
                "{fixture:?}"
            );
            if storage_value_type(&metadata, "Resources", "UsernameOwnerOf").is_none() {
                continue;
            }
            checked += 1;
            assert!(
                storage_value_reads_as(&metadata, "Resources", "UsernameOwnerOf", &0_u32).is_err(),
                "{fixture:?}"
            );
            assert!(
                storage_key_takes(&metadata, "Resources", "UsernameOwnerOf", &0_u32).is_err(),
                "{fixture:?}"
            );
            assert!(
                constant_reads_as::<AccountId32>(
                    &metadata,
                    "Resources",
                    "MaxReservationQueueLength"
                )
                .is_err(),
                "{fixture:?}"
            );
        }
        assert!(checked > 0, "no fixture keeps device names");
    }

    /// `AccountNames`' value is checked along the path intake reads, and a
    /// value without it is refused.
    #[test]
    fn an_account_names_value_without_a_lite_label_is_refused() {
        for fixture in AssetHub::ALL {
            let metadata = fixture.metadata();
            let types = metadata.types();
            let record = storage_value_type(&metadata, "DotnsGateway", "AccountNames")
                .unwrap_or_else(|| panic!("{fixture:?}: no DotnsGateway::AccountNames"));
            lite_label_reads(types, record).unwrap_or_else(|error| panic!("{fixture:?}: {error}"));

            let lite = field_type(types, record, &["lite"]).expect("lite");
            assert!(lite_label_reads(types, lite).is_err(), "{fixture:?}");
            let account = storage_value_type(&metadata, "System", "Account")
                .unwrap_or_else(|| panic!("{fixture:?}: no System::Account"));
            assert!(lite_label_reads(types, account).is_err(), "{fixture:?}");
            assert!(
                storage_key_takes(
                    &metadata,
                    "DotnsGateway",
                    "AccountNames",
                    &SAMPLE_NAME.to_vec()
                )
                .is_err(),
                "{fixture:?}"
            );
        }
    }
}
