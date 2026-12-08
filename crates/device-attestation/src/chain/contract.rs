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
    all_generated, generated_constant, generated_storage, Contract, Item, Requirement, Shape,
    ASSET_HUB_SIGNING, PEOPLE_SIGNING,
};
use chain_types::people;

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

// What [`super::people`] reads through the generated API, which the runtime
// must declare as the vendored metadata does.
const GENERATED_ALLOWANCE: Requirement = Requirement::Check {
    name: "generated API",
    check: |metadata| {
        generated_storage(
            metadata,
            &people::storage().people_lite().attestation_allowance(),
        )
    },
};

const GENERATED_ACCOUNT: Requirement = Requirement::Check {
    name: "generated API",
    check: |metadata| generated_storage(metadata, &people::storage().system().account()),
};

/// Only on a runtime that keeps device names: on one that keeps consumers
/// only these items are absent, which [`REGISTERED_NAMES`] accepts.
const GENERATED_NAMES: Requirement = Requirement::Check {
    name: "generated API",
    check: |metadata| {
        all_generated([
            generated_storage(metadata, &people::storage().resources().username_owner_of()),
            generated_storage(
                metadata,
                &people::storage().resources().username_reservation_queue(),
            ),
            generated_constant(
                metadata,
                &people::constants()
                    .resources()
                    .max_reservation_queue_length(),
            ),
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
        GENERATED_ALLOWANCE,
        REGISTERED_NAMES,
        GENERATED_NAMES,
    ],
};

/// `device-attestation-api` on People, with `QUEUE_ENABLED`: the signer balance
/// the queue's free lane reads.
pub const API_PEOPLE_QUEUE: Contract = Contract {
    chain: PEOPLE,
    requirements: &[Requirement::One(SYSTEM_ACCOUNT), GENERATED_ACCOUNT],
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

/// `device-attestation-api` on Asset Hub: lite-label availability and the dotNS
/// contract reads.
pub const API_ASSET_HUB: Contract = Contract {
    chain: ASSET_HUB,
    requirements: &[
        Requirement::One(LITE_LABEL_OWNER),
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
        GENERATED_ACCOUNT,
        Requirement::One(ATTESTATION_ALLOWANCE),
        GENERATED_ALLOWANCE,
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
        GENERATED_ALLOWANCE,
        Requirement::One(SYSTEM_ACCOUNT),
        GENERATED_ACCOUNT,
        REGISTERED_NAMES,
        GENERATED_NAMES,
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
}
