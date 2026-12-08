// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! Every role's chain contract, in one list.
//!
//! Each role checks its own contracts when it connects; they live in the
//! service crates, beside the code that reads or calls the items. This module
//! gathers them per role so one check can ask whether a running chain satisfies
//! **every** role before any of them is deployed against it: the nightly job
//! does that against each reference deployment
//! (`tests/chain_contract_live.rs`).
//!
//! Each role is listed with everything it can check, every optional feature
//! on (`QUEUE_ENABLED`, `DOTNS_SETTLE_ENABLED`, every `POOL_DIMS` entry), so
//! a feature a deployment turns on later is covered too.

use chain_types::contract::Contract;

/// What one role checks on each chain.
pub struct RoleContracts {
    /// The role, as `--role` takes it.
    pub role: &'static str,
    /// Its contracts on People. Empty when it does not use People.
    pub people: Vec<Contract>,
    /// Its contracts on Asset Hub. Empty when it does not use Asset Hub.
    pub asset_hub: Vec<Contract>,
}

/// The roles that never connect to a chain, so have no contract. Listed so a
/// new role must be placed in one list or the other.
pub const CHAIN_FREE_ROLES: &[&str] = &["notify-relay"];

/// Every role that connects to a chain, with every contract it can check.
#[must_use]
pub fn every_role() -> Vec<RoleContracts> {
    use device_attestation::chain::contract as attestation;

    vec![
        RoleContracts {
            role: "device-attestation-api",
            people: attestation::api_people(true),
            asset_hub: vec![attestation::API_ASSET_HUB],
        },
        RoleContracts {
            role: "username-indexer",
            people: vec![],
            asset_hub: vec![username_indexer::ASSET_HUB_CONTRACT],
        },
        RoleContracts {
            role: "turn-api",
            people: vec![turn::proof::roots::CONTRACT],
            asset_hub: vec![],
        },
        RoleContracts {
            role: "device-attestation-chain-writer",
            people: vec![attestation::WRITER_PEOPLE],
            asset_hub: vec![
                attestation::WRITER_ASSET_HUB,
                attestation::WRITER_ASSET_HUB_SETTLE,
            ],
        },
        RoleContracts {
            role: "registration-queue",
            people: vec![attestation::QUEUE_PEOPLE],
            asset_hub: vec![],
        },
        RoleContracts {
            role: "invite-tickets-api",
            people: vec![invite_tickets::chain::API],
            asset_hub: vec![],
        },
        RoleContracts {
            role: "invite-tickets-pool",
            people: invite_tickets::chain::contracts(&[invite_tickets::tickets::Dim::ProofOfInk]),
            asset_hub: vec![],
        },
    ]
}

#[cfg(test)]
mod tests {
    use chain_fixtures::{AssetHub, People};

    use super::{every_role, CHAIN_FREE_ROLES};
    use crate::roles::{MERGED_ROLES, ROLES};

    #[test]
    fn every_role_is_either_checked_or_chain_free() {
        let checked: Vec<&str> = every_role().iter().map(|role| role.role).collect();
        for role in ROLES {
            assert!(
                checked.contains(role) != CHAIN_FREE_ROLES.contains(role),
                "{role} must be in exactly one of every_role() and CHAIN_FREE_ROLES"
            );
        }
        for role in checked.iter().chain(CHAIN_FREE_ROLES) {
            assert!(ROLES.contains(role), "{role} is not a role");
            assert!(!MERGED_ROLES.contains(role), "{role} is a merged role");
        }
    }

    /// The recorded runtimes meet every role's contracts, except that the
    /// invite-tickets roles are only ever deployed where `ProofOfInk` exists.
    #[test]
    fn every_recorded_runtime_meets_every_role() {
        for fixture in People::ALL {
            let metadata = fixture.metadata();
            let has_invites = metadata.pallet_by_name("ProofOfInk").is_some();
            for role in every_role() {
                if role.role.starts_with("invite-tickets-") && !has_invites {
                    continue;
                }
                chain_types::contract::check_all(&metadata, &role.people)
                    .unwrap_or_else(|error| panic!("{} on {fixture:?}: {error}", role.role));
            }
        }
        for fixture in AssetHub::ALL {
            let metadata = fixture.metadata();
            for role in every_role() {
                chain_types::contract::check_all(&metadata, &role.asset_hub)
                    .unwrap_or_else(|error| panic!("{} on {fixture:?}: {error}", role.role));
            }
        }
    }
}
