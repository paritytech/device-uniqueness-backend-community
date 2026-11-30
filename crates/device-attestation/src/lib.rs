// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

mod auth;
pub mod chain;
pub mod config;
pub mod db;
pub mod device_check;
pub mod dotns;
pub mod eligibility;
pub mod http;
pub mod openapi;
pub mod queue;
pub mod signature;
pub mod usernames;
pub mod widevine;

use std::fmt::Debug;

use anyhow::Context;
pub use chain::PeopleChain;
pub use config::Config;
pub use http::routes;
pub use http::state::AppState;
pub use jwt_verify::Jwt;

/// Test-only surface for the live-Postgres suite (`tests/auth_live.rs`); not
/// part of the crate's API.
#[doc(hidden)]
pub use auth::app_attest::store as app_attest_store;
use scale_info::form::PortableForm;
use scale_info::Field;

/// Serializes tests that mutate process-global environment variables
/// (`Config::from_env`, `WriterConfig::from_env`): cargo runs `#[test]`s on
/// parallel threads, so unlocked env mutation races across modules.
#[cfg(test)]
pub(crate) static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The connected used pallet's registration call is not the extrinsic this writer
/// builds.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Pallet {
    DotnsGateway,
    PeopleLite,
}

impl std::fmt::Display for Pallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DotnsGateway => write!(f, "DotnsGateway::reserve_name"),
            Self::PeopleLite => write!(f, "PeopleLite::attest"),
        }
    }
}

/// The connected used pallet's call is not the extrinsic this writer
/// builds.
#[derive(Debug, thiserror::Error)]
#[error(
    "{pallet} shape mismatch: this writer builds [{expected}], \
     the connected runtime's {pallet} declares [{found}]. This chain runs a different \
     runtime version; refresh the vendored metadata, or point the relevant RPC \
     (PEOPLE_RPC_URL, ASSET_HUB_RPC_URL) at the network this build targets."
)]
pub struct PalletCallArgsShapeError {
    /// Pallet used by the call
    pallet: Pallet,
    /// Comma-separated argument names this writer encodes.
    expected: String,
    /// Comma-separated argument names the connected runtime declares.
    found: String,
}

pub(crate) fn extract_call_fields(
    metadata: &subxt::Metadata,
    pallet_name: &str,
    call_name: &str,
    vendored: bool,
) -> anyhow::Result<scale_info::Variant<PortableForm>> {
    let vendored = if vendored { "vendored " } else { "" };
    let pallet = metadata
        .pallet_by_name(pallet_name)
        .with_context(|| format!("{vendored}runtime declares no {pallet_name} pallet"))?;
    pallet
        .call_variant_by_name(call_name)
        .cloned()
        .with_context(|| format!("{vendored}{pallet_name} declares no {call_name} call"))
}

/// The connected runtime's call takes the arguments this writer encodes, by
/// name, but at least one of them has a different type.
#[derive(Debug, thiserror::Error)]
#[error(
    "{pallet} argument types changed: the names match [{arguments}], but the \
     connected runtime declares a different type for at least one of them. This \
     chain runs a different runtime version; refresh the vendored metadata, or \
     point the relevant RPC (PEOPLE_RPC_URL, ASSET_HUB_RPC_URL) at the network \
     this build targets."
)]
pub struct PalletCallArgTypesError {
    pallet: Pallet,
    arguments: String,
}

/// Checks the pallet call's arguments: names, in order, and types, by
/// structure.
pub(crate) fn check_pallet_call_args(
    vendored: &subxt::Metadata,
    live: &subxt::Metadata,
    pallet: Pallet,
    pallet_name: &str,
    call_name: &str,
) -> anyhow::Result<()> {
    let expected = extract_call_fields(vendored, pallet_name, call_name, true)?;
    let found = extract_call_fields(live, pallet_name, call_name, false)?;
    check_pallet_call_arg_names(&expected.fields, pallet, &found.fields)?;
    if call_hash(vendored, pallet_name, call_name) == call_hash(live, pallet_name, call_name) {
        return Ok(());
    }
    Err(PalletCallArgTypesError {
        pallet,
        arguments: field_names(&found.fields).join(", "),
    }
    .into())
}

fn call_hash(metadata: &subxt::Metadata, pallet_name: &str, call_name: &str) -> Option<[u8; 32]> {
    metadata.pallet_by_name(pallet_name)?.call_hash(call_name)
}

fn field_names(fields: &[Field<PortableForm>]) -> Vec<String> {
    fields
        .iter()
        .map(|field| field.name.clone().unwrap_or_else(|| "<unnamed>".to_owned()))
        .collect()
}

/// Checks the pallet call's argument names, in order, ignoring their types.
///
/// For a call whose argument types this backend reads from the live metadata
/// rather than the vendored one (`PeopleLite::attest`, see
/// [`chain::attest::AttestShape`]). Type ids are indices into each runtime's
/// own type registry, so they cannot be compared across a runtime upgrade.
pub(crate) fn check_pallet_call_arg_names(
    expected: &[Field<PortableForm>],
    pallet: Pallet,
    fields: &[Field<PortableForm>],
) -> Result<(), PalletCallArgsShapeError> {
    let (expected, found) = (field_names(expected), field_names(fields));
    if expected == found {
        return Ok(());
    }
    Err(PalletCallArgsShapeError {
        pallet,
        expected: expected.join(", "),
        found: found.join(", "),
    })
}
