// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! A runtime's version, read from its own metadata.

use subxt::ext::codec::Decode as _;
use subxt::Metadata;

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
