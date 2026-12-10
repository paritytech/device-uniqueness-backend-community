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
//! A runtime no chain runs yet is recorded the same way from a local fork
//! with the release's wasm swapped in, e.g.
//! `npx @acala-network/chopsticks --endpoint <rpc> --wasm-override <wasm> --allow-unresolved-imports`
//! (the imports are host functions the fork's executor may lack; reading the
//! metadata calls none of them).
//!
//! Two shapes are derived from a recorded blob in code, so what differs is
//! written down beside them: [`People::ConsumersOnly`], which no chain runs
//! yet, and [`AssetHub::LimitsInStorage`], the gateway limits in an `Optional`
//! storage entry left unset, where the recorded runtime's entry falls back to
//! a default. Add a fixture only when a test needs a shape the others lack.

mod derive;
mod fixtures;
pub mod mock;
mod version;

pub use fixtures::{AssetHub, People};
pub use version::RuntimeVersion;
