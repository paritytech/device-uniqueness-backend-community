// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use anyhow::Context as _;
use subxt::config::{HashFor, Header as _, RpcConfigFor};
use subxt_rpcs::LegacyRpcMethods;

/// The node's best block: its number and its canonical hash at that number.
/// Read over the legacy RPC, since an `OnlineClient` works at finalized blocks
/// only.
pub async fn best_head<C: subxt::Config>(
    rpc: &LegacyRpcMethods<RpcConfigFor<C>>,
) -> anyhow::Result<(u64, HashFor<C>)> {
    let header = rpc
        .chain_get_header(None)
        .await?
        .context("the node has no best block")?;
    let number = header.number();
    let hash = rpc
        .chain_get_block_hash(Some(number.into()))
        .await?
        .with_context(|| format!("no canonical block at best number {number}"))?;
    Ok((number, hash))
}
