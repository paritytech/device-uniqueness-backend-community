// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use subxt::{utils::AccountId32, OnlineClient};

/// `account`'s remaining attestations at `client`'s current block: the
/// `AttestationAllowance` entry of `pallet` (`PeopleLite` on People,
/// `DotnsGateway` on Asset Hub), `0` when the entry is absent.
pub(crate) async fn attestation_allowance<C: subxt::Config>(
    client: &OnlineClient<C>,
    pallet: &str,
    account: [u8; 32],
) -> anyhow::Result<u32> {
    let at = client.at_current_block().await?;
    let address = subxt::dynamic::storage::<_, u32>(pallet, "AttestationAllowance");
    let allowance = at
        .storage()
        .try_fetch(address, (AccountId32(account),))
        .await?;
    match allowance {
        Some(value) => Ok(value.decode()?),
        None => Ok(0),
    }
}
