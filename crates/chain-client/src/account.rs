// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use anyhow::Context as _;
use subxt::dynamic::{At as _, Value};
use subxt::utils::AccountId32;
use subxt::OnlineClient;

/// Free balance of `account` at `client`'s current block, `0` when the account
/// does not exist. Read by name: `System::Account`'s `data.free`, whatever the
/// rest of the record holds. `chain_types::contract::ACCOUNT_TYPES` refuses a
/// runtime this cannot read.
pub async fn free_balance<C: subxt::Config>(
    client: &OnlineClient<C>,
    account: [u8; 32],
) -> anyhow::Result<u128> {
    let at = client.at_current_block().await?;
    let address = subxt::dynamic::storage::<_, Value>("System", "Account");
    let Some(info) = at
        .storage()
        .try_fetch(address, (AccountId32(account),))
        .await?
    else {
        return Ok(0);
    };
    info.decode()?
        .at("data")
        .and_then(|data| data.at("free"))
        .and_then(|free| free.as_u128())
        .context("System::Account has no data.free field")
}
