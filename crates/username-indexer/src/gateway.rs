// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! The `DotnsGateway` pallet on Asset Hub, the indexer's source.
//!
//! Every device name is issued through the gateway, which records each
//! account's labels in `AccountNames` (`account → {lite, full}`, each with the
//! chat key the contracts hold) and announces every write with `NameReserved`
//! or `NameRegistered`. Once the People runtime stops keeping usernames, this
//! is the one place they live.
//!
//! No Asset Hub API is generated: these types decode dynamically against the
//! connected runtime's metadata, naming only the fields the indexer reads.

use chain_types::contract::{Contract, Item, Requirement};
use subxt::ext::scale_decode::DecodeAsType;
use subxt::storage::DynamicAddress;
use subxt::utils::AccountId32;

use crate::projection::{self, AssignedUsername, DecodeError};

/// The pallet this module reads.
const PALLET: &str = "DotnsGateway";

/// What the indexer relies on in the Asset Hub runtime, checked when it
/// connects (see [`chain_types::contract`]): the record it projects, and the
/// events that announce a change to it.
pub const CONTRACT: Contract = Contract {
    chain: "Asset Hub",
    requirements: &[
        Requirement::One(Item::storage(PALLET, "AccountNames", 1)),
        Requirement::One(Item::storage("System", "Events", 0)),
        Requirement::One(Item::event(PALLET, "NameReserved")),
        Requirement::One(Item::event(PALLET, "NameRegistered")),
    ],
};

/// `DotnsGateway::AccountNames`, keyed by account.
pub(crate) fn account_names() -> DynamicAddress<(AccountId32,), AccountNameRecord> {
    subxt::dynamic::storage(PALLET, "AccountNames")
}

/// `DotnsGateway::AccountNames`'s value: the labels one account holds.
#[derive(Debug, Clone, PartialEq, Eq, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
pub(crate) struct AccountNameRecord {
    /// The account's device-name label, `<base>.<digits>`. One at most: a
    /// gateway runtime with `AccountAlreadyHasDeviceName` rejects a second
    /// `reserve_name` for the candidate. One without it accepts it and
    /// overwrites this field, leaving the earlier label only in
    /// `LiteLabelOwner`; device-attestation gives an account one name.
    pub lite: Option<NameEntry>,
    /// The registered full-person label.
    pub full: Option<NameEntry>,
}

/// One label and the chat key the contracts hold for it.
#[derive(Debug, Clone, PartialEq, Eq, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
pub(crate) struct NameEntry {
    /// The label's bytes.
    pub label: Vec<u8>,
    /// The ECDH chat key, `None` when the pallet never saw it.
    pub chat: Option<[u8; 65]>,
}

/// The field of `NameReserved` the indexer reads.
#[derive(Debug, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
struct NameReserved {
    candidate: AccountId32,
}

/// The field of `NameRegistered` the indexer reads.
#[derive(Debug, DecodeAsType)]
#[decode_as_type(crate_path = "subxt::ext::scale_decode")]
struct NameRegistered {
    account: AccountId32,
}

/// Why an account's labels make no projection row.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Unindexable {
    /// The account holds no device-name label, only a full one.
    #[error("the account holds no device-name label")]
    NoLite,
    /// Neither label carries a chat key, which the row requires.
    #[error("no label carries a chat key")]
    NoChatKey,
    /// A label is malformed.
    #[error(transparent)]
    Malformed(#[from] DecodeError),
}

/// The projection row for `account`'s labels.
///
/// The device-name label is the username, and the full label shadows it for display,
/// as on People. The chat key is the identifier key DUB registered with: the
/// device-name label's, or the full label's when the device-name one was never recorded.
pub(crate) fn assigned_username(
    account: [u8; 32],
    record: AccountNameRecord,
    ss58_prefix: u16,
    snapshot_hash: [u8; 32],
    snapshot_number: u64,
) -> Result<AssignedUsername, Unindexable> {
    let Some(lite) = record.lite else {
        return Err(Unindexable::NoLite);
    };
    let chat = lite
        .chat
        .or_else(|| record.full.as_ref().and_then(|full| full.chat))
        .ok_or(Unindexable::NoChatKey)?;
    Ok(projection::decode_username(
        account,
        chat,
        lite.label,
        record.full.map(|full| full.label),
        ss58_prefix,
        snapshot_hash,
        snapshot_number,
    )?)
}

/// The accounts a block's gateway events name, in event order.
pub(crate) fn accounts_from_events<T: subxt::Config>(
    events: &subxt::events::Events<T>,
) -> Result<Vec<[u8; 32]>, Box<subxt::error::EventsError>> {
    let mut accounts = Vec::new();
    for event in events.iter() {
        let event = event.map_err(Box::new)?;
        if event.pallet_name() != PALLET {
            continue;
        }
        match event.event_name() {
            "NameReserved" => {
                let reserved: NameReserved =
                    event.decode_fields_unchecked_as().map_err(Box::new)?;
                accounts.push(reserved.candidate.0);
            }
            "NameRegistered" => {
                let registered: NameRegistered =
                    event.decode_fields_unchecked_as().map_err(Box::new)?;
                accounts.push(registered.account.0);
            }
            _ => {}
        }
    }
    Ok(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_asset_hub_runtime_meets_the_contract() {
        for fixture in chain_fixtures::AssetHub::ALL {
            CONTRACT
                .check(&fixture.metadata())
                .unwrap_or_else(|error| panic!("{fixture:?}: {error}"));
        }
        CONTRACT
            .check(&chain_types::asset_hub::metadata_arc())
            .unwrap_or_else(|error| panic!("vendored: {error}"));
    }

    fn entry(label: &str, chat: Option<u8>) -> NameEntry {
        NameEntry {
            label: label.as_bytes().to_vec(),
            chat: chat.map(|byte| [byte; 65]),
        }
    }

    fn row(record: AccountNameRecord) -> Result<AssignedUsername, Unindexable> {
        assigned_username([1; 32], record, 42, [3; 32], 7)
    }

    #[test]
    fn a_lite_label_is_the_username_and_its_chat_key_the_identifier() {
        let record = row(AccountNameRecord {
            lite: Some(entry("alicex.07", Some(0))),
            full: None,
        })
        .expect("a row");
        assert_eq!(record.lite_username, "alicex.07", "the device-name label");
        assert_eq!(record.display_username, "alicex.07", "shown as itself");
        assert_eq!(
            record.identifier_key, [0; 65],
            "the device-name label's chat key"
        );
    }

    #[test]
    fn a_full_label_shadows_the_lite_one() {
        let record = row(AccountNameRecord {
            lite: Some(entry("alicex.07", Some(0))),
            full: Some(entry("alice", Some(9))),
        })
        .expect("a row");
        assert_eq!(record.full_username.as_deref(), Some("alice"), "kept");
        assert_eq!(record.display_username, "alice", "shown instead");
        assert_eq!(
            record.identifier_key, [0; 65],
            "still the device-name label's key"
        );
    }

    #[test]
    fn the_full_labels_chat_key_stands_in_for_a_missing_lite_one() {
        let record = row(AccountNameRecord {
            lite: Some(entry("alicex.07", None)),
            full: Some(entry("alice", Some(9))),
        })
        .expect("a row");
        assert_eq!(record.identifier_key, [9; 65], "the full label's key");
    }

    #[test]
    fn records_a_row_cannot_hold_are_unindexable() {
        assert_eq!(
            row(AccountNameRecord {
                lite: None,
                full: Some(entry("alice", Some(9))),
            }),
            Err(Unindexable::NoLite),
            "a full-only account has no device name"
        );
        assert_eq!(
            row(AccountNameRecord {
                lite: Some(entry("alicex.07", None)),
                full: None,
            }),
            Err(Unindexable::NoChatKey),
            "the row requires an identifier key"
        );
        assert_eq!(
            row(AccountNameRecord {
                lite: Some(entry("alicex", Some(0))),
                full: None,
            }),
            Err(Unindexable::Malformed(DecodeError::LiteFormat)),
            "a device-name label needs its digits"
        );
    }

    /// A block's `System::Events` bytes: each record in the `ApplyExtrinsic(0)`
    /// phase with no topics, its event encoded against the vendored Asset Hub
    /// metadata's `RuntimeEvent` by pallet, variant and field name, so a
    /// rename in a refreshed blob fails here rather than on a live chain.
    fn recorded_events(metadata: &subxt::Metadata, events: Vec<subxt::dynamic::Value>) -> Vec<u8> {
        use subxt::ext::codec::{Compact, Encode};
        use subxt::ext::scale_encode::EncodeAsType;

        let event_ty = metadata.outer_enums().event_enum_ty();
        let mut bytes = Compact(u32::try_from(events.len()).expect("a few events")).encode();
        for event in events {
            bytes.push(0); // Phase::ApplyExtrinsic
            0_u32.encode_to(&mut bytes);
            event
                .encode_as_type_to(event_ty, metadata.types(), &mut bytes)
                .expect("the event encodes against the vendored metadata");
            Compact(0_u32).encode_to(&mut bytes); // topics
        }
        bytes
    }

    fn account(byte: u8) -> subxt::dynamic::Value {
        subxt::dynamic::Value::from_bytes([byte; 32])
    }

    fn label(text: &str) -> subxt::dynamic::Value {
        subxt::dynamic::Value::from_bytes(text.as_bytes())
    }

    #[test]
    fn accounts_from_events_reads_each_runtimes_gateway_events() {
        for fixture in chain_fixtures::AssetHub::ALL {
            accounts_from_events_reads_the_gateway_events_of(fixture);
        }
    }

    fn accounts_from_events_reads_the_gateway_events_of(fixture: chain_fixtures::AssetHub) {
        use subxt::dynamic::Value;

        let metadata = fixture.metadata();
        let bytes = recorded_events(
            &metadata,
            vec![
                Value::unnamed_variant(
                    "System",
                    [Value::named_variant(
                        "NewAccount",
                        [("account", account(9))],
                    )],
                ),
                Value::unnamed_variant(
                    PALLET,
                    [Value::named_variant(
                        "NameReserved",
                        [
                            ("candidate", account(1)),
                            ("attester", account(8)),
                            ("lite_label", label("alicex.07")),
                            ("chat_key", Value::from_bytes([4; 65])),
                            ("reserved_base_label", Value::unnamed_variant("None", [])),
                        ],
                    )],
                ),
                Value::unnamed_variant(
                    PALLET,
                    [Value::named_variant(
                        "NameRegistered",
                        [
                            ("alias", Value::from_bytes([5; 32])),
                            ("account", account(2)),
                            ("label", label("alice")),
                            (
                                "link",
                                Value::unnamed_variant("LiteUsername", [label("alicex.07")]),
                            ),
                        ],
                    )],
                ),
            ],
        );

        let config = subxt::PolkadotConfig::builder()
            .use_historic_types(false)
            .set_spec_version_for_block_ranges([subxt::config::substrate::SpecVersionForRange {
                block_range: 0..u64::MAX,
                spec_version: 0,
                transaction_version: 0,
            }])
            .set_metadata_for_spec_versions([(0, metadata)])
            .build();
        let client = subxt::OfflineClient::new_with_config(config);
        let at = client.at_block(0_u64).expect("an offline block");
        let events = at.events().from_bytes(bytes);

        assert_eq!(
            accounts_from_events(&events).unwrap_or_else(|error| panic!("{fixture:?}: {error}")),
            vec![[1; 32], [2; 32]],
            "{fixture:?}: the reserved candidate then the registered account; other pallets skipped"
        );
    }

    /// Reads a page of `AccountNames` and scans recent blocks for gateway
    /// events on a live Asset Hub, decoding both with these types. Either may
    /// be empty on a quiet network; anything read that does not decode fails
    /// the test.
    #[tokio::test]
    #[ignore = "requires a reachable Asset Hub RPC (ASSET_HUB_RPC_URL, or the Paseo default); \
                run with --ignored"]
    async fn live_account_names_and_events_decode() {
        let url = std::env::var("ASSET_HUB_RPC_URL")
            .unwrap_or_else(|_| "wss://paseo-asset-hub-next-rpc.polkadot.io".to_string());
        let chain = crate::chain::AssetHubChain::connect(&url, 100, 42)
            .await
            .expect("live Asset Hub RPC");
        let at = chain.online().at_current_block().await.expect("a block");

        let mut entries = at
            .storage()
            .entry(account_names())
            .expect("the entry")
            .iter(())
            .await
            .expect("an iterator");
        let (mut rows, mut unindexable) = (0_u32, 0_u32);
        while let Some(entry) = entries.next().await {
            let entry = entry.expect("an entry");
            let (account,): (AccountId32,) =
                entry.key().and_then(|key| key.decode()).expect("a key");
            let names: AccountNameRecord = entry.value().decode().expect("a record");
            match assigned_username(account.0, names, 42, [0; 32], 0) {
                Ok(_) => rows += 1,
                Err(_) => unindexable += 1,
            }
            if rows + unindexable == 50 {
                break;
            }
        }

        let head = at.block_number();
        let mut named = 0;
        for number in head.saturating_sub(300)..=head {
            let block = chain.online().at_block(number).await.expect("a block");
            let events = block.events().fetch().await.expect("events");
            named += accounts_from_events(&events).expect("decodable").len();
        }
        println!("rows={rows} unindexable={unindexable} accounts_named_in_300_blocks={named}");
    }
}
