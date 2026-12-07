// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use subxt::{
    dynamic::{self, Value},
    tx::DynamicPayload,
    utils::H160,
};

use crate::chain::attest::PayloadVersion;
use crate::chain::outbox::Reservation;

pub(super) fn build_registration_tx(
    r: &Reservation,
    candidate: &[u8; 32],
    proxy_for: Option<&[u8; 32]>,
) -> DynamicPayload<Vec<Value>> {
    match proxy_for {
        Some(real) => {
            let args = vec![
                // real: MultiAddress::Id(attester authority)
                Value::unnamed_variant("Id", [Value::from_bytes(real)]),
                // force_proxy_type: Option<ProxyType> = None (any granted type)
                Value::unnamed_variant("None", []),
                attest_call(r, candidate),
            ];
            dynamic::tx("Proxy", "proxy", args)
        }
        None => dynamic::tx("PeopleLite", "attest", attest_args(r, candidate)),
    }
}

pub(super) fn build_registration_batch_tx(
    rows: &[(&Reservation, [u8; 32])],
    proxy_for: Option<&[u8; 32]>,
) -> DynamicPayload<Vec<Value>> {
    let calls = Value::unnamed_composite(
        rows.iter()
            .map(|(r, candidate)| attest_call(r, candidate))
            .collect::<Vec<_>>(),
    );
    match proxy_for {
        Some(real) => dynamic::tx(
            "Proxy",
            "proxy",
            vec![
                Value::unnamed_variant("Id", [Value::from_bytes(real)]),
                Value::unnamed_variant("None", []),
                force_batch_call(calls),
            ],
        ),
        None => dynamic::tx("Utility", "force_batch", vec![calls]),
    }
}

fn force_batch_call(calls: Value) -> Value {
    Value::unnamed_variant("Utility", [Value::unnamed_variant("force_batch", [calls])])
}

pub(super) fn build_reserve_name_tx(
    r: &Reservation,
    candidate: &[u8; 32],
    proxy_for: Option<&[u8; 32]>,
) -> DynamicPayload<Vec<Value>> {
    match proxy_for {
        Some(real) => {
            let args = vec![
                Value::unnamed_variant("Id", [Value::from_bytes(real)]),
                Value::unnamed_variant("None", []),
                reserve_name_call(r, candidate),
            ];
            dynamic::tx("Proxy", "proxy", args)
        }
        None => dynamic::tx(
            "DotnsGateway",
            "reserve_name",
            reserve_name_args(r, candidate),
        ),
    }
}
pub(super) fn build_reserve_name_batch_tx(
    rows: &[(&Reservation, [u8; 32])],
    proxy_for: Option<&[u8; 32]>,
) -> DynamicPayload<Vec<Value>> {
    let calls = Value::unnamed_composite(
        rows.iter()
            .map(|(r, candidate)| reserve_name_call(r, candidate))
            .collect::<Vec<_>>(),
    );
    match proxy_for {
        Some(real) => dynamic::tx(
            "Proxy",
            "proxy",
            vec![
                Value::unnamed_variant("Id", [Value::from_bytes(real)]),
                Value::unnamed_variant("None", []),
                force_batch_call(calls),
            ],
        ),
        None => dynamic::tx("Utility", "force_batch", vec![calls]),
    }
}

fn reserve_name_call(r: &Reservation, candidate: &[u8; 32]) -> Value {
    Value::unnamed_variant(
        "DotnsGateway",
        [Value::unnamed_variant(
            "reserve_name",
            reserve_name_args(r, candidate),
        )],
    )
}

fn reserve_name_args(r: &Reservation, candidate: &[u8; 32]) -> Vec<Value> {
    let reserved_base_label = match &r.reserved_username {
        Some(name) => Value::unnamed_variant("Some", [Value::from_bytes(name.as_bytes())]),
        None => Value::unnamed_variant("None", []),
    };
    vec![
        Value::from_bytes(candidate),
        sr25519_signature(r.dotns_signature.as_deref().unwrap_or_default()),
        Value::from_bytes(r.full_username.as_bytes()),
        Value::from_bytes(&r.identifier_key),
        reserved_base_label,
        Value::u128(u128::from(
            r.dotns_signed_at.unwrap_or_default().unsigned_abs(),
        )),
    ]
}

fn attest_call(r: &Reservation, candidate: &[u8; 32]) -> Value {
    Value::unnamed_variant(
        "PeopleLite",
        [Value::unnamed_variant("attest", attest_args(r, candidate))],
    )
}

/// `attest`'s arguments in the shape the row's payload version was signed for.
///
/// The People gate passes a row only when its payload version is the one the
/// live runtime's `attest` shape takes (`chain::attest`), so the version
/// decides the shape here. A version the gate would refuse never gets here.
fn attest_args(r: &Reservation, candidate: &[u8; 32]) -> Vec<Value> {
    let mut consumer = vec![
        (
            "signature".to_string(),
            sr25519_signature(&r.consumer_registration_signature),
        ),
        ("account".to_string(), Value::from_bytes(candidate)),
        (
            "identifier_key".to_string(),
            Value::from_bytes(&r.identifier_key),
        ),
    ];
    match PayloadVersion::try_from(r.payload_version) {
        Ok(PayloadVersion::V2) => {}
        // The gate refuses a version it does not know, so only format 1 takes
        // the `Err` arm here; it keeps the shape this builder always had.
        Ok(PayloadVersion::V1) | Err(_) => {
            let reserved_username = match &r.reserved_username {
                Some(name) => Value::unnamed_variant("Some", [Value::from_bytes(name.as_bytes())]),
                None => Value::unnamed_variant("None", []),
            };
            consumer.extend([
                (
                    "username".to_string(),
                    Value::from_bytes(r.full_username.as_bytes()),
                ),
                ("reserved_username".to_string(), reserved_username),
            ]);
        }
    }
    let consumer = Value::named_composite(consumer);
    vec![
        Value::from_bytes(candidate),
        sr25519_signature(&r.candidate_signature),
        Value::from_bytes(&r.ring_vrf_key),
        Value::from_bytes(&r.proof_of_ownership),
        Value::unnamed_variant("Some", [consumer]),
    ]
}

fn sr25519_signature(bytes: &[u8]) -> Value {
    Value::unnamed_variant("Sr25519", [Value::from_bytes(bytes)])
}

/// One `Revive.call` from the signer, with no value transferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ContractCall<'a> {
    /// The contract called.
    pub dest: H160,
    /// The `(ref_time, proof_size)` weight limit.
    pub weight_limit: (u64, u64),
    /// The most storage deposit the call may charge, in planck.
    pub storage_deposit_limit: u128,
    /// The ABI calldata.
    pub data: &'a [u8],
}

/// `Utility.force_batch` of `calls`, each a `Revive.call` from the signer
/// itself, never proxied: the signer pays for them.
pub(super) fn build_contract_batch_tx(calls: &[ContractCall<'_>]) -> DynamicPayload<Vec<Value>> {
    let calls = Value::unnamed_composite(calls.iter().map(revive_call).collect::<Vec<_>>());
    dynamic::tx("Utility", "force_batch", vec![calls])
}

/// `Revive.map_account`, which pallet-revive requires of a signed origin before
/// it can call a contract.
pub(super) fn build_map_account_tx() -> DynamicPayload<Vec<Value>> {
    dynamic::tx("Revive", "map_account", Vec::new())
}

fn revive_call(call: &ContractCall<'_>) -> Value {
    let (ref_time, proof_size) = call.weight_limit;
    Value::unnamed_variant(
        "Revive",
        [Value::unnamed_variant(
            "call",
            [
                Value::from_bytes(call.dest.as_bytes()),
                Value::u128(0),
                Value::named_composite([
                    ("ref_time", Value::u128(u128::from(ref_time))),
                    ("proof_size", Value::u128(u128::from(proof_size))),
                ]),
                Value::u128(call.storage_deposit_limit),
                Value::from_bytes(call.data),
            ],
        )],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::attest::AttestShape;
    use crate::chain::writer::fixtures::*;
    use chain_fixtures::{AssetHub, People};

    #[test]
    fn a_single_row_set_submits_a_bare_attest() {
        let reservation = reservation();
        let candidate = [7; 32];
        let payload = build_registration_tx(&reservation, &candidate, None);

        assert_eq!(payload.pallet_name(), "PeopleLite");
        assert_eq!(payload.call_name(), "attest");
        assert_eq!(payload.call_data(), &attest_args(&reservation, &candidate));
    }

    #[test]
    fn a_multi_row_batch_is_a_force_batch_of_attests_in_claim_order() {
        let (first, second) = (reservation(), other_reservation());
        let (a, b) = ([7; 32], [8; 32]);
        let rows = [(&first, a), (&second, b)];
        let payload = build_registration_batch_tx(&rows, None);

        assert_eq!(payload.pallet_name(), "Utility");
        assert_eq!(payload.call_name(), "force_batch");
        assert_eq!(payload.call_data().len(), 1);
        assert_eq!(
            payload.call_data()[0],
            Value::unnamed_composite([attest_call(&first, &a), attest_call(&second, &b)])
        );
    }

    #[test]
    fn a_proxied_batch_wraps_the_force_batch() {
        let (first, second) = (reservation(), other_reservation());
        let (a, b) = ([7; 32], [8; 32]);
        let rows = [(&first, a), (&second, b)];
        let payload = build_registration_batch_tx(&rows, Some(&[9; 32]));

        assert_eq!(payload.pallet_name(), "Proxy");
        assert_eq!(payload.call_name(), "proxy");
        assert_eq!(
            payload.call_data()[2],
            force_batch_call(Value::unnamed_composite([
                attest_call(&first, &a),
                attest_call(&second, &b)
            ]))
        );
    }

    #[test]
    fn proxied_registration_wraps_attest_directly() {
        let reservation = reservation();
        let candidate = [7; 32];
        let proxy_for = [8; 32];
        let payload = build_registration_tx(&reservation, &candidate, Some(&proxy_for));

        assert_eq!(payload.pallet_name(), "Proxy");
        assert_eq!(payload.call_name(), "proxy");
        assert_eq!(
            payload.call_data()[2],
            attest_call(&reservation, &candidate)
        );
    }

    #[test]
    fn direct_mode_submits_attest_unwrapped() {
        let reservation = reservation();
        let candidate = [7; 32];
        let payload = build_registration_tx(&reservation, &candidate, None);

        assert_eq!(payload.pallet_name(), "PeopleLite");
        assert_eq!(payload.call_name(), "attest");
    }

    #[test]
    fn direct_reservation_targets_the_gateway_pallet() {
        let (r, candidate, _) = signed_reservation();
        let payload = build_reserve_name_tx(&r, &candidate, None);

        assert_eq!(payload.pallet_name(), "DotnsGateway");
        assert_eq!(payload.call_name(), "reserve_name");
        assert_eq!(payload.call_data(), &reserve_name_args(&r, &candidate));
    }

    #[test]
    fn a_multi_row_dotns_batch_is_a_force_batch_of_reserve_names() {
        let (first, candidate, _) = signed_reservation();
        let mut second = first.clone();
        second.id = 2;
        second.full_username = "second.07".to_string();
        let rows = [(&first, candidate), (&second, candidate)];

        let direct = build_reserve_name_batch_tx(&rows, None);
        assert_eq!(direct.pallet_name(), "Utility");
        assert_eq!(direct.call_name(), "force_batch");
        assert_eq!(
            direct.call_data()[0],
            Value::unnamed_composite([
                reserve_name_call(&first, &candidate),
                reserve_name_call(&second, &candidate)
            ])
        );

        let proxied = build_reserve_name_batch_tx(&rows, Some(&[9; 32]));
        assert_eq!(proxied.pallet_name(), "Proxy");
        assert_eq!(proxied.call_name(), "proxy");
        assert_eq!(
            proxied.call_data()[2],
            force_batch_call(direct.call_data()[0].clone())
        );
    }

    #[test]
    fn proxied_reservation_wraps_reserve_name_directly() {
        let (r, candidate, _) = signed_reservation();
        let proxy_for = [8; 32];
        let payload = build_reserve_name_tx(&r, &candidate, Some(&proxy_for));

        assert_eq!(payload.pallet_name(), "Proxy");
        assert_eq!(payload.call_name(), "proxy");
        assert_eq!(
            payload.call_data()[2],
            Value::unnamed_variant(
                "DotnsGateway",
                [Value::unnamed_variant(
                    "reserve_name",
                    reserve_name_args(&r, &candidate)
                )]
            )
        );
    }

    /// The field names of the consumer registration `attest_args` builds.
    fn consumer_fields(r: &Reservation) -> Vec<String> {
        use subxt::ext::scale_value::{Composite, ValueDef, Variant};

        let args: Vec<Value> = attest_args(r, &[7; 32]);
        let ValueDef::Variant(Variant { name, values }) = &args[4].value else {
            panic!("consumer registration is not an Option");
        };
        assert_eq!(name, "Some", "attest always enrols the consumer");
        let Composite::Unnamed(inner) = values else {
            panic!("Some carries no value");
        };
        let ValueDef::Composite(Composite::Named(fields)) = &inner[0].value else {
            panic!("consumer registration is not a named struct");
        };
        fields.iter().map(|(name, _)| name.clone()).collect()
    }

    #[test]
    fn a_version_one_row_sends_the_username() {
        let reservation = reservation();
        assert_eq!(
            reservation.payload_version, 1,
            "the fixture is a format-1 row"
        );
        assert_eq!(
            consumer_fields(&reservation),
            [
                "signature",
                "account",
                "identifier_key",
                "username",
                "reserved_username"
            ],
            "format 1 builds the consumer struct that carries the username and reserved name"
        );
    }

    #[test]
    fn a_version_two_row_sends_no_username() {
        let mut reservation = other_reservation();
        reservation.payload_version = 2;
        // The reserved name stays on the row for the dotNS lane, but `attest`
        // no longer takes it.
        assert!(
            reservation.reserved_username.is_some(),
            "the fixture must carry a reserved name for this test to mean anything"
        );
        assert_eq!(
            consumer_fields(&reservation),
            ["signature", "account", "identifier_key"],
            "format 2 builds the consumer struct without the username or reserved name"
        );
    }

    /// `payload` encoded as call data against `metadata`, as subxt encodes it
    /// when it signs.
    fn encoded(
        payload: &impl subxt::tx::Payload,
        metadata: &subxt::Metadata,
    ) -> Result<Vec<u8>, String> {
        subxt::ext::frame_decode::extrinsics::encode_call_data(
            payload.pallet_name(),
            payload.call_name(),
            payload.call_data(),
            metadata,
            metadata.types(),
        )
        .map_err(|error| error.to_string())
    }

    /// The bare, proxied, batched and proxied-batch forms of a registration
    /// for `rows`.
    fn registration_forms(rows: &[(&Reservation, [u8; 32])]) -> Vec<DynamicPayload<Vec<Value>>> {
        let (first, candidate) = rows[0];
        vec![
            build_registration_tx(first, &candidate, None),
            build_registration_tx(first, &candidate, Some(&[9; 32])),
            build_registration_batch_tx(rows, None),
            build_registration_batch_tx(rows, Some(&[9; 32])),
        ]
    }

    #[test]
    fn every_registration_form_encodes_against_each_people_runtime_in_its_format() {
        for fixture in People::ALL {
            let metadata = fixture.metadata();
            let format = AttestShape::try_from(&*metadata)
                .expect("every fixture has a known attest shape")
                .payload_version();
            let (mut first, mut second) = (reservation(), other_reservation());
            first.payload_version = format.into();
            second.payload_version = format.into();
            for payload in registration_forms(&[(&first, [7; 32]), (&second, [8; 32])]) {
                encoded(&payload, &metadata).unwrap_or_else(|error| {
                    panic!(
                        "{fixture:?}, {}.{}: {error}",
                        payload.pallet_name(),
                        payload.call_name()
                    )
                });
            }
        }
    }

    #[test]
    fn a_format_two_row_does_not_encode_where_attest_takes_the_device_name() {
        let mut row = reservation();
        row.payload_version = 2;
        let payload = build_registration_tx(&row, &[7; 32], None);
        assert!(encoded(&payload, &People::NextPeoplePaseo3006000.metadata()).is_err());
    }

    /// Encoding matches struct fields by name and drops the ones the runtime
    /// does not declare, so a format-1 row encodes against a runtime that
    /// keeps consumers only, as a format-2 call without the device name. The
    /// consumer signature covers the device name, so the runtime would reject
    /// it: the writer has to pick the format from the runtime's `attest` shape
    /// (`AttestShape`), since encoding will not catch the mismatch.
    #[test]
    fn a_format_one_row_loses_the_device_name_where_attest_does_not_take_it() {
        let metadata = People::ConsumersOnly.metadata();
        let mut row = reservation();
        let format_one = encoded(&build_registration_tx(&row, &[7; 32], None), &metadata)
            .expect("extra fields are dropped, not refused");
        row.payload_version = 2;
        let format_two = encoded(&build_registration_tx(&row, &[7; 32], None), &metadata)
            .expect("the runtime's own format");
        assert_eq!(format_one, format_two);
    }

    #[test]
    fn every_reservation_form_encodes_against_each_asset_hub_runtime() {
        let (first, candidate, _) = signed_reservation();
        let mut second = first.clone();
        second.full_username = "second.07".to_string();
        let rows = [(&first, candidate), (&second, candidate)];
        let forms = [
            build_reserve_name_tx(&first, &candidate, None),
            build_reserve_name_tx(&first, &candidate, Some(&[9; 32])),
            build_reserve_name_batch_tx(&rows, None),
            build_reserve_name_batch_tx(&rows, Some(&[9; 32])),
            build_contract_batch_tx(&[ContractCall {
                dest: H160::repeat_byte(7),
                weight_limit: (10, 20),
                storage_deposit_limit: 30,
                data: &[1, 2, 3],
            }]),
        ];
        for fixture in AssetHub::ALL {
            let metadata = fixture.metadata();
            for payload in &forms {
                encoded(payload, &metadata).unwrap_or_else(|error| {
                    panic!(
                        "{fixture:?}, {}.{}: {error}",
                        payload.pallet_name(),
                        payload.call_name()
                    )
                });
            }
        }
    }

    #[test]
    fn a_contract_batch_is_a_force_batch_of_revive_calls() {
        let data = [1, 2, 3];
        let call = ContractCall {
            dest: H160::repeat_byte(7),
            weight_limit: (10, 20),
            storage_deposit_limit: 30,
            data: &data,
        };

        let payload = build_contract_batch_tx(&[call, call]);

        assert_eq!(payload.pallet_name(), "Utility", "never proxied");
        assert_eq!(
            payload.call_name(),
            "force_batch",
            "one item failing spares the rest"
        );
        assert_eq!(
            payload.call_data(),
            &vec![Value::unnamed_composite([
                revive_call(&call),
                revive_call(&call)
            ])],
            "one Revive.call per settlement, in order"
        );
    }
}
