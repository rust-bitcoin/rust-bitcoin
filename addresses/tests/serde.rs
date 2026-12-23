// SPDX-License-Identifier: CC0-1.0

//! Regression tests for address serde encodings.

#![cfg(feature = "serde")]

use bincode::serialize;
#[cfg(feature = "alloc")]
use bitcoin_addresses::NetworkUnchecked;
use bitcoin_addresses::{Address, AddressParams};
use crypto::key::LegacyPublicKey;
#[cfg(feature = "alloc")]
use primitives::ScriptPubKeyBuf;

#[test]
fn serde_regression_address() {
    let s = include_str!("data/serde/public_key_hex");
    let pk = s.trim().parse::<LegacyPublicKey>().unwrap();
    let addr = Address::p2pkh(pk, AddressParams::MAINNET);

    let got = serialize(&addr).unwrap();
    let want = include_bytes!("data/serde/address_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
#[cfg(feature = "alloc")]
fn json_serialize() {
    let addr = "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".parse::<Address<_>>().unwrap().assume_checked();
    let json = serde_json::to_value(addr).unwrap();
    assert_eq!(json, serde_json::Value::String("132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".to_owned()));
    let into: Address = serde_json::from_value::<Address<_>>(json).unwrap().assume_checked();
    assert_eq!(addr.to_string(), into.to_string());
    assert_eq!(
        into.script_pubkey(),
        ScriptPubKeyBuf::from_hex_no_length_prefix(
            "76a914162c5ea71c0b23f5b9022ef047c4a86470a5b07088ac"
        )
        .unwrap()
    );

    let addr = "33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k".parse::<Address<_>>().unwrap().assume_checked();
    let json = serde_json::to_value(addr).unwrap();
    assert_eq!(json, serde_json::Value::String("33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k".to_owned()));
    let into: Address = serde_json::from_value::<Address<_>>(json).unwrap().assume_checked();
    assert_eq!(addr.to_string(), into.to_string());
    assert_eq!(
        into.script_pubkey(),
        ScriptPubKeyBuf::from_hex_no_length_prefix(
            "a914162c5ea71c0b23f5b9022ef047c4a86470a5b07087"
        )
        .unwrap()
    );

    let addr: Address<NetworkUnchecked> =
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"
            .parse::<Address<_>>()
            .unwrap();
    let json = serde_json::to_value(addr).unwrap();
    assert_eq!(
        json,
        serde_json::Value::String(
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7".to_owned()
        )
    );

    let addr = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"
        .parse::<Address<_>>()
        .unwrap()
        .assume_checked();
    let json = serde_json::to_value(addr).unwrap();
    assert_eq!(
        json,
        serde_json::Value::String(
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7".to_owned()
        )
    );
    let into: Address = serde_json::from_value::<Address<_>>(json).unwrap().assume_checked();
    assert_eq!(addr.to_string(), into.to_string());
    assert_eq!(
        into.script_pubkey(),
        ScriptPubKeyBuf::from_hex_no_length_prefix(
            "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
        )
        .unwrap()
    );

    let addr = "bcrt1q2nfxmhd4n3c8834pj72xagvyr9gl57n5r94fsl"
        .parse::<Address<_>>()
        .unwrap()
        .assume_checked();
    let json = serde_json::to_value(addr).unwrap();
    assert_eq!(
        json,
        serde_json::Value::String("bcrt1q2nfxmhd4n3c8834pj72xagvyr9gl57n5r94fsl".to_owned())
    );
    let into: Address = serde_json::from_value::<Address<_>>(json).unwrap().assume_checked();
    assert_eq!(addr.to_string(), into.to_string());
    assert_eq!(
        into.script_pubkey(),
        ScriptPubKeyBuf::from_hex_no_length_prefix("001454d26dddb59c7073c6a197946ea1841951fa7a74")
            .unwrap()
    );
}
