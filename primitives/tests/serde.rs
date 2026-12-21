// SPDX-License-Identifier: CC0-1.0

//! Regression tests for Serde encodings of primitives.

#![cfg(feature = "serde")]

use std::fmt::Debug;

use bincode::{deserialize, serialize};
use bitcoin_primitives::merkle_tree::{TxMerkleNode, WitnessMerkleNode};
use bitcoin_primitives::script::{ScriptHash, WScriptHash};
use bitcoin_primitives::transaction::Ntxid;
use bitcoin_primitives::witness_version::WitnessVersion;
use bitcoin_primitives::{
    BlockHash, BlockVersion, OutPoint, ScriptSig, ScriptSigBuf, TransactionVersion, Txid, Witness,
    WitnessCommitment, Wtxid,
};
use hex::hex;
use serde::de::DeserializeOwned;
use serde::Serialize;

#[track_caller]
fn check_round_trip<T>(value: &T, expected_json: &str, expected_bytes: &[u8])
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let json = serde_json::to_string(value).unwrap();
    assert_eq!(json, expected_json);
    assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), value);

    let bytes = serialize(value).unwrap();
    assert_eq!(bytes, expected_bytes);
    assert_eq!(&deserialize::<T>(&bytes).unwrap(), value);
}

#[test]
fn serde_regression_script() {
    let script = ScriptSigBuf::from(vec![0u8, 1u8, 2u8]);
    check_round_trip(&script, r#""000102""#, include_bytes!("data/serde/script_bincode"));
}

#[test]
fn serde_borrowed_script_round_trip() {
    let script = ScriptSig::from_bytes(&[0u8, 1u8, 2u8]);
    let bytes = serialize(script).unwrap();

    assert_eq!(deserialize::<&ScriptSig>(&bytes).unwrap(), script);
}

#[test]
fn serde_regression_out_point() {
    let txid = "e567952fb6cc33857f392efa3a46c995a28f69cca4bb1b37e0204dab1ec7a389";
    let out_point = OutPoint { txid: txid.parse().unwrap(), vout: 1 };
    check_round_trip(
        &out_point,
        &format!(r#""{txid}:1""#),
        include_bytes!("data/serde/out_point_bincode"),
    );
}

#[test]
fn serde_regression_witness() {
    let w0 = "03d2e15674941bad4a996372cb87e1856d3652606d98562fe39c5e9e7e413f2105";
    let w1 = "000000";
    let witness =
        Witness::from_slice(&[hex::decode_to_vec(w0).unwrap(), hex::decode_to_vec(w1).unwrap()]);

    check_round_trip(
        &witness,
        &format!(r#"["{w0}","{w1}"]"#),
        include_bytes!("data/serde/witness_bincode"),
    );
}

#[test]
fn serde_sha256d_hash_round_trips() {
    let bytes = hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let json = r#""1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100""#;
    let encoded = serialize(bytes.as_slice()).unwrap();

    check_round_trip(&BlockHash::from_byte_array(bytes), json, &encoded);
    check_round_trip(&Ntxid::from_byte_array(bytes), json, &encoded);
    check_round_trip(&TxMerkleNode::from_byte_array(bytes), json, &encoded);
    check_round_trip(&Txid::from_byte_array(bytes), json, &encoded);
    check_round_trip(&WitnessCommitment::from_byte_array(bytes), json, &encoded);
    check_round_trip(&WitnessMerkleNode::from_byte_array(bytes), json, &encoded);
    check_round_trip(&Wtxid::from_byte_array(bytes), json, &encoded);
}

#[test]
fn serde_script_hash_round_trips() {
    let bytes = hex!("000102030405060708090a0b0c0d0e0f10111213");
    check_round_trip(
        &ScriptHash::from_byte_array(bytes),
        r#""000102030405060708090a0b0c0d0e0f10111213""#,
        &serialize(bytes.as_slice()).unwrap(),
    );

    let bytes = hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    check_round_trip(
        &WScriptHash::from_byte_array(bytes),
        r#""000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f""#,
        &serialize(bytes.as_slice()).unwrap(),
    );
}

#[test]
fn serde_version_round_trips() {
    let version = BlockVersion::from_consensus(-2);
    check_round_trip(&version, "-2", &(-2_i32).to_le_bytes());

    let version = TransactionVersion::maybe_non_standard(0x8000_0001);
    check_round_trip(&version, "2147483649", &0x8000_0001_u32.to_le_bytes());

    for version in 0u8..=16 {
        let witness_version = WitnessVersion::try_from(version).unwrap();
        check_round_trip(&witness_version, &version.to_string(), &[version]);
    }
}
