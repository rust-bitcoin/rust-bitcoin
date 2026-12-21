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
use serde_test::{
    assert_de_tokens, assert_de_tokens_error, Compact, Configure as _, Readable, Token,
};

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
    assert_de_tokens(&script.compact(), &[Token::Bytes(&[0, 1, 2])]);
}

#[test]
fn serde_borrowed_script_round_trip() {
    let script = ScriptSig::from_bytes(&[0u8, 1u8, 2u8]);
    let bytes = serialize(script).unwrap();

    assert_eq!(deserialize::<&ScriptSig>(&bytes).unwrap(), script);
}

#[test]
fn serde_scripts_report_type_mismatches() {
    assert_de_tokens_error::<Compact<&ScriptSig>>(
        &[Token::Bytes(&[0, 1, 2])],
        "invalid type: byte array, expected borrowed bytes",
    );
    assert_de_tokens_error::<Compact<ScriptSigBuf>>(
        &[Token::Unit],
        "invalid type: unit value, expected a script Vec<u8>",
    );
    assert_de_tokens_error::<Readable<ScriptSigBuf>>(
        &[Token::Unit],
        "invalid type: unit value, expected a script hex",
    );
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
    let txid_bytes = &[0x42; 32];
    let out_point = OutPoint { txid: Txid::from_byte_array(*txid_bytes), vout: 7 };
    assert_de_tokens(
        &out_point.compact(),
        &[
            Token::Map { len: Some(2) },
            Token::U64(0),
            Token::Bytes(txid_bytes),
            Token::U64(1),
            Token::U32(7),
            Token::MapEnd,
        ],
    );
}

#[test]
fn serde_out_point_reports_invalid_structure() {
    assert_de_tokens_error::<Compact<OutPoint>>(
        &[Token::Seq { len: Some(0) }, Token::SeqEnd],
        "invalid length 0, expected OutPoint struct with fields",
    );
    assert_de_tokens_error::<Compact<OutPoint>>(
        &[Token::Map { len: Some(1) }, Token::Unit],
        "invalid type: unit value, expected field identifier",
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

    let mut elements = vec![vec![0u8; 2_000_000], vec![0u8; 2_000_000]];
    let bytes = serialize(&elements).unwrap();
    let witness: Witness = deserialize(&bytes).unwrap();
    assert_eq!(witness.to_vec(), elements);

    elements[1].push(0);
    let bytes = serialize(&elements).unwrap();
    assert!(deserialize::<Witness>(&bytes).is_err());
}

#[test]
fn serde_witness_reports_non_sequence_input() {
    assert_de_tokens_error::<Readable<Witness>>(
        &[Token::Unit],
        "invalid type: unit value, expected a sequence of hex arrays",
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
