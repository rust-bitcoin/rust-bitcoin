// SPDX-License-Identifier: CC0-1.0

//! Regression tests for Serde encodings of primitives.

#![cfg(feature = "serde")]

use std::fmt::Debug;

use bincode::{deserialize, serialize};
use bitcoin_primitives::{OutPoint, ScriptSigBuf, Witness};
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
