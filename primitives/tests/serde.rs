// SPDX-License-Identifier: CC0-1.0

//! Regression tests for Serde encodings of primitives.

#![cfg(feature = "serde")]

use bincode::serialize;
use bitcoin_primitives::{OutPoint, ScriptSigBuf, Txid, Witness};

#[test]
fn outpoint_msgpack_round_trip() {
    let op = OutPoint { txid: Txid::from_byte_array([7u8; 32]), vout: 3 };
    let bytes = rmp_serde::to_vec(&op).unwrap();
    let back: OutPoint = rmp_serde::from_slice(&bytes).expect("a serialized OutPoint deserializes");
    assert_eq!(back, op);
}

#[test]
fn serde_regression_script() {
    let script = ScriptSigBuf::from(vec![0u8, 1u8, 2u8]);

    let got = serialize(&script).unwrap();
    let want = include_bytes!("data/serde/script_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
fn serde_regression_out_point() {
    let out_point = OutPoint {
        txid: "e567952fb6cc33857f392efa3a46c995a28f69cca4bb1b37e0204dab1ec7a389"
            .parse::<Txid>()
            .unwrap(),
        vout: 1,
    };

    let got = serialize(&out_point).unwrap();
    let want = include_bytes!("data/serde/out_point_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
fn serde_regression_witness() {
    let w0 =
        hex::decode_to_vec("03d2e15674941bad4a996372cb87e1856d3652606d98562fe39c5e9e7e413f2105")
            .unwrap();
    let w1 = hex::decode_to_vec("000000").unwrap();
    let vec = [w0, w1];
    let witness = Witness::from_slice(&vec);

    let got = serialize(&witness).unwrap();
    let want = include_bytes!("data/serde/witness_bincode") as &[_];
    assert_eq!(got, want);
}
