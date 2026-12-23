// SPDX-License-Identifier: CC0-1.0

//! Regression tests for BIP-0032 serde encodings.

#![cfg(feature = "serde")]

use bincode::serialize;
use bitcoin_key_expression::bip32::ChildNumber;
#[cfg(feature = "alloc")]
use bitcoin_key_expression::bip32::{Xpriv, Xpub};

#[test]
#[cfg(feature = "alloc")]
fn serde_regression_extended_priv_key() {
    let s = include_str!("data/serde/extended_priv_key");
    let key = s.trim().parse::<Xpriv>().unwrap();

    let got = serialize(&key).unwrap();
    let want = include_bytes!("data/serde/extended_priv_key_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
#[cfg(feature = "alloc")]
fn serde_regression_extended_pub_key() {
    let s = include_str!("data/serde/extended_pub_key");
    let key = s.trim().parse::<Xpub>().unwrap();

    let got = serialize(&key).unwrap();
    let want = include_bytes!("data/serde/extended_pub_key_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
fn serde_regression_child_number() {
    let num = ChildNumber::from_raw(0xDEAD_BEEF);

    let got = serialize(&num).unwrap();
    let want = include_bytes!("data/serde/child_number_bincode") as &[_];
    assert_eq!(got, want);
}
