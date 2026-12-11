// SPDX-License-Identifier: CC0-1.0

#![cfg(all(feature = "alloc", any(feature = "serde", feature = "arbitrary")))]

use bitcoin_key_expression::PublicKeyExpression;

// The secp256k1 generator from SEC 2 §2.4.1.
// https://www.secg.org/sec2-v2.pdf#page=13
#[cfg(feature = "serde")]
const COMPRESSED: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

#[cfg(feature = "serde")]
#[test]
fn serde_uses_a_string_in_both_formats() {
    const BIP32_VECTOR_1_XPUB: &str =
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";

    let cases = [
        (
            format!("[d34db33f/1']{COMPRESSED}"),
            format!("[D34DB33F/1h]{}", COMPRESSED.to_ascii_uppercase()),
        ),
        (
            format!("[3442193e/0']{BIP32_VECTOR_1_XPUB}/2/3'/*'"),
            format!("[3442193e/0h]{BIP32_VECTOR_1_XPUB}/2/3h/*h"),
        ),
    ];
    for (canonical, input) in cases {
        let expr = canonical.parse::<PublicKeyExpression>().unwrap();
        assert_eq!(serde_json::to_string(&expr).unwrap(), format!("\"{canonical}\""));
        assert_eq!(bincode::serialize(&expr).unwrap(), bincode::serialize(&canonical).unwrap());

        let json = serde_json::to_string(&input).unwrap();
        let binary = bincode::serialize(&input).unwrap();
        assert_eq!(serde_json::from_str::<PublicKeyExpression>(&json).unwrap(), expr);
        assert_eq!(bincode::deserialize::<PublicKeyExpression>(&binary).unwrap(), expr);
    }

    let invalid = "not a key";
    let json = serde_json::to_string(invalid).unwrap();
    let binary = bincode::serialize(invalid).unwrap();
    assert!(serde_json::from_str::<PublicKeyExpression>(&json).is_err());
    assert!(bincode::deserialize::<PublicKeyExpression>(&binary).is_err());
}

#[cfg(feature = "arbitrary")]
#[test]
fn arbitrary_expressions_roundtrip() {
    use arbitrary::{Arbitrary, Unstructured};

    let mut saw_full = false;
    let mut saw_x_only = false;
    let mut saw_xpub = false;
    for offset in 0..32 {
        let bytes: [u8; 256] = std::array::from_fn(|index| (index as u8).wrapping_add(offset));
        if let Ok(expr) = PublicKeyExpression::arbitrary(&mut Unstructured::new(&bytes)) {
            match &expr {
                PublicKeyExpression::Full { .. } => saw_full = true,
                PublicKeyExpression::XOnly { .. } => saw_x_only = true,
                PublicKeyExpression::Xpub { .. } => saw_xpub = true,
                _ => {}
            }
            assert_eq!(expr.to_string().parse(), Ok(expr));
        }
    }
    assert!(saw_full, "no full public key generated");
    assert!(saw_x_only, "no x-only public key generated");
    assert!(saw_xpub, "no extended public key generated");
}
