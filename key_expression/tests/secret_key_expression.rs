// SPDX-License-Identifier: CC0-1.0

#![cfg(feature = "alloc")]

use bitcoin_key_expression::bip32::{ChildNumber, KeyOrigin, RelativeDerivationPath, Xpriv, Xpub};
use bitcoin_key_expression::{
    KeyExpressionWildcard, ParseSecretKeyExpressionError, PublicKeyExpression, SecretKeyExpression,
    ToPublicKeyExpressionError,
};
use crypto::key::{LegacyPublicKey, PrivateKey, WifKey};
use crypto::secp256k1::{PublicKey, SecretKey};
use network::NetworkKind;

fn parse_secret(text: &str) -> SecretKeyExpression {
    text.parse().expect("synthetic secret expression should parse")
}

fn demo_master(network: NetworkKind) -> Xpriv { Xpriv::new_master(network, *b"public demo seed") }

fn demo_secret() -> SecretKey { SecretKey::from_secret_bytes([1; 32]).unwrap() }

fn origin(path: &[u32]) -> KeyOrigin {
    KeyOrigin {
        fingerprint: [0xd3, 0x4d, 0xb3, 0x3f].into(),
        path: RelativeDerivationPath::from_u32_slice(path),
    }
}

fn assert_redacted(expr: &SecretKeyExpression) {
    let redacted = "SecretKeyExpression([REDACTED])";
    assert!(format!("{expr:?}") == redacted, "secret Debug must be redacted");
    assert!(format!("{expr:#?}") == redacted, "alternate secret Debug must be redacted");
}

#[test]
fn wif_roundtrip_and_public_conversion() {
    let origin = origin(&[0x8000_0001, 2]);
    let secret = demo_secret();
    let public = LegacyPublicKey::from_secp(PublicKey::from_secret_key(&secret));
    for network in [NetworkKind::Main, NetworkKind::Test] {
        for compressed in [false, true] {
            let private = if compressed {
                PrivateKey::from_secp(secret)
            } else {
                PrivateKey::from_secp_uncompressed(secret)
            };
            let key = WifKey::new(private, network);
            let wif = key.to_wif();
            let expr = parse_secret(&format!("[D34DB33F/1h/2]{wif}"));
            assert!(expr == SecretKeyExpression::Wif { key, origin: Some(origin.clone()) });
            assert_eq!(expr.origin(), Some(&origin));
            let exported = expr.display_secret().to_string();
            assert!(exported == format!("[d34db33f/1'/2]{wif}"), "noncanonical WIF expression");
            assert!(parse_secret(&exported) == expr, "WIF expression did not round trip");
            assert_redacted(&expr);
            assert_eq!(
                expr.to_public().unwrap(),
                PublicKeyExpression::Full {
                    key: public.with_compressedness(compressed),
                    origin: Some(origin.clone()),
                },
            );
            assert!(wif.parse::<PublicKeyExpression>().is_err());
            assert!(matches!(
                format!("{wif}/0").parse::<SecretKeyExpression>(),
                Err(ParseSecretKeyExpressionError::InvalidWif)
            ));
        }
    }
}

#[test]
fn xpriv_consumes_only_the_fixed_prefix_through_the_last_hardened_step() {
    let prefix = [ChildNumber::ZERO_NORMAL, ChildNumber::ONE_HARDENED];
    let path = RelativeDerivationPath::from_u32_slice(&[0, 0x8000_0001, 2]);
    let master = demo_master(NetworkKind::Main);
    let nonmaster = demo_master(NetworkKind::Test).derive_child(ChildNumber::ONE_NORMAL).unwrap();
    for start in [master, nonmaster] {
        let key = Xpub::from_xpriv(&start.derive_from_path(prefix).unwrap());
        let fingerprint = Xpub::from_xpriv(&start).fingerprint();
        for (input_origin, canonical_origin, claimed, expected_origin) in [
            ("", "", None, KeyOrigin { fingerprint, path: prefix.as_slice().into() }),
            (
                "[D34DB33F/8h/9]",
                "[d34db33f/8'/9]",
                Some(origin(&[0x8000_0008, 9])),
                origin(&[0x8000_0008, 9, 0, 0x8000_0001]),
            ),
        ] {
            let expr = parse_secret(&format!("{input_origin}{start}/0/1h/2/*h"));
            assert_eq!(expr.origin(), claimed.as_ref());
            assert!(
                expr == SecretKeyExpression::Xpriv {
                    key: start,
                    origin: claimed,
                    derivation_path: path.clone(),
                    wildcard: KeyExpressionWildcard::Hardened,
                },
                "incorrect parsed xpriv expression"
            );
            let exported = expr.display_secret().to_string();
            assert!(exported == format!("{canonical_origin}{start}/0/1'/2/*'"));
            assert!(parse_secret(&exported) == expr, "xpriv expression did not round trip");
            assert_redacted(&expr);
            assert_eq!(
                expr.to_public().unwrap(),
                PublicKeyExpression::Xpub {
                    key,
                    origin: Some(expected_origin),
                    derivation_path: RelativeDerivationPath::from_u32_slice(&[2]),
                    wildcard: KeyExpressionWildcard::Hardened,
                },
            );
        }
    }
}

#[test]
fn xpriv_consumes_every_fixed_hardened_step() {
    let start = demo_master(NetworkKind::Main);
    let expression = parse_secret(&format!("{start}/0/1h/2/3h/4/*"));
    let consumed: RelativeDerivationPath = "0/1'/2/3'".parse().unwrap();
    let key = start.derive_from_path(&consumed).unwrap().to_xpub();
    assert_eq!(
        expression.to_public().unwrap(),
        PublicKeyExpression::Xpub {
            key,
            origin: Some(KeyOrigin { fingerprint: start.fingerprint(), path: consumed }),
            derivation_path: RelativeDerivationPath::from_u32_slice(&[4]),
            wildcard: KeyExpressionWildcard::Unhardened,
        },
    );
}

#[test]
fn xpriv_consumes_terminal_hardened_step_without_wildcard() {
    let start = demo_master(NetworkKind::Main);
    let step = ChildNumber::ZERO_HARDENED;
    let origin = KeyOrigin { fingerprint: start.fingerprint(), path: [step].as_slice().into() };
    let expression = parse_secret(&format!("{start}/0h"));
    assert_eq!(
        expression.to_public().unwrap(),
        PublicKeyExpression::Xpub {
            key: start.derive_child(step).unwrap().to_xpub(),
            origin: Some(origin),
            derivation_path: RelativeDerivationPath::default(),
            wildcard: KeyExpressionWildcard::None,
        },
    );
}

fn xpriv_at_depth(depth: u8) -> Xpriv {
    let mut parts =
        demo_master(NetworkKind::Main).derive_child(ChildNumber::ONE_NORMAL).unwrap().to_parts();
    parts.depth = depth;
    Xpriv::from_parts(parts).unwrap()
}

#[test]
fn xpriv_without_fixed_hardening_does_not_change_origin_or_depth() {
    let start = xpriv_at_depth(u8::MAX);
    for (prefix, origin) in [("", None), ("[d34db33f/7']", Some(origin(&[0x8000_0007])))] {
        let expr = parse_secret(&format!("{prefix}{start}/0/2/*h"));
        assert_eq!(
            expr.to_public().unwrap(),
            PublicKeyExpression::Xpub {
                key: start.to_xpub(),
                origin,
                derivation_path: RelativeDerivationPath::from_u32_slice(&[0, 2]),
                wildcard: KeyExpressionWildcard::Hardened,
            },
        );
    }
}

#[test]
fn xpriv_depth_limit_applies_only_to_consumed_steps() {
    let prefix = [ChildNumber::ZERO_NORMAL, ChildNumber::ONE_HARDENED];
    let boundary = xpriv_at_depth(u8::MAX - 2);
    let expected = boundary.derive_from_path(prefix).unwrap().to_xpub();
    assert_eq!(expected.depth(), u8::MAX);
    assert_eq!(
        parse_secret(&format!("{boundary}/0/1h/2/*")).to_public().unwrap(),
        PublicKeyExpression::Xpub {
            key: expected,
            origin: Some(KeyOrigin {
                fingerprint: boundary.to_xpub().fingerprint(),
                path: prefix.as_slice().into(),
            }),
            derivation_path: RelativeDerivationPath::from_u32_slice(&[2]),
            wildcard: KeyExpressionWildcard::Unhardened,
        },
    );

    let overflow = xpriv_at_depth(u8::MAX - 1);
    assert_eq!(
        parse_secret(&format!("{overflow}/0/1h/2")).to_public(),
        Err(ToPublicKeyExpressionError::MaximumDepthExceeded),
    );
}

#[test]
fn malformed_expressions_return_secret_safe_errors() {
    use ParseSecretKeyExpressionError as Error;

    let xpriv = demo_master(NetworkKind::Main).to_string();
    let wif = WifKey::new(PrivateKey::from_secp(demo_secret()), NetworkKind::Test).to_wif();
    let invalid_xpriv = format!("{xpriv}0");
    let invalid_wif = format!("{wif}0");
    for (input, expected) in [
        (format!("[d34db33f{xpriv}"), Error::InvalidOrigin),
        (format!("{wif}[d34db33f]"), Error::InvalidOrigin),
        (format!("[d34db33f][d34db33f]{xpriv}"), Error::InvalidOrigin),
        (format!("[d34db33]{wif}"), Error::InvalidFingerprint),
        (format!("[d34db33f/m/0]{xpriv}"), Error::InvalidOriginPath),
        (format!("[d34db33f/*h]{wif}"), Error::InvalidOriginPath),
        ("[d34db33f]".into(), Error::MissingKey),
        (String::new(), Error::MissingKey),
        (invalid_wif, Error::InvalidWif),
        (invalid_xpriv, Error::InvalidExtendedPrivateKey),
        (format!("{xpriv}/m/0"), Error::InvalidDerivationPath),
        (format!("{xpriv}/+1"), Error::InvalidDerivationPath),
        (format!("{xpriv}/2147483648"), Error::InvalidDerivationPath),
        (format!("{xpriv}/0H"), Error::InvalidDerivationPath),
        (format!("{xpriv}/*H"), Error::InvalidDerivationPath),
        (format!("{xpriv}/0//1h"), Error::InvalidDerivationPath),
        (format!("{xpriv}/0/*/1h"), Error::InvalidDerivationPath),
        (format!("{xpriv}/*/*h"), Error::InvalidDerivationPath),
        (format!("{xpriv}/"), Error::InvalidDerivationPath),
    ] {
        let Err(err) = input.parse::<SecretKeyExpression>() else {
            panic!("invalid expression parsed");
        };
        assert!(err == expected, "wrong error for malformed secret expression");
        for rendered in [err.to_string(), format!("{err:?}"), format!("{err:#?}")] {
            assert!(input.is_empty() || !rendered.contains(&input), "error exposed the input");
            assert!(!rendered.contains(&wif) && !rendered.contains(&xpriv), "error exposed a key");
        }
        #[cfg(feature = "std")]
        assert!(std::error::Error::source(&err).is_none(), "error exposed a source");
    }
}

#[cfg(feature = "arbitrary")]
#[test]
fn arbitrary_secret_expressions_roundtrip() {
    use arbitrary::{Arbitrary, Unstructured};

    let mut saw_wif = false;
    let mut saw_xpriv = false;
    for offset in 0..32 {
        let bytes: [u8; 256] = std::array::from_fn(|index| (index as u8).wrapping_add(offset));
        if let Ok(expr) = SecretKeyExpression::arbitrary(&mut Unstructured::new(&bytes)) {
            match &expr {
                SecretKeyExpression::Wif { .. } => saw_wif = true,
                SecretKeyExpression::Xpriv { .. } => saw_xpriv = true,
                _ => {}
            }
            let exported = expr.display_secret().to_string();
            assert!(parse_secret(&exported) == expr, "generated expression did not round trip");
        }
    }
    assert!(saw_wif, "no WIF key generated");
    assert!(saw_xpriv, "no extended private key generated");
}
