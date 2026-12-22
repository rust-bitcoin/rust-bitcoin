// SPDX-License-Identifier: CC0-1.0

#![cfg(feature = "serde")]

use bincode::serialize;
#[cfg(feature = "hex")]
use bitcoin_crypto::hex;
#[cfg(feature = "alloc")]
use bitcoin_crypto::key::WifKey;
#[cfg(feature = "hex")]
use bitcoin_crypto::key::{FullPublicKey, LegacyPublicKey, PubkeyHash, WPubkeyHash};
use bitcoin_crypto::key::{Keypair, TweakedKeypair};
use bitcoin_crypto::sighash::{EcdsaSighashType, TapSighashType};
use bitcoin_crypto::{ecdsa, secp256k1, taproot};
use serde_test::{
    assert_de_tokens_error, assert_ser_tokens, assert_tokens, Compact, Configure, Readable, Token,
};

#[cfg(feature = "hex")]
const COMPRESSED_PUBKEY: &str =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

#[test]
fn keypair_encodings() {
    let hex = "abababababababababababababababababababababababababababababababab";
    let secp = hex.parse::<secp256k1::Keypair>().unwrap();
    let keypair = Keypair::from_secp(secp);
    let tweaked = TweakedKeypair::dangerous_assume_tweaked(keypair.clone());
    let readable = [Token::Str(hex)];
    assert_tokens(&secp.readable(), &readable);
    assert_tokens(&keypair.clone().readable(), &readable);
    assert_ser_tokens(&tweaked.clone().readable(), &readable);

    let mut compact = vec![Token::Tuple { len: 32 }];
    compact.extend([Token::U8(0xab); 32]);
    compact.push(Token::TupleEnd);
    assert_tokens(&secp.compact(), &compact);
    assert_tokens(&keypair.compact(), &compact);
    assert_ser_tokens(&tweaked.compact(), &compact);
}

#[test]
fn keypairs_reject_invalid_secret() {
    let zero = "0000000000000000000000000000000000000000000000000000000000000000";
    let tokens = [Token::Str(zero)];
    let error = zero.parse::<secp256k1::Keypair>().unwrap_err().to_string();
    assert_de_tokens_error::<Readable<Keypair>>(&tokens, &error);
}

#[test]
#[cfg(feature = "alloc")]
fn wif_key_encodings() {
    let wif = "cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy";
    let key = WifKey::from_wif(wif).unwrap();
    let tokens = [Token::Str(wif)];
    assert_tokens(&key.clone().readable(), &tokens);
    assert_tokens(&key.compact(), &tokens);
}

#[test]
#[cfg(feature = "hex")]
fn legacy_public_key_encodings() {
    const UNCOMPRESSED: &str = concat!(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    );
    const COMPRESSED_BYTES: [u8; 33] = hex::hex!(COMPRESSED_PUBKEY);
    const UNCOMPRESSED_BYTES: [u8; 65] = hex::hex!(UNCOMPRESSED);

    let key = LegacyPublicKey::from_slice(&COMPRESSED_BYTES).unwrap();
    for (key, hex, bytes) in [
        (key, COMPRESSED_PUBKEY, &COMPRESSED_BYTES[..]),
        (key.with_compressedness(false), UNCOMPRESSED, &UNCOMPRESSED_BYTES[..]),
    ] {
        assert_tokens(&key.readable(), &[Token::Str(hex)]);
        assert_tokens(&key.compact(), &[Token::Bytes(bytes)]);
    }
}

#[test]
#[cfg(feature = "hex")]
fn full_public_key_encodings() {
    const BYTES: [u8; 33] = hex::hex!(COMPRESSED_PUBKEY);
    let key = FullPublicKey::from_bytes(BYTES).unwrap();
    assert_tokens(&key.readable(), &[Token::Str(COMPRESSED_PUBKEY)]);
    assert_tokens(&key.compact(), &[Token::Bytes(&BYTES)]);
}

#[test]
#[cfg(feature = "hex")]
fn public_key_hash_encodings() {
    const HEX: &str = "000102030405060708090a0b0c0d0e0f10111213";
    const BYTES: [u8; 20] = hex::hex!(HEX);
    let pubkey_hash = PubkeyHash::from_byte_array(BYTES);
    let wpubkey_hash = WPubkeyHash::from_byte_array(BYTES);
    assert_tokens(&pubkey_hash.readable(), &[Token::Str(HEX)]);
    assert_tokens(&pubkey_hash.compact(), &[Token::Bytes(&BYTES)]);
    assert_tokens(&wpubkey_hash.readable(), &[Token::Str(HEX)]);
    assert_tokens(&wpubkey_hash.compact(), &[Token::Bytes(&BYTES)]);
}

#[test]
fn ecdsa_sighash_type_encodings() {
    for (ty, name) in [
        (EcdsaSighashType::SinglePlusAnyoneCanPay, "SIGHASH_SINGLE|SIGHASH_ANYONECANPAY"),
        (EcdsaSighashType::from_consensus(0x0100_0041), "0x1000041"),
    ] {
        let tokens = [Token::Str(name)];
        assert_tokens(&ty.readable(), &tokens);
        assert_tokens(&ty.compact(), &tokens);
    }
}

#[test]
fn tap_sighash_type_encodings() {
    for (ty, name) in [
        (TapSighashType::Default, "SIGHASH_DEFAULT"),
        (TapSighashType::SinglePlusAnyoneCanPay, "SIGHASH_SINGLE|SIGHASH_ANYONECANPAY"),
    ] {
        let tokens = [Token::Str(name)];
        assert_tokens(&ty.readable(), &tokens);
        assert_tokens(&ty.compact(), &tokens);
    }
}

#[test]
fn ecdsa_signature_encodings() {
    let bytes = &[0x30, 6, 2, 1, 1, 2, 1, 1, 0x41];
    let sig = ecdsa::Signature::from_slice(bytes).unwrap();
    let wide =
        ecdsa::Signature { sighash_type: EcdsaSighashType::from_consensus(0x0100_0041), ..sig };
    assert_ser_tokens(&wide.compact(), &[Token::Bytes(bytes)]);
    assert_tokens(&sig.compact(), &[Token::Bytes(bytes)]);
    assert_tokens(&sig.readable(), &[Token::Str("300602010102010141")]);
}

#[test]
fn taproot_signature_encodings() {
    let sig = taproot::Signature {
        signature: secp256k1::schnorr::Signature::from_byte_array([0xab; 64]),
        sighash_type: TapSighashType::Default,
    };
    let hex = concat!(
        "abababababababababababababababababababababababababababababababab",
        "abababababababababababababababababababababababababababababababab",
    );
    assert_tokens(&sig.readable(), &[Token::Str(hex)]);
    assert_tokens(&sig.compact(), &[Token::Bytes(&[0xab; 64])]);
}

#[test]
fn signatures_reject_invalid_bytes() {
    let error = ecdsa::Signature::from_slice(&[1]).unwrap_err().to_string();
    assert_de_tokens_error::<Compact<ecdsa::Signature>>(&[Token::Bytes(&[1])], &error);

    let error = taproot::Signature::from_slice(&[0; 65]).unwrap_err().to_string();
    assert_de_tokens_error::<Compact<taproot::Signature>>(&[Token::Bytes(&[0; 65])], &error);
}

#[test]
fn signatures_reject_invalid_hex() {
    use serde::de::value::{Error, StrDeserializer};
    use serde::Deserialize;

    let oversized = "00".repeat(74);
    for (hex, error) in [
        ("0", "odd-length signature hex"),
        (oversized.as_str(), "signature exceeds maximum length"),
        ("0z", "invalid signature hex digit"),
    ] {
        let d = StrDeserializer::<Error>::new(hex);
        assert_eq!(ecdsa::Signature::deserialize(d).unwrap_err().to_string(), error);
    }
}

#[test]
fn serde_regression_ecdsa_sig() {
    let s = include_str!("data/serde/ecdsa_sig_hex");
    let sig = ecdsa::Signature {
        signature: s.trim().parse::<secp256k1::ecdsa::Signature>().unwrap(),
        sighash_type: EcdsaSighashType::All,
    };

    let got = serialize(&sig).unwrap();
    let want = include_bytes!("data/serde/ecdsa_sig_bincode") as &[_];
    assert_eq!(got, want);
    assert_eq!(bincode::deserialize::<ecdsa::Signature>(want).unwrap(), sig);
}

#[test]
#[cfg(feature = "alloc")]
fn serde_regression_private_key() {
    let sk = WifKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy").unwrap();

    let got = serialize(&sk).unwrap();
    let want = include_bytes!("data/serde/private_key_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
#[cfg(feature = "hex")]
fn serde_regression_public_key() {
    let s = include_str!("data/serde/public_key_hex");
    let pk = s.trim().parse::<LegacyPublicKey>().unwrap();

    let got = serialize(&pk).unwrap();
    let want = include_bytes!("data/serde/public_key_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
fn serde_regression_taproot_sig() {
    let s = include_str!("data/serde/taproot_sig_hex");
    let sig = taproot::Signature {
        signature: s.trim().parse::<secp256k1::schnorr::Signature>().unwrap(),
        sighash_type: TapSighashType::All,
    };

    let got = serialize(&sig).unwrap();
    let want = include_bytes!("data/serde/taproot_sig_bincode") as &[_];
    assert_eq!(got, want);
    assert_eq!(bincode::deserialize::<taproot::Signature>(want).unwrap(), sig);

    let json = format!("\"{}01\"", s.trim());
    assert_eq!(serde_json::from_str::<taproot::Signature>(&json).unwrap(), sig);
    assert_eq!(serde_json::to_string(&sig).unwrap(), json.to_ascii_lowercase());
}
