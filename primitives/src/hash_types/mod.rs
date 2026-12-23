// SPDX-License-Identifier: CC0-1.0

//! Primitive hash wrapper types.
//!
//! Note: To print and parse these hash types enable the "hex" feature.

mod block_hash;
mod ntxid;
mod script_hash;
mod transaction_merkle_node;
mod txid;
mod witness_commitment;
mod witness_merkle_node;
mod witness_script_hash;
mod wtxid;

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(inline)]
pub use self::{
    block_hash::{BlockHash, BlockHashDecoder, BlockHashDecoderError, BlockHashEncoder},
    ntxid::Ntxid,
    script_hash::ScriptHash,
    transaction_merkle_node::{TxMerkleNode, TxMerkleNodeEncoder, TxMerkleNodeDecoder, TxMerkleNodeDecoderError},
    txid::{Txid},
    wtxid::Wtxid,
    witness_commitment::WitnessCommitment,
    witness_merkle_node::{WitnessMerkleNode, WitnessMerkleNodeEncoder, WitnessMerkleNodeDecoder, WitnessMerkleNodeDecoderError},
    witness_script_hash::WScriptHash,
};
#[cfg(feature = "alloc")]
#[doc(inline)]
pub use self::{
    script_hash::{RedeemScriptError, RedeemScriptSizeError},
    witness_script_hash::WitnessScriptSizeError,
};

/// Adds trait impls to a bytelike type.
///
/// Implements:
///
/// * `AsRef<[u8; $len]>`
/// * `AsRef<[u8]>`
/// * `Borrow<[u8; $len]>`
/// * `Borrow<[u8]>`
///
/// # Parameters
///
/// * `ty` - the bytelike type to implement the traits on.
/// * `$len` - the number of bytes this type has.
/// * `$gen: $gent` - the generic type(s) and trait bound(s).
macro_rules! impl_bytelike_traits {
    ($ty:ident, $len:expr $(, $gen:ident: $gent:ident)*) => {
        impl core::convert::AsRef<[u8; { $len }]> for $ty {
            #[inline]
            fn as_ref(&self) -> &[u8; { $len }] { self.as_byte_array() }
        }

        impl core::convert::AsRef<[u8]> for $ty {
            #[inline]
            fn as_ref(&self) -> &[u8] { self.as_byte_array() }
        }

        impl core::borrow::Borrow<[u8; { $len }]> for $ty {
            #[inline]
            fn borrow(&self) -> &[u8; { $len }] { self.as_byte_array() }
        }

        impl core::borrow::Borrow<[u8]> for $ty {
            #[inline]
            fn borrow(&self) -> &[u8] { self.as_byte_array() }
        }
    };
}
pub(in crate::hash_types) use impl_bytelike_traits;

/// Implements `Serialize` and `Deserialize` for a hash wrapper type `$t`.
///
/// This is equivalent to `hashes::impl_serde_for_newtype` but does not rely on the wrapper type
/// implementing the `Hash` trait.
///
/// Requires `$t` to implement:
/// * `from_byte_array()`
/// * `as_byte_array()`
/// * `str::FromStr`
/// * `fmt::Display`
#[cfg(feature = "serde")]
macro_rules! impl_serde(
    ($t:ident, $len:expr) => (
        impl $crate::serde::Serialize for $t {
            fn serialize<S: $crate::serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.collect_str(self)
                } else {
                    s.serialize_bytes(self.as_byte_array())
                }
            }
        }

        impl<'de> $crate::serde::Deserialize<'de> for $t {
            fn deserialize<D: $crate::serde::Deserializer<'de>>(d: D) -> core::result::Result<$t, D::Error> {
                use internals::serde::{ByteArrayVisitor, HexVisitor};

                if d.is_human_readable() {
                    d.deserialize_str(HexVisitor::<Self>::default())
                } else {
                    d.deserialize_bytes(ByteArrayVisitor::<$len>::default()).map(Self::from_byte_array)
                }
            }
        }
));
#[cfg(feature = "serde")]
pub(in crate::hash_types) use impl_serde;

macro_rules! impl_debug {
    ($ty:ident) => {
        impl core::fmt::Debug for HashType {
            #[inline]
            fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.debug_tuple(stringify!($ty)).field(&self.0).finish()
            }
        }
    };
}
pub(in crate::hash_types) use impl_debug;

#[cfg(test)]
#[cfg(feature = "alloc")]
mod tests {
    #[cfg(feature = "hex")]
    use alloc::string::ToString;

    use super::*;

    #[cfg(feature = "serde")]
    const DUMMY_TXID_HEX_STR: &str =
        "e567952fb6cc33857f392efa3a46c995a28f69cca4bb1b37e0204dab1ec7a389";

    // Creates an arbitrary dummy hash type object.
    #[cfg(feature = "serde")]
    fn dummy_test_case() -> Txid { DUMMY_TXID_HEX_STR.parse::<Txid>().unwrap() }

    fn ab_test_case() -> (Txid, &'static str) {
        let mut a = [0xab; 32];
        a[0] = 0xff; // Just so we can see which way the array is printing.
        let tc = Txid::from_byte_array(a);
        let want = "Txid(bitcoin_hashes::sha256d::Hash(abababababababababababababababababababababababababababababababff))";

        (tc, want)
    }

    #[test]
    #[cfg(feature = "serde")] // Implies alloc and hex
    fn serde_human_readable_roundtrips() {
        let tc = dummy_test_case();
        let ser = serde_json::to_string(&tc).unwrap();
        let got = serde_json::from_str::<Txid>(&ser).unwrap();
        assert_eq!(got, tc);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_non_human_readable_wrong_length() {
        use alloc::string::ToString as _;

        let ser = bincode::serialize(&[0u8; 31].as_slice()).unwrap();
        let err = bincode::deserialize::<Txid>(&ser).unwrap_err();
        assert!(err.to_string().contains(" 32 "));
    }

    #[test]
    #[cfg(feature = "serde")] // Implies alloc and hex
    fn serde_non_human_readable_roundtrips() {
        let tc = dummy_test_case();
        let ser = bincode::serialize(&tc).unwrap();
        let got = bincode::deserialize::<Txid>(&ser).unwrap();
        assert_eq!(got, tc);
    }

    #[cfg(feature = "hex")]
    #[rustfmt::skip]
    /// `SHA256d` of the empty string
    const DUMMY32: [u8; 32] = [
        0x5d, 0xf6, 0xe0, 0xe2, 0x76, 0x13, 0x59, 0xd3,
        0x0a, 0x82, 0x75, 0x05, 0x8e, 0x29, 0x9f, 0xcc,
        0x03, 0x81, 0x53, 0x45, 0x45, 0xf5, 0x5c, 0xf4,
        0x3e, 0x41, 0x98, 0x3f, 0x5d, 0x4c, 0x94, 0x56,
    ];
    #[cfg(feature = "hex")]
    /// HASH160 of the empty string
    #[rustfmt::skip]
    const DUMMY20: [u8; 20] = [
        0xb4, 0x72, 0xa2, 0x66, 0xd0, 0xbd, 0x89, 0xc1, 0x37, 0x06,
        0xa4, 0x13, 0x2c, 0xcf, 0xb1, 0x6f, 0x7c, 0x3b, 0x9f, 0xcb,
    ];

    #[test]
    #[cfg(feature = "hex")]
    fn hash_display() {
        assert_eq!(
            Txid::from_byte_array(DUMMY32).to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d",
        );

        assert_eq!(
            Wtxid::from_byte_array(DUMMY32).to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d",
        );
        assert_eq!(
            BlockHash::from_byte_array(DUMMY32).to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d",
        );
        assert_eq!(
            ScriptHash::from_byte_array(DUMMY20).to_string(),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb",
        );
        assert_eq!(
            WScriptHash::from_byte_array(DUMMY32).to_string(),
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
        );

        assert_eq!(
            TxMerkleNode::from_byte_array(DUMMY32).to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d",
        );
        assert_eq!(
            WitnessMerkleNode::from_byte_array(DUMMY32).to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d",
        );
        assert_eq!(
            WitnessCommitment::from_byte_array(DUMMY32).to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d",
        );
    }

    // Debug printing works with and without the "hex" feature.
    #[test]
    fn debug() {
        let (tc, want) = ab_test_case();
        let got = alloc::format!("{:?}", tc);
        assert_eq!(got, want);
    }

    #[test]
    fn as_ref_and_borrow_match_as_byte_array() {
        let tc = Txid::from_byte_array([0x11; 32]);

        let as_array: &[u8; 32] = tc.as_ref();
        let as_slice: &[u8] = tc.as_ref();
        let borrowed: &[u8; 32] = core::borrow::Borrow::<[u8; 32]>::borrow(&tc);
        let borrowed_slice: &[u8] = core::borrow::Borrow::<[u8]>::borrow(&tc);

        assert_eq!(as_array, tc.as_byte_array());
        assert_eq!(borrowed, tc.as_byte_array());
        assert_eq!(as_slice, tc.as_byte_array());
        assert_eq!(borrowed_slice, tc.as_byte_array());
    }

    macro_rules! byte_array_roundtrip_test {
        ($($name:ident, $ty:ident, $len:expr, $byte:expr);* $(;)?) => {
            $(
                #[test]
                fn $name() {
                    let bytes = [$byte; $len];
                    let value = $ty::from_byte_array(bytes);

                    assert_eq!(value.to_byte_array(), bytes);
                    assert_eq!(value.as_byte_array(), &bytes);
                }
            )*
        }
    }

    #[rustfmt::skip]
    byte_array_roundtrip_test! {
        txid_byte_array_roundtrip, Txid, 32, 0x12;
        ntxid_byte_array_roundtrip, Ntxid, 32, 0x13;
        wtxid_byte_array_roundtrip, Wtxid, 32, 0x14;
        block_hash_byte_array_roundtrip, BlockHash, 32, 0x15;
        tx_merkle_node_byte_array_roundtrip, TxMerkleNode, 32, 0x16;
        witness_merkle_node_byte_array_roundtrip, WitnessMerkleNode, 32, 0x17;
        witness_commitment_byte_array_roundtrip, WitnessCommitment, 32, 0x18;
        script_hash_byte_array_roundtrip, ScriptHash, 20, 0x19;
        wscript_hash_byte_array_roundtrip, WScriptHash, 32, 0x1a;
    }

    macro_rules! hex_roundtrip_test_display {
        ($($name:ident, $ty:ident, $len:expr, $byte:expr);* $(;)?) => {
            $(
                #[test]
                #[cfg(feature = "hex")]
                fn $name() {
                    let value = $ty::from_byte_array([$byte; $len]);
                    let parsed = alloc::format!("{value}").parse::<$ty>().unwrap();

                    assert_eq!(parsed, value);
                }
            )*
        };
    }

    macro_rules! hex_roundtrip_test_lower_hex {
        ($($name:ident, $ty:ident, $len:expr, $byte:expr);* $(;)?) => {
            $(
                #[test]
                #[cfg(feature = "hex")]
                fn $name() {
                    let value = $ty::from_byte_array([$byte; $len]);
                    let parsed = alloc::format!("{value:x}").parse::<$ty>().unwrap();

                    assert_eq!(parsed, value);
                }
            )*
        };
    }

    macro_rules! hex_roundtrip_test_upper_hex {
        ($($name:ident, $ty:ident, $len:expr, $byte:expr);* $(;)?) => {
            $(
                #[test]
                #[cfg(feature = "hex")]
                fn $name() {
                    let value = $ty::from_byte_array([$byte; $len]);
                    let parsed = alloc::format!("{:X}", value).parse::<$ty>().unwrap();

                    assert_eq!(parsed, value);
                }
            )*
        };
    }

    #[rustfmt::skip]
    hex_roundtrip_test_display! {
        txid_display_roundtrip, Txid, 32, 0x1b;
        ntxid_display_roundtrip, Ntxid, 32, 0x23;
        wtxid_display_roundtrip, Wtxid, 32, 0x24;
        block_hash_display_roundtrip, BlockHash, 32, 0x25;
        tx_merkle_node_display_roundtrip, TxMerkleNode, 32, 0x26;
        witness_merkle_node_display_roundtrip, WitnessMerkleNode, 32, 0x27;
        witness_commitment_display_roundtrip, WitnessCommitment, 32, 0x28;
        script_hash_display_roundtrip, ScriptHash, 20, 0x29;
        wscript_hash_display_roundtrip, WScriptHash, 32, 0x2a;
    }

    #[rustfmt::skip]
    hex_roundtrip_test_lower_hex! {
        txid_lower_hex_roundtrip, Txid, 32, 0x34;
        ntxid_lower_hex_roundtrip, Ntxid, 32, 0x1c;
        wtxid_lower_hex_roundtrip, Wtxid, 32, 0x35;
        block_hash_lower_hex_roundtrip, BlockHash, 32, 0x1d;
        tx_merkle_node_lower_hex_roundtrip, TxMerkleNode, 32, 0x1e;
        witness_merkle_node_lower_hex_roundtrip, WitnessMerkleNode, 32, 0x1f;
        witness_commitment_lower_hex_roundtrip, WitnessCommitment, 32, 0x20;
        script_hash_lower_hex_roundtrip, ScriptHash, 20, 0x21;
        wscript_hash_lower_hex_roundtrip, WScriptHash, 32, 0x22;
    }

    #[rustfmt::skip]
    hex_roundtrip_test_upper_hex! {
        txid_upper_hex_roundtrip, Txid, 32, 0x2b;
        ntxid_upper_hex_roundtrip, Ntxid, 32, 0x2c;
        wtxid_upper_hex_roundtrip, Wtxid, 32, 0x2d;
        block_hash_upper_hex_roundtrip, BlockHash, 32, 0x2e;
        tx_merkle_node_upper_hex_roundtrip, TxMerkleNode, 32, 0x2f;
        witness_merkle_node_upper_hex_roundtrip, WitnessMerkleNode, 32, 0x30;
        witness_commitment_upper_hex_roundtrip, WitnessCommitment, 32, 0x31;
        script_hash_upper_hex_roundtrip, ScriptHash, 20, 0x32;
        wscript_hash_upper_hex_roundtrip, WScriptHash, 32, 0x33;
    }
}
