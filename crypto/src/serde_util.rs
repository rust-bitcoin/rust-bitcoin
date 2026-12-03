// SPDX-License-Identifier: CC0-1.0

//! Serde support for serialized signatures.

use core::str::FromStr;

use hex::HexSliceToBytesIter;
use internals::array_vec::ArrayVec;

macro_rules! impl_signature_serde {
    ($signature:ty, $capacity:expr) => {
        impl serde::Serialize for $signature {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                use hex::DisplayHex as _;

                let bytes = (*self).serialize();
                if s.is_human_readable() {
                    s.collect_str(&bytes.as_hex())
                } else {
                    s.serialize_bytes(&bytes)
                }
            }
        }

        impl<'de> serde::Deserialize<'de> for $signature {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                use internals::serde::{BytesVisitor, HexVisitor};
                use $crate::serde_util::HexSignatureBytes;

                if d.is_human_readable() {
                    let bytes =
                        d.deserialize_str(HexVisitor::<HexSignatureBytes<$capacity>>::default())?;
                    Self::from_slice(&bytes.0).map_err(serde::de::Error::custom)
                } else {
                    let visitor = BytesVisitor::new("signature bytes", Self::from_slice);
                    d.deserialize_bytes(visitor.with_max_len::<$capacity>())
                }
            }
        }
    };
}

pub(super) use impl_signature_serde;

pub(super) struct HexSignatureBytes<const N: usize>(pub(super) ArrayVec<u8, N>);

impl<const N: usize> FromStr for HexSignatureBytes<N> {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = ArrayVec::new();
        for byte in HexSliceToBytesIter::new(s).map_err(|_| "odd-length signature hex")? {
            let byte = byte.map_err(|_| "invalid signature hex digit")?;
            bytes.try_push(byte).map_err(|_| "signature exceeds maximum length")?;
        }
        Ok(Self(bytes))
    }
}
