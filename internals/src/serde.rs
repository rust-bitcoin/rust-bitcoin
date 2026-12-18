//! Contains extensions of `serde` and internal reexports.

use core::marker::PhantomData;
use core::str::FromStr;
use core::{fmt, str};

#[doc(hidden)]
pub use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};

/// Deserializes a hex string or its UTF-8 bytes using [`FromStr`].
#[derive(Debug)]
pub struct HexVisitor<T> {
    expecting: &'static str,
    marker: PhantomData<T>,
}

impl<T> HexVisitor<T> {
    /// Constructs a visitor with the given description of the expected input.
    pub const fn new(expecting: &'static str) -> Self { Self { expecting, marker: PhantomData } }
}

impl<T> Default for HexVisitor<T> {
    fn default() -> Self { Self::new("an ASCII hex string") }
}

impl<T> de::Visitor<'_> for HexVisitor<T>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str(self.expecting) }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<T, E> {
        value.parse().map_err(E::custom)
    }

    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<T, E> {
        match str::from_utf8(value) {
            Ok(value) => self.visit_str(value),
            Err(_) => Err(E::invalid_value(de::Unexpected::Bytes(value), &self)),
        }
    }
}

/// Deserializes bytes with a fallible slice conversion.
#[derive(Debug)]
pub struct BytesVisitor<F, const MAX_LEN: usize = 0> {
    expecting: &'static str,
    parse: F,
}

impl<F> BytesVisitor<F> {
    /// Constructs a visitor with an input description and a function that parses the bytes.
    pub const fn new(expecting: &'static str, parse: F) -> Self { Self { expecting, parse } }

    /// Limits the byte length and accepts byte sequences of up to `N` bytes.
    /// A zero limit keeps the visitor in its original unbounded slice mode.
    pub fn with_max_len<const N: usize>(self) -> BytesVisitor<F, N> {
        BytesVisitor { expecting: self.expecting, parse: self.parse }
    }
}

impl<T, ParseError, F, const MAX_LEN: usize> de::Visitor<'_> for BytesVisitor<F, MAX_LEN>
where
    F: FnOnce(&[u8]) -> Result<T, ParseError>,
    ParseError: fmt::Display,
{
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str(self.expecting) }

    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<T, E> {
        if MAX_LEN != 0 && value.len() > MAX_LEN {
            return Err(E::invalid_length(value.len(), &self));
        }
        (self.parse)(value).map_err(E::custom)
    }
}

/// Deserializes bytes as an array of exactly `N` bytes.
#[derive(Debug, Default)]
pub struct ByteArrayVisitor<const N: usize> {}

impl<'de, const N: usize> de::Visitor<'de> for ByteArrayVisitor<N> {
    type Value = [u8; N];

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "a sequence of {} bytes", N)
    }

    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
        value.try_into().map_err(|_| E::invalid_length(value.len(), &self))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = [0u8; N];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
            return Err(de::Error::invalid_length(N + 1, &self));
        }
        Ok(out)
    }
}

/// Implements `serde::Serialize` by way of `Display`.
///
/// `$name` is required to implement `core::fmt::Display`.
#[macro_export]
macro_rules! serde_string_serialize_impl {
    ($name:ty, $expecting:literal) => {
        impl $crate::serde::Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
            where
                S: $crate::serde::Serializer,
            {
                serializer.collect_str(&self)
            }
        }
    };
}

/// Implements `serde::Deserialize` by way of `FromStr`.
///
/// `$name` is required to implement `core::str::FromStr`.
#[macro_export]
macro_rules! serde_string_deserialize_impl {
    ($name:ty, $expecting:literal) => {
        impl<'de> $crate::serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> core::result::Result<$name, D::Error>
            where
                D: $crate::serde::de::Deserializer<'de>,
            {
                use internals::serde::HexVisitor;

                deserializer.deserialize_str(HexVisitor::<$name>::new($expecting))
            }
        }
    };
}

/// Implements `serde::Serialize` and `Deserialize` by way of `Display` and `FromStr` respectively.
///
/// `$name` is required to implement `core::fmt::Display` and `core::str::FromStr`.
#[macro_export]
macro_rules! serde_string_impl {
    ($name:ty, $expecting:literal) => {
        $crate::serde_string_deserialize_impl!($name, $expecting);
        $crate::serde_string_serialize_impl!($name, $expecting);
    };
}

/// Upper and lower bound a sequence size hint before preallocating, the same way serde does for `Vec`.
pub fn cautious_size_hint<T>(hint: Option<usize>) -> usize {
    // The 1MB limit below was taken from serde
    // https://github.com/serde-rs/serde/blob/master/serde_core/src/private/size_hint.rs
    const MAX_PREALLOC_BYTES: usize = 1024 * 1024;
    match MAX_PREALLOC_BYTES.checked_div(core::mem::size_of::<T>()) {
        Some(max) => hint.unwrap_or(0).min(max),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serde::de::value::{BorrowedBytesDeserializer, Error, StrDeserializer};

    struct HexByte(u8);

    impl FromStr for HexByte {
        type Err = core::num::ParseIntError;

        fn from_str(s: &str) -> Result<Self, Self::Err> { u8::from_str_radix(s, 16).map(Self) }
    }

    #[test]
    fn hex_visitor_accepts_strings_and_utf8_bytes() {
        let text = StrDeserializer::<Error>::new("2a");
        let bytes = BorrowedBytesDeserializer::<Error>::new(b"2A");
        assert_eq!(text.deserialize_str(HexVisitor::<HexByte>::default()).unwrap().0, 0x2a);
        assert_eq!(bytes.deserialize_str(HexVisitor::<HexByte>::default()).unwrap().0, 0x2a);

        let invalid_hex = StrDeserializer::<Error>::new("2z");
        let invalid_utf8 = BorrowedBytesDeserializer::<Error>::new(b"\xff");
        assert!(invalid_hex.deserialize_str(HexVisitor::<HexByte>::default()).is_err());
        assert!(invalid_utf8.deserialize_str(HexVisitor::<HexByte>::default()).is_err());
    }

    #[test]
    fn byte_array_visitor_checks_length() {
        let bytes = BorrowedBytesDeserializer::<Error>::new(&[1, 2]);
        assert_eq!(bytes.deserialize_bytes(ByteArrayVisitor::<2>::default()).unwrap(), [1, 2]);
        for invalid in [&[1][..], &[1, 2, 3][..]] {
            let bytes = BorrowedBytesDeserializer::<Error>::new(invalid);
            assert!(bytes.deserialize_bytes(ByteArrayVisitor::<2>::default()).is_err());
        }
    }

    #[test]
    fn bytes_visitor_uses_the_slice_parser() {
        let visitor = || {
            BytesVisitor::new("nonempty bytes", |bytes: &[u8]| {
                bytes.first().copied().ok_or("empty bytes")
            })
        };
        let bytes = BorrowedBytesDeserializer::<Error>::new(&[1, 2]);
        assert_eq!(bytes.deserialize_bytes(visitor()).unwrap(), 1);
        let empty = BorrowedBytesDeserializer::<Error>::new(&[]);
        assert!(empty.deserialize_bytes(visitor()).is_err());
    }
}
