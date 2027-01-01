// SPDX-License-Identifier: CC0-1.0

//! Error types for `base58` functionality.

use core::convert::Infallible;
use core::fmt;

use internals::write_err;

/// An error occurred during base58 decoding (with checksum).
#[cfg(feature = "alloc")]
#[deprecated(since = "0.6.0", note = "use DecodeCheckError instead")]
pub type Error = DecodeCheckError;

#[cfg(feature = "alloc")]
/// An error occurred during base58 decoding (with checksum).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeCheckError(pub(super) DecodeCheckErrorInner);

#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DecodeCheckErrorInner {
    /// Invalid character while decoding.
    Decode(InvalidCharacterError),
    /// Checksum was not correct.
    IncorrectChecksum(IncorrectChecksumError),
    /// Checked data was too short.
    TooShort(TooShortError),
}

#[cfg(feature = "alloc")]
impl DecodeCheckError {
    /// Returns the invalid base58 character, if encountered.
    pub fn invalid_character(&self) -> Option<u8> {
        match self.0 {
            DecodeCheckErrorInner::Decode(ref e) => Some(e.invalid_character()),
            _ => None,
        }
    }

    /// Returns the incorrect checksum along with the expected checksum, if encountered.
    pub fn incorrect_checksum(&self) -> Option<(u32, u32)> {
        match self.0 {
            DecodeCheckErrorInner::IncorrectChecksum(ref e) => Some((e.incorrect, e.expected)),
            _ => None,
        }
    }

    /// Returns the invalid base58 string length (require at least 4 bytes for checksum), if encountered.
    pub fn invalid_length(&self) -> Option<usize> {
        match self.0 {
            DecodeCheckErrorInner::TooShort(ref e) => Some(e.length),
            _ => None,
        }
    }
}

#[cfg(feature = "alloc")]
impl From<Infallible> for DecodeCheckError {
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "alloc")]
impl fmt::Display for DecodeCheckError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use DecodeCheckErrorInner::{Decode, IncorrectChecksum, TooShort};

        match self.0 {
            Decode(ref e) => write_err!(f, "decode"; e),
            IncorrectChecksum(ref e) => write_err!(f, "incorrect checksum"; e),
            TooShort(ref e) => write_err!(f, "too short"; e),
        }
    }
}

#[cfg(feature = "alloc")]
internals::impl_std_error! {
    impl error::Error for DecodeCheckError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            use DecodeCheckErrorInner::{Decode, IncorrectChecksum, TooShort};

            match self.0 {
                Decode(ref e) => Some(e),
                IncorrectChecksum(ref e) => Some(e),
                TooShort(ref e) => Some(e),
            }
        }
    }
}

/// Checksum was not correct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IncorrectChecksumError {
    /// The incorrect checksum.
    pub(super) incorrect: u32,
    /// The expected checksum.
    pub(super) expected: u32,
}

impl From<Infallible> for IncorrectChecksumError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IncorrectChecksumError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "base58 checksum {:#x} does not match expected {:#x}",
            self.incorrect, self.expected
        )
    }
}

internals::impl_std_error! {
    impl error::Error for IncorrectChecksumError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { incorrect: _, expected: _ } = self;
            None
        }
    }
}

/// The decoded base58 data was too short (require at least 4 bytes for checksum).
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TooShortError {
    /// The length of the decoded data.
    pub(super) length: usize,
}

#[cfg(feature = "alloc")]
impl From<Infallible> for TooShortError {
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "alloc")]
impl fmt::Display for TooShortError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "base58 decoded data was not long enough, must be at least 4 bytes: {}",
            self.length
        )
    }
}

#[cfg(feature = "alloc")]
internals::impl_std_error! {
    impl error::Error for TooShortError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { length: _ } = self;
            None
        }
    }
}

/// The input was too long to be encoded into the fixed-size buffer.
///
/// Without `alloc` any encoded base58check string must fit in 128 characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputTooLongError(pub(super) InputTooLongErrorInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InputTooLongErrorInner {
    /// The length of the un-encoded input data in bytes (excluding the 4 checksum bytes).
    pub(super) input_len: usize,
}

impl InputTooLongError {
    /// Returns the length of the input data in bytes (excluding the 4 checksum bytes).
    pub fn input_length(&self) -> usize { self.0.input_len }
}

impl From<Infallible> for InputTooLongError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InputTooLongError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "base58check encoding of {} bytes of data exceeds the 128 character buffer",
            self.0.input_len
        )
    }
}

internals::impl_std_error! {
    impl error::Error for InputTooLongError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let InputTooLongErrorInner { input_len: _ } = self.0;
            None
        }
    }
}

/// Error returned when decoding base58check data into a fixed-size array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeCheckArrayError(pub(super) DecodeCheckArrayErrorInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DecodeCheckArrayErrorInner {
    /// Invalid character while decoding.
    InvalidCharacter(InvalidCharacterError),
    /// Checksum was not correct.
    IncorrectChecksum(IncorrectChecksumError),
    /// The decoded payload length did not match the requested array length.
    UnexpectedLength(UnexpectedLengthError),
}

impl DecodeCheckArrayError {
    /// Returns the invalid base58 character, if encountered.
    pub fn invalid_character(&self) -> Option<u8> {
        match self.0 {
            DecodeCheckArrayErrorInner::InvalidCharacter(ref e) => Some(e.invalid_character()),
            _ => None,
        }
    }

    /// Returns the incorrect checksum along with the expected checksum, if encountered.
    pub fn incorrect_checksum(&self) -> Option<(u32, u32)> {
        match self.0 {
            DecodeCheckArrayErrorInner::IncorrectChecksum(ref e) => Some((e.incorrect, e.expected)),
            _ => None,
        }
    }

    /// Returns the decoded data length along with the expected length, if the two did not match.
    pub fn invalid_length(&self) -> Option<(usize, usize)> {
        match self.0 {
            DecodeCheckArrayErrorInner::UnexpectedLength(ref e) => Some((e.actual, e.expected)),
            _ => None,
        }
    }
}

impl From<Infallible> for DecodeCheckArrayError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for DecodeCheckArrayError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use DecodeCheckArrayErrorInner::{IncorrectChecksum, InvalidCharacter, UnexpectedLength};

        match self.0 {
            InvalidCharacter(ref e) => write_err!(f, "decode"; e),
            IncorrectChecksum(ref e) => write_err!(f, "incorrect checksum"; e),
            UnexpectedLength(ref e) => write_err!(f, "unexpected length"; e),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for DecodeCheckArrayError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            use DecodeCheckArrayErrorInner::{IncorrectChecksum, InvalidCharacter, UnexpectedLength};

            match self.0 {
                InvalidCharacter(ref e) => Some(e),
                IncorrectChecksum(ref e) => Some(e),
                UnexpectedLength(ref e) => Some(e),
            }
        }
    }
}

/// The decoded base58check payload length did not match the requested array length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UnexpectedLengthError {
    /// The requested (expected) array length.
    pub(super) expected: usize,
    /// The decoded payload length.
    ///
    /// When the input string exceeds the maximum supported length, this is an
    /// approximation of the decoded length derived from the input string length.
    pub(super) actual: usize,
}

impl From<Infallible> for UnexpectedLengthError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for UnexpectedLengthError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "decoded base58check payload was {} bytes, expected {}",
            self.actual, self.expected
        )
    }
}

internals::impl_std_error! {
    impl error::Error for UnexpectedLengthError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { expected: _, actual: _ } = self;
            None
        }
    }
}

/// Found an invalid ASCII byte while decoding base58 string.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidCharacterError(pub(super) InvalidCharacterErrorInner);

#[cfg(not(feature = "alloc"))]
/// Found an invalid ASCII byte while decoding base58 string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvalidCharacterError(pub(super) InvalidCharacterErrorInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InvalidCharacterErrorInner {
    pub(super) invalid: u8,
}

impl InvalidCharacterError {
    pub(super) fn new(invalid: u8) -> Self { Self(InvalidCharacterErrorInner { invalid }) }

    /// Returns the invalid base58 character.
    pub fn invalid_character(&self) -> u8 { self.0.invalid }
}

impl From<Infallible> for InvalidCharacterError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidCharacterError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "invalid base58 character {:#x}", self.0.invalid)
    }
}

internals::impl_std_error! {
    impl error::Error for InvalidCharacterError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }
}

/// An error that can occur from the `build_base256` function.
pub(super) enum Base256Error<T> {
    Buffer(T),
    InvalidChar(InvalidCharacterError),
}

/// Attempted to push a byte into a full [`ExtendedArrayVec`].
///
/// [`ExtendedArrayVec`]: crate::ext_array_vec::ExtendedArrayVec
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapacityExceededError {
    /// The capacity of the vector that was pushed into.
    pub(crate) capacity: usize,
}

impl fmt::Display for CapacityExceededError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "capacity exceeded: {}", self.capacity)
    }
}
