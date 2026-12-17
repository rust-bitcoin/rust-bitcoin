// SPDX-License-Identifier: CC0-1.0

//! Error types for BIP-0032 operations

mod encoded;

use core::convert::Infallible;
use core::fmt;

use crypto::secp256k1;
use internals::write_err;

use super::{ChildNumber, Fingerprint};

#[rustfmt::skip]
pub use self::encoded::{
    EncodedXprivDecodeError, EncodedXpubDecodeError, ParseEncodedXprivError,
    ParseEncodedXpubError, UnknownXkeyVersionError,
};

/// Invalid metadata in the components of a BIP-0032 extended key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidXkeyPartsError {
    /// Non-zero parent fingerprint for a master key (depth zero).
    NonZeroParentFingerprintForMasterKey(Fingerprint),
    /// Child number other than normal zero for a master key (depth zero).
    NonZeroChildNumberForMasterKey(ChildNumber),
}

impl From<Infallible> for InvalidXkeyPartsError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for InvalidXkeyPartsError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match self {
                Self::NonZeroParentFingerprintForMasterKey(_) => None,
                Self::NonZeroChildNumberForMasterKey(_) => None,
            }
        }
    }
}

impl fmt::Display for InvalidXkeyPartsError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::NonZeroParentFingerprintForMasterKey(fingerprint) =>
                write!(f, "non-zero parent fingerprint in master key: {}", fingerprint),
            Self::NonZeroChildNumberForMasterKey(child_number) =>
                write!(f, "non-zero child number in master key: {}", child_number),
        }
    }
}

/// Error decoding common fields of a BIP-0032 extended key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum XkeyDecodeError {
    /// Encoded extended key data has wrong length
    WrongExtendedKeyLength(usize),
    /// Non-zero parent fingerprint for a master key (depth 0)
    NonZeroParentFingerprintForMasterKey,
    /// Non-zero child number for a master key (depth 0)
    NonZeroChildNumberForMasterKey,
}

impl From<Infallible> for XkeyDecodeError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for XkeyDecodeError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match self {
                Self::WrongExtendedKeyLength(_) => None,
                Self::NonZeroParentFingerprintForMasterKey => None,
                Self::NonZeroChildNumberForMasterKey => None,
            }
        }
    }
}

impl fmt::Display for XkeyDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::WrongExtendedKeyLength(ref len) =>
                write!(f, "encoded extended key data has wrong length {}", len),
            Self::NonZeroParentFingerprintForMasterKey =>
                f.write_str("non-zero parent fingerprint in master key"),
            Self::NonZeroChildNumberForMasterKey =>
                f.write_str("non-zero child number in master key"),
        }
    }
}

/// Error decoding binary BIP-0032 xpriv data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum XprivDecodeError {
    /// A common xkey decode error.
    Xkey(XkeyDecodeError),
    /// A secp256k1 error occurred.
    Secp256k1(secp256k1::Error),
    /// Unknown private version magic bytes.
    UnknownVersion([u8; 4]),
    /// Invalid private key prefix (byte 45 must be 0).
    InvalidPrivateKeyPrefix,
}

impl From<Infallible> for XprivDecodeError {
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "std")]
impl std::error::Error for XprivDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Xkey(ref e) => Some(e),
            Self::Secp256k1(ref e) => Some(e),
            Self::UnknownVersion(_) | Self::InvalidPrivateKeyPrefix => None,
        }
    }
}

impl fmt::Display for XprivDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Xkey(ref e) => e.fmt(f),
            Self::Secp256k1(ref e) => write_err!(f, "secp256k1 error"; e),
            Self::UnknownVersion(ref bytes) =>
                write!(f, "unknown private version magic bytes: {:?}", bytes),
            Self::InvalidPrivateKeyPrefix =>
                f.write_str("invalid private key prefix, byte 45 must be 0 as required by BIP-0032"),
        }
    }
}

impl From<secp256k1::Error> for XprivDecodeError {
    fn from(e: secp256k1::Error) -> Self { Self::Secp256k1(e) }
}

/// Error decoding binary BIP-0032 xpub data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum XpubDecodeError {
    /// A common xkey decode error.
    Xkey(XkeyDecodeError),
    /// A secp256k1 error occurred.
    Secp256k1(secp256k1::Error),
    /// Unknown public version magic bytes.
    UnknownVersion([u8; 4]),
}

impl From<Infallible> for XpubDecodeError {
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "std")]
impl std::error::Error for XpubDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Xkey(ref e) => Some(e),
            Self::Secp256k1(ref e) => Some(e),
            Self::UnknownVersion(_) => None,
        }
    }
}

impl fmt::Display for XpubDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Xkey(ref e) => e.fmt(f),
            Self::Secp256k1(ref e) => write_err!(f, "secp256k1 error"; e),
            Self::UnknownVersion(ref bytes) =>
                write!(f, "unknown public version magic bytes: {:?}", bytes),
        }
    }
}

impl From<secp256k1::Error> for XpubDecodeError {
    fn from(e: secp256k1::Error) -> Self { Self::Secp256k1(e) }
}

/// Error parsing a base58check BIP-0032 xpriv string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseXprivError {
    /// Base58 encoding error.
    Base58(base58::DecodeCheckArrayError),
    /// Binary xpriv decode error.
    Decode(XprivDecodeError),
}

impl From<Infallible> for ParseXprivError {
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "std")]
impl std::error::Error for ParseXprivError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Base58(ref e) => Some(e),
            Self::Decode(ref e) => Some(e),
        }
    }
}

impl fmt::Display for ParseXprivError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Base58(ref e) => write_err!(f, "base58 encoding error"; e),
            Self::Decode(ref e) => e.fmt(f),
        }
    }
}

/// Error parsing a base58check BIP-0032 xpub string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseXpubError {
    /// Base58 encoding error.
    Base58(base58::DecodeCheckArrayError),
    /// Binary xpub decode error.
    Decode(XpubDecodeError),
}

impl From<Infallible> for ParseXpubError {
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "std")]
impl std::error::Error for ParseXpubError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Base58(ref e) => Some(e),
            Self::Decode(ref e) => Some(e),
        }
    }
}

impl fmt::Display for ParseXpubError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Base58(ref e) => write_err!(f, "base58 encoding error"; e),
            Self::Decode(ref e) => e.fmt(f),
        }
    }
}

/// Attempted to derive a child of depth 256 or higher.
///
/// There is no way to encode such xkeys.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MaximumDepthExceededError {}

impl From<Infallible> for MaximumDepthExceededError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for MaximumDepthExceededError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self {} = self;
            None
        }
    }
}

impl fmt::Display for MaximumDepthExceededError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("cannot derive child of depth 256 or higher")
    }
}

/// Attempted to derive a hardened child from an xpub.
///
/// You can only derive hardened children from xprivs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CannotDeriveHardenedChildError {}

impl From<Infallible> for CannotDeriveHardenedChildError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for CannotDeriveHardenedChildError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self {} = self;
            None
        }
    }
}

impl fmt::Display for CannotDeriveHardenedChildError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("cannot derive hardened child of public key")
    }
}

/// Error deriving an extended public key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeriveXpubError {
    /// Attempted to derive a hardened child from an xpub.
    CannotDeriveHardenedChild(CannotDeriveHardenedChildError),
    /// Attempted to derive a child of depth 256 or higher.
    MaximumDepthExceeded(MaximumDepthExceededError),
}

impl From<Infallible> for DeriveXpubError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for DeriveXpubError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match self {
                Self::CannotDeriveHardenedChild(ref e) => Some(e),
                Self::MaximumDepthExceeded(ref e) => Some(e),
            }
        }
    }
}

impl fmt::Display for DeriveXpubError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::CannotDeriveHardenedChild(ref e) => e.fmt(f),
            Self::MaximumDepthExceeded(ref e) => e.fmt(f),
        }
    }
}

/// Out-of-range index when constructing a child number.
///
/// *Indices* are always in the range [0, 2^31 - 1]. Normal child numbers have the
/// same range, while hardened child numbers lie in the range [2^31, 2^32 - 1].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IndexOutOfRangeError {
    /// The index that was out of range for a child number.
    pub index: u32,
}

impl From<Infallible> for IndexOutOfRangeError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for IndexOutOfRangeError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { index: _ } = self;
            None
        }
    }
}

impl fmt::Display for IndexOutOfRangeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "index {} out of range [0, 2^31 - 1] (do you have a hardened child number, rather than an index?)", self.index)
    }
}

/// Error parsing a child number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseChildNumberError {
    /// Parsed the child number as an integer, but the integer was out of range.
    IndexOutOfRange(IndexOutOfRangeError),
    /// Failed to parse the child number as an integer.
    ParseInt(core::num::ParseIntError),
}

impl From<Infallible> for ParseChildNumberError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for ParseChildNumberError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::IndexOutOfRange(ref e) => Some(e),
                Self::ParseInt(ref e) => Some(e),
            }
        }
    }
}

impl fmt::Display for ParseChildNumberError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::IndexOutOfRange(ref e) => e.fmt(f),
            Self::ParseInt(ref e) => e.fmt(f),
        }
    }
}

/// Error parsing a relative derivation path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseRelativeDerivationPathError {
    /// Failed to parse a child number.
    Child(ParseChildNumberError),
    /// The path contained an empty child number.
    EmptyChild,
    /// The relative path unexpectedly contained the `m` master prefix.
    UnexpectedMasterPrefix,
}

impl From<Infallible> for ParseRelativeDerivationPathError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for ParseRelativeDerivationPathError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::Child(ref e) => Some(e),
                Self::EmptyChild | Self::UnexpectedMasterPrefix => None,
            }
        }
    }
}

impl fmt::Display for ParseRelativeDerivationPathError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Child(ref e) => write_err!(f, "failed to parse child number"; e),
            Self::EmptyChild => f.write_str("derivation path contains an empty child number"),
            Self::UnexpectedMasterPrefix =>
                f.write_str("relative derivation path contains unexpected master prefix `m`"),
        }
    }
}

/// Error parsing an absolute derivation path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseAbsoluteDerivationPathError {
    /// Failed to parse a child number.
    Child(ParseChildNumberError),
    /// The path contained an empty child number.
    EmptyChild,
    /// The absolute path was missing the `m` master prefix.
    MissingMasterPrefix,
}

impl From<Infallible> for ParseAbsoluteDerivationPathError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for ParseAbsoluteDerivationPathError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::Child(ref e) => Some(e),
                Self::EmptyChild | Self::MissingMasterPrefix => None,
            }
        }
    }
}

impl fmt::Display for ParseAbsoluteDerivationPathError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Child(ref e) => write_err!(f, "failed to parse child number"; e),
            Self::EmptyChild => f.write_str("derivation path contains an empty child number"),
            Self::MissingMasterPrefix =>
                f.write_str("absolute derivation path is missing master prefix `m`"),
        }
    }
}

/// Master seed had an invalid length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSeedLengthError {
    pub(crate) length: usize,
}

impl From<Infallible> for InvalidSeedLengthError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for InvalidSeedLengthError {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { length: _ } = self;
            None
        }
    }
}

impl InvalidSeedLengthError {
    /// Returns the invalid seed length.
    pub fn invalid_seed_length(&self) -> usize { self.length }
}

impl fmt::Display for InvalidSeedLengthError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "invalid BIP-0032 master seed length: {} (expected 16 to 64 inclusive)",
            self.length
        )
    }
}
