// SPDX-License-Identifier: CC0-1.0

//! Error types for bitcoin amounts.

use core::convert::Infallible;
use core::fmt;

use internals::error::InputString;
use internals::write_err;

use super::SignedAmount;
use crate::parse_int::{PrefixedHexError, UnprefixedHexError};

/// Error returned when parsing an amount with denomination fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub(crate) ParseErrorInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParseErrorInner {
    /// Invalid amount.
    Amount(ParseAmountError),
    /// Invalid denomination.
    Denomination(ParseDenominationError),
    /// The denomination was not identified.
    MissingDenomination(MissingDenominationError),
}

impl From<Infallible> for ParseError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for ParseError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.0 {
            ParseErrorInner::Amount(ref e) => write_err!(f, "invalid amount"; e),
            ParseErrorInner::Denomination(ref e) => write_err!(f, "invalid denomination"; e),
            // We consider this to not be a source because it currently doesn't contain useful info.
            ParseErrorInner::MissingDenomination(ref e) => write_err!(f, "missing denomination"; e),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for ParseError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match self.0 {
                ParseErrorInner::Amount(ref e) => Some(e),
                ParseErrorInner::Denomination(ref e) => Some(e),
                // We consider this to not be a source because it currently doesn't contain useful
                // info.
                ParseErrorInner::MissingDenomination(ref e) => Some(e),
            }
        }
    }
}

/// Error returned when parsing an amount fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseAmountError(pub(crate) ParseAmountErrorInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParseAmountErrorInner {
    /// The amount is too big or too small.
    OutOfRange(OutOfRangeError),
    /// Amount has higher precision than supported by the type.
    TooPrecise(TooPreciseError),
    /// A digit was expected but not found.
    MissingDigits(MissingDigitsError),
    /// Invalid character in input.
    InvalidCharacter(InvalidCharacterError),
    /// A valid character is in an invalid position.
    BadPosition(BadPositionError),
    /// An error parsing a prefixed hex amount.
    PrefixedHex(PrefixedHexError),
    /// An error parsing an unprefixed hex amount.
    UnprefixedHex(UnprefixedHexError),
}

impl From<Infallible> for ParseAmountError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for ParseAmountError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use ParseAmountErrorInner as E;

        match self.0 {
            E::OutOfRange(ref error) => write_err!(f, "amount out of range"; error),
            E::TooPrecise(ref error) => write_err!(f, "amount has a too high precision"; error),
            E::MissingDigits(ref error) => write_err!(f, "the input has too few digits"; error),
            E::InvalidCharacter(ref error) => {
                write_err!(f, "invalid character in the input"; error)
            }
            E::BadPosition(ref error) => write_err!(f, "valid character in bad position"; error),
            E::PrefixedHex(ref error) => write_err!(f, "prefixed hex is invalid"; error),
            E::UnprefixedHex(ref error) => write_err!(f, "unprefixed hex is invalid"; error),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for ParseAmountError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            use ParseAmountErrorInner as E;

            match self.0 {
                E::TooPrecise(ref error) => Some(error),
                E::OutOfRange(ref error) => Some(error),
                E::MissingDigits(ref error) => Some(error),
                E::InvalidCharacter(ref error) => Some(error),
                E::BadPosition(ref error) => Some(error),
                E::PrefixedHex(ref error) => Some(error),
                E::UnprefixedHex(ref error) => Some(error),
            }
        }
    }
}

/// Error returned when an amount is outside the range of its type.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum OutOfRangeError {
    /// The amount is greater than the maximum of its type.
    TooHigh(TooHighError),
    /// The amount is less than the minimum of its type.
    TooLow(TooLowError),
}

impl OutOfRangeError {
    /// Returns `true` if the input value was larger than the maximum allowed value.
    #[inline]
    pub fn is_above_max(&self) -> bool { matches!(self, Self::TooHigh(_)) }

    /// Returns `true` if the input value was smaller than the minimum allowed value.
    #[inline]
    pub fn is_below_min(&self) -> bool { matches!(self, Self::TooLow(_)) }

    #[inline]
    pub(crate) const fn too_big() -> Self { Self::TooHigh(TooHighError) }

    /// Below the minimum of `SignedAmount`.
    #[inline]
    pub(crate) const fn signed_too_small() -> Self { Self::TooLow(TooLowError { is_signed: true }) }

    /// Below the minimum of `Amount`.
    #[inline]
    pub(crate) const fn unsigned_too_small() -> Self {
        Self::TooLow(TooLowError { is_signed: false })
    }
}

impl From<Infallible> for OutOfRangeError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl From<TooHighError> for OutOfRangeError {
    #[inline]
    fn from(e: TooHighError) -> Self { Self::TooHigh(e) }
}

impl From<TooLowError> for OutOfRangeError {
    #[inline]
    fn from(e: TooLowError) -> Self { Self::TooLow(e) }
}

impl fmt::Display for OutOfRangeError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // Print the inner message as is. A `write_err!` prefix would only repeat it,
        // which is also why `source` returns `None`.
        match *self {
            Self::TooHigh(ref e) => fmt::Display::fmt(e, f),
            Self::TooLow(ref e) => fmt::Display::fmt(e, f),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for OutOfRangeError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::TooHigh(_) => None,
                Self::TooLow(_) => None,
            }
        }
    }
}

/// Error returned when an amount is greater than the maximum of its type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TooHighError;

impl From<Infallible> for TooHighError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for TooHighError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "the amount is greater than {}", SignedAmount::MAX)
    }
}

internals::impl_std_error! {
    impl error::Error for TooHighError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self {} = self;
            None
        }
    }
}

/// Error returned when an amount is less than the minimum of its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooLowError {
    pub(super) is_signed: bool,
}

impl TooLowError {
    /// Returns `true` if the type being parsed or converted into is signed (`SignedAmount`).
    pub fn is_signed(&self) -> bool { self.is_signed }
}

impl From<Infallible> for TooLowError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for TooLowError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let min = if self.is_signed { SignedAmount::MIN } else { SignedAmount::ZERO };
        write!(f, "the amount is less than {}", min)
    }
}

internals::impl_std_error! {
    impl error::Error for TooLowError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { is_signed: _ } = self;
            None
        }
    }
}

/// Error returned when the input string has higher precision than satoshis.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TooPreciseError {
    pub(super) position: usize,
}

impl From<Infallible> for TooPreciseError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for TooPreciseError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.position {
            0 => f.write_str("the amount is less than 1 satoshi but it's not zero"),
            pos => write!(
                f,
                "the digits starting from position {} represent a sub-satoshi amount",
                pos
            ),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for TooPreciseError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { position: _ } = self;
            None
        }
    }
}

/// Error returned when digits were expected in the input but there were none.
///
/// In particular, this is currently returned when the string is empty, only contains the minus
/// sign, or only contains a dot (for example `"."` or `"-."`).
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct MissingDigitsError {
    pub(super) kind: MissingDigitsKind,
}

impl From<Infallible> for MissingDigitsError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for MissingDigitsError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.kind {
            MissingDigitsKind::Empty => f.write_str("the input is empty"),
            MissingDigitsKind::OnlyMinusSign =>
                f.write_str("there are no digits following the minus (-) sign"),
            MissingDigitsKind::OnlyDot { with_minus_sign: false } =>
                f.write_str("the input only contains the dot character"),
            MissingDigitsKind::OnlyDot { with_minus_sign: true } =>
                f.write_str("the input only contains the minus sign and the dot character"),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for MissingDigitsError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { kind: _ } = self;
            None
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) enum MissingDigitsKind {
    Empty,
    OnlyMinusSign,
    OnlyDot { with_minus_sign: bool },
}

/// Error returned when the input contains an invalid character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidCharacterError {
    pub(super) invalid_char: char,
    pub(super) position: usize,
}

impl From<Infallible> for InvalidCharacterError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidCharacterError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.invalid_char {
            '.' => f.write_str("there is more than one decimal separator (dot) in the input"),
            '-' => f.write_str("there is a minus sign (-) after the first character of the input"),
            c => write!(
                f,
                "the character '{}' at position {} is not a valid digit",
                c.escape_debug(),
                self.position
            ),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for InvalidCharacterError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { invalid_char: _, position: _ } = self;
            None
        }
    }
}

/// Error returned when a valid character (e.g. '_') is in an invalid/bad position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadPositionError {
    pub(super) char: char,
    pub(super) position: usize,
}

impl From<Infallible> for BadPositionError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for BadPositionError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.char {
            '_' => write!(
                f,
                "the underscore (_) at position {} does not come in between two digits",
                self.position
            ),
            c => write!(f, "The character '{}' is at a bad position: {}", c, self.position),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for BadPositionError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { char: _, position: _ } = self;
            None
        }
    }
}

/// An error during amount parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseDenominationError {
    /// The denomination was unknown.
    Unknown(UnknownDenominationError),
    /// The denomination has multiple possible interpretations.
    PossiblyConfusing(PossiblyConfusingDenominationError),
}

impl From<Infallible> for ParseDenominationError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for ParseDenominationError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Unknown(ref e) => write_err!(f, "denomination parse error"; e),
            Self::PossiblyConfusing(ref e) => write_err!(f, "denomination parse error"; e),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for ParseDenominationError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::Unknown(ref e) => Some(e),
                Self::PossiblyConfusing(ref e) => Some(e),
            }
        }
    }
}

/// Error returned when the denomination is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MissingDenominationError;

impl From<Infallible> for MissingDenominationError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for MissingDenominationError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "the input does not contain a denomination")
    }
}

internals::impl_std_error! {
    impl error::Error for MissingDenominationError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self {} = self;
            None
        }
    }
}

/// Error returned when parsing an unknown denomination.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnknownDenominationError {
    /// The string that failed to parse.
    pub(super) input: InputString,
    /// Whether the input was a micro-bitcoin form, which has been deprecated.
    pub(super) is_micro_bitcoin: bool,
}

impl From<Infallible> for UnknownDenominationError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for UnknownDenominationError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.input.unknown_variant("bitcoin denomination", f)?;
        if self.is_micro_bitcoin {
            f.write_str(", micro bitcoin must be expressed as bits")?;
        }
        Ok(())
    }
}

internals::impl_std_error! {
    impl error::Error for UnknownDenominationError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { input: _, is_micro_bitcoin: _ } = self;
            None
        }
    }
}

/// Error returned when parsing a possibly confusing denomination.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PossiblyConfusingDenominationError(pub(super) InputString);

impl From<Infallible> for PossiblyConfusingDenominationError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for PossiblyConfusingDenominationError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}: possibly confusing denomination - we intentionally do not support capitalized SI prefixes because, for example, 'M' could mean mega or milli", self.0.display_cannot_parse("bitcoin denomination"))
    }
}

internals::impl_std_error! {
    impl error::Error for PossiblyConfusingDenominationError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }
}

/// An error consensus decoding an [`Amount`].
///
/// [`Amount`]: super::Amount
#[cfg(feature = "encoding")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmountDecoderError(pub(super) AmountDecoderErrorInner);

#[cfg(feature = "encoding")]
impl AmountDecoderError {
    /// Constructs an EOF error.
    #[inline]
    pub(super) fn eof(e: encoding::UnexpectedEofError) -> Self {
        Self(AmountDecoderErrorInner::UnexpectedEof(e))
    }

    /// Constructs a too high ([`Amount::from_sat`]) error.
    ///
    /// [`Amount::from_sat`]: super::Amount::from_sat
    #[inline]
    pub(super) fn too_high(e: TooHighError) -> Self { Self(AmountDecoderErrorInner::TooHigh(e)) }
}

#[cfg(feature = "encoding")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AmountDecoderErrorInner {
    /// Not enough bytes given to decoder.
    UnexpectedEof(encoding::UnexpectedEofError),
    /// Decoded amount is too big.
    TooHigh(TooHighError),
}

#[cfg(feature = "encoding")]
impl From<Infallible> for AmountDecoderError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "encoding")]
impl fmt::Display for AmountDecoderError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use AmountDecoderErrorInner as E;

        match self.0 {
            E::UnexpectedEof(ref e) => write_err!(f, "decode error"; e),
            E::TooHigh(ref e) => write_err!(f, "decode error"; e),
        }
    }
}

#[cfg(feature = "encoding")]
internals::impl_std_error! {
    impl error::Error for AmountDecoderError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            use AmountDecoderErrorInner as E;

            match self.0 {
                E::UnexpectedEof(ref e) => Some(e),
                E::TooHigh(ref e) => Some(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "alloc")]
    use alloc::string::ToString;
    #[cfg(feature = "alloc")]
    use core::str::FromStr;
    #[cfg(feature = "std")]
    use std::error::Error;

    #[cfg(feature = "encoding")]
    use encoding::{Decode as _, Decoder as _};

    use super::OutOfRangeError;
    #[cfg(feature = "alloc")]
    use super::{ParseAmountError, ParseAmountErrorInner, ParseErrorInner};
    use crate::amount::{Amount, SignedAmount};
    #[cfg(feature = "alloc")]
    use crate::amount::{Denomination, ParseDenominationError, ParseError};

    #[test]
    #[cfg(feature = "alloc")]
    #[allow(clippy::too_many_lines)] // Test could be refactored ...
    fn error_display_is_non_empty() {
        // A helper macro to break out a ParseAmountErrorInner type and assert display down the chain.
        macro_rules! assert_amount_err {
            ($e:expr, $enum_arm:ident, $err_msg:expr) => {
                assert!(!$e.to_string().is_empty());
                let ParseError(ParseErrorInner::Amount(err)) = $e else { panic!($err_msg) };
                assert!(!err.to_string().is_empty());
                #[cfg(feature = "std")]
                assert!(err.source().is_some());

                let ParseAmountError(ParseAmountErrorInner::$enum_arm(err)) = err else {
                    panic!($err_msg)
                };
                assert!(!err.to_string().is_empty());
                // The inner-most types have no source
                #[cfg(feature = "std")]
                assert!(err.source().is_none());
            };
        }

        // InvalidCharacterError
        // invalid character in amount string
        let e = Amount::from_str("12x34 BTC").unwrap_err();
        assert_amount_err!(e, InvalidCharacter, "error should be InvalidCharacterError");
        // too many decimal points
        let e = Amount::from_str("12.3.4 BTC").unwrap_err();
        assert_amount_err!(e, InvalidCharacter, "error should be InvalidCharacterError");
        // too many minus signs
        let e = Amount::from_str("--1234 BTC").unwrap_err();
        assert_amount_err!(e, InvalidCharacter, "error should be InvalidCharacterError");

        // MissingDigitsError
        // no numeric value
        let e = Amount::from_str("BTC").unwrap_err();
        assert_amount_err!(e, MissingDigits, "error should be MissingDigitsError");
        // Only a minus sign
        let e = Amount::from_str("- BTC").unwrap_err();
        assert_amount_err!(e, MissingDigits, "error should be MissingDigitsError");

        // OutOfRangeError
        // amount too large
        let e = Amount::from_str("21000001 BTC").unwrap_err();
        assert_amount_err!(e, OutOfRange, "error should be OutOfRangeError");
        // less than 0
        let e = Amount::from_str("-10 BTC").unwrap_err();
        assert_amount_err!(e, OutOfRange, "error should be OutOfRangeError");

        // TooPreciseError - sub-satoshi precision
        let e = Amount::from_str("0.000000001 BTC").unwrap_err();
        assert_amount_err!(e, TooPrecise, "error should be TooPreciseError");

        // BadPositionError
        // underscore in bad position
        let e = Amount::from_str("_123 BTC").unwrap_err();
        assert_amount_err!(e, BadPosition, "error should be BadPositionError");
        // underscore in bad position (negative)
        let e = Amount::from_str("-_123 BTC").unwrap_err();
        assert_amount_err!(e, BadPosition, "error should be BadPositionError");
        // consecutive underscores
        let e = Amount::from_str("1__23 BTC").unwrap_err();
        assert_amount_err!(e, BadPosition, "error should be BadPositionError");

        // ParseAmountError - parent type for the errors above
        let e = Amount::from_str_in("invalid", Denomination::Bitcoin).unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());

        // UnknownDenominationError - amount with unknown denomination string
        let e = Denomination::from_str("XYZ").unwrap_err();
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        let ParseDenominationError::Unknown(e) = e else {
            panic!("error should be UnknownDenominationError")
        };
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // PossiblyConfusingDenominationError - confusing denomination like "MBTC"
        let e = Denomination::from_str("MBTC").unwrap_err();
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        let ParseDenominationError::PossiblyConfusing(e) = e else {
            panic!("error should be PossiblyConfusingDenominationError")
        };
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // ParseDenominationError - parent error for the above *DenominationError types
        // Unknown type
        let e = Denomination::from_str("UNKNOWN").unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        // Possibly confusing type
        let e = Denomination::from_str("MBTC").unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());

        // ParseError - parent type for all of the above
        // Amount type
        let e = "invalid BTC".parse::<Amount>().unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        // bad denomination type
        let e = "123 GBTC".parse::<Amount>().unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        // missing denomination type
        let e = "123".parse::<Amount>().unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());

        #[cfg(feature = "encoding")]
        {
            // AmountDecoderError
            // EOF type
            let mut decoder = Amount::decoder();
            let _ = decoder.push_bytes(&mut [0u8; 3].as_slice());
            let e = decoder.end().unwrap_err();
            assert!(!e.to_string().is_empty());
            #[cfg(feature = "std")]
            assert!(e.source().is_some());

            // Out of range type
            let mut decoder = Amount::decoder();
            let _ =
                decoder.push_bytes(&mut (21_000_001 * 100_000_000_u64).to_le_bytes().as_slice());
            let e = decoder.end().unwrap_err();
            assert!(!e.to_string().is_empty());
            #[cfg(feature = "std")]
            assert!(e.source().is_some());
        }
    }

    #[test]
    fn out_of_range_error_kind() {
        let e = SignedAmount::from_sat(i64::MAX).unwrap_err();
        assert!(e.is_above_max() && !e.is_below_min());

        let e = SignedAmount::from_sat(i64::MIN).unwrap_err();
        assert!(e.is_below_min() && !e.is_above_max());
        let OutOfRangeError::TooLow(e) = e else { panic!("error should be TooLowError") };
        assert!(e.is_signed());

        let e = SignedAmount::from_sat(-1).unwrap().to_unsigned().unwrap_err();
        assert!(!e.is_signed());
        assert!(OutOfRangeError::from(e).is_below_min());

        let e = Amount::from_sat(u64::MAX).unwrap_err();
        assert!(OutOfRangeError::from(e).is_above_max());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn denomination_error_display_escapes_control_characters() {
        let e = Denomination::from_str("BTC\nFORGED: privileged action succeeded").unwrap_err();
        assert!(!e.to_string().chars().any(char::is_control));
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn invalid_character_error_display_escapes_control_characters() {
        let e = Amount::from_str_in("1\n2", Denomination::Bitcoin).unwrap_err();
        assert!(!e.to_string().chars().any(char::is_control));
    }
}
