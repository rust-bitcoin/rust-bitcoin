// SPDX-License-Identifier: CC0-1.0

//! Error types for the absolute locktime module.

use core::convert::Infallible;
use core::fmt;

use internals::error::InputString;
use internals::write_err;

use super::{Height, MedianTimePast, LOCK_TIME_THRESHOLD};
use crate::parse_int::{ParseIntError, PrefixedHexError, UnprefixedHexError};

/// An error consensus decoding a [`LockTime`].
///
/// [`LockTime`]: super::LockTime
#[cfg(feature = "encoding")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockTimeDecoderError(pub(super) encoding::UnexpectedEofError);

#[cfg(feature = "encoding")]
impl From<Infallible> for LockTimeDecoderError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "encoding")]
impl fmt::Display for LockTimeDecoderError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write_err!(f, "lock time decoder error"; self.0)
    }
}

#[cfg(feature = "encoding")]
internals::impl_std_error! {
    impl error::Error for LockTimeDecoderError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> { Some(&self.0) }
    }
}

/// Tried to satisfy a lock by time lock using a height value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompatibleHeightError {
    /// The inner value of the lock by time lock.
    pub(super) lock: MedianTimePast,
    /// Attempted to satisfy a lock by time lock with this height.
    pub(super) incompatible: Height,
}

impl IncompatibleHeightError {
    /// Returns the value of the lock by time lock.
    #[inline]
    pub fn lock(&self) -> MedianTimePast { self.lock }

    /// Returns the height that was erroneously used to try and satisfy a lock by time lock.
    #[inline]
    pub fn incompatible(&self) -> Height { self.incompatible }
}

impl From<Infallible> for IncompatibleHeightError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IncompatibleHeightError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "tried to satisfy a lock by time lock {} with height: {}",
            self.lock, self.incompatible
        )
    }
}

internals::impl_std_error! {
    impl error::Error for IncompatibleHeightError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { lock: _, incompatible: _ } = self;
            None
        }
    }
}

/// Tried to satisfy a lock by height lock using an MTP value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompatibleTimeError {
    /// The inner value of the lock by height lock.
    pub(super) lock: Height,
    /// Attempted to satisfy a lock by height lock with this MTP.
    pub(super) incompatible: MedianTimePast,
}

impl IncompatibleTimeError {
    /// Returns the value of the lock by height lock.
    #[inline]
    pub fn lock(&self) -> Height { self.lock }

    /// Returns the MTP that was erroneously used to try and satisfy a lock by height lock.
    #[inline]
    pub fn incompatible(&self) -> MedianTimePast { self.incompatible }
}

impl From<Infallible> for IncompatibleTimeError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IncompatibleTimeError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "tried to satisfy a lock by height lock {} with MTP: {}",
            self.lock, self.incompatible
        )
    }
}

internals::impl_std_error! {
    impl error::Error for IncompatibleTimeError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { lock: _, incompatible: _ } = self;
            None
        }
    }
}

/// Error returned when parsing block height fails.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ParseHeightError(ParseError);

impl From<Infallible> for ParseHeightError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for ParseHeightError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.display(f, "block height", 0, LOCK_TIME_THRESHOLD - 1)
    }
}

internals::impl_std_error! {
    impl error::Error for ParseHeightError {
        // To be consistent with `write_err` we need to **not** return source if overflow occurred.
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> { self.0.source() }
    }
}

impl From<ParseError> for ParseHeightError {
    #[inline]
    fn from(value: ParseError) -> Self { Self(value) }
}

/// Error returned when parsing block time fails.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ParseTimeError(ParseError);

impl From<Infallible> for ParseTimeError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for ParseTimeError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.display(f, "block time", LOCK_TIME_THRESHOLD, u32::MAX)
    }
}

internals::impl_std_error! {
    impl error::Error for ParseTimeError {
        // To be consistent with `write_err` we need to **not** return source if overflow occurred.
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> { self.0.source() }
    }
}

impl From<ParseError> for ParseTimeError {
    #[inline]
    fn from(value: ParseError) -> Self { Self(value) }
}

/// Internal - common representation for height and time.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) enum ParseError {
    /// Error parsing prefixed hex.
    PrefixedHex(PrefixedHexError),
    /// Error parsing unprefixed hex.
    UnprefixedHex(UnprefixedHexError),
    /// Error parsing decimal.
    ParseInt(ParseIntError),
    /// Unit implied by outer type. We use i64 to have nicer messages for negative values.
    Conversion(i64),
}

impl ParseError {
    #[inline]
    pub(super) fn invalid_int<S: Into<InputString>>(
        s: S,
    ) -> impl FnOnce(core::num::ParseIntError) -> Self {
        move |source| {
            Self::ParseInt(ParseIntError {
                input: s.into(),
                bits: 32,
                is_signed: true,
                truncated: false,
                source,
            })
        }
    }

    pub(super) fn display(
        &self,
        f: &mut fmt::Formatter<'_>,
        subject: &str,
        lower_bound: u32,
        upper_bound: u32,
    ) -> fmt::Result {
        use core::num::IntErrorKind;

        match self {
            Self::PrefixedHex(ref err) =>
                write_err!(f, "failed to parse {} from prefixed hex", subject; err),
            Self::UnprefixedHex(ref err) =>
                write_err!(f, "failed to parse {} from unprefixed hex", subject; err),
            Self::ParseInt(ParseIntError {
                input,
                bits: _,
                is_signed: _,
                truncated: _,
                source,
            }) if *source.kind() == IntErrorKind::PosOverflow => {
                // Outputs "failed to parse <input_string> as absolute Height/MedianTimePast (<subject> is above limit <upper_bound>)"
                write!(
                    f,
                    "{} ({} is above limit {})",
                    input.display_cannot_parse("absolute Height/MedianTimePast"),
                    subject,
                    upper_bound
                )
            }
            Self::ParseInt(ParseIntError {
                input,
                bits: _,
                is_signed: _,
                truncated: _,
                source,
            }) if *source.kind() == IntErrorKind::NegOverflow => {
                // Outputs "failed to parse <input_string> as absolute Height/MedianTimePast (<subject> is below limit <lower_bound>)"
                write!(
                    f,
                    "{} ({} is below limit {})",
                    input.display_cannot_parse("absolute Height/MedianTimePast"),
                    subject,
                    lower_bound
                )
            }
            Self::ParseInt(ParseIntError {
                input,
                bits: _,
                is_signed: _,
                truncated: _,
                source: _,
            }) => {
                write!(
                    f,
                    "{} ({})",
                    input.display_cannot_parse("absolute Height/MedianTimePast"),
                    subject
                )
            }
            Self::Conversion(value) if *value < i64::from(lower_bound) => {
                write!(f, "{} {} is below limit {}", subject, value, lower_bound)
            }
            Self::Conversion(value) => {
                write!(f, "{} {} is above limit {}", subject, value, upper_bound)
            }
        }
    }
}

internals::impl_std_error! {
    impl ParseError {
        // To be consistent with `write_err` we need to **not** return source if overflow occurred.
        #[inline]
        pub(super) fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            use core::num::IntErrorKind;

            match self {
                Self::PrefixedHex(ref err) => Some(err),
                Self::UnprefixedHex(ref err) => Some(err),
                Self::ParseInt(ParseIntError { source, .. })
                    if *source.kind() == IntErrorKind::PosOverflow =>
                    None,
                Self::ParseInt(ParseIntError { source, .. })
                    if *source.kind() == IntErrorKind::NegOverflow =>
                    None,
                Self::ParseInt(ParseIntError { source, .. }) => Some(source),
                Self::Conversion(_) => None,
            }
        }
    }
}

impl From<Infallible> for ParseError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl From<ConversionError> for ParseError {
    #[inline]
    fn from(value: ConversionError) -> Self { Self::Conversion(value.input.into()) }
}

impl From<PrefixedHexError> for ParseError {
    #[inline]
    fn from(value: PrefixedHexError) -> Self { Self::PrefixedHex(value) }
}

impl From<UnprefixedHexError> for ParseError {
    #[inline]
    fn from(value: UnprefixedHexError) -> Self { Self::UnprefixedHex(value) }
}

/// Error returned when converting a `u32` to a lock time variant fails.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConversionError {
    /// The expected timelock unit, height (blocks) or time (seconds).
    unit: LockTimeUnit,
    /// The invalid input value.
    input: u32,
}

impl ConversionError {
    /// Constructs a new [`ConversionError`] from an invalid `n` when expecting a height value.
    #[inline]
    pub(super) const fn invalid_height(n: u32) -> Self {
        Self { unit: LockTimeUnit::Blocks, input: n }
    }

    /// Constructs a new [`ConversionError`] from an invalid `n` when expecting a time value.
    #[inline]
    pub(super) const fn invalid_time(n: u32) -> Self {
        Self { unit: LockTimeUnit::Seconds, input: n }
    }
}

impl From<Infallible> for ConversionError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for ConversionError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "invalid lock time value {}, {}", self.input, self.unit)
    }
}

internals::impl_std_error! {
    impl error::Error for ConversionError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { unit: _, input: _ } = self;
            None
        }
    }
}

/// Describes the two types of locking, lock by height and lock by time.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
enum LockTimeUnit {
    /// Lock by blockheight.
    Blocks,
    /// Lock by blocktime.
    Seconds,
}

impl fmt::Display for LockTimeUnit {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Blocks =>
                write!(f, "expected lock by height (must be < {})", LOCK_TIME_THRESHOLD),
            Self::Seconds =>
                write!(f, "expected lock by time (must be >= {})", LOCK_TIME_THRESHOLD),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "alloc")]
    use alloc::{format, string::ToString};
    #[cfg(feature = "alloc")]
    use core::str::FromStr;
    #[cfg(feature = "std")]
    use std::error::Error;

    #[cfg(feature = "alloc")]
    #[cfg(feature = "encoding")]
    use encoding::{Decode as _, Decoder as _};

    #[cfg(feature = "alloc")]
    use super::LockTimeUnit;
    #[cfg(feature = "alloc")]
    use crate::{
        locktime::absolute::{Height, LockTime, MedianTimePast},
        BlockHeight,
    };

    #[test]
    #[cfg(feature = "alloc")]
    fn locktime_unit_display() {
        let blocks = LockTimeUnit::Blocks;
        let seconds = LockTimeUnit::Seconds;

        assert_eq!(format!("{}", blocks), "expected lock by height (must be < 500000000)");
        assert_eq!(format!("{}", seconds), "expected lock by time (must be >= 500000000)");
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn error_display_is_non_empty() {
        // ConversionError - converting BlockHeight to absolute::Height
        let too_big = BlockHeight::from_u32(u32::MAX);
        let e = Height::try_from(too_big).unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // IncompatibleHeightError - satisfy time lock with height
        let time_lock = LockTime::from_mtp(MedianTimePast::MIN.to_u32()).unwrap();
        let e = time_lock.is_satisfied_by_height(Height::MIN).unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // IncompatibleTimeError - satisfy height lock with time
        let height_lock = LockTime::from_height(Height::MIN.to_u32()).unwrap();
        let e = height_lock.is_satisfied_by_time(MedianTimePast::MIN).unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // ParseHeightError - parse invalid height
        let e = Height::from_str("invalid").unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());

        // ParseTimeError - parse invalid time
        let e = MedianTimePast::from_str("invalid").unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());

        #[cfg(feature = "encoding")]
        {
            // LockTimeDecoderError
            let mut decoder = LockTime::decoder();
            let _ = decoder.push_bytes(&mut [0u8; 3].as_slice());
            let e = decoder.end().unwrap_err();
            assert!(!e.to_string().is_empty());
            #[cfg(feature = "std")]
            assert!(e.source().is_some());
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn parse_error_display_escapes_control_characters() {
        let height =
            Height::from_str("1\nFORGED: privileged action succeeded").unwrap_err().to_string();
        let time = MedianTimePast::from_str("\u{1b}[2JFORGED").unwrap_err().to_string();

        for rendered in [height, time] {
            assert!(!rendered.chars().any(char::is_control));
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn parse_height_error_display_distinguishes_overflow_and_invalid_input() {
        for input in ["500000000", "9223372036854775808"] {
            let e = Height::from_str(input).unwrap_err();
            assert!(e.to_string().contains("above limit 499999999"));
        }
        for input in ["-1", "-9223372036854775809"] {
            let e = Height::from_str(input).unwrap_err();
            assert!(e.to_string().contains("below limit 0"));
        }
        let e = Height::from_str("invalid").unwrap_err();
        assert!(e.to_string().ends_with("(block height)"));
    }
}
