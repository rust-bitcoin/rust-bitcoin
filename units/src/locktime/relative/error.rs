// SPDX-License-Identifier: CC0-1.0

//! Error types for the relative locktime module.

use core::convert::Infallible;
use core::fmt;

use internals::write_err;

use super::{NumberOf512Seconds, NumberOfBlocks};
use crate::{BlockHeight, BlockMtp};

/// Error returned when a sequence number is parsed as a lock time, but its
/// "disable" flag is set.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DisabledLockTimeError(pub(super) u32);

impl DisabledLockTimeError {
    /// Accessor for the `u32` whose "disable" flag was set, preventing
    /// it from being parsed as a relative locktime.
    #[inline]
    pub fn disabled_locktime_value(&self) -> u32 { self.0 }
}

impl From<Infallible> for DisabledLockTimeError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for DisabledLockTimeError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "lock time 0x{:08x} has disable flag set", self.0)
    }
}

internals::impl_std_error! {
    impl error::Error for DisabledLockTimeError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }
}

/// Error returned when [`is_satisfied_by`] fails.
///
/// [`is_satisfied_by`]: super::LockTime::is_satisfied_by
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum IsSatisfiedByError {
    /// Error when attempting to satisfy lock by block count.
    Blocks(InvalidHeightError),
    /// Error when attempting to satisfy lock by time.
    Time(InvalidTimeError),
}

impl From<Infallible> for IsSatisfiedByError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IsSatisfiedByError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Blocks(ref e) => write_err!(f, "blocks"; e),
            Self::Time(ref e) => write_err!(f, "time"; e),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for IsSatisfiedByError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::Blocks(ref e) => Some(e),
                Self::Time(ref e) => Some(e),
            }
        }
    }
}

impl From<InvalidHeightError> for IsSatisfiedByError {
    #[inline]
    fn from(value: InvalidHeightError) -> Self { Self::Blocks(value) }
}

impl From<InvalidTimeError> for IsSatisfiedByError {
    #[inline]
    fn from(value: InvalidTimeError) -> Self { Self::Time(value) }
}

/// Error returned when [`is_satisfied_by_height`] fails.
///
/// [`is_satisfied_by_height`]: super::LockTime::is_satisfied_by_height
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsSatisfiedByHeightError {
    /// Satisfaction of the lock count value failed.
    Satisfaction(InvalidHeightError),
    /// Tried to satisfy a lock by time locktime using a block height.
    Incompatible(IncompatibleHeightError),
}

impl From<Infallible> for IsSatisfiedByHeightError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IsSatisfiedByHeightError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Satisfaction(ref e) => write_err!(f, "satisfaction"; e),
            Self::Incompatible(ref e) => write_err!(f, "incompatible"; e),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for IsSatisfiedByHeightError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::Satisfaction(ref e) => Some(e),
                Self::Incompatible(ref e) => Some(e),
            }
        }
    }
}

impl From<InvalidHeightError> for IsSatisfiedByHeightError {
    #[inline]
    fn from(value: InvalidHeightError) -> Self { Self::Satisfaction(value) }
}

/// Error returned when [`is_satisfied_by_height`] fails with a block time.
///
/// [`is_satisfied_by_height`]: super::LockTime::is_satisfied_by_height
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompatibleHeightError(pub(crate) NumberOf512Seconds);

impl From<Infallible> for IncompatibleHeightError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IncompatibleHeightError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "tried to satisfy a lock by time locktime ({} 512-second intervals) using a block height",
            self.0
        )
    }
}

internals::impl_std_error! {
    impl error::Error for IncompatibleHeightError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }
}

/// Error returned when [`is_satisfied_by_time`] fails.
///
/// [`is_satisfied_by_time`]: super::LockTime::is_satisfied_by_time
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsSatisfiedByTimeError {
    /// Satisfaction of the lock time value failed.
    Satisfaction(InvalidTimeError),
    /// Tried to satisfy a lock by block count locktime using an MTP.
    Incompatible(IncompatibleTimeError),
}

impl From<Infallible> for IsSatisfiedByTimeError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IsSatisfiedByTimeError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Satisfaction(ref e) => write_err!(f, "satisfaction"; e),
            Self::Incompatible(ref e) => write_err!(f, "incompatible"; e),
        }
    }
}

internals::impl_std_error! {
    impl error::Error for IsSatisfiedByTimeError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            match *self {
                Self::Satisfaction(ref e) => Some(e),
                Self::Incompatible(ref e) => Some(e),
            }
        }
    }
}

impl From<InvalidTimeError> for IsSatisfiedByTimeError {
    #[inline]
    fn from(value: InvalidTimeError) -> Self { Self::Satisfaction(value) }
}

/// Error returned when [`is_satisfied_by_time`] fails with a block count.
///
/// [`is_satisfied_by_time`]: super::LockTime::is_satisfied_by_time
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompatibleTimeError(pub(crate) NumberOfBlocks);

impl From<Infallible> for IncompatibleTimeError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for IncompatibleTimeError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "tried to satisfy a lock by block count locktime ({} blocks) using an MTP",
            self.0
        )
    }
}

internals::impl_std_error! {
    impl error::Error for IncompatibleTimeError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }
}

/// Error returned when the input time in seconds was too large to be encoded
/// to a 16 bit 512 second interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeOverflowError {
    /// Time interval value in seconds that overflowed.
    // Private because we maintain an invariant that the `seconds` value does actually overflow.
    pub(crate) seconds: u32,
}

impl From<Infallible> for TimeOverflowError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for TimeOverflowError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{} seconds is too large to be encoded to a 16 bit 512 second interval",
            self.seconds
        )
    }
}

internals::impl_std_error! {
    impl error::Error for TimeOverflowError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { seconds: _ } = self;
            None
        }
    }
}

/// Error returned when [`is_satisfied_by`] is incorrectly called.
///
/// [`is_satisfied_by`]: super::NumberOfBlocks::is_satisfied_by
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidHeightError {
    /// The `chain_tip` argument.
    pub(crate) chain_tip: BlockHeight,
    /// The `utxo_mined_at` argument.
    pub(crate) utxo_mined_at: BlockHeight,
}

impl From<Infallible> for InvalidHeightError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidHeightError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "is_satisfied_by arguments invalid (probably the wrong way around) chain_tip: {} utxo_mined_at: {}", self.chain_tip, self.utxo_mined_at
        )
    }
}

internals::impl_std_error! {
    impl error::Error for InvalidHeightError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { chain_tip: _, utxo_mined_at: _ } = self;
            None
        }
    }
}

/// Error returned when [`is_satisfied_by`] is incorrectly called.
///
/// [`is_satisfied_by`]: super::NumberOf512Seconds::is_satisfied_by
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidTimeError {
    /// The `chain_tip` argument.
    pub(crate) chain_tip: BlockMtp,
    /// The `utxo_prev_block_mtp` argument.
    pub(crate) utxo_prev_block_mtp: BlockMtp,
}

impl From<Infallible> for InvalidTimeError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for InvalidTimeError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "is_satisfied_by arguments invalid (probably the wrong way around) chain_tip: {} utxo_prev_block_mtp: {}", self.chain_tip, self.utxo_prev_block_mtp
        )
    }
}

internals::impl_std_error! {
    impl error::Error for InvalidTimeError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { chain_tip: _, utxo_prev_block_mtp: _ } = self;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "alloc")]
    use alloc::string::ToString;
    #[cfg(feature = "std")]
    use std::error::Error;

    #[cfg(feature = "alloc")]
    use crate::{
        locktime::relative::{LockTime, NumberOf512Seconds, NumberOfBlocks},
        BlockHeight, BlockMtp, BlockMtpInterval, Sequence,
    };

    #[test]
    #[cfg(feature = "alloc")]
    fn error_display_is_non_empty() {
        // DisabledLockTimeError - parse disabled lock time
        let disabled = Sequence::MAX; // Sequence with disable flag set
        let e = LockTime::from_sequence(disabled).unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // TimeOverflowError - time too large for relative locktime
        let too_big = BlockMtpInterval::MAX;
        let e = too_big.to_relative_mtp_interval_floor().unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // InvalidHeightError - is_satisfied_by with invalid args
        let blocks = NumberOfBlocks::from_count(10);
        let e = blocks
            .is_satisfied_by(BlockHeight::from_u32(5), Some(BlockHeight::from_u32(10)))
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // InvalidTimeError - is_satisfied_by with invalid args
        let time = NumberOf512Seconds::from_512_second_intervals(10);
        let e =
            time.is_satisfied_by(BlockMtp::from_u32(5), Some(BlockMtp::from_u32(10))).unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_none());

        // IsSatisfiedBy*Error
        let time_lock = LockTime::from_512_second_intervals(10);
        let height_lock = LockTime::from_block_count(10);

        // IsSatisfiedByError - wraps InvalidHeightError or InvalidTimeError
        // Error when chain_tip < utxo_mined_at (args wrong way around)
        // blocks type
        let e = height_lock
            .is_satisfied_by(
                BlockHeight::from_u32(5),
                BlockMtp::ZERO,
                Some(BlockHeight::from_u32(10)),
                Some(BlockMtp::ZERO),
            )
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        // time type
        let e = time_lock
            .is_satisfied_by(
                BlockHeight::ZERO,
                BlockMtp::from_u32(5),
                Some(BlockHeight::ZERO),
                Some(BlockMtp::from_u32(10)),
            )
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());

        // IsSatisfiedByHeightError
        // Incompatible type
        let e = time_lock
            .is_satisfied_by_height(BlockHeight::from_u32(5), Some(BlockHeight::from_u32(10)))
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        // Satisfaction type
        let e = height_lock
            .is_satisfied_by_height(BlockHeight::from_u32(5), Some(BlockHeight::from_u32(10)))
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());

        // IsSatisfiedByTimeError
        // Incompatible type
        let e = height_lock
            .is_satisfied_by_time(BlockMtp::from_u32(5), Some(BlockMtp::from_u32(10)))
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
        // Satisfaction type
        let e = time_lock
            .is_satisfied_by_time(BlockMtp::from_u32(5), Some(BlockMtp::from_u32(10)))
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(e.source().is_some());
    }
}
