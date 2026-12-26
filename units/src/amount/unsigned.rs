// SPDX-License-Identifier: CC0-1.0

//! An unsigned bitcoin amount.

#[cfg(feature = "alloc")]
use alloc::string::{String, ToString};
use core::str::FromStr;
use core::{default, fmt};

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use internals::const_casts;
use NumOpResult as R;

#[cfg(feature = "encoding")]
use super::error::AmountDecoderError;
use super::error::{ParseAmountErrorInner, ParseErrorInner};
use super::{
    parse_signed_to_satoshi, split_amount_and_denomination, Denomination, Display, DisplayStyle,
    OutOfRangeError, ParseAmountError, ParseError, SignedAmount,
};
use crate::result::{MathErrorKind, MathOp, NumOpError as E, NumOpResult};
use crate::{parse_int, FeeRate, Weight};

mod encapsulate {
    use super::OutOfRangeError;

    /// An amount.
    ///
    /// The [`Amount`] type can be used to express bitcoin amounts that support arithmetic and
    /// conversion to various denominations. The [`Amount`] type does not implement [`serde`] traits
    /// but we do provide modules for serializing as satoshis or bitcoin.
    ///
    /// The type is limited to 21 million bitcoins and provides a convenient way to handle
    /// arithmetic errors. See the [module documentation](crate::amount) for rationale and further
    /// guidance.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "serde")] {
    /// use serde::{Serialize, Deserialize};
    /// use bitcoin_units::Amount;
    ///
    /// #[derive(Serialize, Deserialize)]
    /// struct Foo {
    ///     // If you are using `rust-bitcoin` then `bitcoin::amount::serde::as_sat` also works.
    ///     #[serde(with = "bitcoin_units::amount::serde::as_sat")]  // Also `serde::as_btc`.
    ///     amount: Amount,
    /// }
    /// # }
    /// ```
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Amount(u64);

    impl Amount {
        /// The maximum value of an amount.
        #[doc(alias = "MAX_MONEY")]
        pub const MAX: Self = Self(21_000_000 * 100_000_000);

        /// The minimum value of an amount.
        pub const MIN: Self = Self(0);

        /// Gets the number of satoshis in this [`Amount`].
        ///
        /// # Examples
        ///
        /// ```
        /// # use bitcoin_units::Amount;
        /// assert_eq!(Amount::ONE_BTC.to_sat(), 100_000_000);
        /// ```
        #[inline]
        pub const fn to_sat(self) -> u64 { self.0 }

        /// Constructs a new [`Amount`] from the given number of satoshis.
        ///
        /// # Errors
        ///
        /// If `satoshi` is outside of valid range (greater than [`Self::MAX`]).
        ///
        /// # Examples
        ///
        /// ```
        /// # use bitcoin_units::{amount, Amount};
        /// # let sat = 100_000;
        /// let amount = Amount::from_sat(sat)?;
        /// assert_eq!(amount.to_sat(), sat);
        /// # Ok::<_, amount::OutOfRangeError>(())
        /// ```
        #[inline]
        pub const fn from_sat(satoshi: u64) -> Result<Self, OutOfRangeError> {
            if satoshi > Self::MAX.to_sat() {
                Err(OutOfRangeError { is_signed: false, is_greater_than_max: true })
            } else {
                Ok(Self(satoshi))
            }
        }
    }
}
#[doc(inline)]
pub use encapsulate::Amount;

impl Amount {
    /// The zero amount.
    pub const ZERO: Self = Self::from_sat_u32(0);

    /// Exactly one satoshi.
    pub const ONE_SAT: Self = Self::from_sat_u32(1);

    /// Exactly one bitcoin.
    pub const ONE_BTC: Self = Self::from_btc_u16(1);

    /// Exactly fifty bitcoin.
    pub const FIFTY_BTC: Self = Self::from_btc_u16(50);

    /// The number of bytes that an amount contributes to the size of a transaction.
    pub const SIZE: usize = 8; // Serialized length of a u64.

    /// Gets the number of millisatoshis in this [`Amount`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::Amount;
    /// assert_eq!(Amount::ONE_BTC.to_msat(), 100_000_000_000);
    /// ```
    #[inline]
    pub const fn to_msat(self) -> u64 {
        // Proof that overflow is impossible
        const _: () = assert!(Amount::MAX.to_sat().checked_mul(1000).is_some());
        self.to_sat() * 1000
    }

    /// Constructs a new [`Amount`] with satoshi precision and the given number of satoshis.
    ///
    /// Accepts a `u32` which is guaranteed to be in range for the type, but which can only
    /// represent roughly 0 to 42.95 BTC.
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    pub const fn from_sat_u32(satoshi: u32) -> Self {
        let sats = const_casts::u32_to_u64(satoshi);
        match Self::from_sat(sats) {
            Ok(amount) => amount,
            Err(_) =>
                panic!("unreachable - u32 input [0 to 4,294,967,295 satoshis] is within range"),
        }
    }

    /// Converts from a value expressing a decimal number of bitcoin to an [`Amount`].
    ///
    /// <div class="warning">
    ///
    /// Due to precision loss, using floats for financial operations is generally not
    /// recommended. It can be avoided by using an integer number of satoshis or string-encoded
    /// btc in APIs that require it.
    ///
    /// </div>
    ///
    /// # Errors
    ///
    /// If the amount is too precise, negative, or greater than [`Amount::MAX`] (21,000,000 BTC).
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::{amount, Amount};
    /// let amount = Amount::from_btc(0.01)?;
    /// assert_eq!(amount.to_sat(), 1_000_000);
    /// # Ok::<_, amount::ParseAmountError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn from_btc(btc: f64) -> Result<Self, ParseAmountError> {
        Self::from_float_in(btc, Denomination::Bitcoin)
    }

    /// Converts from a value expressing a whole number of bitcoin to an [`Amount`].
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    pub fn from_int_btc<T: Into<u16>>(whole_bitcoin: T) -> Self {
        Self::from_btc_u16(whole_bitcoin.into())
    }

    /// Converts from a value expressing a whole number of bitcoin to an [`Amount`]
    /// in const context.
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    pub const fn from_btc_u16(whole_bitcoin: u16) -> Self {
        let btc = const_casts::u16_to_u64(whole_bitcoin);
        let sats = btc * 100_000_000;

        match Self::from_sat(sats) {
            Ok(amount) => amount,
            Err(_) => panic!("unreachable - 65,535 BTC is within range"),
        }
    }

    /// Parses a decimal string as a value in the given [`Denomination`].
    ///
    /// Note: This only parses the value string. If you want to parse a string
    /// containing the value with denomination, use [`FromStr`].
    ///
    /// # Errors
    ///
    /// If the amount is too precise, negative, or greater than [`Amount::MAX`] (21,000,000 BTC).
    #[inline]
    pub fn from_str_in(s: &str, denom: Denomination) -> Result<Self, ParseAmountError> {
        let (is_neg, amount) =
            parse_signed_to_satoshi(s, denom).map_err(|error| error.convert(false))?;
        if is_neg {
            return Err(OutOfRangeError::negative())
                .map_err(ParseAmountErrorInner::OutOfRange)
                .map_err(ParseAmountError);
        }
        Self::try_from(amount).map_err(ParseAmountErrorInner::OutOfRange).map_err(ParseAmountError)
    }

    /// Parses amounts with denomination suffix as produced by [`Self::to_string_with_denomination`]
    /// or with [`fmt::Display`].
    ///
    /// If you want to parse only the amount without the denomination, use [`Self::from_str_in`].
    ///
    /// # Errors
    ///
    /// If the amount is too big, too precise or negative.
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::{amount, Amount};
    /// let amount = Amount::from_str_with_denomination("0.1 BTC")?;
    /// assert_eq!(amount, Amount::from_sat_u32(10_000_000));
    /// # Ok::<_, amount::ParseError>(())
    /// ```
    #[inline]
    pub fn from_str_with_denomination(s: &str) -> Result<Self, ParseError> {
        let (amt, denom) = split_amount_and_denomination(s)?;
        Self::from_str_in(amt, denom).map_err(ParseErrorInner::Amount).map_err(ParseError)
    }

    /// Expresses this [`Amount`] as a floating-point value in the given [`Denomination`].
    ///
    /// <div class="warning">
    ///
    /// Due to precision loss, using floats for financial operations is generally not
    /// recommended. It can be avoided by using an integer number of satoshis or string-encoded
    /// btc in APIs that require it.
    ///
    /// </div>
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, Amount, Denomination};
    /// let amount = Amount::from_sat(100_000)?;
    /// assert_eq!(amount.to_float_in(Denomination::Bitcoin), 0.001);
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    #[allow(clippy::missing_panics_doc)]
    pub fn to_float_in(self, denom: Denomination) -> f64 {
        self.to_string_in(denom).parse::<f64>().unwrap()
    }

    /// Expresses this [`Amount`] as a floating-point value in bitcoin.
    ///
    /// <div class="warning">
    ///
    /// Due to precision loss, using floats for financial operations is generally not
    /// recommended. It can be avoided by using an integer number of satoshis or string-encoded
    /// btc in APIs that require it.
    ///
    /// </div>
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, Amount, Denomination};
    /// let amount = Amount::from_sat(100_000)?;
    /// assert_eq!(amount.to_btc(), amount.to_float_in(Denomination::Bitcoin));
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn to_btc(self) -> f64 { self.to_float_in(Denomination::Bitcoin) }

    /// Constructs an [`Amount`] from floating-point notation in the given [`Denomination`].
    ///
    /// <div class="warning">
    ///
    /// Due to precision loss, using floats for financial operations is generally not
    /// recommended. It can be avoided by using an integer number of satoshis or string-encoded btc
    /// in APIs that require it.
    ///
    /// </div>
    ///
    /// # Errors
    ///
    /// If the amount is too big, too precise or negative.
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn from_float_in(value: f64, denom: Denomination) -> Result<Self, ParseAmountError> {
        if value < 0.0 {
            return Err(OutOfRangeError::negative())
                .map_err(ParseAmountErrorInner::OutOfRange)
                .map_err(ParseAmountError);
        }
        // This is inefficient, but the safest way to deal with this. The parsing logic is safe.
        // Any performance-critical application should not be dealing with floats.
        Self::from_str_in(&value.to_string(), denom)
    }

    /// Constructs a new [`Amount`] from a prefixed hex string.
    ///
    /// # Errors
    ///
    /// If the input string is not a valid hex representation of an amount in sats or it does not
    /// include the `0x` prefix.
    #[inline]
    pub fn from_sat_hex(s: &str) -> Result<Self, ParseAmountError> {
        let amount = parse_int::hex_u64_prefixed(s)
            .map_err(ParseAmountErrorInner::PrefixedHex)
            .map_err(ParseAmountError)?;
        Self::from_sat(amount).map_err(ParseAmountErrorInner::OutOfRange).map_err(ParseAmountError)
    }

    /// Constructs a new [`Amount`] from an unprefixed hex string.
    ///
    /// # Errors
    ///
    /// If the input string is not a valid hex representation of an amount in sats or if it
    /// includes the `0x` prefix.
    #[inline]
    pub fn from_sat_unprefixed_hex(s: &str) -> Result<Self, ParseAmountError> {
        let amount = parse_int::hex_u64_unprefixed(s)
            .map_err(ParseAmountErrorInner::UnprefixedHex)
            .map_err(ParseAmountError)?;
        Self::from_sat(amount).map_err(ParseAmountErrorInner::OutOfRange).map_err(ParseAmountError)
    }

    /// Constructs a new object that implements [`fmt::Display`] in the given [`Denomination`].
    ///
    /// This function is useful if you do not wish to allocate. See also [`Self::to_string_in`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, Amount, Denomination};
    /// # use std::fmt::Write;
    /// let amount = Amount::from_sat(10_000_000)?;
    /// let mut output = String::new();
    /// let _ = write!(&mut output, "{}", amount.display_in(Denomination::Bitcoin));
    /// assert_eq!(output, "0.1");
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[must_use]
    pub fn display_in(self, denomination: Denomination) -> Display {
        Display {
            sats_abs: self.to_sat(),
            is_negative: false,
            style: DisplayStyle::FixedDenomination { denomination, show_denomination: false },
        }
    }

    /// Constructs a new object that implements [`fmt::Display`] dynamically selecting
    /// [`Denomination`].
    ///
    /// This will use BTC for values greater than or equal to 1 BTC and satoshis otherwise. To
    /// avoid confusion the denomination is always shown.
    #[inline]
    #[must_use]
    pub fn display_dynamic(self) -> Display {
        Display {
            sats_abs: self.to_sat(),
            is_negative: false,
            style: DisplayStyle::DynamicDenomination,
        }
    }

    /// Returns a formatted string representing this [`Amount`] in the given [`Denomination`].
    ///
    /// Returned string does not include the denomination.
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, Amount, Denomination};
    /// let amount = Amount::from_sat(10_000_000)?;
    /// assert_eq!(amount.to_string_in(Denomination::Bitcoin), "0.1");
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn to_string_in(self, denom: Denomination) -> String { self.display_in(denom).to_string() }

    /// Returns a formatted string representing this [`Amount`] in the given [`Denomination`],
    /// suffixed with the abbreviation for the denomination.
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, Amount, Denomination};
    /// let amount = Amount::from_sat(10_000_000)?;
    /// assert_eq!(amount.to_string_with_denomination(Denomination::Bitcoin), "0.1 BTC");
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn to_string_with_denomination(self, denom: Denomination) -> String {
        self.display_in(denom).show_denomination().to_string()
    }

    /// Checked addition.
    ///
    /// Returns [`None`] if the sum is larger than [`Amount::MAX`].
    #[inline]
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        // Unchecked add ok, adding two values less than `MAX_MONEY` cannot overflow a `u64`.
        let Ok(amount) = Self::from_sat(self.to_sat() + rhs.to_sat()) else { return None };
        Some(amount)
    }

    /// Checked subtraction.
    ///
    /// Returns [`None`] if overflow occurred.
    #[inline]
    #[must_use]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_sub(rhs.to_sat()) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Checked multiplication.
    ///
    /// Returns [`None`] if the product is larger than [`Amount::MAX`].
    #[inline]
    #[must_use]
    pub const fn checked_mul(self, rhs: u64) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_mul(rhs) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Checked integer division.
    ///
    /// Be aware that integer division loses the remainder if no exact division can be made.
    ///
    /// Returns [`None`] if `rhs == 0`.
    #[inline]
    #[must_use]
    pub const fn checked_div(self, rhs: u64) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_div(rhs) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Checked remainder.
    ///
    /// Returns [`None`] if `rhs == 0`.
    #[inline]
    #[must_use]
    pub const fn checked_rem(self, rhs: u64) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_rem(rhs) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Converts to a signed amount.
    #[inline]
    #[rustfmt::skip] // Moves code comments to the wrong line.
    #[allow(clippy::missing_panics_doc)]
    pub fn to_signed(self) -> SignedAmount {
        SignedAmount::from_sat(self.to_sat() as i64) // Cast ok, signed amount and amount share positive range.
            .expect("range of Amount is within range of SignedAmount")
    }

    /// Infallibly subtracts one [`Amount`] from another returning a [`SignedAmount`].
    ///
    /// Since [`SignedAmount::MIN`] is equivalent to `-`[`Amount::MAX`] subtraction of two signed
    /// amounts can never overflow a [`SignedAmount`].
    #[inline]
    #[must_use]
    pub fn signed_sub(self, rhs: Self) -> SignedAmount {
        (self.to_signed() - rhs.to_signed())
            .expect("difference of two amounts is always within SignedAmount range")
    }

    /// Checked weight floor division.
    ///
    /// Be aware that integer division loses the remainder if no exact division
    /// can be made. See also [`Self::div_by_weight_ceil`].
    #[inline]
    pub const fn div_by_weight_floor(self, weight: Weight) -> NumOpResult<FeeRate> {
        let wu = weight.to_wu() as u128;

        let sats = self.to_sat() as u128;
        match (sats * 4_000_000).checked_div(wu) {
            Some(fee_rate) if fee_rate <= const_casts::u64_to_u128(u64::MAX) =>
                R::Valid(FeeRate::from_sat_per_mvb(fee_rate as u64)),
            Some(_) => R::Error(E::while_doing(MathErrorKind::Overflow {
                op: MathOp::Div,
                is_negative: false,
            })),
            None => R::Error(E::while_doing(MathErrorKind::DivByZero)),
        }
    }

    /// Checked weight ceiling division.
    ///
    /// Be aware that integer division loses the remainder if no exact division
    /// can be made. This method rounds up ensuring the transaction fee rate is
    /// sufficient. See also [`Self::div_by_weight_floor`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::{amount, Amount, FeeRate, Weight};
    /// let amount = Amount::from_sat(10)?;
    /// let weight = Weight::from_wu(200);
    /// let fee_rate = amount.div_by_weight_ceil(weight).expect("valid fee rate");
    /// assert_eq!(fee_rate, FeeRate::from_sat_per_kwu_u32(50));
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    pub const fn div_by_weight_ceil(self, weight: Weight) -> NumOpResult<FeeRate> {
        let wu = weight.to_wu() as u128;
        if wu == 0 {
            return R::Error(E::while_doing(MathErrorKind::DivByZero));
        }

        let sats = self.to_sat() as u128;
        // No need to use checked arithmetic because wu is non-zero.
        let fee_rate = (sats * 4_000_000).div_ceil(wu);
        if fee_rate <= const_casts::u64_to_u128(u64::MAX) {
            R::Valid(FeeRate::from_sat_per_mvb(fee_rate as u64))
        } else {
            R::Error(E::while_doing(MathErrorKind::Overflow {
                op: MathOp::Div,
                is_negative: false,
            }))
        }
    }

    /// Checked fee rate floor division.
    ///
    /// Computes the maximum weight that would result in a fee less than or equal to this amount
    /// at the given `fee_rate`. Uses floor division to ensure the resulting weight doesn't cause
    /// the fee to exceed the amount.
    ///
    /// # Errors
    ///
    /// Returns an error if `fee_rate` is zero, or if the resulting weight would exceed
    /// [`Weight::MAX`].
    #[inline]
    pub const fn div_by_fee_rate_floor(self, fee_rate: FeeRate) -> NumOpResult<Weight> {
        let rate = fee_rate.to_sat_per_mvb() as u128;
        let sats = self.to_sat() as u128;
        match (sats * 4_000_000).checked_div(rate) {
            Some(wu) if wu <= const_casts::u64_to_u128(u64::MAX) =>
                R::Valid(Weight::from_wu(wu as u64)),
            Some(_) => R::Error(E::while_doing(MathErrorKind::Overflow {
                op: MathOp::Div,
                is_negative: false,
            })),
            None => R::Error(E::while_doing(MathErrorKind::DivByZero)),
        }
    }

    /// Checked fee rate ceiling division.
    ///
    /// Computes the minimum weight that would result in a fee greater than or equal to this amount
    /// at the given `fee_rate`. Uses ceiling division to ensure the resulting weight is sufficient.
    ///
    /// # Errors
    ///
    /// Returns an error if `fee_rate` is zero, or if the resulting weight would exceed
    /// [`Weight::MAX`].
    #[inline]
    pub const fn div_by_fee_rate_ceil(self, fee_rate: FeeRate) -> NumOpResult<Weight> {
        // Operate on u128 to gracefully handle potential intermediate overflow
        // case below, e.g. Amount::MAX * 4_000_000 > u64::MAX.
        let rate = const_casts::u64_to_u128(fee_rate.to_sat_per_mvb());
        let sats = const_casts::u64_to_u128(self.to_sat());
        if rate == 0 {
            return R::Error(E::while_doing(MathErrorKind::DivByZero));
        }
        // Save division until the end to keep precision (no intermediate integer rounding).
        let wu = (sats * 4_000_000).div_ceil(rate);
        if wu <= const_casts::u64_to_u128(u64::MAX) {
            R::Valid(Weight::from_wu(wu as u64))
        } else {
            R::Error(E::while_doing(MathErrorKind::Overflow {
                op: MathOp::Div,
                is_negative: false,
            }))
        }
    }

    /// Efficiently sums the amounts.
    ///
    /// This function is a logical equivalent to iterating and summing the amounts, however it is
    /// optimized for summing large slices of amounts where overflow is considered unlikely. The
    /// exact optimizations are unspecified but they take advantage of the 21M bound.
    ///
    /// For performance, this function may use SIMD or similar techniques which may cause it to do
    /// potentially more work in case of overflow than what a simple loop with `checked_add` would
    /// do. This should be considered if DoS is a concern, however it's not expected that the
    /// additional work will be larger than addition of a reasonably small multiple of 8784
    /// elements.
    ///
    /// Also note that because this method is trying to optimize for SIMD, among other things,
    /// passing only a handful of amounts is expected to be **slower** than just adding them up
    /// naively.
    ///
    /// Turning on AVX2 target feature or a similar one may produce significantly better assembly
    /// but we cannot guarantee any particular optimization. The general idea behind this is mainly
    /// avoiding unneeded overflow checks and we mostly let the compiler handle the rest.
    #[inline]
    pub fn sum(amounts: &[Self]) -> NumOpResult<Self> {
        use crate::result::OptionExt;

        Self::sum_inner(amounts).valid_or_error(MathOp::Add)
    }

    /// Implements `sum` - see its doc for details.
    ///
    /// Convenience function to be able to use the ? operator, since we don't need to keep math
    /// operation around - we know it's addition.
    #[inline]
    fn sum_inner(amounts: &[Self]) -> Option<Self> {
        use internals::slice::SliceExt;

        let mut sum = Self::ZERO;
        // u64::MAX / 21M btc gives us 8784, so summing up that many items is guaranteed not to
        // overflow. By adding up chunks of that many amounts we can process each without overflow
        // checks and only check overflows after each chunk. By skipping overflow checks, the
        // compiler can auto-vectorize this. This number also happens to be divisible by 16 (and
        // 48), so the compiler will nicely take advantage of it.
        let (chunks, remaining) = amounts.bitcoin_as_chunks::<8784>();
        // Notably add_unchecked is not faster - I already checked, it produces same assembly. Same
        // with assert_unchecked.
        for partial in chunks.iter().map(|chunk| chunk.iter().copied().map(Self::to_sat).sum::<u64>()) {
            sum = sum.try_add_sat(partial)?;
        }

        // The remainder is guaranteed to be even smaller than 8784, so it can be also summed
        // efficiently. The compiler will only have to account for it no longer being guaranteed to
        // be divisible by 16.
        sum = sum.try_add_sat(remaining.iter().copied().map(Amount::to_sat).sum::<u64>())?;

        Some(sum)
    }

    /// Helper that more efficiently adds a potentially-out-of-range number of sats.
    ///
    /// Branching on overflow check is likely a bit more efficient than a range check and we only
    /// care about the number becoming out-of-range. This method thus should be more efficient than
    /// converting the right hand side and then doing addition.
    #[inline(always)]
    fn try_add_sat(self, sats: u64) -> Option<Self> {
        self.to_sat().checked_add(sats).and_then(|sats| Self::from_sat(sats).ok())
    }
}

crate::internal_macros::impl_fmt_traits_for_u32_wrapper!(Amount, to_sat);

impl default::Default for Amount {
    #[inline]
    fn default() -> Self { Self::ZERO }
}

impl fmt::Debug for Amount {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Amount({} SAT)", self.to_sat())
    }
}

// No one should depend on a binding contract for Display for this type.
// Just using bitcoin denominated string.
impl fmt::Display for Amount {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self.display_in(Denomination::Bitcoin).show_denomination(), f)
    }
}

impl FromStr for Amount {
    type Err = ParseError;

    /// Parses a string slice where the slice includes a denomination.
    ///
    /// If the returned value would be zero, then no denomination is required. Negative zero is
    /// rejected.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let result = Self::from_str_with_denomination(s);

        match result {
            Err(ParseError(ParseErrorInner::MissingDenomination(_))) => {
                let d = Self::from_str_in(s, Denomination::Satoshi);

                if d == Ok(Self::ZERO) {
                    Ok(Self::ZERO)
                } else {
                    result
                }
            }
            _ => result,
        }
    }
}

impl TryFrom<SignedAmount> for Amount {
    type Error = OutOfRangeError;

    #[inline]
    fn try_from(value: SignedAmount) -> Result<Self, Self::Error> { value.to_unsigned() }
}

#[cfg(feature = "encoding")]
impl encoding::Encode for Amount {
    type Encoder<'e> = AmountEncoder<'e>;

    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> {
        AmountEncoder::new(encoding::ArrayEncoder::without_length_prefix(
            self.to_sat().to_le_bytes(),
        ))
    }
}

#[cfg(feature = "encoding")]
impl encoding::Decode for Amount {
    type Decoder = AmountDecoder;
}

#[cfg(feature = "encoding")]
encoding::encoder_newtype_exact! {
    /// The encoder for the [`Amount`] type.
    #[derive(Debug, Clone)]
    pub struct AmountEncoder<'e>(encoding::ArrayEncoder<8>);
}

#[cfg(feature = "encoding")]
crate::decoder_newtype! {
    /// The decoder for the [`Amount`] type.
    #[derive(Debug, Clone)]
    pub struct AmountDecoder(encoding::ArrayDecoder<8>);

    /// Constructs a new [`Amount`] decoder.
    pub const fn new() -> Self { Self(encoding::ArrayDecoder::new()) }

    fn map_push_bytes_err(e: encoding::UnexpectedEofError) -> AmountDecoderError {
        AmountDecoderError::eof(e)
    }

    fn end(result: Result<[u8; 8], encoding::UnexpectedEofError>) -> Result<Amount, AmountDecoderError> {
        let value = result.map_err(AmountDecoderError::eof)?;
        let a = u64::from_le_bytes(value);
        Amount::from_sat(a).map_err(AmountDecoderError::out_of_range)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for Amount {
    #[inline]
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let sats = u.int_in_range(Self::MIN.to_sat()..=Self::MAX.to_sat())?;
        Ok(Self::from_sat(sats).expect("range is valid"))
    }
}

#[cfg(test)]
mod tests {
    use super::Amount;

    #[test]
    fn sum() {
        let short = [Amount::from_sat_u32(42); 1000];
        assert_eq!(Amount::sum(&short).unwrap(), Amount::from_sat_u32(42 * 1000));
        let exact = [Amount::from_sat_u32(42); 8784];
        assert_eq!(Amount::sum(&exact).unwrap(), Amount::from_sat_u32(42 * 8784));
        let longer = [Amount::from_sat_u32(42); 8784 + 30];
        assert_eq!(Amount::sum(&longer).unwrap(), Amount::from_sat_u32(42 * (8784 + 30)));
        let very_long = [Amount::from_sat_u32(42); 8784 * 5 + 30];
        assert_eq!(Amount::sum(&very_long).unwrap(), Amount::from_sat_u32(42 * (8784 * 5 + 30)));
        let overflowing_short = [Amount::MAX; 2];
        assert!(Amount::sum(&overflowing_short).is_error());
        let overflowing_exact = [Amount::MAX; 8784];
        assert!(Amount::sum(&overflowing_exact).is_error());
        let overflowing_longer = [Amount::MAX; 8784 + 30];
        assert!(Amount::sum(&overflowing_longer).is_error());
        let overflowing_very_long = [Amount::MAX; 8784 * 5 + 30];
        assert!(Amount::sum(&overflowing_very_long).is_error());
    }
}
