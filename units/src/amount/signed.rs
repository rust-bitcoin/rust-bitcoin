// SPDX-License-Identifier: CC0-1.0

//! A signed bitcoin amount.

#[cfg(feature = "alloc")]
use alloc::string::{String, ToString};
use core::str::FromStr;
use core::{default, fmt};

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};

use super::error::{ParseAmountErrorInner, ParseErrorInner};
use super::{
    parse_signed_to_satoshi, split_amount_and_denomination, Amount, Denomination, Display,
    DisplayStyle, OutOfRangeError, ParseAmountError, ParseError,
};
use crate::parse_int;
use crate::result::{MathOp, NumOpResult};

mod encapsulate {
    use super::OutOfRangeError;

    /// A signed amount.
    ///
    /// The [`SignedAmount`] type can be used to express bitcoin amounts that support arithmetic and
    /// conversion to various denominations. The [`SignedAmount`] type does not implement [`serde`]
    /// traits but we do provide modules for serializing as satoshis or bitcoin.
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
    /// use bitcoin_units::SignedAmount;
    ///
    /// #[derive(Serialize, Deserialize)]
    /// struct Foo {
    ///     // If you are using `rust-bitcoin` then `bitcoin::amount::serde::as_sat` also works.
    ///     #[serde(with = "bitcoin_units::amount::serde::as_sat")]  // Also `serde::as_btc`.
    ///     amount: SignedAmount,
    /// }
    /// # }
    /// ```
    ///
    /// [`NumOpResult`]: crate::result::NumOpResult
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SignedAmount(i64);

    impl SignedAmount {
        /// The maximum value of an amount.
        #[doc(alias = "MAX_MONEY")]
        pub const MAX: Self = Self(21_000_000 * 100_000_000);

        /// The minimum value of an amount.
        pub const MIN: Self = Self(-21_000_000 * 100_000_000);

        /// Gets the number of satoshis in this [`SignedAmount`].
        ///
        /// # Examples
        ///
        /// ```
        /// # use bitcoin_units::SignedAmount;
        /// assert_eq!(SignedAmount::ONE_BTC.to_sat(), 100_000_000);
        /// ```
        #[inline]
        pub const fn to_sat(self) -> i64 { self.0 }

        /// Constructs a new [`SignedAmount`] from the given number of satoshis.
        ///
        /// # Errors
        ///
        /// If `satoshi` is outside of valid range (see [`Self::MAX`]).
        ///
        /// # Examples
        ///
        /// ```
        /// # use bitcoin_units::{amount, SignedAmount};
        /// # let sat = -100_000;
        /// let amount = SignedAmount::from_sat(sat)?;
        /// assert_eq!(amount.to_sat(), sat);
        /// # Ok::<_, amount::OutOfRangeError>(())
        /// ```
        #[inline]
        pub const fn from_sat(satoshi: i64) -> Result<Self, OutOfRangeError> {
            if satoshi < Self::MIN.to_sat() {
                Err(OutOfRangeError { is_signed: true, is_greater_than_max: false })
            } else if satoshi > Self::MAX.to_sat() {
                Err(OutOfRangeError { is_signed: true, is_greater_than_max: true })
            } else {
                Ok(Self(satoshi))
            }
        }
    }
}
#[doc(inline)]
pub use encapsulate::SignedAmount;
use internals::const_casts;

impl SignedAmount {
    /// The zero amount.
    pub const ZERO: Self = Self::from_sat_i32(0);

    /// Exactly one satoshi.
    pub const ONE_SAT: Self = Self::from_sat_i32(1);

    /// Exactly one bitcoin.
    pub const ONE_BTC: Self = Self::from_btc_i16(1);

    /// Exactly fifty bitcoin.
    pub const FIFTY_BTC: Self = Self::from_btc_i16(50);

    /// Gets the number of millisatoshis in this [`SignedAmount`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::SignedAmount;
    /// assert_eq!(SignedAmount::ONE_BTC.to_msat(), 100_000_000_000);
    /// ```
    #[inline]
    pub const fn to_msat(self) -> i64 {
        // Proof that overflow is impossible
        const _: () = assert!(SignedAmount::MAX.to_sat().checked_mul(1000).is_some());
        const _: () = assert!(SignedAmount::MIN.to_sat().checked_mul(1000).is_some());
        self.to_sat() * 1000
    }

    /// Constructs a new [`SignedAmount`] with satoshi precision and the given number of satoshis.
    ///
    /// Accepts an `i32` which is guaranteed to be in range for the type, but which can only
    /// represent roughly -21.47 to 21.47 BTC.
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    pub const fn from_sat_i32(satoshi: i32) -> Self {
        let sats = satoshi as i64; // cannot use i64::from in a constfn
        match Self::from_sat(sats) {
            Ok(amount) => amount,
            Err(_) => panic!("unreachable - i32 input [-2,147,483,648 to 2,147,483,647 satoshis] is within range"),
        }
    }

    /// Constructs a [`SignedAmount`] value from a `u64` satoshi value.
    ///
    /// # Errors
    ///
    /// Returns an [`OutOfRangeError`] if the satoshi value > [`Self::MAX`].
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    fn from_sat_u64(satoshi: u64) -> Result<Self, ParseAmountError> {
        // u64 -> i64 only fails if value is greater than i64::MAX, which is also > Self::MAX.
        let amount = i64::try_from(satoshi)
            .map_err(|_| OutOfRangeError { is_signed: true, is_greater_than_max: true })
            .map_err(ParseAmountErrorInner::OutOfRange)
            .map_err(ParseAmountError)?;
        Self::from_sat(amount).map_err(ParseAmountErrorInner::OutOfRange).map_err(ParseAmountError)
    }

    /// Converts from a value expressing a decimal number of bitcoin to a [`SignedAmount`].
    ///
    /// # Errors
    ///
    /// If the amount is too big (positive or negative) or too precise.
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
    /// # use bitcoin_units::{amount, SignedAmount};
    /// let amount = SignedAmount::from_btc(-0.01)?;
    /// assert_eq!(amount.to_sat(), -1_000_000);
    /// # Ok::<_, amount::ParseAmountError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn from_btc(btc: f64) -> Result<Self, ParseAmountError> {
        Self::from_float_in(btc, Denomination::Bitcoin)
    }

    /// Converts from a value expressing a whole number of bitcoin to a [`SignedAmount`].
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    pub fn from_int_btc<T: Into<i16>>(whole_bitcoin: T) -> Self {
        Self::from_btc_i16(whole_bitcoin.into())
    }

    /// Converts from a value expressing a whole number of bitcoin to a [`SignedAmount`]
    /// in const context.
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    pub const fn from_btc_i16(whole_bitcoin: i16) -> Self {
        let btc = const_casts::i16_to_i64(whole_bitcoin);
        let sats = btc * 100_000_000;

        match Self::from_sat(sats) {
            Ok(amount) => amount,
            Err(_) => panic!("unreachable - 32,767 BTC is within range"),
        }
    }

    /// Parses a decimal string as a value in the given [`Denomination`].
    ///
    /// Note: This only parses the value string. If you want to parse a string
    /// containing the value with denomination, use [`FromStr`].
    ///
    /// # Errors
    ///
    /// If the amount is too big (positive or negative) or too precise.
    #[inline]
    pub fn from_str_in(s: &str, denom: Denomination) -> Result<Self, ParseAmountError> {
        parse_signed_to_satoshi(s, denom)
            .map(|(_, amount)| amount)
            .map_err(|error| error.convert(true))
    }

    /// Parses amounts with denomination suffix as produced by [`Self::to_string_with_denomination`]
    /// or with [`fmt::Display`].
    ///
    /// If you want to parse only the amount without the denomination, use [`Self::from_str_in`].
    ///
    /// # Errors
    ///
    /// If the amount is too big (positive or negative) or too precise.
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::{amount, SignedAmount};
    /// let amount = SignedAmount::from_str_with_denomination("0.1 BTC")?;
    /// assert_eq!(amount, SignedAmount::from_sat_i32(10_000_000));
    /// # Ok::<_, amount::ParseError>(())
    /// ```
    #[inline]
    pub fn from_str_with_denomination(s: &str) -> Result<Self, ParseError> {
        let (amt, denom) = split_amount_and_denomination(s)?;
        Self::from_str_in(amt, denom).map_err(ParseErrorInner::Amount).map_err(ParseError)
    }

    /// Expresses this [`SignedAmount`] as a floating-point value in the given [`Denomination`].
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
    /// # use bitcoin_units::amount::{self, SignedAmount, Denomination};
    /// let amount = SignedAmount::from_sat(100_000)?;
    /// assert_eq!(amount.to_float_in(Denomination::Bitcoin), 0.001);
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    #[allow(clippy::missing_panics_doc)]
    pub fn to_float_in(self, denom: Denomination) -> f64 {
        self.to_string_in(denom).parse::<f64>().unwrap()
    }

    /// Constructs a new [`SignedAmount`] from a prefixed hex string.
    ///
    /// This can only parse an unsigned quantity.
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
        Self::from_sat_u64(amount)
    }

    /// Constructs a new [`SignedAmount`] from an unprefixed hex string.
    ///
    /// This can only parse an unsigned quantity.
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
        Self::from_sat_u64(amount)
    }

    /// Expresses this [`SignedAmount`] as a floating-point value in bitcoin.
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
    /// # use bitcoin_units::amount::{self, SignedAmount, Denomination};
    /// let amount = SignedAmount::from_sat(100_000)?;
    /// assert_eq!(amount.to_btc(), amount.to_float_in(Denomination::Bitcoin));
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn to_btc(self) -> f64 { self.to_float_in(Denomination::Bitcoin) }

    /// Constructs a [`SignedAmount`] from floating-point notation in the given [`Denomination`].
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
    /// If the amount is too big (positive or negative) or too precise.
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn from_float_in(value: f64, denom: Denomination) -> Result<Self, ParseAmountError> {
        // This is inefficient, but the safest way to deal with this. The parsing logic is safe.
        // Any performance-critical application should not be dealing with floats.
        Self::from_str_in(&value.to_string(), denom)
    }

    /// Constructs a new object that implements [`fmt::Display`] in the given [`Denomination`].
    ///
    /// This function is useful if you do not wish to allocate. See also [`Self::to_string_in`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, SignedAmount, Denomination};
    /// # use std::fmt::Write;
    /// let amount = SignedAmount::from_sat(10_000_000)?;
    /// let mut output = String::new();
    /// let _ = write!(&mut output, "{}", amount.display_in(Denomination::Bitcoin));
    /// assert_eq!(output, "0.1");
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[must_use]
    pub fn display_in(self, denomination: Denomination) -> Display {
        Display {
            sats_abs: self.unsigned_abs().to_sat(),
            is_negative: self.is_negative(),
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
            sats_abs: self.unsigned_abs().to_sat(),
            is_negative: self.is_negative(),
            style: DisplayStyle::DynamicDenomination,
        }
    }

    /// Returns a formatted string representing this [`SignedAmount`] in the given [`Denomination`].
    ///
    /// Returned string does not include the denomination.
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, SignedAmount, Denomination};
    /// let amount = SignedAmount::from_sat(10_000_000)?;
    /// assert_eq!(amount.to_string_in(Denomination::Bitcoin), "0.1");
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn to_string_in(self, denom: Denomination) -> String { self.display_in(denom).to_string() }

    /// Returns a formatted string representing this [`SignedAmount`] in the given [`Denomination`],
    /// suffixed with the abbreviation for the denomination.
    ///
    /// # Examples
    ///
    /// ```
    /// # use bitcoin_units::amount::{self, SignedAmount, Denomination};
    /// let amount = SignedAmount::from_sat(10_000_000)?;
    /// assert_eq!(amount.to_string_with_denomination(Denomination::Bitcoin), "0.1 BTC");
    /// # Ok::<_, amount::OutOfRangeError>(())
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn to_string_with_denomination(self, denom: Denomination) -> String {
        self.display_in(denom).show_denomination().to_string()
    }

    /// Gets the absolute value of this [`SignedAmount`].
    ///
    /// This function never overflows or panics, unlike `i64::abs()`.
    #[inline]
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub const fn abs(self) -> Self {
        // `i64::abs()` can never overflow because SignedAmount::MIN == -MAX_MONEY.
        match Self::from_sat(self.to_sat().abs()) {
            Ok(amount) => amount,
            Err(_) => panic!("a positive signed amount is always valid"),
        }
    }

    /// Gets the absolute value of this [`SignedAmount`] returning [`Amount`].
    #[inline]
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn unsigned_abs(self) -> Amount {
        self.abs().to_unsigned().expect("a positive signed amount is always valid")
    }

    /// Returns a number representing the sign of this [`SignedAmount`].
    ///
    /// - `0` if the amount is zero.
    /// - `1` if the amount is positive.
    /// - `-1` if the amount is negative.
    #[inline]
    #[must_use]
    pub fn signum(self) -> i64 { self.to_sat().signum() }

    /// Checks if this [`SignedAmount`] is positive.
    ///
    /// Returns `true` if this [`SignedAmount`] is positive and `false` if
    /// this [`SignedAmount`] is zero or negative.
    #[inline]
    pub fn is_positive(self) -> bool { self.to_sat().is_positive() }

    /// Checks if this [`SignedAmount`] is negative.
    ///
    /// Returns `true` if this [`SignedAmount`] is negative and `false` if
    /// this [`SignedAmount`] is zero or positive.
    #[inline]
    pub fn is_negative(self) -> bool { self.to_sat().is_negative() }

    /// Checked addition.
    ///
    /// Returns [`None`] if the sum is above [`SignedAmount::MAX`] or below [`SignedAmount::MIN`].
    #[inline]
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_add(rhs.to_sat()) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Checked subtraction.
    ///
    /// Returns [`None`] if the difference is above [`SignedAmount::MAX`] or below
    /// [`SignedAmount::MIN`].
    #[inline]
    #[must_use]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_sub(rhs.to_sat()) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Checked multiplication.
    ///
    /// Returns [`None`] if the product is above [`SignedAmount::MAX`] or below
    /// [`SignedAmount::MIN`].
    #[inline]
    #[must_use]
    pub const fn checked_mul(self, rhs: i64) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_mul(rhs) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Checked integer division.
    ///
    /// Be aware that integer division loses the remainder if no exact division can be made.
    ///
    /// Returns [`None`] if `rhs == 0`. Notably, overflow is impossible even when `rhs == -1`
    /// because `self` is never `i64::MIN`.
    #[inline]
    #[must_use]
    pub const fn checked_div(self, rhs: i64) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_div(rhs) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Checked remainder.
    ///
    /// Returns [`None`] if `rhs == 0`.
    #[inline]
    #[must_use]
    pub const fn checked_rem(self, rhs: i64) -> Option<Self> {
        let Some(sat) = self.to_sat().checked_rem(rhs) else { return None };
        let Ok(amount) = Self::from_sat(sat) else { return None };
        Some(amount)
    }

    /// Subtraction that doesn't allow negative [`SignedAmount`]s.
    ///
    /// Returns [`None`] if either `self`, `rhs` or the result is strictly negative.
    #[inline]
    #[must_use]
    pub fn positive_sub(self, rhs: Self) -> Option<Self> {
        if self.is_negative() || rhs.is_negative() || rhs > self {
            None
        } else {
            self.checked_sub(rhs)
        }
    }

    /// Converts to an unsigned amount.
    ///
    /// # Errors
    ///
    /// If the amount is negative.
    #[inline]
    #[allow(clippy::missing_panics_doc)]
    pub fn to_unsigned(self) -> Result<Amount, OutOfRangeError> {
        if self.is_negative() {
            Err(OutOfRangeError::negative())
        } else {
            // Cast ok, checked not negative above.
            Ok(Amount::from_sat(self.to_sat() as u64)
                .expect("a positive signed amount is always valid"))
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
    /// additional work will be larger than addition of a reasonably small multiple of 4392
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
        // i64::MAX / 21M btc gives us 4392, so summing up that many items is guaranteed not to
        // overflow. By adding up chunks of that many amounts we can process each without overflow
        // checks and only check overflows after each chunk. By skipping overflow checks, the
        // compiler can auto-vectorize this. This number also happens to be divisible by 8 (and
        // 24), so the compiler will nicely take advantage of it.
        let (chunks, remaining) = amounts.bitcoin_as_chunks::<4392>();
        // Notably add_unchecked is not faster - I already checked, it produces same assembly. Same
        // with assert_unchecked.
        for partial in chunks.iter().map(|chunk| chunk.iter().copied().map(Self::to_sat).sum::<i64>()) {
            sum = sum.try_add_sat(partial)?;
        }

        // The remainder is guaranteed to be even smaller than 8784, so it can be also summed
        // efficiently. The compiler will only have to account for it no longer being guaranteed to
        // be divisible by 16.
        sum = sum.try_add_sat(remaining.iter().copied().map(Self::to_sat).sum::<i64>())?;

        Some(sum)
    }

    /// Helper that more efficiently adds a potentially-out-of-range number of sats.
    ///
    /// Branching on overflow check is likely a bit more efficient than a range check and we only
    /// care about the number becoming out-of-range. This method thus should be more efficient than
    /// converting the right hand side and then doing addition.
    #[inline(always)]
    fn try_add_sat(self, sats: i64) -> Option<Self> {
        self.to_sat().checked_add(sats).and_then(|sats| Self::from_sat(sats).ok())
    }
}

crate::internal_macros::impl_fmt_traits_for_u32_wrapper!(SignedAmount, to_sat);

impl default::Default for SignedAmount {
    #[inline]
    fn default() -> Self { Self::ZERO }
}

impl fmt::Debug for SignedAmount {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "SignedAmount({} SAT)", self.to_sat())
    }
}

// No one should depend on a binding contract for Display for this type.
// Just using bitcoin denominated string.
impl fmt::Display for SignedAmount {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self.display_in(Denomination::Bitcoin).show_denomination(), f)
    }
}

impl FromStr for SignedAmount {
    type Err = ParseError;

    /// Parses a string slice where the slice includes a denomination.
    ///
    /// If the returned value would be zero or negative zero, then no denomination is required.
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

impl From<Amount> for SignedAmount {
    #[inline]
    fn from(value: Amount) -> Self {
        let v = value.to_sat() as i64; // Cast ok, signed amount and amount share positive range.
        Self::from_sat(v).expect("all amounts are valid signed amounts")
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for SignedAmount {
    #[inline]
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let sats = u.int_in_range(Self::MIN.to_sat()..=Self::MAX.to_sat())?;
        Ok(Self::from_sat(sats).expect("range is valid"))
    }
}

#[cfg(test)]
mod tests {
    use super::SignedAmount;

    #[test]
    fn sum() {
        let short = [SignedAmount::from_sat_i32(42); 1000];
        assert_eq!(SignedAmount::sum(&short).unwrap(), SignedAmount::from_sat_i32(42 * 1000));
        let exact = [SignedAmount::from_sat_i32(42); 8784];
        assert_eq!(SignedAmount::sum(&exact).unwrap(), SignedAmount::from_sat_i32(42 * 8784));
        let longer = [SignedAmount::from_sat_i32(42); 8784 + 30];
        assert_eq!(SignedAmount::sum(&longer).unwrap(), SignedAmount::from_sat_i32(42 * (8784 + 30)));
        let very_long = [SignedAmount::from_sat_i32(42); 8784 * 5 + 30];
        assert_eq!(SignedAmount::sum(&very_long).unwrap(), SignedAmount::from_sat_i32(42 * (8784 * 5 + 30)));
        let overflowing_short = [SignedAmount::MAX; 2];
        assert!(SignedAmount::sum(&overflowing_short).is_error());
        let overflowing_exact = [SignedAmount::MAX; 8784];
        assert!(SignedAmount::sum(&overflowing_exact).is_error());
        let overflowing_longer = [SignedAmount::MAX; 8784 + 30];
        assert!(SignedAmount::sum(&overflowing_longer).is_error());
        let overflowing_very_long = [SignedAmount::MAX; 8784 * 5 + 30];
        assert!(SignedAmount::sum(&overflowing_very_long).is_error());
    }
}
