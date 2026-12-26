// SPDX-License-Identifier: CC0-1.0

//! Test the API surface (not functionality) of `bitcoin-units`.
//!
//! See [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) and the [rust-bitcoin policies](../../docs/policy.md).

// Intentionally put all features so that gates don't kill readability.
#![cfg(feature = "encoding")]
#![cfg(feature = "serde")]
#![cfg(feature = "arbitrary")]
#![cfg(feature = "std")]
#![allow(dead_code)]
#![allow(unused_imports)]

// These imports test "typical" usage by user code.
use bitcoin_units::locktime::{absolute, relative}; // Typical usage is `absolute::LockTime`.
use bitcoin_units::{
    amount, block, fee_rate, locktime, parse_int, pow, result, sequence, time, weight, Amount,
    BlockHeight, BlockHeightInterval, BlockMtp, BlockMtpInterval, BlockTime, FeeRate, NumOpResult,
    Sequence, SignedAmount, Weight,
};
use test_tools::type_groups;

// Groups of units public types for testing semantics. Each type is listed once, in one group.
// Each test below decides one trait for every type. An answer forced by a supertrait, like
// `Clone` on a `Copy` type or `Ord` on a type without `PartialEq`, is not a decision and is
// left out, see `traits` below.
type_groups! {
    $ units;
    // A trait must be listed here to be checked, with its supertraits. Implementing a trait forces
    // its supertraits, and missing a supertrait forces the trait to be missing. A forced answer is
    // never a decision, so `units!` rejects it.
    traits = [
        Arbitrary => (for<'a> ::arbitrary::Arbitrary<'a>),
        Clone => (::core::clone::Clone),
        Copy: Clone => (::core::marker::Copy),
        Debug => (::core::fmt::Debug),
        Decode => (::encoding::Decode),
        Decoder => (::encoding::Decoder),
        Default => (::core::default::Default),
        Deserialize => (for<'de> ::serde::Deserialize<'de>),
        Display => (::core::fmt::Display),
        Encode => (::encoding::Encode),
        Encoder => (::encoding::Encoder),
        Eq: PartialEq => (::core::cmp::Eq),
        Error: Debug + Display => (::std::error::Error),
        ExactSizeEncoder: Encoder => (::encoding::ExactSizeEncoder),
        FromInfallible => (::core::convert::From<::core::convert::Infallible>),
        FromStr => (::core::str::FromStr),
        Hash => (::core::hash::Hash),
        Ord: Eq + PartialOrd => (::core::cmp::Ord),
        PartialEq => (::core::cmp::PartialEq),
        PartialOrd: PartialEq => (::core::cmp::PartialOrd),
        Send => (::core::marker::Send),
        Serialize => (::serde::Serialize),
        Sync => (::core::marker::Sync),
    ];
    // The value types.
    group structs = [
        amount::Amount,
        amount::SignedAmount,
        block::BlockHeight,
        block::BlockHeightInterval,
        block::BlockMtp,
        block::BlockMtpInterval,
        fee_rate::FeeRate,
        locktime::absolute::Height,
        locktime::absolute::MedianTimePast,
        locktime::relative::NumberOf512Seconds,
        locktime::relative::NumberOfBlocks,
        pow::CompactTarget,
        pow::Target,
        pow::Work,
        sequence::Sequence,
        time::BlockTime,
        weight::Weight,
    ];
    // All public non-error enums.
    group enums = [
        amount::Denomination,
        locktime::absolute::LockTime,
        locktime::relative::LockTime,
        result::MathOp,
        result::NumOpResult<Amount>,
    ];
    // Formatting adapters.
    group adapters = [amount::Display];
    // Every error type, feature gated ones included.
    group errors = [
        amount::AmountDecoderError,
        amount::BadPositionError,
        amount::InvalidCharacterError,
        amount::MissingDenominationError,
        amount::MissingDigitsError,
        amount::OutOfRangeError,
        amount::ParseAmountError,
        amount::ParseDenominationError,
        amount::ParseError,
        amount::PossiblyConfusingDenominationError,
        amount::TooPreciseError,
        amount::UnknownDenominationError,
        block::BlockCountOverflowError,
        block::BlockHeightDecoderError,
        locktime::absolute::ConversionError,
        locktime::absolute::IncompatibleHeightError,
        locktime::absolute::IncompatibleTimeError,
        locktime::absolute::LockTimeDecoderError,
        locktime::absolute::ParseHeightError,
        locktime::absolute::ParseTimeError,
        locktime::relative::DisabledLockTimeError,
        locktime::relative::IncompatibleHeightError,
        locktime::relative::IncompatibleTimeError,
        locktime::relative::InvalidHeightError,
        locktime::relative::InvalidTimeError,
        locktime::relative::IsSatisfiedByError,
        locktime::relative::IsSatisfiedByHeightError,
        locktime::relative::IsSatisfiedByTimeError,
        locktime::relative::TimeOverflowError,
        parse_int::ParseIntError,
        parse_int::PrefixedHexError,
        parse_int::UnprefixedHexError,
        pow::CompactTargetDecoderError,
        pow::InvalidCompactTargetError,
        pow::ParseTargetError,
        pow::ParseWorkError,
        pow::ZeroConversionError,
        result::NumOpError,
        sequence::SequenceDecoderError,
        time::BlockTimeDecoderError,
    ];
    // All public decoder types.
    group decoders = [
        amount::AmountDecoder,
        block::BlockHeightDecoder,
        locktime::absolute::LockTimeDecoder,
        pow::CompactTargetDecoder,
        sequence::SequenceDecoder,
        time::BlockTimeDecoder,
    ];
    // All public encoder types. The lifetime is a `PhantomData` marker, so `'static` probes work.
    group encoders = [
        amount::AmountEncoder<'static>,
        block::BlockHeightEncoder<'static>,
        locktime::absolute::LockTimeEncoder<'static>,
        pow::CompactTargetEncoder<'static>,
        sequence::SequenceEncoder<'static>,
        time::BlockTimeEncoder<'static>,
    ];
    // Every encoder and decoder.
    union codecs = decoders | encoders;
    // Every public type that is not an error, encoder or decoder.
    union public_types = structs | enums | adapters;
    // Every public type.
    union all = public_types | errors | codecs;
}

#[test]
fn clone_trait() {
    units! { Clone;
        // C-COMMON-TRAITS: Every public type implements `Clone`.
        adapters: implements;
        // POLICY: Errors derive `Clone`.
        errors: implements;
        // Codecs derive `Debug, Clone` like the consensus_encoding codecs they wrap.
        codecs: implements;
    }
}

#[test]
fn copy_trait() {
    units! { Copy;
        // C-COMMON-TRAITS: Every value type and enum is `Copy`.
        // POLICY: Value types use the standard derive set.
        // `LockTime` derives `Copy` over its heights and times.
        structs: implements;
        enums: implements;
        // PROPOSED: A formatting adapter is just for printing.
        adapters: does_not_implement;
        // POLICY: Errors do not derive `Copy` unless they have to.
        errors: does_not_implement except = [
            // `NumOpResult` is `Copy` and holds it.
            result::NumOpError,
        ];
        // Codecs derive only `Debug, Clone` like the consensus_encoding codecs they wrap.
        codecs: does_not_implement;
    }
}

#[test]
fn debug_trait() {
    units! { Debug;
        // C-DEBUG: Every public type implements `Debug`.
        // POLICY: Value types use the standard derive set.
        public_types: implements;
        // Codecs derive `Debug, Clone` like the consensus_encoding codecs they wrap.
        codecs: implements;
    }
}

#[test]
fn default_trait() {
    units! { Default;
        // PROPOSED: Do not assume a natural default exists for these.
        structs: does_not_implement except = [
            // PROPOSED: Zero is an ok default for an amount.
            amount::Amount,
            amount::SignedAmount,
            // PROPOSED: Zero is an ok default for an interval.
            block::BlockHeightInterval,
            block::BlockMtpInterval,
            locktime::relative::NumberOf512Seconds,
            locktime::relative::NumberOfBlocks,
        ];
        // PROPOSED: Formatting adapter has nothing to default to.
        adapters: does_not_implement;
        // PROPOSED: No variant is a natural default.
        enums: does_not_implement;
        // PROPOSED: There is no default failure.
        errors: does_not_implement;
        // P-DECODERS: Decoders have a default constructor.
        decoders: implements;
        // The consensus_encoding encoders they wrap have no `Default`.
        encoders: does_not_implement;
    }
}

#[test]
fn display_trait() {
    units! { Display;
        // PROPOSED: Every value type, enum and formatting adapter prints.
        public_types: implements except = [
            // PROPOSED: There is no canonical unit. `to_sat_per_*` methods make it a caller's
            // choice.
            fee_rate::FeeRate,
            // PROPOSED: A result is matched on, the error inside it is what prints.
            result::NumOpResult<Amount>,
        ];
        // PROPOSED: Encoders and decoders return bytes and are not printed.
        codecs: does_not_implement;
    }
}

#[test]
fn partial_eq_trait() {
    units! { PartialEq;
        // PROPOSED: A formatting adapter is just for printing.
        adapters: does_not_implement;
        // Codecs derive only `Debug, Clone` like the consensus_encoding codecs they wrap.
        codecs: does_not_implement;
    }
}

#[test]
fn eq_trait() {
    units! { Eq;
        // C-COMMON-TRAITS: Every value type and enum implements `Eq`.
        // POLICY: Value types use the standard derive set.
        structs: implements;
        enums: implements;
        // POLICY: Every error type derives `Eq`.
        errors: implements;
    }
}

#[test]
fn partial_ord_trait() {
    units! { PartialOrd;
        // C-COMMON-TRAITS: Every value type implements `PartialOrd`.
        // POLICY: Value types use the standard derive set.
        structs: implements except = [
            // The order of compact u32 has no meaning, and converting to Target may put 2
            // CompactTargets on the same Target while Eq correctly identifies them as distinct.
            pow::CompactTarget,
        ];
        // POLICY: Consider carefully before deriving, it bakes variant order into the public API.
        enums: does_not_implement except = [
            // It has one variant per magnitude, ordered from smallest to largest.
            amount::Denomination,
        ];
        // PROPOSED: Errors are not ordered.
        errors: does_not_implement;
    }
}

#[test]
fn ord_trait() {
    units! { Ord;
        // C-COMMON-TRAITS: Every value type implements `Ord`.
        // POLICY: Value types use the standard derive set.
        structs: implements except = [pow::CompactTarget];
        // POLICY: Follows `PartialOrd`.
        enums: follows PartialOrd;
    }
}

#[test]
fn hash_trait() {
    units! { Hash;
        // C-COMMON-TRAITS: Every public type SHOULD implement Hash
        // POLICY: Value types use the standard derive set.
        // `LockTime` derives `Hash` over its heights and times.
        public_types: implements except = [
            // PROPOSED: A formatting adapter is just for printing.
            amount::Display,
            // PROPOSED: Only labels a failed operation inside an error, never a key.
            result::MathOp,
            // `NumOpResult` holds a `NumOpError`.
            result::NumOpResult<Amount>,
        ];
        // PROPOSED: Every field inside error must implement Hash too.
        errors: does_not_implement;
        // Codecs derive only `Debug, Clone` like the consensus_encoding codecs they wrap.
        codecs: does_not_implement;
    }
}

#[test]
fn send_trait() {
    units! { Send;
        // C-SEND-SYNC: Every public type implements `Send`.
        all: implements;
    }
}

#[test]
fn sync_trait() {
    units! { Sync;
        // C-SEND-SYNC: Every public type implements `Sync`.
        all: implements;
    }
}

#[test]
fn serialize_trait() {
    units! { Serialize;
        // C-SERDE: Data structures implement `Serialize`.
        structs: implements except = [
            // PROPOSED: No canonical unit, sats or BTC? Pick via `serde(with =
            // "amount::serde::as_sat")`.
            amount::Amount,
            amount::SignedAmount,
            // PROPOSED: No canonical unit or rounding, pick a `fee_rate::serde::as_sat_per_*`
            // module.
            fee_rate::FeeRate,
        ];
        // PROPOSED: Denominations are a display concern and the arithmetic result types are
        // transient.
        enums: does_not_implement except = [
            // PROPOSED: The locktime is stored as a `u32` that can be serialized.
            locktime::absolute::LockTime,
            locktime::relative::LockTime,
        ];
        // PROPOSED: A formatting adapter is just for printing.
        adapters: does_not_implement;
        // PROPOSED: Errors are just for reporting.
        errors: does_not_implement;
        // PROPOSED: Encoders and decoders only hold bytes mid-conversion, so they don't need
        // serialization.
        codecs: does_not_implement;
    }
}

#[test]
fn deserialize_trait() {
    units! { Deserialize;
        // C-SERDE: Data structures implement `Deserialize`.
        // POLICY: Follows `Serialize`.
        all: follows Serialize;
    }
}

#[test]
fn arbitrary_trait() {
    units! { Arbitrary;
        // P-ARBITRARY: Public types implement `Arbitrary`.
        public_types: implements except = [
            // TODO: IMPLEMENT, not satisfied yet
            amount::Display,
        ];
        // TODO: IMPLEMENT, not satisfied yet
        errors: does_not_implement;
        // The consensus_encoding codecs they wrap have no `Arbitrary`.
        codecs: does_not_implement;
    }
}

#[test]
fn from_infallible_trait() {
    units! { FromInfallible;
        // P-ERROR-INFALLIBLE: Every error type implements `From<Infallible>`.
        errors: implements;
        // PROPOSED: Only errors convert from `Infallible`.
        public_types: does_not_implement;
        codecs: does_not_implement;
    }
}

#[test]
fn error_trait() {
    units! { Error;
        // C-GOOD-ERR: Every error type implements `std::error::Error`.
        // POLICY: Public errors implement `std::error::Error`.
        errors: implements;
        // PROPOSED: Not an error.
        public_types: does_not_implement;
    }
}

#[test]
fn from_str_trait() {
    units! { FromStr;
        // PROPOSED: `FromStr` and `Display` should be complementary, and `FromStr` parses decimal.
        public_types: follows Display except = [
            // PROPOSED: Displays just a number for both variants, so a string cannot tell blocks
            // from time.
            locktime::relative::LockTime,
            // PROPOSED: Only printed inside error messages.
            result::MathOp,
            // PROPOSED: A formatting adapter is just for printing.
            amount::Display,
        ];
        // PROPOSED: Error messages are for reading, not parsing.
        errors: does_not_implement;
        // POLICY: Follows `Display`.
        codecs: follows Display;
    }
}

#[test]
fn encode_trait() {
    units! { Encode;
        // PROPOSED: Protocol only has a wire format for fields of a transaction, block header or
        // p2p message.
        structs: does_not_implement except = [
            // PROPOSED: The value of a transaction output.
            amount::Amount,
            // PROPOSED: The start height of the p2p `getcfilters` and `getcfheaders` messages.
            block::BlockHeight,
            // PROPOSED: Fields of a block header.
            pow::CompactTarget,
            time::BlockTime,
            // PROPOSED: A field of a transaction input.
            sequence::Sequence,
        ];
        // PROPOSED: Same rule, no enum has a wire format on its own.
        enums: does_not_implement except = [
            // PROPOSED: The lock time field of a transaction.
            locktime::absolute::LockTime,
        ];
        // PROPOSED: A formatting adapter is just for printing.
        adapters: does_not_implement;
        // PROPOSED: Errors never go on the wire.
        errors: does_not_implement;
        // PROPOSED: They produce the wire format, they do not have one.
        codecs: does_not_implement;
    }
}

#[test]
fn decode_trait() {
    units! { Decode;
        // POLICY: Follows `Encode`.
        all: follows Encode;
    }
}

#[test]
fn encoder_trait() {
    units! { Encoder;
        // PROPOSED: A decoder only reads.
        decoders: does_not_implement;
        // PROPOSED: A value codec is expressed through `Encode` and `Decode`.
        public_types: does_not_implement;
        // PROPOSED: Errors are not codecs.
        errors: does_not_implement;
    }
    units! { ExactSizeEncoder;
        // PROPOSED: Every encoded type has a fixed size, so the length is known before encoding.
        encoders: implements;
    }
    units! { Decoder;
        // `Decode` names each decoder as its `Decoder`.
        decoders: implements;
        // PROPOSED: An encoder only writes.
        encoders: does_not_implement;
        // PROPOSED: A value codec is expressed through `Encode` and `Decode`.
        public_types: does_not_implement;
        // PROPOSED: Errors are not codecs.
        errors: does_not_implement;
    }
}

/// C-DEBUG-NONEMPTY: Tests that all public non-error types have non-empty Debug.
#[test]
fn c_debug_nonempty() {
    let debug = [
        format!("{:?}", amount::Denomination::Bitcoin),
        format!("{:?}", absolute::LockTime::Blocks(absolute::Height::MAX)),
        format!("{:?}", relative::LockTime::Blocks(relative::NumberOfBlocks::MAX)),
        format!("{:?}", result::MathOp::Add),
        format!("{:?}", result::NumOpResult::Valid(Amount::MAX)),
        format!("{:?}", Amount::MAX),
        format!("{:?}", Amount::MAX.display_in(amount::Denomination::Bitcoin)),
        format!("{:?}", SignedAmount::MAX),
        format!("{:?}", BlockHeight::MAX),
        format!("{:?}", BlockHeightInterval::MAX),
        format!("{:?}", BlockMtp::MAX),
        format!("{:?}", BlockMtpInterval::MAX),
        format!("{:?}", FeeRate::MAX),
        format!("{:?}", absolute::Height::MAX),
        format!("{:?}", absolute::MedianTimePast::MAX),
        format!("{:?}", relative::NumberOf512Seconds::MAX),
        format!("{:?}", relative::NumberOfBlocks::MAX),
        format!("{:?}", pow::CompactTarget::from_consensus(u32::MAX)),
        format!("{:?}", pow::Target::MAX),
        format!("{:?}", pow::Target::MAX.to_work()),
        format!("{:?}", Sequence::MAX),
        format!("{:?}", BlockTime::from_u32(u32::MAX)),
        format!("{:?}", Weight::MAX),
    ];
    for s in debug {
        assert!(!s.is_empty());
    }
}

/// C-OBJECT: Tests that traits are object-safe where appropriate.
#[test]
fn c_object() {
    // If this builds then traits are dyn compatible.
    struct Traits {
        // These traits are explicitly not dyn compatible.
        // b: Box<dyn amount::serde::SerdeAmount>,
        // c: Box<dyn amount::serde::SerdeAmountForOpt>,
        // d: Box<dyn parse::Integer>, // Because of core::num::ParseIntError
    }
}

macro_rules! assert_format_matches {
    ($type:expr, $num:expr) => {
        let got = format!("{:o}", $type);
        let want = format!("{:o}", $num);
        assert_eq!(got, want);

        let got = format!("{:b}", $type);
        let want = format!("{:b}", $num);
        assert_eq!(got, want);

        let got = format!("{:x}", $type);
        let want = format!("{:x}", $num);
        assert_eq!(got, want);

        let got = format!("{:X}", $type);
        let want = format!("{:X}", $num);
        assert_eq!(got, want);
    };
}

/// C-NEWTYPE: Newtype wrappers format identically to their inner types, maintaining transparency.
#[test]
fn c_newtype_transparent_format() {
    // Confirm that for a set of pseudo-random numbers, formatting is equivalent to the inner value
    let mut rand_num = 10;
    for _ in 0..50 {
        assert_format_matches!(Amount::from_sat_u32(rand_num), rand_num);
        assert_format_matches!(BlockHeight::from(rand_num), rand_num);
        assert_format_matches!(BlockHeightInterval::from(rand_num), rand_num);
        assert_format_matches!(BlockMtp::from(rand_num), rand_num);
        assert_format_matches!(BlockMtpInterval::from(rand_num), rand_num);
        assert_format_matches!(BlockTime::from(rand_num), rand_num);
        assert_format_matches!(
            relative::NumberOfBlocks::from_count(rand_num as u16),
            rand_num as u16
        );
        assert_format_matches!(
            relative::NumberOf512Seconds::from_512_second_intervals(rand_num as u16),
            rand_num as u16
        );
        assert_format_matches!(Sequence::from_consensus(rand_num), rand_num);
        assert_format_matches!(Weight::from_wu(rand_num.into()), u64::from(rand_num));

        if let Ok(height) = absolute::Height::from_u32(rand_num) {
            assert_format_matches!(height, rand_num);
        }
        if let Ok(mtp) = absolute::MedianTimePast::from_u32(rand_num) {
            assert_format_matches!(mtp, rand_num);
        }
        if let Ok(ssat) = SignedAmount::from_sat(i64::from(rand_num)) {
            assert_format_matches!(ssat, rand_num);
            assert_format_matches!(-ssat, -i64::from(rand_num));
        }

        rand_num = rand_num.wrapping_mul(1039).wrapping_add(677);
    }
}

/// P-CONSISTENT-EXPORTS: Tests that modules are exported from the crate root.
#[test]
fn p_consistent_exports_crate_modules() {
    use bitcoin_units::{
        amount, block, fee_rate, locktime, parse_int, pow, result, sequence, time, weight,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that type aliases are exported from the crate root.
#[test]
fn p_consistent_exports_crate_types() {
    use bitcoin_units::{
        Amount, BlockHeight, BlockHeightInterval, BlockMtp, BlockMtpInterval, BlockTime,
        CompactTarget, FeeRate, NumOpResult, Sequence, SignedAmount, Target, Weight, Work,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `amount` module.
#[test]
fn p_consistent_exports_amount() {
    use bitcoin_units::amount::{
        Amount, AmountDecoder, AmountDecoderError, AmountEncoder, Denomination, Display,
        OutOfRangeError, ParseAmountError, ParseDenominationError, ParseError, SignedAmount,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `amount::error` module.
#[test]
fn p_consistent_exports_amount_error() {
    use bitcoin_units::amount::error::{
        BadPositionError, InvalidCharacterError, MissingDenominationError, MissingDigitsError,
        OutOfRangeError, ParseAmountError, ParseDenominationError, ParseError,
        PossiblyConfusingDenominationError, TooPreciseError, UnknownDenominationError,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `block` module.
#[test]
fn p_consistent_exports_block() {
    use bitcoin_units::block::{
        BlockCountOverflowError, BlockHeight, BlockHeightDecoder, BlockHeightDecoderError,
        BlockHeightEncoder, BlockHeightInterval, BlockMtp, BlockMtpInterval,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `sequence` module.
#[test]
fn p_consistent_exports_sequence() {
    use bitcoin_units::sequence::{
        Sequence, SequenceDecoder, SequenceDecoderError, SequenceEncoder,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `fee_rate` module.
#[test]
fn p_consistent_exports_fee_rate() {
    use bitcoin_units::fee_rate::FeeRate;
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `locktime::absolute` module.
#[test]
fn p_consistent_exports_locktime_absolute() {
    use bitcoin_units::locktime::absolute::error::{
        ConversionError as _, IncompatibleHeightError as _, IncompatibleTimeError as _,
        LockTimeDecoderError as _, ParseHeightError as _, ParseTimeError as _,
    };
    use bitcoin_units::locktime::absolute::{
        ConversionError, IncompatibleHeightError, IncompatibleTimeError, LockTimeDecoder,
        LockTimeDecoderError, LockTimeEncoder, ParseHeightError, ParseTimeError,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `locktime::relative` module.
#[test]
fn p_consistent_exports_locktime_relative() {
    use bitcoin_units::locktime::relative::error::{
        DisabledLockTimeError as _, InvalidHeightError as _, InvalidTimeError as _,
        IsSatisfiedByError as _, IsSatisfiedByHeightError as _, IsSatisfiedByTimeError as _,
        TimeOverflowError as _,
    };
    use bitcoin_units::locktime::relative::{
        DisabledLockTimeError, InvalidHeightError, InvalidTimeError, IsSatisfiedByError,
        IsSatisfiedByHeightError, IsSatisfiedByTimeError, NumberOf512Seconds, NumberOfBlocks,
        TimeOverflowError,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `parse_int` module.
#[test]
fn p_consistent_exports_parse() {
    use bitcoin_units::parse_int::{ParseIntError, PrefixedHexError, UnprefixedHexError};
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `result` module.
#[test]
fn p_consistent_exports_result() {
    use bitcoin_units::result::{MathOp, NumOpError, NumOpResult};
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `pow` module.
#[test]
fn p_consistent_exports_pow() {
    use bitcoin_units::pow::{
        CompactTarget, CompactTargetDecoder, CompactTargetDecoderError, CompactTargetEncoder,
        InvalidCompactTargetError, ParseTargetError, ParseWorkError, Target, Work,
        ZeroConversionError,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `time` module.
#[test]
fn p_consistent_exports_time() {
    use bitcoin_units::time::{
        BlockTime, BlockTimeDecoder, BlockTimeDecoderError, BlockTimeEncoder,
    };
}

/// P-CONSISTENT-EXPORTS: Tests that all types can be imported from the `weight` module.
#[test]
fn p_consistent_exports_weight() {
    use bitcoin_units::weight::Weight;
}

/// P-DEFAULT-CHANGE: Tests regression for Default implementation values.
#[test]
fn p_default_change() {
    assert_eq!(Amount::default(), Amount::ZERO);
    assert_eq!(SignedAmount::default(), SignedAmount::ZERO);
    assert_eq!(BlockHeightInterval::default(), BlockHeightInterval::ZERO);
    assert_eq!(BlockMtpInterval::default(), BlockMtpInterval::ZERO);
    assert_eq!(relative::NumberOf512Seconds::default(), relative::NumberOf512Seconds::ZERO);
    assert_eq!(relative::NumberOfBlocks::default(), relative::NumberOfBlocks::ZERO);
}

/// P-DECODERS: Tests that decoders implement a constructor method.
#[test]
fn p_decoders_implement_new() {
    let _ = amount::AmountDecoder::new();
    let _ = block::BlockHeightDecoder::new();
    let _ = locktime::absolute::LockTimeDecoder::new();
    let _ = pow::CompactTargetDecoder::new();
    let _ = sequence::SequenceDecoder::new();
    let _ = time::BlockTimeDecoder::new();
}
