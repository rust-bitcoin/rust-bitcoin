// SPDX-License-Identifier: CC0-1.0

//! Test the `serde` implementations for types in `units`.

#![cfg(feature = "alloc")]
#![cfg(feature = "serde")]

use bincode::serialize;
use bitcoin_units::absolute::{Height, LockTime as AbsoluteLockTime, MedianTimePast};
use bitcoin_units::relative::{LockTime as RelativeLockTime, NumberOf512Seconds, NumberOfBlocks};
use bitcoin_units::{
    amount, fee_rate, Amount, BlockHeight, BlockHeightInterval, BlockMtp, BlockMtpInterval,
    BlockTime, CompactTarget, FeeRate, Sequence, SignedAmount, Target, Weight, Work,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// A struct that includes all the types that implement or support `serde` traits.
#[derive(Debug, Serialize, Deserialize)]
struct Serde {
    #[serde(with = "amount::serde::as_sat")]
    unsigned_as_sat: Amount,
    #[serde(with = "amount::serde::as_btc")]
    unsigned_as_btc: Amount,
    #[serde(with = "amount::serde::as_sat::opt")]
    unsigned_opt_as_sat: Option<Amount>,
    #[serde(with = "amount::serde::as_btc::opt")]
    unsigned_opt_as_btc: Option<Amount>,

    #[serde(with = "amount::serde::as_sat")]
    signed_as_sat: SignedAmount,
    #[serde(with = "amount::serde::as_btc")]
    signed_as_btc: SignedAmount,
    #[serde(with = "amount::serde::as_sat::opt")]
    signed_opt_as_sat: Option<SignedAmount>,
    #[serde(with = "amount::serde::as_btc::opt")]
    signed_opt_as_btc: Option<SignedAmount>,

    #[serde(with = "fee_rate::serde::as_sat_per_vb_floor")]
    vb_floor: FeeRate,
    #[serde(with = "fee_rate::serde::as_sat_per_vb_ceil")]
    vb_ceil: FeeRate,
    #[serde(with = "fee_rate::serde::as_sat_per_kwu_floor")]
    kwu: FeeRate,
    #[serde(with = "fee_rate::serde::as_sat_per_vb_floor::opt")]
    opt_vb_floor: Option<FeeRate>,
    #[serde(with = "fee_rate::serde::as_sat_per_vb_ceil::opt")]
    opt_vb_ceil: Option<FeeRate>,
    #[serde(with = "fee_rate::serde::as_sat_per_kwu_floor::opt")]
    opt_kwu: Option<FeeRate>,

    block_height: BlockHeight,
    block_height_interval: BlockHeightInterval,
    weight: Weight,

    block_time: BlockTime,
    seq: Sequence,

    abs_locktime: AbsoluteLockTime,
    rel_locktime: RelativeLockTime,

    target: Target,
    work: Work,
}

impl Serde {
    /// Constructs an arbitrary instance.
    fn new() -> Self {
        Self {
            unsigned_as_sat: Amount::MAX,
            unsigned_as_btc: Amount::MAX,

            unsigned_opt_as_sat: Some(Amount::MAX),
            unsigned_opt_as_btc: Some(Amount::MAX),

            signed_as_sat: SignedAmount::MAX,
            signed_as_btc: SignedAmount::MAX,

            signed_opt_as_sat: Some(SignedAmount::MAX),
            signed_opt_as_btc: Some(SignedAmount::MAX),

            vb_floor: FeeRate::from_sat_per_vb_u32(1),
            vb_ceil: FeeRate::from_sat_per_vb_u32(1),
            kwu: FeeRate::from_sat_per_vb_u32(1),

            opt_vb_floor: Some(FeeRate::from_sat_per_vb_u32(1)),
            opt_vb_ceil: Some(FeeRate::from_sat_per_vb_u32(1)),
            opt_kwu: Some(FeeRate::from_sat_per_vb_u32(1)),

            block_height: BlockHeight::MAX,
            block_height_interval: BlockHeightInterval::MAX,
            weight: Weight::MAX,

            block_time: BlockTime::from_u32(1_742_979_600),
            seq: Sequence::MAX,
            abs_locktime: AbsoluteLockTime::Blocks(Height::MAX),
            rel_locktime: RelativeLockTime::Blocks(NumberOfBlocks::MAX),

            target: Target::MAX_ATTAINABLE_MAINNET,
            work: Target::MAX_ATTAINABLE_MAINNET.to_work().unwrap(),
        }
    }
}

#[test]
fn serde_regression() {
    let t = Serde::new();
    let got = serialize(&t).unwrap();
    let want = include_bytes!("data/serde_bincode");
    assert_eq!(got, want);
}

#[track_caller]
fn sat(sat: u64) -> Amount { Amount::from_sat(sat).unwrap() }

#[track_caller]
fn ssat(ssat: i64) -> SignedAmount { SignedAmount::from_sat(ssat).unwrap() }

#[test]
fn serde_amount_as_sat_varint_round_trip() {
    // Other tests use JSON and serde_test, which carry the type with
    // the value and ignore the deserialize hint.
    // Varint bincode bytes do not say if a number is signed, so the
    // deserialize hint decides how they get decoded.
    use bincode::Options as _;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_sat")]
        pub amt: Amount,
    }

    let opts = || bincode::DefaultOptions::new().with_varint_encoding();
    for amt in [Amount::ZERO, Amount::ONE_SAT, Amount::MAX] {
        let t = T { amt };
        let bytes = opts().serialize(&t).unwrap();
        assert_eq!(opts().deserialize::<T>(&bytes).unwrap(), t);
    }
}

#[test]
#[cfg(feature = "serde")]
fn serde_amount_as_sat() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_sat")]
        pub amt: Amount,
        #[serde(with = "crate::amount::serde::as_sat")]
        pub samt: SignedAmount,
    }

    serde_test::assert_tokens(
        &T { amt: sat(123_456_789), samt: ssat(-123_456_789) },
        &[
            serde_test::Token::Struct { name: "T", len: 2 },
            serde_test::Token::Str("amt"),
            serde_test::Token::U64(123_456_789),
            serde_test::Token::Str("samt"),
            serde_test::Token::I64(-123_456_789),
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
fn serde_amount_as_sat_accepts_positive_i64() {
    #[derive(Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_sat")]
        pub amt: Amount,
    }

    serde_test::assert_de_tokens(
        &T { amt: sat(123_456_789) },
        &[
            serde_test::Token::Struct { name: "T", len: 1 },
            serde_test::Token::Str("amt"),
            serde_test::Token::I64(123_456_789),
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_amount_as_sat_vec() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_sat::vec")]
        pub amt: Vec<Amount>,
        #[serde(with = "crate::amount::serde::as_sat::vec")]
        pub samt: Vec<SignedAmount>,
    }

    serde_test::assert_tokens(
        &T {
            amt: vec![sat(123), sat(456), sat(789)],
            samt: vec![ssat(-123), ssat(-456), ssat(-789)],
        },
        &[
            serde_test::Token::Struct { name: "T", len: 2 },
            serde_test::Token::Str("amt"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::U64(123),
            serde_test::Token::U64(456),
            serde_test::Token::U64(789),
            serde_test::Token::SeqEnd,
            serde_test::Token::Str("samt"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::I64(-123),
            serde_test::Token::I64(-456),
            serde_test::Token::I64(-789),
            serde_test::Token::SeqEnd,
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
#[allow(clippy::inconsistent_digit_grouping)] // Group to show 100,000,000 sats per bitcoin.
fn serde_amount_as_btc() {
    use serde_json;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_btc")]
        pub amt: Amount,
        #[serde(with = "crate::amount::serde::as_btc")]
        pub samt: SignedAmount,
    }

    let orig = T { amt: sat(20_000_000__000_000_01), samt: ssat(-20_000_000__000_000_01) };

    let json = "{\"amt\": 20000000.00000001, \
                \"samt\": -20000000.00000001}";
    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_amount_as_btc_vec() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_btc::vec")]
        pub amt: Vec<Amount>,
        #[serde(with = "crate::amount::serde::as_btc::vec")]
        pub samt: Vec<SignedAmount>,
    }

    serde_test::assert_tokens(
        &T {
            amt: vec![sat(123), sat(456), sat(789)],
            samt: vec![ssat(-123), ssat(-456), ssat(-789)],
        },
        &[
            serde_test::Token::Struct { name: "T", len: 2 },
            serde_test::Token::Str("amt"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::F64(0.000_001_23),
            serde_test::Token::F64(0.000_004_56),
            serde_test::Token::F64(0.000_007_89),
            serde_test::Token::SeqEnd,
            serde_test::Token::Str("samt"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::F64(-0.000_001_23),
            serde_test::Token::F64(-0.000_004_56),
            serde_test::Token::F64(-0.000_007_89),
            serde_test::Token::SeqEnd,
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_amount_as_str() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_str")]
        pub amt: Amount,
        #[serde(with = "crate::amount::serde::as_str")]
        pub samt: SignedAmount,
    }

    serde_test::assert_tokens(
        &T { amt: sat(123_456_789), samt: ssat(-123_456_789) },
        &[
            serde_test::Token::Struct { name: "T", len: 2 },
            serde_test::Token::String("amt"),
            serde_test::Token::String("1.23456789"),
            serde_test::Token::String("samt"),
            serde_test::Token::String("-1.23456789"),
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_amount_as_str_vec() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::amount::serde::as_str::vec")]
        pub amt: Vec<Amount>,
        #[serde(with = "crate::amount::serde::as_str::vec")]
        pub samt: Vec<SignedAmount>,
    }

    serde_test::assert_tokens(
        &T {
            amt: vec![sat(123), sat(456), sat(789)],
            samt: vec![ssat(-123), ssat(-456), ssat(-789)],
        },
        &[
            serde_test::Token::Struct { name: "T", len: 2 },
            serde_test::Token::String("amt"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::String("0.00000123"),
            serde_test::Token::String("0.00000456"),
            serde_test::Token::String("0.00000789"),
            serde_test::Token::SeqEnd,
            serde_test::Token::String("samt"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::String("-0.00000123"),
            serde_test::Token::String("-0.00000456"),
            serde_test::Token::String("-0.00000789"),
            serde_test::Token::SeqEnd,
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
#[allow(clippy::inconsistent_digit_grouping)] // Group to show 100,000,000 sats per bitcoin.
fn serde_amount_as_btc_opt() {
    use serde_json;

    #[derive(Serialize, Deserialize, PartialEq, Debug, Eq)]
    struct T {
        #[serde(default, with = "crate::amount::serde::as_btc::opt")]
        pub amt: Option<Amount>,
        #[serde(default, with = "crate::amount::serde::as_btc::opt")]
        pub samt: Option<SignedAmount>,
    }

    let with = T { amt: Some(sat(2_500_000_00)), samt: Some(ssat(-2_500_000_00)) };
    let without = T { amt: None, samt: None };

    // Test Roundtripping
    for s in [&with, &without] {
        let v = serde_json::to_string(s).unwrap();
        let w: T = serde_json::from_str(&v).unwrap();
        assert_eq!(w, *s);

        let bytes = bincode::serialize(s).unwrap();
        let round_trip: T = bincode::deserialize(&bytes).unwrap();
        assert_eq!(round_trip, *s);
    }

    let t: T = serde_json::from_str("{\"amt\": 2.5, \"samt\": -2.5}").unwrap();
    assert_eq!(t, with);

    let t: T = serde_json::from_str("{}").unwrap();
    assert_eq!(t, without);

    let value_with: serde_json::Value =
        serde_json::from_str("{\"amt\": 2.5, \"samt\": -2.5}").unwrap();
    assert_eq!(with, serde_json::from_value(value_with).unwrap());

    let value_without: serde_json::Value = serde_json::from_str("{}").unwrap();
    assert_eq!(without, serde_json::from_value(value_without).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
#[allow(clippy::inconsistent_digit_grouping)] // Group to show 100,000,000 sats per bitcoin.
fn serde_amount_as_sat_opt() {
    use serde_json;

    #[derive(Serialize, Deserialize, PartialEq, Debug, Eq)]
    struct T {
        #[serde(default, with = "crate::amount::serde::as_sat::opt")]
        pub amt: Option<Amount>,
        #[serde(default, with = "crate::amount::serde::as_sat::opt")]
        pub samt: Option<SignedAmount>,
    }

    let with = T { amt: Some(sat(2_500_000_00)), samt: Some(ssat(-2_500_000_00)) };
    let without = T { amt: None, samt: None };

    // Test Roundtripping
    for s in [&with, &without] {
        let v = serde_json::to_string(s).unwrap();
        let w: T = serde_json::from_str(&v).unwrap();
        assert_eq!(w, *s);
    }

    let t: T = serde_json::from_str("{\"amt\": 250000000, \"samt\": -250000000}").unwrap();
    assert_eq!(t, with);

    let t: T = serde_json::from_str("{}").unwrap();
    assert_eq!(t, without);

    let value_with: serde_json::Value =
        serde_json::from_str("{\"amt\": 250000000, \"samt\": -250000000}").unwrap();
    assert_eq!(with, serde_json::from_value(value_with).unwrap());

    let value_without: serde_json::Value = serde_json::from_str("{}").unwrap();
    assert_eq!(without, serde_json::from_value(value_without).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
#[allow(clippy::inconsistent_digit_grouping)] // Group to show 100,000,000 sats per bitcoin.
fn serde_amount_as_str_opt() {
    use serde_json;

    #[derive(Serialize, Deserialize, PartialEq, Debug, Eq)]
    struct T {
        #[serde(default, with = "crate::amount::serde::as_str::opt")]
        pub amt: Option<Amount>,
        #[serde(default, with = "crate::amount::serde::as_str::opt")]
        pub samt: Option<SignedAmount>,
    }

    let with = T { amt: Some(sat(123_456_789)), samt: Some(ssat(-123_456_789)) };
    let without = T { amt: None, samt: None };

    // Test Roundtripping
    for s in [&with, &without] {
        let v = serde_json::to_string(s).unwrap();
        let w: T = serde_json::from_str(&v).unwrap();
        assert_eq!(w, *s);

        let bytes = bincode::serialize(s).unwrap();
        let round_trip: T = bincode::deserialize(&bytes).unwrap();
        assert_eq!(round_trip, *s);
    }

    let t: T =
        serde_json::from_str("{\"amt\": \"1.23456789\", \"samt\": \"-1.23456789\"}").unwrap();
    assert_eq!(t, with);

    let t: T = serde_json::from_str("{}").unwrap();
    assert_eq!(t, without);

    let value_with: serde_json::Value =
        serde_json::from_str("{\"amt\": \"1.23456789\", \"samt\": \"-1.23456789\"}").unwrap();
    assert_eq!(with, serde_json::from_value(value_with).unwrap());

    let value_without: serde_json::Value = serde_json::from_str("{}").unwrap();
    assert_eq!(without, serde_json::from_value(value_without).unwrap());
}

#[track_caller]
fn fee_rate_vb(vb: u32) -> FeeRate { FeeRate::from_sat_per_vb_u32(vb) }

#[track_caller]
fn fee_rate_kwu(vb: u32) -> FeeRate { FeeRate::from_sat_per_kwu_u32(vb) }

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_vb_floor() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "fee_rate::serde::as_sat_per_vb_floor")]
        pub fee_rate: FeeRate,
    }

    serde_test::assert_tokens(
        &T { fee_rate: fee_rate_vb(123_456_789) },
        &[
            serde_test::Token::Struct { name: "T", len: 1 },
            serde_test::Token::Str("fee_rate"),
            serde_test::Token::U64(123_456_789),
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_vb_floor_vec() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::fee_rate::serde::as_sat_per_vb_floor::vec")]
        pub fee_rates: Vec<FeeRate>,
    }

    serde_test::assert_tokens(
        &T { fee_rates: vec![fee_rate_vb(123), fee_rate_vb(456), fee_rate_vb(789)] },
        &[
            serde_test::Token::Struct { name: "T", len: 1 },
            serde_test::Token::Str("fee_rates"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::U64(123),
            serde_test::Token::U64(456),
            serde_test::Token::U64(789),
            serde_test::Token::SeqEnd,
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_kwu_floor() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::fee_rate::serde::as_sat_per_kwu_floor")]
        pub fee_rate: FeeRate,
    }

    serde_test::assert_tokens(
        &T { fee_rate: fee_rate_kwu(123_456_789) },
        &[
            serde_test::Token::Struct { name: "T", len: 1 },
            serde_test::Token::Str("fee_rate"),
            serde_test::Token::U64(123_456_789),
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_kwu_floor_vec() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::fee_rate::serde::as_sat_per_kwu_floor::vec")]
        pub fee_rates: Vec<FeeRate>,
    }

    serde_test::assert_tokens(
        &T { fee_rates: vec![fee_rate_kwu(123), fee_rate_kwu(456), fee_rate_kwu(789)] },
        &[
            serde_test::Token::Struct { name: "T", len: 1 },
            serde_test::Token::Str("fee_rates"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::U64(123),
            serde_test::Token::U64(456),
            serde_test::Token::U64(789),
            serde_test::Token::SeqEnd,
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_vb_ceil() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "fee_rate::serde::as_sat_per_vb_ceil")]
        pub fee_rate: FeeRate,
    }

    serde_test::assert_tokens(
        &T { fee_rate: fee_rate_vb(123_456_789) },
        &[
            serde_test::Token::Struct { name: "T", len: 1 },
            serde_test::Token::Str("fee_rate"),
            serde_test::Token::U64(123_456_789),
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_vb_ceil_vec() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(with = "crate::fee_rate::serde::as_sat_per_vb_ceil::vec")]
        pub fee_rates: Vec<FeeRate>,
    }

    serde_test::assert_tokens(
        &T { fee_rates: vec![fee_rate_vb(123), fee_rate_vb(456), fee_rate_vb(789)] },
        &[
            serde_test::Token::Struct { name: "T", len: 1 },
            serde_test::Token::Str("fee_rates"),
            serde_test::Token::Seq { len: Some(3) },
            serde_test::Token::U64(123),
            serde_test::Token::U64(456),
            serde_test::Token::U64(789),
            serde_test::Token::SeqEnd,
            serde_test::Token::StructEnd,
        ],
    );
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_floor_vs_ceil() {
    use serde_json;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Floor {
        #[serde(with = "fee_rate::serde::as_sat_per_vb_floor")]
        fee_rate: FeeRate,
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Ceil {
        #[serde(with = "fee_rate::serde::as_sat_per_vb_ceil")]
        fee_rate: FeeRate,
    }

    let fee_rate = FeeRate::from_sat_per_kwu_u32(251);

    let floor = Floor { fee_rate };
    let ceil = Ceil { fee_rate };

    let floor_json = serde_json::to_string(&floor).unwrap();
    let ceil_json = serde_json::to_string(&ceil).unwrap();

    assert!(floor_json.contains("\"fee_rate\":1"));
    assert!(ceil_json.contains("\"fee_rate\":2"));
}

#[test]
fn serde_fee_rate_opt_rounding() {
    #[derive(Serialize, Deserialize)]
    struct T {
        #[serde(with = "fee_rate::serde::as_sat_per_vb_floor::opt")]
        floor: Option<FeeRate>,
        #[serde(with = "fee_rate::serde::as_sat_per_vb_ceil::opt")]
        ceil: Option<FeeRate>,
    }

    let rate = Some(fee_rate_kwu(375));
    let json = serde_json::to_string(&T { floor: rate, ceil: rate }).unwrap();
    assert_eq!(json, r#"{"floor":1,"ceil":2}"#);

    let decoded: T = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.floor, Some(fee_rate_vb(1)));
    assert_eq!(decoded.ceil, Some(fee_rate_vb(2)));
}

#[test]
fn serde_fee_rate_vec_rounding() {
    #[derive(Serialize, Deserialize)]
    struct T {
        #[serde(with = "fee_rate::serde::as_sat_per_vb_floor::vec")]
        floor: Vec<FeeRate>,
        #[serde(with = "fee_rate::serde::as_sat_per_vb_ceil::vec")]
        ceil: Vec<FeeRate>,
    }

    let rates = [0, 125, 250, 375].map(fee_rate_kwu).to_vec();
    let json = serde_json::to_string(&T { floor: rates.clone(), ceil: rates }).unwrap();
    assert_eq!(json, r#"{"floor":[0,0,1,1],"ceil":[0,1,1,2]}"#);

    let decoded: T = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.floor, [0, 0, 1, 1].map(fee_rate_vb));
    assert_eq!(decoded.ceil, [0, 1, 1, 2].map(fee_rate_vb));
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_kwu_floor_opt() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(default, with = "crate::fee_rate::serde::as_sat_per_kwu_floor::opt")]
        pub fee_rate: Option<FeeRate>,
    }

    let with = T { fee_rate: Some(fee_rate_kwu(123_456_789)) };
    let without = T { fee_rate: None };

    // Test Roundtripping
    for s in [&with, &without] {
        let v = serde_json::to_string(s).unwrap();
        let w: T = serde_json::from_str(&v).unwrap();
        assert_eq!(w, *s);
    }

    let t: T = serde_json::from_str("{\"fee_rate\": 123456789}").unwrap();
    assert_eq!(t, with);

    let t: T = serde_json::from_str("{}").unwrap();
    assert_eq!(t, without);

    let value_with: serde_json::Value = serde_json::from_str("{\"fee_rate\": 123456789}").unwrap();
    assert_eq!(with, serde_json::from_value(value_with).unwrap());
    let value_without: serde_json::Value = serde_json::from_str("{}").unwrap();
    assert_eq!(without, serde_json::from_value(value_without).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_vb_floor_opt() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(default, with = "crate::fee_rate::serde::as_sat_per_vb_floor::opt")]
        pub fee_rate: Option<FeeRate>,
    }

    let with = T { fee_rate: Some(fee_rate_vb(123_456_789)) };
    let without = T { fee_rate: None };

    // Test Roundtripping
    for s in [&with, &without] {
        let v = serde_json::to_string(s).unwrap();
        let w: T = serde_json::from_str(&v).unwrap();
        assert_eq!(w, *s);
    }

    let t: T = serde_json::from_str("{\"fee_rate\": 123456789}").unwrap();
    assert_eq!(t, with);

    let t: T = serde_json::from_str("{}").unwrap();
    assert_eq!(t, without);

    let value_with: serde_json::Value = serde_json::from_str("{\"fee_rate\": 123456789}").unwrap();
    assert_eq!(with, serde_json::from_value(value_with).unwrap());
    let value_without: serde_json::Value = serde_json::from_str("{}").unwrap();
    assert_eq!(without, serde_json::from_value(value_without).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_fee_rate_as_sat_per_vb_ceil_opt() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        #[serde(default, with = "crate::fee_rate::serde::as_sat_per_vb_ceil::opt")]
        pub fee_rate: Option<FeeRate>,
    }

    let with = T { fee_rate: Some(fee_rate_vb(123_456_789)) };
    let without = T { fee_rate: None };

    // Test Roundtripping
    for s in [&with, &without] {
        let v = serde_json::to_string(s).unwrap();
        let w: T = serde_json::from_str(&v).unwrap();
        assert_eq!(w, *s);
    }

    let t: T = serde_json::from_str("{\"fee_rate\": 123456789}").unwrap();
    assert_eq!(t, with);

    let t: T = serde_json::from_str("{}").unwrap();
    assert_eq!(t, without);

    let value_with: serde_json::Value = serde_json::from_str("{\"fee_rate\": 123456789}").unwrap();
    assert_eq!(with, serde_json::from_value(value_with).unwrap());
    let value_without: serde_json::Value = serde_json::from_str("{}").unwrap();
    assert_eq!(without, serde_json::from_value(value_without).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_as_block_height() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        pub block_height: BlockHeight,
    }

    let orig = T { block_height: BlockHeight::from_u32(123_456_789) };

    let json = "{\"block_height\": 123456789}";

    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_as_block_interval() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        pub block_interval: BlockHeightInterval,
    }

    let orig = T { block_interval: BlockHeightInterval::from_u32(144) };

    let json = "{\"block_interval\": 144}";

    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_as_weight() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        pub weight: Weight,
    }

    let orig = T { weight: Weight::from_wu(25) };

    let json = "{\"weight\": 25}";

    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_as_block_time() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        pub block_time: BlockTime,
    }

    let orig = T { block_time: BlockTime::from_u32(123_456_789) };

    let json = "{\"block_time\": 123456789}";

    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_as_sequence_from_hex() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        pub sequence: Sequence,
    }

    let orig = T { sequence: Sequence::from_hex("0x0040ffff").unwrap() };

    let json = "{\"sequence\": 4259839}";

    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_as_locktime_from_blocks() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        pub a_lt: AbsoluteLockTime,
        pub r_lt: RelativeLockTime,
    }

    let orig = T {
        a_lt: AbsoluteLockTime::Blocks(Height::from_u32(1_000).unwrap()),
        r_lt: RelativeLockTime::Blocks(NumberOfBlocks::from_count(1_000)),
    };

    let json = "{\"a_lt\": 1000, \"r_lt\": 1000}";

    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[test]
#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
fn serde_as_locktime_from_time() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        pub a_lt: AbsoluteLockTime,
        pub r_lt: RelativeLockTime,
    }

    let orig = T {
        a_lt: AbsoluteLockTime::Seconds(MedianTimePast::from_u32(1_653_195_600).unwrap()),
        r_lt: RelativeLockTime::Time(NumberOf512Seconds::from_512_second_intervals(70)),
    };

    let json = "{\"a_lt\": 1653195600, \"r_lt\": 4194374}";

    let t: T = serde_json::from_str(json).unwrap();
    assert_eq!(t, orig);

    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_value(&orig).unwrap(), value);
    assert_eq!(t, serde_json::from_value(value).unwrap());
}

#[track_caller]
fn check_json_round_trip<T>(value: &T, json: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + core::fmt::Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), json);
    assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
}

#[track_caller]
fn check_bincode_round_trip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + core::fmt::Debug,
{
    let bytes = serialize(value).unwrap();
    assert_eq!(&bincode::deserialize::<T>(&bytes).unwrap(), value);
}

#[test]
fn serde_block_mtp_round_trip() {
    for (mtp, json) in [
        (BlockMtp::MIN, "0"),
        (BlockMtp::from_u32(1_653_195_600), "1653195600"),
        (BlockMtp::MAX, "4294967295"),
    ] {
        check_json_round_trip(&mtp, json);
        check_bincode_round_trip(&mtp);
    }
}

#[test]
fn serde_block_mtp_interval_round_trip() {
    for (interval, json) in [
        (BlockMtpInterval::MIN, "0"),
        (BlockMtpInterval::from_u32(600), "600"),
        (BlockMtpInterval::MAX, "4294967295"),
    ] {
        check_json_round_trip(&interval, json);
        check_bincode_round_trip(&interval);
    }
}

#[test]
fn serde_compact_target_round_trip() {
    for (bits, json) in [
        (CompactTarget::from_consensus(0), "0"),
        (CompactTarget::from_consensus(0x1d00_ffff), "486604799"),
        (CompactTarget::from_consensus(u32::MAX), "4294967295"),
    ] {
        check_json_round_trip(&bits, json);
        check_bincode_round_trip(&bits);
    }
}

#[test]
fn serde_absolute_height_round_trip() {
    for (height, json) in [
        (Height::MIN, "0"),
        (Height::from_u32(840_000).unwrap(), "840000"),
        (Height::MAX, "499999999"),
    ] {
        check_json_round_trip(&height, json);
        check_bincode_round_trip(&height);
    }
}

#[test]
fn serde_absolute_height_rejects_median_time_past() {
    assert!(serde_json::from_str::<Height>("500000000").is_err());
    assert!(bincode::deserialize::<Height>(&serialize(&500_000_000_u32).unwrap()).is_err());
}

#[test]
fn serde_absolute_median_time_past_round_trip() {
    for (mtp, json) in [
        (MedianTimePast::MIN, "500000000"),
        (MedianTimePast::from_u32(1_653_195_600).unwrap(), "1653195600"),
        (MedianTimePast::MAX, "4294967295"),
    ] {
        check_json_round_trip(&mtp, json);
        check_bincode_round_trip(&mtp);
    }
}

#[test]
fn serde_absolute_median_time_past_rejects_height() {
    assert!(serde_json::from_str::<MedianTimePast>("499999999").is_err());
    assert!(bincode::deserialize::<MedianTimePast>(&serialize(&499_999_999_u32).unwrap()).is_err());
}

#[test]
fn serde_relative_number_of_blocks_round_trip() {
    for (blocks, json) in [
        (NumberOfBlocks::MIN, "0"),
        (NumberOfBlocks::from_count(144), "144"),
        (NumberOfBlocks::MAX, "65535"),
    ] {
        check_json_round_trip(&blocks, json);
        check_bincode_round_trip(&blocks);
    }
}

#[test]
fn serde_relative_number_of_512_seconds_round_trip() {
    for (intervals, json) in [
        (NumberOf512Seconds::MIN, "0"),
        (NumberOf512Seconds::from_512_second_intervals(70), "70"),
        (NumberOf512Seconds::MAX, "65535"),
    ] {
        check_json_round_trip(&intervals, json);
        check_bincode_round_trip(&intervals);
    }
}

#[test]
fn serde_target_round_trip() {
    for (target, json) in [
        (Target::ZERO, "\"0000000000000000000000000000000000000000000000000000000000000000\""),
        (
            Target::MAX_ATTAINABLE_MAINNET,
            "\"00000000ffff0000000000000000000000000000000000000000000000000000\"",
        ),
        (
            Target::from_be_bytes([0xff; 32]),
            "\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\"",
        ),
    ] {
        check_json_round_trip(&target, json);
        check_bincode_round_trip(&target);
    }
}

#[test]
fn serde_work_round_trip() {
    for (work, json) in [
        (
            Work::from_be_bytes([0x00; 32]),
            "\"0000000000000000000000000000000000000000000000000000000000000000\"",
        ),
        (
            Target::MAX_ATTAINABLE_MAINNET.to_work().unwrap(),
            "\"0000000000000000000000000000000000000000000000000000000100010001\"",
        ),
        (
            Work::from_be_bytes([0xff; 32]),
            "\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\"",
        ),
    ] {
        check_json_round_trip(&work, json);
        check_bincode_round_trip(&work);
    }
}

// Used to get a 256 bit integer as a byte array.
fn le_bytes() -> [u8; 32] {
    let x: u128 = 0xDEAD_BEEF_CAFE_BABE_DEAD_BEEF_CAFE_BABE;
    let y: u128 = 0xCAFE_DEAD_BABE_BEEF_CAFE_DEAD_BABE_BEEF;

    let mut bytes = [0_u8; 32];

    bytes[..16].copy_from_slice(&x.to_le_bytes());
    bytes[16..].copy_from_slice(&y.to_le_bytes());

    bytes
}

#[test]
fn serde_regression_work() {
    let work = Work::from_le_bytes(le_bytes());

    let got = serialize(&work).unwrap();
    let want = include_bytes!("data/u256_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
fn serde_regression_target() {
    let target = Target::from_le_bytes(le_bytes());

    let got = serialize(&target).unwrap();
    let want = include_bytes!("data/u256_bincode") as &[_];
    assert_eq!(got, want);
}

#[test]
fn vec_deserializers_do_not_trust_size_hint() {
    use serde::de::value::{Error, SeqAccessDeserializer};
    use serde::de::{DeserializeSeed, SeqAccess};

    struct FakeHugeHint;
    impl<'de> SeqAccess<'de> for FakeHugeHint {
        type Error = Error;
        fn next_element_seed<T: DeserializeSeed<'de>>(
            &mut self,
            _: T,
        ) -> Result<Option<T::Value>, Error> {
            Ok(None)
        }
        fn size_hint(&self) -> Option<usize> { Some(usize::MAX) }
    }

    macro_rules! check_vec_alloc_succeeds {
        ($($deserializer:path => $expected_type:ty),* $(,)?) => {$(
            let got: Vec<$expected_type> = $deserializer(SeqAccessDeserializer::new(FakeHugeHint)).unwrap();
            assert!(got.is_empty());
        )*};
    }
    check_vec_alloc_succeeds!(
        amount::serde::as_sat::vec::deserialize => Amount,
        amount::serde::as_btc::vec::deserialize => Amount,
        amount::serde::as_str::vec::deserialize => Amount,
        fee_rate::serde::as_sat_per_kwu_floor::vec::deserialize => FeeRate,
        fee_rate::serde::as_sat_per_vb_floor::vec::deserialize => FeeRate,
        fee_rate::serde::as_sat_per_vb_ceil::vec::deserialize => FeeRate,
    );
}

#[test]
fn serde_opt_null_through_flatten() {
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Inner {
        #[serde(with = "amount::serde::as_sat::opt")]
        a: Option<Amount>,
        #[serde(with = "amount::serde::as_btc::opt")]
        b: Option<SignedAmount>,
        #[serde(with = "amount::serde::as_str::opt")]
        c: Option<Amount>,
        #[serde(with = "fee_rate::serde::as_sat_per_kwu_floor::opt")]
        d: Option<FeeRate>,
        #[serde(with = "fee_rate::serde::as_sat_per_vb_floor::opt")]
        e: Option<FeeRate>,
        #[serde(with = "fee_rate::serde::as_sat_per_vb_ceil::opt")]
        f: Option<FeeRate>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Outer {
        #[serde(flatten)]
        inner: Inner,
    }

    let none = Outer { inner: Inner { a: None, b: None, c: None, d: None, e: None, f: None } };
    let json = "{\"a\":null,\"b\":null,\"c\":null,\"d\":null,\"e\":null,\"f\":null}";

    assert_eq!(serde_json::from_str::<Outer>(json).unwrap(), none);
    assert_eq!(serde_json::to_string(&none).unwrap(), json);
}
