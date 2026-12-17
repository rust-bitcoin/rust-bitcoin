// SPDX-License-Identifier: CC0-1.0

//! Do basic regression tests on the `Display` and `FromStr` impls.

use bitcoin_units::amount::Denomination;
use bitcoin_units::locktime::{absolute, relative};
use bitcoin_units::result::MathOp;
use bitcoin_units::{
    Amount, BlockHeight, BlockHeightInterval, BlockMtp, BlockMtpInterval, BlockTime, CompactTarget,
    Sequence, SignedAmount, Target, Weight, Work,
};

const ONE_BE: [u8; 32] = {
    let mut bytes = [0; 32];
    bytes[31] = 1;
    bytes
};

macro_rules! check {
    ($($test_name:ident, $ty:path, $val:expr, $str:literal);* $(;)?) => {
        $(
            #[test]
            fn $test_name() {
                let got = format!("{}", $val);
                assert_eq!(got, $str);

                let got = $str.parse::<$ty>().unwrap();
                assert_eq!(got, $val)
            }
        )*
    }
}

check! {
    amount_unsigned_one_sat, Amount, Amount::ONE_SAT, "0.00000001 BTC";
    amount_unsigned_max_money, Amount, Amount::MAX, "21000000 BTC";

    denomination_btc, Denomination, Denomination::BTC, "BTC";
    denomination_sat, Denomination, Denomination::SAT, "satoshi";

    amount_signed_one_sat, SignedAmount, SignedAmount::ONE_SAT, "0.00000001 BTC";
    amount_signed_max_money, SignedAmount, SignedAmount::MAX, "21000000 BTC";

    block_height_min, BlockHeight, BlockHeight::MIN, "0";
    block_height_max, BlockHeight, BlockHeight::MAX, "4294967295";

    block_interval_min, BlockHeightInterval, BlockHeightInterval::MIN, "0";
    block_interval_max, BlockHeightInterval, BlockHeightInterval::MAX, "4294967295";

    block_mtp_min, BlockMtp, BlockMtp::MIN, "0";
    block_mtp_max, BlockMtp, BlockMtp::MAX, "4294967295";

    block_mtp_interval_min, BlockMtpInterval, BlockMtpInterval::MIN, "0";
    block_mtp_interval_max, BlockMtpInterval, BlockMtpInterval::MAX, "4294967295";

    block_time_min, BlockTime, BlockTime::from_u32(0), "0";
    block_time_genesis, BlockTime, BlockTime::from_u32(1_231_006_505), "1231006505";
    block_time_max, BlockTime, BlockTime::from_u32(u32::MAX), "4294967295";

    sequence_zero, Sequence, Sequence::ZERO, "0";
    sequence_enable_locktime_and_rbf, Sequence, Sequence::ENABLE_LOCKTIME_AND_RBF, "4294967293";
    sequence_max, Sequence, Sequence::MAX, "4294967295";

    compact_target_zero, CompactTarget, CompactTarget::from_consensus(0), "0";
    compact_target_genesis, CompactTarget, CompactTarget::from_consensus(0x1d00_ffff), "486604799";
    compact_target_max, CompactTarget, CompactTarget::from_consensus(u32::MAX), "4294967295";

    lock_time_absolute_zero, absolute::LockTime, absolute::LockTime::ZERO, "0";
    lock_time_absolute_max_height, absolute::LockTime, absolute::LockTime::Blocks(absolute::Height::MAX), "499999999";
    lock_time_absolute_min_time, absolute::LockTime, absolute::LockTime::Seconds(absolute::MedianTimePast::MIN), "500000000";
    lock_time_absolute_max_time, absolute::LockTime, absolute::LockTime::Seconds(absolute::MedianTimePast::MAX), "4294967295";

    lock_by_height_absolute_min, absolute::Height, absolute::Height::MIN, "0";
    lock_by_height_absolute_max, absolute::Height, absolute::Height::MAX, "499999999";

    lock_by_height_relative_min, relative::NumberOfBlocks, relative::NumberOfBlocks::MIN, "0";
    lock_by_height_relative_max, relative::NumberOfBlocks, relative::NumberOfBlocks::MAX, "65535";

    lock_by_time_absolute_min, absolute::MedianTimePast, absolute::MedianTimePast::MIN, "500000000";
    lock_by_time_absolute_max, absolute::MedianTimePast, absolute::MedianTimePast::MAX, "4294967295";

    lock_by_time_relative_min, relative::NumberOf512Seconds, relative::NumberOf512Seconds::MIN, "0";
    lock_by_time_relative_max, relative::NumberOf512Seconds, relative::NumberOf512Seconds::MAX, "65535";

    weight_min, Weight, Weight::MIN, "0";
    weight_max, Weight, Weight::MAX, "18446744073709551615";
    weight_max_block, Weight, Weight::MAX_BLOCK, "4000000";

    target_zero, Target, Target::ZERO, "0";
    target_max, Target, Target::MAX, "26959535291011309493156476344723991336010898738574164086137773096960";
    target_all_ones, Target, Target::from_be_bytes([0xff; 32]), "115792089237316195423570985008687907853269984665640564039457584007913129639935";

    work_zero, Work, Work::ZERO, "0";
    work_one, Work, Work::from_be_bytes(ONE_BE), "1";
    work_all_ones, Work, Work::from_be_bytes([0xff; 32]), "115792089237316195423570985008687907853269984665640564039457584007913129639935";
}

#[test]
fn denomination_display_options() {
    assert_eq!(format!("{:>6}", Denomination::Bitcoin), "   BTC");
    assert_eq!(format!("{:·^7.3}", Denomination::Satoshi), "··sat··");
}

#[test]
fn math_op_display_options() {
    assert_eq!(format!("{:*<6}", MathOp::Add), "add***");
    assert_eq!(format!("{:.2}", MathOp::Div), "di");
}

#[test]
fn weight_display_options() {
    let weight = Weight::from_wu(4_000);
    assert_eq!(format!("{weight:010}"), "0000004000");
    assert_eq!(format!("{weight:>#10}"), "   4000 wu");
    assert_eq!(format!("{weight:*^#8.4}"), "**4000**");
    assert_eq!(format!("{:#24}", Weight::MAX), "18446744073709551615 wu ");
}

#[test]
fn absolute_lock_time_display_options() {
    let height = absolute::LockTime::from_height(99).unwrap();
    let time = absolute::LockTime::from(absolute::MedianTimePast::MAX);

    assert_eq!(format!("{height:04}"), "0099");
    assert_eq!(format!("{height:*^#19}"), "**block-height 99**");
    assert_eq!(format!("{time:>#44}"), " block-time 4294967295 (seconds since epoch)");
}

#[test]
fn relative_lock_time_display_options() {
    let blocks = relative::LockTime::from_block_count(10);
    let time = relative::LockTime::from(relative::NumberOf512Seconds::MAX);

    assert_eq!(format!("{blocks:04}"), "0010");
    assert_eq!(format!("{blocks:*>#17}"), "***block-count 10");
    assert_eq!(format!("{time:*<#41}"), "block-time 65535 (512 second intervals)**");
}
