// SPDX-License-Identifier: CC0-1.0

use bitcoin_units::{Amount, CompactTarget, FeeRate, Target, Weight};

#[test]
fn negative_compact_target_is_an_error_where_core_sets_a_flag() {
    let bits = CompactTarget::from_consensus(0x0492_3456);
    let core_decoded = Target::from_hex("0x12345600").unwrap();

    let error = Target::from_compact(bits).unwrap_err();
    assert_eq!(error.invalid_target(), core_decoded);
}

#[test]
fn overflowing_compact_target_is_an_error_where_core_sets_a_flag() {
    let bits = CompactTarget::from_consensus(0x2101_ffff);
    let core_decoded =
        Target::from_hex("0xffff000000000000000000000000000000000000000000000000000000000000")
            .unwrap();

    let error = Target::from_compact(bits).unwrap_err();
    assert_eq!(error.invalid_target(), core_decoded);
}

#[test]
fn fee_uses_exact_weight_where_core_rounds_up_to_whole_vbytes() {
    let fee_rate = FeeRate::from_sat_per_vb_u32(10);
    let weight = Weight::from_wu(401);
    let core_vsize = Weight::from_vb(weight.to_vb_ceil()).unwrap();

    assert_eq!(fee_rate.to_fee(weight), Amount::from_sat_u32(1003));
    assert_eq!(fee_rate.to_fee(core_vsize), Amount::from_sat_u32(1010));
}

#[test]
#[cfg(feature = "encoding")]
fn amount_decoder_rejects_values_core_deserializes() {
    use encoding::{Decode as _, Decoder as _};

    let decode = |sats: u64| {
        let mut decoder = Amount::decoder();
        decoder.push_bytes(&mut sats.to_le_bytes().as_slice()).unwrap();
        decoder.end()
    };
    let above_max_money = Amount::MAX.to_sat() + 1;
    let negative_one = u64::from_le_bytes((-1_i64).to_le_bytes());

    assert_eq!(decode(Amount::MAX.to_sat()).unwrap(), Amount::MAX);
    assert!(decode(above_max_money).is_err());
    assert!(decode(negative_one).is_err());
}
