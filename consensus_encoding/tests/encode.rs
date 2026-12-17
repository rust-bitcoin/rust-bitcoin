// SPDX-License-Identifier: CC0-1.0

//! Tests for encoder free functions.

#[cfg(feature = "std")]
use std::io::{Cursor, Write};

use bitcoin_consensus_encoding::{
    self as encoding, check_encode, check_encoder, ArrayEncoder, ArrayRefEncoder, BytesEncoder,
    Encode, Encoder, Encoder2, Encoder3, Encoder4, Encoder6, EncoderByteIter, ExactSizeEncoder,
    PrefixedBytesEncoder, PrefixedSliceEncoder, SliceEncoder,
};

struct TestBytes<'a>(&'a [u8]);

impl Encode for TestBytes<'_> {
    type Encoder<'e>
        = BytesEncoder<'e>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> { BytesEncoder::without_length_prefix(self.0) }
}

struct TestArray<const N: usize>([u8; N]);

impl<const N: usize> Encode for TestArray<N> {
    type Encoder<'e>
        = ArrayEncoder<N>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> { ArrayEncoder::without_length_prefix(self.0) }
}

// Simple test type that implements Encode.
#[cfg(feature = "alloc")]
struct TestData(u32);

#[cfg(feature = "alloc")]
impl Encode for TestData {
    type Encoder<'e>
        = ArrayEncoder<4>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> {
        ArrayEncoder::without_length_prefix(self.0.to_le_bytes())
    }
}

// Test with a type that creates an empty encoder.
#[cfg(feature = "alloc")]
struct EmptyData;

#[cfg(feature = "alloc")]
impl Encode for EmptyData {
    type Encoder<'e>
        = ArrayEncoder<0>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> { ArrayEncoder::without_length_prefix([]) }
}

#[test]
#[cfg(feature = "std")]
fn encode_std_writer() {
    let data = TestData(0x1234_5678);

    let mut cursor = Cursor::new(Vec::new());
    encoding::encode_to_writer(&data, &mut cursor).unwrap();

    let result = cursor.into_inner();
    assert_eq!(result, vec![0x78, 0x56, 0x34, 0x12]);
}

#[test]
#[cfg(feature = "alloc")]
fn encode_vec() {
    let data = TestData(0xDEAD_BEEF);
    let vec = encoding::encode_to_vec(&data);
    assert_eq!(vec, vec![0xEF, 0xBE, 0xAD, 0xDE]);
}

#[test]
#[cfg(feature = "alloc")]
fn encode_vec_empty_data() {
    let data = EmptyData;
    let result = encoding::encode_to_vec(&data);
    assert!(result.is_empty());
}

#[test]
#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
fn encode_hex() {
    let data = TestData(0xDEAD_BEEF);
    let hex = bitcoin_consensus_encoding::encode_to_hex(&data, hex::Case::Lower);
    assert_eq!(hex, "efbeadde");
    let hex = bitcoin_consensus_encoding::encode_to_hex(&data, hex::Case::Upper);
    assert_eq!(hex, "EFBEADDE");
}

#[test]
#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
fn encode_hex_empty_data() {
    let data = EmptyData;
    let hex = bitcoin_consensus_encoding::encode_to_hex(&data, hex::Case::Lower);
    assert!(hex.is_empty());
}

#[test]
#[cfg(feature = "std")]
fn encode_std_writer_empty_data() {
    let data = EmptyData;
    let mut cursor = Cursor::new(Vec::new());
    encoding::encode_to_writer(&data, &mut cursor).unwrap();

    let result = cursor.into_inner();
    assert!(result.is_empty());
}

#[test]
#[cfg(feature = "std")]
fn encode_std_writer_io_error() {
    // Test writer that always fails.
    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("test error"))
        }

        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }

    let data = TestData(0x1234_5678);
    let mut writer = FailingWriter;

    let result = encoding::encode_to_writer(&data, &mut writer);

    assert!(result.is_err());
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Other);
}

#[test]
fn encode_newtype_lifetime_flexibility() {
    // Test that the encoder_newtype macro allows different lifetime names.

    encoding::encoder_newtype! {
        pub struct CustomEncoder<'data>(BytesEncoder<'data>);
    }
    encoding::encoder_newtype! {
        pub struct NoLifetimeEncoder<'e>(ArrayEncoder<4>);
    }

    let test_data = b"hello world";
    let custom_encoder = CustomEncoder::new(BytesEncoder::without_length_prefix(test_data));
    let no_lifetime_encoder =
        NoLifetimeEncoder::new(ArrayEncoder::without_length_prefix([1, 2, 3, 4]));

    assert_eq!(custom_encoder.current_chunk(), test_data.as_slice());
    assert_eq!(no_lifetime_encoder.current_chunk(), &[1, 2, 3, 4][..]);
}

#[cfg(feature = "alloc")]
#[test]
fn encode_slice_encoder_mixed_empty_and_data() {
    // Test SliceEncoder behavior with mixed empty and non-empty elements.
    struct TestBytesVec(Vec<u8>);

    impl Encode for TestBytesVec {
        type Encoder<'e>
            = BytesEncoder<'e>
        where
            Self: 'e;

        fn encoder(&self) -> Self::Encoder<'_> { BytesEncoder::without_length_prefix(&self.0) }
    }

    let slice = &[
        TestBytesVec(vec![]),
        TestBytesVec(vec![1, 2]),
        TestBytesVec(vec![]),
        TestBytesVec(vec![3]),
    ];

    let mut encoder = SliceEncoder::without_length_prefix(slice);

    check_encoder(&mut encoder, &[1, 2, 3]);
}

#[test]
fn composite_encoders_skip_empty_components() {
    let mut encoder2 = Encoder2::new(
        ArrayEncoder::<0>::without_length_prefix([]),
        ArrayEncoder::without_length_prefix([1]),
    );
    assert_eq!(encoder2.current_chunk(), [1]);
    check_encoder(&mut encoder2, &[1]);

    let mut encoder3 = Encoder3::new(
        ArrayEncoder::<0>::without_length_prefix([]),
        ArrayEncoder::without_length_prefix([2]),
        ArrayEncoder::<0>::without_length_prefix([]),
    );
    assert_eq!(encoder3.current_chunk(), [2]);
    check_encoder(&mut encoder3, &[2]);

    let mut encoder4 = Encoder4::new(
        ArrayEncoder::<0>::without_length_prefix([]),
        ArrayEncoder::without_length_prefix([3]),
        ArrayEncoder::<0>::without_length_prefix([]),
        ArrayEncoder::without_length_prefix([4]),
    );
    assert_eq!(encoder4.current_chunk(), [3]);
    check_encoder(&mut encoder4, &[3, 4]);

    let mut encoder6 = Encoder6::new(
        ArrayEncoder::<0>::without_length_prefix([]),
        ArrayEncoder::without_length_prefix([5]),
        ArrayEncoder::<0>::without_length_prefix([]),
        ArrayEncoder::without_length_prefix([6]),
        ArrayEncoder::<0>::without_length_prefix([]),
        ArrayEncoder::without_length_prefix([7]),
    );
    assert_eq!(encoder6.current_chunk(), [5]);
    check_encoder(&mut encoder6, &[5, 6, 7]);
}

#[test]
fn nested_composite_encoders_with_empty_components() {
    let empty = || BytesEncoder::without_length_prefix(&[]);

    // Nested leading-empty encoder in first slot must not drop its data.
    let mut nested_first = Encoder2::new(
        Encoder2::new(empty(), ArrayEncoder::without_length_prefix([1])),
        ArrayEncoder::without_length_prefix([2]),
    );
    assert_eq!(nested_first.current_chunk(), [1]);
    assert_eq!(nested_first.len(), 2);
    check_encoder(&mut nested_first, &[1, 2]);

    // Nested leading-empty encoder in second slot must not drop its data.
    let mut nested_second = Encoder2::new(
        ArrayEncoder::without_length_prefix([1]),
        Encoder2::new(empty(), ArrayEncoder::without_length_prefix([2])),
    );
    assert_eq!(nested_second.current_chunk(), [1]);
    assert_eq!(nested_second.len(), 2);
    check_encoder(&mut nested_second, &[1, 2]);

    // Deeply nested all-empty and leading-empty encoders across Encoder3.
    let mut nested_three = Encoder3::new(
        Encoder2::new(empty(), empty()),
        Encoder2::new(empty(), ArrayEncoder::without_length_prefix([1])),
        Encoder2::new(empty(), ArrayEncoder::without_length_prefix([2])),
    );
    assert_eq!(nested_three.current_chunk(), [1]);
    assert_eq!(nested_three.len(), 2);
    check_encoder(&mut nested_three, &[1, 2]);

    // Leading empty outer component followed by multi-chunk inner encoder keeps `len()` exact.
    let mut leading_empty_multi = Encoder2::new(
        empty(),
        Encoder2::new(
            ArrayEncoder::without_length_prefix([1]),
            ArrayEncoder::without_length_prefix([2]),
        ),
    );
    assert_eq!(leading_empty_multi.current_chunk(), [1]);
    assert_eq!(leading_empty_multi.len(), 2);
    assert!(leading_empty_multi.advance().has_more());
    assert_eq!(leading_empty_multi.current_chunk(), [2]);
    assert_eq!(leading_empty_multi.len(), 1);
    assert!(leading_empty_multi.advance().has_finished());

    // All-empty nested composite encoder reports empty and finishes immediately.
    let mut all_empty = Encoder2::new(Encoder2::new(empty(), empty()), empty());
    assert!(all_empty.current_chunk().is_empty());
    assert_eq!(all_empty.len(), 0);
    assert!(all_empty.advance().has_finished());
}

#[test]
fn encode_option_encoder_some() {
    let mut encoder = Some(ArrayEncoder::<3>::without_length_prefix([1, 2, 3]));
    assert_eq!(encoder.len(), 3);
    check_encoder(&mut encoder, &[1, 2, 3]);
}

#[test]
fn encode_option_encoder_none() {
    let mut encoder: Option<ArrayEncoder<3>> = None;
    assert_eq!(encoder.len(), 0);
    check_encoder(&mut encoder, &[]);
}

#[test]
fn encode_array_with_data() {
    // Should have one chunk with the array data, then exhausted.
    let test_array = TestArray([1u8, 2, 3, 4]);
    let mut encoder = test_array.encoder();
    assert_eq!(encoder.len(), 4);
    check_encoder(&mut encoder, &[1u8, 2, 3, 4]);
}

#[test]
fn encode_empty_array() {
    // Empty array should have empty encoding
    let test_array = TestArray([]);
    let mut encoder = test_array.encoder();
    assert_eq!(encoder.len(), 0);
    check_encoder(&mut encoder, &[]);
}

#[test]
fn encode_array_ref_with_data() {
    // Should have one chunk with the array data, then exhausted.
    let data = [1u8, 2, 3, 4];
    let mut encoder = ArrayRefEncoder::without_length_prefix(&data);
    assert_eq!(encoder.len(), 4);
    check_encoder(&mut encoder, &[1u8, 2, 3, 4]);
}

#[test]
fn encode_empty_array_ref() {
    // Empty array should have one empty chunk, then exhausted.
    let data = [];
    let mut encoder = ArrayRefEncoder::without_length_prefix(&data);
    assert_eq!(encoder.len(), 0);
    check_encoder(&mut encoder, &[]);
}

#[test]
fn encode_byte_slice_without_prefix() {
    // Should have one chunk with the byte data, then exhausted.
    let obj = [1u8, 2, 3];
    let test_bytes = TestBytes(&obj);
    let mut encoder = test_bytes.encoder();

    assert_eq!(encoder.len(), 3);
    check_encoder(&mut encoder, &[1, 2, 3]);
}

#[test]
fn encode_empty_byte_slice_without_prefix() {
    // Should have one empty chunk, then exhausted.
    let obj = [];
    let test_bytes = TestBytes(&obj);
    let mut encoder = test_bytes.encoder();

    assert_eq!(encoder.len(), 0);
    check_encoder(&mut encoder, &[]);
}

#[test]
fn encode_byte_slice_with_prefix() {
    // Should have the length prefix chunk, then the byte data, then exhausted.
    let obj = [1u8, 2, 3];
    let mut encoder = PrefixedBytesEncoder::new(&obj);

    assert_eq!(encoder.len(), 4);
    check_encoder(&mut encoder, &[3, 1, 2, 3]);
}

#[test]
fn encode_empty_byte_slice_with_prefix() {
    // Should have a single zero length prefix chunk, then exhausted.
    let obj = [];
    let mut encoder = PrefixedBytesEncoder::new(&obj);

    assert_eq!(encoder.len(), 1);
    check_encoder(&mut encoder, &[0]);
}

#[cfg(feature = "alloc")]
#[test]
fn encode_byte_slice_with_multi_byte_prefix() {
    // A slice longer than 0xFC bytes takes a 3-byte compact size prefix.
    let obj = vec![7u8; 0xFD];
    let mut encoder = PrefixedBytesEncoder::new(&obj);

    assert_eq!(encoder.len(), 3 + 0xFD);
    let mut expected = vec![0xFD, 0xFD, 0x00];
    expected.extend_from_slice(&obj);
    check_encoder(&mut encoder, &expected);
}

#[test]
fn encode_slice_with_elements() {
    // Should have the element chunks, then exhausted.
    let slice = &[TestArray([0x34, 0x12, 0x00, 0x00]), TestArray([0x78, 0x56, 0x00, 0x00])];
    let mut encoder = SliceEncoder::without_length_prefix(slice);

    assert_eq!(encoder.len(), 8);
    check_encoder(&mut encoder, &[0x34, 0x12, 0x00, 0x00, 0x78, 0x56, 0x00, 0x00]);
}

#[test]
fn encode_empty_slice() {
    // Should immediately be exhausted.
    let slice: &[TestArray<4>] = &[];
    let mut encoder = SliceEncoder::without_length_prefix(slice);

    check_encoder(&mut encoder, &[]);
}

#[test]
fn encode_slice_with_zero_sized_arrays() {
    // Should have empty array chunks, then exhausted.
    let slice = &[TestArray([]), TestArray([])];
    let mut encoder = SliceEncoder::without_length_prefix(slice);

    check_encoder(&mut encoder, &[]);
}

#[test]
fn encode_slice_with_prefix() {
    // Should have the length prefix chunk, then the element chunks, then exhausted.
    let slice = &[TestArray([0x34, 0x12, 0x00, 0x00]), TestArray([0x78, 0x56, 0x00, 0x00])];
    let mut encoder = PrefixedSliceEncoder::new(slice);

    assert_eq!(encoder.len(), 9);
    check_encoder(&mut encoder, &[0x02, 0x34, 0x12, 0x00, 0x00, 0x78, 0x56, 0x00, 0x00]);
}

#[test]
fn encode_empty_slice_with_prefix() {
    // Should have a single zero length prefix chunk, then exhausted.
    let slice: &[TestArray<4>] = &[];
    let mut encoder = PrefixedSliceEncoder::new(slice);

    check_encoder(&mut encoder, &[0x00]);
}

#[test]
fn encode_slice_with_prefix_and_zero_sized_arrays() {
    // The prefix counts elements, not bytes, even when elements encode to nothing.
    let slice = &[TestArray([]), TestArray([])];
    let mut encoder = PrefixedSliceEncoder::new(slice);

    assert_eq!(encoder.len(), 1);
    check_encoder(&mut encoder, &[0x02]);
}

#[test]
fn encode_two_arrays() {
    // Should encode first array, then second array, then exhausted.
    let enc1 = TestArray([1u8, 2]).encoder();
    let enc2 = TestArray([3u8, 4]).encoder();
    let mut encoder = Encoder2::new(enc1, enc2);

    assert_eq!(encoder.len(), 4);

    check_encoder(&mut encoder, &[1, 2, 3, 4]);
}

#[test]
fn encode_two_empty_arrays() {
    // Should encode first empty array, then second empty array, then exhausted.
    let enc1 = TestArray([]).encoder();
    let enc2 = TestArray([]).encoder();
    let mut encoder = Encoder2::new(enc1, enc2);

    check_encoder(&mut encoder, &[]);
}

#[test]
fn encode_three_arrays() {
    // Should encode three arrays in sequence, then exhausted.
    let enc1 = TestArray([1u8]).encoder();
    let enc2 = TestArray([2u8, 3u8]).encoder();
    let enc3 = TestArray([4u8, 5u8, 6u8]).encoder();
    let mut encoder = Encoder3::new(enc1, enc2, enc3);

    assert_eq!(encoder.len(), 6);
    check_encoder(&mut encoder, &[1, 2, 3, 4, 5, 6]);
}

#[test]
fn encode_four_arrays() {
    // Should encode four arrays in sequence, then exhausted.
    let enc1 = TestArray([0x10]).encoder();
    let enc2 = TestArray([0x20]).encoder();
    let enc3 = TestArray([0x30]).encoder();
    let enc4 = TestArray([0x40]).encoder();
    let mut encoder = Encoder4::new(enc1, enc2, enc3, enc4);

    assert_eq!(encoder.len(), 4);
    check_encoder(&mut encoder, &[0x10, 0x20, 0x30, 0x40]);
}

#[test]
fn encode_six_arrays() {
    // Should encode six arrays in sequence, then exhausted.
    let enc1 = TestArray([0x01]).encoder();
    let enc2 = TestArray([0x02]).encoder();
    let enc3 = TestArray([0x03]).encoder();
    let enc4 = TestArray([0x04]).encoder();
    let enc5 = TestArray([0x05]).encoder();
    let enc6 = TestArray([0x06]).encoder();
    let mut encoder = Encoder6::new(enc1, enc2, enc3, enc4, enc5, enc6);

    assert_eq!(encoder.len(), 6);
    check_encoder(&mut encoder, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
}

#[test]
fn encode_mixed_composition_with_byte_slices() {
    // Should encode byte slice, then array, then exhausted.
    let enc1 = TestBytes(&[0xFF, 0xEE]).encoder();
    let enc2 = TestArray([0xDD, 0xCC]).encoder();
    let mut encoder = Encoder2::new(enc1, enc2);

    assert_eq!(encoder.len(), 4);
    check_encoder(&mut encoder, &[0xFF, 0xEE, 0xDD, 0xCC]);
}

#[test]
fn encode_nested_composition() {
    // Should encode empty array, single byte array, then three byte array, then exhausted.
    let enc1 = TestArray([]).encoder();
    let enc2 = TestArray([0x42]).encoder();
    let enc3 = TestArray([0x43, 0x44, 0x45]).encoder();
    let mut encoder = Encoder3::new(enc1, enc2, enc3);

    assert_eq!(encoder.len(), 4);
    check_encoder(&mut encoder, &[0x42, 0x43, 0x44, 0x45]);
}

#[test]
fn encode_slice_with_array_composition() {
    // Should encode slice elements, then array, then exhausted.
    let slice = &[TestArray([0x10, 0x11]), TestArray([0x12, 0x13])];
    let slice_enc = SliceEncoder::without_length_prefix(slice);
    let array_enc = TestArray([0x20, 0x21]).encoder();
    let mut encoder = Encoder2::new(slice_enc, array_enc);

    check_encoder(&mut encoder, &[0x10, 0x11, 0x12, 0x13, 0x20, 0x21]);
}

#[test]
fn encode_array_with_slice_composition() {
    // Should encode header array, then slice elements, then exhausted.
    let header = TestArray([0xFF, 0xFE]).encoder();
    let slice = &[TestArray([0x01]), TestArray([0x02]), TestArray([0x03])];
    let slice_enc = SliceEncoder::without_length_prefix(slice);
    let mut encoder = Encoder2::new(header, slice_enc);

    check_encoder(&mut encoder, &[0xFF, 0xFE, 0x01, 0x02, 0x03]);
}

#[test]
fn encode_multiple_slices_composition() {
    // Should encode three slices in sequence, then exhausted.
    let slice1 = &[TestArray([0xA1]), TestArray([0xA2])];
    let slice2: &[TestArray<1>] = &[];
    let slice3 = &[TestArray([0xC1]), TestArray([0xC2]), TestArray([0xC3])];

    let enc1 = SliceEncoder::without_length_prefix(slice1);
    let enc2 = SliceEncoder::without_length_prefix(slice2);
    let enc3 = SliceEncoder::without_length_prefix(slice3);
    let mut encoder = Encoder3::new(enc1, enc2, enc3);

    check_encoder(&mut encoder, &[0xA1, 0xA2, 0xC1, 0xC2, 0xC3]);
}

#[test]
fn encode_complex_nested_structure() {
    // Should encode header, slice with elements, and footer with prefix, then exhausted.
    let header = TestBytes(&[0xDE, 0xAD]).encoder();
    let data_slice = &[TestArray([0x01, 0x02]), TestArray([0x03, 0x04])];
    let slice_enc = SliceEncoder::without_length_prefix(data_slice);
    let footer = TestBytes(&[0xBE, 0xEF]).encoder();
    let mut encoder = Encoder3::new(header, slice_enc, footer);

    check_encoder(&mut encoder, &[0xDE, 0xAD, 0x01, 0x02, 0x03, 0x04, 0xBE, 0xEF]);
}

#[test]
fn iter_encoder() {
    let test_array = TestArray([1u8, 2, 3, 4]);
    let mut iter = EncoderByteIter::new(test_array.encoder());

    assert_eq!(iter.len(), 4);

    assert_eq!(iter.next().unwrap(), 1);
    assert_eq!(iter.len(), 3);
    assert_eq!(iter.next().unwrap(), 2);
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.next().unwrap(), 3);
    assert_eq!(iter.len(), 1);
    assert_eq!(iter.next().unwrap(), 4);
    assert_eq!(iter.len(), 0);
    assert!(iter.next().is_none());
}

#[test]
#[should_panic(expected = "encoder did not yield expected bytes")]
fn check_encode_detects_mismatched_bytes() {
    let test_array = TestArray([0x01, 0x02, 0x03, 0x04]);
    check_encode(&test_array, &[0xFF, 0xFF, 0xFF, 0xFF]);
}

#[test]
#[should_panic(expected = "did not yield enough bytes")]
fn check_encode_detects_too_few_bytes() {
    let test_array = TestArray([0x01, 0x02, 0x03, 0x04]);
    check_encode(&test_array, &[0x01, 0x02, 0x03, 0x04, 0x05]);
}

#[test]
fn check_encoder_with_multiple_chunks() {
    let mut encoder = Encoder3::new(
        BytesEncoder::without_length_prefix(&[0x01]),
        BytesEncoder::without_length_prefix(&[0x02, 0x03]),
        BytesEncoder::without_length_prefix(&[0x04, 0x05, 0x06]),
    );
    check_encoder(&mut encoder, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
}

#[test]
#[should_panic(expected = "difference in chunk #1")]
fn check_encoder_detects_error_in_chunk() {
    let mut encoder = Encoder3::new(
        BytesEncoder::without_length_prefix(&[0x01]),
        BytesEncoder::without_length_prefix(&[0xFF, 0xFF]),
        BytesEncoder::without_length_prefix(&[0x04, 0x05, 0x06]),
    );
    check_encoder(&mut encoder, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
}

#[test]
#[should_panic(expected = "after 1 bytes")]
fn check_encoder_detects_error_byte_offset() {
    let mut encoder = Encoder2::new(
        BytesEncoder::without_length_prefix(&[0x01]),
        BytesEncoder::without_length_prefix(&[0xFF, 0x03]),
    );
    check_encoder(&mut encoder, &[0x01, 0x02, 0x03]);
}

#[test]
#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
fn drain_hex_multi_chunk() {
    let enc1 = ArrayEncoder::without_length_prefix([0xDE_u8, 0xAD]);
    let enc2 = ArrayEncoder::without_length_prefix([0xBE_u8, 0xEF]);
    let encoder = Encoder2::new(enc1, enc2);
    let hex = bitcoin_consensus_encoding::drain_to_hex(encoder, hex::Case::Lower);
    assert_eq!(hex, "deadbeef");
}

#[test]
fn check_encoder_composite_exact_size_len_contract() {
    // After advancing past the first sub-encoder, len() should reflect
    // only the remaining bytes from the second sub-encoder.
    let mut e = Encoder2::new(
        ArrayEncoder::without_length_prefix([0xAA]),
        ArrayEncoder::without_length_prefix([0xBB, 0xCC]),
    );
    let _ = e.advance();
    assert_eq!(e.len(), 2, "len() should be 2 after first encoder exhausted");
}
