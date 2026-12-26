// SPDX-License-Identifier: CC0-1.0

//! A witness.
//!
//! This module contains the [`Witness`] struct and related methods to operate on it.
//!
//! # Examples
//!
//! A P2WPKH spend:
//!
//! ```rust
//! use bitcoin_primitives::witness::Witness;
//!
//! let signature = [0xab; 72];
//! let public_key = [0xcd; 33];
//!
//! let witness = Witness::from_slice(&[signature.as_slice(), public_key.as_slice()]);
//!
//! assert_eq!(witness.len(), 2);
//! assert!(!witness.is_empty());
//! assert_eq!(witness.get(0), Some(signature.as_slice()));
//! assert_eq!(witness.last(), Some(public_key.as_slice()));
//!
//! // Serialized size includes a compact-size element count and a prefix per element.
//! assert_eq!(witness.size(), 1 + (1 + 72) + (1 + 33));
//! ```
//!
//! A P2WSH spend is assembled incrementally, ending with the witness script itself:
//!
//! ```rust
//! use bitcoin_primitives::witness::Witness;
//!
//! let witness_script = [0x51];
//!
//! let mut witness = Witness::new();
//! assert!(witness.is_empty());
//!
//! witness.push([]); // Empty element, for the OP_CHECKMULTISIG off-by-one.
//! witness.push([0xab; 72]);
//! witness.push(witness_script);
//!
//! assert_eq!(witness.last(), Some(witness_script.as_slice()));
//! assert_eq!(witness.iter().count(), 3);
//! ```

use core::cmp::Ordering;
use core::fmt;
use core::iter::FusedIterator;
use core::ops::Index;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
#[cfg(doc)]
use encoding::Decoder4;
use encoding::{
    self, BytesEncoder, CompactSizeDecoder, CompactSizeEncoder, DecoderStatus, Encoder2,
};
#[cfg(feature = "hex")]
use hex::DecodeVariableLengthBytesError;
use internals::slice::SliceExt;

#[cfg(feature = "hex")]
use crate::hex_codec::HexPrimitive;
use crate::prelude::{Box, Vec};
#[cfg(doc)]
use crate::TxIn;

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(no_inline)]
pub use self::error::{UnexpectedEofError, WitnessDecoderError};

use self::error::WitnessDecoderErrorInner;

/// Maximum number of items in a witness stack.
///
/// This is an anti-DoS limit based on Bitcoin's 4MB block weight limit.
/// Witness data is part of transactions, which are part of blocks, so witness
/// items (assuming 1-byte per item) cannot exceed what fits in a block.
const MAX_WITNESS_STACK_ITEMS: usize = 4_000_000;

/// Maximum byte size of a single witness stack item.
///
/// This is an anti-DoS limit based on Bitcoin's 4MB block weight limit.
/// Witness data is part of transactions, which are part of blocks, so a
/// single witness item cannot exceed what fits in a block.
const MAX_WITNESS_ITEM_SIZE: usize = 4_000_000;

/// Maximum total serialized byte size of a witness stack, including its count and length prefixes.
///
/// This is an anti-DoS limit based on Bitcoin's 4MB block weight limit.
/// The serialized witness stack is part of a block, so its size cannot exceed what fits in a block.
const MAX_WITNESS_SIZE: usize = 4_000_000;

/// The indices inside `Witness::content` are stored as this type.
#[cfg(not(any(target_pointer_width = "16", target_pointer_width = "32")))]
type StoredIndex = u32;

/// The indices inside `Witness::content` are stored as this type.
#[cfg(any(target_pointer_width = "16", target_pointer_width = "32"))]
type StoredIndex = usize;

/// Convenience constant for size of [`StoredIndex`].
const STORED_INDEX_SIZE: usize = core::mem::size_of::<StoredIndex>();

/// The Witness is the data used to unlock bitcoin since the [SegWit upgrade].
///
/// Can be logically seen as an array of bytestrings, i.e. [`Vec<Vec<u8>>`], and it is serialized on the wire
/// in that format. You can convert between this type and [`Vec<Vec<u8>>`] by using [`Witness::from_slice`]
/// and [`Witness::to_vec`].
///
/// For serialization and deserialization performance it is stored internally as a single [`Vec`],
/// saving some allocations.
///
/// [SegWit upgrade]: <https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki>
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Witness {
    /// Contains the witness [`Vec<Vec<u8>>`] serialization.
    ///
    /// Does not include the initial length prefix indicating the number of elements. Each element
    /// however, does include a [`CompactSize`] indicating the element length. The number of
    /// elements is stored in `witness_elements`.
    ///
    /// Concatenated onto the end of `content` is the index area. This is a
    /// `STORED_INDEX_SIZE * witness_elements` bytes area which stores the index of the start of
    /// each witness item.
    ///
    /// [`CompactSize`]: <https://en.bitcoin.it/wiki/Protocol_documentation#Variable_length_integer>
    content: Vec<u8>,

    /// The number of elements in the witness.
    ///
    /// Stored separately (instead of as a compact size encoding in the initial part of content) so
    /// that methods like [`Witness::push`] don't have to shift the entire array.
    witness_elements: usize,

    /// This is the valid index pointing to the beginning of the index area.
    ///
    /// Said another way, this is the total length of all witness elements serialized (without the
    /// element count but with their sizes serialized as compact size).
    indices_start: usize,
}

impl Witness {
    /// Constructs a new empty [`Witness`].
    #[inline]
    pub const fn new() -> Self {
        Self { content: Vec::new(), witness_elements: 0, indices_start: 0 }
    }

    /// Constructs a new [`Witness`] object from a slice of byte slices where each slice is a witness
    /// item.
    ///
    /// # Panics
    ///
    /// If the input is insanely large. The specific details of what "insanely large" means are a
    /// bit hard to specify because we reserve the right to change the layout of `Witness` in ways
    /// that could affect the limit but we can at least guarantee the following:
    ///
    /// * On 32-or-more-bit platforms this will **not** panic if the resulting serialized witness is
    ///   no larger than 4MB (the block size limit; larger witnesses cannot go into blocks anyway).
    /// * The limit does not depend on the data in each individual element, only on their lengths,
    ///   order of lengths, and count ("order" means if a witness with element **lengths** `[a, b]`
    ///   passes it does **not** guarantee that `[b, a]` will pass). Let's call this the "shape" of
    ///   witness.
    /// * The limit is fixed per crate version and platform; that is if a witness with a specific
    ///   shape passes at any moment it will certainly always pass with that crate version on all
    ///   platforms with the size of `usize`.
    /// * Decreasing any element length in a witness that passed is guaranteed to continue to pass
    ///   as long as no other element length was increased.
    /// * Removing any element from a witness that passed is guaranteed to continue to pass as long as
    ///   no other element was added.
    /// * The real limit will not be hugely less than `min(isize::MAX, u32::MAX) / x` where `x` is
    ///   expected to not be significantly larger than 16. As a result the typical witnesses such as
    ///   P2WPKH spends or P2TR key spends are guaranteed to be accepted even on 16-bit platforms.
    ///   Even multisigs obeying the standard of up to 20 signatures will be accepted.
    ///
    /// The practical takeaway is that if you're constructing valid transactions on 32-bit
    /// platforms you have nothing to worry about. If you're not using non-typical scripts
    /// constructing valid transactions will also work on 16-bit platforms. If you need to
    /// construct suspiciously large witnesses on 16-bit platforms you can just test the largest
    /// one and if it works you're safe. Note though that we reserve the right to change this in a
    /// non-semver-breaking version so if you upgrade the library you have to re-test this.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin_primitives::witness::Witness;
    ///
    /// let mut witness = Witness::from_slice(&[b"A", b"B", b"C", b"D"]);
    ///
    /// assert_eq!(witness.get(0), Some(b"A".as_slice()));
    /// assert_eq!(witness.get(3), Some(b"D".as_slice()));
    /// ```
    #[track_caller]
    pub fn from_slice<T: AsRef<[u8]>>(slice: &[T]) -> Self {
        let witness_elements = slice.len();
        let index_size = witness_elements * STORED_INDEX_SIZE;
        let content_size = slice
            .iter()
            .map(|elem| elem.as_ref().len() + CompactSizeEncoder::encoded_size(elem.as_ref().len()))
            .sum();

        let mut content = alloc::vec![0u8; content_size + index_size];
        let mut cursor = 0usize;
        for (i, elem) in slice.iter().enumerate() {
            encode_cursor(&mut content, content_size, i, cursor);
            let encoded = crate::compact_size_encode(elem.as_ref().len());
            let encoded_size = encoded.as_slice().len();
            content[cursor..cursor + encoded_size].copy_from_slice(encoded.as_slice());
            cursor += encoded_size;
            content[cursor..cursor + elem.as_ref().len()].copy_from_slice(elem.as_ref());
            cursor += elem.as_ref().len();
        }

        Self { witness_elements, content, indices_start: content_size }
    }

    /// Convenience method to create an array of byte-arrays from this witness.
    #[inline]
    pub fn to_vec(&self) -> Vec<Vec<u8>> { self.iter().map(<[u8]>::to_vec).collect() }

    /// Returns `true` if the witness contains no element.
    #[inline]
    pub fn is_empty(&self) -> bool { self.witness_elements == 0 }

    /// Returns an iterator over the witness elements.
    #[must_use = "iterators are lazy and do nothing unless consumed"]
    #[inline]
    pub fn iter(&self) -> Iter<'_> {
        Iter { inner: self.content.as_slice(), indices_start: self.indices_start, current_index: 0 }
    }

    /// Returns the number of elements this witness holds.
    #[inline]
    pub const fn len(&self) -> usize { self.witness_elements }

    /// Returns the number of bytes this witness contributes to a transaction's total size.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin_primitives::witness::Witness;
    ///
    /// let witness = Witness::from_slice(&[[0xab; 72].as_slice(), [0xcd; 33].as_slice()]);
    ///
    /// // 1 + (1 + 72) + (1 + 33), not 72 + 33.
    /// assert_eq!(witness.size(), 108);
    /// assert_eq!(Witness::new().size(), 1); // 1 byte for the '0' encoded as compact size.
    /// ```
    #[inline]
    pub fn size(&self) -> usize {
        // `indices_start` is the length of every serialized element, each with its own compact
        // size length prefix. Using it keeps the count in sync with the encoding even for a
        // witness holding an item larger than the witness iterator will yield.
        CompactSizeEncoder::encoded_size(self.witness_elements) + self.indices_start
    }

    /// Clears the witness.
    #[inline]
    pub fn clear(&mut self) {
        self.content.clear();
        self.witness_elements = 0;
        self.indices_start = 0;
    }

    /// Pushes a new element on the witness, requires an allocation.
    ///
    /// # Panics
    ///
    /// Panics if the witness would've reached the limit described in the documentation of
    /// [`from_slice`](Self::from_slice).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin_primitives::witness::Witness;
    ///
    /// let witness_script = [0x51];
    ///
    /// // A P2WSH spend, script last.
    /// let mut witness = Witness::new();
    /// witness.push([]); // Empty element, for the OP_CHECKMULTISIG off-by-one.
    /// witness.push([0xab; 72]);
    /// witness.push(witness_script);
    ///
    /// assert_eq!(witness.last(), Some(witness_script.as_slice()));
    /// ```
    #[inline]
    #[track_caller]
    pub fn push<T: AsRef<[u8]>>(&mut self, new_element: T) {
        self.push_slice(new_element.as_ref());
    }

    /// Pushes a new element slice onto the witness stack.
    #[track_caller]
    fn push_slice(&mut self, new_element: &[u8]) {
        self.witness_elements += 1;
        let previous_content_end = self.indices_start;
        let encoded = crate::compact_size_encode(new_element.len());
        let encoded_size = encoded.as_slice().len();
        let current_content_len = self.content.len();
        let new_item_total_len = encoded_size + new_element.len();
        self.content.resize(current_content_len + new_item_total_len + STORED_INDEX_SIZE, 0);

        self.content[previous_content_end..].rotate_right(new_item_total_len);
        self.indices_start += new_item_total_len;
        encode_cursor(
            &mut self.content,
            self.indices_start,
            self.witness_elements - 1,
            previous_content_end,
        );

        let end_compact_size = previous_content_end + encoded_size;
        self.content[previous_content_end..end_compact_size].copy_from_slice(encoded.as_slice());
        self.content[end_compact_size..end_compact_size + new_element.len()]
            .copy_from_slice(new_element);
    }

    /// Returns the last element in the witness, if any.
    #[inline]
    pub fn last(&self) -> Option<&[u8]> { self.get_back(0) }

    /// Removes the last element from the witness, if any.
    ///
    /// Call [`Witness::last`] first if you need to inspect the element before removing it.
    #[allow(clippy::missing_panics_doc)]
    pub fn pop(&mut self) {
        let Some(last_index) = self.witness_elements.checked_sub(1) else {
            return;
        };
        let start = decode_cursor(&self.content, self.indices_start, last_index)
            .expect("cursor for valid index is always present");

        // Drop the last cursor, then the element (with its prefix), keeping the index area last.
        self.content.truncate(self.content.len() - STORED_INDEX_SIZE);
        self.content.drain(start..self.indices_start);
        self.indices_start = start;
        self.witness_elements = last_index;
    }

    /// Retrieves an element from the end of the witness by its reverse index.
    ///
    /// `index` is 0-based from the end, where 0 is the last element, 1 is the second-to-last, etc.
    ///
    /// Returns [`None`] if the requested index is beyond the witness's elements.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin_primitives::witness::Witness;
    ///
    /// let mut witness = Witness::new();
    /// witness.push(b"A");
    /// witness.push(b"B");
    /// witness.push(b"C");
    /// witness.push(b"D");
    ///
    /// assert_eq!(witness.get_back(0), Some(b"D".as_slice()));
    /// assert_eq!(witness.get_back(1), Some(b"C".as_slice()));
    /// assert_eq!(witness.get_back(2), Some(b"B".as_slice()));
    /// assert_eq!(witness.get_back(3), Some(b"A".as_slice()));
    /// assert_eq!(witness.get_back(4), None);
    /// ```
    #[inline]
    pub fn get_back(&self, index: usize) -> Option<&[u8]> {
        if self.witness_elements <= index {
            None
        } else {
            self.get(self.witness_elements - 1 - index)
        }
    }

    /// Returns a specific element from the witness by its index, if any.
    #[inline]
    pub fn get(&self, index: usize) -> Option<&[u8]> {
        get(&self.content, self.indices_start, index)
    }

    /// Constructs a new witness from a list of hex strings.
    ///
    /// # Errors
    ///
    /// This function will return an error if any of the hex strings are invalid.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin_primitives::witness::Witness;
    ///
    /// let witness = Witness::from_hex(["ab", "cdef"])?;
    /// assert_eq!(witness.get(0), Some([0xab].as_slice()));
    /// assert_eq!(witness.get(1), Some([0xcd, 0xef].as_slice()));
    ///
    /// // An empty element is the empty string.
    /// assert_eq!(Witness::from_hex(["", "51"])?.get(0), Some([].as_slice()));
    /// # Ok::<_, hex::DecodeVariableLengthBytesError>(())
    /// ```
    #[cfg(feature = "hex")]
    pub fn from_hex<I, T>(iter: I) -> Result<Self, DecodeVariableLengthBytesError>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let result = iter
            .into_iter()
            .map(|hex_str| crate::hex::decode_to_vec(hex_str.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self::from_slice(&result))
    }
}

impl Ord for Witness {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering { self.iter().cmp(other.iter()) }
}

impl PartialOrd for Witness {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

/// Correctness requirements: `value` must always fit within a `StoredIndex`.
#[inline]
#[track_caller]
fn encode_cursor(bytes: &mut [u8], start_of_indices: usize, index: usize, value: usize) {
    let start = start_of_indices + index * STORED_INDEX_SIZE;
    let end = start + STORED_INDEX_SIZE;
    bytes[start..end]
        .copy_from_slice(&StoredIndex::to_ne_bytes(value.try_into().expect("larger than u32")));
}

#[inline]
fn decode_cursor(bytes: &[u8], start_of_indices: usize, index: usize) -> Option<usize> {
    let start = start_of_indices.checked_add(index.checked_mul(STORED_INDEX_SIZE)?)?;
    let pos = bytes.get_array::<STORED_INDEX_SIZE>(start).map(|index_bytes| StoredIndex::from_ne_bytes(*index_bytes))?;
    usize::try_from(pos).ok()
}

fn get(bytes: &[u8], start_of_indices: usize, index: usize) -> Option<&[u8]> {
    let pos = decode_cursor(bytes, start_of_indices, index)?;

    let mut slice = &bytes[pos..]; // Start of element.
    let element_len = decode_unchecked(&mut slice);
    let end = cast_to_usize_if_valid(element_len)?;
    Some(&slice[..end])
}

impl encoding::Encode for Witness {
    type Encoder<'e>
        = WitnessEncoder<'e>
    where
        Self: 'e;

    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> {
        let num_elements = CompactSizeEncoder::new(self.len());
        let witness_elements =
            BytesEncoder::without_length_prefix(&self.content[..self.indices_start]);

        WitnessEncoder::new(Encoder2::new(num_elements, witness_elements))
    }
}

impl encoding::Decode for Witness {
    type Decoder = WitnessDecoder;
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`Witness`] type.
    #[derive(Debug, Clone)]
    pub struct WitnessEncoder<'e>(Encoder2<CompactSizeEncoder, BytesEncoder<'e>>);
}

/// The decoder for the [`Witness`] type.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone)]
pub struct WitnessDecoder {
    /// The single buffer that will become the Witness content.
    /// The index entries are written in [`Self::end`].
    content: Vec<u8>,
    /// Decoder for the initial witness element count.
    witness_count_decoder: CompactSizeDecoder,
    /// Total number of witness elements to decode (None until initial count is read).
    witness_elements: Option<usize>,
    /// Index of the current element being decoded.
    element_idx: usize,
    /// Decoder for the current element's length.
    element_length_decoder: CompactSizeDecoder,
    /// Bytes remaining to read for the current element's data.
    /// - `None` means we're currently reading the length.
    /// - `Some(n)` means we're reading element data with `n` bytes remaining.
    element_bytes_remaining: Option<usize>,
    /// Running total of serialized witness bytes decoded so far.
    serialized_size: usize,
}

impl WitnessDecoder {
    /// Constructs a new witness decoder.
    #[inline]
    pub const fn new() -> Self {
        Self {
            content: Vec::new(),
            witness_elements: None,
            witness_count_decoder: CompactSizeDecoder::new_with_limit(MAX_WITNESS_STACK_ITEMS),
            element_idx: 0,
            element_length_decoder: CompactSizeDecoder::new_with_limit(MAX_WITNESS_ITEM_SIZE),
            element_bytes_remaining: None,
            serialized_size: 0,
        }
    }
}

impl Default for WitnessDecoder {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl encoding::Decoder for WitnessDecoder {
    type Output = Witness;
    type Error = WitnessDecoderError;

    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        use WitnessDecoderError as E;
        use WitnessDecoderErrorInner as Inner;

        // Read initial witness element count.
        if self.witness_elements.is_none() {
            if self
                .witness_count_decoder
                .push_bytes(bytes)
                .map_err(Inner::LengthPrefixDecode)
                .map_err(E)?
                .needs_more()
            {
                return Ok(DecoderStatus::NeedsMore);
            }
            // Take ownership of the decoder in order to consume it.
            let decoder = core::mem::take(&mut self.witness_count_decoder);
            let witness_elements = decoder.end().map_err(Inner::LengthPrefixDecode).map_err(E)?;
            self.witness_elements = Some(witness_elements);
            self.serialized_size = crate::compact_size_encode(witness_elements).as_slice().len();

            // Short circuit for zero witness elements.
            if witness_elements == 0 {
                return Ok(DecoderStatus::Ready);
            }

            // Allocate space for the buffer. The buffer
            // is initialized to 128 bytes which should be large enough
            // to cover most witnesses, the typical pubkey + signature
            // and some overhead (e.g. P2WPKH witness is ~100 bytes),
            // without reallocating.
            self.content.reserve(128);
        }

        let Some(witness_elements) = self.witness_elements else {
            unreachable!("witness_elements must be Some after initial read")
        };

        // Read witness elements.
        loop {
            // Check if we're done processing all elements.
            if self.element_idx >= witness_elements {
                return Ok(DecoderStatus::Ready);
            }

            if bytes.is_empty() {
                return Ok(DecoderStatus::NeedsMore);
            }

            // If we have some bytes to read, then reading element data.
            // Else we are reading the element's length.
            if let Some(bytes_to_read) = self.element_bytes_remaining {
                let can_copy = bytes.len().min(bytes_to_read);
                // To avoid reallocating the index space in `end()` we reserve it here, the moment
                // the final element's data is copied.
                if can_copy == bytes_to_read && self.element_idx + 1 == witness_elements {
                    self.content.reserve_exact(can_copy + witness_elements * STORED_INDEX_SIZE);
                }
                self.content.extend_from_slice(&bytes[..can_copy]);
                *bytes = &bytes[can_copy..];
                let remaining = bytes_to_read - can_copy;

                if remaining == 0 {
                    // Element complete, move to next element.
                    self.element_idx += 1;
                    self.element_bytes_remaining = None;
                } else {
                    self.element_bytes_remaining = Some(remaining);
                }
            } else {
                if self
                    .element_length_decoder
                    .push_bytes(bytes)
                    .map_err(Inner::LengthPrefixDecode)
                    .map_err(E)?
                    .needs_more()
                {
                    return Ok(DecoderStatus::NeedsMore);
                }

                // Take ownership of the decoder so we can consume it.
                let decoder = core::mem::replace(
                    &mut self.element_length_decoder,
                    CompactSizeDecoder::new_with_limit(MAX_WITNESS_ITEM_SIZE),
                );
                let element_length = decoder.end().map_err(Inner::LengthPrefixDecode).map_err(E)?;

                // keep the element length prefix in the content area.
                let encoded_compact_size = crate::compact_size_encode(element_length);
                self.serialized_size = self
                    .serialized_size
                    .saturating_add(encoded_compact_size.as_slice().len())
                    .saturating_add(element_length);
                if self.serialized_size > MAX_WITNESS_SIZE {
                    return Err(self.serialized_size).map_err(Inner::WitnessTooLarge).map_err(E);
                }
                self.content.extend_from_slice(encoded_compact_size.as_slice());

                if element_length == 0 {
                    // Complete immediately for zero-length element to
                    // avoid incorrectly signaling "need more data".
                    self.element_idx += 1;
                    self.element_bytes_remaining = None;
                } else {
                    self.element_bytes_remaining = Some(element_length);
                }
            }
        }
    }

    fn end(mut self) -> Result<Self::Output, Self::Error> {
        use WitnessDecoderError as E;
        use WitnessDecoderErrorInner as Inner;

        let Some(witness_elements) = self.witness_elements else {
            // Never read the witness element count.
            return Err(UnexpectedEofError { missing_elements: 0 })
                .map_err(Inner::UnexpectedEof)
                .map_err(E);
        };

        let remaining = witness_elements - self.element_idx;

        if remaining == 0 {
            // `content` now holds the complete content area (all element bytes have been already received)
            // The index area begins at its current end.
            let indices_start = self.content.len();

            // Build the index area by walking the content area
            // This is the only allocation sized by the element count, and it happens only here
            self.content.reserve(witness_elements * STORED_INDEX_SIZE);
            let mut read_pos = 0;
            for _ in 0..witness_elements {
                let offset = StoredIndex::try_from(read_pos).expect("larger than u32");
                let (element_length, prefix_size) = {
                    let mut slice = &self.content[read_pos..indices_start];
                    let before = slice.len();
                    let element_length = decode_unchecked(&mut slice);
                    (element_length, before - slice.len())
                };
                let data_len = usize::try_from(element_length).expect("element data is present");
                read_pos += prefix_size + data_len;
                self.content.extend_from_slice(&offset.to_ne_bytes());
            }

            Ok(Witness { content: self.content, witness_elements, indices_start })
        } else {
            Err(UnexpectedEofError { missing_elements: remaining })
                .map_err(Inner::UnexpectedEof)
                .map_err(E)
        }
    }

    fn read_limit(&self) -> usize {
        match self.witness_elements {
            // Reading witness count (haven't started processing elements yet).
            None => self.witness_count_decoder.read_limit(),
            Some(witness_elements) if self.element_idx >= witness_elements => 0,
            // Reading an element.
            Some(_) => self
                .element_bytes_remaining
                .unwrap_or_else(|| self.element_length_decoder.read_limit()),
        }
    }
}

// Note: we use `Borrow` in the following `PartialEq` impls specifically because of its additional
// constraints on equality semantics.
impl<T: core::borrow::Borrow<[u8]>> PartialEq<[T]> for Witness {
    fn eq(&self, rhs: &[T]) -> bool {
        if self.len() != rhs.len() {
            return false;
        }
        self.iter().eq(rhs.iter().map(<T as core::borrow::Borrow<[u8]>>::borrow))
    }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<&[T]> for Witness {
    fn eq(&self, rhs: &&[T]) -> bool { *self == **rhs }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for [T] {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == *self }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for &[T] {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == **self }
}

impl<const N: usize, T: core::borrow::Borrow<[u8]>> PartialEq<[T; N]> for Witness {
    fn eq(&self, rhs: &[T; N]) -> bool { *self == *rhs.as_slice() }
}

impl<const N: usize, T: core::borrow::Borrow<[u8]>> PartialEq<&[T; N]> for Witness {
    fn eq(&self, rhs: &&[T; N]) -> bool { *self == *rhs.as_slice() }
}

impl<const N: usize, T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for [T; N] {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == *self }
}

impl<const N: usize, T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for &[T; N] {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == **self }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<Vec<T>> for Witness {
    fn eq(&self, rhs: &Vec<T>) -> bool { *self == **rhs }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for Vec<T> {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == *self }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<Box<[T]>> for Witness {
    fn eq(&self, rhs: &Box<[T]>) -> bool { *self == **rhs }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for Box<[T]> {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == *self }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<alloc::rc::Rc<[T]>> for Witness {
    fn eq(&self, rhs: &alloc::rc::Rc<[T]>) -> bool { *self == **rhs }
}

impl<T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for alloc::rc::Rc<[T]> {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == *self }
}

#[cfg(target_has_atomic = "ptr")]
impl<T: core::borrow::Borrow<[u8]>> PartialEq<alloc::sync::Arc<[T]>> for Witness {
    fn eq(&self, rhs: &alloc::sync::Arc<[T]>) -> bool { *self == **rhs }
}

#[cfg(target_has_atomic = "ptr")]
impl<T: core::borrow::Borrow<[u8]>> PartialEq<Witness> for alloc::sync::Arc<[T]> {
    fn eq(&self, rhs: &Witness) -> bool { *rhs == *self }
}

/// Debug implementation that displays the witness as a structured output containing:
/// - Number of witness elements
/// - Total bytes across all elements
/// - List of hex-encoded witness elements if `hex` feature is enabled.
#[allow(clippy::missing_fields_in_debug)] // We don't want to show `indices_start`.
impl fmt::Debug for Witness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_bytes: usize = self.iter().map(<[u8]>::len).sum();

        f.debug_struct("Witness")
            .field("num_elements", &self.witness_elements)
            .field("total_bytes", &total_bytes)
            .field(
                "elements",
                &WrapDebug(|f| {
                    #[cfg(feature = "hex")]
                    {
                        f.debug_list().entries(self.iter().map(hex::DisplayHex::as_hex)).finish()
                    }
                    #[cfg(not(feature = "hex"))]
                    {
                        f.debug_list().entries(self.iter()).finish()
                    }
                }),
            )
            .finish()
    }
}

/// Formats the witness as a hex string using its consensus encoding.
///
/// This is the compact size encoded number of elements followed by each element
/// prefixed with its compact size encoded length.
#[cfg(feature = "hex")]
impl fmt::LowerHex for Witness {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(&HexPrimitive(self), f)
    }
}

#[cfg(feature = "hex")]
impl fmt::UpperHex for Witness {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::UpperHex::fmt(&HexPrimitive(self), f)
    }
}

/// An iterator returning individual witness elements.
#[derive(Debug, Clone)]
pub struct Iter<'a> {
    inner: &'a [u8],
    indices_start: usize,
    current_index: usize,
}

impl<'a> Iter<'a> {
    /// Returns the witness element at given index relative to iterator current position
    fn get(&self, index: usize) -> Option<&'a [u8]> {
        self.get_absolute(self.current_index.checked_add(index)?)
    }

    /// Returns the witness element at given index starting at the beginning of the witness.
    fn get_absolute(&self, index: usize) -> Option<&'a [u8]> {
        get(self.inner, self.indices_start, index)
    }

    fn total_count(&self) -> usize {
        (self.inner.len() - self.indices_start) / STORED_INDEX_SIZE
    }
}

impl Index<usize> for Witness {
    type Output = [u8];

    #[track_caller]
    #[inline]
    fn index(&self, index: usize) -> &Self::Output { self.get(index).expect("out of bounds") }
}

impl<'a> Iterator for Iter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let res = self.get_absolute(self.current_index)?;
        self.current_index += 1;
        Some(res)
    }

    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        match self.get(n) {
            Some(slice) => {
                self.current_index += n + 1;
                Some(slice)
            },
            None => {
                self.current_index = self.total_count();
                None
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.total_count() - self.current_index;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl<'a> DoubleEndedIterator for Iter<'a> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.len() == 0 {
            None
        } else {
            let res = self.get_absolute(self.total_count() - 1).expect("implied by if");
            self.inner = &self.inner[..self.inner.len() - STORED_INDEX_SIZE];
            Some(res)
        }
    }

    fn nth_back(&mut self, n: usize) -> Option<Self::Item> {
        let remaining = self.len();
        if n >= remaining {
            self.inner = &self.inner[..self.inner.len() - STORED_INDEX_SIZE * remaining];
            None
        } else {
            let res = self.get_absolute(self.total_count() - n - 1).expect("implied by if");
            self.inner = &self.inner[..self.inner.len() - STORED_INDEX_SIZE * (n + 1)];
            Some(res)
        }
    }
}

impl FusedIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a Witness {
    type IntoIter = Iter<'a>;
    type Item = &'a [u8];

    #[inline]
    fn into_iter(self) -> Self::IntoIter { self.iter() }
}

impl<T: AsRef<[u8]>> FromIterator<T> for Witness {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let v: Vec<T> = iter.into_iter().collect();
        Self::from_slice(&v)
    }
}

impl<T: AsRef<[u8]>> Extend<T> for Witness {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        iter.into_iter().for_each(|elem| self.push(elem));
    }
}

// Serde keep backward compatibility with old Vec<Vec<u8>> format
#[cfg(feature = "serde")]
impl serde::Serialize for Witness {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeSeq;

        let human_readable = serializer.is_human_readable();
        let mut seq = serializer.serialize_seq(Some(self.witness_elements))?;

        // Note that the `Iter` strips the varints out when iterating.
        for elem in self {
            if human_readable {
                seq.serialize_element(&SerializeBytesAsHex(elem))?;
            } else {
                seq.serialize_element(&elem)?;
            }
        }
        seq.end()
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Witness {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use crate::prelude::String;

        struct Visitor; // Human-readable visitor.
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Vec<Vec<u8>>;

            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                write!(f, "a sequence of hex arrays")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let mut ret: Vec<Vec<u8>> = Vec::with_capacity(
                    internals::serde::cautious_size_hint::<Vec<u8>>(a.size_hint()),
                );

                while let Some(elem) = a.next_element::<String>()? {
                    let vec = hex::decode_to_vec(&elem).map_err(serde::de::Error::custom)?;
                    ret.push(vec);
                }
                Ok(ret)
            }
        }

        let vec = if deserializer.is_human_readable() {
            deserializer.deserialize_seq(Visitor)
        } else {
            serde::Deserialize::deserialize(deserializer)
        }?;
        let total_length = vec.iter().fold(0usize, |total, elem| total.saturating_add(elem.len()));
        if total_length > MAX_WITNESS_SIZE {
            let expected = alloc::format!(
                "a sequence of witness elements of at most {} bytes in total length",
                MAX_WITNESS_SIZE
            );
            Err(serde::de::Error::invalid_length(total_length, &expected.as_str()))
        } else {
            Ok(Self::from_slice(&vec))
        }
    }
}

impl From<Vec<Vec<u8>>> for Witness {
    #[inline]
    fn from(vec: Vec<Vec<u8>>) -> Self { Self::from_slice(&vec) }
}

impl From<&[&[u8]]> for Witness {
    #[inline]
    fn from(slice: &[&[u8]]) -> Self { Self::from_slice(slice) }
}

impl From<&[Vec<u8>]> for Witness {
    #[inline]
    fn from(slice: &[Vec<u8>]) -> Self { Self::from_slice(slice) }
}

impl From<Vec<&[u8]>> for Witness {
    #[inline]
    fn from(vec: Vec<&[u8]>) -> Self { Self::from_slice(&vec) }
}

impl<const N: usize> From<[&[u8]; N]> for Witness {
    #[inline]
    fn from(arr: [&[u8]; N]) -> Self { Self::from_slice(&arr) }
}

impl<const N: usize> From<&[&[u8]; N]> for Witness {
    #[inline]
    fn from(arr: &[&[u8]; N]) -> Self { Self::from_slice(arr) }
}

impl<const N: usize> From<&[[u8; N]]> for Witness {
    #[inline]
    fn from(slice: &[[u8; N]]) -> Self { Self::from_slice(slice) }
}

impl<const N: usize> From<&[&[u8; N]]> for Witness {
    #[inline]
    fn from(slice: &[&[u8; N]]) -> Self { Self::from_slice(slice) }
}

impl<const N: usize, const M: usize> From<[[u8; M]; N]> for Witness {
    #[inline]
    fn from(slice: [[u8; M]; N]) -> Self { Self::from_slice(&slice) }
}

impl<const N: usize, const M: usize> From<&[[u8; M]; N]> for Witness {
    #[inline]
    fn from(slice: &[[u8; M]; N]) -> Self { Self::from_slice(slice) }
}

impl<const N: usize, const M: usize> From<[&[u8; M]; N]> for Witness {
    #[inline]
    fn from(slice: [&[u8; M]; N]) -> Self { Self::from_slice(&slice) }
}

impl<const N: usize, const M: usize> From<&[&[u8; M]; N]> for Witness {
    #[inline]
    fn from(slice: &[&[u8; M]; N]) -> Self { Self::from_slice(slice) }
}

impl Default for Witness {
    #[inline]
    fn default() -> Self { Self::new() }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for Witness {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        use crate::opcodes::all::{OP_1, OP_CHECKSIG};
        use crate::script::{Builder, WitnessScriptBuf};

        // Mirrors constants in `taproot_primitives`, which `primitives` does not depend on.
        const TAPROOT_ANNEX_PREFIX: u8 = 0x50;
        const TAPROOT_LEAF_TAPSCRIPT: u8 = 0xc0;
        const TAPROOT_CONTROL_BASE_SIZE: usize = 33;
        const TAPROOT_CONTROL_NODE_SIZE: usize = 32;
        const TAPROOT_CONTROL_MAX_NODE_COUNT: usize = 128;

        fn compressed_public_key(u: &mut Unstructured<'_>) -> arbitrary::Result<[u8; 33]> {
            let mut public_key: [u8; 33] = u.arbitrary()?;
            public_key[0] = 0x02 | (public_key[0] & 1);
            Ok(public_key)
        }

        fn control_block(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<u8>> {
            let depth = u.int_in_range(0..=TAPROOT_CONTROL_MAX_NODE_COUNT)?;
            let mut control_block =
                alloc::vec![0; TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * depth];
            u.fill_buffer(&mut control_block)?;
            control_block[0] = TAPROOT_LEAF_TAPSCRIPT | (control_block[0] & 1);
            Ok(control_block)
        }

        fn annex(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<u8>> {
            let mut annex = Vec::from([TAPROOT_ANNEX_PREFIX]);
            annex.extend_from_slice(u.arbitrary()?);
            Ok(annex)
        }

        // Equally weight common spend templates and an unrestricted stack. Templates have
        // common shapes but not necessarily valid signatures or keys. Fixed size elements
        // are zero filled once the data is exhausted rather than returning an error.
        let mut witness = Self::new();
        match u.int_in_range(0..=8)? {
            0 => {}
            // P2WPKH: ECDSA signature, compressed public key.
            1 => {
                witness.push(u.arbitrary::<[u8; 72]>()?);
                witness.push(compressed_public_key(u)?);
            }
            // P2WSH: ECDSA signature, `<public key> OP_CHECKSIG` witness script.
            2 => {
                witness.push(u.arbitrary::<[u8; 72]>()?);
                let script: WitnessScriptBuf = Builder::new()
                    .push_slice(compressed_public_key(u)?)
                    .push_opcode(OP_CHECKSIG)
                    .into_script();
                witness.push(script.as_bytes());
            }
            // Taproot key path: Schnorr signature with default sighash.
            3 => witness.push(u.arbitrary::<[u8; 64]>()?),
            // Taproot key path: Schnorr signature with explicit sighash byte.
            4 => witness.push(u.arbitrary::<[u8; 65]>()?),
            // Taproot key path with annex.
            5 => {
                witness.push(u.arbitrary::<[u8; 64]>()?);
                witness.push(annex(u)?);
            }
            // Taproot script path: `OP_1` leaf script and control block.
            6 => {
                witness.push([OP_1.to_u8()]);
                witness.push(control_block(u)?);
            }
            // Taproot script path with annex.
            7 => {
                witness.push([OP_1.to_u8()]);
                witness.push(control_block(u)?);
                witness.push(annex(u)?);
            }
            _ => {
                // Borrow whole elements rather than consuming a continuation byte per data byte.
                for element in u.arbitrary_iter::<&[u8]>()? {
                    witness.push(element?);
                }
            }
        }
        Ok(witness)
    }
}

/// Casts a decoded length prefix to a `usize`.
///
/// This function is basically just defensive. For all sane use cases the length prefix should be
/// less than `MAX_VEC_SIZE` (on a 32-bit machine). If the value is bigger that `u16::MAX` and we
/// are on a 16-bit machine you'll likely hit an error later anyway, better to just check it now.
///
/// # 16-bits
///
/// The compact size may be bigger than what can be represented in a `usize` on a 16-bit machine but
/// this shouldn't happen if we created the witness because one would get an OOM error before that.
#[inline]
fn cast_to_usize_if_valid(n: u64) -> Option<usize> {
    /// Maximum size, in bytes, of a vector we are allowed to decode.
    const MAX_VEC_SIZE: u64 = 4_000_000;

    if n > MAX_VEC_SIZE {
        return None;
    }

    usize::try_from(n).ok()
}

/// Gets the compact size encoded value from `slice` and moves slice past the encoding.
///
/// Caller to guarantee that the encoding is well formed. Well formed is defined as:
///
/// * Being at least long enough.
/// * Containing a minimal encoding.
///
/// # Panics
///
/// * Panics in release mode if the `slice` does not contain a valid minimal compact size encoding.
/// * Panics in debug mode if the encoding is not minimal (referred to as "non-canonical" in Core).
fn decode_unchecked(slice: &mut &[u8]) -> u64 {
    assert!(!slice.is_empty(), "tried to decode an empty slice");

    match slice[0] {
        0xFF => {
            const SIZE: usize = 9;
            assert!(slice.len() >= SIZE, "slice too short, expected at least 9 bytes");

            let mut bytes = [0_u8; SIZE - 1];
            bytes.copy_from_slice(&slice[1..SIZE]);

            let v = u64::from_le_bytes(bytes);
            debug_assert!(v > u32::MAX.into(), "non-minimal encoding of a u64");
            *slice = &slice[SIZE..];
            v
        }
        0xFE => {
            const SIZE: usize = 5;
            assert!(slice.len() >= SIZE, "slice too short, expected at least 5 bytes");

            let mut bytes = [0_u8; SIZE - 1];
            bytes.copy_from_slice(&slice[1..SIZE]);

            let v = u32::from_le_bytes(bytes);
            debug_assert!(v > u16::MAX.into(), "non-minimal encoding of a u32");
            *slice = &slice[SIZE..];
            u64::from(v)
        }
        0xFD => {
            const SIZE: usize = 3;
            assert!(slice.len() >= SIZE, "slice too short, expected at least 3 bytes");

            let mut bytes = [0_u8; SIZE - 1];
            bytes.copy_from_slice(&slice[1..SIZE]);

            let v = u16::from_le_bytes(bytes);
            debug_assert!(v >= 0xFD, "non-minimal encoding of a u16");
            *slice = &slice[SIZE..];
            u64::from(v)
        }
        n => {
            *slice = &slice[1..];
            u64::from(n)
        }
    }
}

/// A wrapper for a function that implements `Debug`.
struct WrapDebug<F: Fn(&mut fmt::Formatter) -> fmt::Result>(pub F);

impl<F: Fn(&mut fmt::Formatter) -> fmt::Result> fmt::Debug for WrapDebug<F> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { (self.0)(f) }
}

/// Serializes a byte slice using the `hex` crate.
#[cfg(feature = "serde")]
struct SerializeBytesAsHex<'a>(pub &'a [u8]);

#[cfg(feature = "serde")]
impl serde::Serialize for SerializeBytesAsHex<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use hex::DisplayHex;

        serializer.collect_str(&format_args!("{:x}", self.0.as_hex()))
    }
}

/// Error types for witness data.
pub mod error {
    use core::convert::Infallible;
    use core::fmt;

    use encoding::CompactSizeDecoderError;
    use internals::write_err;

    /// An error when consensus decoding a [`Witness`].
    ///
    /// [`Witness`]: super::Witness
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WitnessDecoderError(pub(super) WitnessDecoderErrorInner);

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum WitnessDecoderErrorInner {
        /// Error decoding the vector length prefix.
        LengthPrefixDecode(CompactSizeDecoderError),
        /// Not enough bytes given to decoder.
        UnexpectedEof(UnexpectedEofError),
        /// The combined serialized witness elements exceed the maximum size.
        WitnessTooLarge(usize),
    }

    impl From<Infallible> for WitnessDecoderError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for WitnessDecoderError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            use WitnessDecoderErrorInner as E;

            match self.0 {
                E::LengthPrefixDecode(ref e) =>
                    write_err!(f, "failed to decode witness length prefix"; e),
                E::UnexpectedEof(ref e) => write_err!(f, "failed to decode witness"; e),
                E::WitnessTooLarge(size) => write!(
                    f,
                    "serialized witness size of {} bytes exceeds the maximum of {}",
                    size,
                    super::MAX_WITNESS_SIZE
                ),
            }
        }
    }

    internals::impl_std_error! {
        impl error::Error for WitnessDecoderError {
            #[inline]
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                use WitnessDecoderErrorInner as E;

                match self.0 {
                    E::LengthPrefixDecode(ref e) => Some(e),
                    E::UnexpectedEof(ref e) => Some(e),
                    E::WitnessTooLarge(_) => None,
                }
            }
        }
    }

    /// Not enough witness elements (bytes) given to decoder.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnexpectedEofError {
        /// Number of elements missing to complete decoder.
        pub(super) missing_elements: usize,
    }

    impl From<Infallible> for UnexpectedEofError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for UnexpectedEofError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "not enough witness elements for decoder, missing {}", self.missing_elements)
        }
    }

    internals::impl_std_error! {
        impl error::Error for UnexpectedEofError {
            #[inline]
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                let Self { missing_elements: _ } = self;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::{format, vec};
    #[cfg(feature = "std")]
    use std::error::Error as _;

    use encoding::{check_encode, Decode as _, Decoder as _};
    #[cfg(feature = "hex")]
    use encoding::{decode_from_slice, drain_to_vec, encode_to_vec};
    #[cfg(feature = "hex")]
    use hex::{hex, DisplayHex};

    use super::*;
    #[cfg(feature = "hex")]
    use crate::Transaction;

    // A witness with a single element that is empty (zero length).
    fn single_empty_element() -> Witness { Witness::from([[0u8; 0]]) }

    #[test]
    fn witness_single_empty_element() {
        let mut got = Witness::new();
        got.push([]);
        let want = single_empty_element();
        assert_eq!(got, want);
    }

    #[test]
    fn push() {
        // Sanity check default.
        let mut witness = Witness::default();
        assert!(witness.is_empty());
        assert_eq!(witness.last(), None);
        assert_eq!(witness.get_back(1), None);

        assert_eq!(witness.get(0), None);
        assert_eq!(witness.get(1), None);
        assert_eq!(witness.get(2), None);
        assert_eq!(witness.get(3), None);

        // Push a single byte element onto the witness stack.
        let push = [11_u8];
        witness.push(push);
        assert!(!witness.is_empty());

        assert_eq!(witness, [[11_u8]]);

        let element_0 = push.as_slice();
        assert_eq!(element_0, &witness[0]);

        assert_eq!(witness.get_back(1), None);
        assert_eq!(witness.last(), Some(element_0));

        assert_eq!(witness.get(0), Some(element_0));
        assert_eq!(witness.get(1), None);
        assert_eq!(witness.get(2), None);
        assert_eq!(witness.get(3), None);

        // Now push 2 byte element onto the witness stack.
        let push = [21u8, 22u8];
        witness.push(push);

        assert_eq!(witness, [&[11_u8] as &[_], &[21, 22]]);

        let element_1 = push.as_slice();
        assert_eq!(element_1, &witness[1]);

        assert_eq!(witness.get(0), Some(element_0));
        assert_eq!(witness.get(1), Some(element_1));
        assert_eq!(witness.get(2), None);
        assert_eq!(witness.get(3), None);

        assert_eq!(witness.get_back(1), Some(element_0));
        assert_eq!(witness.last(), Some(element_1));

        // Now push another 2 byte element onto the witness stack.
        let push = [31u8, 32u8];
        witness.push(push);

        assert_eq!(witness, [&[11_u8] as &[_], &[21, 22], &[31, 32]]);

        let element_2 = push.as_slice();
        assert_eq!(element_2, &witness[2]);

        assert_eq!(witness.get(0), Some(element_0));
        assert_eq!(witness.get(1), Some(element_1));
        assert_eq!(witness.get(2), Some(element_2));
        assert_eq!(witness.get(3), None);

        assert_eq!(witness.get_back(2), Some(element_0));
        assert_eq!(witness.get_back(1), Some(element_1));
        assert_eq!(witness.last(), Some(element_2));
    }

    #[test]
    fn get_rejects_index_arithmetic_overflow() {
        let witness = Witness::from([[0x42u8]]);
        let wrapping_index = usize::MAX / 4 + 1;

        assert_eq!(witness.get(wrapping_index), None);
    }

    #[test]
    fn exact_sized_iterator() {
        let arbitrary_element = [1_u8, 2, 3];
        let num_pushes = 5; // Somewhat arbitrary.

        let mut witness = Witness::default();

        for i in 0..num_pushes {
            assert_eq!(witness.iter().len(), i);
            witness.push(arbitrary_element);
        }

        let mut iter = witness.iter();
        for i in (0..=num_pushes).rev() {
            assert_eq!(iter.len(), i);
            iter.next();
        }
    }

    #[test]
    fn pop_removes_last_element() {
        let mut witness = Witness::from_slice(&[b"sig".as_slice(), b"", b"witness_script"]);

        assert_eq!(witness.last(), Some(b"witness_script".as_slice()));
        witness.pop();
        assert_eq!(witness.len(), 2);
        assert_eq!(witness.to_vec(), vec![b"sig".to_vec(), vec![]]);

        // The witness is still usable after a pop.
        witness.push(b"new");
        assert_eq!(witness.to_vec(), vec![b"sig".to_vec(), vec![], b"new".to_vec()]);

        assert_eq!(witness.last(), Some(b"new".as_slice()));
        witness.pop();
        assert_eq!(witness.last(), Some(b"".as_slice()));
        witness.pop();
        assert_eq!(witness.last(), Some(b"sig".as_slice()));
        witness.pop();
        assert_eq!(witness.last(), None);
        assert!(witness.is_empty());

        // Popping an empty witness is a no-op.
        witness.pop();
        assert!(witness.is_empty());
    }

    #[test]
    fn iter_rev() {
        // Uneven element lengths so that decoding the wrong cursor or the
        // wrong element length yields a different order than expected.
        let witness = Witness::from_slice(&[b"".as_slice(), &[1u8], &[7u8; 5]]);

        assert_eq!(
            witness.iter().rev().collect::<Vec<_>>(),
            vec![&[7u8; 5] as &[u8], &[1u8], b"" as &[u8]]
        );

        // Single-element and empty witnesses.
        let witness = Witness::from_slice(&[b"a".as_slice()]);
        assert_eq!(witness.iter().rev().collect::<Vec<_>>(), vec![b"a".as_slice()]);
        assert_eq!(Witness::new().iter().rev().collect::<Vec<_>>(), Vec::<&[u8]>::new());
    }

    #[test]
    fn iter_next_back_exhaustion() {
        let witness = Witness::from_slice(&[b"".as_slice(), &[1u8], &[7u8; 5]]);

        // Draining from the front must not resurrect elements from the back.
        let mut iter = witness.iter();
        for want in [b"" as &[u8], &[1u8], &[7u8; 5]] {
            assert_eq!(iter.next(), Some(want));
        }
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next_back(), None);

        // Draining from the back must exhaust cleanly too.
        let mut iter = witness.iter();
        for want in [&[7u8; 5] as &[u8], &[1u8], b"" as &[u8]] {
            assert_eq!(iter.next_back(), Some(want));
        }
        assert_eq!(iter.next_back(), None);
        assert_eq!(iter.next(), None);

        // Empty witness: `next_back` must return `None` without panicking.
        let empty = Witness::new();
        let mut iter = empty.iter();
        assert_eq!(iter.next_back(), None);
    }

    #[test]
    fn iter_mixed_next_and_next_back() {
        let witness = Witness::from_slice(&[b"a".as_slice(), b"bb", b"ccc"]);
        let mut iter = witness.iter();

        assert_eq!(iter.next(), Some(b"a".as_slice()));
        assert_eq!(iter.next_back(), Some(b"ccc".as_slice()));
        assert_eq!(iter.next(), Some(b"bb".as_slice()));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next_back(), None);
    }

    // `nth(0)` is intentionally tested against `next()`, so do not lint it.
    #[allow(clippy::iter_nth_zero)]
    #[test]
    fn iter_nth() {
        let witness = Witness::from_slice(&[b"a".as_slice(), b"bb", b"ccc", b"dddd"]);

        // Repeated calls consume the skipped elements and the returned one.
        let mut iter = witness.iter();
        assert_eq!(iter.nth(0), Some(b"a".as_slice()));
        assert_eq!(iter.nth(1), Some(b"ccc".as_slice()));
        assert_eq!(iter.next(), Some(b"dddd".as_slice()));
        assert_eq!(iter.next(), None);

        // Requesting the last element.
        let mut iter = witness.iter();
        assert_eq!(iter.nth(3), Some(b"dddd".as_slice()));
        assert_eq!(iter.next(), None);

        // Out of bounds calls exhaust the iterator.
        let mut iter = witness.iter();
        assert_eq!(iter.nth(4), None);
        assert_eq!(iter.next(), None);

        // `usize::MAX` must not overflow.
        let mut iter = witness.iter();
        assert_eq!(iter.nth(usize::MAX), None);
        assert_eq!(iter.next_back(), None);

        // Bounds are relative to the elements remaining after prior consumption.
        let mut iter = witness.iter();
        assert_eq!(iter.next(), Some(b"a".as_slice()));
        assert_eq!(iter.nth(1), Some(b"ccc".as_slice()));
        assert_eq!(iter.next(), Some(b"dddd".as_slice()));

        // Empty and single-element witnesses.
        assert_eq!(Witness::new().iter().nth(0), None);
        let single = Witness::from_slice(&[b"only".as_slice()]);
        assert_eq!(single.iter().nth(0), Some(b"only".as_slice()));
        assert_eq!(single.iter().nth(1), None);
    }

    #[test]
    fn iter_nth_back() {
        let witness = Witness::from_slice(&[b"a".as_slice(), b"bb", b"ccc", b"dddd"]);

        // Repeated calls consume the skipped elements and the returned one.
        let mut iter = witness.iter();
        assert_eq!(iter.nth_back(0), Some(b"dddd".as_slice()));
        assert_eq!(iter.nth_back(1), Some(b"bb".as_slice()));
        assert_eq!(iter.next_back(), Some(b"a".as_slice()));
        assert_eq!(iter.next_back(), None);

        // Requesting the first element from the back.
        let mut iter = witness.iter();
        assert_eq!(iter.nth_back(3), Some(b"a".as_slice()));
        assert_eq!(iter.next_back(), None);

        // Out of bounds calls exhaust the iterator.
        let mut iter = witness.iter();
        assert_eq!(iter.nth_back(4), None);
        assert_eq!(iter.next_back(), None);
        assert_eq!(iter.next(), None);

        // Out of bounds calls exhaust the iterator after front consumption too.
        let mut iter = witness.iter();
        assert_eq!(iter.next(), Some(b"a".as_slice()));
        assert_eq!(iter.nth_back(3), None);
        assert_eq!(iter.next_back(), None);
        assert_eq!(iter.next(), None);

        // `usize::MAX` must not overflow.
        let mut iter = witness.iter();
        assert_eq!(iter.nth_back(usize::MAX), None);
        assert_eq!(iter.next(), None);

        // Bounds are relative to the elements remaining after prior consumption.
        let mut iter = witness.iter();
        assert_eq!(iter.next_back(), Some(b"dddd".as_slice()));
        assert_eq!(iter.nth_back(1), Some(b"bb".as_slice()));
        assert_eq!(iter.next_back(), Some(b"a".as_slice()));

        // Empty and single-element witnesses.
        assert_eq!(Witness::new().iter().nth_back(0), None);
        let single = Witness::from_slice(&[b"only".as_slice()]);
        assert_eq!(single.iter().nth_back(0), Some(b"only".as_slice()));
        assert_eq!(single.iter().nth_back(1), None);
    }

    // `nth(0)` is intentionally tested for mixed forward/backward iteration.
    #[allow(clippy::iter_nth_zero)]
    #[test]
    fn iter_mixed_nth_and_nth_back() {
        let witness = Witness::from_slice(&[b"a".as_slice(), b"bb", b"ccc", b"dddd", b"eeeee"]);

        let mut iter = witness.iter();
        assert_eq!(iter.next(), Some(b"a".as_slice()));
        assert_eq!(iter.nth_back(1), Some(b"dddd".as_slice()));
        assert_eq!(iter.next(), Some(b"bb".as_slice()));
        assert_eq!(iter.nth_back(0), Some(b"ccc".as_slice()));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next_back(), None);

        let mut iter = witness.iter();
        assert_eq!(iter.next_back(), Some(b"eeeee".as_slice()));
        assert_eq!(iter.nth(0), Some(b"a".as_slice()));
        assert_eq!(iter.nth(1), Some(b"ccc".as_slice()));
        assert_eq!(iter.next_back(), Some(b"dddd".as_slice()));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next_back(), None);

        let mut iter = witness.iter();
        assert_eq!(iter.nth_back(1), Some(b"dddd".as_slice()));
        assert_eq!(iter.nth(0), Some(b"a".as_slice()));
        assert_eq!(iter.nth(1), Some(b"ccc".as_slice()));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next_back(), None);
    }

    #[test]
    fn witness_from_impl() {
        // Test From implementations with the same 2 elements
        let vec = vec![vec![11], vec![21, 22]];
        let slice_vec: &[Vec<u8>] = &vec;
        let slice_slice: &[&[u8]] = &[&[11u8], &[21, 22]];
        let vec_slice: Vec<&[u8]> = vec![&[11u8], &[21, 22]];

        let witness_vec_vec = Witness::from(vec.clone());
        let witness_slice_vec = Witness::from(slice_vec);
        let witness_slice_slice = Witness::from(slice_slice);
        let witness_vec_slice = Witness::from(vec_slice);

        let mut expected = Witness::from_slice(&vec);
        assert_eq!(expected.len(), 2);
        assert_eq!(expected.to_vec(), vec);

        assert_eq!(witness_vec_vec, expected);
        assert_eq!(witness_slice_vec, expected);
        assert_eq!(witness_slice_slice, expected);
        assert_eq!(witness_vec_slice, expected);

        // Test clear method
        expected.clear();
        assert!(expected.is_empty());
    }

    #[test]
    fn witness_from_array_impl() {
        const DATA_1: [u8; 3] = [1, 2, 3];
        const DATA_2: [u8; 3] = [4, 5, 6];
        let witness = Witness::from_slice(&[DATA_1, DATA_2]);

        let witness_from_array_ref = Witness::from(&[DATA_1, DATA_2]);
        let witness_from_array_of_refs = Witness::from([&DATA_1, &DATA_2]);
        let witness_from_ref_to_array_of_refs = Witness::from(&[&DATA_1, &DATA_2]);
        let witness_from_fixed_array = Witness::from([DATA_1, DATA_2]);
        let witness_from_slice_of_refs = Witness::from(&[&DATA_1, &DATA_2][..]);
        let witness_from_nested_array = Witness::from(&[DATA_1, DATA_2][..]);

        assert_eq!(witness_from_array_ref, witness);
        assert_eq!(witness_from_array_of_refs, witness);
        assert_eq!(witness_from_ref_to_array_of_refs, witness);
        assert_eq!(witness_from_fixed_array, witness);
        assert_eq!(witness_from_slice_of_refs, witness);
        assert_eq!(witness_from_nested_array, witness);
    }

    #[test]
    fn witness_size() {
        let mut witness = Witness::new();
        let want = 1; // Number of elements compact size encoded.
        assert_eq!(witness.size(), want);

        witness.push([1, 2, 3]);
        let want = 5; // 1 + 1 + 3
        assert_eq!(witness.size(), want);

        witness.push([4, 5]);
        let want = 8; // 5 + 1 + 2
        assert_eq!(witness.size(), want);
    }

    #[test]
    fn partial_eq() {
        const EMPTY_BYTES: &[u8] = &[];
        const DATA_1: &[u8] = &[42];
        const DATA_2: &[u8] = &[42, 21];

        macro_rules! ck {
            ($witness:expr, $container:expr, $different:expr) => {{
                let witness = $witness;
                let container = $container;
                let different = $different;

                assert_eq!(witness, container, stringify!($container));
                assert_eq!(container, witness, stringify!($container));

                assert_ne!(witness, different, stringify!($container));
                assert_ne!(different, witness, stringify!($container));
            }};
        }

        // &[T]
        let container: &[&[u8]] = &[EMPTY_BYTES];
        let different: &[&[u8]] = &[DATA_1];
        ck!(Witness::from(container), container, different);

        let container: &[&[u8]] = &[DATA_1];
        let different: &[&[u8]] = &[DATA_2];
        ck!(Witness::from(container), container, different);

        // &[T; N]
        let container: &[&[u8]; 2] = &[DATA_1, DATA_2];
        let different: &[&[u8]; 2] = &[DATA_2, DATA_1];
        ck!(Witness::from(container), container, different);

        // [&[T]; N]
        let container: [&[u8]; 2] = [DATA_1, DATA_2];
        let different: [&[u8]; 2] = [DATA_2, DATA_1];
        ck!(Witness::from(container), container, different);

        // Vec<T>
        let container: Vec<&[u8]> = vec![DATA_1, DATA_2];
        let different: Vec<&[u8]> = vec![DATA_2, DATA_1];
        ck!(Witness::from(container.as_slice()), container, different);

        // Box<[T]>
        let container: Box<[&[u8]]> = vec![DATA_1, DATA_2].into_boxed_slice();
        let different: Box<[&[u8]]> = vec![DATA_2, DATA_1].into_boxed_slice();
        ck!(Witness::from(&*container), container, different);

        // Rc<[T]>
        let container: alloc::rc::Rc<[&[u8]]> = vec![DATA_1, DATA_2].into();
        let different: alloc::rc::Rc<[&[u8]]> = vec![DATA_2, DATA_1].into();
        ck!(Witness::from(&*container), container, different);

        // Arc<[T]>
        let container: alloc::sync::Arc<[&[u8]]> = vec![DATA_1, DATA_2].into();
        let different: alloc::sync::Arc<[&[u8]]> = vec![DATA_2, DATA_1].into();
        ck!(Witness::from(&*container), container, different);
    }

    #[test]
    fn partial_eq_for_slice() {
        let witness = Witness::from_slice(&[vec![1, 2, 3], vec![4, 5, 6]]);
        let container: &[Vec<u8>] = &[vec![1, 2, 3], vec![4, 5, 6]];
        let different: &[Vec<u8>] = &[vec![1, 2], vec![4, 5]];

        // Explicitly dereference the slice to invoke the `[T]` implementation.
        assert_eq!(*container, witness);
        assert_ne!(*different, witness);
    }

    #[test]
    fn partial_eq_len_mismatch() {
        let witness = Witness::from_slice(&[&[1u8][..]]);
        let rhs = vec![vec![1u8], vec![2u8]];
        assert_ne!(witness, rhs.as_slice());
    }

    #[test]
    fn ordering_matches_element_slices() {
        let stacks: &[&[&[u8]]] = &[
            &[],
            &[b"", b""],
            &[b"", b"", b"", b"", b"", b"", b"", b"\0"],
            &[b"\x01", b"\x01"],
            &[b"\x01", b"\x01", b""],
            &[b"a"],
            &[b"aa"],
            &[b"z"],
        ];

        for &lhs in stacks {
            let left = Witness::from_slice(lhs);
            for &rhs in stacks {
                let right = Witness::from_slice(rhs);
                let expected = lhs.cmp(rhs);
                assert_eq!(left.cmp(&right), expected, "{left:?} vs {right:?}");
                assert_eq!(left.partial_cmp(&right), Some(expected), "{left:?} vs {right:?}");
            }
        }
    }

    #[test]
    fn oversized_element_does_not_compare_equal_to_different_stack() {
        let oversized = vec![0u8; MAX_WITNESS_ITEM_SIZE + 1];
        let witness = Witness::from_slice(&[oversized]);

        assert_ne!(witness, [&[0xAAu8][..]]);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_bincode_backward_compatibility() {
        let old_witness_format = vec![vec![0u8], vec![2]];
        let new_witness_format = Witness::from_slice(&old_witness_format);

        let old = bincode::serialize(&old_witness_format).unwrap();
        let new = bincode::serialize(&new_witness_format).unwrap();

        assert_eq!(old, new);
    }

    #[cfg(feature = "serde")]
    fn arbitrary_witness() -> Witness {
        let mut witness = Witness::default();

        witness.push([0_u8]);
        witness.push([1_u8; 32]);
        witness.push([2_u8; 72]);

        witness
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_does_not_trust_size_hint() {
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

        let witness: Witness =
            serde::Deserialize::deserialize(SeqAccessDeserializer::new(FakeHugeHint)).unwrap();
        assert!(witness.is_empty());
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_bincode_roundtrips() {
        let original = arbitrary_witness();
        let ser = bincode::serialize(&original).unwrap();
        let roundtrip: Witness = bincode::deserialize(&ser).unwrap();
        assert_eq!(roundtrip, original);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_human_roundtrips() {
        let original = arbitrary_witness();
        let ser = serde_json::to_string(&original).unwrap();
        let roundtrip: Witness = serde_json::from_str(&ser).unwrap();
        assert_eq!(roundtrip, original);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_human() {
        let witness = Witness::from_slice(&[vec![0u8, 123, 75], vec![2u8, 6, 3, 7, 8]]);
        let json = serde_json::to_string(&witness).unwrap();
        assert_eq!(json, r#"["007b4b","0206030708"]"#);
    }

    #[test]
    fn witness_from_iterator() {
        let bytes1 = [1u8, 2, 3];
        let bytes2 = [4u8, 5];
        let bytes3 = [6u8, 7, 8, 9];
        let data = [&bytes1[..], &bytes2[..], &bytes3[..]];

        // Use FromIterator directly
        let witness1 = Witness::from_iter(data);

        // Create a witness manually for comparison
        let mut witness2 = Witness::new();
        for item in &data {
            witness2.push(item);
        }
        assert_eq!(witness1, witness2);
        assert_eq!(witness1.len(), witness2.len());
        assert_eq!(witness1.to_vec(), witness2.to_vec());

        // Test that extend works the same as manually pushing
        let mut witness2 = Witness::new();
        witness2.extend(&data);
        assert_eq!(witness1, witness2);
        assert_eq!(witness1.len(), witness2.len());
        assert_eq!(witness1.to_vec(), witness2.to_vec());

        // Test with collect
        let bytes4 = [0u8, 123, 75];
        let bytes5 = [2u8, 6, 3, 7, 8];
        let data = [bytes4.to_vec(), bytes5.to_vec()];
        let witness3: Witness = data.iter().collect();
        assert_eq!(witness3.len(), 2);
        assert_eq!(witness3.to_vec(), data);

        // Test with empty iterator
        let empty_data: Vec<Vec<u8>> = vec![];
        let witness4: Witness = empty_data.iter().collect();
        assert!(witness4.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn from_iter_does_not_silently_lose_elements() {
        let n: usize = 4_000_001;
        let witness: Witness = core::iter::repeat(&[0u8; 0]).take(n).collect();
        let len = witness.len();
        assert_eq!(
            len, n,
            "from_iter silently produced a witness with {len} elements (expected {n})"
        );
    }

    #[test]
    #[cfg(feature = "hex")]
    fn from_hex() {
        let hex_strings = [
            "30440220703350f1c8be5b41b4cb03b3b680c4f3337f987514a6b08e16d5d9f81e9b5f72022018fb269ba5b82864c0e1edeaf788829eb332fe34a859cc1f99c4a02edfb5d0df01",
            "0208689fe2cca52d8726cefaf274de8fa61d5faa5e1058ad35b49fb194c035f9a4",
        ];

        let witness = Witness::from_hex(hex_strings).unwrap();
        assert_eq!(witness.len(), 2);
    }

    #[test]
    #[cfg(feature = "hex")]
    fn empty_witness_lower_hex() {
        let empty = Witness::new();
        assert_eq!(format!("{:x}", empty), "00");
    }

    #[test]
    #[cfg(feature = "hex")]
    fn witness_lower_hex() {
        let witness = Witness::from_iter([[1u8, 2, 3].as_slice(), [4u8, 5].as_slice()]);
        // count (0x02), then len-prefixed elements: 03 010203, 02 0405.
        assert_eq!(format!("{:x}", witness), "0203010203020405");
    }

    #[test]
    #[cfg(feature = "hex")]
    fn witness_upper_hex() {
        let witness = Witness::from_iter([[0xABu8, 0xCD].as_slice()]);
        assert_eq!(format!("{:X}", witness), "0102ABCD");
    }

    #[test]
    fn encode() {
        let bytes1 = [1u8, 2, 3];
        let bytes2 = [4u8, 5];
        let bytes3 = [6u8, 7, 8, 9];
        let data = [&bytes1[..], &bytes2[..], &bytes3[..]];

        // Use FromIterator directly
        let witness = Witness::from_iter(data);

        let want = [0x03, 0x03, 0x01, 0x02, 0x03, 0x02, 0x04, 0x05, 0x04, 0x06, 0x07, 0x08, 0x09];
        let got = encoding::encode_to_vec(&witness);

        assert_eq!(&got, &want);
    }

    #[test]
    fn encodes_using_correct_chunks() {
        let bytes1 = [1u8, 2, 3];
        let bytes2 = [4u8, 5];
        let data = [&bytes1[..], &bytes2[..]];

        // Use FromIterator directly
        let witness = Witness::from_iter(data);

        check_encode(&witness, &[2u8, 3u8, 1, 2, 3, 2, 4, 5]);
    }

    #[test]
    fn encode_empty() {
        let witness = Witness::default();

        let want = [0x00];
        let got = encoding::encode_to_vec(&witness);

        assert_eq!(&got, &want);
    }

    #[test]
    #[cfg(feature = "hex")]
    fn consensus_serialize() {
        let el_0 =
            hex!("03d2e15674941bad4a996372cb87e1856d3652606d98562fe39c5e9e7e413f2105").to_vec();
        let el_1 = hex!("000000").to_vec();

        let mut want_witness = Witness::default();
        want_witness.push(&el_0);
        want_witness.push(&el_1);

        let vec = vec![el_0, el_1];

        // Puts a CompactSize at the front as well as one at the front of each element.
        let want_ser = {
            let mut out = drain_to_vec(&mut CompactSizeEncoder::new(vec.len()));
            for item in &vec {
                out.extend_from_slice(&drain_to_vec(&mut Encoder2::new(
                    CompactSizeEncoder::new(item.len()),
                    BytesEncoder::without_length_prefix(item),
                )));
            }
            out
        };

        // `from_slice` expects bytes slices _without_ leading `CompactSize`.
        let got_witness = Witness::from_slice(&vec);
        assert_eq!(got_witness, want_witness);

        let got_ser = encode_to_vec(&got_witness);
        assert_eq!(got_ser, want_ser);

        let roundtrip: Witness = decode_from_slice(&got_ser).unwrap();
        assert_eq!(roundtrip, want_witness);
    }

    #[test]
    #[cfg(feature = "hex")]
    fn tx() {
        const S: &str = "02000000000102b44f26b275b8ad7b81146ba3dbecd081f9c1ea0dc05b97516f56045cfcd3df030100000000ffffffff1cb4749ae827c0b75f3d0a31e63efc8c71b47b5e3634a4c698cd53661cab09170100000000ffffffff020b3a0500000000001976a9143ea74de92762212c96f4dd66c4d72a4deb20b75788ac630500000000000016001493a8dfd1f0b6a600ab01df52b138cda0b82bb7080248304502210084622878c94f4c356ce49c8e33a063ec90f6ee9c0208540888cfab056cd1fca9022014e8dbfdfa46d318c6887afd92dcfa54510e057565e091d64d2ee3a66488f82c0121026e181ffb98ebfe5a64c983073398ea4bcd1548e7b971b4c175346a25a1c12e950247304402203ef00489a0d549114977df2820fab02df75bebb374f5eee9e615107121658cfa02204751f2d1784f8e841bff6d3bcf2396af2f1a5537c0e4397224873fbd3bfbe9cf012102ae6aa498ce2dd204e9180e71b4fb1260fe3d1a95c8025b34e56a9adf5f278af200000000";
        let tx_bytes = hex!(S);
        let tx: Transaction = decode_from_slice(&tx_bytes).unwrap();

        let expected_wit = ["304502210084622878c94f4c356ce49c8e33a063ec90f6ee9c0208540888cfab056cd1fca9022014e8dbfdfa46d318c6887afd92dcfa54510e057565e091d64d2ee3a66488f82c01", "026e181ffb98ebfe5a64c983073398ea4bcd1548e7b971b4c175346a25a1c12e95"];
        for (i, wit_el) in tx.inputs[0].witness.iter().enumerate() {
            assert_eq!(expected_wit[i], wit_el.to_lower_hex_string());
        }
        assert_eq!(expected_wit[1], tx.inputs[0].witness.last().unwrap().to_lower_hex_string());
        assert_eq!(
            expected_wit[0],
            tx.inputs[0].witness.get_back(1).unwrap().to_lower_hex_string()
        );
        assert_eq!(expected_wit[0], tx.inputs[0].witness.get(0).unwrap().to_lower_hex_string());
        assert_eq!(expected_wit[1], tx.inputs[0].witness.get(1).unwrap().to_lower_hex_string());
        assert_eq!(None, tx.inputs[0].witness.get(2));
        assert_eq!(expected_wit[0], tx.inputs[0].witness[0].to_lower_hex_string());
        assert_eq!(expected_wit[1], tx.inputs[0].witness[1].to_lower_hex_string());

        let tx_bytes_back = encode_to_vec(&tx);
        assert_eq!(tx_bytes_back, tx_bytes);
    }

    #[test]
    #[cfg(feature = "hex")]
    fn fuzz_cases() {
        let bytes = hex!("26ff0000000000c94ce592cf7a4cbb68eb00ce374300000057cd0000000000000026");
        assert!(decode_from_slice::<Witness>(&bytes).is_err()); // OversizedVectorAllocation

        let bytes = hex!("24000000ffffffffffffffffffffffff");
        assert!(decode_from_slice::<Witness>(&bytes).is_err()); // OversizedVectorAllocation
    }

    fn witness_test_case() -> (Witness, Vec<u8>) {
        let bytes1 = [1u8];
        let bytes2 = [2u8, 3];
        let bytes3 = [4u8, 5, 6];
        let data = [&bytes1[..], &bytes2[..], &bytes3[..]];

        let witness = Witness::from_iter(data);

        #[rustfmt::skip]
        let encoded = vec![
            0x03_u8,
            0x01, 0x01,
            0x02, 0x02, 0x03,
            0x03, 0x04, 0x05, 0x06
        ];

        (witness, encoded)
    }

    #[test]
    fn decode_witness_one_single_call() {
        let (want, encoded) = witness_test_case();

        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();
        decoder.push_bytes(&mut slice).unwrap();

        let got = decoder.end().unwrap();

        assert_eq!(got, want);
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn decode_witness_many_calls() {
        let (want, encoded) = witness_test_case();

        let mut decoder = WitnessDecoder::new();

        let mut a = &encoded.as_slice()[0..1]; // [3]
        let mut b = &encoded.as_slice()[1..2]; // [1]
        let mut c = &encoded.as_slice()[2..5]; // [1, 2, 2]
        let mut d = &encoded.as_slice()[5..6]; // [3]
        let mut e = &encoded.as_slice()[6..7]; // [3]
        let mut f = &encoded.as_slice()[7..9]; // [4, 5]
        let mut g = &encoded.as_slice()[9..]; // [6]

        decoder.push_bytes(&mut a).unwrap();
        decoder.push_bytes(&mut b).unwrap();
        decoder.push_bytes(&mut c).unwrap();
        decoder.push_bytes(&mut d).unwrap();
        decoder.push_bytes(&mut e).unwrap();
        decoder.push_bytes(&mut f).unwrap();
        decoder.push_bytes(&mut g).unwrap();

        let got = decoder.end().unwrap();

        assert_eq!(got, want);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn decode_max_serialized_size() {
        let element_len = MAX_WITNESS_SIZE
            - crate::compact_size_encode(1usize).as_slice().len()
            - crate::compact_size_encode(MAX_WITNESS_ITEM_SIZE).as_slice().len();
        let mut encoded = Vec::new();
        encoded.extend_from_slice(crate::compact_size_encode(1usize).as_slice());
        encoded.extend_from_slice(crate::compact_size_encode(element_len).as_slice());
        encoded.resize(encoded.len() + element_len, 0u8);

        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();
        decoder.push_bytes(&mut slice).unwrap();
        let witness = decoder.end().unwrap();
        assert_eq!(witness[0].len(), element_len);
    }

    #[test]
    fn decode_length_prefix_error() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(crate::compact_size_encode(1usize).as_slice());
        encoded.extend_from_slice(crate::compact_size_encode(4_000_001usize).as_slice());

        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();
        let err = decoder.push_bytes(&mut slice).unwrap_err();
        assert!(matches!(
            err,
            WitnessDecoderError(WitnessDecoderErrorInner::LengthPrefixDecode(_))
        ));
        assert!(!err.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(err.source().is_some());
    }

    #[test]
    fn decode_empty_witness() {
        // Witness with 0 elements.
        let encoded = vec![0x00];
        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();

        assert!(decoder.push_bytes(&mut slice).unwrap().is_ready());
        let witness = decoder.end().unwrap();

        assert_eq!(witness.len(), 0);
        assert!(witness.is_empty());
    }

    #[test]
    fn decode_single_element() {
        // Witness with 1 element containing [0xAB, 0xCD].
        let encoded = vec![0x01, 0x02, 0xAB, 0xCD];
        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();

        assert!(decoder.push_bytes(&mut slice).unwrap().is_ready());
        let witness = decoder.end().unwrap();

        assert_eq!(witness.len(), 1);
        assert_eq!(&witness[0], &[0xABu8, 0xCD][..]);
    }

    #[test]
    fn decode_empty_element() {
        // Witness with 1 element that is empty (0 bytes).
        let encoded = vec![0x01, 0x00];
        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();

        assert!(decoder.push_bytes(&mut slice).unwrap().is_ready());
        let witness = decoder.end().unwrap();

        assert_eq!(witness.len(), 1);
        assert_eq!(&witness[0], &[] as &[u8]);
    }

    #[test]
    fn decode_multiple_empty_elements() {
        // Witness with 3 empty elements.
        let encoded = vec![0x03, 0x00, 0x00, 0x00];
        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();

        assert!(decoder.push_bytes(&mut slice).unwrap().is_ready());
        let witness = decoder.end().unwrap();

        assert_eq!(witness.len(), 3);
        assert_eq!(&witness[0], &[] as &[u8]);
        assert_eq!(&witness[1], &[] as &[u8]);
        assert_eq!(&witness[2], &[] as &[u8]);
    }

    #[test]
    fn decode_incomplete_witness_count() {
        // 3-byte compact size but only provide 2 bytes.
        let encoded = vec![0xFD, 0x03];
        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();

        assert!(decoder.push_bytes(&mut slice).unwrap().needs_more());

        let err = decoder.end().unwrap_err();
        assert!(matches!(err, WitnessDecoderError(WitnessDecoderErrorInner::UnexpectedEof(_))));
    }

    #[test]
    fn decode_incomplete_element_length() {
        // Witness count = 1, but element length is incomplete.
        let encoded = vec![0x01, 0xFD, 0x05]; // Element length should be 3 bytes.
        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();

        assert!(decoder.push_bytes(&mut slice).unwrap().needs_more());

        let err = decoder.end().unwrap_err();
        assert!(matches!(err, WitnessDecoderError(WitnessDecoderErrorInner::UnexpectedEof(_))));
    }

    #[test]
    fn decode_incomplete_element_data() {
        // Witness count = 1, element length = 5, but only 3 bytes of data provided.
        let encoded = vec![0x01, 0x05, 0xAA, 0xBB, 0xCC];
        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();

        assert!(decoder.push_bytes(&mut slice).unwrap().needs_more());

        let err = decoder.end().unwrap_err();
        assert!(matches!(err, WitnessDecoderError(WitnessDecoderErrorInner::UnexpectedEof(_))));
    }

    #[test]
    fn decoder_read_limit() {
        let mut decoder = Witness::decoder();
        // witness_count_decoder is CompactSize: needs 1 byte.
        assert_eq!(decoder.read_limit(), 1);

        // Set witness count = 1.
        let mut bytes = [0x01u8].as_slice();
        decoder.push_bytes(&mut bytes).unwrap();
        // element_length_decoder is CompactSize: needs 1 byte..
        assert_eq!(decoder.read_limit(), 1);

        // Provide only first byte of a 3 byte CompactSize.
        let mut bytes = [0xFDu8].as_slice();
        decoder.push_bytes(&mut bytes).unwrap();
        assert_eq!(decoder.read_limit(), 2);

        // Set element length to 500 (0x01F4 little-endian).
        let mut bytes = [0xF4u8, 0x01].as_slice();
        decoder.push_bytes(&mut bytes).unwrap();
        // Decoder now reads element data and the limit becomes the element length.
        assert_eq!(decoder.read_limit(), 500);

        // Provide 1 byte of element data decreasing the read limit by 1.
        let mut bytes = [0xAAu8].as_slice();
        decoder.push_bytes(&mut bytes).unwrap();
        assert_eq!(decoder.read_limit(), 499);
    }

    #[test]
    fn decoder_read_limit_zero_when_complete() {
        // Empty witness, a one byte element and a zero length element.
        let encodings: [&[u8]; 3] = [&[0x00], &[0x01, 0x01, 0xAA], &[0x01, 0x00]];
        for encoded in encodings {
            let mut bytes = encoded;
            let mut decoder = Witness::decoder();
            assert!(decoder.push_bytes(&mut bytes).unwrap().is_ready());
            assert_eq!(decoder.read_limit(), 0);
        }
    }

    #[test]
    fn decoder_end_without_witness_count_errors() {
        let err = WitnessDecoder::new().end().unwrap_err();
        assert!(matches!(
            err,
            WitnessDecoderError(WitnessDecoderErrorInner::UnexpectedEof(UnexpectedEofError {
                missing_elements: 0
            }))
        ));
        assert!(!err.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(err.source().is_some());
    }

    #[test]
    fn decoder_unexpected_eof_error() {
        let mut decoder = WitnessDecoder::new();
        let mut slice = [0x01].as_slice(); // witness element count = 1.
        assert!(decoder.push_bytes(&mut slice).unwrap().needs_more());

        let inner = match decoder.end().unwrap_err() {
            WitnessDecoderError(WitnessDecoderErrorInner::UnexpectedEof(inner)) => inner,
            err => panic!("unexpected error: {err}"),
        };
        assert!(!inner.to_string().is_empty());
    }

    #[test]
    fn decode_buffer_resizing() {
        // Create a witness with elements larger than initial 128-byte allocation.
        let large_element = vec![0xFF; 500];
        let mut encoded = vec![0x02];
        encoded.extend_from_slice(&[0xFD, 0xF4, 0x01]);
        encoded.extend_from_slice(&large_element);
        encoded.extend_from_slice(&[0xFD, 0xF4, 0x01]);
        encoded.extend_from_slice(&large_element);

        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();
        assert!(decoder.push_bytes(&mut slice).unwrap().is_ready());

        let witness = decoder.end().unwrap();
        assert_eq!(witness.len(), 2);
        assert_eq!(&witness[0], large_element.as_slice());
        assert_eq!(&witness[1], large_element.as_slice());
    }

    #[test]
    fn iter_next_none_if_cursor_decode_fails() {
        let witness = Witness { content: vec![], witness_elements: 1, indices_start: 0 };
        assert!(witness.iter().next().is_none());
    }

    #[test]
    fn iter_next_none_if_element_len_too_big() {
        // Element length = 4_000_001 which is larger than MAX_VEC_SIZE (4_000_000).
        let mut content = vec![0xFE];
        content.extend_from_slice(&4_000_001u32.to_le_bytes());
        let indices_start = content.len();
        content.extend_from_slice(&u32::to_ne_bytes(0));

        let witness = Witness { content, witness_elements: 1, indices_start };
        assert!(witness.iter().next().is_none());
    }

    #[test]
    fn cast_to_usize_accepts_max_vec_size() {
        assert_eq!(cast_to_usize_if_valid(4_000_000), Some(4_000_000));
        assert_eq!(cast_to_usize_if_valid(4_000_001), None);
    }

    #[test]
    fn witness_debug() {
        let witness = Witness::from_slice(&[&[0xAAu8][..]]);
        let s = format!("{:?}", witness);
        assert!(!s.is_empty());

        let debug = WrapDebug(|f| fmt::Debug::fmt(&witness, f));
        assert!(!format!("{debug:?}").is_empty());
    }

    #[test]
    fn size_matches_encoding_length() {
        let empty = Witness::new();
        assert_eq!(empty.size(), encoding::encode_to_vec(&empty).len());

        let mut witness = Witness::new();
        witness.push([0u8; 0]);
        assert_eq!(witness.size(), encoding::encode_to_vec(&witness).len());
        witness.push([0u8; 252]);
        assert_eq!(witness.size(), encoding::encode_to_vec(&witness).len());
        witness.push([0u8; 253]);
        assert_eq!(witness.size(), encoding::encode_to_vec(&witness).len());
    }

    #[test]
    fn oversized_public_witness_size_matches_encoding_length() {
        // Public constructors can hold an oversized item even though Iter::next() rejects it.
        // size() must not silently omit bytes that Encode will still serialize.
        let oversized = vec![0u8; MAX_WITNESS_ITEM_SIZE + 1];
        let witness = Witness::from_slice(&[oversized]);

        assert_eq!(witness.size(), encoding::encode_to_vec(&witness).len());
    }

    #[test]
    fn witness_encoder_len_matches_encoding_length() {
        use encoding::{Encode as _, ExactSizeEncoder as _};

        // ExactSizeEncoder::len on a fresh encoder must be equal to total encoded length
        fn assert_exact_len(witness: &Witness) {
            let encoded_len = encoding::encode_to_vec(witness).len();
            assert_eq!(witness.encoder().len(), encoded_len);
        }

        // empty witness: encodes as a single CompactSize zero byte.
        assert_exact_len(&Witness::new());

        // Single zero-length element.
        let mut witness = Witness::new();
        witness.push([0u8; 0]);
        assert_exact_len(&witness);

        // Multiple elements of differing sizes.
        let witness =
            Witness::from_iter([[1u8, 2, 3].as_slice(), [4u8, 5].as_slice(), [6u8].as_slice()]);
        assert_exact_len(&witness);

        // Element length crossing the CompactSize one-byte boundary (252 -> 253).
        let mut witness = Witness::new();
        witness.push([0u8; 252]);
        assert_exact_len(&witness);
        witness.push([0u8; 253]);
        assert_exact_len(&witness);

        // Element count crossing the CompactSize one-byte boundary: 253 elements
        // makes the leading count prefix three bytes instead of one.
        let witness = (0..253u32).map(|_| [0xABu8].as_slice()).collect::<Witness>();
        assert_exact_len(&witness);
    }

    #[test]
    fn decode_value_1_byte() {
        // Check lower bound, upper bound.
        for v in [0x00, 0x01, 0x02, 0xFA, 0xFB, 0xFC] {
            let raw = [v];
            let mut slice = raw.as_slice();
            let got = decode_unchecked(&mut slice);
            assert_eq!(got, u64::from(v));
            assert!(slice.is_empty());
        }
    }

    macro_rules! check_decode {
        ($($test_name:ident, $size:expr, $want:expr, $encoded:expr);* $(;)?) => {
            $(
                #[test]
                fn $test_name() {
                    let mut slice = $encoded.as_slice();
                    let got = decode_unchecked(&mut slice);
                    assert_eq!(got, $want);
                    assert_eq!(slice.len(), $encoded.len() - $size);
                }
            )*
        }
    }

    check_decode! {
        // 3 byte encoding.
        decode_from_3_byte_slice_lower_bound, 3, 0xFD, [0xFD, 0xFD, 0x00];
        decode_from_3_byte_slice_three_over_lower_bound, 3, 0x0100, [0xFD, 0x00, 0x01];
        decode_from_3_byte_slice_endianness, 3, 0xABCD, [0xFD, 0xCD, 0xAB];
        decode_from_3_byte_slice_upper_bound, 3, 0xFFFF, [0xFD, 0xFF, 0xFF];

        // 5 byte encoding.
        decode_from_5_byte_slice_lower_bound, 5, 0x0001_0000, [0xFE, 0x00, 0x00, 0x01, 0x00];
        decode_from_5_byte_slice_endianness, 5, 0x0123_4567, [0xFE, 0x67, 0x45, 0x23, 0x01];
        decode_from_5_byte_slice_upper_bound, 5, 0xFFFF_FFFF, [0xFE, 0xFF, 0xFF, 0xFF, 0xFF];
        // 9 byte encoding.
        decode_from_9_byte_slice_lower_bound, 9, 0x0000_0001_0000_0000, [0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        decode_from_9_byte_slice_endianness, 9, 0x0123_4567_89AB_CDEF, [0xFF, 0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01];
        decode_from_9_byte_slice_upper_bound, 9, u64::MAX, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

        // Check slices that are bigger than the actual encoding.
        decode_1_byte_from_bigger_slice, 1, 32, [0x20, 0xAB, 0xBC];
        decode_3_byte_from_bigger_slice, 3, 0xFFFF, [0xFD, 0xFF, 0xFF, 0xAB, 0xBC];
        decode_5_byte_from_bigger_slice, 5, 0xFFFF_FFFF, [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xAB, 0xBC];
        decode_9_byte_from_bigger_slice, 9, u64::MAX, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xAB, 0xBC];
    }

    #[test]
    #[should_panic(expected = "tried to decode an empty slice")]
    fn decode_from_empty_slice_panics() {
        let mut slice = [].as_slice();
        let _ = decode_unchecked(&mut slice);
    }

    #[test]
    #[should_panic(expected = "slice too short, expected at least 5 bytes")]
    // Non-minimal is referred to as non-canonical in Core (`bitcoin/src/serialize.h`).
    fn decode_non_minimal_panics() {
        let mut slice = [0xFE, 0xCD, 0xAB].as_slice();
        let _ = decode_unchecked(&mut slice);
    }

    #[test]
    fn dos_protection() {
        let element_len = MAX_WITNESS_SIZE
            - crate::compact_size_encode(MAX_WITNESS_STACK_ITEMS).as_slice().len()
            - crate::compact_size_encode(MAX_WITNESS_ITEM_SIZE).as_slice().len();
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&[0xFE, 0x00, 0x09, 0x3D, 0x00]); // 4_000_000 (witness count)
        encoded.extend_from_slice(crate::compact_size_encode(element_len).as_slice());

        let mut slice = encoded.as_slice();
        let mut dec = WitnessDecoder::new();

        assert!(dec.push_bytes(&mut slice).unwrap().needs_more());

        // Only the 1st element length prefix has been written to the content area.
        // No massive allocation occurred.
        assert_eq!(dec.content.len(), 5);
        assert!(dec.content.capacity() < 100_000);
    }

    #[test]
    fn element_length_limit_applies_to_every_element() {
        // 4_000_001, which exceeds `MAX_WITNESS_ITEM_SIZE` but is below the default 32MB compact
        // size limit. It is therefore only rejected if each element gets a correctly limited
        // decoder, rather than the first one alone.
        const OVERSIZED: [u8; 5] = [0xFE, 0x01, 0x09, 0x3D, 0x00];

        // As the first element.
        let mut encoded = vec![0x01];
        encoded.extend_from_slice(&OVERSIZED);
        let mut dec = WitnessDecoder::new();
        assert!(dec.push_bytes(&mut encoded.as_slice()).is_err());

        // And as a later element, which used to be accepted because the length decoder was
        // replaced with an unlimited-by-comparison default one after the first element.
        let mut encoded = vec![0x02, 0x00];
        encoded.extend_from_slice(&OVERSIZED);
        let mut dec = WitnessDecoder::new();
        assert!(dec.push_bytes(&mut encoded.as_slice()).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn decode_rejects_witness_over_limit_due_to_aggregate_data() {
        let element_len = MAX_WITNESS_ITEM_SIZE / 2 + 1;

        let mut first = Vec::new();
        first.extend_from_slice(crate::compact_size_encode(2usize).as_slice());
        first.extend_from_slice(crate::compact_size_encode(element_len).as_slice());
        first.resize(first.len() + element_len, 0);

        let mut decoder = WitnessDecoder::new();
        let mut first_slice = first.as_slice();
        assert!(decoder.push_bytes(&mut first_slice).unwrap().needs_more());
        assert!(first_slice.is_empty());

        let mut second = Vec::new();
        second.extend_from_slice(crate::compact_size_encode(element_len).as_slice());
        second.resize(second.len() + element_len, 0);

        let mut second_slice = second.as_slice();
        assert!(
            decoder.push_bytes(&mut second_slice).is_err(),
            "a witness whose aggregate data exceeds MAX_WITNESS_SIZE must be rejected"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn decode_rejects_witness_over_limit_due_to_prefix_overhead() {
        let count = MAX_WITNESS_SIZE;
        let mut encoded = Vec::new();
        encoded.extend_from_slice(crate::compact_size_encode(count).as_slice());
        encoded.resize(encoded.len() + count, 0);

        let mut slice = encoded.as_slice();
        let mut decoder = WitnessDecoder::new();
        assert!(
            decoder.push_bytes(&mut slice).is_err(),
            "empty elements whose length prefixes and count prefix exceed MAX_WITNESS_SIZE must be rejected"
        );
    }
}
