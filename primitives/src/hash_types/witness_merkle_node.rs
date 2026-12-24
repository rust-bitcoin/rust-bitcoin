// SPDX-License-Identifier: CC0-1.0

//! The [`WitnessMerkleNode`] type.

use core::convert::Infallible;
use core::fmt;
#[cfg(feature = "hex")]
use core::str;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use hashes::sha256d;
use internals::write_err;

use crate::merkle_tree::MerkleNode;
use crate::Wtxid;

/// A hash corresponding to the Merkle tree root for witness data.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WitnessMerkleNode(sha256d::Hash);

super::impl_debug!(WitnessMerkleNode);

// The new hash wrapper type.
type HashType = WitnessMerkleNode;
// The inner hash type from `hashes`.
type Inner = sha256d::Hash;

include!("./generic.rs");

impl WitnessMerkleNode {
    /// Converts a [`Wtxid`] hash to a leaf node of the tree.
    #[inline]
    pub fn from_leaf(leaf: Wtxid) -> Self { MerkleNode::from_leaf(leaf) }

    /// Combines two nodes to get a single node. The final node of a tree is called the "root".
    #[inline]
    #[must_use]
    pub fn combine(&self, other: &Self) -> Self { MerkleNode::combine(self, other) }

    /// Computes the Merkle root from an iterator of leaves.
    ///
    /// # Returns
    ///
    /// [`None`] if the iterator was empty, or if the transaction list contains
    /// consecutive duplicates which would trigger CVE-2012-2459. Blocks with duplicate
    /// transactions will always be invalid, so there is no harm in us refusing to
    /// compute their Merkle roots.
    ///
    /// Also returns [`None`] if the `alloc` feature is disabled and `iter` has more than
    /// 32,767 transactions.
    ///
    /// Unless you are certain your transaction list is nonempty and has no duplicates,
    /// you should not unwrap the [`Option`] returned by this method!
    pub fn calculate_root<I: IntoIterator<Item = Wtxid>>(iter: I) -> Option<Self> {
        MerkleNode::calculate_root(iter.into_iter())
    }
}

impl encoding::Encode for WitnessMerkleNode {
    type Encoder<'e> = WitnessMerkleNodeEncoder<'e>;
    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> {
        WitnessMerkleNodeEncoder::new(encoding::ArrayRefEncoder::without_length_prefix(
            self.as_byte_array(),
        ))
    }
}

impl encoding::Decode for WitnessMerkleNode {
    type Decoder = WitnessMerkleNodeDecoder;
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`WitnessMerkleNode`] type.
    #[derive(Debug, Clone)]
    pub struct WitnessMerkleNodeEncoder<'e>(encoding::ArrayRefEncoder<'e, 32>);
}

crate::decoder_newtype! {
    /// The decoder for the [`WitnessMerkleNode`] type.
    #[derive(Debug, Clone)]
    pub struct WitnessMerkleNodeDecoder(encoding::ArrayDecoder<32>);

    /// Constructs a new [`WitnessMerkleNode`] decoder.
    pub const fn new() -> Self { Self(encoding::ArrayDecoder::new()) }

    fn end(result: Result<[u8; 32], encoding::UnexpectedEofError>) -> Result<WitnessMerkleNode, WitnessMerkleNodeDecoderError> {
        let bytes = result.map_err(WitnessMerkleNodeDecoderError)?;
        Ok(WitnessMerkleNode::from_byte_array(bytes))
    }
}

/// An error consensus decoding a [`WitnessMerkleNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessMerkleNodeDecoderError(encoding::UnexpectedEofError);

impl From<Infallible> for WitnessMerkleNodeDecoderError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for WitnessMerkleNodeDecoderError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write_err!(f, "witness merkle node decoder error"; self.0)
    }
}

internals::impl_std_error! {
    impl error::Error for WitnessMerkleNodeDecoderError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> { Some(&self.0) }
    }
}

#[cfg(test)]
mod tests {
    use encoding::Decoder as _;

    use super::*;

    #[test]
    fn combine_delegates_to_merkle_node_trait() {
        let a = WitnessMerkleNode::from_leaf(Wtxid::from_byte_array([1; 32]));
        let b = WitnessMerkleNode::from_leaf(Wtxid::from_byte_array([2; 32]));

        assert_eq!(a.combine(&b), MerkleNode::combine(&a, &b));
    }

    #[test]
    fn decoder_full_read_limit() {
        assert_eq!(WitnessMerkleNodeDecoder::new().read_limit(), 32);
        // These two are the same decoder but we want 100% coverage.
        assert_eq!(WitnessMerkleNodeDecoder::default().read_limit(), 32);
        assert_eq!(<WitnessMerkleNode as encoding::Decode>::decoder().read_limit(), 32);
    }

    #[test]
    fn decoder_successfully_decodes() {
        let expected = WitnessMerkleNode::from_byte_array([0x55; 32]);
        let mut decoder = WitnessMerkleNodeDecoder::new();
        let mut bytes = &[0x55u8; 32][..];

        let _done = decoder.push_bytes(&mut bytes).unwrap();

        assert_eq!(decoder.end().unwrap(), expected);
    }

    #[test]
    #[cfg(feature = "std")]
    fn decoder_error_display() {
        use std::error::Error as _;
        use std::string::ToString as _;

        let mut decoder = WitnessMerkleNodeDecoder::new();
        let mut bytes = &[0u8; 31][..];

        assert!(decoder.push_bytes(&mut bytes).unwrap().needs_more());

        let err = decoder.end().unwrap_err();
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_some());
    }
}
