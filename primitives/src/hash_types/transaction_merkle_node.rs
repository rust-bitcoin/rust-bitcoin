// SPDX-License-Identifier: CC0-1.0

//! The [`TxMerkleNode`] type.

use core::convert::Infallible;
use core::fmt;
#[cfg(feature = "hex")]
use core::str;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use hashes::sha256d;
use internals::write_err;

use crate::merkle_tree::MerkleNode;
use crate::Txid;

/// A hash of the Merkle tree branch or root for transactions.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxMerkleNode(sha256d::Hash);

super::impl_debug!(TxMerkleNode);

// The new hash wrapper type.
type HashType = TxMerkleNode;
// The inner hash type from `hashes`.
type Inner = sha256d::Hash;

include!("./generic.rs");

impl TxMerkleNode {
    /// Converts a [`Txid`] hash to a leaf node of the tree.
    #[inline]
    pub fn from_leaf(leaf: Txid) -> Self { MerkleNode::from_leaf(leaf) }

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
    pub fn calculate_root<I: IntoIterator<Item = Txid>>(iter: I) -> Option<Self> {
        MerkleNode::calculate_root(iter.into_iter())
    }
}

impl encoding::Encode for TxMerkleNode {
    type Encoder<'e> = TxMerkleNodeEncoder<'e>;
    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> {
        TxMerkleNodeEncoder::new(encoding::ArrayRefEncoder::without_length_prefix(
            self.as_byte_array(),
        ))
    }
}

impl encoding::Decode for TxMerkleNode {
    type Decoder = TxMerkleNodeDecoder;
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`TxMerkleNode`] type.
    #[derive(Debug, Clone)]
    pub struct TxMerkleNodeEncoder<'e>(encoding::ArrayRefEncoder<'e, 32>);
}

crate::decoder_newtype! {
    /// The decoder for the [`TxMerkleNode`] type.
    #[derive(Debug, Clone)]
    pub struct TxMerkleNodeDecoder(encoding::ArrayDecoder<32>);

    /// Constructs a new [`TxMerkleNode`] decoder.
    pub const fn new() -> Self { Self(encoding::ArrayDecoder::new()) }

    fn end(result: Result<[u8; 32], encoding::UnexpectedEofError>) -> Result<TxMerkleNode, TxMerkleNodeDecoderError> {
        let bytes = result.map_err(TxMerkleNodeDecoderError)?;
        Ok(TxMerkleNode::from_byte_array(bytes))
    }
}

/// An error consensus decoding a [`TxMerkleNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxMerkleNodeDecoderError(encoding::UnexpectedEofError);

impl From<Infallible> for TxMerkleNodeDecoderError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for TxMerkleNodeDecoderError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write_err!(f, "tx merkle node decoder error"; self.0)
    }
}

internals::impl_std_error! {
    impl error::Error for TxMerkleNodeDecoderError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> { Some(&self.0) }
    }
}

#[cfg(test)]
mod tests {
    use encoding::Decoder as _;

    use super::*;

    #[test]
    fn decoder_full_read_limit() {
        assert_eq!(TxMerkleNodeDecoder::default().read_limit(), 32);
        assert_eq!(<TxMerkleNode as encoding::Decode>::decoder().read_limit(), 32);
    }

    #[test]
    #[cfg(feature = "std")]
    fn decoder_error_display() {
        use std::error::Error as _;
        use std::string::ToString as _;

        const NODE_LEN: usize = 32;

        let mut decoder = TxMerkleNodeDecoder::new();
        let mut bytes = &[0u8; NODE_LEN - 1][..];
        assert!(decoder.push_bytes(&mut bytes).unwrap().needs_more());

        let err = decoder.end().unwrap_err();
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_some());
    }
}
