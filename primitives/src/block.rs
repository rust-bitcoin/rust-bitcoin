// SPDX-License-Identifier: CC0-1.0

//! Bitcoin blocks.
//!
//! A block is a bundle of transactions with a proof-of-work attached, which commits to an earlier
//! block to form the blockchain. This module describes structures and functions needed to describe
//! these blocks and the blockchain.
//!
//! # Examples
//!
//! ```rust
//! # #[cfg(feature = "alloc")]
//! # fn example() -> Result<(), bitcoin_primitives::block::InvalidBlockError> {
//! use bitcoin_primitives::block::{self, Block, Header, InvalidBlockError, Version};
//! use bitcoin_primitives::{
//!     absolute, transaction, Amount, BlockHash, BlockTime, CompactTarget, OutPoint,
//!     ScriptPubKeyBuf, ScriptSigBuf, Sequence, Transaction, TxIn, TxOut, Witness,
//! };
//!
//! let coinbase = Transaction {
//!     version: transaction::Version::ONE,
//!     lock_time: absolute::LockTime::ZERO,
//!     inputs: vec![TxIn {
//!         previous_output: OutPoint::COINBASE_PREVOUT,
//!         script_sig: ScriptSigBuf::from_bytes(vec![0x51, 0x52]),
//!         sequence: Sequence::MAX,
//!         witness: Witness::new(),
//!     }],
//!     outputs: vec![TxOut {
//!         amount: Amount::from_sat_u32(50_000),
//!         script_pubkey: ScriptPubKeyBuf::new(),
//!     }],
//! };
//! assert!(coinbase.is_coinbase());
//!
//! let transactions = vec![coinbase];
//! let merkle_root = block::compute_merkle_root(&transactions).expect("tx list is valid");
//!
//! let header = Header {
//!     version: Version::TWO,
//!     prev_blockhash: BlockHash::GENESIS_PREVIOUS_BLOCK_HASH,
//!     merkle_root,
//!     time: BlockTime::from_u32(1_231_006_505),
//!     bits: CompactTarget::from_consensus(0x1d00_ffff),
//!     nonce: 2_083_236_893,
//! };
//! assert_eq!(Header::SIZE, 80);
//!
//! // Decoding gives a `Block<Unchecked>`. `validate` must be called to get a `Block<Checked>`.
//! let block = Block::new_unchecked(header, transactions);
//! assert!(block.check_merkle_root());
//!
//! let block_hash = block.block_hash();
//! let block = block.validate()?;
//!
//! // The content accessors exist only on the checked type.
//! assert_eq!(block.transactions().len(), 1);
//! assert_eq!(block.block_hash(), block_hash);
//! assert_eq!(block.header().merkle_root, merkle_root);
//! # Ok(())
//! # }
//! # #[cfg(feature = "alloc")]
//! # example().unwrap();
//! ```

#[cfg(feature = "alloc")]
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;
#[cfg(feature = "alloc")]
use core::marker::PhantomData;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use encoding::{ArrayDecoder, Decoder6};
#[cfg(feature = "alloc")]
use encoding::{Decoder2, Encoder2, PrefixedSliceEncoder, VecDecoder};
use hashes::sha256d;
#[cfg(feature = "alloc")]
use hashes::HashEngine as _;
#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[cfg(feature = "hex")]
use crate::hex_codec::HexPrimitive;
#[cfg(feature = "alloc")]
use crate::merkle_tree::WitnessMerkleNode;
use crate::merkle_tree::{TxMerkleNode, TxMerkleNodeDecoder};
use crate::pow::CompactTargetDecoder;
#[cfg(feature = "alloc")]
use crate::prelude::Vec;
use crate::time::BlockTimeDecoder;
use crate::{BlockTime, CompactTarget};
#[cfg(feature = "alloc")]
use crate::{Transaction, Wtxid};

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(inline)]
pub use units::block::{BlockHeight, BlockHeightDecoder, BlockHeightEncoder, BlockHeightInterval, BlockMtp, BlockMtpInterval};

#[rustfmt::skip]                // Keep public re-exports separate.
#[cfg(feature = "alloc")]
#[doc(no_inline)]
pub use self::error::{BlockDecoderError, InvalidBlockError};
#[doc(no_inline)]
pub use self::error::{
    BlockCountOverflowError, BlockHashDecoderError, BlockHeightDecoderError, HeaderDecoderError,
    VersionDecoderError,
};
#[doc(inline)]
pub use crate::hash_types::{BlockHash, BlockHashDecoder, BlockHashEncoder, WitnessCommitment};

// Consists of OP_RETURN, OP_PUSHBYTES_36, and four "witness header" bytes.
#[cfg(feature = "alloc")]
const WITNESS_COMMITMENT_MAGIC: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

/// Marker for whether or not a block has passed the checks in [`validate`].
///
/// See [`validate`] for what is checked.
///
/// [`validate`]: Block<Unchecked>::validate
#[cfg(feature = "alloc")]
pub trait Validation: sealed::Validation + Sync + Send + Sized + Unpin {
    /// Indicates whether this [`Validation`] is [`Checked`] or not.
    const IS_CHECKED: bool;
}

/// Bitcoin block.
///
/// A collection of transactions with an attached proof of work.
///
/// See [Bitcoin Wiki: Block][wiki-block] for more information.
///
/// [wiki-block]: https://en.bitcoin.it/wiki/Block
///
/// # Bitcoin Core References
///
/// * [CBlock definition](https://github.com/bitcoin/bitcoin/blob/345457b542b6a980ccfbc868af0970a6f91d1b82/src/primitives/block.h#L62)
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct Block<V = Unchecked>
where
    V: Validation,
{
    /// The block header.
    header: Header,
    /// List of transactions contained in the block.
    transactions: Vec<Transaction>,
    /// Cached witness root if it's been computed.
    witness_root: Option<WitnessMerkleNode>,
    /// Validation marker.
    _marker: PhantomData<V>,
}

#[cfg(feature = "alloc")]
impl Block<Unchecked> {
    /// Constructs a new [`Block`] without doing any validation.
    #[inline]
    pub fn new_unchecked(header: Header, transactions: Vec<Transaction>) -> Self {
        Self { header, transactions, witness_root: None, _marker: PhantomData::<Unchecked> }
    }

    /// Skips the block checks performed by [`validate`].
    ///
    /// You should only use this function if you trust the block i.e., it comes from a trusted node.
    /// Otherwise use [`validate`].
    ///
    /// `witness_root` is returned by [`cached_witness_root`], pass `None` if it has not been
    /// computed.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use bitcoin_primitives::block::{Block, Header, Version};
    /// # use bitcoin_primitives::merkle_tree::TxMerkleNode;
    /// # use bitcoin_primitives::{
    /// #     absolute, transaction, Amount, BlockHash, BlockTime, CompactTarget, OutPoint,
    /// #     ScriptPubKeyBuf, ScriptSigBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    /// # };
    /// # let coinbase = Transaction {
    /// #     version: transaction::Version::ONE,
    /// #     lock_time: absolute::LockTime::ZERO,
    /// #     inputs: vec![TxIn {
    /// #         previous_output: OutPoint::COINBASE_PREVOUT,
    /// #         script_sig: ScriptSigBuf::from_bytes(vec![0x51, 0x52]),
    /// #         sequence: Sequence::MAX,
    /// #         witness: Witness::new(),
    /// #     }],
    /// #     outputs: vec![TxOut { amount: Amount::ZERO, script_pubkey: ScriptPubKeyBuf::new() }],
    /// # };
    /// # let header = Header {
    /// #     version: Version::TWO,
    /// #     prev_blockhash: BlockHash::GENESIS_PREVIOUS_BLOCK_HASH,
    /// #     merkle_root: TxMerkleNode::from_byte_array([0xff; 32]),
    /// #     time: BlockTime::from_u32(1_231_006_505),
    /// #     bits: CompactTarget::from_consensus(0x1d00_ffff),
    /// #     nonce: 0,
    /// # };
    /// // This header's Merkle root does not match the transaction list.
    /// let block = Block::new_unchecked(header, vec![coinbase]);
    /// assert!(!block.check_merkle_root());
    ///
    /// // `validate` would have rejected this block.
    /// assert_eq!(block.assume_checked(None).cached_witness_root(), None);
    /// ```
    ///
    /// [`validate`]: Self::validate
    /// [`cached_witness_root`]: Block<Checked>::cached_witness_root
    #[must_use]
    #[inline]
    pub fn assume_checked(self, witness_root: Option<WitnessMerkleNode>) -> Block<Checked> {
        Block {
            header: self.header,
            transactions: self.transactions,
            witness_root,
            _marker: PhantomData::<Checked>,
        }
    }

    /// Decomposes block into its constituent parts.
    #[inline]
    pub fn into_parts(self) -> (Header, Vec<Transaction>) { (self.header, self.transactions) }

    /// Returns the constituent parts of the block by reference.
    #[inline]
    pub fn as_parts(&self) -> (&Header, &[Transaction]) { (&self.header, &self.transactions) }

    /// Checks a block's coinbase, Merkle root, and witness commitment.
    ///
    /// This checks that:
    ///
    /// * The first transaction is a coinbase transaction.
    /// * The Merkle root of the header matches the Merkle root of the transaction list.
    /// * If the coinbase has a witness commitment, it matches the transaction list and its
    ///   witness has exactly one 32-byte reserved value. A commitment is required if any
    ///   transaction has witness data.
    ///
    /// This does not check proof of work or fully validate the transactions. The witness root
    /// computed when a commitment is present is cached and can be retrieved with
    /// [`cached_witness_root`]. If you trust the block you can skip these checks with
    /// [`assume_checked`].
    ///
    /// # Errors
    ///
    /// Returns an error if:
    ///
    /// * The block has no transactions.
    /// * The first transaction is not a coinbase transaction.
    /// * Any transaction has no inputs or no outputs.
    /// * The Merkle root of the header does not match the Merkle root of the transaction list.
    /// * A witness commitment is invalid or missing when witness data is present.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use bitcoin_primitives::block::{self, Block, Header, InvalidBlockError, Version};
    /// # use bitcoin_primitives::merkle_tree::TxMerkleNode;
    /// # use bitcoin_primitives::{
    /// #     absolute, transaction, Amount, BlockHash, BlockTime, CompactTarget, OutPoint,
    /// #     ScriptPubKeyBuf, ScriptSigBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    /// # };
    /// # let coinbase = Transaction {
    /// #     version: transaction::Version::ONE,
    /// #     lock_time: absolute::LockTime::ZERO,
    /// #     inputs: vec![TxIn {
    /// #         previous_output: OutPoint::COINBASE_PREVOUT,
    /// #         script_sig: ScriptSigBuf::from_bytes(vec![0x51, 0x52]),
    /// #         sequence: Sequence::MAX,
    /// #         witness: Witness::new(),
    /// #     }],
    /// #     outputs: vec![TxOut { amount: Amount::ZERO, script_pubkey: ScriptPubKeyBuf::new() }],
    /// # };
    /// # fn header_with(merkle_root: TxMerkleNode) -> Header {
    /// #     Header {
    /// #         version: Version::TWO,
    /// #         prev_blockhash: BlockHash::GENESIS_PREVIOUS_BLOCK_HASH,
    /// #         merkle_root,
    /// #         time: BlockTime::from_u32(1_231_006_505),
    /// #         bits: CompactTarget::from_consensus(0x1d00_ffff),
    /// #         nonce: 0,
    /// #     }
    /// # }
    /// let transactions = vec![coinbase];
    /// let root = block::compute_merkle_root(&transactions).expect("tx list is valid");
    ///
    /// let block = Block::new_unchecked(header_with(root), transactions.clone());
    /// assert_eq!(block.validate()?.transactions().len(), 1);
    ///
    /// // A header committing to a different transaction list is rejected.
    /// let wrong_root = header_with(TxMerkleNode::from_byte_array([0xff; 32]));
    /// let block = Block::new_unchecked(wrong_root, transactions);
    /// assert_eq!(block.validate().unwrap_err(), InvalidBlockError::InvalidMerkleRoot);
    /// # Ok::<_, InvalidBlockError>(())
    /// ```
    ///
    /// [`assume_checked`]: Self::assume_checked
    /// [`cached_witness_root`]: Block<Checked>::cached_witness_root
    pub fn validate(self) -> Result<Block<Checked>, InvalidBlockError> {
        if self.transactions.is_empty() {
            return Err(InvalidBlockError::NoTransactions);
        }

        if !self.transactions[0].is_coinbase() {
            return Err(InvalidBlockError::InvalidCoinbase);
        }

        for tx in &self.transactions {
            if tx.inputs.is_empty() {
                return Err(InvalidBlockError::NoInputs);
            }
            if tx.outputs.is_empty() {
                return Err(InvalidBlockError::NoOutputs);
            }
        }

        if !self.check_merkle_root() {
            return Err(InvalidBlockError::InvalidMerkleRoot);
        }

        match self.check_witness_commitment() {
            (false, _) => Err(InvalidBlockError::InvalidWitnessCommitment),
            (true, witness_root) => {
                let block = Self::new_unchecked(self.header, self.transactions);
                Ok(block.assume_checked(witness_root))
            }
        }
    }

    /// Checks if Merkle root of header matches Merkle root of the transaction list.
    #[must_use]
    #[inline]
    pub fn check_merkle_root(&self) -> bool {
        compute_merkle_root(&self.transactions) == Some(self.header.merkle_root)
    }

    /// Computes the witness root and witness commitment for the block's transactions.
    ///
    /// The `witness_reserved_value` is the single item in the coinbase input witness.
    ///
    /// Returns [`None`] if the witness root cannot be computed, see [`compute_witness_root`].
    pub fn compute_witness_commitment(
        &self,
        witness_reserved_value: &[u8],
    ) -> Option<(WitnessMerkleNode, WitnessCommitment)> {
        compute_witness_root(&self.transactions).map(|witness_root| {
            let mut encoder = sha256d::Hash::engine();
            hashes::encode_to_engine(&witness_root, &mut encoder);
            encoder.input(witness_reserved_value);
            let witness_commitment = WitnessCommitment::from_byte_array(
                sha256d::Hash::from_engine(encoder).to_byte_array(),
            );
            (witness_root, witness_commitment)
        })
    }

    /// Checks if witness commitment in coinbase matches the transaction list.
    ///
    /// # Returns
    ///
    /// Whether the witness commitment is valid, and the witness Merkle root if it was computed.
    /// The commitment is valid if it matches the transaction list, or if it is absent and no
    /// transaction has witness data. The root can then be passed into [`assume_checked`] to save
    /// re-calculating it.
    ///
    /// [`assume_checked`]: Block<Unchecked>::assume_checked
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use bitcoin_primitives::block::{self, Block, Header, Version};
    /// # use bitcoin_primitives::{
    /// #     absolute, transaction, Amount, BlockHash, BlockTime, CompactTarget, OutPoint,
    /// #     ScriptPubKeyBuf, ScriptSigBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    /// # };
    /// # let coinbase = Transaction {
    /// #     version: transaction::Version::ONE,
    /// #     lock_time: absolute::LockTime::ZERO,
    /// #     inputs: vec![TxIn {
    /// #         previous_output: OutPoint::COINBASE_PREVOUT,
    /// #         script_sig: ScriptSigBuf::from_bytes(vec![0x51, 0x52]),
    /// #         sequence: Sequence::MAX,
    /// #         witness: Witness::new(),
    /// #     }],
    /// #     outputs: vec![TxOut { amount: Amount::ZERO, script_pubkey: ScriptPubKeyBuf::new() }],
    /// # };
    /// # let merkle_root = block::compute_merkle_root(&[coinbase.clone()]).expect("tx list is valid");
    /// # let header = Header {
    /// #     version: Version::TWO,
    /// #     prev_blockhash: BlockHash::GENESIS_PREVIOUS_BLOCK_HASH,
    /// #     merkle_root,
    /// #     time: BlockTime::from_u32(1_231_006_505),
    /// #     bits: CompactTarget::from_consensus(0x1d00_ffff),
    /// #     nonce: 0,
    /// # };
    /// // This block's only transaction has an empty witness.
    /// let block = Block::new_unchecked(header, vec![coinbase]);
    ///
    /// let (is_valid, witness_root) = block.check_witness_commitment();
    /// assert!(is_valid);
    /// assert_eq!(witness_root, None);
    ///
    /// assert_eq!(block.assume_checked(witness_root).cached_witness_root(), None);
    /// ```
    #[must_use]
    pub fn check_witness_commitment(&self) -> (bool, Option<WitnessMerkleNode>) {
        if self.transactions.is_empty() {
            return (false, None);
        }

        if self.transactions[0].is_coinbase() {
            let coinbase = &self.transactions[0];
            if let Some(commitment) = witness_commitment_from_coinbase(coinbase) {
                // The commitment-bearing coinbase witness must be exactly one 32-byte item.
                // Check the count first so an invalid multi-item witness is rejected in O(1)
                // without collecting the items or being truncated by the witness iterator.
                let witness = &coinbase.inputs[0].witness;
                if witness.len() == 1 {
                    if let Some(reserved) = witness.get(0) {
                        if reserved.len() == 32 {
                            if let Some((witness_root, witness_commitment)) =
                                self.compute_witness_commitment(reserved)
                            {
                                if commitment == witness_commitment {
                                    return (true, Some(witness_root));
                                }
                            }
                        }
                    }
                }

                return (false, None);
            }
        }

        // Witness commitment is optional if there are no transactions using SegWit in the block.
        if self.transactions.iter().all(|t| t.inputs.iter().all(|i| i.witness.is_empty())) {
            return (true, None);
        }

        (false, None)
    }
}

#[cfg(feature = "alloc")]
impl Block<Checked> {
    /// Gets a reference to the block header.
    #[inline]
    pub fn header(&self) -> &Header { &self.header }

    /// Gets a reference to the block's list of transactions.
    #[inline]
    pub fn transactions(&self) -> &[Transaction] { &self.transactions }

    /// Returns the cached witness root if one is present.
    ///
    /// It is assumed that a block will have the witness root calculated and cached as part of the
    /// validation process.
    #[inline]
    pub fn cached_witness_root(&self) -> Option<WitnessMerkleNode> { self.witness_root }
}

#[cfg(feature = "alloc")]
impl<V: Validation> Block<V> {
    /// Returns the block hash.
    ///
    /// This is the hash of the block header only. The header commits to the transactions through
    /// its Merkle root, but an unchecked block's transactions have not been checked against it. A
    /// modified transaction list with the original header has the same block hash, so call
    /// [`validate`] before relying on the hash to identify the transactions.
    ///
    /// [`validate`]: Block<Unchecked>::validate
    #[inline]
    pub fn block_hash(&self) -> BlockHash { self.header.block_hash() }
}

#[cfg(feature = "alloc")]
impl<V: Validation> PartialEq for Block<V> {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header && self.transactions == other.transactions
    }
}

#[cfg(feature = "alloc")]
impl<V: Validation> Eq for Block<V> {}

#[cfg(feature = "alloc")]
impl From<Block> for BlockHash {
    #[inline]
    fn from(block: Block) -> Self { block.block_hash() }
}

#[cfg(feature = "alloc")]
impl From<&Block> for BlockHash {
    #[inline]
    fn from(block: &Block) -> Self { block.block_hash() }
}

/// Marker that the block passed the checks in [`validate`] or was marked checked with
/// [`assume_checked`]. This does not imply full consensus validation.
///
/// # Examples
///
/// ```rust
/// use bitcoin_primitives::block::{Block, Checked};
///
/// fn count_transactions(block: &Block<Checked>) -> usize { block.transactions().len() }
/// ```
///
/// The same function does not compile against an unchecked block:
///
/// ```compile_fail
/// use bitcoin_primitives::block::{Block, Unchecked};
///
/// fn count_transactions(block: &Block<Unchecked>) -> usize { block.transactions().len() }
/// ```
///
/// [`validate`]: Block<Unchecked>::validate
/// [`assume_checked`]: Block<Unchecked>::assume_checked
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg(feature = "alloc")]
pub enum Checked {}

#[cfg(feature = "alloc")]
impl Validation for Checked {
    const IS_CHECKED: bool = true;
}

/// Marker that the block has not passed the checks in [`validate`].
///
/// [`validate`]: Block<Unchecked>::validate
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg(feature = "alloc")]
pub enum Unchecked {}

#[cfg(feature = "alloc")]
impl Validation for Unchecked {
    const IS_CHECKED: bool = false;
}

#[cfg(feature = "alloc")]
mod sealed {
    /// Seals the block validation marker traits.
    pub trait Validation {}
    impl Validation for super::Checked {}
    impl Validation for super::Unchecked {}
}

#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
impl core::str::FromStr for Block<Unchecked>
where
    Self: encoding::Decode,
{
    type Err = encoding::FromHexError<BlockDecoderError>;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> { encoding::decode_from_hex(s) }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
impl<V: Validation> fmt::Display for Block<V>
where
    Self: encoding::Encode,
{
    #[allow(clippy::use_self)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&HexPrimitive(self), f)
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
impl<V: Validation> fmt::LowerHex for Block<V> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(&HexPrimitive(self), f)
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
impl<V: Validation> fmt::UpperHex for Block<V> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::UpperHex::fmt(&HexPrimitive(self), f)
    }
}

#[cfg(feature = "alloc")]
impl<V> encoding::Encode for Block<V>
where
    V: Validation,
{
    type Encoder<'e>
        = BlockEncoder<'e>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> {
        BlockEncoder::new(Encoder2::new(
            self.header.encoder(),
            PrefixedSliceEncoder::new(&self.transactions),
        ))
    }
}

#[cfg(feature = "alloc")]
impl encoding::Decode for Block<Unchecked> {
    type Decoder = BlockDecoder;
}

#[cfg(feature = "alloc")]
encoding::encoder_newtype_exact! {
    /// The encoder for the [`Block`] type.
    #[derive(Debug, Clone)]
    pub struct BlockEncoder<'e>(
        Encoder2<HeaderEncoder<'e>, PrefixedSliceEncoder<'e, Transaction>>
    );
}

#[cfg(feature = "alloc")]
type BlockInnerDecoder = Decoder2<HeaderDecoder, VecDecoder<Transaction>>;

#[cfg(feature = "alloc")]
crate::decoder_newtype! {
    /// The decoder for the [`Block`] type.
    ///
    /// This decoder can only produce a [`Block<Unchecked>`].
    ///
    /// Decoding fails if the block weight exceeds the maximum block weight of 4,000,000 weight
    /// units, or if any of its transactions fail to decode (see [`TransactionDecoder`]).
    ///
    /// [`TransactionDecoder`]: crate::transaction::TransactionDecoder
    #[derive(Debug, Clone)]
    pub struct BlockDecoder(BlockInnerDecoder);

    /// Constructs a new [`Block`] decoder.
    pub const fn new() -> Self { Self(Decoder2::new(HeaderDecoder::new(), VecDecoder::new())) }

    fn map_push_bytes_err(err: <BlockInnerDecoder as encoding::Decoder>::Error) -> BlockDecoderError {
        BlockDecoderError(error::BlockDecoderErrorInner::Decode(err))
    }

    fn end(result: Result<(Header, Vec<Transaction>), <BlockInnerDecoder as encoding::Decoder>::Error>) -> Result<Block, BlockDecoderError> {
        let (header, transactions) =
            result.map_err(error::BlockDecoderErrorInner::Decode).map_err(BlockDecoderError)?;
        let weight = block_weight_wu(&transactions);
        if weight > crate::transaction::MAX_BLOCK_WEIGHT.to_wu() {
            return Err(weight)
                .map_err(error::BlockDecoderErrorInner::BlockTooHeavy)
                .map_err(BlockDecoderError);
        }
        Ok(Self::Output::new_unchecked(header, transactions))
    }
}

/// Computes the consensus weight, in weight units, of a decoded block.
#[cfg(feature = "alloc")]
fn block_weight_wu(transactions: &[Transaction]) -> u64 {
    // The 80-byte header and the transaction count prefix are non-witness data.
    let header_and_count = 80 + crate::compact_size_encode(transactions.len()).as_slice().len();
    let mut weight = (header_and_count as u64) * 4;
    for tx in transactions {
        weight = weight.saturating_add(crate::transaction::transaction_weight(tx).to_wu());
    }
    weight
}

/// Computes the Merkle root for a list of transactions.
///
/// # Returns
///
/// [`None`] if the iterator was empty, or if the transaction list contains consecutive duplicates
/// which would trigger CVE-2012-2459. Blocks with duplicate transactions will always be invalid, so
/// there is no harm in us refusing to compute their Merkle roots.
///
/// Unless you are certain your transaction list is nonempty and has no duplicates, you should not
/// unwrap the [`Option`] returned by this method!
#[cfg(feature = "alloc")]
pub fn compute_merkle_root<T>(transactions: T) -> Option<TxMerkleNode>
where
    T: IntoIterator,
    T::Item: Borrow<Transaction>,
{
    let hashes = transactions.into_iter().map(|t| t.borrow().compute_txid());
    TxMerkleNode::calculate_root(hashes)
}

/// Computes the Merkle root of transactions hashed for witness.
///
/// # Returns
///
/// [`None`] if the iterator was empty, or if the transaction list contains consecutive duplicates
/// which would trigger CVE-2012-2459. Blocks with duplicate transactions will always be invalid, so
/// there is no harm in us refusing to compute their Merkle roots.
///
/// Unless you are certain your transaction list is nonempty and has no duplicates, you should not
/// unwrap the [`Option`] returned by this method!
#[cfg(feature = "alloc")]
pub fn compute_witness_root<T>(transactions: T) -> Option<WitnessMerkleNode>
where
    T: IntoIterator,
    T::Item: Borrow<Transaction>,
{
    let hashes = transactions.into_iter().enumerate().map(|(i, t)| {
        if i == 0 {
            // Replace the first hash with zeroes.
            Wtxid::COINBASE
        } else {
            t.borrow().compute_wtxid()
        }
    });
    WitnessMerkleNode::calculate_root(hashes)
}

#[cfg(feature = "alloc")]
fn witness_commitment_from_coinbase(coinbase: &Transaction) -> Option<WitnessCommitment> {
    if !coinbase.is_coinbase() {
        return None;
    }

    // Commitment is in the last output that starts with magic bytes.
    coinbase.outputs.iter().rev().find_map(|o| {
        let payload = o.script_pubkey.as_bytes().strip_prefix(&WITNESS_COMMITMENT_MAGIC)?;
        let bytes = <[u8; 32]>::try_from(payload.get(..32)?).ok()?;
        Some(WitnessCommitment::from_byte_array(bytes))
    })
}

/// Bitcoin block header.
///
/// Contains all the block's information except the actual transactions, but including a root of a
/// [Merkle tree] committing to all transactions in the block.
///
/// [Merkle tree]: https://en.wikipedia.org/wiki/Merkle_tree
///
/// # Bitcoin Core References
///
/// * [CBlockHeader definition](https://github.com/bitcoin/bitcoin/blob/345457b542b6a980ccfbc868af0970a6f91d1b82/src/primitives/block.h#L20)
#[derive(Copy, PartialEq, Eq, Clone, Hash)]
pub struct Header {
    /// Block version, now repurposed for soft fork signalling.
    pub version: Version,
    /// Reference to the previous block in the chain.
    pub prev_blockhash: BlockHash,
    /// The root hash of the Merkle tree of transactions in the block.
    pub merkle_root: TxMerkleNode,
    /// The timestamp of the block, as claimed by the miner.
    pub time: BlockTime,
    /// The target value below which the blockhash must lie.
    pub bits: CompactTarget,
    /// The nonce, selected to obtain a low enough blockhash.
    pub nonce: u32,
}

impl Header {
    /// The number of bytes that the block header contributes to the size of a block.
    // Serialized length of fields (version, prev_blockhash, merkle_root, time, bits, nonce)
    pub const SIZE: usize = 4 + 32 + 32 + 4 + 4 + 4; // 80

    /// Returns the block hash.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin_primitives::block::{Header, Version};
    /// use bitcoin_primitives::merkle_tree::TxMerkleNode;
    /// use bitcoin_primitives::{BlockHash, BlockTime, CompactTarget};
    ///
    /// let mut header = Header {
    ///     version: Version::TWO,
    ///     prev_blockhash: BlockHash::GENESIS_PREVIOUS_BLOCK_HASH,
    ///     merkle_root: TxMerkleNode::from_byte_array([0xab; 32]),
    ///     time: BlockTime::from_u32(1_231_006_505),
    ///     bits: CompactTarget::from_consensus(0x1d00_ffff),
    ///     nonce: 0,
    /// };
    /// let block_hash = header.block_hash();
    ///
    /// header.nonce += 1;
    /// assert_ne!(header.block_hash(), block_hash);
    /// ```
    #[inline]
    pub fn block_hash(&self) -> BlockHash {
        let hash = hashes::encode_to_hash::<_, sha256d::HashEngine>(self);
        BlockHash::from_byte_array(hash.to_byte_array())
    }
}

impl Ord for Header {
    /// Orders headers lexicographically by their consensus serialization.
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let key = |h: &Self| {
            (
                h.version.to_consensus().to_le_bytes(),
                h.prev_blockhash.to_byte_array(),
                h.merkle_root.to_byte_array(),
                h.time.to_u32().to_le_bytes(),
                h.bits.to_consensus_u32().to_le_bytes(),
                h.nonce.to_le_bytes(),
            )
        };
        key(self).cmp(&key(other))
    }
}

impl PartialOrd for Header {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

#[cfg(feature = "hex")]
impl core::str::FromStr for Header {
    type Err = encoding::FromHexError<HeaderDecoderError>;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> { encoding::decode_from_hex(s) }
}

#[cfg(feature = "hex")]
impl fmt::Display for Header {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&HexPrimitive(self), f)
    }
}

#[cfg(feature = "hex")]
impl fmt::LowerHex for Header {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(&HexPrimitive(self), f)
    }
}

#[cfg(feature = "hex")]
impl fmt::UpperHex for Header {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::UpperHex::fmt(&HexPrimitive(self), f)
    }
}

impl fmt::Debug for Header {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Header")
            .field("block_hash", &self.block_hash())
            .field("version", &self.version)
            .field("prev_blockhash", &self.prev_blockhash)
            .field("merkle_root", &self.merkle_root)
            .field("time", &self.time)
            .field("bits", &self.bits)
            .field("nonce", &self.nonce)
            .finish()
    }
}

impl encoding::Encode for Header {
    type Encoder<'e> = HeaderEncoder<'e>;

    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> {
        HeaderEncoder::new(encoding::Encoder6::new(
            self.version.encoder(),
            self.prev_blockhash.encoder(),
            self.merkle_root.encoder(),
            self.time.encoder(),
            self.bits.encoder(),
            encoding::ArrayEncoder::without_length_prefix(self.nonce.to_le_bytes()),
        ))
    }
}

impl encoding::Decode for Header {
    type Decoder = HeaderDecoder;
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`Header`] type.
    #[derive(Debug, Clone)]
    pub struct HeaderEncoder<'e>(
        encoding::Encoder6<
            VersionEncoder<'e>,
            BlockHashEncoder<'e>,
            crate::merkle_tree::TxMerkleNodeEncoder<'e>,
            crate::time::BlockTimeEncoder<'e>,
            crate::pow::CompactTargetEncoder<'e>,
            encoding::ArrayEncoder<4>,
        >
    );
}

type HeaderInnerDecoder = Decoder6<
    VersionDecoder,
    BlockHashDecoder,
    TxMerkleNodeDecoder,
    BlockTimeDecoder,
    CompactTargetDecoder,
    encoding::ArrayDecoder<4>, // Nonce
>;

crate::decoder_newtype! {
    /// The decoder for the [`Header`] type.
    #[derive(Debug, Clone)]
    pub struct HeaderDecoder(HeaderInnerDecoder);

    /// Constructs a new [`Header`] decoder.
    pub const fn new() -> Self {
        Self(Decoder6::new(
            VersionDecoder::new(),
            BlockHashDecoder::new(),
            TxMerkleNodeDecoder::new(),
            BlockTimeDecoder::new(),
            CompactTargetDecoder::new(),
            ArrayDecoder::new(),
        ))
    }

    fn map_push_bytes_err(err: <HeaderInnerDecoder as encoding::Decoder>::Error) -> HeaderDecoderError {
        Self::from_inner(err)
    }

    fn end(
        result: Result<<HeaderInnerDecoder as encoding::Decoder>::Output, <HeaderInnerDecoder as encoding::Decoder>::Error>
    ) -> Result<Header, HeaderDecoderError> {
        let (version, prev_blockhash, merkle_root, time, bits, nonce) = result.map_err(Self::from_inner)?;
        let nonce = u32::from_le_bytes(nonce);
        Ok(Header { version, prev_blockhash, merkle_root, time, bits, nonce })
    }
}

impl HeaderDecoder {
    #[inline]
    fn from_inner(e: <HeaderInnerDecoder as encoding::Decoder>::Error) -> HeaderDecoderError {
        use error::HeaderDecoderErrorInner as Inner;

        let inner = match e {
            encoding::Decoder6Error::First(e) => Inner::Version(e),
            encoding::Decoder6Error::Second(e) => Inner::PrevBlockhash(e),
            encoding::Decoder6Error::Third(e) => Inner::MerkleRoot(e),
            encoding::Decoder6Error::Fourth(e) => Inner::Time(e),
            encoding::Decoder6Error::Fifth(e) => Inner::Bits(e),
            encoding::Decoder6Error::Sixth(e) => Inner::Nonce(e),
        };
        HeaderDecoderError(inner)
    }
}

impl From<Header> for BlockHash {
    #[inline]
    fn from(header: Header) -> Self { header.block_hash() }
}

impl From<&Header> for BlockHash {
    #[inline]
    fn from(header: &Header) -> Self { header.block_hash() }
}

/// Bitcoin block version number.
///
/// Originally used as a protocol version, but repurposed for soft-fork signaling.
///
/// The inner value is a signed integer in Bitcoin Core for historical reasons, if the version bits are
/// being used the top three bits must be 001, this gives us a useful range of [0x20000000...0x3FFFFFFF].
///
/// > When a block nVersion does not have top bits 001, it is treated as if all bits are 0 for the purposes of deployments.
///
/// # Relevant BIPs
///
/// * [BIP-0009 - Version bits with timeout and delay](https://github.com/bitcoin/bips/blob/master/bip-0009.mediawiki) (current usage)
/// * [BIP-0034 - Block v2, Height in Coinbase](https://github.com/bitcoin/bips/blob/master/bip-0034.mediawiki)
#[derive(Copy, PartialEq, Eq, Clone, Debug, PartialOrd, Ord, Hash)]
pub struct Version(i32);

impl Version {
    /// The original Bitcoin block v1.
    pub const ONE: Self = Self(1);

    /// BIP-0034 block v2.
    pub const TWO: Self = Self(2);

    /// BIP-0009 compatible version number that does not signal for any softforks.
    pub const NO_SOFT_FORK_SIGNALLING: Self = Self(Self::USE_VERSION_BITS as i32);

    /// BIP-0009 soft fork signal bits mask.
    const VERSION_BITS_MASK: u32 = 0x1FFF_FFFF;

    /// 32bit value starting with `001` to use version bits.
    ///
    /// The value has the top three bits `001` which enables the use of version bits to signal for soft forks.
    const USE_VERSION_BITS: u32 = 0x2000_0000;

    /// Constructs a new [`Version`] from a signed 32 bit integer value.
    ///
    /// This is the data type used in consensus code in Bitcoin Core.
    #[inline]
    pub const fn from_consensus(v: i32) -> Self { Self(v) }

    /// Returns the inner `i32` value.
    ///
    /// This is the data type used in consensus code in Bitcoin Core.
    #[inline]
    pub const fn to_consensus(self) -> i32 { self.0 }

    /// Checks whether the version number is signalling a soft fork at the given bit.
    ///
    /// A block is signalling for a soft fork under BIP-0009 if the first 3 bits are `001` and
    /// the version bit for the specific soft fork is toggled on.
    pub fn is_signalling_soft_fork(self, bit: u8) -> bool {
        // Only bits [0, 28] inclusive are used for signalling.
        if bit > 28 {
            return false;
        }

        // To signal using version bits, the first three bits must be `001`.
        if (self.0 as u32) & !Self::VERSION_BITS_MASK != Self::USE_VERSION_BITS {
            return false;
        }

        // The bit is set if signalling a soft fork.
        (self.0 as u32 & Self::VERSION_BITS_MASK) & (1 << bit) > 0
    }
}

impl fmt::Display for Version {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(&self.0, f) }
}

impl fmt::LowerHex for Version {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::LowerHex::fmt(&self.0, f) }
}

impl fmt::UpperHex for Version {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::UpperHex::fmt(&self.0, f) }
}

impl fmt::Octal for Version {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Octal::fmt(&self.0, f) }
}

impl fmt::Binary for Version {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Binary::fmt(&self.0, f) }
}

#[cfg(feature = "serde")]
impl Serialize for Version {
    #[inline]
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        i32::serialize(&self.to_consensus(), s)
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Version {
    #[inline]
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self::from_consensus(i32::deserialize(d)?))
    }
}

impl encoding::Encode for Version {
    type Encoder<'e> = VersionEncoder<'e>;
    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> {
        VersionEncoder::new(encoding::ArrayEncoder::without_length_prefix(
            self.to_consensus().to_le_bytes(),
        ))
    }
}

impl encoding::Decode for Version {
    type Decoder = VersionDecoder;
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`Version`] type.
    #[derive(Debug, Clone)]
    pub struct VersionEncoder<'e>(encoding::ArrayEncoder<4>);
}

crate::decoder_newtype! {
    /// The decoder for the [`Version`] type.
    #[derive(Debug, Clone)]
    pub struct VersionDecoder(encoding::ArrayDecoder<4>);

    /// Constructs a new [`Version`] decoder.
    pub const fn new() -> Self { Self(encoding::ArrayDecoder::new()) }

    fn end(result: Result<[u8; 4], encoding::UnexpectedEofError>) -> Result<Version, VersionDecoderError> {
        let value = result.map_err(VersionDecoderError)?;
        let n = i32::from_le_bytes(value);
        Ok(Version::from_consensus(n))
    }
}

/// Error types for Bitcoin blocks.
pub mod error {
    use core::convert::Infallible;
    use core::fmt;

    use internals::write_err;

    use crate::merkle_tree::TxMerkleNodeDecoderError;
    use crate::pow::CompactTargetDecoderError;
    use crate::time::BlockTimeDecoderError;

    #[rustfmt::skip]                // Keep public re-exports separate.
    #[doc(no_inline)]
    pub use units::block::{BlockHeightDecoderError, BlockCountOverflowError};
    #[doc(inline)]
    pub use crate::hash_types::BlockHashDecoderError;

    /// An error consensus decoding a [`Block`].
    ///
    /// [`Block`]: super::Block
    #[cfg(feature = "alloc")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BlockDecoderError(pub(super) BlockDecoderErrorInner);

    #[cfg(feature = "alloc")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum BlockDecoderErrorInner {
        /// Error decoding the block header or transactions.
        Decode(<super::BlockInnerDecoder as encoding::Decoder>::Error),
        /// Block weight exceeds the maximum block weight.
        BlockTooHeavy(u64),
    }

    #[cfg(feature = "alloc")]
    impl From<Infallible> for BlockDecoderError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    #[cfg(feature = "alloc")]
    impl fmt::Display for BlockDecoderError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self.0 {
                BlockDecoderErrorInner::Decode(ref e) => write_err!(f, "block decoder error"; e),
                BlockDecoderErrorInner::BlockTooHeavy(weight) => write!(
                    f,
                    "block weight {} exceeds the maximum of {}",
                    weight,
                    crate::transaction::MAX_BLOCK_WEIGHT.to_wu()
                ),
            }
        }
    }

    #[cfg(feature = "alloc")]
    internals::impl_std_error! {
        impl error::Error for BlockDecoderError {
            #[inline]
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                match self.0 {
                    BlockDecoderErrorInner::Decode(ref e) => Some(e),
                    BlockDecoderErrorInner::BlockTooHeavy(_) => None,
                }
            }
        }
    }

    /// Invalid block error.
    #[cfg(feature = "alloc")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum InvalidBlockError {
        /// Header Merkle root does not match the calculated Merkle root.
        InvalidMerkleRoot,
        /// The witness commitment in the coinbase transaction does not match the calculated
        /// witness root.
        InvalidWitnessCommitment,
        /// Block has no transactions (missing coinbase).
        NoTransactions,
        /// The first transaction is not a valid coinbase transaction.
        InvalidCoinbase,
        /// Block contains a transaction with no inputs.
        NoInputs,
        /// Block contains a transaction with no outputs.
        NoOutputs,
        /// Stops users from casting this enum to an integer.
        // May get removed if one day Rust supports disabling casts natively.
        #[doc(hidden)]
        _DoNotUse(Infallible),
    }

    #[cfg(feature = "alloc")]
    impl From<Infallible> for InvalidBlockError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    #[cfg(feature = "alloc")]
    impl fmt::Display for InvalidBlockError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::InvalidMerkleRoot =>
                    write!(f, "header Merkle root does not match the calculated Merkle root"),
                Self::InvalidWitnessCommitment => write!(
                    f,
                    "the witness commitment in the coinbase transaction does not match the calculated witness root"
                ),
                Self::NoTransactions => write!(f, "block has no transactions (missing coinbase)"),
                Self::InvalidCoinbase =>
                    write!(f, "the first transaction is not a valid coinbase transaction"),
                Self::NoInputs => write!(f, "block contains a transaction with no inputs"),
                Self::NoOutputs => write!(f, "block contains a transaction with no outputs"),
                Self::_DoNotUse(infallible) => match *infallible {},
            }
        }
    }

    #[cfg(feature = "alloc")]
    internals::impl_std_error! {
        impl error::Error for InvalidBlockError {
            #[inline]
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                match self {
                    Self::InvalidMerkleRoot => None,
                    Self::InvalidWitnessCommitment => None,
                    Self::NoTransactions => None,
                    Self::InvalidCoinbase => None,
                    Self::NoInputs => None,
                    Self::NoOutputs => None,
                    Self::_DoNotUse(infallible) => match *infallible {},
                }
            }
        }
    }

    /// An error consensus decoding a [`Header`].
    ///
    /// [`Header`]: super::Header
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HeaderDecoderError(pub(super) HeaderDecoderErrorInner);

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum HeaderDecoderErrorInner {
        /// Error while decoding the `version`.
        Version(VersionDecoderError),
        /// Error while decoding the `prev_blockhash`.
        PrevBlockhash(BlockHashDecoderError),
        /// Error while decoding the `merkle_root`.
        MerkleRoot(TxMerkleNodeDecoderError),
        /// Error while decoding the `time`.
        Time(BlockTimeDecoderError),
        /// Error while decoding the `bits`.
        Bits(CompactTargetDecoderError),
        /// Error while decoding the `nonce`.
        Nonce(encoding::UnexpectedEofError),
    }

    impl From<Infallible> for HeaderDecoderError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for HeaderDecoderError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            use HeaderDecoderErrorInner as E;

            match self.0 {
                E::Version(ref e) => write_err!(f, "header decoder error"; e),
                E::PrevBlockhash(ref e) => write_err!(f, "header decoder error"; e),
                E::MerkleRoot(ref e) => write_err!(f, "header decoder error"; e),
                E::Time(ref e) => write_err!(f, "header decoder error"; e),
                E::Bits(ref e) => write_err!(f, "header decoder error"; e),
                E::Nonce(ref e) => write_err!(f, "header decoder error"; e),
            }
        }
    }

    internals::impl_std_error! {
        impl error::Error for HeaderDecoderError {
            #[inline]
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                use HeaderDecoderErrorInner as E;

                match self.0 {
                    E::Version(ref e) => Some(e),
                    E::PrevBlockhash(ref e) => Some(e),
                    E::MerkleRoot(ref e) => Some(e),
                    E::Time(ref e) => Some(e),
                    E::Bits(ref e) => Some(e),
                    E::Nonce(ref e) => Some(e),
                }
            }
        }
    }

    /// An error consensus decoding a [`Version`].
    ///
    /// [`Version`]: super::Version
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VersionDecoderError(pub(super) encoding::UnexpectedEofError);

    impl From<Infallible> for VersionDecoderError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for VersionDecoderError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write_err!(f, "version decoder error"; self.0)
        }
    }

    internals::impl_std_error! {
        impl error::Error for VersionDecoderError {
            #[inline]
            fn source(&self) -> Option<&(dyn error::Error + 'static)> { Some(&self.0) }
        }
    }
}

#[cfg(feature = "arbitrary")]
#[cfg(feature = "alloc")]
impl<'a> Arbitrary<'a> for Block {
    #[inline]
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let header = Header::arbitrary(u)?;
        let transactions = Vec::<Transaction>::arbitrary(u)?;
        Ok(Self::new_unchecked(header, transactions))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for Header {
    #[inline]
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            version: Version::arbitrary(u)?,
            prev_blockhash: BlockHash::from_byte_array(u.arbitrary()?),
            merkle_root: TxMerkleNode::from_byte_array(u.arbitrary()?),
            time: u.arbitrary()?,
            bits: CompactTarget::from_consensus(u.arbitrary()?),
            nonce: u.arbitrary()?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for Version {
    #[inline]
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // Equally weight known versions and arbitrary versions
        let choice = u.int_in_range(0..=3)?;
        match choice {
            0 => Ok(Self::ONE),
            1 => Ok(Self::TWO),
            2 => Ok(Self::NO_SOFT_FORK_SIGNALLING),
            _ => Ok(Self::from_consensus(u.arbitrary()?)),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "alloc")]
    use alloc::string::ToString;
    #[cfg(feature = "alloc")]
    use alloc::{format, vec};
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    use core::str::FromStr as _;

    #[cfg(feature = "alloc")]
    use encoding::Decode as _;
    use encoding::{check_encode, Decoder as _};
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    use encoding::{decode_from_slice, encode_to_vec};
    #[cfg(feature = "hex")]
    use hex::hex;
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    #[cfg(feature = "serde")]
    use serde::{Deserialize, Serialize};

    use super::*;
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    use crate::block;

    fn dummy_header() -> Header {
        Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::from_byte_array([0x99; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0x77; 32]),
            time: BlockTime::from(2),
            bits: CompactTarget::from_consensus(3),
            nonce: 4,
        }
    }

    #[test]
    fn version_is_not_signalling_with_invalid_bit() {
        let arbitrary_version = Version::from_consensus(1_234_567_890);
        // The max bit number to signal is 28.
        assert!(!Version::is_signalling_soft_fork(arbitrary_version, 29));
    }

    #[test]
    fn version_is_not_signalling_when_use_version_bit_not_set() {
        let version = Version::from_consensus(0b0100_0000_0000_0000_0000_0000_0000_0000);
        // Top three bits must be 001 to signal.
        assert!(!Version::is_signalling_soft_fork(version, 1));
    }

    #[test]
    fn version_is_signalling() {
        let version = Version::from_consensus(0b0010_0000_0000_0000_0000_0000_0000_0010);
        assert!(Version::is_signalling_soft_fork(version, 1));
        let version = Version::from_consensus(0b0011_0000_0000_0000_0000_0000_0000_0000);
        assert!(Version::is_signalling_soft_fork(version, 28));
    }

    #[test]
    fn version_is_not_signalling() {
        let version = Version::from_consensus(0b0010_0000_0000_0000_0000_0000_0000_0010);
        assert!(!Version::is_signalling_soft_fork(version, 0));
    }

    #[test]
    fn soft_fork_signalling() {
        for i in 0..31 {
            let version_int = (0x2000_0000u32 ^ (1 << i)) as i32;
            let version = Version::from_consensus(version_int);
            if i < 29 {
                assert!(version.is_signalling_soft_fork(i));
            } else {
                assert!(!version.is_signalling_soft_fork(i));
            }
        }

        let segwit_signal = Version::from_consensus(0x2000_0000 ^ (1 << 1));
        assert!(!segwit_signal.is_signalling_soft_fork(0));
        assert!(segwit_signal.is_signalling_soft_fork(1));
        assert!(!segwit_signal.is_signalling_soft_fork(2));
    }

    #[test]
    fn version_to_consensus() {
        let version = Version::from_consensus(1_234_567_890);
        assert_eq!(version.to_consensus(), 1_234_567_890);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn version_display() {
        let version = Version(75);
        assert_eq!(format!("{}", version), "75");
        assert_eq!(format!("{:x}", version), "4b");
        assert_eq!(format!("{:#x}", version), "0x4b");
        assert_eq!(format!("{:X}", version), "4B");
        assert_eq!(format!("{:#X}", version), "0x4B");
        assert_eq!(format!("{:o}", version), "113");
        assert_eq!(format!("{:#o}", version), "0o113");
        assert_eq!(format!("{:b}", version), "1001011");
        assert_eq!(format!("{:#b}", version), "0b1001011");
    }

    // Check that the size of the header consensus serialization matches the const SIZE value
    #[test]
    fn header_size() {
        let header = dummy_header();

        // Calculate the size of the block header in bytes from the sum of the serialized lengths
        // its fields: version, prev_blockhash, merkle_root, time, bits, nonce.
        let header_size = header.version.to_consensus().to_le_bytes().len()
            + header.prev_blockhash.as_byte_array().len()
            + header.merkle_root.as_byte_array().len()
            + header.time.to_u32().to_le_bytes().len()
            + header.bits.to_consensus_u32().to_le_bytes().len()
            + header.nonce.to_le_bytes().len();

        assert_eq!(header_size, Header::SIZE);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_new_unchecked() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions.clone());
        assert_eq!(block.header, header);
        assert_eq!(block.transactions, transactions);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_assume_checked() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions.clone());
        let witness_root = Some(WitnessMerkleNode::from_byte_array([0x88; 32]));
        let checked_block = block.assume_checked(witness_root);
        assert_eq!(checked_block.header(), &header);
        assert_eq!(checked_block.transactions(), &transactions);
        assert_eq!(checked_block.cached_witness_root(), witness_root);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_into_parts() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions.clone());
        let (block_header, block_transactions) = block.into_parts();
        assert_eq!(block_header, header);
        assert_eq!(block_transactions, transactions);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_as_parts() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions.clone());
        let (block_header, block_transactions) = block.as_parts();
        assert_eq!(block_header, &header);
        assert_eq!(block_transactions, &transactions);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_cached_witness_root() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions);
        let witness_root = Some(WitnessMerkleNode::from_byte_array([0x88; 32]));
        let checked_block = block.assume_checked(witness_root);
        assert_eq!(checked_block.cached_witness_root(), witness_root);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_validation_no_transactions() {
        let header = dummy_header();
        let transactions = Vec::new(); // Empty transactions

        let block = Block::new_unchecked(header, transactions);
        let err = block.validate().unwrap_err();
        assert_eq!(err, InvalidBlockError::NoTransactions);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_validation_invalid_coinbase() {
        let header = dummy_header();

        // Create a non-coinbase transaction (has a real previous output, not all zeros)
        let non_coinbase_tx = Transaction {
            version: crate::transaction::Version::TWO,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn {
                previous_output: crate::OutPoint {
                    txid: crate::Txid::from_byte_array([1; 32]), // Not all zeros
                    vout: 0,
                },
                script_sig: crate::ScriptSigBuf::new(),
                sequence: units::Sequence::ENABLE_LOCKTIME_AND_RBF,
                witness: crate::Witness::new(),
            }],
            outputs: vec![crate::TxOut {
                amount: units::Amount::ONE_BTC,
                script_pubkey: crate::ScriptPubKeyBuf::new(),
            }],
        };

        let transactions = vec![non_coinbase_tx];
        let block = Block::new_unchecked(header, transactions);

        let err = block.validate().unwrap_err();
        assert_eq!(err, InvalidBlockError::InvalidCoinbase);
    }

    #[cfg(feature = "alloc")]
    fn validate_with_second_tx(tx: Transaction) -> Result<Block<Checked>, InvalidBlockError> {
        let coinbase = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn {
                previous_output: crate::OutPoint::COINBASE_PREVOUT,
                script_sig: crate::ScriptSigBuf::from_bytes(vec![0x51, 0x52]),
                sequence: units::Sequence::MAX,
                witness: crate::Witness::new(),
            }],
            outputs: vec![crate::TxOut {
                amount: units::Amount::ONE_BTC,
                script_pubkey: crate::ScriptPubKeyBuf::new(),
            }],
        };
        let transactions = vec![coinbase, tx];
        let mut header = dummy_header();
        header.merkle_root = compute_merkle_root(&transactions).unwrap();
        Block::new_unchecked(header, transactions).validate()
    }

    #[cfg(feature = "alloc")]
    fn spending_tx() -> Transaction {
        Transaction {
            version: crate::transaction::Version::TWO,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn {
                previous_output: crate::OutPoint {
                    txid: crate::Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: crate::ScriptSigBuf::new(),
                sequence: units::Sequence::MAX,
                witness: crate::Witness::new(),
            }],
            outputs: vec![crate::TxOut {
                amount: units::Amount::ONE_BTC,
                script_pubkey: crate::ScriptPubKeyBuf::new(),
            }],
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_validation_non_empty_transactions() {
        assert!(validate_with_second_tx(spending_tx()).is_ok());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_validation_transaction_no_inputs() {
        let mut tx = spending_tx();
        tx.inputs.clear();

        let err = validate_with_second_tx(tx).unwrap_err();
        assert_eq!(err, InvalidBlockError::NoInputs);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_validation_transaction_no_outputs() {
        let mut tx = spending_tx();
        tx.outputs.clear();

        let err = validate_with_second_tx(tx).unwrap_err();
        assert_eq!(err, InvalidBlockError::NoOutputs);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_validation_coinbase_no_outputs() {
        let mut coinbase = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: Vec::new(),
        };
        coinbase.inputs[0].script_sig = crate::ScriptSigBuf::from_bytes(vec![0x51, 0x52]);

        let transactions = vec![coinbase];
        let mut header = dummy_header();
        header.merkle_root = compute_merkle_root(&transactions).unwrap();

        let err = Block::new_unchecked(header, transactions).validate().unwrap_err();
        assert_eq!(err, InvalidBlockError::NoOutputs);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_decoder_read_limit() {
        let mut coinbase_in = crate::TxIn::EMPTY_COINBASE;
        coinbase_in.script_sig = crate::ScriptSigBuf::from_bytes(vec![0u8; 2]);

        let block = Block::new_unchecked(
            dummy_header(),
            vec![Transaction {
                version: crate::transaction::Version::ONE,
                lock_time: crate::absolute::LockTime::ZERO,
                inputs: vec![coinbase_in],
                outputs: vec![crate::TxOut {
                    amount: units::Amount::MIN,
                    script_pubkey: crate::ScriptPubKeyBuf::new(),
                }],
            }],
        );

        let bytes = encoding::encode_to_vec(&block);
        let mut view = bytes.as_slice();

        let mut decoder = Block::decoder();
        assert!(decoder.read_limit() > 0);
        let status = decoder.push_bytes(&mut view).unwrap();
        assert!(status.is_ready());
        assert_eq!(decoder.read_limit(), 0);
        assert_eq!(decoder.end().unwrap(), block);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_decoder_new() {
        let decoder = BlockDecoder::new();
        assert!(decoder.read_limit() > 0);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_decoder_default() {
        let decoder = BlockDecoder::default();
        assert!(decoder.read_limit() > 0);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn header_decoder_read_limit() {
        let header = dummy_header();
        let bytes = encoding::encode_to_vec(&header);
        let mut view = bytes.as_slice();

        let mut decoder = Header::decoder();
        assert!(decoder.read_limit() > 0);
        let status = decoder.push_bytes(&mut view).unwrap();
        assert!(status.is_ready());
        assert_eq!(decoder.read_limit(), 0);
        assert_eq!(decoder.end().unwrap(), header);
    }

    #[test]
    fn header_decoder_new() {
        let decoder = HeaderDecoder::new();
        assert!(decoder.read_limit() > 0);
    }

    #[test]
    fn header_decoder_default() {
        let decoder = HeaderDecoder::default();
        assert!(decoder.read_limit() > 0);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_check_witness_commitment_optional() {
        // Valid block with optional witness commitment
        let mut header = dummy_header();
        header.merkle_root = TxMerkleNode::from_byte_array([0u8; 32]);
        let coinbase = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![],
        };

        let transactions = vec![coinbase];
        let block = Block::new_unchecked(header, transactions);

        let result = block.check_witness_commitment();
        assert_eq!(result, (true, None));
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_rejects_empty_coinbase_witness_commitment() {
        let mut script = Vec::from(WITNESS_COMMITMENT_MAGIC);
        script.extend_from_slice(&[0; 32]);

        let coinbase = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![crate::TxOut {
                amount: units::Amount::ZERO,
                script_pubkey: crate::script::ScriptBuf::from_bytes(script),
            }],
        };

        let transactions = vec![coinbase];
        let mut header = dummy_header();
        header.merkle_root = compute_merkle_root(&transactions).unwrap();

        let block = Block::new_unchecked(header, transactions);
        assert_eq!(block.check_witness_commitment(), (false, None));
        assert!(matches!(block.validate(), Err(InvalidBlockError::InvalidWitnessCommitment)));
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_block_hash() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions);
        assert_eq!(block.block_hash(), header.block_hash());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn header_order_matches_serialization() {
        let high_bits = Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::from_byte_array([0; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time: BlockTime::from_u32(0),
            bits: CompactTarget::from_consensus(0x0100_0000),
            nonce: 0,
        };
        let low_bits = Header { bits: CompactTarget::from_consensus(0x0000_0001), ..high_bits };

        assert_eq!(
            high_bits.cmp(&low_bits),
            encoding::encode_to_vec(&high_bits).cmp(&encoding::encode_to_vec(&low_bits))
        );
        assert!(high_bits < low_bits);
    }

    #[test]
    fn block_hash_from_header() {
        let header = dummy_header();
        let block_hash = header.block_hash();
        assert_eq!(block_hash, BlockHash::from(header));
    }

    #[test]
    fn block_hash_from_header_ref() {
        let header = dummy_header();
        let block_hash: BlockHash = BlockHash::from(&header);
        assert_eq!(block_hash, header.block_hash());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_hash_from_block() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions);
        let block_hash: BlockHash = BlockHash::from(block);
        assert_eq!(block_hash, header.block_hash());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_hash_from_block_ref() {
        let header = dummy_header();
        let transactions = vec![];
        let block = Block::new_unchecked(header, transactions);
        let block_hash: BlockHash = BlockHash::from(&block);
        assert_eq!(block_hash, header.block_hash());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn header_debug() {
        let header = dummy_header();
        let expected = format!(
            "Header {{ block_hash: {:?}, version: {:?}, prev_blockhash: {:?}, merkle_root: {:?}, time: {:?}, bits: {:?}, nonce: {:?} }}",
            header.block_hash(),
            header.version,
            header.prev_blockhash,
            header.merkle_root,
            header.time,
            header.bits,
            header.nonce
        );
        assert_eq!(format!("{:?}", header), expected);
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn header_display() {
        let seconds: u32 = 1_653_195_600; // Arbitrary timestamp: May 22nd, 5am UTC.

        let header = Header {
            version: Version::TWO,
            prev_blockhash: BlockHash::from_byte_array([0xab; 32]),
            merkle_root: TxMerkleNode::from_byte_array([0xcd; 32]),
            time: BlockTime::from(seconds),
            bits: CompactTarget::from_consensus(0xbeef),
            nonce: 0xcafe,
        };

        let want = concat!(
            "02000000",                                                         // version
            "abababababababababababababababababababababababababababababababab", // prev_blockhash
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", // merkle_root
            "50c38962",                                                         // time
            "efbe0000",                                                         // bits
            "feca0000",                                                         // nonce
        );
        assert_eq!(want.len(), 160);
        assert_eq!(format!("{}", header), want);

        // Check how formatting options are handled.
        let want = format!("{:.20}", want);
        let got = format!("{:.20}", header);
        assert_eq!(got, want);

        let want = format!("{:.0}", want);
        let got = format!("{:.0}", header);
        assert_eq!(got, want);
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn header_hex() {
        let header = dummy_header();

        let lower_hex = concat!(
            "01000000",                                                         // version
            "9999999999999999999999999999999999999999999999999999999999999999", // prev_blockhash
            "7777777777777777777777777777777777777777777777777777777777777777", // merkle_root
            "02000000",                                                         // time
            "03000000",                                                         // bits
            "04000000",                                                         // nonce
        );

        // All of these should yield a lowercase hex
        assert_eq!(lower_hex, format!("{:x}", header));
        assert_eq!(lower_hex, format!("{}", header));

        // And these should yield uppercase hex
        let upper_hex = lower_hex.to_ascii_uppercase();
        assert_eq!(upper_hex, format!("{:X}", header));

        // Check padding (right, left, center, custom char)
        assert_eq!(format!("{:>164}", lower_hex), format!("{:>164x}", header));
        assert_eq!(format!("{:<164}", lower_hex), format!("{:<164x}", header));
        assert_eq!(format!("{:^164}", lower_hex), format!("{:^164x}", header));
        assert_eq!(format!("{:_>164}", lower_hex), format!("{:_>164x}", header));

        // Alt forms
        let lower_hex_alt = format!("0x{}", lower_hex);
        assert_eq!(lower_hex_alt, format!("{:#x}", header));
        assert_eq!(format!("0X{}", upper_hex), format!("{:#X}", header));

        // Alternate + padding
        assert_eq!(format!("{:>166}", lower_hex_alt), format!("{:>#166x}", header));
        assert_eq!(format!("{:<166}", lower_hex_alt), format!("{:<#166x}", header));
        assert_eq!(format!("{:^166}", lower_hex_alt), format!("{:^#166x}", header));

        // Alt + truncate
        assert_eq!(format!("{:>.20}", lower_hex_alt), format!("{:>#.20x}", header));
        assert_eq!(format!("{:<.20}", lower_hex_alt), format!("{:<#.20x}", header));
        assert_eq!(format!("{:^.20}", lower_hex_alt), format!("{:^#.20x}", header));
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn header_from_hex_str_round_trip() {
        // Create a header and convert it to a hex string
        let header = dummy_header();

        let lower_hex_header = format!("{:x}", header);
        let upper_hex_header = format!("{:X}", header);

        // Parse the hex strings back into headers
        let parsed_lower = Header::from_str(&lower_hex_header).unwrap();
        let parsed_upper = Header::from_str(&upper_hex_header).unwrap();

        // The parsed header should match the originals
        assert_eq!(header, parsed_lower);
        assert_eq!(header, parsed_upper);
    }

    #[cfg(feature = "alloc")]
    fn dummy_block() -> Block {
        let header = Header {
            version: Version::ONE,
            #[rustfmt::skip]
            prev_blockhash: BlockHash::from_byte_array([
                0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA,
                0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA,
                0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA,
                0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA, 0xDC, 0xBA,
            ]),
            #[rustfmt::skip]
            merkle_root: TxMerkleNode::from_byte_array([
                0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD,
                0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD,
                0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD,
                0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD, 0xAB, 0xCD,
            ]),
            time: BlockTime::from(1_742_979_600), // 26 Mar 2025 9:00 UTC
            bits: CompactTarget::from_consensus(12_345_678),
            nonce: 1024,
        };

        let block: u32 = 741_521;
        let transactions = vec![Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: units::absolute::LockTime::from_height(block).unwrap(),
            inputs: vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint::COINBASE_PREVOUT,
                // Coinbase scriptSig must be 2-100 bytes
                script_sig: crate::script::ScriptSigBuf::from_bytes(vec![0x51, 0x51]),
                sequence: crate::sequence::Sequence::MAX,
                witness: crate::witness::Witness::new(),
            }],
            outputs: vec![crate::transaction::TxOut {
                amount: units::Amount::ONE_SAT,
                script_pubkey: crate::script::ScriptPubKeyBuf::new(),
            }],
        }];
        Block::new_unchecked(header, transactions)
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn block_hex() {
        let header = dummy_header();
        let transactions = vec![Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::locktime::absolute::LockTime::ZERO,
            inputs: vec![],
            outputs: vec![],
        }];
        let block = Block::new_unchecked(header, transactions);

        // Transaction with no inputs uses SegWit serialization:
        // version (4) + marker (1) + flag (1) + input_count (1) + output_count (1) + lock_time (4)
        let want = "010000009999999999999999999999999999999999999999999999999999999999999999777777777777777777777777777777777777777777777777777777777777777702000000030000000400000001010000000001000000000000";

        assert_eq!(format!("{}", block), want);
        assert_eq!(format!("{:x}", block), want);
        assert_eq!(format!("0x{want}"), format!("{:#x}", block));
        assert_eq!(format!("0X{}", want.to_ascii_uppercase()), format!("{:#X}", block));
        assert_eq!(format!("{:>166}", format!("0x{want}")), format!("{:>#166x}", block));
        assert_eq!(format!("{:.20}", want), format!("{:.20x}", block));

        // Note this is pointless because the hex does not have letters in it, only numbers.
        let want =
            want.chars().map(|chr| chr.to_ascii_uppercase()).collect::<alloc::string::String>();
        assert_eq!(want, format!("{:X}", block));
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn block_from_hex_str_round_trip() {
        let block = dummy_block();

        let lower_hex_block = format!("{:x}", block);
        let upper_hex_block = format!("{:X}", block);

        let parsed_lower = Block::from_str(&lower_hex_block).unwrap();
        let parsed_upper = Block::from_str(&upper_hex_block).unwrap();

        assert_eq!(parsed_lower, block);
        assert_eq!(parsed_upper, block);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_decode() {
        let original = dummy_block();

        let encoded = encoding::encode_to_vec(&original);
        let decoded: Block = encoding::decode_from_slice(encoded.as_slice()).unwrap();

        assert_eq!(decoded, original);
    }

    // Mainnet block 00000000b0c5a240b2a61d2e75692224efd4cbecdf6eaf4cc2cf477ca7c270e7
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    const SOME_BLOCK: &[u8] = &hex!("010000004ddccd549d28f385ab457e98d1b11ce80bfea2c5ab93015ade4973e400000000bf4473e53794beae34e64fccc471dace6ae544180816f89591894e0f417a914cd74d6e49ffff001d323b3a7b0201000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d026e04ffffffff0100f2052a0100000043410446ef0102d1ec5240f0d061a4246c1bdef63fc3dbab7733052fbbf0ecd8f41fc26bf049ebb4f9527f374280259e7cfa99c48b0e3f39c51347a19a5819651503a5ac00000000010000000321f75f3139a013f50f315b23b0c9a2b6eac31e2bec98e5891c924664889942260000000049483045022100cb2c6b346a978ab8c61b18b5e9397755cbd17d6eb2fe0083ef32e067fa6c785a02206ce44e613f31d9a6b0517e46f3db1576e9812cc98d159bfdaf759a5014081b5c01ffffffff79cda0945903627c3da1f85fc95d0b8ee3e76ae0cfdc9a65d09744b1f8fc85430000000049483045022047957cdd957cfd0becd642f6b84d82f49b6cb4c51a91f49246908af7c3cfdf4a022100e96b46621f1bffcf5ea5982f88cef651e9354f5791602369bf5a82a6cd61a62501fffffffffe09f5fe3ffbf5ee97a54eb5e5069e9da6b4856ee86fc52938c2f979b0f38e82000000004847304402204165be9a4cbab8049e1af9723b96199bfd3e85f44c6b4c0177e3962686b26073022028f638da23fc003760861ad481ead4099312c60030d4cb57820ce4d33812a5ce01ffffffff01009d966b01000000434104ea1feff861b51fe3f5f8a3b12d0f4712db80e919548a80839fc47c6a21e66d957e9c5d8cd108c7a2d2324bad71f9904ac0ae7336507d785b17a2c115e427a32fac00000000");

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn block() {
        let cutoff_block = hex!("010000004ddccd549d28f385ab457e98d1b11ce80bfea2c5ab93015ade4973e400000000bf4473e53794beae34e64fccc471dace6ae544180816f89591894e0f417a914cd74d6e49ffff001d323b3a7b0201000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d026e04ffffffff0100f2052a0100000043410446ef0102d1ec5240f0d061a4246c1bdef63fc3dbab7733052fbbf0ecd8f41fc26bf049ebb4f9527f374280259e7cfa99c48b0e3f39c51347a19a5819651503a5ac00000000010000000321f75f3139a013f50f315b23b0c9a2b6eac31e2bec98e5891c924664889942260000000049483045022100cb2c6b346a978ab8c61b18b5e9397755cbd17d6eb2fe0083ef32e067fa6c785a02206ce44e613f31d9a6b0517e46f3db1576e9812cc98d159bfdaf759a5014081b5c01ffffffff79cda0945903627c3da1f85fc95d0b8ee3e76ae0cfdc9a65d09744b1f8fc85430000000049483045022047957cdd957cfd0becd642f6b84d82f49b6cb4c51a91f49246908af7c3cfdf4a022100e96b46621f1bffcf5ea5982f88cef651e9354f5791602369bf5a82a6cd61a62501fffffffffe09f5fe3ffbf5ee97a54eb5e5069e9da6b4856ee86fc52938c2f979b0f38e82000000004847304402204165be9a4cbab8049e1af9723b96199bfd3e85f44c6b4c0177e3962686b26073022028f638da23fc003760861ad481ead4099312c60030d4cb57820ce4d33812a5ce01ffffffff01009d966b01000000434104ea1feff861b51fe3f5f8a3b12d0f4712db80e919548a80839fc47c6a21e66d957e9c5d8cd108c7a2d2324bad71f9904ac0ae7336507d785b17a2c115e427a32fac");

        let prevhash = hex!("4ddccd549d28f385ab457e98d1b11ce80bfea2c5ab93015ade4973e400000000");
        let merkle = hex!("bf4473e53794beae34e64fccc471dace6ae544180816f89591894e0f417a914c");

        let decode: Result<Block, _> = decode_from_slice(SOME_BLOCK);
        let bad_decode: Result<Block, _> = decode_from_slice(&cutoff_block);

        assert!(decode.is_ok());
        assert!(bad_decode.is_err());

        let block = decode.unwrap();
        // should be also ok for a non-witness block as commitment is optional in that case
        let (witness_commitment_matches, witness_root) = block.check_witness_commitment();
        assert!(witness_commitment_matches);

        let (header, transactions) = block.into_parts();
        let real_decode =
            Block::new_unchecked(header, transactions.clone()).assume_checked(witness_root);

        assert_eq!(real_decode.header().version, Version::from_consensus(1));
        assert_eq!(encode_to_vec(&real_decode.header().prev_blockhash), prevhash);
        assert_eq!(
            real_decode.header().merkle_root,
            block::compute_merkle_root(&transactions).unwrap()
        );
        assert_eq!(encode_to_vec(&real_decode.header().merkle_root), merkle);
        assert_eq!(real_decode.header().time, BlockTime::from_u32(1_231_965_655));
        assert_eq!(real_decode.header().bits, CompactTarget::from_consensus(486_604_799));
        assert_eq!(real_decode.header().nonce, 2_067_413_810);

        assert_eq!(encode_to_vec(&real_decode), SOME_BLOCK);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn header_block_hash_regression() {
        let header: Header = decode_from_slice(&SOME_BLOCK[..Header::SIZE])
            .expect("can't deserialize correct block header");
        let block_hash = "00000000b0c5a240b2a61d2e75692224efd4cbecdf6eaf4cc2cf477ca7c270e7";

        let want = block_hash.parse::<BlockHash>().unwrap();
        let got = header.block_hash();
        assert_eq!(got, want);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn block_validation_success_with_coinbase() {
        let unchecked_block: Block = decode_from_slice(SOME_BLOCK).unwrap();
        let validated_block = unchecked_block.validate();

        assert!(validated_block.is_ok(), "block with a valid coinbase should validate");
    }

    // Test vector provided by tm0 in issue #5023
    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn merkle_tree_hash_collision() {
        // https://learnmeabitcoin.com/explorer/block/00000000000008a662b4a95a46e4c54cb04852525ac0ef67d1bcac85238416d4
        // this block has 7 transactions
        const BLOCK_128461_HEX: &str = "01000000166208c96de305f2a304130a1b53727abf8fb77e8a3cfe2a831e000000000000d4fd086755b4d46221362a09a4228bed60d729d22362b87803ff44b72c138ec04a8ce94d2194261af9551f720701000000010000000000000000000000000000000000000000000000000000000000000000ffffffff08042194261a026005ffffffff018076242a01000000434104390e51c3d66d5ee10327395872e33bc232e9e1660225c9f88fa594fdcdcd785d86b1152fb380a63cdf57d8cf2345a55878412a6864656b158704e0b734b3fd9dac000000000100000001f591edc180a889b21a45b6bd5b5e0017d4137dae9695703107ac1e6e878c9f02000000008b483045022100e066df28b29bf18bfcd8da11ea576a6f502f59e7b1d37e2e849ee4648008962b022023be840ec01ffa6860b5577bf0b8546541f40c287eb57b8b421a1396c7aea583014104add16286f51f68cee1b436d0c29a41a59fa8bd224eb6bec34b073512303c70fc3d630cb4952416ef02340c56bee2eef294659b4023ea8a3d90a297bdb54321f9ffffffff02508470b5000000001976a91472579bbeaeca0802fde07ce88f946b64da63989388ac40aeeb02000000001976a914d2a7410246b5ece345aa821af89bff0b6fa3bcaa88ac0000000001000000016197cb143d4cef51389076fdee3f62c294b65bc9aff217a6c71b9dd987e22754000000008c493046022100bf174e942e4619f4e470b5d8b1c0c8ded9e2f7a6616c073c5ab05cc9d699ede3022100a642fa9d0bcc89523635f9468e4813a120b233a249678de0ebf7ba398a4205f6014104122979c0ac1c3af2aa84b4c1d6a9b3b6fa491827f1a2ba37c4b58bdecd644438da715497a44b16aedbadbd18cf9765cdb36851284f643ed743c4365798dd314affffffff02c0404384000000001976a91443cd8fbad7421a53f9e899a2c9761259705d465b88acc0f4f50e000000001976a9142f6c963506b0a2c93a09a92171957e9e7e11a7a388ac00000000010000000228a11f953c26d558a8299ad9dc61279d7abc9a4059820b614bf403c05e471c481d0000008b48304502205baff189016e6fee8e0faa9eebdc8f150d2d3815007719ceccabd995607bb0b0022100f4cc49ef0b29561e976bf6f6f7ae135f665b8dd38a67634bb6bbe74c0da9c1f7014104dd5920aedc3f79ace9c8061f3724812f5b218ea81d175dd990071175874d6c79025f9db516ab23975e510645aabc4ee699cc5c24358a403d15a7736a504399f8ffffffff191b06773a7cec0bb30539f185edbf1d139f9756071c6ae395c1c29f3e2484f6010000008c493046022100c7123436476f923cd8dacbe132f5128b529baa194c9aedc570402d8d2d7902ac02210094e6974695265d96d5859ab493df00c90b62a84dcc33a05753aea23b38c249670141041d878bc5438ff439490e71d059e6b687e511336c0aa53e0d129663c91db71cfe20008891f1e4780bf1139ec9c9e81bfd2e3ea9009608a78d96a5a3a5bf7812baffffffff0200093d00000000001976a914fd0d4c3d0963db8358bd01ba6f386d4c5ef2e30288ac0084d717000000001976a914dcb1e8e699eb9f07a1ddfd5d764aa74359ddd93088ac00000000010000000118e2286c42643e6146669b0f5ee35454fe256aac2b1401dbeefd941f2e6d2074000000008b483045022100edec1c5078fed29d808282d62f167eb3f0ea6a6655f3869c12eca9c63d8463c2022031a3ae430be137932059b4a3e3fb7f1e1f2a05065dbc47c3142972de45c76daa01410423162e5ac10ec46c4a142fea3197cc66e614b9f28f014882ebc8271c4ab6022e474ccdc246445dd2479f9de217e8aaf4d770da15aff1078d329c02e0f4de8d77ffffffff02b00ac165000000001976a914f543a7f0dfcd621a05c646810ba94da791ed14c488ac80de8002000000001976a9144763f6309b3aca0bff49ed6365ffbd791b1afc5d88ac0000000001000000014e3632994e6cbcae4122bf9e8de242aa1d7c13bf6d045392fa69fa92353f13cf000000008c493046022100c6879938322e9945dae2404a2b104b534df7fdab5927a30a57a12418d619c3b8022100c53331f402010cbdc8297d7a827154e42263fc2f6cef6e56b85bbc061d5e30810141047e717e70b8c5e928bc2c482662dbe9007113f7a5fb0360da1d2f193add960fed97ab3163e85c02b127829d694ab4a796326918d4f639d0b19345f7558406667dffffffff0270c8b165000000001976a9146c908731300d5c0a4215ba3bb3041b4f313d14f688ac40420f00000000001976a91457b01e2a6bf178a10a0e36cd3e301a41ac58b68b88ac000000000100000001a2e94f26db15d7098104a3616b650cc7490eca961a23111c12c3d94f593ab3bc000000008c493046022100b355076f2c956d7565d44fdf589ebdbdff70abcd806c71845b47d31c3579cbc00221008352a03c5276ba481ae92a2327307ad1ce9b234be7386c105fb914ceb9c63341014104872ee8390f11c8ac309df772362614ff7c99f98e1fd68888c5e8765d630c93ae86fcd33922b17f5da490ea14a9f9002ef4e7fb11166ba399f9794296ca02e401ffffffff02f07d5460000000001976a914ff1da11fbd50b9906e78c694169c19902d2ee20388ac804a5d05000000001976a91444d5774b8277c59a07ed9dce1225e2d24a3faab188ac00000000";
        let bytes = hex::decode_to_array::<1948>(BLOCK_128461_HEX).unwrap();
        let valid_block: Block<Unchecked> = encoding::decode_from_slice(&bytes).unwrap();
        let (header, mut transactions) = valid_block.clone().into_parts();
        transactions.push(transactions[6].clone());
        let forged_block = Block::new_unchecked(header, transactions);

        assert!(valid_block.validate().is_ok());
        assert!(forged_block.validate().is_err());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn witness_commitment_from_coinbase_simple() {
        // Add witness commitment to the coinbase
        let mut pubkey_bytes = [0; 38];
        pubkey_bytes[0..6].copy_from_slice(&WITNESS_COMMITMENT_MAGIC);
        let witness_commitment =
            WitnessCommitment::from_byte_array(pubkey_bytes[6..38].try_into().unwrap());
        let commitment_script = crate::script::ScriptBuf::from_bytes(pubkey_bytes.to_vec());

        // Create a coinbase transaction with witness commitment
        let tx = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: commitment_script,
            }],
        };

        // Test if the witness commitment is extracted properly
        let extracted = witness_commitment_from_coinbase(&tx);
        assert_eq!(extracted, Some(witness_commitment));
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn witness_commitment_from_non_coinbase_returns_none() {
        let tx = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn {
                previous_output: crate::OutPoint {
                    txid: crate::Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: crate::ScriptSigBuf::new(),
                sequence: units::Sequence::ENABLE_LOCKTIME_AND_RBF,
                witness: crate::Witness::new(),
            }],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::ScriptPubKeyBuf::new(),
            }],
        };

        assert!(witness_commitment_from_coinbase(&tx).is_none());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_check_witness_commitment_empty_script_pubkey() {
        let mut txin = crate::TxIn::EMPTY_COINBASE;
        let push = [11_u8];
        txin.witness.push(push);

        let tx = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![txin],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                // Empty scriptbuf means there is no witness commitment due to no magic bytes.
                script_pubkey: crate::script::ScriptBuf::new(),
            }],
        };

        let block = Block::new_unchecked(dummy_header(), vec![tx]);
        let result = block.check_witness_commitment();
        assert_eq!(result, (false, None)); // (false, None) since there's no valid witness commitment
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_check_witness_commitment_non_coinbase() {
        let tx = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn {
                previous_output: crate::OutPoint {
                    txid: crate::Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: crate::ScriptSigBuf::new(),
                sequence: units::Sequence::ENABLE_LOCKTIME_AND_RBF,
                witness: crate::Witness::from_slice(&[&[11_u8; 32][..]]),
            }],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::ScriptPubKeyBuf::new(),
            }],
        };

        let block = Block::new_unchecked(dummy_header(), vec![tx]);
        assert_eq!(block.check_witness_commitment(), (false, None));
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_check_witness_commitment_no_transactions() {
        // Test case of block with no transactions
        let empty_block = Block::new_unchecked(dummy_header(), vec![]);
        let result = empty_block.check_witness_commitment();
        assert_eq!(result, (false, None));
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn block_check_witness_commitment_with_witness() {
        let mut txin = crate::TxIn::EMPTY_COINBASE;
        // Single witness item of 32 bytes.
        let witness_bytes: [u8; 32] = [11u8; 32];
        txin.witness.push(witness_bytes);

        // pubkey bytes must match the magic bytes followed by the hash of the witness bytes.
        let script_pubkey_bytes = hex::decode_to_array::<38>(
            "6a24aa21a9ed3cde9e0b9f4ad8f9d0fd66d6b9326cd68597c04fa22ab64b8e455f08d2e31ceb",
        )
        .unwrap();
        let tx1 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![txin],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::from_bytes(script_pubkey_bytes.to_vec()),
            }],
        };

        let tx2 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::new(),
            }],
        };

        let block = Block::new_unchecked(dummy_header(), vec![tx1, tx2]);
        let result = block.check_witness_commitment();

        let exp_bytes = hex::decode_to_array::<32>(
            "fb848679079938b249a12f14b72d56aeb116df79254e17cdf72b46523bcb49db",
        )
        .unwrap();
        let expected = WitnessMerkleNode::from_byte_array(exp_bytes);
        assert_eq!(result, (true, Some(expected)));
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_eq() {
        let coinbase = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::new(),
            }],
        };

        let header = dummy_header();
        let other_header = Header { nonce: header.nonce + 1, ..header };

        assert_eq!(
            Block::new_unchecked(header, vec![coinbase.clone()]),
            Block::new_unchecked(header, vec![coinbase.clone()]),
        );

        assert_ne!(
            Block::new_unchecked(header, vec![coinbase.clone()]),
            Block::new_unchecked(other_header, vec![coinbase.clone()]),
        );

        assert_ne!(
            Block::new_unchecked(header, vec![coinbase.clone()]),
            Block::new_unchecked(header, vec![coinbase.clone(), coinbase]),
        );
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn checked_block_eq_ignores_cached_witness_root() {
        let mut txin = crate::TxIn::EMPTY_COINBASE;
        txin.witness.push([11u8; 32]);

        let script_pubkey_bytes = hex::decode_to_array::<38>(
            "6a24aa21a9ed3cde9e0b9f4ad8f9d0fd66d6b9326cd68597c04fa22ab64b8e455f08d2e31ceb",
        )
        .unwrap();
        let tx1 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![txin],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::from_bytes(script_pubkey_bytes.to_vec()),
            }],
        };
        let tx2 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::new(),
            }],
        };

        let transactions = vec![tx1, tx2];
        let mut header = dummy_header();
        header.merkle_root = compute_merkle_root(&transactions).unwrap();
        let block = Block::new_unchecked(header, transactions);

        let validated = block.clone().validate().unwrap();
        assert!(validated.cached_witness_root().is_some());
        let assumed = block.assume_checked(None);
        assert!(assumed.cached_witness_root().is_none());

        assert_eq!(validated.header(), assumed.header());
        assert_eq!(validated.transactions(), assumed.transactions());
        assert_eq!(encoding::encode_to_vec(&validated), encoding::encode_to_vec(&assumed));
        assert_eq!(validated, assumed);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn block_check_witness_commitment_invalid_witness() {
        let mut txin = crate::TxIn::EMPTY_COINBASE;
        let witness_bytes: [u8; 32] = [11u8; 32];
        // First witness item is 32 bytes, but there are two witness elements.
        txin.witness.push(witness_bytes);
        txin.witness.push([12u8]);

        let script_pubkey_bytes = hex::decode_to_array::<38>(
            "6a24aa21a9ed3cde9e0b9f4ad8f9d0fd66d6b9326cd68597c04fa22ab64b8e455f08d2e31ceb",
        )
        .unwrap();
        let tx1 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![txin],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::from_bytes(script_pubkey_bytes.to_vec()),
            }],
        };

        let tx2 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::new(),
            }],
        };

        let mut header = dummy_header();
        let transactions = vec![tx1, tx2];
        header.merkle_root = compute_merkle_root(&transactions).unwrap();

        let block = Block::new_unchecked(header, transactions);
        assert_eq!(block.check_witness_commitment(), (false, None));
        assert!(matches!(block.validate(), Err(InvalidBlockError::InvalidWitnessCommitment)));
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg_attr(miri, ignore)]
    fn block_rejects_oversized_trailing_coinbase_witness_item() {
        let reserved = [11u8; 32];
        let mut txin = crate::TxIn::EMPTY_COINBASE;
        txin.witness.push(reserved);
        // `Witness::iter` stops before an item larger than the decoder cap, hiding this element.
        txin.witness.push(vec![0u8; 4_000_001]);

        let mut coinbase = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![txin],
            outputs: vec![],
        };

        let (_, commitment) = Block::new_unchecked(dummy_header(), vec![coinbase.clone()])
            .compute_witness_commitment(&reserved)
            .unwrap();
        let mut script = Vec::from(WITNESS_COMMITMENT_MAGIC);
        script.extend_from_slice(commitment.as_byte_array());
        coinbase.outputs.push(crate::TxOut {
            amount: units::Amount::MIN,
            script_pubkey: crate::script::ScriptBuf::from_bytes(script),
        });

        let transactions = vec![coinbase];
        let mut header = dummy_header();
        header.merkle_root = compute_merkle_root(&transactions).unwrap();
        let block = Block::new_unchecked(header, transactions);

        assert_eq!(block.check_witness_commitment(), (false, None));
        assert!(matches!(block.validate(), Err(InvalidBlockError::InvalidWitnessCommitment)));
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn block_check_witness_commitment_invalid_commitment() {
        let mut txin = crate::TxIn::EMPTY_COINBASE;
        txin.witness.push([11u8; 32]);

        let mut script_pubkey_bytes = hex::decode_to_array::<38>(
            "6a24aa21a9ed3cde9e0b9f4ad8f9d0fd66d6b9326cd68597c04fa22ab64b8e455f08d2e31ceb",
        )
        .unwrap();
        script_pubkey_bytes[37] ^= 1;

        let tx1 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![txin],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::from_bytes(script_pubkey_bytes.to_vec()),
            }],
        };

        let tx2 = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn::EMPTY_COINBASE],
            outputs: vec![crate::TxOut {
                amount: units::Amount::MIN,
                script_pubkey: crate::script::ScriptBuf::new(),
            }],
        };

        let block = Block::new_unchecked(dummy_header(), vec![tx1, tx2]);
        assert_eq!(block.check_witness_commitment(), (false, None));
    }

    #[test]
    fn version_encoder_emits_consensus_bytes() {
        let version = Version::from_consensus(123_456_789);

        check_encode(&version, &version.to_consensus().to_le_bytes());
    }

    #[test]
    fn version_decoder_end_and_read_limit() {
        let mut decoder = VersionDecoder::new();
        let bytes_arr = Version::TWO.to_consensus().to_le_bytes();
        let mut bytes = bytes_arr.as_slice();

        assert!(decoder.read_limit() > 0);

        let status = decoder.push_bytes(&mut bytes).unwrap();
        assert!(status.is_ready());
        assert!(bytes.is_empty());

        assert_eq!(decoder.read_limit(), 0);
        let decoded = decoder.end().unwrap();
        assert_eq!(decoded, Version::TWO);
    }

    #[test]
    fn version_decoder_default_roundtrip() {
        let version = Version::from_consensus(123_456_789);
        let mut decoder = VersionDecoder::default();
        let consensus = version.to_consensus().to_le_bytes();
        let mut bytes = consensus.as_slice();
        decoder.push_bytes(&mut bytes).unwrap();

        assert_eq!(decoder.end().unwrap(), version);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn version_decodable_decoder() {
        let decoder = Version::decoder();
        assert!(decoder.read_limit() > 0);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_decoder_error() {
        fn is_first(err: &BlockDecoderError) -> bool {
            matches!(
                err.0,
                error::BlockDecoderErrorInner::Decode(encoding::Decoder2Error::First(_))
            )
        }

        fn is_second(err: &BlockDecoderError) -> bool {
            matches!(
                err.0,
                error::BlockDecoderErrorInner::Decode(encoding::Decoder2Error::Second(_))
            )
        }

        let err_first = Block::decoder().end().unwrap_err();
        assert!(is_first(&err_first));
        assert!(!is_second(&err_first));
        assert!(!err_first.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(std::error::Error::source(&err_first).is_some());

        // Provide a complete header and a vec length prefix (1 tx) but omit any tx bytes.
        // This forces the inner VecDecoder to error when finalizing.
        let mut bytes = encoding::encode_to_vec(&dummy_header());
        bytes.push(1u8);
        let mut view = bytes.as_slice();

        let mut decoder = Block::decoder();
        assert!(decoder.push_bytes(&mut view).unwrap().needs_more());
        assert!(view.is_empty());

        let err_second = decoder.end().unwrap_err();
        assert!(is_second(&err_second));
        assert!(!is_first(&err_second));
        assert!(!err_second.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(std::error::Error::source(&err_second).is_some());
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_decoder_rejects_aggregate_weight_over_limit() {
        fn large_transaction(tag: u8) -> Transaction {
            Transaction {
                version: crate::transaction::Version::ONE,
                lock_time: crate::absolute::LockTime::ZERO,
                inputs: vec![crate::TxIn {
                    previous_output: crate::OutPoint {
                        txid: crate::Txid::from_byte_array([tag; 32]),
                        vout: 0,
                    },
                    script_sig: crate::ScriptSigBuf::from_bytes(vec![tag; 550_000]),
                    sequence: crate::Sequence::MAX,
                    witness: crate::Witness::new(),
                }],
                outputs: vec![crate::TxOut {
                    amount: units::Amount::ZERO,
                    script_pubkey: crate::ScriptPubKeyBuf::new(),
                }],
            }
        }

        // Each transaction is individually valid but together they exceed a block's weight.
        let transactions = vec![large_transaction(1), large_transaction(2)];
        let block = Block::new_unchecked(dummy_header(), transactions);
        let encoded = encoding::encode_to_vec(&block);

        let err = encoding::decode_from_slice::<Block>(&encoded).unwrap_err();
        assert!(matches!(
            err,
            encoding::DecodeError::Parse(BlockDecoderError(
                error::BlockDecoderErrorInner::BlockTooHeavy(_)
            ))
        ));
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn block_decoder_rejects_segwit_flag_without_witnesses() {
        // Found by differential fuzzing against Bitcoin Core, which rejects it with "Superfluous
        // witness record": https://github.com/rust-bitcoin/rust-bitcoin/issues/2681
        let block = hex!("ffffffffffffffffa9b9a9a9a9a949494949494949494949494949494949494949494949494949494949494949a9a9a929a938383838383838a9a9a9a95751a9a9a9020202020201fd02130002020202020202020000010000510202020201fd02020202020202020202020202020202020202020200009100020000000000000000510202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202000002910200020000000000000051020202020202020202020202020202020202020202020202020202020202020202020202020200809100000000000016ffffffff00003d00ffffffff2dffffffffffffff00ffffffff000100000000ffffff");

        let err = encoding::decode_from_slice::<Block>(&block).unwrap_err();
        assert!(matches!(
            err,
            encoding::DecodeError::Parse(BlockDecoderError(error::BlockDecoderErrorInner::Decode(
                encoding::Decoder2Error::Second(_)
            )))
        ));
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn block_weight_wu_matches_expected() {
        let tx = Transaction {
            version: crate::transaction::Version::ONE,
            lock_time: crate::absolute::LockTime::ZERO,
            inputs: vec![crate::TxIn {
                previous_output: crate::OutPoint {
                    txid: crate::Txid::from_byte_array([1u8; 32]),
                    vout: 0,
                },
                script_sig: crate::ScriptSigBuf::new(),
                sequence: crate::Sequence::MAX,
                witness: crate::Witness::new(),
            }],
            outputs: vec![crate::TxOut {
                amount: units::Amount::ZERO,
                script_pubkey: crate::ScriptPubKeyBuf::new(),
            }],
        };

        // header_and_count = 80 + 1 (compact size of a single transaction) = 81
        // weight = 81 * 4 + transaction_weight(tx) = 324 + 240 = 564
        assert_eq!(block_weight_wu(&[tx]), 564);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn header_decoder_error() {
        use error::HeaderDecoderErrorInner as E;

        let header_bytes = encoding::encode_to_vec(&dummy_header());
        // Number of bytes in the encoding up to the start of each field.
        let lengths = [0usize, 4, 36, 68, 72, 76];

        for &len in &lengths {
            let mut decoder = Header::decoder();
            let mut slice = header_bytes[..len].as_ref();
            decoder.push_bytes(&mut slice).unwrap();
            let err = decoder.end().unwrap_err();
            match len {
                0 => assert!(matches!(err.0, E::Version(_))),
                4 => assert!(matches!(err.0, E::PrevBlockhash(_))),
                36 => assert!(matches!(err.0, E::MerkleRoot(_))),
                68 => assert!(matches!(err.0, E::Time(_))),
                72 => assert!(matches!(err.0, E::Bits(_))),
                76 => assert!(matches!(err.0, E::Nonce(_))),
                _ => unreachable!(),
            }
            assert!(!err.to_string().is_empty());
            #[cfg(feature = "std")]
            assert!(std::error::Error::source(&err).is_some());
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn invalid_block_error() {
        #[cfg(feature = "std")]
        use std::error::Error as _;

        let variants = [
            InvalidBlockError::InvalidMerkleRoot,
            InvalidBlockError::InvalidWitnessCommitment,
            InvalidBlockError::NoTransactions,
            InvalidBlockError::InvalidCoinbase,
            InvalidBlockError::NoInputs,
            InvalidBlockError::NoOutputs,
        ];

        for variant in variants {
            assert!(!variant.to_string().is_empty());
            #[cfg(feature = "std")]
            assert!(variant.source().is_none());
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn version_decoder_error() {
        let err = VersionDecoder::new().end().unwrap_err();
        assert!(!err.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn parse_block_error() {
        let err = Block::from_str("00").unwrap_err();
        assert!(!err.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn parse_header_error() {
        let err = Header::from_str("00").unwrap_err();
        assert!(!err.to_string().is_empty());
        #[cfg(feature = "std")]
        assert!(std::error::Error::source(&err).is_some());
    }

    /// A type that has a `Block` field and a `Header` field.
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    #[cfg(feature = "serde")]
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Adt {
        #[serde(with = "encoding::serde_as_consensus")]
        header: Header,
        #[serde(with = "encoding::serde_as_consensus")]
        block: Block,
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    #[cfg(feature = "serde")]
    fn can_serde_as_consensus_json() {
        let orig = Adt { header: dummy_header(), block: dummy_block() };

        let json = serde_json::to_string(&orig).expect("failed to serialize");

        let want = "{\"header\":\"0100000099999999999999999999999999999999999999999999999999999999999999997777777777777777777777777777777777777777777777777777777777777777020000000300000004000000\",\"block\":\"01000000dcbadcbadcbadcbadcbadcbadcbadcbadcbadcbadcbadcbadcbadcbadcbadcbaabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd10c2e3674e61bc00000400000101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff025151ffffffff0101000000000000000091500b00\"}";
        assert_eq!(json, want);

        let roundtrip: Adt = serde_json::from_str(&json).expect("failed to deserialize");
        assert_eq!(roundtrip, orig);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    #[cfg(feature = "serde")]
    fn can_serde_as_consensus_bincode() {
        let orig = Adt { header: dummy_header(), block: dummy_block() };

        // Bincode is non-human-readable, so it should use bytes
        let bytes = bincode::serialize(&orig).expect("failed to serialize");

        let roundtrip: Adt = bincode::deserialize(&bytes).expect("failed to deserialize");
        assert_eq!(roundtrip, orig);
    }

    #[test]
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    fn block_version() {
        let block = hex!("ffffff7f0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
        let decode: Result<Block<Unchecked>, _> = encoding::decode_from_slice(&block);
        assert!(decode.is_ok());

        let real_decode = decode.unwrap().assume_checked(None);
        assert_eq!(real_decode.header().version, Version::from_consensus(2_147_483_647));

        let block2 = hex!("000000800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
        let decode2: Result<Block<Unchecked>, _> = encoding::decode_from_slice(&block2);
        assert!(decode2.is_ok());
        let real_decode2 = decode2.unwrap().assume_checked(None);
        assert_eq!(real_decode2.header().version, Version::from_consensus(-2_147_483_648));
    }
}
