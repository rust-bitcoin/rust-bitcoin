// SPDX-License-Identifier: CC0-1.0

//! # Rust Bitcoin Primitive Types
//!
//! Primitive data types that are used throughout the [`rust-bitcoin`] ecosystem.
//!
//! If you are using `rust-bitcoin` then you do not need to access this crate directly. Everything
//! here is re-exported in `rust-bitcoin` at the same path.
//!
//! This crate can be used in a no-std environment but a lot of the functionality requires an
//! allocator i.e., requires the `alloc` feature to be enabled.
//!
//! ## Features
//!
//! * `std` (default) - turns on `std` integration, mainly the `std::error::Error` trait. Implies
//!   `alloc`.
//! * `alloc` - turns on the types that require an allocator, such as `Transaction`, `Block`,
//!   `Witness` and the script types.
//! * `hex` (default) - turns on parsing and formatting types as hex strings.
//! * `serde` - causes the crate to depend on `serde` and provide support for serializing and
//!   deserializing its types. Implies `alloc` and `hex`.
//! * `arbitrary` - causes the crate to depend on `arbitrary` and implement the `Arbitrary` trait.
//!
//! ### serde
//!
//! The consensus encodable types ([`Block`], [`block::Header`], [`Transaction`], [`TxIn`], and
//! [`TxOut`]) deliberately do not implement serde traits. Instead, they can be de/serialized with
//! the [`encoding::serde_as_consensus`] module.
//!
//! ```rust
//! # #[cfg(feature = "serde")] {
//! use serde::{Deserialize, Serialize};
//! use bitcoin_primitives::Transaction;
//!
//! #[derive(Serialize, Deserialize)]
//! struct Foo {
//!    #[serde(with = "bitcoin_primitives::encoding::serde_as_consensus")]
//!    tx: Transaction,
//! }
//! # }
//! ```
//!
//! ## MSRV
//!
//! This crate supports Rust 1.74, however some of its dependencies may not do so or may require
//! pinning. Similarly, some features may require newer Rust version (implicitly or explicitly).
//!
//! ## Policy
//!
//! Our MSRV policy is to only bump MSRV to the one that is available on the latest Debian stable
//! and is at least two years old. However, we will try to be even more conservative when practical
//! given this crate is very widely used.
//!
//! [`rust-bitcoin`]: <https://github.com/rust-bitcoin/rust-bitcoin>

#![no_std]
// Coding conventions.
#![warn(missing_docs)]
#![warn(deprecated_in_future)]
#![doc(test(attr(warn(unused))))]
// Package-specific lint overrides.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "arbitrary")]
pub extern crate arbitrary;
pub extern crate encoding;
pub extern crate hashes;
#[cfg(feature = "hex")]
pub extern crate hex;
#[cfg(feature = "serde")]
pub extern crate serde;
pub extern crate units;

mod hash_types;

pub mod block;
pub mod merkle_tree;
pub mod opcodes;
#[cfg(feature = "alloc")]
pub mod script;
pub mod transaction;
#[cfg(feature = "alloc")]
pub mod witness;
pub mod witness_version;

#[cfg(feature = "hex")]
mod hex_codec;

#[doc(inline)]
pub use units::{
    amount::{self, Amount, SignedAmount},
    block::{BlockHeight, BlockHeightInterval, BlockMtp, BlockMtpInterval},
    fee_rate::{self, FeeRate},
    locktime::{self, absolute, relative},
    parse_int,
    pow::{self, CompactTarget, Target, Work},
    result::{self, NumOpResult},
    sequence::{self, Sequence},
    time::{self, BlockTime},
    weight::{self, Weight},
};

#[deprecated(since = "1.0.0-rc.0", note = "use `BlockHeightInterval` instead")]
#[doc(hidden)]
pub type BlockInterval = BlockHeightInterval;

#[doc(inline)]
#[cfg(feature = "alloc")]
pub use self::{
    block::{
        Block, Checked as BlockChecked, Unchecked as BlockUnchecked, Validation as BlockValidation,
    },
    script::{
        RedeemScript, RedeemScriptBuf, ScriptCode, ScriptPubKey, ScriptPubKeyBuf, ScriptSig,
        ScriptSigBuf, SignetBlockScript, SignetBlockScriptBuf, TapScript, TapScriptBuf,
        WitnessScript, WitnessScriptBuf,
    },
    transaction::{Transaction, TxIn, TxOut},
    witness::Witness,
};
#[doc(inline)]
pub use self::{
    block::{BlockHash, Header as BlockHeader, Version as BlockVersion, WitnessCommitment},
    transaction::{OutPoint, Txid, Version as TransactionVersion, Wtxid},
};

#[rustfmt::skip]
#[allow(unused_imports)]
mod prelude {
    #[cfg(feature = "alloc")]
    pub use alloc::collections::{BTreeMap, BTreeSet, btree_map, BinaryHeap};

    #[cfg(feature = "alloc")]
    pub use alloc::{string::{String, ToString}, vec::Vec, boxed::Box, borrow::{Borrow, BorrowMut, Cow, ToOwned}, slice, rc};

    #[cfg(feature = "alloc")]
    #[cfg(target_has_atomic = "ptr")]
    pub use alloc::sync;
}

// If alloc is disabled we still want to re-export the script hashes so
// no-alloc users can get at them from the same path as alloc users.
#[cfg(not(feature = "alloc"))]
pub mod script {
    //! Bitcoin scripts.

    #[doc(inline)]
    pub use crate::hash_types::{ScriptHash, WScriptHash};
}

#[cfg(feature = "alloc")]
use encoding::Encoder;
#[cfg(feature = "alloc")]
use internals::array_vec::ArrayVec;

/// Largest compact size Bitcoin Core accepts (`MAX_SIZE`).
///
/// Data larger than this can never be decoded by a node, so building it is a bug.
#[cfg(feature = "alloc")]
pub(crate) const MAX_COMPACT_SIZE: usize = 0x0200_0000;

// Encode a compact size to a slice without allocating
#[inline]
#[cfg(feature = "alloc")]
pub(crate) fn compact_size_encode(value: usize) -> ArrayVec<u8, 9> {
    let encoder = encoding::CompactSizeEncoder::new(value);
    ArrayVec::from_slice(encoder.current_chunk())
}

#[cfg(feature = "alloc")]
include!("../include/newtype.rs"); // Explained in `REPO_DIR/docs/README.md`.
include!("../include/decoder_newtype.rs"); // decoder_newtype! macro
#[cfg(feature = "alloc")]
include!("../include/asref_push_bytes.rs"); // impl_asref_push_bytes! macro
