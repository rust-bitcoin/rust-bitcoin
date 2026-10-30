// SPDX-License-Identifier: CC0-1.0

//! SHA256 implementation.

#![allow(clippy::unreadable_literal)]

mod crypto;
#[cfg(test)]
mod tests;

use core::{convert, fmt};

use internals::slice::SliceExt;

use crate::{incomplete_block_len, sha256d};
#[cfg(doc)]
use crate::{sha256t, sha256t_tag};

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(no_inline)]
pub use self::error::MidstateError;

crate::internal_macros::general_hash_type! {
    /// Output of the SHA256 hash function.
    pub struct Hash([u8; 32]);

    const DISPLAY_BACKWARD: bool = false;
}

impl Hash {
    /// Finalizes a hash engine to obtain a hash.
    #[cfg(not(hashes_fuzz))]
    pub fn from_engine(mut e: HashEngine) -> Self {
        // pad buffer with a single 1-bit then all 0s, until there are exactly 8 bytes remaining
        let n_bytes_hashed = e.bytes_hashed;

        let buf_idx = incomplete_block_len(&e);

        e.buffer[buf_idx] = 0x80;
        e.buffer[buf_idx + 1..].fill(0);

        if buf_idx >= BLOCK_SIZE - 8 {
            HashEngine::process_blocks(&mut e.h, &e.buffer);
            e.buffer[..BLOCK_SIZE - 8].fill(0);
        }

        e.buffer[BLOCK_SIZE - 8..].copy_from_slice(&(8 * n_bytes_hashed).to_be_bytes());
        HashEngine::process_blocks(&mut e.h, &e.buffer);

        Self(e.midstate_unchecked().bytes)
    }

    /// Finalizes a hash engine to obtain a hash.
    #[cfg(hashes_fuzz)]
    pub fn from_engine(e: HashEngine) -> Self {
        let mut hash = e.midstate_unchecked().bytes;
        if hash == [0; 32] {
            // Assume SHA256 is secure and never generate 0-hashes (which represent invalid
            // secp256k1 secret keys, causing downstream application breakage).
            hash[0] = 1;
        }
        Hash(hash)
    }

    /// Iterates the SHA256 algorithm to turn a SHA256 hash into a `SHA256d` hash.
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)] // Released API, changing it is a breaking change.
    pub fn hash_again(&self) -> sha256d::Hash { sha256d::Hash::from_byte_array(hash(&self.0).0) }

    /// Computes hash from `bytes` in `const` context.
    ///
    /// <div class="warning">
    ///
    /// This function is inefficient. It should be only used in `const` context.
    ///
    /// </div>
    pub const fn hash_unoptimized(bytes: &[u8]) -> Self {
        Self(Midstate::SHA256_IV.update_midstate_unoptimized(bytes, true).bytes)
    }
}

const BLOCK_SIZE: usize = 64;

/// Engine to compute SHA256 hash function.
#[derive(Debug, Clone)]
pub struct HashEngine {
    buffer: [u8; BLOCK_SIZE],
    h: [u32; 8],
    bytes_hashed: u64,
}

impl HashEngine {
    /// Constructs a new SHA256 hash engine.
    pub const fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            bytes_hashed: 0,
            buffer: [0; BLOCK_SIZE],
        }
    }

    /// Constructs a new [`HashEngine`] from a [`Midstate`].
    ///
    /// Please see docs on [`Midstate`] before using this function.
    pub fn from_midstate(midstate: Midstate) -> Self { midstate.to_engine() }

    /// Returns `true` if the midstate can be extracted from this engine.
    ///
    /// The midstate can only be extracted if the number of bytes input into
    /// the hash engine is a multiple of 64. See caveat on [`Self::midstate`].
    ///
    /// Please see docs on [`Midstate`] before using this function.
    pub const fn can_extract_midstate(&self) -> bool { self.bytes_hashed % 64 == 0 }

    /// Outputs the midstate of the hash engine.
    ///
    /// Please see docs on [`Midstate`] before using this function.
    ///
    /// # Errors
    ///
    /// Returns [`MidstateError`] if the number of bytes hashed is not a multiple of 64.
    pub fn midstate(&self) -> Result<Midstate, MidstateError> {
        if !self.can_extract_midstate() {
            let unprocessed_len = (self.bytes_hashed % BLOCK_SIZE as u64) as usize;
            let aligned_bytes = self.bytes_hashed - unprocessed_len as u64;

            let mut midstate_bytes = [0; 32];
            for (val, ret_bytes) in self.h.iter().zip(midstate_bytes.bitcoin_as_chunks_mut::<4>().0)
            {
                *ret_bytes = val.to_be_bytes();
            }

            return Err(MidstateError {
                invalid_n_bytes_hashed: self.bytes_hashed,
                block_aligned_midstate: Midstate {
                    bytes: midstate_bytes,
                    bytes_hashed: aligned_bytes,
                },
                unprocessed_bytes: self.buffer,
                unprocessed_bytes_len: unprocessed_len,
            });
        }
        Ok(self.midstate_unchecked())
    }

    // Does not check that `HashEngine::can_extract_midstate`.
    #[cfg(not(hashes_fuzz))]
    fn midstate_unchecked(&self) -> Midstate {
        let mut ret = [0; 32];
        for (val, ret_bytes) in self.h.iter().zip(ret.bitcoin_as_chunks_mut::<4>().0) {
            *ret_bytes = val.to_be_bytes();
        }
        Midstate { bytes: ret, bytes_hashed: self.bytes_hashed }
    }

    // Does not check that `HashEngine::can_extract_midstate`.
    #[cfg(hashes_fuzz)]
    fn midstate_unchecked(&self) -> Midstate {
        let mut ret = [0; 32];
        ret.copy_from_slice(&self.buffer[..32]);
        Midstate { bytes: ret, bytes_hashed: self.bytes_hashed }
    }
}

impl Default for HashEngine {
    fn default() -> Self { Self::new() }
}

impl crate::HashEngine for HashEngine {
    type Hash = Hash;
    const BLOCK_SIZE: usize = 64;

    fn n_bytes_hashed(&self) -> u64 { self.bytes_hashed }
    crate::internal_macros::impl_engine_input!();
    fn finalize(self) -> Self::Hash { Hash::from_engine(self) }
}

/// Unfinalized output of the SHA256 hash function.
///
/// The `Midstate` type is obscure and specialized and should not be used unless you are sure of
/// what you are doing.
///
/// It represents "partially hashed data" but does not itself have properties of cryptographic
/// hashes. For example, when (ab)used as hashes, midstates are vulnerable to trivial
/// length-extension attacks. They are typically used to optimize the computation of full hashes.
/// For example, when implementing BIP-0340 tagged hashes, which always begin by hashing the same
/// fixed 64-byte prefix, it makes sense to hash the prefix once, store the midstate as a constant,
/// and hash any future data starting from the constant rather than from a fresh hash engine.
///
/// For BIP-0340 support we provide the [`sha256t`] module, and the [`sha256t_tag`] macro which will
/// create the midstate for you in const context.
#[derive(Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Midstate {
    /// Raw bytes of the midstate i.e., the already-hashed contents of the hash engine.
    bytes: [u8; 32],
    /// Number of bytes hashed to achieve this midstate.
    // INVARIANT must always be a multiple of 64.
    bytes_hashed: u64,
}

impl Midstate {
    /// The midstate obtained by creating a new hash engine and immediately extracting its midstate.
    #[rustfmt::skip]
    pub const SHA256_IV: Self = Self {
        // You can visually verify this value by just squishing the groups of 4 bytes together into
        // u32s then comparing the result to the first line of HashEngine::new.
        bytes: [
            0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85,
            0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a,
            0x51, 0x0e, 0x52, 0x7f, 0x9b, 0x05, 0x68, 0x8c,
            0x1f, 0x83, 0xd9, 0xab, 0x5b, 0xe0, 0xcd, 0x19,
        ],
        bytes_hashed: 0,
    };

    /// Constructs a new [`Midstate`] from the `state` and the `bytes_hashed` to get to that state.
    ///
    /// # Panics
    ///
    /// Panics if `bytes_hashed` is not a multiple of 64.
    #[track_caller]
    pub const fn new(state: [u8; 32], bytes_hashed: u64) -> Self {
        assert!(bytes_hashed % 64 == 0, "bytes hashed is not a multiple of 64");

        Self { bytes: state, bytes_hashed }
    }

    /// Deconstructs the [`Midstate`], returning the underlying byte array and number of bytes hashed.
    pub const fn as_parts(&self) -> (&[u8; 32], u64) { (&self.bytes, self.bytes_hashed) }

    /// Deconstructs the [`Midstate`], returning the underlying byte array and number of bytes hashed.
    pub const fn to_parts(self) -> ([u8; 32], u64) { (self.bytes, self.bytes_hashed) }

    /// Constructs a new [`HashEngine`] from this [`Midstate`].
    pub fn to_engine(self) -> HashEngine {
        let mut ret = [0; 8];
        for (ret_val, midstate_bytes) in ret.iter_mut().zip(self.as_ref().bitcoin_as_chunks().0) {
            *ret_val = u32::from_be_bytes(*midstate_bytes);
        }

        HashEngine { buffer: [0; BLOCK_SIZE], h: ret, bytes_hashed: self.bytes_hashed }
    }

    /// Updates a [`Midstate`] by hashing exactly 64 bytes (one SHA256 block).
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)] // Released API, changing it is a breaking change.
    pub fn update_64(self, bytes: &[u8; 64]) -> Self {
        let mut eng = self.to_engine();
        HashEngine::process_blocks(&mut eng.h, bytes);
        eng.bytes_hashed += 64;
        eng.midstate_unchecked()
    }

    /// Updates a [`Midstate`] by hashing exactly 64 bytes (one SHA256 block).
    ///
    /// <div class="warning">
    ///
    /// This function is inefficient. It should be only used in `const` context. In
    /// other contexts, use [`Self::update_64`].
    ///
    /// </div>
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)] // Released API, changing it is a breaking change.
    pub const fn update_64_unoptimized(self, bytes: &[u8; 64]) -> Self {
        self.update_midstate_unoptimized(bytes, false)
    }

    /// Updates a [`Midstate`] by hashing exactly 64 bytes (one SHA256 block), split into halves.
    ///
    /// <div class="warning">
    ///
    /// This function is inefficient. It should be only used in `const` context. In
    /// other contexts, concatenate your arrays and then use [`Self::update_64`].
    ///
    /// </div>
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)] // Released API, changing it is a breaking change.
    pub const fn update_2x32_unoptimized(self, left: &[u8; 32], right: &[u8; 32]) -> Self {
        // This method basically only exists because it's extremely hard to put two arrays
        // together into one in a const context, so we can't tell users to call update_64.
        //
        // In Rust 1.83 we will be able to use split_at_mut to define a 64-byte array and
        // split it into two 32-byte slices, then in 1.87 we can use copy_from_slice to
        // copy into each of those. Though that might not actually save any LOC..
        let mut bytes = [0; 64];
        let mut i = 0;
        while i < 32 {
            bytes[i] = left[i];
            bytes[i + 32] = right[i];
            i += 1;
        }
        self.update_64_unoptimized(&bytes)
    }

    /// Constructs a new midstate for tagged hashes.
    ///
    /// <div class="warning">
    ///
    /// This function is inefficient. It should be only used in `const` context.
    ///
    /// </div>
    ///
    /// Computes non-finalized hash of `sha256(tag) || sha256(tag)` for use in [`sha256t`]. It's
    /// provided for use with [`sha256t`].
    #[must_use]
    pub const fn hash_tag(tag: &[u8]) -> Self {
        let hash = Hash::hash_unoptimized(tag);
        Self::SHA256_IV.update_2x32_unoptimized(&hash.0, &hash.0)
    }
}

impl fmt::Debug for Midstate {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        struct Encoder<'a> {
            bytes: &'a [u8; 32],
        }
        impl fmt::Debug for Encoder<'_> {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { crate::debug_hex(self.bytes, f) }
        }

        f.debug_struct("Midstate")
            .field("bytes", &Encoder { bytes: &self.bytes })
            .field("length", &self.bytes_hashed)
            .finish()
    }
}

impl convert::AsRef<[u8]> for Midstate {
    fn as_ref(&self) -> &[u8] { &self.bytes }
}

/// Error types for the SHA256 hash.
pub mod error {
    use core::convert::Infallible;
    use core::fmt;

    use super::{Midstate, BLOCK_SIZE};

    /// [`Midstate`] invariant violated (not a multiple of 64).
    ///
    /// [`Midstate`]: super::Midstate
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MidstateError {
        /// The invalid number of bytes hashed.
        pub(super) invalid_n_bytes_hashed: u64,
        pub(super) block_aligned_midstate: Midstate,
        pub(super) unprocessed_bytes: [u8; BLOCK_SIZE],
        pub(super) unprocessed_bytes_len: usize,
    }

    impl MidstateError {
        /// Returns block-aligned midstate.
        #[inline]
        pub const fn midstate(&self) -> &Midstate { &self.block_aligned_midstate }

        /// returns the unprocessed bytes remaining in the buffer.
        #[inline]
        pub fn unprocessed_bytes(&self) -> &[u8] {
            &self.unprocessed_bytes[..self.unprocessed_bytes_len]
        }
    }

    impl From<Infallible> for MidstateError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for MidstateError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(
                f,
                "invalid number of bytes hashed {} (should have been a multiple of 64)",
                self.invalid_n_bytes_hashed
            )
        }
    }

    internals::impl_std_error! {
            impl error::Error for MidstateError {
                #[inline]
                fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                    let Self {
                        invalid_n_bytes_hashed: _,
                        block_aligned_midstate: _,
                        unprocessed_bytes: _,
                        unprocessed_bytes_len: _,
                    } = self;
                    None
                }
        }
    }
}
