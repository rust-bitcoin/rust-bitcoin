// SPDX-License-Identifier: CC0-1.0

//! Bitcoin key expression and deterministic derivation
//!
//! This library provides types and functionality for key expressions and deterministic key
//! derivation.

#![no_std]
// Experimental features we need.
#![doc(test(attr(warn(unused))))]
// Coding conventions.
#![warn(deprecated_in_future)]
#![warn(missing_docs)]
#![allow(clippy::trivially_copy_pass_by_ref)] // https://github.com/rust-bitcoin/rust-bitcoin/issues/7186

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

/// Re-export the `bitcoin-crypto` crate.
pub extern crate crypto;

extern crate hashes;

extern crate hex;

pub use crypto::secp256k1;

#[cfg(feature = "serde")]
extern crate serde;

// Pull in shared macros from include
// The impl_array_newtype_stringify requires crate::serde, $crate::hex and
// crate::hashes to exist.
include!("../include/array_newtype.rs");

include!("../include/newtype.rs");

pub mod bip32;
#[cfg(feature = "alloc")]
mod key_expression;

#[cfg(feature = "alloc")]
#[doc(inline)]
pub use self::key_expression::{ParsePublicKeyExpressionError, PublicKeyExpression};
