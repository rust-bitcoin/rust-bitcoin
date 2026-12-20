// SPDX-License-Identifier: CC0-1.0

//! Bitcoin key expression and deterministic derivation
//!
//! This library provides types and functionality for key expressions and deterministic key
//! derivation.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg, cfg_version))]
// Experimental features we need.
#![doc(test(attr(warn(unused))))]
// Coding conventions.
#![warn(deprecated_in_future)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "arbitrary")]
pub extern crate arbitrary;
pub extern crate base58;
/// Re-export the `bitcoin-crypto` crate.
pub extern crate crypto;
pub extern crate hashes;
pub extern crate hex;
pub extern crate network;

pub use crypto::secp256k1;

#[cfg(feature = "serde")]
pub extern crate serde;

// Pull in shared macros from include
// The impl_array_newtype_stringify requires crate::serde, $crate::hex and
// crate::hashes to exist.
include!("../include/array_newtype.rs");

include!("../include/newtype.rs");

pub mod bip32;
#[cfg(feature = "alloc")]
mod key_expression;
#[cfg(feature = "alloc")]
mod secret_key_expression;

#[cfg(feature = "alloc")]
#[doc(inline)]
pub use self::key_expression::{
    KeyExpressionWildcard, ParsePublicKeyExpressionError, PublicKeyExpression,
};
#[cfg(feature = "alloc")]
#[doc(inline)]
pub use self::secret_key_expression::{
    ParseSecretKeyExpressionError, SecretKeyExpression, ToPublicKeyExpressionError,
};
