// SPDX-License-Identifier: CC0-1.0

//! # Rust Bitcoin Cryptography

#![no_std]
// Experimental features we need.
#![doc(test(attr(warn(unused))))]
// Coding conventions.
#![warn(deprecated_in_future)]
#![warn(missing_docs)]
#![allow(clippy::trivially_copy_pass_by_ref)] // https://github.com/rust-bitcoin/rust-bitcoin/issues/7186
#![allow(clippy::wrong_self_convention)] // https://github.com/rust-bitcoin/rust-bitcoin/issues/7186
#![allow(clippy::enum_variant_names)] // https://github.com/rust-bitcoin/rust-bitcoin/issues/7186

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "hex")]
pub extern crate hex;

#[cfg(feature = "arbitrary")]
pub extern crate arbitrary;
pub extern crate base58;
pub extern crate hashes;
pub extern crate network;
pub extern crate secp256k1;
#[cfg(feature = "serde")]
pub extern crate serde;

pub mod ecdsa;
pub mod key;
#[cfg(feature = "serde")]
mod serde_util;
pub mod sighash;
pub mod taproot;

#[doc(inline)]
pub use self::key::{FullPublicKey, Keypair, LegacyPublicKey, PrivateKey, XOnlyPublicKey};

include!("../include/newtype.rs"); // Explained in `REPO_DIR/docs/README.md`.
#[cfg(feature = "alloc")]
include!("../include/asref_push_bytes.rs");

// Encapsulation module for the `PushBytes` code to be removed before 1.0.
#[cfg(feature = "alloc")]
mod push_bytes {
    use core::borrow::Borrow;

    use primitives::script::{PushBytes, PushBytesBuf};

    use super::key::{PubkeyHash, SerializedLegacyPublicKey, WPubkeyHash};

    impl AsRef<PushBytes> for super::ecdsa::SerializedSignature {
        #[inline]
        fn as_ref(&self) -> &PushBytes {
            <&PushBytes>::try_from(<Self as AsRef<[u8]>>::as_ref(self))
                .expect("max length 73 bytes is valid")
        }
    }

    impl AsRef<PushBytes> for super::taproot::SerializedSignature {
        #[inline]
        fn as_ref(&self) -> &PushBytes {
            <&PushBytes>::try_from(<Self as AsRef<[u8]>>::as_ref(self))
                .expect("max length 65 bytes is valid")
        }
    }

    crate::impl_asref_push_bytes!(PubkeyHash, WPubkeyHash);

    impl AsRef<PushBytes> for SerializedLegacyPublicKey {
        fn as_ref(&self) -> &PushBytes { self.borrow() }
    }

    impl Borrow<PushBytes> for SerializedLegacyPublicKey {
        fn borrow(&self) -> &PushBytes { <&PushBytes>::try_from(&**self).expect("65 <= u32::MAX") }
    }
}
