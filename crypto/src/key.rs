// SPDX-License-Identifier: CC0-1.0

//! Bitcoin keys.
//!
//! This module provides keys used in Bitcoin that can be roundtrip
//! (de)serialized.

#[cfg(feature = "alloc")]
use alloc::string::{String, ToString as _};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::str::FromStr;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use hashes::hash160;
#[cfg(feature = "hex")]
use hex::DisplayHex;
use internals::array::ArrayExt;
use internals::array_vec::ArrayVec;
use network::NetworkKind;
#[cfg(feature = "rand")]
#[cfg(feature = "std")]
pub use secp256k1::rand;

use self::error::FromSecretBytesErrorInner;
#[cfg(feature = "hex")]
use crate::hex::{self, DecodeFixedLengthBytesError};
use crate::{ecdsa, taproot};

#[rustfmt::skip]                // Keep public re-exports separate.
pub use secp256k1::{constants, Parity};
#[doc(no_inline)]
pub use self::error::{
    FromSecretBytesError, FromSliceError, FromWifError, InvalidAddressVersionError,
    InvalidPublicKeyError, InvalidWifCompressionFlagError, ParseKeypairError,
    ParseXOnlyPublicKeyError, TweakXOnlyPublicKeyError, UncompressedPublicKeyError, VerifyError,
};
#[cfg(feature = "hex")]
#[doc(no_inline)]
pub use self::error::{ParseFullPublicKeyError, ParsePublicKeyError};
pub use self::full_public_key::FullPublicKey;
pub use self::keypair::Keypair;
pub use self::legacy_public_key::LegacyPublicKey;
pub use self::private_key::PrivateKey;
pub use self::serialized_legacy_public_key::SerializedLegacyPublicKey;
pub use self::serialized_x_only_public_key::SerializedXOnlyPublicKey;
pub use self::tweaked_keypair::TweakedKeypair;
pub use self::tweaked_public_key::TweakedPublicKey;
pub use self::x_only_public_key::XOnlyPublicKey;

mod x_only_public_key {
    use secp256k1::Parity;

    /// A Bitcoin Schnorr X-only public key used for BIP-0340 signatures.
    ///
    /// This type also holds the parity of the full public key.
    ///
    /// This type does not implement `serde` traits, since the x-only encoding does not include
    /// the parity. Use one of the modules in `key::x_only_serde` instead.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct XOnlyPublicKey {
        inner: secp256k1::XOnlyPublicKey,
        parity: Parity,
    }

    impl XOnlyPublicKey {
        /// Constructs a new x-only public key from the provided secp256k1 x-only public key.
        #[inline]
        pub fn from_secp(key: impl Into<secp256k1::XOnlyPublicKey>, parity: Parity) -> Self {
            Self { inner: key.into(), parity }
        }

        /// Sets the parity of this [`XOnlyPublicKey`].
        ///
        /// This returns a new `XOnlyPublicKey` with the same inner value, but the given parity.
        #[inline]
        #[must_use]
        pub fn with_parity(self, parity: Parity) -> Self { Self { parity, ..self } }

        /// Returns the parity of this x-only public key.
        #[inline]
        pub fn parity(&self) -> Parity { self.parity }

        /// Returns the inner secp256k1 x-only public key.
        #[inline]
        pub(super) fn to_inner(self) -> secp256k1::XOnlyPublicKey { self.inner }

        /// Returns the inner secp256k1 x-only public key.
        #[inline]
        #[deprecated(since = "0.1.0", note = "use `to_inner()` instead")]
        pub fn into_inner(self) -> secp256k1::XOnlyPublicKey { self.to_inner() }
    }
}

mod keypair {
    #[cfg(feature = "serde")]
    use serde::{Deserialize, Serialize};

    /// A Bitcoin secret and public key pair.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
    pub struct Keypair(secp256k1::Keypair);

    impl Keypair {
        /// Constructs a keypair from a provided secp256k1 keypair.
        #[inline]
        pub fn from_secp(keypair: impl Into<secp256k1::Keypair>) -> Self { Self(keypair.into()) }

        /// Returns a reference to the inner [`secp256k1::Keypair`].
        #[inline]
        pub(super) fn as_inner(&self) -> &secp256k1::Keypair { &self.0 }
    }

    impl Drop for Keypair {
        #[inline]
        fn drop(&mut self) { self.0.non_secure_erase(); }
    }
}

mod legacy_public_key {
    /// A Bitcoin ECDSA public key.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct LegacyPublicKey {
        /// Whether this public key should be serialized as compressed.
        compressed: bool,
        /// The actual ECDSA key.
        inner: secp256k1::PublicKey,
    }

    impl LegacyPublicKey {
        /// Constructs a new compressed ECDSA public key from the provided secp256k1 public key.
        #[inline]
        pub fn from_secp(key: impl Into<secp256k1::PublicKey>) -> Self {
            Self { compressed: true, inner: key.into() }
        }

        /// Constructs a new uncompressed (legacy) ECDSA public key from the provided secp256k1 public
        /// key.
        #[inline]
        pub fn from_secp_uncompressed(key: impl Into<secp256k1::PublicKey>) -> Self {
            Self { compressed: false, inner: key.into() }
        }

        /// Sets the compressedness of this [`LegacyPublicKey`].
        ///
        /// This returns a new `LegacyPublicKey` with the same inner value, but the given
        /// compressedness.
        #[must_use]
        pub fn with_compressedness(self, compressed: bool) -> Self {
            Self { compressed, inner: self.to_inner() }
        }

        /// Returns the inner secp256k1 public key.
        #[inline]
        pub(super) fn to_inner(self) -> secp256k1::PublicKey { self.inner }

        /// Returns whether this public key should be serialized as compressed.
        #[inline]
        pub fn compressed(&self) -> bool { self.compressed }
    }
}

mod full_public_key {
    /// An always-compressed Bitcoin ECDSA public key.
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct FullPublicKey(secp256k1::PublicKey);

    impl FullPublicKey {
        /// Constructs a new compressed public key from the provided secp public key.
        #[inline]
        pub fn from_secp(inner: secp256k1::PublicKey) -> Self { Self(inner) }

        /// Returns the inner [`secp256k1::PublicKey`].
        #[inline]
        pub(super) fn to_inner(self) -> secp256k1::PublicKey { self.0 }
    }
}

mod private_key {
    /// A Bitcoin ECDSA private key.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PrivateKey {
        /// Whether this private key should be serialized as compressed.
        compressed: bool,
        /// The actual ECDSA key.
        inner: secp256k1::SecretKey,
    }

    impl PrivateKey {
        /// Constructs a new compressed ECDSA private key from the provided secp256k1 private key.
        #[inline]
        pub fn from_secp(key: secp256k1::SecretKey) -> Self {
            Self { compressed: true, inner: key }
        }

        /// Constructs a new uncompressed (legacy) ECDSA private key from the provided secp256k1
        /// private key.
        #[inline]
        pub fn from_secp_uncompressed(key: secp256k1::SecretKey) -> Self {
            Self { compressed: false, inner: key }
        }

        /// Returns a reference to the inner secp256k1 secret key.
        #[inline]
        pub(super) fn as_inner(&self) -> &secp256k1::SecretKey { &self.inner }

        /// Returns whether this private key should be serialized as compressed.
        #[inline]
        pub fn compressed(&self) -> bool { self.compressed }
    }

    impl Drop for PrivateKey {
        #[inline]
        fn drop(&mut self) { self.inner.non_secure_erase(); }
    }
}

mod tweaked_public_key {
    use super::{TweakedKeypair, XOnlyPublicKey};

    /// Tweaked BIP-0340 X-coord-only public key.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TweakedPublicKey(XOnlyPublicKey);

    impl TweakedPublicKey {
        /// Returns the [`TweakedPublicKey`] for `keypair`.
        #[inline]
        pub fn from_keypair(keypair: &TweakedKeypair) -> Self {
            Self(keypair.as_keypair().to_x_only_public_key())
        }

        /// Constructs a new [`TweakedPublicKey`] from a [`XOnlyPublicKey`]. No tweak is applied, consider
        /// calling `tap_tweak` on an [`UntweakedPublicKey`] instead of using this constructor.
        ///
        /// This method is dangerous and can lead to loss of funds if used incorrectly.
        /// Specifically, in multi-party protocols a peer can provide a value that allows them to steal.
        ///
        /// [`UntweakedPublicKey`]: super::UntweakedPublicKey
        #[inline]
        pub fn dangerous_assume_tweaked(key: XOnlyPublicKey) -> Self { Self(key) }

        /// Returns the underlying x-only public key.
        #[inline]
        pub fn to_x_only_public_key(self) -> XOnlyPublicKey { self.0 }

        /// Returns a reference to the underlying x-only public key.
        #[inline]
        pub fn as_x_only_public_key(&self) -> &XOnlyPublicKey { &self.0 }
    }
}

mod tweaked_keypair {
    #[cfg(feature = "serde")]
    use serde::{Deserialize, Serialize};

    use super::Keypair;

    /// Tweaked BIP-0340 key pair.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "rand")]
    /// # #[cfg(feature = "std")]
    /// # {
    /// # use bitcoin_crypto::key::{Keypair, TweakedKeypair, TweakedPublicKey};
    /// # let keypair = TweakedKeypair::dangerous_assume_tweaked(Keypair::generate());
    /// // There are various conversion methods available to get a tweaked pubkey from a tweaked keypair.
    /// let (_pk, _parity) = keypair.public_parts();
    /// let _pk = TweakedPublicKey::from_keypair(&keypair);
    /// let _pk = TweakedPublicKey::from(&keypair);
    /// # }
    /// ```
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
    #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
    #[cfg_attr(feature = "serde", serde(transparent))]
    pub struct TweakedKeypair(Keypair);

    impl TweakedKeypair {
        /// Constructs a new [`TweakedKeypair`] from a [`Keypair`]. No tweak is applied, consider
        /// calling `tap_tweak` on an [`UntweakedKeypair`](super::UntweakedKeypair) instead of using this constructor.
        ///
        /// This method is dangerous and can lead to loss of funds if used incorrectly.
        /// Specifically, in multi-party protocols a peer can provide a value that allows them to steal.
        #[inline]
        pub fn dangerous_assume_tweaked(pair: Keypair) -> Self { Self(pair) }

        /// Returns the underlying key pair.
        #[inline]
        pub fn into_keypair(self) -> Keypair { self.0 }

        /// Returns a reference to the underlying key pair.
        #[inline]
        pub fn as_keypair(&self) -> &Keypair { &self.0 }
    }
}

mod serialized_x_only_public_key {
    crate::transparent_newtype! {
        /// An array of bytes that's semantically an x-only public but was **not** validated.
        ///
        /// This can be useful when validation is not desired but semantics of the bytes should be
        /// preserved. The validation can still happen using `to_validated()` method.
        #[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct SerializedXOnlyPublicKey([u8; 32]);

        impl SerializedXOnlyPublicKey {
            /// Constructs a [`SerializedXOnlyPublicKey`] from a reference to similar bytes.
            pub fn from_bytes_ref(bytes: &_) -> Self;
        }
    }

    impl SerializedXOnlyPublicKey {
        /// Marks the supplied bytes as a serialized x-only public key.
        #[inline]
        pub const fn from_byte_array(bytes: [u8; 32]) -> Self { Self(bytes) }

        /// Returns the raw bytes.
        #[inline]
        pub const fn to_byte_array(self) -> [u8; 32] { self.0 }

        /// Returns a reference to the raw bytes.
        #[inline]
        pub const fn as_byte_array(&self) -> &[u8; 32] { &self.0 }
    }
}

mod serialized_legacy_public_key {
    use internals::array_vec::ArrayVec;

    /// A serialized form of `LegacyPublicKey`.
    ///
    /// This type contains the legacy public key serialized in either compressed or
    /// uncompressed form, without allocating and guaranteeing a maximum size of 65 bytes.
    /// The type implements the standard conversion traits so it behaves a lot like
    /// an array.
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
    pub struct SerializedLegacyPublicKey(ArrayVec<u8, 65>);

    impl SerializedLegacyPublicKey {
        #[inline]
        pub(crate) fn new_compressed(compressed: &[u8; 33]) -> Self {
            Self(ArrayVec::from_slice(compressed))
        }

        #[inline]
        pub(crate) fn new_uncompressed(uncompressed: &[u8; 65]) -> Self {
            Self(ArrayVec::from_slice(uncompressed))
        }
    }

    impl core::ops::Deref for SerializedLegacyPublicKey {
        type Target = [u8];

        #[inline]
        fn deref(&self) -> &Self::Target { &self.0 }
    }
}

impl AsRef<[u8]> for SerializedLegacyPublicKey {
    #[inline]
    fn as_ref(&self) -> &[u8] { self }
}

impl Borrow<[u8]> for SerializedLegacyPublicKey {
    #[inline]
    fn borrow(&self) -> &[u8] { self }
}

#[cfg(feature = "hex")]
impl fmt::Display for SerializedLegacyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::LowerHex::fmt(self, f) }
}

#[cfg(feature = "hex")]
impl fmt::LowerHex for SerializedLegacyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(&self.as_hex(), f)
    }
}

#[cfg(feature = "hex")]
impl fmt::UpperHex for SerializedLegacyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::UpperHex::fmt(&self.as_hex(), f)
    }
}

impl XOnlyPublicKey {
    /// Constructs an x-only public key from a keypair.
    ///
    /// Returns the x-only public key, with the relevant parity set from the full public key.
    #[inline]
    pub fn from_keypair(keypair: &Keypair) -> Self {
        let (xonly, parity) = secp256k1::XOnlyPublicKey::from_keypair(keypair.as_inner());
        Self::from_secp(xonly, parity)
    }

    /// Constructs an x-only public key from a 32-byte x-coordinate.
    ///
    /// # Errors
    ///
    /// Errors if the provided bytes don't represent a valid secp256k1 point x-coordinate.
    #[inline]
    pub fn from_byte_array(
        data: &[u8; constants::SCHNORR_PUBLIC_KEY_SIZE],
    ) -> Result<Self, ParseXOnlyPublicKeyError> {
        secp256k1::XOnlyPublicKey::from_byte_array(*data)
            .map(|key| Self::from_secp(key, Parity::Even))
            .map_err(|_| ParseXOnlyPublicKeyError::InvalidXCoordinate)
    }

    /// Serializes the x-only public key as a byte-encoded x coordinate value (32 bytes).
    #[inline]
    pub fn serialize(&self) -> ([u8; constants::SCHNORR_PUBLIC_KEY_SIZE], Parity) {
        (self.to_inner().to_byte_array(), self.parity())
    }

    /// Converts this x-only public key to a full public key.
    ///
    /// The [`FullPublicKey`] is constructed using the parity in this x-only public key.
    #[inline]
    pub fn to_public_key(self) -> FullPublicKey { self.to_inner().public_key(self.parity()).into() }

    /// Converts this x-only public key to a legacy public key.
    ///
    /// The [`LegacyPublicKey`] is constructed using the parity in this x-only public key.
    #[inline]
    pub fn to_legacy_public_key(self) -> LegacyPublicKey { self.to_public_key().into() }

    /// Verifies that a tweak produced by [`XOnlyPublicKey::add_tweak`] was computed correctly.
    ///
    /// Should be called on the original untweaked key. Takes the tweaked key with its output parity from
    /// [`XOnlyPublicKey::add_tweak`] as input.
    #[inline]
    pub fn tweak_add_check(&self, tweaked_key: &Self, tweak: secp256k1::Scalar) -> bool {
        self.to_inner().tweak_add_check(&tweaked_key.to_inner(), tweaked_key.parity(), tweak)
    }

    /// Tweaks an [`XOnlyPublicKey`] by adding the generator multiplied with the given tweak to it.
    ///
    /// # Returns
    ///
    /// The newly tweaked key. This key has its parity set according to the parity following the
    /// tweak. This key should be provided to `tweak_add_check` which can be used to verify a tweak
    /// more efficiently than regenerating it and checking equality.
    ///
    /// # Errors
    ///
    /// If the resulting key would be invalid.
    #[inline]
    pub fn add_tweak(&self, tweak: &secp256k1::Scalar) -> Result<Self, TweakXOnlyPublicKeyError> {
        match self.to_inner().add_tweak(tweak) {
            Ok((xonly, parity)) => Ok(Self::from_secp(xonly, parity)),
            Err(secp256k1::Error::InvalidTweak) => Err(TweakXOnlyPublicKeyError::BadTweak),
            Err(secp256k1::Error::InvalidParityValue(_)) =>
                Err(TweakXOnlyPublicKeyError::ParityError),
            Err(_) => Err(TweakXOnlyPublicKeyError::ResultKeyInvalid),
        }
    }

    /// Checks that `sig` is a valid Schnorr signature for `msg` using this public key.
    ///
    /// # Errors
    ///
    /// [`VerifyError`] if the signature is not valid for the given message and key.
    #[inline]
    pub fn verify(&self, msg: &[u8], sig: taproot::Signature) -> Result<(), VerifyError> {
        secp256k1::schnorr::verify(&sig.signature, msg, &self.to_inner()).map_err(|_| VerifyError)
    }

    /// Gets the hex representation of this type.
    #[cfg(feature = "alloc")]
    #[deprecated(since = "0.4.0", note = "use `format!(\"{var:x}\")` instead")]
    pub fn to_hex(&self) -> String { alloc::format!("{:x}", self) }
}

impl FromStr for XOnlyPublicKey {
    type Err = ParseXOnlyPublicKeyError;
    #[inline]
    fn from_str(s: &str) -> Result<Self, ParseXOnlyPublicKeyError> {
        secp256k1::XOnlyPublicKey::from_str(s)
            .map(Self::from)
            .map_err(|_| ParseXOnlyPublicKeyError::InvalidXCoordinate)
    }
}

impl From<secp256k1::XOnlyPublicKey> for XOnlyPublicKey {
    #[inline]
    fn from(pk: secp256k1::XOnlyPublicKey) -> Self { Self::from_secp(pk, Parity::Even) }
}

impl From<secp256k1::PublicKey> for XOnlyPublicKey {
    #[inline]
    fn from(pk: secp256k1::PublicKey) -> Self {
        let (xonly, parity) = pk.x_only_public_key();
        Self::from_secp(xonly, parity)
    }
}

impl From<LegacyPublicKey> for XOnlyPublicKey {
    #[inline]
    fn from(pk: LegacyPublicKey) -> Self { pk.to_inner().into() }
}

impl From<FullPublicKey> for XOnlyPublicKey {
    #[inline]
    fn from(pk: FullPublicKey) -> Self { pk.to_inner().into() }
}

impl From<TweakedPublicKey> for XOnlyPublicKey {
    #[inline]
    fn from(pair: TweakedPublicKey) -> Self { pair.to_x_only_public_key() }
}

impl fmt::LowerHex for XOnlyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.to_inner().fmt(f) }
}

impl fmt::Display for XOnlyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.to_inner().fmt(f) }
}

impl Keypair {
    /// Generates a new random key pair.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "rand")]
    /// # #[cfg(feature = "std")]
    /// # {
    /// use bitcoin_crypto::key::Keypair;
    ///
    /// let keypair = Keypair::generate();
    /// # }
    /// ```
    #[inline]
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    pub fn generate() -> Self {
        let kp = secp256k1::Keypair::new(&mut rand::rng());
        Self::from_secp(kp)
    }

    /// Constructs a [`Keypair`] from a [`PrivateKey`].
    #[inline]
    pub fn from_private_key(pk: &PrivateKey) -> Self {
        Self::from(secp256k1::Keypair::from_secret_key(pk.as_inner()))
    }

    /// Returns a compressed [`PrivateKey`] for this [`Keypair`].
    #[inline]
    pub fn to_private_key(&self) -> PrivateKey {
        PrivateKey::from_secp(secp256k1::SecretKey::from_keypair(self.as_inner()))
    }

    /// Returns the secret bytes for this [`Keypair`].
    #[inline]
    pub fn to_secret_bytes(&self) -> [u8; constants::SECRET_KEY_SIZE] {
        self.as_inner().to_secret_bytes()
    }

    /// Returns the [`FullPublicKey`] for this [`Keypair`].
    ///
    /// This is equivalent to using [`FullPublicKey::from_keypair`].
    #[inline]
    pub fn to_public_key(&self) -> FullPublicKey { FullPublicKey::from_keypair(self) }

    /// Returns the [`LegacyPublicKey`] for this [`Keypair`].
    ///
    /// This is equivalent to using [`LegacyPublicKey::from_keypair`].
    #[inline]
    pub fn to_legacy_public_key(&self) -> LegacyPublicKey { LegacyPublicKey::from_keypair(self) }

    /// Returns the [`XOnlyPublicKey`] for this [`Keypair`].
    ///
    /// This is equivalent to using [`XOnlyPublicKey::from_keypair`].
    #[inline]
    pub fn to_x_only_public_key(&self) -> XOnlyPublicKey { XOnlyPublicKey::from_keypair(self) }

    /// Schnorr sign a message slice with this keypair.
    ///
    /// If the `rand` and `std` features are enabled, this function will randomly seed auxiliary
    /// data. Otherwise, this will use no auxiliary data.
    #[inline]
    pub fn raw_bip340_sign(&self, msg: &[u8]) -> secp256k1::schnorr::Signature {
        #[cfg(not(all(feature = "rand", feature = "std")))]
        {
            secp256k1::schnorr::sign_no_aux_rand(msg, self.as_inner())
        }
        #[cfg(feature = "rand")]
        #[cfg(feature = "std")]
        {
            secp256k1::schnorr::sign(msg, self.as_inner())
        }
    }

    /// Schnorr sign a message slice with this keypair, using provided auxiliary random data.
    #[inline]
    pub fn raw_bip340_sign_with_aux_randomness(
        &self,
        msg: &[u8],
        aux_rand: &[u8; 32],
    ) -> secp256k1::schnorr::Signature {
        secp256k1::schnorr::sign_with_aux_rand(msg, self.as_inner(), aux_rand)
    }
}

impl FromStr for Keypair {
    type Err = ParseKeypairError;
    #[inline]
    fn from_str(s: &str) -> Result<Self, ParseKeypairError> {
        secp256k1::Keypair::from_str(s).map(Self::from).map_err(ParseKeypairError)
    }
}

impl From<secp256k1::Keypair> for Keypair {
    #[inline]
    fn from(pk: secp256k1::Keypair) -> Self { Self::from_secp(pk) }
}

impl From<PrivateKey> for Keypair {
    #[inline]
    fn from(pk: PrivateKey) -> Self { Self::from(&pk) }
}

impl From<&PrivateKey> for Keypair {
    #[inline]
    fn from(pk: &PrivateKey) -> Self { Self::from_private_key(pk) }
}

impl From<TweakedKeypair> for Keypair {
    #[inline]
    fn from(pair: TweakedKeypair) -> Self { pair.into_keypair() }
}

impl<'a> From<&'a TweakedKeypair> for &'a Keypair {
    #[inline]
    fn from(pair: &'a TweakedKeypair) -> Self { pair.as_keypair() }
}

impl LegacyPublicKey {
    /// Constructs a new compressed ECDSA public key from the provided generic secp256k1 public key.
    #[deprecated(since = "0.1.0", note = "use `from_secp` instead")]
    pub fn new(key: impl Into<secp256k1::PublicKey>) -> Self { Self::from_secp(key) }

    /// Constructs a new uncompressed (legacy) ECDSA public key from the provided generic secp256k1
    /// public key.
    #[deprecated(since = "0.1.0", note = "use `from_secp_uncompressed` instead")]
    pub fn new_uncompressed(key: impl Into<secp256k1::PublicKey>) -> Self {
        Self::from_secp_uncompressed(key)
    }

    /// Serializes the public key to bytes.
    #[inline]
    pub fn serialize(self) -> SerializedLegacyPublicKey {
        if self.compressed() {
            SerializedLegacyPublicKey::new_compressed(&self.serialize_compressed())
        } else {
            SerializedLegacyPublicKey::new_uncompressed(&self.serialize_uncompressed())
        }
    }

    /// Serializes the key as a byte-encoded pair of values.
    ///
    /// This function serializes the key in compressed form, where the y-coordinate is
    /// represented by only a single bit, as x determines it up to one bit.
    ///
    /// If you want to serialize while considering the compressedness of this key,
    /// use [`serialize`] instead.
    ///
    /// [`serialize`]: LegacyPublicKey::serialize
    #[inline]
    pub fn serialize_compressed(&self) -> [u8; 33] { self.to_inner().serialize() }

    /// Serializes the key as a byte-encoded pair of values, in uncompressed form.
    ///
    /// If you want to serialize while considering the compressedness of this key,
    /// use [`serialize`] instead.
    ///
    /// [`serialize`]: LegacyPublicKey::serialize
    #[inline]
    pub fn serialize_uncompressed(&self) -> [u8; 65] { self.to_inner().serialize_uncompressed() }

    /// Returns the Bitcoin 160-bit hash of the public key.
    #[inline]
    pub fn pubkey_hash(&self) -> PubkeyHash { PubkeyHash(hash160::Hash::hash(&self.serialize())) }

    /// Returns the Bitcoin 160-bit hash of the public key for witness program
    ///
    /// # Errors
    ///
    /// Errors if this key is not compressed.
    #[inline]
    pub fn wpubkey_hash(&self) -> Result<WPubkeyHash, UncompressedPublicKeyError> {
        if self.compressed() {
            Ok(WPubkeyHash::from_byte_array(
                hash160::Hash::hash(&self.serialize_compressed()).to_byte_array(),
            ))
        } else {
            Err(UncompressedPublicKeyError)
        }
    }

    /// Converts this [`LegacyPublicKey`] into a [`FullPublicKey`] infallibly.
    ///
    /// Unlike the `TryFrom` implementation, this function will discard compressedness
    /// information on the [`LegacyPublicKey`].
    #[inline]
    pub fn force_compressed(self) -> FullPublicKey { FullPublicKey::from_secp(self.to_inner()) }

    /// Serializes the public key to bytes.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn to_vec(self) -> Vec<u8> { self.serialize().to_vec() }

    /// Serializes the public key to bytes.
    #[cfg(feature = "alloc")]
    #[inline]
    #[deprecated(since = "0.4.0", note = "use to_vec or serialize instead")]
    pub fn to_bytes(self) -> Vec<u8> { self.to_vec() }

    /// Serializes the public key into a `SortKey`.
    ///
    /// `SortKey` is not too useful by itself, but it can be used to sort a
    /// `[LegacyPublicKey]` slice using `sort_unstable_by_key`, `sort_by_cached_key`,
    /// `sort_by_key`, or any of the other `*_by_key` methods on slice.
    /// Pass the method into the sort method directly. (ie. `LegacyPublicKey::to_sort_key`)
    ///
    /// This method of sorting is in line with Bitcoin Core's implementation of
    /// sorting keys for output descriptors such as `sortedmulti()`.
    ///
    /// If every `LegacyPublicKey` in the slice is `compressed == true` then this will sort
    /// the keys in a
    /// [BIP-0067](https://github.com/bitcoin/bips/blob/master/bip-0067.mediawiki)
    /// compliant way.
    ///
    /// # Example: Using with `sort_unstable_by_key`
    ///
    /// ```rust
    /// # #[cfg(feature = "hex")] {
    /// use bitcoin_crypto::key::LegacyPublicKey;
    ///
    /// let pk = |s: &str| s.parse::<LegacyPublicKey>().unwrap();
    ///
    /// let mut unsorted = [
    ///     pk("04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc38e98ac269ffe028345c31ac8d0a365f29c8f7e7cfccac72f84e1acd02bc554f35"),
    ///     pk("038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"),
    ///     pk("028bde91b10013e08949a318018fedbd896534a549a278e220169ee2a36517c7aa"),
    ///     pk("04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc3816753d96001fd7cba3ce5372f5c9a0d63708183033538d07b1e532fc43aaacfa"),
    ///     pk("032b8324c93575034047a52e9bca05a46d8347046b91a032eff07d5de8d3f2730b"),
    ///     pk("045d753414fa292ea5b8f56e39cfb6a0287b2546231a5cb05c4b14ab4b463d171f5128148985b23eccb1e2905374873b1f09b9487f47afa6b1f2b0083ac8b4f7e8"),
    ///     pk("0234dd69c56c36a41230d573d68adeae0030c9bc0bf26f24d3e1b64c604d293c68"),
    /// ];
    /// let sorted = [
    ///     // These first 4 keys are in a BIP-0067 compatible sorted order
    ///     // (since they are compressed)
    ///     pk("0234dd69c56c36a41230d573d68adeae0030c9bc0bf26f24d3e1b64c604d293c68"),
    ///     pk("028bde91b10013e08949a318018fedbd896534a549a278e220169ee2a36517c7aa"),
    ///     pk("032b8324c93575034047a52e9bca05a46d8347046b91a032eff07d5de8d3f2730b"),
    ///     pk("038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"),
    ///     // Uncompressed keys are not BIP-0067 compliant, but are sorted
    ///     // after compressed keys in Bitcoin Core using `sortedmulti()`
    ///     pk("045d753414fa292ea5b8f56e39cfb6a0287b2546231a5cb05c4b14ab4b463d171f5128148985b23eccb1e2905374873b1f09b9487f47afa6b1f2b0083ac8b4f7e8"),
    ///     pk("04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc3816753d96001fd7cba3ce5372f5c9a0d63708183033538d07b1e532fc43aaacfa"),
    ///     pk("04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc38e98ac269ffe028345c31ac8d0a365f29c8f7e7cfccac72f84e1acd02bc554f35"),
    /// ];
    ///
    /// unsorted.sort_unstable_by_key(|k| LegacyPublicKey::to_sort_key(*k));
    ///
    /// assert_eq!(unsorted, sorted);
    /// # }
    /// ```
    #[inline]
    pub fn to_sort_key(self) -> SortKey {
        let buf = ArrayVec::from_slice(&self.serialize());
        SortKey(buf)
    }

    /// Deserializes a public key from a slice.
    ///
    /// # Errors
    ///
    /// * [`FromSliceError::Length`] if the slice has an invalid number of bytes.
    /// * [`FromSliceError::KeyPrefix`] if the key prefix is invalid.
    /// * [`FromSliceError::PublicKey`] if the provided bytes do not form a valid public key.
    #[inline]
    pub fn from_slice(data: &[u8]) -> Result<Self, FromSliceError> {
        let compressed = match data.len() {
            33 => true,
            65 => false,
            len => {
                return Err(FromSliceError::Length(len));
            }
        };

        // Compressed keys must have a prefix byte of 2 or 3. Uncompressed must be 4
        match (compressed, data[0]) {
            (true, 0x02) => (),
            (true, 0x03) => (),
            (false, 0x04) => (),
            (_, byte) => return Err(FromSliceError::KeyPrefix(byte)),
        }

        let secp_key = secp256k1::PublicKey::from_slice(data)
            .map_err(|_| InvalidPublicKeyError)
            .map_err(FromSliceError::PublicKey)?;
        Ok(match compressed {
            true => Self::from_secp(secp_key),
            false => Self::from_secp_uncompressed(secp_key),
        })
    }

    /// Computes the public key as supposed to be used with this secret.
    #[inline]
    pub fn from_private_key(sk: &PrivateKey) -> Self { sk.to_legacy_public_key() }

    /// Extracts the public key from a Keypair
    #[inline]
    pub fn from_keypair(pair: &Keypair) -> Self { FullPublicKey::from_keypair(pair).into() }

    /// Checks that `sig` is a valid ECDSA signature for `msg` using this public key.
    ///
    /// # Errors
    ///
    /// [`VerifyError`] if the signature is not valid for the given message and key.
    ///
    /// [`Message`]: secp256k1::Message
    #[inline]
    pub fn verify(
        &self,
        msg: secp256k1::Message,
        sig: ecdsa::Signature,
    ) -> Result<(), VerifyError> {
        secp256k1::ecdsa::verify(&sig.signature, msg, &self.to_inner()).map_err(|_| VerifyError)
    }
}

#[cfg(feature = "hex")]
impl FromStr for LegacyPublicKey {
    type Err = ParsePublicKeyError;
    #[inline]
    fn from_str(s: &str) -> Result<Self, ParsePublicKeyError> {
        fn try_decode<const N: usize>(s: &str) -> Result<LegacyPublicKey, ParsePublicKeyError> {
            match hex::decode_to_array::<N>(s) {
                Ok(bytes) =>
                    LegacyPublicKey::from_slice(&bytes).map_err(ParsePublicKeyError::Encoding),
                Err(DecodeFixedLengthBytesError::InvalidChar(e)) =>
                    Err(ParsePublicKeyError::InvalidChar(e)),
                Err(DecodeFixedLengthBytesError::InvalidLength(_)) =>
                    Err(ParsePublicKeyError::InvalidHexLength(s.len())),
            }
        }
        try_decode::<33>(s).or_else(|e| match e {
            ParsePublicKeyError::InvalidChar(e) => Err(ParsePublicKeyError::InvalidChar(e)),
            ParsePublicKeyError::Encoding(e) => Err(ParsePublicKeyError::Encoding(e)),
            ParsePublicKeyError::InvalidHexLength(_) => try_decode::<65>(s),
        })
    }
}

impl From<secp256k1::PublicKey> for LegacyPublicKey {
    #[inline]
    fn from(pk: secp256k1::PublicKey) -> Self { Self::from_secp(pk) }
}

impl From<FullPublicKey> for LegacyPublicKey {
    #[inline]
    fn from(value: FullPublicKey) -> Self { Self::from_secp(value.to_inner()) }
}

#[cfg(feature = "hex")]
impl fmt::Display for LegacyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.serialize().fmt(f) }
}

/// An opaque return type for [`LegacyPublicKey::to_sort_key`].
#[derive(Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub struct SortKey(ArrayVec<u8, 65>);

hashes::hash_newtype! {
    /// A hash of a public key.
    pub struct PubkeyHash(hash160::Hash);
    /// SegWit version of a public key hash.
    pub struct WPubkeyHash(hash160::Hash);
}

#[cfg(feature = "hex")]
hashes::impl_hex_for_newtype!(PubkeyHash, WPubkeyHash);
#[cfg(feature = "hex")]
#[cfg(feature = "serde")]
hashes::impl_serde_for_newtype!(PubkeyHash, WPubkeyHash);

impl From<LegacyPublicKey> for PubkeyHash {
    #[inline]
    fn from(key: LegacyPublicKey) -> Self { key.pubkey_hash() }
}

impl From<&LegacyPublicKey> for PubkeyHash {
    #[inline]
    fn from(key: &LegacyPublicKey) -> Self { key.pubkey_hash() }
}

impl From<FullPublicKey> for PubkeyHash {
    #[inline]
    fn from(key: FullPublicKey) -> Self { key.pubkey_hash() }
}

impl From<&FullPublicKey> for PubkeyHash {
    #[inline]
    fn from(key: &FullPublicKey) -> Self { key.pubkey_hash() }
}

impl From<FullPublicKey> for WPubkeyHash {
    #[inline]
    fn from(key: FullPublicKey) -> Self { key.wpubkey_hash() }
}

impl From<&FullPublicKey> for WPubkeyHash {
    #[inline]
    fn from(key: &FullPublicKey) -> Self { key.wpubkey_hash() }
}

impl FullPublicKey {
    /// Returns the Bitcoin 160-bit hash of the public key.
    #[inline]
    pub fn pubkey_hash(&self) -> PubkeyHash { PubkeyHash(hash160::Hash::hash(&self.to_bytes())) }

    /// Returns the Bitcoin 160-bit hash of the public key for witness program.
    #[inline]
    pub fn wpubkey_hash(&self) -> WPubkeyHash {
        WPubkeyHash::from_byte_array(hash160::Hash::hash(&self.to_bytes()).to_byte_array())
    }

    /// Serializes the public key.
    ///
    /// As the type name suggests, the key is serialized in compressed format.
    ///
    /// Note that this can be used as a sort key to get BIP-0067-compliant sorting.
    /// That's why this type doesn't have the `to_sort_key` method - it would duplicate this one.
    #[inline]
    pub fn to_bytes(self) -> [u8; 33] { self.to_inner().serialize() }

    /// Deserializes a public key from a slice.
    ///
    /// # Errors
    ///
    /// [`secp256k1::Error::InvalidPublicKey`] if the slice is not 33 bytes long or if the
    /// slice is not a valid compressed public key.
    #[deprecated(
        since = "0.1.0",
        note = "use `from_bytes` instead; if you only have a slice, use `<&[u8; 33]>::try_from` first"
    )]
    #[inline]
    pub fn from_slice(data: &[u8]) -> Result<Self, secp256k1::Error> {
        let bytes_arr = data.try_into().map_err(|_| secp256k1::Error::InvalidPublicKey)?;
        Self::from_bytes(bytes_arr).map_err(|_| secp256k1::Error::InvalidPublicKey)
    }

    /// Deserializes a public key from compressed pubkey bytes.
    ///
    /// # Errors
    ///
    /// [`InvalidPublicKeyError`] if the slice is not a valid compressed public key.
    #[inline]
    pub fn from_bytes(data: [u8; 33]) -> Result<Self, InvalidPublicKeyError> {
        secp256k1::PublicKey::from_byte_array_compressed(data)
            .map(Self::from_secp)
            .map_err(|_| InvalidPublicKeyError)
    }

    /// Computes the public key as supposed to be used with this secret.
    #[inline]
    pub fn from_private_key(sk: &PrivateKey) -> Self { sk.to_public_key() }

    /// Extracts the public key from a Keypair
    #[inline]
    pub fn from_keypair(pair: &Keypair) -> Self {
        Self::from_secp(secp256k1::PublicKey::from_keypair(pair.as_inner()))
    }

    /// Checks that `sig` is a valid ECDSA signature for `msg` using this public key.
    ///
    /// # Errors
    ///
    /// See [`LegacyPublicKey::verify`].
    #[inline]
    pub fn verify(
        &self,
        msg: secp256k1::Message,
        sig: ecdsa::Signature,
    ) -> Result<(), VerifyError> {
        secp256k1::ecdsa::verify(&sig.signature, msg, &self.to_inner()).map_err(|_| VerifyError)
    }
}

#[cfg(feature = "hex")]
impl FromStr for FullPublicKey {
    type Err = ParseFullPublicKeyError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(hex::decode_to_array::<33>(s).map_err(ParseFullPublicKeyError::Hex)?)
            .map_err(ParseFullPublicKeyError::InvalidPublicKey)
    }
}

impl TryFrom<LegacyPublicKey> for FullPublicKey {
    type Error = UncompressedPublicKeyError;

    #[inline]
    fn try_from(value: LegacyPublicKey) -> Result<Self, Self::Error> {
        if value.compressed() {
            Ok(Self::from_secp(value.to_inner()))
        } else {
            Err(UncompressedPublicKeyError)
        }
    }
}

impl From<secp256k1::PublicKey> for FullPublicKey {
    #[inline]
    fn from(pk: secp256k1::PublicKey) -> Self { Self::from_secp(pk) }
}

#[cfg(feature = "hex")]
impl fmt::Display for FullPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.to_bytes().as_hex().fmt(f) }
}

#[cfg(feature = "hex")]
impl fmt::Debug for FullPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_fmt(format_args!("FullPublicKey({})", self))
    }
}

impl PrivateKey {
    /// Constructs a new compressed ECDSA private key using the secp256k1 algorithm and
    /// a secure random number generator.
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    #[inline]
    pub fn generate() -> Self {
        let secret_key = secp256k1::SecretKey::new(&mut rand::rng());
        Self::from_secp(secret_key)
    }

    /// Constructs a new public key from this private key.
    ///
    /// The returned key is always in compressed form. Use [`to_legacy_public_key`] to get a key
    /// that respects the `compressed` field of this private key.
    ///
    /// [`to_legacy_public_key`]: PrivateKey::to_legacy_public_key
    #[inline]
    pub fn to_public_key(&self) -> FullPublicKey {
        FullPublicKey::from_secp(secp256k1::PublicKey::from_secret_key(self.as_inner()))
    }

    /// Constructs a new legacy public key from this private key.
    ///
    /// The `compressed` field of this private key determines whether the returned key is in
    /// compressed or uncompressed form.
    #[inline]
    pub fn to_legacy_public_key(&self) -> LegacyPublicKey {
        match self.compressed() {
            true =>
                LegacyPublicKey::from_secp(secp256k1::PublicKey::from_secret_key(self.as_inner())),
            false => LegacyPublicKey::from_secp_uncompressed(
                secp256k1::PublicKey::from_secret_key(self.as_inner()),
            ),
        }
    }

    /// Constructs a new public key from this private key.
    #[deprecated(since = "0.1.0", note = "use `to_legacy_public_key` instead")]
    #[inline]
    pub fn public_key(&self) -> LegacyPublicKey { self.to_legacy_public_key() }

    /// Serializes the private key to bytes.
    #[deprecated(since = "0.1.0", note = "use to_secret_vec instead")]
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn to_bytes(&self) -> Vec<u8> { self.to_secret_vec() }

    /// Serializes the private key to bytes.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn to_secret_vec(&self) -> Vec<u8> { self.to_secret_bytes().to_vec() }

    /// Serializes the private key to bytes.
    #[inline]
    pub fn to_secret_bytes(&self) -> [u8; 32] { self.as_inner().to_secret_bytes() }

    /// Deserializes a private key from a byte array.
    ///
    /// # Errors
    ///
    /// Errors when the secret key is invalid: when it is all-zeros or would exceed
    /// the curve order when interpreted as a big-endian unsigned integer.
    #[inline]
    pub fn from_secret_bytes(data: &[u8; 32]) -> Result<Self, FromSecretBytesError> {
        secp256k1::SecretKey::from_secret_bytes(*data)
            .map(Self::from_secp)
            .map_err(|_| FromSecretBytesErrorInner::InvalidSecretKey)
            .map_err(FromSecretBytesError)
    }

    /// Deserializes a private key from a slice.
    ///
    /// # Errors
    ///
    /// [`secp256k1::Error::InvalidSecretKey`] if the slice is not 32 bytes long or is
    /// not a valid secret key.
    #[deprecated(since = "0.1.0", note = "use from_secret_bytes instead")]
    #[inline]
    pub fn from_slice(
        data: &[u8],
        _network: impl Into<NetworkKind>,
    ) -> Result<Self, secp256k1::Error> {
        let array = data.try_into().map_err(|_| secp256k1::Error::InvalidSecretKey)?;
        Self::from_secret_bytes(array).map_err(|_| secp256k1::Error::InvalidSecretKey)
    }

    /// Returns a new private key with the negated secret value.
    ///
    /// The resulting key corresponds to the same x-only public key (identical x-coordinate)
    /// but with the opposite y-coordinate parity. This is useful for ensuring compatibility
    /// with specific public key formats and BIP-0340 requirements.
    #[inline]
    #[must_use]
    pub fn negate(&self) -> Self {
        match self.compressed() {
            true => Self::from_secp(self.as_inner().negate()),
            false => Self::from_secp_uncompressed(self.as_inner().negate()),
        }
    }

    /// ECDSA signs a [`Message`] with this private key.
    ///
    /// This functions grinds the nonce to produce a signature less than 71 bytes and compatible
    /// with the low r signature implementation of Bitcoin Core.
    ///
    /// See [`secp256k1::ecdsa::sign_low_r`] for details.
    ///
    /// [`Message`]: secp256k1::Message
    #[inline]
    pub fn raw_ecdsa_sign(
        &self,
        msg: impl Into<secp256k1::Message>,
    ) -> secp256k1::ecdsa::Signature {
        secp256k1::ecdsa::sign_low_r(msg, self.as_inner())
    }
}

/// A Bitcoin ECDSA private key with known network for WIF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifKey {
    /// The actual key
    pub private_key: PrivateKey,
    /// The network kind on which this key should be used.
    pub network_kind: NetworkKind,
}

impl WifKey {
    /// Constructs a new WIF private key from the provided [`PrivateKey`] and the
    /// specified network.
    #[inline]
    pub fn new(key: PrivateKey, network: impl Into<NetworkKind>) -> Self {
        Self { network_kind: network.into(), private_key: key }
    }

    /// Formats the private key to WIF format.
    ///
    /// # Errors
    ///
    /// Errors if `fmt` cannot be written to.
    #[rustfmt::skip]
    #[inline]
    #[allow(clippy::missing_panics_doc)] // base58 encode is always valid for known-length encoding.
    pub fn fmt_wif(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        let mut ret = [0; 34];
        ret[0] = if self.network_kind.is_mainnet() { 128 } else { 239 };

        ret[1..33].copy_from_slice(&self.private_key.to_secret_bytes()[..]);
        let privkey = if self.private_key.compressed() {
            ret[33] = 1;
            base58::Base58CkString::encode(&ret[..])
                .expect("payload has fixed 34 byte length")
        } else {
            base58::Base58CkString::encode(&ret[..33])
                .expect("payload has fixed 33 byte length")
        };
        fmt.write_str(privkey.as_str())
    }

    /// Gets the WIF encoding of this private key.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn to_wif(&self) -> String {
        struct WifString<'a>(&'a WifKey);
        impl fmt::Display for WifString<'_> {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.0.fmt_wif(f) }
        }
        WifString(self).to_string()
    }

    /// Parses the WIF encoded private key.
    ///
    /// # Errors
    ///
    /// * [`FromWifError::Base58`] if the string is not a valid base58 encoded string or the
    ///   decoded base58 data is not 33 or 34 bytes long.
    /// * [`FromWifError::InvalidWifCompressionFlag`] if the compression flag is not 1 for a 34
    ///   byte data string.
    /// * [`FromWifError::InvalidAddressVersion`] if the network version byte is not main or
    ///   testnet.
    /// * [`FromWifError::FromSecretBytes`] if the decoded bytes do not parse as a [`PrivateKey`].
    pub fn from_wif(wif: &str) -> Result<Self, FromWifError> {
        let (compressed, data) =
            base58::decode_check_to_array::<33>(wif).map(|data| (false, data)).or_else(|_| {
                let data =
                    base58::decode_check_to_array::<34>(wif).map_err(FromWifError::Base58)?;
                let (compressed_flag, data) = data.split_last::<33>();
                if *compressed_flag != 1 {
                    return Err(InvalidWifCompressionFlagError { invalid: *compressed_flag })
                        .map_err(FromWifError::InvalidWifCompressionFlag);
                }

                Ok((true, *data))
            })?;

        let (network, key) = data.split_first();
        let network = match *network {
            128 => NetworkKind::Main,
            239 => NetworkKind::Test,
            invalid => {
                return Err(InvalidAddressVersionError { invalid })
                    .map_err(FromWifError::InvalidAddressVersion);
            }
        };

        let sec_key = secp256k1::SecretKey::from_secret_bytes(*key)
            .map_err(|_| FromSecretBytesErrorInner::InvalidSecretKey)
            .map_err(FromSecretBytesError)
            .map_err(FromWifError::FromSecretBytes)?;
        let priv_key = match compressed {
            true => PrivateKey::from_secp(sec_key),
            false => PrivateKey::from_secp_uncompressed(sec_key),
        };
        Ok(Self::new(priv_key, network))
    }
}

// [`WifKey`] intentionally has a `FromStr` without a reciprocal `Display`.
// Parsing from a WIF string should be convenient, printing secret data should not.
impl FromStr for WifKey {
    type Err = FromWifError;
    #[inline]
    fn from_str(s: &str) -> Result<Self, FromWifError> { Self::from_wif(s) }
}

#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
impl serde::Serialize for WifKey {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_wif())
    }
}

#[cfg(feature = "serde")]
#[cfg(feature = "alloc")]
impl<'de> serde::Deserialize<'de> for WifKey {
    #[inline]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct WifVisitor;

        impl serde::de::Visitor<'_> for WifVisitor {
            type Value = WifKey;

            #[inline]
            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("an ASCII WIF string")
            }

            #[inline]
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if let Ok(s) = core::str::from_utf8(v) {
                    s.parse::<WifKey>().map_err(E::custom)
                } else {
                    Err(E::invalid_value(::serde::de::Unexpected::Bytes(v), &self))
                }
            }

            #[inline]
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                v.parse::<WifKey>().map_err(E::custom)
            }
        }

        d.deserialize_str(WifVisitor)
    }
}

#[cfg(feature = "serde")]
pub mod x_only_serde {
    //! Serde serialization and deserialization support for x-only public keys.
    //!
    //! An [`XOnlyPublicKey`] holds the parity of its full public key, but the standard 32-byte
    //! x-only encoding cannot represent it. Since there is not a default way to serialize an x-only
    //! public key that also round-trips, [`XOnlyPublicKey`] does not implement `Serialize` or
    //! `Deserialize` and it's up to the user to decide whether the parity should be retained.
    //!
    //! The provided modules can be used as follows:
    //!
    //! ```
    //! # #[cfg(feature = "alloc")]
    //! # #[cfg(feature = "hex")] {
    //! use bitcoin_crypto::key::XOnlyPublicKey;
    //! use serde::{Deserialize, Serialize};
    //!
    //! #[derive(Serialize, Deserialize)]
    //! pub struct Foo {
    //!     #[serde(with = "bitcoin_crypto::key::x_only_serde::with_parity")]
    //!     pub key: XOnlyPublicKey,
    //!     #[serde(with = "bitcoin_crypto::key::x_only_serde::without_parity::opt")]
    //!     pub maybe_key: Option<XOnlyPublicKey>,
    //!     #[serde(with = "bitcoin_crypto::key::x_only_serde::with_parity::vec")]
    //!     pub keys: Vec<XOnlyPublicKey>,
    //! }
    //! # }
    //! ```
    //!
    //! [`XOnlyPublicKey`]: super::XOnlyPublicKey

    #![allow(clippy::missing_errors_doc)] // Errors are on serde fn impls

    #[cfg(feature = "hex")]
    pub mod with_parity {
        //! Serialize and deserialize [`XOnlyPublicKey`] including its parity.
        //!
        //! The key is encoded identically to a [`FullPublicKey`], so this format round-trips.
        //!
        //! Use with `#[serde(with = "bitcoin_crypto::key::x_only_serde::with_parity")]`.

        use serde::{Deserialize, Deserializer, Serialize, Serializer};

        use crate::key::{FullPublicKey, XOnlyPublicKey};

        /// Serializes `key` as a [`FullPublicKey`] using its parity.
        #[inline]
        pub fn serialize<S: Serializer>(key: &XOnlyPublicKey, s: S) -> Result<S::Ok, S::Error> {
            key.to_public_key().serialize(s)
        }

        /// Deserializes a [`FullPublicKey`] into an [`XOnlyPublicKey`] retaining its parity.
        #[inline]
        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<XOnlyPublicKey, D::Error> {
            FullPublicKey::deserialize(d).map(XOnlyPublicKey::from)
        }

        pub mod opt {
            //! Serialize and deserialize [`Option<XOnlyPublicKey>`] including its parity.
            //!
            //! Use with `#[serde(with = "bitcoin_crypto::key::x_only_serde::with_parity::opt")]`.

            use serde::{Deserialize, Deserializer, Serialize, Serializer};

            use crate::key::{FullPublicKey, XOnlyPublicKey};

            /// Serializes `key` as an optional [`FullPublicKey`] using its parity.
            #[inline]
            #[allow(clippy::ref_option)] // API forced by serde.
            pub fn serialize<S: Serializer>(
                key: &Option<XOnlyPublicKey>,
                s: S,
            ) -> Result<S::Ok, S::Error> {
                key.map(XOnlyPublicKey::to_public_key).serialize(s)
            }

            /// Deserializes an optional [`FullPublicKey`] into an [`XOnlyPublicKey`] retaining its
            /// parity.
            #[inline]
            pub fn deserialize<'d, D: Deserializer<'d>>(
                d: D,
            ) -> Result<Option<XOnlyPublicKey>, D::Error> {
                Option::<FullPublicKey>::deserialize(d).map(|key| key.map(XOnlyPublicKey::from))
            }
        }

        #[cfg(feature = "alloc")]
        pub mod vec {
            //! Serialize and deserialize [`Vec<XOnlyPublicKey>`] including their parity.
            //!
            //! Use with `#[serde(with = "bitcoin_crypto::key::x_only_serde::with_parity::vec")]`.

            use alloc::vec::Vec;

            use serde::{Deserialize, Deserializer, Serializer};

            use crate::key::{FullPublicKey, XOnlyPublicKey};

            /// Serializes each key in `keys` as a [`FullPublicKey`] using its parity.
            #[inline]
            pub fn serialize<S: Serializer>(
                keys: &[XOnlyPublicKey],
                s: S,
            ) -> Result<S::Ok, S::Error> {
                s.collect_seq(keys.iter().map(|key| key.to_public_key()))
            }

            /// Deserializes a sequence of [`FullPublicKey`]s into [`XOnlyPublicKey`]s retaining
            /// their parity.
            #[inline]
            pub fn deserialize<'d, D: Deserializer<'d>>(
                d: D,
            ) -> Result<Vec<XOnlyPublicKey>, D::Error> {
                let keys = Vec::<FullPublicKey>::deserialize(d)?;
                Ok(keys.into_iter().map(XOnlyPublicKey::from).collect())
            }
        }
    }

    pub mod without_parity {
        //! Serialize and deserialize [`XOnlyPublicKey`] without its parity.
        //!
        //! The key is encoded identically to a [`secp256k1::XOnlyPublicKey`]. This format does not
        //! round-trip for keys with odd parity; deserialized keys always have even parity.
        //!
        //! Use with `#[serde(with = "bitcoin_crypto::key::x_only_serde::without_parity")]`.

        use secp256k1::Parity;
        use serde::{Deserialize, Deserializer, Serialize, Serializer};

        use crate::key::XOnlyPublicKey;

        /// Serializes the x-coordinate of `key`, discarding its parity.
        #[inline]
        pub fn serialize<S: Serializer>(key: &XOnlyPublicKey, s: S) -> Result<S::Ok, S::Error> {
            <secp256k1::XOnlyPublicKey as Serialize>::serialize(&key.to_inner(), s)
        }

        /// Deserializes an x-coordinate into an [`XOnlyPublicKey`] with even parity.
        #[inline]
        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<XOnlyPublicKey, D::Error> {
            secp256k1::XOnlyPublicKey::deserialize(d)
                .map(|key| XOnlyPublicKey::from_secp(key, Parity::Even))
        }

        pub mod opt {
            //! Serialize and deserialize [`Option<XOnlyPublicKey>`] without its parity.
            //!
            //! Use with `#[serde(with = "bitcoin_crypto::key::x_only_serde::without_parity::opt")]`.

            use secp256k1::Parity;
            use serde::{Deserialize, Deserializer, Serialize, Serializer};

            use crate::key::XOnlyPublicKey;

            /// Serializes the x-coordinate of an optional `key`, discarding its parity.
            #[inline]
            #[allow(clippy::ref_option)] // API forced by serde.
            pub fn serialize<S: Serializer>(
                key: &Option<XOnlyPublicKey>,
                s: S,
            ) -> Result<S::Ok, S::Error> {
                key.map(XOnlyPublicKey::to_inner).serialize(s)
            }

            /// Deserializes an optional x-coordinate into an [`XOnlyPublicKey`] with even parity.
            #[inline]
            pub fn deserialize<'d, D: Deserializer<'d>>(
                d: D,
            ) -> Result<Option<XOnlyPublicKey>, D::Error> {
                Option::<secp256k1::XOnlyPublicKey>::deserialize(d)
                    .map(|key| key.map(|key| XOnlyPublicKey::from_secp(key, Parity::Even)))
            }
        }

        #[cfg(feature = "alloc")]
        pub mod vec {
            //! Serialize and deserialize [`Vec<XOnlyPublicKey>`] without their parity.
            //!
            //! Use with `#[serde(with = "bitcoin_crypto::key::x_only_serde::without_parity::vec")]`.

            use alloc::vec::Vec;

            use secp256k1::Parity;
            use serde::{Deserialize, Deserializer, Serializer};

            use crate::key::XOnlyPublicKey;

            /// Serializes the x-coordinate of each key in `keys`, discarding their parity.
            #[inline]
            pub fn serialize<S: Serializer>(
                keys: &[XOnlyPublicKey],
                s: S,
            ) -> Result<S::Ok, S::Error> {
                s.collect_seq(keys.iter().map(|key| key.to_inner()))
            }

            /// Deserializes a sequence of x-coordinates into [`XOnlyPublicKey`]s with even parity.
            #[inline]
            pub fn deserialize<'d, D: Deserializer<'d>>(
                d: D,
            ) -> Result<Vec<XOnlyPublicKey>, D::Error> {
                let keys = Vec::<secp256k1::XOnlyPublicKey>::deserialize(d)?;
                Ok(keys
                    .into_iter()
                    .map(|key| XOnlyPublicKey::from_secp(key, Parity::Even))
                    .collect())
            }
        }
    }
}

#[cfg(feature = "hex")]
#[cfg(feature = "serde")]
#[allow(clippy::collapsible_else_if)] // Aids readability.
impl serde::Serialize for LegacyPublicKey {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_bytes(&(*self).serialize())
        }
    }
}

#[cfg(feature = "hex")]
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for LegacyPublicKey {
    #[inline]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            struct HexVisitor;

            impl serde::de::Visitor<'_> for HexVisitor {
                type Value = LegacyPublicKey;

                #[inline]
                fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                    formatter.write_str("an ASCII hex string")
                }

                #[inline]
                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    if let Ok(hex) = core::str::from_utf8(v) {
                        hex.parse::<LegacyPublicKey>().map_err(E::custom)
                    } else {
                        Err(E::invalid_value(::serde::de::Unexpected::Bytes(v), &self))
                    }
                }

                #[inline]
                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    v.parse::<LegacyPublicKey>().map_err(E::custom)
                }
            }
            d.deserialize_str(HexVisitor)
        } else {
            struct BytesVisitor;

            impl serde::de::Visitor<'_> for BytesVisitor {
                type Value = LegacyPublicKey;

                #[inline]
                fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                    formatter.write_str("a bytestring")
                }

                #[inline]
                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    LegacyPublicKey::from_slice(v).map_err(E::custom)
                }
            }

            d.deserialize_bytes(BytesVisitor)
        }
    }
}

#[cfg(feature = "hex")]
#[cfg(feature = "serde")]
impl serde::Serialize for FullPublicKey {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_bytes(&self.to_bytes())
        }
    }
}

#[cfg(feature = "hex")]
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for FullPublicKey {
    #[inline]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            struct HexVisitor;

            impl serde::de::Visitor<'_> for HexVisitor {
                type Value = FullPublicKey;

                #[inline]
                fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                    formatter.write_str("a 66 digits long ASCII hex string")
                }

                #[inline]
                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    if let Ok(hex) = core::str::from_utf8(v) {
                        hex.parse::<FullPublicKey>().map_err(E::custom)
                    } else {
                        Err(E::invalid_value(::serde::de::Unexpected::Bytes(v), &self))
                    }
                }

                #[inline]
                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    v.parse::<FullPublicKey>().map_err(E::custom)
                }
            }
            d.deserialize_str(HexVisitor)
        } else {
            struct BytesVisitor;

            impl serde::de::Visitor<'_> for BytesVisitor {
                type Value = FullPublicKey;

                #[inline]
                fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                    formatter.write_str("a bytestring")
                }

                #[inline]
                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    let arr = v.try_into().map_err(E::custom)?;
                    FullPublicKey::from_bytes(arr).map_err(E::custom)
                }
            }

            d.deserialize_bytes(BytesVisitor)
        }
    }
}

/// Untweaked BIP-0340 X-coord-only public key.
pub type UntweakedPublicKey = XOnlyPublicKey;

impl TweakedPublicKey {
    /// Returns the underlying public key.
    #[inline]
    #[doc(hidden)]
    #[deprecated(since = "0.32.6", note = "use to_x_only_public_key() instead")]
    pub fn to_inner(self) -> XOnlyPublicKey { self.to_x_only_public_key() }

    /// Serializes the key as a byte-encoded x coordinate value (32 bytes).
    #[inline]
    pub fn serialize(&self) -> [u8; constants::SCHNORR_PUBLIC_KEY_SIZE] {
        self.as_x_only_public_key().serialize().0
    }

    /// Gets the hex representation of this type.
    #[cfg(feature = "alloc")]
    #[deprecated(since = "0.4.0", note = "use `format!(\"{var:x}\")` instead")]
    pub fn to_hex(&self) -> String { alloc::format!("{:x}", self) }
}

impl fmt::LowerHex for TweakedPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.as_x_only_public_key().fmt(f) }
}

impl fmt::Display for TweakedPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.as_x_only_public_key().fmt(f) }
}

/// Untweaked BIP-0340 key pair.
pub type UntweakedKeypair = Keypair;

impl TweakedKeypair {
    /// Returns the [`TweakedPublicKey`] and its [`Parity`] for this [`TweakedKeypair`].
    #[inline]
    pub fn public_parts(&self) -> (TweakedPublicKey, Parity) {
        let xonly = self.as_keypair().to_x_only_public_key();
        (TweakedPublicKey::dangerous_assume_tweaked(xonly), xonly.parity())
    }
}

impl From<TweakedKeypair> for TweakedPublicKey {
    #[inline]
    fn from(pair: TweakedKeypair) -> Self { Self::from(&pair) }
}

impl From<&TweakedKeypair> for TweakedPublicKey {
    #[inline]
    fn from(pair: &TweakedKeypair) -> Self { Self::from_keypair(pair) }
}

impl SerializedXOnlyPublicKey {
    /// Returns `XOnlyPublicKey` if the bytes are valid.
    ///
    /// # Errors
    ///
    /// [`ParseXOnlyPublicKeyError::InvalidXCoordinate`] if the provided bytes don't represent
    /// a valid secp256k1 point x-coordinate.
    #[inline]
    pub fn to_validated(self) -> Result<XOnlyPublicKey, ParseXOnlyPublicKeyError> {
        XOnlyPublicKey::from_byte_array(self.as_byte_array())
    }
}

impl AsRef<[u8; 32]> for SerializedXOnlyPublicKey {
    #[inline]
    fn as_ref(&self) -> &[u8; 32] { self.as_byte_array() }
}

impl From<&Self> for SerializedXOnlyPublicKey {
    #[inline]
    fn from(borrowed: &Self) -> Self { *borrowed }
}

#[cfg(feature = "hex")]
impl fmt::Debug for SerializedXOnlyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Display::fmt(self, f) }
}

#[cfg(feature = "hex")]
impl fmt::Display for SerializedXOnlyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::LowerHex::fmt(self, f) }
}

#[cfg(feature = "hex")]
impl fmt::LowerHex for SerializedXOnlyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(&self.as_byte_array().as_hex(), f)
    }
}

#[cfg(feature = "hex")]
impl fmt::UpperHex for SerializedXOnlyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::UpperHex::fmt(&self.as_byte_array().as_hex(), f)
    }
}

/// Error types for Bitcoin keys.
pub mod error {
    use core::convert::Infallible;
    use core::fmt;

    use internals::write_err;

    /// Error returned while constructing a public key from slice.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FromSliceError {
        /// Invalid key prefix error.
        KeyPrefix(u8),
        /// Invalid pubkey bytes error.
        PublicKey(InvalidPublicKeyError),
        /// Invalid Length of the slice.
        Length(usize),
    }

    impl From<Infallible> for FromSliceError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for FromSliceError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::PublicKey(ref e) => write_err!(f, "invalid pubkey error"; e),
                Self::KeyPrefix(b) => write!(f, "key prefix invalid: {}", b),
                Self::Length(got) =>
                    write!(f, "slice length should be 33 or 65 bytes, got: {}", got),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for FromSliceError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::PublicKey(ref e) => Some(e),
                Self::KeyPrefix(_) | Self::Length(_) => None,
            }
        }
    }

    /// Error generated from WIF key format.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FromWifError {
        /// A base58 decoding error.
        Base58(base58::DecodeCheckArrayError),
        /// Base58 decoded data contained an invalid address version byte.
        InvalidAddressVersion(InvalidAddressVersionError),
        /// Error when decoding the decoded key bytes to a [`PrivateKey`].
        ///
        /// [`PrivateKey`]: super::PrivateKey
        FromSecretBytes(FromSecretBytesError),
        /// Invalid WIF compression flag.
        InvalidWifCompressionFlag(InvalidWifCompressionFlagError),
    }

    impl From<Infallible> for FromWifError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for FromWifError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::Base58(ref e) => write_err!(f, "invalid base58"; e),
                Self::InvalidAddressVersion(ref e) =>
                    write_err!(f, "decoded base58 data contained an invalid address version byte"; e),
                Self::FromSecretBytes(ref e) => write_err!(f, "private key validation failed"; e),
                Self::InvalidWifCompressionFlag(ref e) =>
                    write_err!(f, "invalid WIF compression flag"; e),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for FromWifError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Base58(ref e) => Some(e),
                Self::InvalidAddressVersion(ref e) => Some(e),
                Self::FromSecretBytes(ref e) => Some(e),
                Self::InvalidWifCompressionFlag(ref e) => Some(e),
            }
        }
    }

    /// Error returned while constructing a [`Keypair`] from string.
    ///
    /// [`Keypair`]: super::Keypair
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ParseKeypairError(pub(super) secp256k1::Error);

    impl From<Infallible> for ParseKeypairError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for ParseKeypairError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write_err!(f, "parse keypair failed"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for ParseKeypairError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }

    /// Error returned while constructing public key from string.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[cfg(feature = "hex")]
    pub enum ParsePublicKeyError {
        /// Error originated while parsing string.
        Encoding(FromSliceError),
        /// Hex decoding error.
        InvalidChar(hex::error::InvalidCharError),
        /// `LegacyPublicKey` hex should be 66 or 130 digits long.
        InvalidHexLength(usize),
    }

    #[cfg(feature = "hex")]
    impl From<Infallible> for ParsePublicKeyError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    #[cfg(feature = "hex")]
    impl fmt::Display for ParsePublicKeyError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::Encoding(ref e) => write_err!(f, "string error"; e),
                Self::InvalidChar(ref e) => write_err!(f, "hex decoding"; e),
                Self::InvalidHexLength(got) =>
                    write!(f, "pubkey string should be 66 or 130 digits long, got: {}", got),
            }
        }
    }

    #[cfg(feature = "hex")]
    #[cfg(feature = "std")]
    impl std::error::Error for ParsePublicKeyError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Encoding(ref e) => Some(e),
                Self::InvalidChar(ref e) => Some(e),
                Self::InvalidHexLength(_) => None,
            }
        }
    }

    /// Error returned when parsing a [`FullPublicKey`] from a string.
    ///
    /// [`FullPublicKey`]: super::FullPublicKey
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[cfg(feature = "hex")]
    pub enum ParseFullPublicKeyError {
        /// Invalid pubkey bytes error.
        InvalidPublicKey(InvalidPublicKeyError),
        /// hex to array conversion error.
        Hex(hex::DecodeFixedLengthBytesError),
    }

    #[cfg(feature = "hex")]
    impl From<Infallible> for ParseFullPublicKeyError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    #[cfg(feature = "hex")]
    impl fmt::Display for ParseFullPublicKeyError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::InvalidPublicKey(e) => write_err!(f, "invalid pubkey error"; e),
                Self::Hex(e) => write_err!(f, "invalid hex"; e),
            }
        }
    }

    #[cfg(feature = "hex")]
    #[cfg(feature = "std")]
    impl std::error::Error for ParseFullPublicKeyError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::InvalidPublicKey(e) => Some(e),
                Self::Hex(e) => Some(e),
            }
        }
    }

    /// SegWit public keys must always be compressed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct UncompressedPublicKeyError;

    impl From<Infallible> for UncompressedPublicKeyError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for UncompressedPublicKeyError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("SegWit public keys must always be compressed")
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for UncompressedPublicKeyError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self {} = self;
            None
        }
    }

    /// Invalid address version in decoded base58 data.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct InvalidAddressVersionError {
        /// The invalid version.
        pub(crate) invalid: u8,
    }

    impl InvalidAddressVersionError {
        /// Returns the invalid version.
        #[inline]
        pub fn invalid_address_version(&self) -> u8 { self.invalid }
    }

    impl From<Infallible> for InvalidAddressVersionError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for InvalidAddressVersionError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "invalid address version in decoded base58 data {}", self.invalid)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for InvalidAddressVersionError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self { invalid: _ } = self;
            None
        }
    }

    /// Invalid compression flag for a WIF key
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct InvalidWifCompressionFlagError {
        /// The invalid compression flag.
        pub(crate) invalid: u8,
    }

    impl InvalidWifCompressionFlagError {
        /// Returns the invalid compression flag.
        #[inline]
        pub fn invalid_compression_flag(&self) -> u8 { self.invalid }
    }

    impl From<Infallible> for InvalidWifCompressionFlagError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for InvalidWifCompressionFlagError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "invalid WIF compression flag. Expected a 0x01 byte at the end of the key but found: {}", self.invalid)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for InvalidWifCompressionFlagError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self { invalid: _ } = self;
            None
        }
    }

    /// Error that can occur when parsing an [`XOnlyPublicKey`] from bytes.
    ///
    /// [`XOnlyPublicKey`]: super::XOnlyPublicKey
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ParseXOnlyPublicKeyError {
        /// The provided bytes do not represent a valid secp256k1 point x-coordinate.
        InvalidXCoordinate,
    }

    impl From<Infallible> for ParseXOnlyPublicKeyError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for ParseXOnlyPublicKeyError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::InvalidXCoordinate => write!(f, "Invalid X coordinate for secp256k1 point"),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for ParseXOnlyPublicKeyError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::InvalidXCoordinate => None,
            }
        }
    }

    /// Error that can occur when tweaking an [`XOnlyPublicKey`].
    ///
    /// [`XOnlyPublicKey`]: super::XOnlyPublicKey
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum TweakXOnlyPublicKeyError {
        /// The tweak value was invalid.
        BadTweak,
        /// The resulting public key would be invalid.
        ResultKeyInvalid,
        /// Invalid parity value encountered during the operation.
        ParityError,
    }

    impl From<Infallible> for TweakXOnlyPublicKeyError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for TweakXOnlyPublicKeyError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::BadTweak => write!(f, "Invalid tweak value"),
                Self::ResultKeyInvalid => write!(f, "Resulting public key would be invalid"),
                Self::ParityError => write!(f, "Invalid parity value encountered"),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for TweakXOnlyPublicKeyError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::BadTweak => None,
                Self::ResultKeyInvalid => None,
                Self::ParityError => None,
            }
        }
    }

    /// The bytes do not represent a valid secp256k1 public key.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct InvalidPublicKeyError;

    impl From<Infallible> for InvalidPublicKeyError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for InvalidPublicKeyError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "invalid public key") }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for InvalidPublicKeyError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self {} = self;
            None
        }
    }

    /// Error that can occur when parsing a [`PrivateKey`] from a byte array.
    ///
    /// [`PrivateKey`]: super::PrivateKey
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FromSecretBytesError(pub(super) FromSecretBytesErrorInner);

    impl From<Infallible> for FromSecretBytesError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for FromSecretBytesError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self.0 {
                FromSecretBytesErrorInner::InvalidSecretKey => write!(f, "invalid secret key"),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for FromSecretBytesError {
        #[inline]
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self.0 {
                FromSecretBytesErrorInner::InvalidSecretKey => None,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub(super) enum FromSecretBytesErrorInner {
        /// The bytes represent an invalid secp256k1 secret key.
        InvalidSecretKey,
    }

    /// Signature verification failed for the given message and key.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct VerifyError;

    impl From<Infallible> for VerifyError {
        #[inline]
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for VerifyError {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "signature verification failed")
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for VerifyError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self {} = self;
            None
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for LegacyPublicKey {
    #[inline]
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::from_secp(secp256k1::PublicKey::arbitrary(u)?))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for XOnlyPublicKey {
    #[inline]
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::from_secp(secp256k1::XOnlyPublicKey::arbitrary(u)?, u.arbitrary()?))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    use alloc::format;
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    use alloc::string::ToString;
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    use alloc::vec;

    use super::*;

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn pubkey_hash() {
        let pk = "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af"
            .parse::<LegacyPublicKey>()
            .unwrap();
        let upk = "042e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af191923a2964c177f5b5923ae500fca49e99492d534aa3759d6b25a8bc971b133"
        .parse::<LegacyPublicKey>().unwrap();
        assert_eq!(pk.pubkey_hash().to_string(), "9511aa27ef39bbfa4e4f3dd15f4d66ea57f475b4");
        assert_eq!(upk.pubkey_hash().to_string(), "ac2e7daf42d2c97418fd9f78af2de552bb9c6a7a");
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn wpubkey_hash() {
        let pk = "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af"
            .parse::<LegacyPublicKey>()
            .unwrap();
        let upk = "042e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af191923a2964c177f5b5923ae500fca49e99492d534aa3759d6b25a8bc971b133".parse::<LegacyPublicKey>().unwrap();
        assert_eq!(
            pk.wpubkey_hash().unwrap().to_string(),
            "9511aa27ef39bbfa4e4f3dd15f4d66ea57f475b4"
        );
        assert!(upk.wpubkey_hash().is_err());
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "serde")]
    #[cfg(feature = "alloc")]
    fn skey_serde() {
        use serde_test::{assert_tokens, Configure, Token};

        static KEY_WIF: &str = "cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy";
        static PK_STR: &str = "039b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef";
        static PK_STR_U: &str = "\
            04\
            9b6347398505f5ec93826dc61c19f47c66c0283ee9be980e29ce325a0f4679ef\
            87288ed73ce47fc4f5c79d19ebfa57da7cff3aff6e819e4ee971d86b5e61875d\
        ";
        #[rustfmt::skip]
        static PK_BYTES: [u8; 33] = [
            0x03,
            0x9b, 0x63, 0x47, 0x39, 0x85, 0x05, 0xf5, 0xec,
            0x93, 0x82, 0x6d, 0xc6, 0x1c, 0x19, 0xf4, 0x7c,
            0x66, 0xc0, 0x28, 0x3e, 0xe9, 0xbe, 0x98, 0x0e,
            0x29, 0xce, 0x32, 0x5a, 0x0f, 0x46, 0x79, 0xef,
        ];
        #[rustfmt::skip]
        static PK_BYTES_U: [u8; 65] = [
            0x04,
            0x9b, 0x63, 0x47, 0x39, 0x85, 0x05, 0xf5, 0xec,
            0x93, 0x82, 0x6d, 0xc6, 0x1c, 0x19, 0xf4, 0x7c,
            0x66, 0xc0, 0x28, 0x3e, 0xe9, 0xbe, 0x98, 0x0e,
            0x29, 0xce, 0x32, 0x5a, 0x0f, 0x46, 0x79, 0xef,
            0x87, 0x28, 0x8e, 0xd7, 0x3c, 0xe4, 0x7f, 0xc4,
            0xf5, 0xc7, 0x9d, 0x19, 0xeb, 0xfa, 0x57, 0xda,
            0x7c, 0xff, 0x3a, 0xff, 0x6e, 0x81, 0x9e, 0x4e,
            0xe9, 0x71, 0xd8, 0x6b, 0x5e, 0x61, 0x87, 0x5d,
        ];

        let wk = KEY_WIF.parse::<WifKey>().unwrap();
        let pk = LegacyPublicKey::from_private_key(&wk.private_key);
        let pk_u = pk.with_compressedness(false);

        assert_tokens(&wk, &[Token::BorrowedStr(KEY_WIF)]);
        assert_tokens(&pk.compact(), &[Token::BorrowedBytes(&PK_BYTES[..])]);
        assert_tokens(&pk.readable(), &[Token::BorrowedStr(PK_STR)]);
        assert_tokens(&pk_u.compact(), &[Token::BorrowedBytes(&PK_BYTES_U[..])]);
        assert_tokens(&pk_u.readable(), &[Token::BorrowedStr(PK_STR_U)]);
    }

    #[test]
    #[cfg(feature = "hex")]
    fn pubkey_to_sort_key() {
        let key1 = "02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8"
            .parse::<LegacyPublicKey>()
            .unwrap();
        let key2 = key1.with_compressedness(false);
        let arrayvec1 = ArrayVec::from_slice(
            &hex::decode_to_array::<33>(
                "02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8",
            )
            .unwrap(),
        );
        let expected1 = SortKey(arrayvec1);
        let arrayvec2 = ArrayVec::from_slice(&hex::decode_to_array::<65>(
            "04ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f81794e7f3d5e420641a3bc690067df5541470c966cbca8c694bf39aa16d836918",
        ).unwrap());
        let expected2 = SortKey(arrayvec2);
        assert_eq!(key1.to_sort_key(), expected1);
        assert_eq!(key2.to_sort_key(), expected2);
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn pubkey_sort() {
        struct Vector {
            input: Vec<LegacyPublicKey>,
            expect: Vec<LegacyPublicKey>,
        }
        let fmt = |v: Vec<_>| {
            v.into_iter().map(|s: &str| s.parse::<LegacyPublicKey>().unwrap()).collect::<Vec<_>>()
        };
        let vectors = vec![
            // Start BIP-0067 vectors
            // Vector 1
            Vector {
                input: fmt(vec![
                    "02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8",
                    "02fe6f0a5a297eb38c391581c4413e084773ea23954d93f7753db7dc0adc188b2f",
                ]),
                expect: fmt(vec![
                    "02fe6f0a5a297eb38c391581c4413e084773ea23954d93f7753db7dc0adc188b2f",
                    "02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8",
                ]),
            },
            // Vector 2 (Already sorted, no action required)
            Vector {
                input: fmt(vec![
                    "02632b12f4ac5b1d1b72b2a3b508c19172de44f6f46bcee50ba33f3f9291e47ed0",
                    "027735a29bae7780a9755fae7a1c4374c656ac6a69ea9f3697fda61bb99a4f3e77",
                    "02e2cc6bd5f45edd43bebe7cb9b675f0ce9ed3efe613b177588290ad188d11b404",
                ]),
                expect: fmt(vec![
                    "02632b12f4ac5b1d1b72b2a3b508c19172de44f6f46bcee50ba33f3f9291e47ed0",
                    "027735a29bae7780a9755fae7a1c4374c656ac6a69ea9f3697fda61bb99a4f3e77",
                    "02e2cc6bd5f45edd43bebe7cb9b675f0ce9ed3efe613b177588290ad188d11b404",
                ]),
            },
            // Vector 3
            Vector {
                input: fmt(vec![
                    "030000000000000000000000000000000000004141414141414141414141414141",
                    "020000000000000000000000000000000000004141414141414141414141414141",
                    "020000000000000000000000000000000000004141414141414141414141414140",
                    "030000000000000000000000000000000000004141414141414141414141414140",
                ]),
                expect: fmt(vec![
                    "020000000000000000000000000000000000004141414141414141414141414140",
                    "020000000000000000000000000000000000004141414141414141414141414141",
                    "030000000000000000000000000000000000004141414141414141414141414140",
                    "030000000000000000000000000000000000004141414141414141414141414141",
                ]),
            },
            // Vector 4: (from bitcore)
            Vector {
                input: fmt(vec![
                    "022df8750480ad5b26950b25c7ba79d3e37d75f640f8e5d9bcd5b150a0f85014da",
                    "03e3818b65bcc73a7d64064106a859cc1a5a728c4345ff0b641209fba0d90de6e9",
                    "021f2f6e1e50cb6a953935c3601284925decd3fd21bc445712576873fb8c6ebc18",
                ]),
                expect: fmt(vec![
                    "021f2f6e1e50cb6a953935c3601284925decd3fd21bc445712576873fb8c6ebc18",
                    "022df8750480ad5b26950b25c7ba79d3e37d75f640f8e5d9bcd5b150a0f85014da",
                    "03e3818b65bcc73a7d64064106a859cc1a5a728c4345ff0b641209fba0d90de6e9",
                ]),
            },
            // Non-BIP67 vectors
            Vector {
                input: fmt(vec![
                    "02c690d642c1310f3a1ababad94e3930e4023c930ea472e7f37f660fe485263b88",
                    "0234dd69c56c36a41230d573d68adeae0030c9bc0bf26f24d3e1b64c604d293c68",
                    "041a181bd0e79974bd7ca552e09fc42ba9c3d5dbb3753741d6f0ab3015dbfd9a22d6b001a32f5f51ac6f2c0f35e73a6a62f59e848fa854d3d21f3f231594eeaa46",
                    "032b8324c93575034047a52e9bca05a46d8347046b91a032eff07d5de8d3f2730b",
                    "04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc3816753d96001fd7cba3ce5372f5c9a0d63708183033538d07b1e532fc43aaacfa",
                    "028e1c947c8c0b8ed021088b8e981491ac7af2b8fabebea1abdb448424c8ed75b7",
                    "045d753414fa292ea5b8f56e39cfb6a0287b2546231a5cb05c4b14ab4b463d171f5128148985b23eccb1e2905374873b1f09b9487f47afa6b1f2b0083ac8b4f7e8",
                    "03004a8a3d242d7957c0b60fb7208d386fa6a0193aabd1f3f095ffd0ac097e447b",
                    "04eb0db2d71ccbb0edd8fb35092cbcae2f7fa1f06d4c170804bf52007924b569a8d2d6f6bc8fd2b3caa3253fa1bb674443743bf7fb9f94f9c0b0831a252894cfa8",
                    "04516cde23e14f2319423b7a4a7ae48b1dadceb5e9c123198d417d10895684c42eb05e210f90ccbc72448803a22312e3f122ff2939956ccef4f7316f836295ddd5",
                    "038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354",
                    "04c6bec3b07586a4b085a78cbb97e9bab6f1d3c9ebf299b65dec85213c5eacd44487de86017183120bb7ea3b6c6660c5037615fe1add2a73f800cbeeae22c60438",
                    "03e1a1cfa9eaff604ae237b7af31ffe4c01be22eb96f3da0e62c5850dd4b4386c1",
                    "028d3a2d9f1b1c5c75845944f93bc183ba23aecde53f1978b8aa1b77661be6114f",
                    "028bde91b10013e08949a318018fedbd896534a549a278e220169ee2a36517c7aa",
                    "04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc38e98ac269ffe028345c31ac8d0a365f29c8f7e7cfccac72f84e1acd02bc554f35",
                ]),
                expect: fmt(vec![
                    "0234dd69c56c36a41230d573d68adeae0030c9bc0bf26f24d3e1b64c604d293c68",
                    "028bde91b10013e08949a318018fedbd896534a549a278e220169ee2a36517c7aa",
                    "028d3a2d9f1b1c5c75845944f93bc183ba23aecde53f1978b8aa1b77661be6114f",
                    "028e1c947c8c0b8ed021088b8e981491ac7af2b8fabebea1abdb448424c8ed75b7",
                    "02c690d642c1310f3a1ababad94e3930e4023c930ea472e7f37f660fe485263b88",
                    "03004a8a3d242d7957c0b60fb7208d386fa6a0193aabd1f3f095ffd0ac097e447b",
                    "032b8324c93575034047a52e9bca05a46d8347046b91a032eff07d5de8d3f2730b",
                    "038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354",
                    "03e1a1cfa9eaff604ae237b7af31ffe4c01be22eb96f3da0e62c5850dd4b4386c1",
                    "041a181bd0e79974bd7ca552e09fc42ba9c3d5dbb3753741d6f0ab3015dbfd9a22d6b001a32f5f51ac6f2c0f35e73a6a62f59e848fa854d3d21f3f231594eeaa46",
                    "04516cde23e14f2319423b7a4a7ae48b1dadceb5e9c123198d417d10895684c42eb05e210f90ccbc72448803a22312e3f122ff2939956ccef4f7316f836295ddd5",
                    "045d753414fa292ea5b8f56e39cfb6a0287b2546231a5cb05c4b14ab4b463d171f5128148985b23eccb1e2905374873b1f09b9487f47afa6b1f2b0083ac8b4f7e8",
                    // These two pubkeys are mirrored. This helps verify the sort past the x value.
                    "04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc3816753d96001fd7cba3ce5372f5c9a0d63708183033538d07b1e532fc43aaacfa",
                    "04c4b0bbb339aa236bff38dbe6a451e111972a7909a126bc424013cba2ec33bc38e98ac269ffe028345c31ac8d0a365f29c8f7e7cfccac72f84e1acd02bc554f35",
                    "04c6bec3b07586a4b085a78cbb97e9bab6f1d3c9ebf299b65dec85213c5eacd44487de86017183120bb7ea3b6c6660c5037615fe1add2a73f800cbeeae22c60438",
                    "04eb0db2d71ccbb0edd8fb35092cbcae2f7fa1f06d4c170804bf52007924b569a8d2d6f6bc8fd2b3caa3253fa1bb674443743bf7fb9f94f9c0b0831a252894cfa8",
                ]),
            },
        ];
        for mut vector in vectors {
            vector.input.sort_by_cached_key(|k| LegacyPublicKey::to_sort_key(*k));
            assert_eq!(vector.input, vector.expect);
        }
    }

    #[test]
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    fn public_key_constructors() {
        let pk = Keypair::generate().to_public_key().to_inner();

        let _ = LegacyPublicKey::from_secp(pk);
        let _ = LegacyPublicKey::from_secp_uncompressed(pk);
    }

    #[test]
    #[cfg(feature = "hex")]
    fn public_key_from_str_wrong_length() {
        // Sanity checks, we accept string length 130 digits.
        let s = "042e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af191923a2964c177f5b5923ae500fca49e99492d534aa3759d6b25a8bc971b133";
        assert_eq!(s.len(), 130);
        assert!(s.parse::<LegacyPublicKey>().is_ok());
        // And 66 digits.
        let s = "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af";
        assert_eq!(s.len(), 66);
        assert!(s.parse::<LegacyPublicKey>().is_ok());

        let s = "aoeusthb";
        assert_eq!(s.len(), 8);
        let res = s.parse::<LegacyPublicKey>();
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), ParsePublicKeyError::InvalidHexLength(8));
    }

    #[test]
    #[cfg(feature = "hex")]
    fn public_key_from_str_invalid_str() {
        // Ensuring test cases fail when LegacyPublicKey::from_str is used on invalid keys
        let s = "042e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af191923a2964c177f5b5923ae500fca49e99492d534aa3759d6b25a8bc971b142";
        assert_eq!(s.len(), 130);
        let res = s.parse::<LegacyPublicKey>();
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            ParsePublicKeyError::Encoding(FromSliceError::PublicKey(InvalidPublicKeyError))
        );

        let s = "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd169";
        assert_eq!(s.len(), 66);
        let res = s.parse::<LegacyPublicKey>();
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            ParsePublicKeyError::Encoding(FromSliceError::PublicKey(InvalidPublicKeyError))
        );

        let s = "062e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af191923a2964c177f5b5923ae500fca49e99492d534aa3759d6b25a8bc971b133";
        assert_eq!(s.len(), 130);
        let res = s.parse::<LegacyPublicKey>();
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), ParsePublicKeyError::Encoding(FromSliceError::KeyPrefix(6)));

        let s = "042e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af191923a2964c177f5b5923ae500fca49e99492d534aa3759d6b25a8bc971b13g";
        assert_eq!(s.len(), 130);
        let res = s.parse::<LegacyPublicKey>();
        assert!(res.is_err());
        if let Err(ParsePublicKeyError::InvalidChar(err)) = res {
            assert_eq!(err.pos(), 129);
        } else {
            panic!("expected ParsePublicKeyError::InvalidChar");
        }

        let s = "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1ag";
        assert_eq!(s.len(), 66);
        let res = s.parse::<LegacyPublicKey>();
        assert!(res.is_err());
        if let Err(ParsePublicKeyError::InvalidChar(err)) = res {
            assert_eq!(err.pos(), 65);
        } else {
            panic!("expected ParsePublicKeyError::InvalidChar");
        }
    }

    #[test]
    #[allow(deprecated)] // tests the deprecated function
    #[allow(deprecated_in_future)]
    fn invalid_private_key_len() {
        use network::Network;
        assert!(PrivateKey::from_slice(&[1u8; 31], Network::Regtest).is_err());
        assert!(PrivateKey::from_slice(&[1u8; 33], Network::Regtest).is_err());
    }

    #[test]
    #[cfg(feature = "hex")]
    fn xonly_pubkey_from_bytes() {
        let key_bytes = &hex::decode_to_array::<32>(
            "5b1e57ec453cd33fdc7cfc901450a3931fd315422558f2fb7fefb064e6e7d60d",
        )
        .expect("Failed to convert hex string to byte array");
        let xonly_pub_key = XOnlyPublicKey::from_byte_array(key_bytes)
            .expect("Failed to create an XOnlyPublicKey from a byte array");
        // Confirm that the public key from bytes serializes back to the same bytes
        assert_eq!(&xonly_pub_key.serialize().0, key_bytes);
    }

    #[test]
    #[cfg(feature = "hex")]
    fn xonly_pubkey_to_inner() {
        let key_bytes = &hex::decode_to_array::<32>(
            "5b1e57ec453cd33fdc7cfc901450a3931fd315422558f2fb7fefb064e6e7d60d",
        )
        .expect("Failed to convert hex string to byte array");
        let inner_key = secp256k1::XOnlyPublicKey::from_byte_array(*key_bytes)
            .expect("Failed to create a secp256k1 x-only public key from a byte array");
        let btc_pubkey = XOnlyPublicKey::from(inner_key);
        // Confirm that the to_inner() returns the same data that was initially wrapped
        assert_eq!(inner_key, btc_pubkey.to_inner());
    }

    #[test]
    #[cfg(feature = "hex")]
    #[cfg(feature = "alloc")]
    fn keypair_from_str_roundtrip() {
        #[cfg(feature = "rand")]
        #[cfg(feature = "std")]
        let keypair = Keypair::generate();
        #[cfg(not(all(feature = "rand", feature = "std")))]
        let keypair = {
            let bytes = hex::decode_to_array::<32>(
                "1ede31b0e7e47c2afc65ffd158b1b1b9d3b752bba8fd117dc8b9e944a390e8d9",
            )
            .unwrap();
            let sk = PrivateKey::from_secret_bytes(&bytes).unwrap();
            Keypair::from_private_key(&sk)
        };

        // Use secp256k1::DisplaySecret, since no key type implements Display
        let encoded = format!("{}", keypair.as_inner().display_secret());
        let decoded = encoded.parse::<Keypair>().unwrap();
        assert_eq!(decoded, keypair);
    }

    #[test]
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    fn keypair_secp_roundtrip() {
        let bitcoin_key = Keypair::generate();
        let secp_key =
            secp256k1::Keypair::from_secret_bytes(bitcoin_key.to_secret_bytes()).unwrap();
        assert_eq!(Keypair::from_secp(secp_key), bitcoin_key);
    }

    #[test]
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    fn public_key_secp_roundtrip() {
        let bitcoin_key = Keypair::generate().to_legacy_public_key();
        let secp_key =
            secp256k1::PublicKey::from_byte_array_compressed(bitcoin_key.serialize_compressed())
                .unwrap();
        assert_eq!(LegacyPublicKey::from_secp(secp_key), bitcoin_key);
        // Also assert that generating a secp from compressed or uncompressed yields the same value
        assert_eq!(
            secp256k1::PublicKey::from_byte_array_uncompressed(
                bitcoin_key.serialize_uncompressed()
            )
            .unwrap(),
            secp_key,
        );
    }

    #[test]
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    fn xonly_secp_roundtrip() {
        let bitcoin_key = Keypair::generate().to_x_only_public_key();
        let secp_key =
            secp256k1::XOnlyPublicKey::from_byte_array(bitcoin_key.serialize().0).unwrap();
        assert_eq!(bitcoin_key, XOnlyPublicKey::from_secp(secp_key, bitcoin_key.parity()),);
    }

    #[test]
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    fn private_key_secp_roundtrip() {
        let bitcoin_key = PrivateKey::generate();
        let secp_key =
            secp256k1::SecretKey::from_secret_bytes(bitcoin_key.to_secret_bytes()).unwrap();
        assert_eq!(PrivateKey::from_secp(secp_key), bitcoin_key);
    }

    #[test]
    #[cfg(feature = "rand")]
    #[cfg(feature = "std")]
    fn serialized_legacy_public_key_roundtrip() {
        let key = Keypair::generate().to_legacy_public_key();
        assert!(key.compressed());
        let serialized = &key.serialize();
        assert_eq!(serialized.len(), 33);
        let deser = LegacyPublicKey::from_slice(serialized).unwrap();
        assert_eq!(deser, key);

        let key = key.with_compressedness(false);
        let serialized = &key.serialize();
        assert_eq!(serialized.len(), 65);
        let deser = LegacyPublicKey::from_slice(serialized).unwrap();
        assert_eq!(deser, key);
    }

    #[test]
    fn xonly_pubkey_verify() {
        let keypair = "0101010101010101010101010101010101010101010101010101010101010101"
            .parse::<Keypair>()
            .unwrap();
        let xonly = keypair.to_x_only_public_key();
        let msg = b"test message for schnorr verification";
        let secp_sig = keypair.raw_bip340_sign(msg);
        let sig = taproot::Signature {
            signature: secp_sig,
            sighash_type: crate::sighash::TapSighashType::Default,
        };

        assert!(xonly.verify(msg, sig).is_ok());
        assert!(matches!(xonly.verify(b"different message", sig).unwrap_err(), VerifyError));
    }
}
