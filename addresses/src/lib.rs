// SPDX-License-Identifier: CC0-1.0

//! # Bitcoin Addresses
//!
//! Bitcoin addresses do not appear on chain; rather, they are conventions used by Bitcoin (wallet)
//! software to communicate where coins should be sent and are based on the output type e.g., P2WPKH.
//!
//! This crate can be used in a no-std environment, with or without an allocator.
//!
//! # Working without an allocator
//!
//! Substantial portions of the crate functionality are available without an allocator
//! (i.e. the `alloc` feature).
//!
//! Available without `alloc`:
//!
//! - Constructing addresses: [`Address::p2pkh`], [`Address::p2sh_from_hash`], [`Address::p2wpkh`],
//!   [`Address::p2wsh_from_hash`], [`Address::p2tr`], [`Address::p2tr_tweaked`], [`Address::p2a`],
//!   and [`Address::from_witness_program`].
//! - Parsing legacy (base58) addresses with [`Address::from_base58_str`].
//! - Formatting addresses using `Display` and `Debug`. Both legacy and SegWit addresses can be
//!   displayed.
//! - Inspecting addresses e.g., [`Address::address_type`], [`Address::to_address_data`],
//!   [`Address::is_valid_for_network`], and [`Address::is_related_to_pubkey`].
//!
//! Requires `alloc`:
//!
//! - Parsing bech32 (SegWit) addresses i.e., `Address::from_bech32_str`. Importantly, this also
//!   means `FromStr`/`str::parse` and `serde` deserialization require `alloc`.
//! - Anything that builds a script e.g., `Address::script_pubkey`, `Address::p2sh`,
//!   `Address::p2wsh`, `Address::p2shwpkh`, `Address::p2shwsh`, and `ScriptPubKeyBufExt`.
//!
//! # Examples
//!
//! ### Creating a new address from a randomly-generated key pair.
//!
//! ```rust
//! #[cfg(feature = "rand")]
//! #[cfg(feature = "std")]
//! {
//! use bitcoin_crypto::secp256k1::rand;
//! use bitcoin_crypto::key::LegacyPublicKey;
//! use bitcoin_addresses::{Address, AddressParams};
//!
//! // Generate random key pair.
//! let (_sk, pk) = secp256k1::generate_keypair(&mut rand::rng());
//! let public_key = LegacyPublicKey::from_secp(pk); // Or `LegacyPublicKey::from(pk)`.
//!
//! // Generate a mainnet pay-to-pubkey-hash address.
//! let address = Address::p2pkh(&public_key, AddressParams::MAINNET);
//! }
//! ```
//!
//! ### Using an `Address` as a struct field.
//!
//! ```rust
//! # #[cfg(feature = "serde")]
//! # #[cfg(feature = "alloc")]
//! # {
//! # use serde::{self, Deserialize, Serialize};
//! use bitcoin_addresses::{Address, NetworkValidation, NetworkValidationUnchecked};
//! #[derive(Serialize, Deserialize)]
//! struct Foo<V>
//!     where V: NetworkValidation,
//! {
//!     #[serde(bound(deserialize = "V: NetworkValidationUnchecked"))]
//!     address: Address<V>,
//! }
//! # }
//! ```
//!
//! ref: <https://sprovoost.nl/2022/11/10/what-is-a-bitcoin-address/>

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg, cfg_version))]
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

pub extern crate base58;
pub extern crate bech32;
pub extern crate crypto;
pub extern crate network;
pub extern crate primitives;
#[cfg(feature = "serde")]
pub extern crate serde;
pub extern crate taproot_primitives;

pub mod error;
pub mod witness_program;

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(no_inline)]
pub use self::error::{
    Base58Error, FromScriptError, InvalidLegacyPrefixError,
    LegacyAddressTooLongError, UnknownAddressTypeError, UnknownHrpError
};
#[cfg(feature = "alloc")]
#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(no_inline)]
pub use self::error::{
    Bech32Error, NetworkValidationError,
    ParseError, ParseBech32Error,
};

#[cfg(feature = "alloc")]
use alloc::format;
#[cfg(feature = "alloc")]
use alloc::string::String;
use core::fmt;
use core::marker::PhantomData;
use core::str::FromStr;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use bech32::{Fe32, Hrp};
use crypto::key::{
    FullPublicKey, LegacyPublicKey, PubkeyHash, TweakedPublicKey, UntweakedPublicKey,
    XOnlyPublicKey,
};
use hashes::{hash160, HashEngine};
use internals::array::ArrayExt as _;
use network::NetworkKind;
#[cfg(feature = "alloc")]
use primitives::opcodes::all::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
#[cfg(feature = "alloc")]
use primitives::opcodes::Opcode;
#[cfg(feature = "alloc")]
use primitives::script::{
    Builder, PushBytes, RedeemScriptError, Script, ScriptBuf, ScriptHashableTag, ScriptPubKey,
    ScriptPubKeyBuf, WitnessScript, WitnessScriptSizeError,
};
use primitives::script::{ScriptHash, WScriptHash};
#[cfg(feature = "alloc")]
use primitives::witness_version::WitnessVersion;
use taproot_primitives::TapNodeHash;
#[cfg(feature = "alloc")]
use taproot_primitives::TapTweak as _;
use witness_program::WitnessProgram;

#[cfg(feature = "alloc")]
const OP_PUSHBYTES_0: Opcode = Opcode::from_u8(0x00);

/// Bitcoin Mainnet pubkey address prefix.
pub const PUBKEY_ADDRESS_PREFIX_MAIN: u8 = 0; // 0x00
/// Bitcoin Mainnet script address prefix.
pub const SCRIPT_ADDRESS_PREFIX_MAIN: u8 = 5; // 0x05
/// Bitcoin test networks (testnet, signet, regtest) pubkey address prefix.
pub const PUBKEY_ADDRESS_PREFIX_TEST: u8 = 111; // 0x6f
/// Bitcoin test networks (testnet, signet, regtest) script address prefix.
pub const SCRIPT_ADDRESS_PREFIX_TEST: u8 = 196; // 0xc4

/// Extension functionality for the [`ScriptPubKeyBuf`] type.
#[cfg(feature = "alloc")]
pub trait ScriptPubKeyBufExt: sealed::Sealed {
    /// Generates P2PK-type of scriptPubkey.
    fn new_p2pk(pubkey: LegacyPublicKey) -> Self;

    /// Generates P2PKH-type of scriptPubkey.
    fn new_p2pkh(pubkey_hash: PubkeyHash) -> Self;

    /// Generates P2TR for script spending path using an internal public key and some optional
    /// script tree Merkle root.
    fn new_p2tr<K: Into<UntweakedPublicKey>>(
        internal_key: K,
        merkle_root: Option<TapNodeHash>,
    ) -> Self;

    /// Generates P2TR for key spending path for a known [`TweakedPublicKey`].
    fn new_p2tr_tweaked(output_key: TweakedPublicKey) -> Self;

    /// Generates P2WSH-type of scriptPubkey with a given [`WitnessProgram`].
    fn new_witness_program(witness_program: &WitnessProgram) -> Self;
}

#[cfg(feature = "alloc")]
impl ScriptPubKeyBufExt for ScriptPubKeyBuf {
    fn new_p2pk(pubkey: LegacyPublicKey) -> Self {
        Builder::new().push_slice(pubkey.serialize()).push_opcode(OP_CHECKSIG).into_script()
    }

    fn new_p2pkh(pubkey_hash: PubkeyHash) -> Self {
        Builder::new()
            .push_opcode(OP_DUP)
            .push_opcode(OP_HASH160)
            .push_slice(pubkey_hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    fn new_p2tr<K: Into<UntweakedPublicKey>>(
        internal_key: K,
        merkle_root: Option<TapNodeHash>,
    ) -> Self {
        let internal_key = internal_key.into();
        let output_key = internal_key.tap_tweak(merkle_root);
        // output key is 32 bytes long, so it's safe to use `new_witness_program_unchecked` (Segwitv1)
        new_witness_program_unchecked(WitnessVersion::V1, output_key.serialize())
    }

    fn new_p2tr_tweaked(output_key: TweakedPublicKey) -> Self {
        // output key is 32 bytes long, so it's safe to use `new_witness_program_unchecked` (Segwitv1)
        new_witness_program_unchecked(WitnessVersion::V1, output_key.serialize())
    }

    fn new_witness_program(witness_program: &WitnessProgram) -> Self {
        Builder::new()
            .push_opcode(witness_program.version().into())
            .push_slice(witness_program.program())
            .into_script()
    }
}

/// The different types of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AddressType {
    /// Pay to pubkey hash.
    P2pkh,
    /// Pay to script hash.
    P2sh,
    /// Pay to witness pubkey hash.
    P2wpkh,
    /// Pay to witness script hash.
    P2wsh,
    /// Pay to Taproot.
    P2tr,
    /// Pay to anchor.
    P2a,
}

impl fmt::Display for AddressType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match *self {
            Self::P2pkh => "p2pkh",
            Self::P2sh => "p2sh",
            Self::P2wpkh => "p2wpkh",
            Self::P2wsh => "p2wsh",
            Self::P2tr => "p2tr",
            Self::P2a => "p2a",
        })
    }
}

impl FromStr for AddressType {
    type Err = UnknownAddressTypeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "p2pkh" => Ok(Self::P2pkh),
            "p2sh" => Ok(Self::P2sh),
            "p2wpkh" => Ok(Self::P2wpkh),
            "p2wsh" => Ok(Self::P2wsh),
            "p2tr" => Ok(Self::P2tr),
            "p2a" => Ok(Self::P2a),
            _ => Err(UnknownAddressTypeError(s.into())),
        }
    }
}

mod sealed {
    pub trait NetworkValidation {}
    impl NetworkValidation for super::NetworkChecked {}
    impl NetworkValidation for super::NetworkUnchecked {}

    pub trait NetworkValidationUnchecked {}
    impl NetworkValidationUnchecked for super::NetworkUnchecked {}

    #[cfg(feature = "alloc")]
    pub trait Sealed {}
    #[cfg(feature = "alloc")]
    impl Sealed for super::ScriptPubKeyBuf {}
}

/// Marker of status of address's network validation. See section [*Parsing addresses*](Address#parsing-addresses)
/// on [`Address`] for details.
pub trait NetworkValidation:
    sealed::NetworkValidation + Sync + Send + Sized + Unpin + Copy
{
    /// Indicates whether this `NetworkValidation` is `NetworkChecked` or not.
    const IS_CHECKED: bool;
}

/// Marker trait for `FromStr` and `serde::Deserialize`.
///
/// This allows users to use `V: NetworkValidation` in conjunction with derives. Is only ever
/// implemented for `NetworkUnchecked`.
pub trait NetworkValidationUnchecked:
    NetworkValidation + sealed::NetworkValidationUnchecked + Sync + Send + Sized + Unpin
{
}

/// Marker that address's network has been successfully validated. See section [*Parsing addresses*](Address#parsing-addresses)
/// on [`Address`] for details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkChecked {}

/// Marker that address's network has not yet been validated. See section [*Parsing addresses*](Address#parsing-addresses)
/// on [`Address`] for details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkUnchecked {}

impl NetworkValidation for NetworkChecked {
    const IS_CHECKED: bool = true;
}
impl NetworkValidation for NetworkUnchecked {
    const IS_CHECKED: bool = false;
}

impl NetworkValidationUnchecked for NetworkUnchecked {}

#[cfg(feature = "serde")]
impl serde::Serialize for NetworkChecked {
    fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
        match *self {}
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for NetworkChecked {
    fn deserialize<D: serde::Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
        Err(serde::de::Error::custom("NetworkChecked has no variants"))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for NetworkUnchecked {
    fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
        match *self {}
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for NetworkUnchecked {
    fn deserialize<D: serde::Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
        Err(serde::de::Error::custom("NetworkUnchecked has no variants"))
    }
}

/// The inner representation of an address, without the network validation tag.
///
/// This struct represents the inner representation of an address without the network validation
/// tag, which is used to ensure that addresses are used only on the appropriate network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum AddressInner {
    P2pkh { hash: PubkeyHash, network: NetworkKind },
    P2sh { hash: ScriptHash, network: NetworkKind },
    Segwit { program: WitnessProgram, hrp: KnownHrp },
}

/// Formats bech32 as upper case if alternate formatting is chosen (`{:#}`).
impl fmt::Display for AddressInner {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        match self {
            &Self::P2pkh { hash, network } => {
                let mut prefixed = [0; 21];
                prefixed[0] = match network {
                    NetworkKind::Main => PUBKEY_ADDRESS_PREFIX_MAIN,
                    NetworkKind::Test => PUBKEY_ADDRESS_PREFIX_TEST,
                };
                prefixed[1..].copy_from_slice(hash.as_byte_array());
                base58::Base58CkString::encode(&prefixed[..])
                    .expect("prefixed is short enough to be encode infallibly")
                    .fmt(fmt)
            }
            Self::P2sh { hash, network } => {
                let mut prefixed = [0; 21];
                prefixed[0] = match network {
                    NetworkKind::Main => SCRIPT_ADDRESS_PREFIX_MAIN,
                    NetworkKind::Test => SCRIPT_ADDRESS_PREFIX_TEST,
                };
                prefixed[1..].copy_from_slice(hash.as_byte_array());
                base58::Base58CkString::encode(&prefixed[..])
                    .expect("prefixed is short enough to be encode infallibly")
                    .fmt(fmt)
            }
            Self::Segwit { program, hrp } => {
                let hrp = hrp.to_hrp();
                let version = Fe32::try_from(program.version().to_num())
                    .expect("version nums 0-16 are valid fe32 values");
                let program = program.program.as_slice();

                if fmt.alternate() {
                    bech32::segwit::encode_upper_to_fmt_unchecked(fmt, hrp, version, program)
                } else {
                    bech32::segwit::encode_lower_to_fmt_unchecked(fmt, hrp, version, program)
                }
            }
        }
    }
}

/// Known bech32 human-readable parts.
///
/// This is the human-readable part before the separator (`1`) in a bech32 encoded address e.g.,
/// the "bc" in "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5".
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum KnownHrp {
    /// The main Bitcoin network.
    Mainnet,
    /// The test networks, testnet (testnet3), testnet4, testnet5, and signet.
    Testnets,
    /// The regtest network.
    Regtest,
}

impl KnownHrp {
    /// Constructs a new [`KnownHrp`] from a [`bech32::Hrp`].
    #[cfg(feature = "alloc")]
    fn from_hrp(hrp: Hrp) -> Result<Self, UnknownHrpError> {
        if hrp == bech32::hrp::BC {
            Ok(Self::Mainnet)
        } else if hrp.is_valid_on_testnet() || hrp.is_valid_on_signet() {
            Ok(Self::Testnets)
        } else if hrp == bech32::hrp::BCRT {
            Ok(Self::Regtest)
        } else {
            Err(UnknownHrpError(hrp.as_str().into()))
        }
    }

    /// Converts, infallibly a known HRP to a [`bech32::Hrp`].
    fn to_hrp(self) -> Hrp {
        match self {
            Self::Mainnet => bech32::hrp::BC,
            Self::Testnets => bech32::hrp::TB,
            Self::Regtest => bech32::hrp::BCRT,
        }
    }

    /// Converts this to a [`NetworkKind`].
    fn to_network_kind(self) -> NetworkKind {
        match self {
            Self::Mainnet => NetworkKind::Main,
            Self::Testnets => NetworkKind::Test,
            Self::Regtest => NetworkKind::Test,
        }
    }
}

/// Parameters that define how an [`Address`] is serialized.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressParams {
    /// Determines the version byte prefixed to legacy (base58) addresses.
    network_kind: NetworkKind,
    /// Determines the hrp of SegWit (bech32) addresses.
    hrp: KnownHrp,
}

impl AddressParams {
    /// The address parameters of the main Bitcoin network.
    pub const MAINNET: Self = Self { network_kind: NetworkKind::Main, hrp: KnownHrp::Mainnet };

    /// The address parameters of the testnet3 network.
    pub const TESTNET3: Self = Self { network_kind: NetworkKind::Test, hrp: KnownHrp::Testnets };

    /// The address parameters of the testnet4 network.
    pub const TESTNET4: Self = Self { network_kind: NetworkKind::Test, hrp: KnownHrp::Testnets };

    /// The address parameters of the testnet5 network.
    pub const TESTNET5: Self = Self { network_kind: NetworkKind::Test, hrp: KnownHrp::Testnets };

    /// The address parameters of the signet network.
    pub const SIGNET: Self = Self { network_kind: NetworkKind::Test, hrp: KnownHrp::Testnets };

    /// The address parameters of the regtest network.
    pub const REGTEST: Self = Self { network_kind: NetworkKind::Test, hrp: KnownHrp::Regtest };
}

impl fmt::Display for AddressParams {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self.hrp {
            KnownHrp::Mainnet => "mainnet",
            KnownHrp::Testnets => "testnet or signet",
            KnownHrp::Regtest => "regtest",
        };
        f.write_str(s)
    }
}

/// The data encoded by an `Address`.
///
/// This is the data used to encumber an output that pays to this address i.e., it is the address
/// excluding the network information.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AddressData {
    /// Data encoded by a P2PKH address.
    P2pkh {
        /// The pubkey hash used to encumber outputs to this address.
        pubkey_hash: PubkeyHash,
    },
    /// Data encoded by a P2SH address.
    P2sh {
        /// The script hash used to encumber outputs to this address.
        script_hash: ScriptHash,
    },
    /// Data encoded by a SegWit address.
    Segwit {
        /// The witness program used to encumber outputs to this address.
        witness_program: WitnessProgram,
    },
}

// Defined in `REPO_DIR/include/newtype.rs`.
transparent_newtype! {
    /// A Bitcoin address.
    ///
    /// # Parsing addresses
    ///
    /// When parsing string as an address, one has to pay attention to the network, on which the parsed
    /// address is supposed to be valid. For the purpose of this validation, `Address` has
    /// [`is_valid_for_network`](Address<NetworkUnchecked>::is_valid_for_network) method. In order to provide more safety,
    /// enforced by compiler, `Address` also contains a special marker type, which indicates whether network of the parsed
    /// address has been checked. This marker type will prevent from calling certain functions unless the network
    /// verification has been successfully completed.
    ///
    /// The result of parsing an address is `Address<NetworkUnchecked>` suggesting that network of the parsed address
    /// has not yet been verified. To perform this verification, method [`require_network`](Address<NetworkUnchecked>::require_network)
    /// can be called, providing network on which the address is supposed to be valid. If the verification succeeds,
    /// `Address<NetworkChecked>` is returned.
    ///
    /// The types `Address` and `Address<NetworkChecked>` are synonymous, i.e. they can be used interchangeably.
    ///
    /// ```rust
    /// # #[cfg(feature = "alloc")] {
    /// use std::str::FromStr;
    /// use bitcoin_addresses::{Address, AddressParams, NetworkUnchecked, NetworkChecked};
    ///
    /// // variant 1
    /// let address: Address<NetworkUnchecked> = "32iVBEu4dxkUQk9dJbZUiBiQdmypcEyJRf".parse().unwrap();
    /// let _address: Address<NetworkChecked> = address.require_network(AddressParams::MAINNET).unwrap();
    ///
    /// // variant 2
    /// let _address: Address = Address::from_str("32iVBEu4dxkUQk9dJbZUiBiQdmypcEyJRf").unwrap()
    ///                .require_network(AddressParams::MAINNET).unwrap();
    ///
    /// // variant 3
    /// let _address: Address<NetworkChecked> = "32iVBEu4dxkUQk9dJbZUiBiQdmypcEyJRf".parse::<Address<_>>()
    ///                .unwrap().require_network(AddressParams::MAINNET).unwrap();
    /// # }
    /// ```
    ///
    /// ### Formatting addresses
    ///
    /// To format address into its textual representation, both `Debug` (for usage in programmer-facing,
    /// debugging context) and `Display` (for user-facing output) can be used, with the following caveats:
    ///
    /// 1. `Display` is implemented only for `Address<NetworkChecked>`:
    ///
    /// ```
    /// # #[cfg(feature = "alloc")] {
    /// # use bitcoin_addresses::{Address, NetworkChecked};
    /// let address: Address<NetworkChecked> = "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".parse::<Address<_>>()
    ///                .unwrap().assume_checked();
    /// assert_eq!(address.to_string(), "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM");
    /// # }
    /// ```
    ///
    /// ```ignore
    /// # use bitcoin_addresses::{Address, NetworkChecked};
    /// let address: Address<NetworkUnchecked> = "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".parse::<Address<_>>()
    ///                .unwrap();
    /// let s = address.to_string(); // does not compile
    /// ```
    ///
    /// 2. `Debug` on `Address<NetworkUnchecked>` does not produce clean address but address wrapped by
    ///    an indicator that its network has not been checked. This is to encourage programmer to properly
    ///    check the network and use `Display` in user-facing context.
    ///
    /// ```
    /// # #[cfg(feature = "alloc")] {
    /// # use bitcoin_addresses::{Address, NetworkUnchecked};
    /// let address: Address<NetworkUnchecked> = "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".parse::<Address<_>>()
    ///                .unwrap();
    /// assert_eq!(format!("{:?}", address), "Address<NetworkUnchecked>(132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM)");
    /// # }
    /// ```
    ///
    /// ```
    /// # #[cfg(feature = "alloc")] {
    /// # use bitcoin_addresses::{Address, NetworkChecked};
    /// let address: Address<NetworkChecked> = "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".parse::<Address<_>>()
    ///                .unwrap().assume_checked();
    /// assert_eq!(format!("{:?}", address), "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM");
    /// # }
    /// ```
    ///
    /// # Relevant BIPs
    ///
    /// * [BIP-0013 - Address Format for pay-to-script-hash](https://github.com/bitcoin/bips/blob/master/bip-0013.mediawiki)
    /// * [BIP-0016 - Pay to Script Hash](https://github.com/bitcoin/bips/blob/master/bip-0016.mediawiki)
    /// * [BIP-0141 - Segregated Witness (Consensus layer)](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki)
    /// * [BIP-0142 - Address Format for Segregated Witness](https://github.com/bitcoin/bips/blob/master/bip-0142.mediawiki)
    /// * [BIP-0341 - Taproot: SegWit version 1 spending rules](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
    /// * [BIP-0350 - Bech32m format for v1+ witness addresses](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    // The `#[repr(transparent)]` attribute is used to guarantee the layout of the `Address` struct. It
    // is an implementation detail and users should not rely on it in their code.
    pub struct Address<V = NetworkChecked>(PhantomData<V>, AddressInner)
    where
        V: NetworkValidation;

    impl<V> Address<V> {
        fn from_inner_ref(inner: &_) -> &Self;
    }
}

#[cfg(feature = "serde")]
struct DisplayUnchecked<'a, N: NetworkValidation>(&'a Address<N>);

#[cfg(feature = "serde")]
impl<N: NetworkValidation> fmt::Display for DisplayUnchecked<'_, N> {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self.0.inner(), fmt)
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "serde")]
impl<'de, U: NetworkValidationUnchecked> serde::Deserialize<'de> for Address<U> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        use core::fmt::Formatter;

        struct Visitor<U>(PhantomData<U>);
        impl<U> serde::de::Visitor<'_> for Visitor<U>
        where
            U: NetworkValidationUnchecked + NetworkValidation,
            Address<U>: FromStr,
        {
            type Value = Address<U>;

            fn expecting(&self, f: &mut Formatter) -> core::fmt::Result {
                f.write_str("A Bitcoin address")
            }

            fn visit_str<E>(self, v: &str) -> core::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                // We know that `U` is only ever `NetworkUnchecked` but the compiler does not.
                let address = v.parse::<Address<NetworkUnchecked>>().map_err(E::custom)?;
                Ok(Address::from_inner(address.to_inner()))
            }
        }

        deserializer.deserialize_str(Visitor(PhantomData::<U>))
    }
}

#[cfg(feature = "serde")]
impl<V: NetworkValidation> serde::Serialize for Address<V> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(&DisplayUnchecked(self))
    }
}

/// Methods on [`Address`] that can be called on both `Address<NetworkChecked>` and
/// `Address<NetworkUnchecked>`.
impl<V: NetworkValidation> Address<V> {
    fn from_inner(inner: AddressInner) -> Self { Self(PhantomData, inner) }

    fn to_inner(self) -> AddressInner { self.1 }

    fn inner(&self) -> &AddressInner { &self.1 }

    /// Returns a reference to the address as if it was unchecked.
    pub fn as_unchecked(&self) -> &Address<NetworkUnchecked> {
        Address::from_inner_ref(self.inner())
    }

    /// Marks the network of this address as unchecked.
    pub fn to_unchecked(self) -> Address<NetworkUnchecked> { Address::from_inner(self.to_inner()) }

    /// Marks the network of this address as unchecked.
    #[deprecated(since = "0.33.0", note = "use to_unchecked instead")]
    pub fn into_unchecked(self) -> Address<NetworkUnchecked> {
        Address::from_inner(self.to_inner())
    }

    /// Returns the [`NetworkKind`] of this address.
    pub fn network_kind(&self) -> NetworkKind {
        match *self.inner() {
            AddressInner::P2pkh { hash: _, ref network } => *network,
            AddressInner::P2sh { hash: _, ref network } => *network,
            AddressInner::Segwit { program: _, ref hrp } => (*hrp).to_network_kind(),
        }
    }

    /// Constructs a new address using the given [`AddressParams`].
    ///
    /// Only the network of the address is changed, the payload (public key hash, script
    /// hash, or witness program) is left untouched.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "alloc")]
    /// # fn example() -> Result<(), bitcoin_addresses::ParseError> {
    /// use bitcoin_addresses::{Address, AddressParams};
    ///
    /// let mainnet: Address = "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM".parse::<Address<_>>()?
    ///     .require_network(AddressParams::MAINNET)?;
    /// assert_eq!(mainnet.to_string(), "132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM");
    ///
    /// // The same public key hash, but encoded with the testnet prefix.
    /// let testnet = mainnet.with_params(AddressParams::TESTNET4);
    /// assert_eq!(testnet.to_string(), "mhYCK8wSgwctbFnc3u9fCzzF8XgodR9KHX");
    /// # Ok(())
    /// # }
    /// # #[cfg(feature = "alloc")]
    /// # example().unwrap();
    /// ```
    #[must_use]
    pub fn with_params(&self, params: AddressParams) -> Address {
        let new_inner = match *self.inner() {
            AddressInner::P2pkh { hash, network: _ } =>
                AddressInner::P2pkh { hash, network: params.network_kind },
            AddressInner::P2sh { hash, network: _ } =>
                AddressInner::P2sh { hash, network: params.network_kind },
            AddressInner::Segwit { program, hrp: _ } =>
                AddressInner::Segwit { program, hrp: params.hrp },
        };
        // Fine to return NetworkChecked, as .require_network(network) is infallible.
        Address::from_inner(new_inner)
    }
}

/// Methods and functions that can be called only on `Address<NetworkChecked>`.
impl Address {
    /// Constructs a new pay-to-public-key-hash (P2PKH) [`Address`] from a public key.
    ///
    /// This is the preferred non-witness type address.
    #[inline]
    pub fn p2pkh(pk: impl Into<PubkeyHash>, params: impl Into<AddressParams>) -> Self {
        let hash = pk.into();
        let network = params.into().network_kind;
        Self::from_inner(AddressInner::P2pkh { hash, network })
    }

    /// Constructs a new pay-to-script-hash (P2SH) [`Address`] from a script.
    ///
    /// This address type was introduced with BIP-0016 and is the popular type to implement multi-sig
    /// these days.
    ///
    /// # Errors
    ///
    /// Returns an error if the script exceeds 520 bytes or is a SegWit version 1+ witness program.
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn p2sh<T: ScriptHashableTag>(
        redeem_script: &Script<T>,
        params: impl Into<AddressParams>,
    ) -> Result<Self, RedeemScriptError> {
        let hash = redeem_script.script_hash()?;
        Ok(Self::p2sh_from_hash(hash, params))
    }

    /// Constructs a new pay-to-script-hash (P2SH) [`Address`] from a script hash.
    ///
    /// <div class="warning">
    ///
    /// The `hash` pre-image (redeem script) must not exceed 520 bytes in length
    /// otherwise outputs created from the returned address will be un-spendable.
    ///
    /// </div>
    pub fn p2sh_from_hash(hash: ScriptHash, params: impl Into<AddressParams>) -> Self {
        let network = params.into().network_kind;
        Self::from_inner(AddressInner::P2sh { hash, network })
    }

    /// Constructs a new pay-to-witness-public-key-hash (P2WPKH) [`Address`] from a public key.
    ///
    /// This is the native SegWit address type for an output redeemable with a single signature.
    pub fn p2wpkh(pk: FullPublicKey, params: impl Into<AddressParams>) -> Self {
        let program = WitnessProgram::p2wpkh(pk);
        Self::from_witness_program(program, params)
    }

    /// Constructs a new pay-to-script-hash (P2SH) [`Address`] that embeds a
    /// pay-to-witness-public-key-hash (P2WPKH).
    ///
    /// This is a SegWit address type that looks familiar (as p2sh) to legacy clients.
    #[allow(clippy::missing_panics_doc)] // script cannot cause hash failure due to size
    #[cfg(feature = "alloc")]
    pub fn p2shwpkh(pk: FullPublicKey, params: impl Into<AddressParams>) -> Self {
        let builder =
            ScriptPubKey::builder().push_opcode(OP_PUSHBYTES_0).push_slice(pk.wpubkey_hash());
        let script_hash = builder.as_script().script_hash().expect("script is less than 520 bytes");
        Self::p2sh_from_hash(script_hash, params)
    }

    /// Constructs a new pay-to-witness-script-hash (P2WSH) [`Address`] from a witness script.
    ///
    /// # Errors
    ///
    /// Returns an error if the script exceeds 10,000 bytes.
    #[cfg(feature = "alloc")]
    pub fn p2wsh(
        witness_script: &WitnessScript,
        params: impl Into<AddressParams>,
    ) -> Result<Self, WitnessScriptSizeError> {
        let program = WitnessProgram::p2wsh(witness_script)?;
        Ok(Self::from_witness_program(program, params))
    }

    /// Constructs a new pay-to-witness-script-hash (P2WSH) [`Address`] from a witness script hash.
    pub fn p2wsh_from_hash(hash: WScriptHash, params: impl Into<AddressParams>) -> Self {
        let program = WitnessProgram::p2wsh_from_hash(hash);
        Self::from_witness_program(program, params)
    }

    /// Constructs a new pay-to-script-hash (P2SH) [`Address`] that embeds a
    /// pay-to-witness-script-hash (P2WSH).
    ///
    /// This is a SegWit address type that looks familiar (as p2sh) to legacy clients.
    ///
    /// # Errors
    ///
    /// Returns an error if the script exceeds 10,000 bytes.
    #[allow(clippy::missing_panics_doc)] // script cannot cause hash failure due to size
    #[cfg(feature = "alloc")]
    pub fn p2shwsh(
        witness_script: &WitnessScript,
        params: impl Into<AddressParams>,
    ) -> Result<Self, WitnessScriptSizeError> {
        let hash = witness_script.wscript_hash()?;
        let builder = ScriptPubKey::builder().push_opcode(OP_PUSHBYTES_0).push_slice(hash);
        let script_hash = builder.as_script().script_hash().expect("script is less than 520 bytes");
        Ok(Self::p2sh_from_hash(script_hash, params))
    }

    /// Constructs a new pay-to-Taproot (P2TR) [`Address`] from an untweaked key.
    pub fn p2tr<K: Into<UntweakedPublicKey>>(
        internal_key: K,
        merkle_root: Option<TapNodeHash>,
        params: impl Into<AddressParams>,
    ) -> Self {
        let internal_key = internal_key.into();
        let program = WitnessProgram::p2tr(internal_key, merkle_root);
        Self::from_witness_program(program, params)
    }

    /// Constructs a new pay-to-Taproot (P2TR) [`Address`] from a tweaked output key.
    pub fn p2tr_tweaked(output_key: TweakedPublicKey, params: impl Into<AddressParams>) -> Self {
        let program = WitnessProgram::p2tr_tweaked(output_key);
        Self::from_witness_program(program, params)
    }

    /// Constructs a new pay-to-anchor (P2A) [`Address`].
    pub fn p2a(params: impl Into<AddressParams>) -> Self {
        Self::from_witness_program(WitnessProgram::p2a(), params)
    }

    /// Constructs a new [`Address`] from an arbitrary [`WitnessProgram`].
    ///
    /// This only exists to support future witness versions. If you are doing normal mainnet things
    /// then you likely do not need this constructor.
    pub fn from_witness_program(program: WitnessProgram, params: impl Into<AddressParams>) -> Self {
        let inner = AddressInner::Segwit { program, hrp: params.into().hrp };
        Self::from_inner(inner)
    }

    /// Gets the address type of the [`Address`].
    ///
    /// Returns `None` if unknown, non-standard or related to the future witness version.
    #[inline]
    pub fn address_type(&self) -> Option<AddressType> {
        match *self.inner() {
            AddressInner::P2pkh { .. } => Some(AddressType::P2pkh),
            AddressInner::P2sh { .. } => Some(AddressType::P2sh),
            AddressInner::Segwit { ref program, hrp: _ } =>
                if program.is_p2wpkh() {
                    Some(AddressType::P2wpkh)
                } else if program.is_p2wsh() {
                    Some(AddressType::P2wsh)
                } else if program.is_p2tr() {
                    Some(AddressType::P2tr)
                } else if program.is_p2a() {
                    Some(AddressType::P2a)
                } else {
                    None
                },
        }
    }

    /// Gets the address data from this address.
    pub fn to_address_data(self) -> AddressData {
        match *self.inner() {
            AddressInner::P2pkh { hash, network: _ } => AddressData::P2pkh { pubkey_hash: hash },
            AddressInner::P2sh { hash, network: _ } => AddressData::P2sh { script_hash: hash },
            AddressInner::Segwit { program, hrp: _ } =>
                AddressData::Segwit { witness_program: program },
        }
    }

    /// Gets the pubkey hash for this address if this is a P2PKH address.
    pub fn pubkey_hash(&self) -> Option<PubkeyHash> {
        match *self.inner() {
            AddressInner::P2pkh { ref hash, network: _ } => Some(*hash),
            _ => None,
        }
    }

    /// Gets the script hash for this address if this is a P2SH address.
    pub fn script_hash(&self) -> Option<ScriptHash> {
        match *self.inner() {
            AddressInner::P2sh { ref hash, network: _ } => Some(*hash),
            _ => None,
        }
    }

    /// Gets the witness program for this address if this is a SegWit address.
    pub fn witness_program(&self) -> Option<WitnessProgram> {
        match *self.inner() {
            AddressInner::Segwit { ref program, hrp: _ } => Some(*program),
            _ => None,
        }
    }

    /// Checks whether or not the address is following Bitcoin standardness rules when
    /// *spending* from this address. *NOT* to be called by senders.
    ///
    /// <details>
    /// <summary>Spending Standardness</summary>
    ///
    /// For forward compatibility, the senders must send to any [`Address`]. Receivers
    /// can use this method to check whether or not they can spend from this address.
    ///
    /// SegWit addresses with unassigned witness versions or non-standard program sizes are
    /// considered non-standard.
    /// </details>
    ///
    pub fn is_spend_standard(&self) -> bool { self.address_type().is_some() }

    /// Constructs a new [`Address`] from an output script (`scriptPubkey`).
    ///
    /// # Errors
    ///
    /// - [`FromScriptError::UnrecognizedScript`] if the given script is not p2pkh, p2sh, or
    ///   SegWit program.
    /// - [`FromScriptError::WitnessProgram`] if the given script has a valid SegWit version, but
    ///   is not a valid witness program. See [`WitnessProgram::new`] for more details.
    #[cfg(feature = "alloc")]
    #[allow(clippy::missing_panics_doc)] // Slices have known lengths before array casts
    pub fn from_script(
        script: &ScriptPubKey,
        params: impl Into<AddressParams>,
    ) -> Result<Self, FromScriptError> {
        let params = params.into();
        if script.is_p2pkh() {
            let bytes = script.as_bytes()[3..23].try_into().expect("statically 20B long");
            let hash = PubkeyHash::from_byte_array(bytes);
            Ok(Self::p2pkh(hash, params))
        } else if script.is_p2sh() {
            let bytes = script.as_bytes()[2..22].try_into().expect("statically 20B long");
            let hash = ScriptHash::from_byte_array(bytes);
            Ok(Self::p2sh_from_hash(hash, params))
        } else if let Some(version) = script.witness_version() {
            let program = WitnessProgram::new(version, &script.as_bytes()[2..])
                .map_err(FromScriptError::WitnessProgram)?;
            Ok(Self::from_witness_program(program, params))
        } else {
            Err(FromScriptError::UnrecognizedScript)
        }
    }

    /// Generates a script pubkey spending to this address.
    #[cfg(feature = "alloc")]
    pub fn script_pubkey(&self) -> ScriptPubKeyBuf {
        use AddressInner::{P2pkh, P2sh, Segwit};

        match *self.inner() {
            P2pkh { hash, network: _ } => ScriptPubKeyBuf::new_p2pkh(hash),
            P2sh { hash, network: _ } => ScriptPubKeyBuf::new_p2sh(hash),
            Segwit { ref program, hrp: _ } => {
                let prog = program.program();
                let version = program.version();
                new_witness_program_unchecked(version, prog)
            }
        }
    }

    /// Constructs a new URI string *bitcoin:address* optimized to be encoded in QR codes.
    ///
    /// If the address is bech32, the address becomes uppercase.
    /// If the address is base58, the address is left mixed case.
    ///
    /// Quoting BIP 173 "inside QR codes uppercase SHOULD be used, as those permit the use of
    /// alphanumeric mode, which is 45% more compact than the normal byte mode."
    ///
    /// Note however that despite BIP-0021 explicitly stating that the `bitcoin:` prefix should be
    /// parsed as case-insensitive many wallets got this wrong and don't parse correctly.
    /// [See compatibility table.](https://github.com/btcpayserver/btcpayserver/issues/2110)
    ///
    /// If you want to avoid allocation you can use alternate display instead:
    /// ```
    /// # use core::fmt::Write;
    /// # const ADDRESS: &str = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
    /// # let address = ADDRESS.parse::<bitcoin_addresses::Address<_>>().unwrap().assume_checked();
    /// # let mut writer = String::new();
    /// # // magic trick to make error handling look better
    /// # (|| -> core::fmt::Result {
    ///
    /// write!(writer, "{:#}", address)?;
    ///
    /// # Ok(())
    /// # })().unwrap();
    /// # assert_eq!(writer, ADDRESS);
    /// ```
    #[cfg(feature = "alloc")]
    pub fn to_qr_uri(self) -> String { format!("bitcoin:{:#}", self) }

    /// Returns `true` if the given public key matches this address.
    ///
    /// Checks the public key hash for P2PKH and P2WPKH, the hash of the P2WPKH redeem
    /// script for P2SH, and the already-tweaked output key for Taproot. Returns `false`
    /// for all other address types.
    pub fn is_related_to_pubkey(&self, pubkey: LegacyPublicKey) -> bool {
        let payload = self.payload_as_bytes();
        match self.address_type() {
            Some(AddressType::P2pkh | AddressType::P2wpkh) =>
                payload == pubkey.pubkey_hash().as_byte_array(),
            Some(AddressType::P2sh) =>
                payload == segwit_redeem_hash(pubkey.pubkey_hash()).as_byte_array(),
            Some(AddressType::P2tr) => payload == XOnlyPublicKey::from(pubkey).serialize().0,
            Some(AddressType::P2wsh | AddressType::P2a) | None => false,
        }
    }

    /// Returns `true` if this is a Taproot address with the supplied, already-tweaked output key.
    pub fn is_related_to_xonly_pubkey(&self, xonly_pubkey: XOnlyPublicKey) -> bool {
        self.address_type() == Some(AddressType::P2tr)
            && self.payload_as_bytes() == xonly_pubkey.serialize().0
    }

    /// Returns `true` if the address creates a particular script
    /// This function doesn't make any allocations.
    #[cfg(feature = "alloc")]
    pub fn matches_script_pubkey(&self, script: &ScriptPubKey) -> bool {
        use AddressInner::{P2pkh, P2sh, Segwit};

        match *self.inner() {
            P2pkh { ref hash, network: _ } if script.is_p2pkh() =>
                &script.as_bytes()[3..23] == <PubkeyHash as AsRef<[u8; 20]>>::as_ref(hash),
            P2sh { ref hash, network: _ } if script.is_p2sh() =>
                &script.as_bytes()[2..22] == <ScriptHash as AsRef<[u8; 20]>>::as_ref(hash),
            Segwit { ref program, hrp: _ }
                if script.witness_version() == Some(program.version()) =>
                &script.as_bytes()[2..] == program.program().as_bytes(),
            P2pkh { .. } | P2sh { .. } | Segwit { .. } => false,
        }
    }

    /// Returns the "payload" for this address.
    ///
    /// The "payload" is the useful stuff excluding serialization prefix, the exact payload is
    /// dependent on the inner address:
    ///
    /// - For p2sh, the payload is the script hash.
    /// - For p2pkh, the payload is the pubkey hash.
    /// - For SegWit addresses, the payload is the witness program.
    fn payload_as_bytes(&self) -> &[u8] {
        match *self.inner() {
            AddressInner::P2sh { ref hash, network: _ } => hash.as_ref(),
            AddressInner::P2pkh { ref hash, network: _ } => hash.as_ref(),
            AddressInner::Segwit { ref program, hrp: _ } => program.program.as_slice(),
        }
    }
}

/// Methods that can be called only on `Address<NetworkUnchecked>`.
impl Address<NetworkUnchecked> {
    /// Returns a reference to the checked address.
    ///
    /// This function is dangerous in case the address is not a valid checked address.
    pub fn assume_checked_ref(&self) -> &Address { Address::from_inner_ref(self.inner()) }

    /// Parsed addresses do not always have *one* network. The problem is that legacy testnet,
    /// regtest and signet addresses use the same prefix instead of multiple different ones. When
    /// parsing, such addresses are always assumed to be testnet addresses (the same is true for
    /// bech32 signet addresses). So if one wants to check if an address belongs to a certain
    /// network a simple comparison is not enough anymore. Instead this function can be used.
    ///
    /// ```rust
    /// # #[cfg(feature = "alloc")] {
    /// use network::{TestnetVersion};
    /// use bitcoin_addresses::{Address, AddressParams, NetworkUnchecked};
    ///
    /// let address: Address<NetworkUnchecked> = "2N83imGV3gPwBzKJQvWJ7cRUY2SpUyU6A5e".parse().unwrap();
    /// assert!(address.is_valid_for_network(AddressParams::TESTNET3));
    /// assert!(address.is_valid_for_network(AddressParams::REGTEST));
    /// assert!(address.is_valid_for_network(AddressParams::SIGNET));
    ///
    /// assert_eq!(address.is_valid_for_network(AddressParams::MAINNET), false);
    ///
    /// let address: Address<NetworkUnchecked> = "32iVBEu4dxkUQk9dJbZUiBiQdmypcEyJRf".parse().unwrap();
    /// assert!(address.is_valid_for_network(AddressParams::MAINNET));
    /// assert_eq!(address.is_valid_for_network(AddressParams::TESTNET4), false);
    /// # }
    /// ```
    pub fn is_valid_for_network(&self, params: impl Into<AddressParams>) -> bool {
        let params = params.into();
        match *self.inner() {
            AddressInner::P2pkh { hash: _, ref network } => *network == params.network_kind,
            AddressInner::P2sh { hash: _, ref network } => *network == params.network_kind,
            AddressInner::Segwit { program: _, ref hrp } => *hrp == params.hrp,
        }
    }

    /// Checks whether network of this address is as required.
    ///
    /// For details about this mechanism, see section [*Parsing addresses*](Address#parsing-addresses)
    /// on [`Address`].
    ///
    /// # Errors
    ///
    /// This function only ever returns the [`ParseError::NetworkValidation`] variant of
    /// `ParseError`. This is not how we normally implement errors in this library but
    /// `require_network` is not a typical function, it is conceptually part of string parsing.
    ///
    ///  # Examples
    ///
    /// ```
    /// use bitcoin_addresses::{Address, AddressParams, NetworkChecked, NetworkUnchecked, ParseError};
    ///
    /// const ADDR: &str = "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs";
    ///
    /// fn parse_and_validate_address(params: AddressParams) -> Result<Address, ParseError> {
    ///     let address = ADDR.parse::<Address<_>>()?
    ///                       .require_network(params)?;
    ///     Ok(address)
    /// }
    ///
    /// fn parse_and_validate_address_combinator(params: AddressParams) -> Result<Address, ParseError> {
    ///     let address = ADDR.parse::<Address<_>>()
    ///                       .and_then(|a| a.require_network(params))?;
    ///     Ok(address)
    /// }
    ///
    /// fn parse_and_validate_address_show_types(params: AddressParams) -> Result<Address, ParseError> {
    ///     let address: Address<NetworkChecked> = ADDR.parse::<Address<NetworkUnchecked>>()?
    ///                                                .require_network(params)?;
    ///     Ok(address)
    /// }
    ///
    /// let params = AddressParams::MAINNET;  // Don't hard code network in applications.
    /// let _ = parse_and_validate_address(params).unwrap();
    /// let _ = parse_and_validate_address_combinator(params).unwrap();
    /// let _ = parse_and_validate_address_show_types(params).unwrap();
    /// ```
    #[inline]
    #[cfg(feature = "alloc")]
    pub fn require_network(
        self,
        required: impl Into<AddressParams>,
    ) -> Result<Address, ParseError> {
        let required = required.into();
        if self.is_valid_for_network(required) {
            Ok(self.assume_checked())
        } else {
            Err(NetworkValidationError { required, address: self })
                .map_err(ParseError::NetworkValidation)
        }
    }

    /// Marks, without any additional checks, network of this address as checked.
    ///
    /// Improper use of this method may lead to loss of funds. Reader will most likely prefer
    /// [`require_network`](Address<NetworkUnchecked>::require_network) as a safe variant.
    /// For details about this mechanism, see section [*Parsing addresses*](Address#parsing-addresses)
    /// on [`Address`].
    #[inline]
    pub fn assume_checked(self) -> Address { Address::from_inner(self.to_inner()) }

    /// Parses a bech32 Address string
    ///
    /// # Errors
    ///
    /// - [`Bech32Error::ParseBech32`] if the string is not valid bech32 or does not encode a valid
    ///   SegWit address.
    /// - [`Bech32Error::WitnessVersion`] if the witness version byte is not a valid witness version.
    /// - [`Bech32Error::UnknownHrp`] if the human-readable part is not one of the known Bitcoin
    ///   HRPs (`bc`, `tb`, or `bcrt`).
    #[allow(clippy::missing_panics_doc)]
    #[cfg(feature = "alloc")]
    pub fn from_bech32_str(s: &str) -> Result<Self, Bech32Error> {
        let (hrp, witness_version, data) = bech32::segwit::decode(s)
            .map_err(ParseBech32Error)
            .map_err(Bech32Error::ParseBech32)?;
        let version = WitnessVersion::try_from(witness_version.to_u8())
            .map_err(Bech32Error::WitnessVersion)?;
        let program = WitnessProgram::new(version, &data)
            .expect("bech32 guarantees valid program length for witness");

        let hrp = KnownHrp::from_hrp(hrp).map_err(Bech32Error::UnknownHrp)?;
        let inner = AddressInner::Segwit { program, hrp };
        Ok(Self::from_inner(inner))
    }

    /// Parses a base58 Address string
    ///
    /// # Errors
    ///
    /// - [`Base58Error::LegacyAddressTooLong`] if the input string is longer than 50 characters.
    /// - [`Base58Error::ParseBase58`] if the input string is invalid base58, or the string doesn't
    ///   decode to exactly 21 bytes.
    /// - [`Base58Error::InvalidLegacyPrefix`] if the address prefix is not one of:
    ///   - [`PUBKEY_ADDRESS_PREFIX_MAIN`]
    ///   - [`PUBKEY_ADDRESS_PREFIX_TEST`]
    ///   - [`SCRIPT_ADDRESS_PREFIX_MAIN`]
    ///   - [`SCRIPT_ADDRESS_PREFIX_TEST`]
    pub fn from_base58_str(s: &str) -> Result<Self, Base58Error> {
        if s.len() > 50 {
            return Err(LegacyAddressTooLongError { length: s.len() })
                .map_err(Base58Error::LegacyAddressTooLong);
        }
        let data = base58::decode_check_to_array::<21>(s).map_err(Base58Error::ParseBase58)?;

        let (prefix, &data) = data.split_first();

        let inner = match *prefix {
            PUBKEY_ADDRESS_PREFIX_MAIN => {
                let hash = PubkeyHash::from_byte_array(data);
                AddressInner::P2pkh { hash, network: NetworkKind::Main }
            }
            PUBKEY_ADDRESS_PREFIX_TEST => {
                let hash = PubkeyHash::from_byte_array(data);
                AddressInner::P2pkh { hash, network: NetworkKind::Test }
            }
            SCRIPT_ADDRESS_PREFIX_MAIN => {
                let hash = ScriptHash::from_byte_array(data);
                AddressInner::P2sh { hash, network: NetworkKind::Main }
            }
            SCRIPT_ADDRESS_PREFIX_TEST => {
                let hash = ScriptHash::from_byte_array(data);
                AddressInner::P2sh { hash, network: NetworkKind::Test }
            }
            invalid =>
                return Err(InvalidLegacyPrefixError { invalid })
                    .map_err(Base58Error::InvalidLegacyPrefix),
        };

        Ok(Self::from_inner(inner))
    }
}

#[cfg(feature = "alloc")]
impl From<Address> for ScriptPubKeyBuf {
    fn from(a: Address) -> Self { a.script_pubkey() }
}

// Alternate formatting `{:#}` is used to return an uppercase version of bech32 addresses which should
// be used in QR codes, see [`Address::to_qr_uri`].
impl fmt::Display for Address {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result { fmt::Display::fmt(&self.inner(), fmt) }
}

impl<V: NetworkValidation> fmt::Debug for Address<V> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if V::IS_CHECKED {
            fmt::Display::fmt(&self.inner(), f)
        } else {
            write!(f, "Address<NetworkUnchecked>(")?;
            fmt::Display::fmt(&self.inner(), f)?;
            write!(f, ")")
        }
    }
}

/// Address can be parsed only with `NetworkUnchecked`.
///
/// Only SegWit bech32 addresses prefixed with `bc`, `bcrt` or `tb` and legacy base58 addresses
/// prefixed with `1`, `2`, `3`, `m` or `n` are supported.
///
/// # Errors
///
/// - [`ParseError::Bech32`] if the SegWit address begins with a `bc`, `bcrt` or `tb` and is not a
///   valid bech32 address.
///
/// - [`ParseError::Base58`] if the legacy address begins with a `1`, `2`, `3`, `m` or `n` and is
///   not a valid base58 address.
///
/// - [`UnknownHrpError`] if the address does not begin with one of the above SegWit or
///   legacy prefixes.
#[cfg(feature = "alloc")]
impl<U: NetworkValidationUnchecked> FromStr for Address<U> {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        if ["bc1", "bcrt1", "tb1"].iter().any(|&prefix| s.to_lowercase().starts_with(prefix)) {
            let address = Address::from_bech32_str(s).map_err(ParseError::Bech32)?;
            // We know that `U` is only ever `NetworkUnchecked` but the compiler does not.
            Ok(Self::from_inner(address.to_inner()))
        } else if ["1", "2", "3", "m", "n"].iter().any(|&prefix| s.starts_with(prefix)) {
            let address = Address::from_base58_str(s).map_err(ParseError::Base58)?;
            Ok(Self::from_inner(address.to_inner()))
        } else {
            let hrp = s.rfind('1').map_or(s, |pos| &s[..pos]);
            Err(UnknownHrpError(hrp.into()))
                .map_err(Bech32Error::UnknownHrp)
                .map_err(ParseError::Bech32)
        }
    }
}

/// Convert a byte array of a pubkey hash into a SegWit redeem hash
fn segwit_redeem_hash(pubkey_hash: PubkeyHash) -> hash160::Hash {
    let mut sha_engine = hash160::Hash::engine();
    sha_engine.input(&[0, 20]);
    sha_engine.input(pubkey_hash.as_ref());
    hash160::Hash::from_engine(sha_engine)
}

/// Generates P2WSH-type of scriptPubkey with a given [`WitnessVersion`] and the program bytes.
///
/// Does not do any checks on version or program length.
///
/// Convenience method used by `new_p2a`, `new_p2wpkh`, `new_p2wsh`, `new_p2tr`, and `new_p2tr_tweaked`.
// This function is duplicated in bitcoin and primitives. If you make any changes, please update all three.
#[cfg(feature = "alloc")]
fn new_witness_program_unchecked<T: AsRef<PushBytes>, Tg>(
    version: WitnessVersion,
    program: T,
) -> ScriptBuf<Tg> {
    let program = program.as_ref();
    debug_assert!(program.len() >= 2 && program.len() <= 40);
    // In SegWit v0, the program must be either 20 bytes (P2WPKH) or 32 bytes (P2WSH) long.
    debug_assert!(version != WitnessVersion::V0 || program.len() == 20 || program.len() == 32);
    Builder::new().push_opcode(version.into()).push_slice(program).into_script()
}

include!("../include/newtype.rs"); // Explained in `REPO_DIR/docs/README.md`.

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for AddressInner {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=2)? {
            0 => Ok(Self::P2pkh { hash: u.arbitrary()?, network: u.arbitrary()? }),
            1 => Ok(Self::P2sh { hash: u.arbitrary()?, network: u.arbitrary()? }),
            _ => Ok(Self::Segwit { program: u.arbitrary()?, hrp: u.arbitrary()? }),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for KnownHrp {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=2)? {
            0 => Ok(Self::Mainnet),
            1 => Ok(Self::Regtest),
            _ => Ok(Self::Testnets),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, V: NetworkValidation> Arbitrary<'a> for Address<V> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self(PhantomData, u.arbitrary()?))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for AddressType {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=5)? {
            0 => Ok(Self::P2pkh),
            1 => Ok(Self::P2sh),
            2 => Ok(Self::P2wpkh),
            3 => Ok(Self::P2wsh),
            4 => Ok(Self::P2tr),
            _ => Ok(Self::P2a),
        }
    }
}

#[cfg(feature = "alloc")]
#[cfg(test)]
mod tests {
    use primitives::RedeemScriptBuf;

    use super::*;

    #[test]
    fn p2sh_parse_for_large_script() {
        let script = RedeemScriptBuf::from_hex_no_length_prefix("552103a765fc35b3f210b95223846b36ef62a4e53e34e2925270c2c7906b92c9f718eb2103c327511374246759ec8d0b89fa6c6b23b33e11f92c5bc155409d86de0c79180121038cae7406af1f12f4786d820a1466eec7bc5785a1b5e4a387eca6d797753ef6db2103252bfb9dcaab0cd00353f2ac328954d791270203d66c2be8b430f115f451b8a12103e79412d42372c55dd336f2eb6eb639ef9d74a22041ba79382c74da2338fe58ad21035049459a4ebc00e876a9eef02e72a3e70202d3d1f591fc0dd542f93f642021f82102016f682920d9723c61b27f562eb530c926c00106004798b6471e8c52c60ee02057ae12123122313123123ac1231231231231313123131231231231313212313213123123552103a765fc35b3f210b95223846b36ef62a4e53e34e2925270c2c7906b92c9f718eb2103c327511374246759ec8d0b89fa6c6b23b33e11f92c5bc155409d86de0c79180121038cae7406af1f12f4786d820a1466eec7bc5785a1b5e4a387eca6d797753ef6db2103252bfb9dcaab0cd00353f2ac328954d791270203d66c2be8b430f115f451b8a12103e79412d42372c55dd336f2eb6eb639ef9d74a22041ba79382c74da2338fe58ad21035049459a4ebc00e876a9eef02e72a3e70202d3d1f591fc0dd542f93f642021f82102016f682920d9723c61b27f562eb530c926c00106004798b6471e8c52c60ee02057ae12123122313123123ac1231231231231313123131231231231313212313213123123552103a765fc35b3f210b95223846b36ef62a4e53e34e2925270c2c7906b92c9f718eb2103c327511374246759ec8d0b89fa6c6b23b33e11f92c5bc155409d86de0c79180121038cae7406af1f12f4786d820a1466eec7bc5785a1b5e4a387eca6d797753ef6db2103252bfb9dcaab0cd00353f2ac328954d791270203d66c2be8b430f115f451b8a12103e79412d42372c55dd336f2eb6eb639ef9d74a22041ba79382c74da2338fe58ad21035049459a4ebc00e876a9eef02e72a3e70202d3d1f591fc0dd542f93f642021f82102016f682920d9723c61b27f562eb530c926c00106004798b6471e8c52c60ee02057ae12123122313123123ac1231231231231313123131231231231313212313213123123").unwrap();
        let res = Address::p2sh(&script, AddressParams::TESTNET3);
        match res.unwrap_err() {
            RedeemScriptError::Size(e) => assert_eq!(e.invalid_size(), script.len()),
            e => panic!("unexpected error: {e}"),
        }
    }

    #[test]
    fn matches_script_pubkey_checks_witness_version() {
        let program = [0xab; 20];
        let v0 = WitnessProgram::new(WitnessVersion::V0, &program).unwrap();
        let v1 = WitnessProgram::new(WitnessVersion::V1, &program).unwrap();
        let a0 = Address::from_witness_program(v0, AddressParams::MAINNET);
        let a1 = Address::from_witness_program(v1, AddressParams::MAINNET);

        assert!(a0.matches_script_pubkey(&a0.script_pubkey()));
        assert!(a1.matches_script_pubkey(&a1.script_pubkey()));
        assert!(!a0.matches_script_pubkey(&a1.script_pubkey()));
        assert!(!a1.matches_script_pubkey(&a0.script_pubkey()));
    }

    #[test]
    fn address_debug() {
        // This is not really testing output of Debug but the ability and proper functioning
        // of Debug derivation on structs generic in NetworkValidation.
        #[derive(Debug)]
        #[allow(unused)]
        struct Test<V: NetworkValidation> {
            address: Address<V>,
        }

        let addr_str = "33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k";
        let unchecked = addr_str.parse::<Address<_>>().unwrap();

        assert_eq!(
            format!("{:?}", Test { address: unchecked }),
            format!("Test {{ address: Address<NetworkUnchecked>({}) }}", addr_str)
        );

        assert_eq!(
            format!("{:?}", Test { address: unchecked.assume_checked() }),
            format!("Test {{ address: {} }}", addr_str)
        );
    }

    #[test]
    fn address_type() {
        let addresses = [
            ("1QJVDzdqb1VpbDK7uDeyVXy9mR27CJiyhY", Some(AddressType::P2pkh)),
            ("33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k", Some(AddressType::P2sh)),
            ("bc1qvzvkjn4q3nszqxrv3nraga2r822xjty3ykvkuw", Some(AddressType::P2wpkh)),
            (
                "bc1qwqdg6squsna38e46795at95yu9atm8azzmyvckulcc7kytlcckxswvvzej",
                Some(AddressType::P2wsh),
            ),
            (
                "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                Some(AddressType::P2tr),
            ),
            // Related to future extensions, addresses are valid but have no type
            // SegWit v1 and len != 32
            ("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", None),
            // SegWit v2
            ("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", None),
        ];
        for (address, expected_type) in &addresses {
            let addr = address
                .parse::<Address<_>>()
                .unwrap()
                .require_network(AddressParams::MAINNET)
                .expect("mainnet");
            assert_eq!(&addr.address_type(), expected_type);
        }
    }

    #[test]
    fn qr_string() {
        for el in ["132F25rTsvBdp9JzLLBHP5mvGY66i1xdiM", "33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k"] {
            let addr = el
                .parse::<Address<_>>()
                .unwrap()
                .require_network(AddressParams::MAINNET)
                .expect("mainnet");
            assert_eq!(addr.to_qr_uri(), format!("bitcoin:{}", el));
        }

        for el in [
            "bcrt1q2nfxmhd4n3c8834pj72xagvyr9gl57n5r94fsl",
            "bc1qwqdg6squsna38e46795at95yu9atm8azzmyvckulcc7kytlcckxswvvzej",
        ] {
            let addr = el.parse::<Address<_>>().unwrap().assume_checked();
            assert_eq!(addr.to_qr_uri(), format!("bitcoin:{}", el.to_ascii_uppercase()));
        }
    }

    #[test]
    fn is_related_to_pubkey_p2wpkh() {
        let address_string = "bc1qhvd6suvqzjcu9pxjhrwhtrlj85ny3n2mqql5w4";
        let address = address_string
            .parse::<Address<_>>()
            .expect("address")
            .require_network(AddressParams::MAINNET)
            .expect("mainnet");

        let pubkey_string = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b";
        let pubkey = pubkey_string.parse::<LegacyPublicKey>().expect("pubkey");

        let result = address.is_related_to_pubkey(pubkey);
        assert!(result);

        let unused_pubkey = "02ba604e6ad9d3864eda8dc41c62668514ef7d5417d3b6db46e45cc4533bff001c"
            .parse::<LegacyPublicKey>()
            .expect("pubkey");
        assert!(!address.is_related_to_pubkey(unused_pubkey));
    }

    #[test]
    fn is_related_to_pubkey_p2shwpkh() {
        let address_string = "3EZQk4F8GURH5sqVMLTFisD17yNeKa7Dfs";
        let address = address_string
            .parse::<Address<_>>()
            .expect("address")
            .require_network(AddressParams::MAINNET)
            .expect("mainnet");

        let pubkey_string = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b";
        let pubkey = pubkey_string.parse::<LegacyPublicKey>().expect("pubkey");

        let result = address.is_related_to_pubkey(pubkey);
        assert!(result);

        let unused_pubkey = "02ba604e6ad9d3864eda8dc41c62668514ef7d5417d3b6db46e45cc4533bff001c"
            .parse::<LegacyPublicKey>()
            .expect("pubkey");
        assert!(!address.is_related_to_pubkey(unused_pubkey));
    }

    #[test]
    fn is_related_to_pubkey_p2pkh() {
        let address_string = "1J4LVanjHMu3JkXbVrahNuQCTGCRRgfWWx";
        let address = address_string
            .parse::<Address<_>>()
            .expect("address")
            .require_network(AddressParams::MAINNET)
            .expect("mainnet");

        let pubkey_string = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b";
        let pubkey = pubkey_string.parse::<LegacyPublicKey>().expect("pubkey");

        let result = address.is_related_to_pubkey(pubkey);
        assert!(result);

        let unused_pubkey = "02ba604e6ad9d3864eda8dc41c62668514ef7d5417d3b6db46e45cc4533bff001c"
            .parse::<LegacyPublicKey>()
            .expect("pubkey");
        assert!(!address.is_related_to_pubkey(unused_pubkey));
    }

    #[test]
    fn is_related_to_pubkey_p2pkh_uncompressed_key() {
        let address_string = "msvS7KzhReCDpQEJaV2hmGNvuQqVUDuC6p";
        let address = address_string
            .parse::<Address<_>>()
            .expect("address")
            .require_network(AddressParams::TESTNET3)
            .expect("testnet");

        let pubkey_string = "04e96e22004e3db93530de27ccddfdf1463975d2138ac018fc3e7ba1a2e5e0aad8e424d0b55e2436eb1d0dcd5cb2b8bcc6d53412c22f358de57803a6a655fbbd04";
        let pubkey = pubkey_string.parse::<LegacyPublicKey>().expect("pubkey");

        let result = address.is_related_to_pubkey(pubkey);
        assert!(result);

        let unused_pubkey = "02ba604e6ad9d3864eda8dc41c62668514ef7d5417d3b6db46e45cc4533bff001c"
            .parse::<LegacyPublicKey>()
            .expect("pubkey");
        assert!(!address.is_related_to_pubkey(unused_pubkey));
    }

    #[test]
    fn is_related_to_pubkey_p2tr() {
        let pubkey_string = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b";
        let pubkey = pubkey_string.parse::<LegacyPublicKey>().expect("pubkey");
        let xonly_pubkey = XOnlyPublicKey::from(pubkey);
        let tweaked_pubkey = TweakedPublicKey::dangerous_assume_tweaked(xonly_pubkey);
        let address = Address::p2tr_tweaked(tweaked_pubkey, AddressParams::MAINNET);

        assert_eq!(
            address,
            "bc1pgllnmtxs0g058qz7c6qgaqq4qknwrqj9z7rqn9e2dzhmcfmhlu4sfadf5e"
                .parse::<Address<_>>()
                .expect("address")
                .require_network(AddressParams::MAINNET)
                .expect("mainnet")
        );

        let result = address.is_related_to_pubkey(pubkey);
        assert!(result);

        let unused_pubkey = "02ba604e6ad9d3864eda8dc41c62668514ef7d5417d3b6db46e45cc4533bff001c"
            .parse::<LegacyPublicKey>()
            .expect("pubkey");
        assert!(!address.is_related_to_pubkey(unused_pubkey));
    }

    #[test]
    fn is_related_to_xonly_pubkey() {
        let pubkey_string = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b";
        let pubkey = pubkey_string.parse::<LegacyPublicKey>().expect("pubkey");
        let xonly_pubkey = XOnlyPublicKey::from(pubkey);
        let tweaked_pubkey = TweakedPublicKey::dangerous_assume_tweaked(xonly_pubkey);
        let address = Address::p2tr_tweaked(tweaked_pubkey, AddressParams::MAINNET);

        assert_eq!(
            address,
            "bc1pgllnmtxs0g058qz7c6qgaqq4qknwrqj9z7rqn9e2dzhmcfmhlu4sfadf5e"
                .parse::<Address<_>>()
                .expect("address")
                .require_network(AddressParams::MAINNET)
                .expect("mainnet")
        );

        let result = address.is_related_to_xonly_pubkey(xonly_pubkey);
        assert!(result);
    }

    #[test]
    fn is_related_to_pubkey_witness_versions() {
        let pubkey = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b"
            .parse::<LegacyPublicKey>()
            .unwrap();
        let xonly = XOnlyPublicKey::from(pubkey);

        for version in [WitnessVersion::V0, WitnessVersion::V1, WitnessVersion::V13] {
            let address = |bytes: &[u8]| {
                let program = WitnessProgram::new(version, bytes).unwrap();
                Address::from_witness_program(program, AddressParams::MAINNET)
            };
            let key_hash_address = address(pubkey.pubkey_hash().as_byte_array());
            assert_eq!(
                key_hash_address.is_related_to_pubkey(pubkey),
                version == WitnessVersion::V0
            );

            let xonly_address = address(&xonly.serialize().0);
            assert_eq!(xonly_address.is_related_to_pubkey(pubkey), version == WitnessVersion::V1);
            assert_eq!(
                xonly_address.is_related_to_xonly_pubkey(xonly),
                version == WitnessVersion::V1
            );
        }
    }

    #[test]
    fn is_related_to_pubkey_mismatched_hash() {
        let pubkey = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b"
            .parse::<LegacyPublicKey>()
            .unwrap();
        let params = AddressParams::MAINNET;
        let key_hash = pubkey.pubkey_hash();
        let p2sh =
            Address::p2sh_from_hash(ScriptHash::from_byte_array(key_hash.to_byte_array()), params);
        assert!(!p2sh.is_related_to_pubkey(pubkey));

        let redeem_hash = segwit_redeem_hash(key_hash);
        let p2pkh =
            Address::p2pkh(PubkeyHash::from_byte_array(redeem_hash.to_byte_array()), params);
        assert!(!p2pkh.is_related_to_pubkey(pubkey));
        let program = WitnessProgram::new(WitnessVersion::V0, redeem_hash.as_byte_array()).unwrap();
        assert!(!Address::from_witness_program(program, params).is_related_to_pubkey(pubkey));
    }

    #[test]
    fn valid_address_parses_correctly() {
        let addr = "p2tr".parse::<AddressType>().expect("false negative while parsing address");
        assert_eq!(addr, AddressType::P2tr);
    }

    #[test]
    fn invalid_address_parses_error() {
        let got = "invalid".parse::<AddressType>();
        let want = Err(UnknownAddressTypeError("invalid".into()));
        assert_eq!(got, want);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_address_usage_in_struct() {
        use serde::{self, Deserialize, Serialize};

        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        struct Foo<V>
        where
            V: NetworkValidation,
        {
            #[serde(bound(deserialize = "V: NetworkValidationUnchecked"))]
            address: Address<V>,
        }

        let addr_str = "33iFwdLuRpW1uK1RTRqsoi8rR4NpDzk66k";
        let unchecked = addr_str.parse::<Address<_>>().unwrap();

        // Serialize with an unchecked address.
        let foo_unchecked = Foo { address: unchecked };
        let ser = serde_json::to_string(&foo_unchecked).expect("failed to serialize");
        let roundtrip: Foo<NetworkUnchecked> =
            serde_json::from_str(&ser).expect("failed to deserialize");
        assert_eq!(roundtrip, foo_unchecked);

        // Serialize with a checked address.
        let foo_checked = Foo { address: unchecked.assume_checked() };
        let ser = serde_json::to_string(&foo_checked).expect("failed to serialize");
        let roundtrip: Foo<NetworkUnchecked> =
            serde_json::from_str(&ser).expect("failed to deserialize");
        assert_eq!(&roundtrip.address, foo_checked.address.as_unchecked());
        assert_eq!(roundtrip, foo_unchecked);
    }

    #[test]
    fn base58_invalid_payload_length_reports_decoded_size() {
        let mut payload = [0u8; 22]; // Invalid: should be 21
        payload[0] = PUBKEY_ADDRESS_PREFIX_MAIN;
        let encoded = base58::Base58CkString::encode_unbounded(&payload);

        let err = Address::<NetworkUnchecked>::from_base58_str(encoded.as_str()).unwrap_err();
        assert!(matches!(err, Base58Error::ParseBase58(_)));
    }
}
