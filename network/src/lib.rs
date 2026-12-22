// SPDX-License-Identifier: CC0-1.0

//! # Rust Bitcoin Network Kind
//!
//! The term "network" is overloaded, here [`Network`] refers to the specific
//! Bitcoin network we are operating on e.g., signet, regtest. The terms
//! "network" and "chain" are often used interchangeably for this concept.
//!
//! # Exhaustivity
//!
//! The [`Network`] enum is exhaustive by design. New Bitcoin networks require a breaking change
//! to this enum, which forces library users to explicitly handle them. In contrast,
//! [`TestnetVersion`] uses `#[non_exhaustive]` since testnet versions evolve more frequently.
//!
//! If you're concerned about forward compatibility with potential future Bitcoin networks, the
//! higher level `bitcoin` crate provides a `Params` type that encapsulates network-specific
//! parameters. Consider using `T: Into<Params>` in your public APIs instead of [`Network`]
//! directly.
//!
//! See [issue #2225](https://github.com/rust-bitcoin/rust-bitcoin/issues/2225) for more discussion.
//!
//! # Serde
//!
//! These types do not appear in the Bitcoin P2P protocol wire format and
//! therefore have no consensus encoding. As a result, the implementations use
//! the string representation for both human-readable formats (e.g. JSON) and
//! binary formats. The string form is self-describing and unambiguous in all
//! contexts.
//!
//! For serialization using Bitcoin Core's `-chain` argument format see the
//! [`as_core_arg`] module.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg, cfg_version))]
// Coding conventions.
#![warn(missing_docs)]
#![warn(deprecated_in_future)]
#![doc(test(attr(warn(unused))))]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "arbitrary")]
pub extern crate arbitrary;
#[cfg(feature = "serde")]
pub extern crate serde;

use core::fmt;
use core::str::FromStr;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use internals::error::InputString;
#[cfg(feature = "serde")]
use serde::{de::Visitor, Deserialize, Deserializer, Serialize, Serializer};

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(no_inline)]
pub use self::error::ParseNetworkError;

/// What kind of network we are on.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkKind {
    /// Bitcoin Mainnet.
    Main,
    /// Some kind of Bitcoin testnet network (testnet, signet, regtest).
    Test,
}

impl NetworkKind {
    /// Returns the string representation used for serialization and display.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Main => "Main",
            Self::Test => "Test",
        }
    }

    /// Returns `true` if this represents Bitcoin Mainnet.
    pub const fn is_mainnet(self) -> bool { matches!(self, Self::Main) }
}

impl From<Network> for NetworkKind {
    fn from(network: Network) -> Self {
        match network {
            Network::Bitcoin => Self::Main,
            Network::Testnet(_) | Network::Signet | Network::Regtest => Self::Test,
        }
    }
}

impl FromStr for NetworkKind {
    type Err = ParseNetworkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Main" => Ok(Self::Main),
            "Test" => Ok(Self::Test),
            _ => Err(ParseNetworkError(InputString::from(s))),
        }
    }
}

impl fmt::Display for NetworkKind {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result { f.write_str(self.as_str()) }
}

#[cfg(feature = "serde")]
impl Serialize for NetworkKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for NetworkKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NetworkKindVisitor;

        impl Visitor<'_> for NetworkKindVisitor {
            type Value = NetworkKind;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a valid network kind")
            }

            fn visit_str<E>(self, value: &str) -> Result<NetworkKind, E>
            where
                E: serde::de::Error,
            {
                NetworkKind::from_str(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(NetworkKindVisitor)
    }
}

/// The Bitcoin network to act on.
///
/// This is an exhaustive enum, meaning that we cannot add any future networks without defining a
/// new, incompatible version of this type. If you are using this type directly and wish to support
/// the new network, this will be a breaking change to your APIs and likely require changes in your
/// code.
///
/// For forward compatibility, consider using the `Params` type from the higher level `bitcoin`
/// crate instead.
#[derive(Copy, PartialEq, Eq, PartialOrd, Ord, Clone, Hash, Debug)]
pub enum Network {
    /// Bitcoin Mainnet.
    Bitcoin,
    /// Bitcoin's testnet network.
    Testnet(TestnetVersion),
    /// Bitcoin's signet network.
    Signet,
    /// Bitcoin's regtest network.
    Regtest,
}

/// The testnet version to act on.
#[derive(Copy, PartialEq, Eq, PartialOrd, Ord, Clone, Hash, Debug)]
#[non_exhaustive]
pub enum TestnetVersion {
    /// Testnet version 3.
    V3,
    /// Testnet version 4.
    V4,
    /// Testnet version 5.
    V5,
}

impl Network {
    /// Converts to the equivalent Bitcoin Core `-chain` argument string.
    ///
    /// This is useful when interacting with Bitcoin Core via command-line arguments or
    /// configuration files that expect the `-chain` parameter format.
    pub fn to_core_arg(self) -> &'static str {
        match self {
            Self::Bitcoin => "main",
            // For user-side compatibility, testnet3 is retained as test
            Self::Testnet(TestnetVersion::V3) => "test",
            Self::Testnet(TestnetVersion::V4) => "testnet4",
            Self::Testnet(TestnetVersion::V5) => "testnet5",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    /// Parses a Bitcoin Core `-chain` argument string into a `Network`.
    ///
    /// This is the inverse of [`to_core_arg`](Self::to_core_arg), useful when parsing
    /// configuration files or command-line arguments from Bitcoin Core.
    ///
    /// # Arguments
    ///
    /// * `core_arg` - A string value from Bitcoin Core's `-chain` parameter.
    ///
    /// # Errors
    ///
    /// Returns [`ParseNetworkError`] if the input is not a valid network identifier.
    pub fn from_core_arg(core_arg: &str) -> Result<Self, ParseNetworkError> {
        let network = match core_arg {
            "main" => Self::Bitcoin,
            "test" => Self::Testnet(TestnetVersion::V3),
            "testnet4" => Self::Testnet(TestnetVersion::V4),
            "testnet5" => Self::Testnet(TestnetVersion::V5),
            "signet" => Self::Signet,
            "regtest" => Self::Regtest,
            _ => return Err(ParseNetworkError(InputString::from(core_arg))),
        };
        Ok(network)
    }

    /// Returns the standard display string for this network.
    const fn as_display_str(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Testnet(TestnetVersion::V3) => "testnet",
            Self::Testnet(TestnetVersion::V4) => "testnet4",
            Self::Testnet(TestnetVersion::V5) => "testnet5",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{}", self.as_display_str())
    }
}

impl FromStr for Network {
    type Err = ParseNetworkError;

    /// Parses a network identifier string into a `Network`.
    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "bitcoin" => Ok(Self::Bitcoin),
            // For user-side compatibility, testnet3 is retained as testnet
            "testnet" => Ok(Self::Testnet(TestnetVersion::V3)),
            "testnet4" => Ok(Self::Testnet(TestnetVersion::V4)),
            "testnet5" => Ok(Self::Testnet(TestnetVersion::V5)),
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            _ => Err(ParseNetworkError(InputString::from(s))),
        }
    }
}

impl AsRef<Self> for Network {
    fn as_ref(&self) -> &Self { self }
}

#[cfg(feature = "serde")]
impl Serialize for Network {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_display_str())
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Network {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NetworkVisitor;

        impl Visitor<'_> for NetworkVisitor {
            type Value = Network;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a valid network identifier")
            }

            fn visit_str<E>(self, value: &str) -> Result<Network, E>
            where
                E: serde::de::Error,
            {
                Network::from_str(value)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Str(value), &self))
            }
        }

        deserializer.deserialize_str(NetworkVisitor)
    }
}

#[cfg(feature = "serde")]
pub mod as_core_arg {
    //! Serde helper module for Bitcoin Core `-chain` argument serialization.
    //!
    //! This module provides custom serialization/deserialization for use with the
    //! `#[serde(with = "...")]` attribute, converting [`Network`] to/from the Bitcoin Core
    //! `-chain` argument format.
    //!
    //! # Example
    //!
    //! ```ignore
    //! use serde::{Deserialize, Serialize};
    //! use bitcoin_network_kind::Network;
    //!
    //! #[derive(Serialize, Deserialize)]
    //! struct Config {
    //!     #[serde(with = "bitcoin_network_kind::as_core_arg")]
    //!     network: Network,
    //! }
    //! ```

    // No need to document these functions, they are well known.
    #![allow(missing_docs)]
    #![allow(clippy::missing_errors_doc)]

    use crate::Network;

    #[allow(clippy::trivially_copy_pass_by_ref)] // `serde` controls the API.
    pub fn serialize<S>(network: &Network, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(network.to_core_arg())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Network, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct NetworkVisitor;

        impl serde::de::Visitor<'_> for NetworkVisitor {
            type Value = Network;

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                Network::from_core_arg(s).map_err(|_| {
                    E::invalid_value(
                        serde::de::Unexpected::Str(s),
                        &"bitcoin network encoded as a string (either main, test, testnet4, testnet5, signet or regtest)",
                    )
                })
            }

            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                write!(
                    formatter,
                    "bitcoin network encoded as a string (either main, test, testnet4, testnet5, signet or regtest)"
                )
            }
        }

        deserializer.deserialize_str(NetworkVisitor)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for NetworkKind {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match bool::arbitrary(u)? {
            true => Ok(Self::Main),
            false => Ok(Self::Test),
        }
    }
}

/// Error types for the network.
pub mod error {
    use core::convert::Infallible;
    use core::fmt;

    use internals::error::InputString;

    /// An error in parsing network string.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct ParseNetworkError(pub(super) InputString);

    impl From<Infallible> for ParseNetworkError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for ParseNetworkError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            // Outputs 'failed to parse <input string> as network'.
            write!(f, "{}", self.0.display_cannot_parse("network"))
        }
    }

    internals::impl_std_error! {
        impl error::Error for ParseNetworkError {
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                let Self(_) = self;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    use std::string::ToString;

    #[cfg(feature = "serde")]
    use serde::{Deserialize, Serialize};

    use super::{Network, TestnetVersion};

    #[test]
    #[cfg(feature = "std")]
    fn string() {
        assert_eq!(Network::Bitcoin.to_string(), "bitcoin");
        assert_eq!(Network::Testnet(TestnetVersion::V3).to_string(), "testnet");
        assert_eq!(Network::Testnet(TestnetVersion::V4).to_string(), "testnet4");
        assert_eq!(Network::Testnet(TestnetVersion::V5).to_string(), "testnet5");
        assert_eq!(Network::Regtest.to_string(), "regtest");
        assert_eq!(Network::Signet.to_string(), "signet");

        assert_eq!("bitcoin".parse::<Network>().unwrap(), Network::Bitcoin);
        assert_eq!("testnet".parse::<Network>().unwrap(), Network::Testnet(TestnetVersion::V3));
        assert_eq!("testnet4".parse::<Network>().unwrap(), Network::Testnet(TestnetVersion::V4));
        assert_eq!("testnet5".parse::<Network>().unwrap(), Network::Testnet(TestnetVersion::V5));
        assert_eq!("regtest".parse::<Network>().unwrap(), Network::Regtest);
        assert_eq!("signet".parse::<Network>().unwrap(), Network::Signet);
        assert!("fakenet".parse::<Network>().is_err());
    }

    #[test]
    #[cfg(feature = "serde")]
    #[cfg(feature = "std")]
    fn serde_roundtrip() {
        use std::{format, vec};

        use Network::*;
        let tests = vec![
            (Bitcoin, "bitcoin"),
            (Testnet(TestnetVersion::V3), "testnet"),
            (Testnet(TestnetVersion::V4), "testnet4"),
            (Testnet(TestnetVersion::V5), "testnet5"),
            (Signet, "signet"),
            (Regtest, "regtest"),
        ];

        for tc in tests {
            let network = tc.0;

            let want = format!("\"{}\"", tc.1);
            let got = serde_json::to_string(&tc.0).expect("failed to serialize network");
            assert_eq!(got, want);

            let back: Network = serde_json::from_str(&got).expect("failed to deserialize network");
            assert_eq!(back, network);
        }
    }

    #[test]
    fn from_to_core_arg() {
        let expected_pairs = [
            (Network::Bitcoin, "main"),
            (Network::Testnet(TestnetVersion::V3), "test"),
            (Network::Testnet(TestnetVersion::V4), "testnet4"),
            (Network::Testnet(TestnetVersion::V5), "testnet5"),
            (Network::Regtest, "regtest"),
            (Network::Signet, "signet"),
        ];

        for (net, core_arg) in &expected_pairs {
            assert_eq!(Network::from_core_arg(core_arg), Ok(*net));
            assert_eq!(net.to_core_arg(), *core_arg);
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn serde_as_core_arg() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct T {
            #[serde(with = "crate::as_core_arg")]
            pub network: Network,
        }

        serde_test::assert_tokens(
            &T { network: Network::Bitcoin },
            &[
                serde_test::Token::Struct { name: "T", len: 1 },
                serde_test::Token::Str("network"),
                serde_test::Token::Str("main"),
                serde_test::Token::StructEnd,
            ],
        );
    }
}
