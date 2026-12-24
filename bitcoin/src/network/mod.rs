// SPDX-License-Identifier: CC0-1.0

//! Bitcoin network.
//!
//! The term "network" is overloaded, here [`Network`] refers to the specific
//! Bitcoin network we are operating on e.g., signet, regtest. The terms
//! "network" and "chain" are often used interchangeably for this concept.

pub mod params;

use crate::constants::ChainHash;

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(inline)]
pub use self::params::Params;
#[doc(inline)]
pub use network::{Network, NetworkKind, TestnetVersion};

#[doc(no_inline)]
pub use self::error::{ParseNetworkError, UnknownChainHashError};

/// Extension functionality for the [`Network`] type.
// `define_extension_trait` chokes on the rustdoc example code.
pub trait NetworkExt: sealed::Sealed {
    /// Return the network's chain hash (genesis block hash).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin::Network;
    /// use bitcoin::network::NetworkExt as _;
    /// use bitcoin::constants::ChainHash;
    ///
    /// let network = Network::Bitcoin;
    /// assert_eq!(network.chain_hash(), ChainHash::BITCOIN);
    /// ```
    fn chain_hash(self) -> ChainHash;

    /// Constructs a new `Network` from the chain hash (genesis block hash).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bitcoin::Network;
    /// use bitcoin::network::NetworkExt as _;
    /// use bitcoin::constants::ChainHash;
    ///
    /// assert_eq!(Ok(Network::Bitcoin), Network::try_from(ChainHash::BITCOIN));
    /// ```
    fn from_chain_hash(chain_hash: ChainHash) -> Option<Self>;

    /// Returns the associated network parameters.
    fn params(self) -> &'static Params;
}

impl NetworkExt for Network {
    fn chain_hash(self) -> ChainHash { ChainHash::using_genesis_block_const(self) }

    fn from_chain_hash(chain_hash: ChainHash) -> Option<Self> { Self::try_from(chain_hash).ok() }

    /// Returns the associated network parameters.
    fn params(self) -> &'static Params {
        match self {
            Self::Bitcoin => &Params::BITCOIN,
            Self::Testnet(TestnetVersion::V3) => &Params::TESTNET3,
            Self::Testnet(TestnetVersion::V4) => &Params::TESTNET4,
            Self::Testnet(TestnetVersion::V5) => &Params::TESTNET5,
            Self::Testnet(_) => &Params::TESTNET3,
            Self::Signet => &Params::SIGNET,
            Self::Regtest => &Params::REGTEST,
        }
    }
}

mod sealed {
    pub trait Sealed: Sized {}
    impl Sealed for super::Network {}
}

/// Error types for network operations.
pub mod error {
    use core::fmt;

    use super::{ChainHash, Network, TestnetVersion};

    #[rustfmt::skip]                // Keep public re-exports separate.
    #[doc(no_inline)]
    pub use network::ParseNetworkError;

    /// Error in parsing network from chain hash.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct UnknownChainHashError(ChainHash);

    impl fmt::Display for UnknownChainHashError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "unknown chain hash: {}", self.0)
        }
    }

    internals::impl_std_error! {
        impl error::Error for UnknownChainHashError {
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                let Self(_) = self;
                None
            }
        }
    }

    impl TryFrom<ChainHash> for Network {
        type Error = UnknownChainHashError;

        fn try_from(chain_hash: ChainHash) -> Result<Self, Self::Error> {
            match chain_hash {
                // Note: any new network entries must be matched against here.
                ChainHash::BITCOIN => Ok(Self::Bitcoin),
                ChainHash::TESTNET3 => Ok(Self::Testnet(TestnetVersion::V3)),
                ChainHash::TESTNET4 => Ok(Self::Testnet(TestnetVersion::V4)),
                ChainHash::TESTNET5 => Ok(Self::Testnet(TestnetVersion::V5)),
                ChainHash::SIGNET => Ok(Self::Signet),
                ChainHash::REGTEST => Ok(Self::Regtest),
                _ => Err(UnknownChainHashError(chain_hash)),
            }
        }
    }
}
