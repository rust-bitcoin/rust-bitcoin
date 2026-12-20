// SPDX-License-Identifier: CC0-1.0

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
#[cfg(feature = "arbitrary")]
use crypto::key::PrivateKey;
use crypto::key::WifKey;

use crate::bip32::{ChildNumber, KeyOrigin, RelativeDerivationPath, Xpriv};
use crate::key_expression::{
    fmt_origin, fmt_suffix, parse_origin, parse_suffix, KeyExpressionWildcard, ParseOriginError,
    PublicKeyExpression,
};

/// A single-path [BIP-0380] secret key expression with an optional key origin.
///
/// Accepts WIF keys and extended private keys (`xprv` and `tprv`). Extended private keys
/// may carry a relative derivation path, a final wildcard, or both. WIF keys do not take
/// a derivation suffix.
///
/// `Debug` redacts the entire expression. There is no `Display` or serde implementation.
/// Use [`Self::display_secret`] to explicitly export the canonical expression.
///
/// [BIP-0380]: <https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki>
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretKeyExpression {
    /// A WIF private key.
    Wif {
        /// The private key, including the network kind and compression flag.
        key: WifKey,
        /// The claimed derivation origin, if provided.
        origin: Option<KeyOrigin>,
    },
    /// An extended private key with a single derivation path.
    Xpriv {
        /// The extended private key before applying the derivation suffix.
        key: Xpriv,
        /// The claimed derivation origin, if provided.
        origin: Option<KeyOrigin>,
        /// Fixed steps after the extended key, excluding the origin path and wildcard.
        derivation_path: RelativeDerivationPath,
        /// The final wildcard, if any.
        wildcard: KeyExpressionWildcard,
    },
}

impl SecretKeyExpression {
    /// Returns the claimed derivation origin, if provided.
    pub fn origin(&self) -> Option<&KeyOrigin> {
        match self {
            Self::Wif { origin, .. } | Self::Xpriv { origin, .. } => origin.as_ref(),
        }
    }

    /// Returns a formatter that exposes the canonical secret expression.
    ///
    /// Its output contains private key material. Keep it out of logs and other unintended sinks.
    /// Hardened steps and wildcards use an apostrophe, just as in [`PublicKeyExpression`].
    pub fn display_secret(&self) -> impl fmt::Display + '_ {
        struct DisplaySecret<'a>(&'a SecretKeyExpression);

        impl fmt::Display for DisplaySecret<'_> {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                fmt_origin(self.0.origin(), f)?;
                match self.0 {
                    SecretKeyExpression::Wif { key, .. } => key.fmt_wif(f),
                    SecretKeyExpression::Xpriv { key, derivation_path, wildcard, .. } => {
                        write!(f, "{key}")?;
                        fmt_suffix(derivation_path, *wildcard, f)
                    }
                }
            }
        }

        DisplaySecret(self)
    }

    /// Converts this expression to its public form.
    ///
    /// WIF keys retain their compression flag and origin. For an extended private key, this
    /// privately derives through the last fixed hardened step and then converts to an extended
    /// public key. The consumed steps are appended to the origin. If there was no origin and
    /// steps were consumed, the new origin uses the starting key's fingerprint, which need not
    /// be a master fingerprint.
    ///
    /// The remaining fixed suffix and the wildcard are preserved. A hardened wildcard stays
    /// unresolved: it cannot be derived from the returned extended public key alone.
    ///
    /// # Errors
    ///
    /// Returns [`ToPublicKeyExpressionError::MaximumDepthExceeded`] if the fixed steps that
    /// need private derivation would exceed the BIP-0032 depth limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use bitcoin_key_expression::bip32::{ChildNumber, Xpriv};
    /// use bitcoin_key_expression::{KeyExpressionWildcard, PublicKeyExpression, SecretKeyExpression};
    /// use network::NetworkKind;
    ///
    /// let master = Xpriv::new_master(NetworkKind::Main, *b"public demo seed");
    /// let input = format!("{master}/0h/7/*");
    /// let expression: SecretKeyExpression = input.parse().unwrap();
    /// let public = expression.to_public().unwrap();
    /// let PublicKeyExpression::Xpub { key, derivation_path, wildcard, .. } = public else {
    ///     panic!("expected an extended public key");
    /// };
    /// assert_eq!(key, master.derive_child(ChildNumber::ZERO_HARDENED).unwrap().to_xpub());
    /// assert_eq!(derivation_path.to_string(), "7");
    /// assert_eq!(wildcard, KeyExpressionWildcard::Unhardened);
    /// ```
    pub fn to_public(&self) -> Result<PublicKeyExpression, ToPublicKeyExpressionError> {
        use ToPublicKeyExpressionError::MaximumDepthExceeded;

        let (key, origin, derivation_path, wildcard) = match self {
            Self::Wif { key, origin } =>
                return Ok(PublicKeyExpression::Full {
                    key: key.private_key.to_legacy_public_key(),
                    origin: origin.clone(),
                }),
            Self::Xpriv { key, origin, derivation_path, wildcard } =>
                (key, origin, derivation_path, wildcard),
        };

        let path = derivation_path.as_ref();
        let split = path.iter().rposition(ChildNumber::is_hardened).map_or(0, |i| i + 1);
        let (consumed, remaining) = path.split_at(split);
        if consumed.len() > usize::from(u8::MAX - key.depth()) {
            return Err(MaximumDepthExceeded);
        }

        let (key, origin) = match consumed.split_first() {
            None => (*key, origin.clone()),
            Some((&step, rest)) => {
                let first = key.derive_child(step).map_err(|_| MaximumDepthExceeded)?;
                let derived = first.derive_from_path(rest).map_err(|_| MaximumDepthExceeded)?;
                let origin = match origin {
                    Some(origin) => {
                        let mut path = Vec::with_capacity(origin.path.len() + consumed.len());
                        path.extend_from_slice(origin.path.as_ref());
                        path.extend_from_slice(consumed);
                        KeyOrigin { fingerprint: origin.fingerprint, path: path.into() }
                    }
                    None =>
                        KeyOrigin { fingerprint: first.parent_fingerprint(), path: consumed.into() },
                };
                (derived, Some(origin))
            }
        };
        Ok(PublicKeyExpression::Xpub {
            key: key.to_xpub(),
            origin,
            derivation_path: remaining.into(),
            wildcard: *wildcard,
        })
    }
}

impl fmt::Debug for SecretKeyExpression {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("SecretKeyExpression([REDACTED])")
    }
}

impl FromStr for SecretKeyExpression {
    type Err = ParseSecretKeyExpressionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use ParseSecretKeyExpressionError as Error;

        let (origin, key) = parse_origin(s).map_err(|e| match e {
            ParseOriginError::Brackets => Error::InvalidOrigin,
            ParseOriginError::Fingerprint => Error::InvalidFingerprint,
            ParseOriginError::Path => Error::InvalidOriginPath,
        })?;
        if key.is_empty() {
            return Err(Error::MissingKey);
        }
        if key.starts_with("xprv") || key.starts_with("tprv") {
            let mut steps = key.split('/');
            let key = steps
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(|_| Error::InvalidExtendedPrivateKey)?;
            let (derivation_path, wildcard) =
                parse_suffix(steps).ok_or(Error::InvalidDerivationPath)?;
            Ok(Self::Xpriv { key, origin, derivation_path, wildcard })
        } else {
            let key = key.parse().map_err(|_| Error::InvalidWif)?;
            Ok(Self::Wif { key, origin })
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for SecretKeyExpression {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let extended = u.arbitrary()?;
        let origin = u.arbitrary()?;
        if extended {
            Ok(Self::Xpriv {
                key: u.arbitrary()?,
                origin,
                derivation_path: u.arbitrary()?,
                wildcard: u.arbitrary()?,
            })
        } else {
            let secret_key = u.arbitrary()?;
            let private_key = if u.arbitrary()? {
                PrivateKey::from_secp(secret_key)
            } else {
                PrivateKey::from_secp_uncompressed(secret_key)
            };
            Ok(Self::Wif { key: WifKey { private_key, network_kind: u.arbitrary()? }, origin })
        }
    }
}

/// Error parsing a secret key expression.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseSecretKeyExpressionError {
    /// The key origin has malformed brackets or appears more than once.
    InvalidOrigin,
    /// The fingerprint is not exactly eight hexadecimal characters.
    InvalidFingerprint,
    /// The origin path is not a sequence of valid child numbers.
    InvalidOriginPath,
    /// No secret key was provided.
    MissingKey,
    /// The key is not valid WIF, or a suffix was provided with a WIF key.
    InvalidWif,
    /// The extended private key is not a valid BIP-0032 xprv or tprv.
    InvalidExtendedPrivateKey,
    /// The derivation suffix contains an invalid child number or misplaced wildcard.
    InvalidDerivationPath,
}

impl From<Infallible> for ParseSecretKeyExpressionError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for ParseSecretKeyExpressionError {}
}

impl fmt::Display for ParseSecretKeyExpressionError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidOrigin => "malformed or repeated key origin",
            Self::InvalidFingerprint =>
                "key origin fingerprint must be eight hexadecimal characters",
            Self::InvalidOriginPath => "invalid key origin derivation path",
            Self::MissingKey => "missing secret key",
            Self::InvalidWif => "invalid WIF key or unexpected derivation suffix",
            Self::InvalidExtendedPrivateKey => "invalid extended private key",
            Self::InvalidDerivationPath => "invalid extended private key derivation suffix",
        })
    }
}

/// Error converting a secret key expression to its public form.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ToPublicKeyExpressionError {
    /// The required private derivation would exceed the maximum BIP-0032 key depth of 255.
    MaximumDepthExceeded,
}

impl From<Infallible> for ToPublicKeyExpressionError {
    fn from(never: Infallible) -> Self { match never {} }
}

internals::impl_std_error! {
    impl error::Error for ToPublicKeyExpressionError {}
}

impl fmt::Display for ToPublicKeyExpressionError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::MaximumDepthExceeded => f.write_str("cannot derive child of depth 256 or higher"),
        }
    }
}
