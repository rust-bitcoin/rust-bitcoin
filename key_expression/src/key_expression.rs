// SPDX-License-Identifier: CC0-1.0

//! Key expressions for output descriptors, as defined in [BIP-0380].
//!
//! This module handles keys and their origins, not descriptor scripts or checksums. Origin
//! metadata uses [`crate::bip32::KeyOrigin`].
//!
//! [BIP-0380]: <https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki>

use core::fmt;
use core::str::FromStr;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use crypto::key::LegacyPublicKey;
use crypto::secp256k1::XOnlyPublicKey;

pub use self::error::ParsePublicKeyExpressionError;
use crate::bip32::{ChildNumber, KeyOrigin, RelativeDerivationPath, Xpub};

/// A public key expression with optional origin information.
///
/// Supports compressed and uncompressed public keys and single-path extended public keys
/// (`xpub` and `tpub`) from [BIP-0380], and the [BIP-0386] x-only key form. Secret keys,
/// multipath, and descriptor syntax are not supported. Descriptor consumers enforce
/// script-specific rules.
///
/// An origin is written before the key as `[fingerprint]` or `[fingerprint/path]`. Origin
/// steps use decimal indices with `h` or `'` for hardening. Only extended keys can have a
/// derivation suffix: a relative path, a final wildcard (`/*`, `/*h`, or `/*'`), or both.
/// Hardened steps and wildcards are valid syntax, but cannot be derived from an extended
/// public key alone. Display uses lowercase hex and `'` for hardening. With `serde`, both
/// human-readable and binary formats use this canonical string.
///
/// # Examples
///
/// The example uses the secp256k1 generator from [SEC 2 §2.4.1] and a synthetic origin.
///
/// ```
/// use bitcoin_key_expression::{ParsePublicKeyExpressionError, PublicKeyExpression};
///
/// let key_hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
/// let expression: PublicKeyExpression = format!("[d34db33f/84h/0/1]{key_hex}").parse()?;
/// let PublicKeyExpression::Full { key, origin: Some(origin) } = &expression else {
///     panic!("expected a full public key with an origin");
/// };
/// assert!(key.compressed());
/// assert_eq!(origin.fingerprint.to_string(), "d34db33f");
/// assert_eq!(expression.to_string(), format!("[d34db33f/84'/0/1]{key_hex}"));
/// # Ok::<(), ParsePublicKeyExpressionError>(())
/// ```
///
/// An extended public key from BIP-0032 test vector 1 with a fixed suffix and a wildcard:
///
/// ```
/// use bitcoin_key_expression::{
///     KeyExpressionWildcard, ParsePublicKeyExpressionError, PublicKeyExpression,
/// };
///
/// let xpub = concat!(
///     "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ES",
///     "FjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
/// );
/// let expression: PublicKeyExpression = format!("{xpub}/0/1h/*").parse()?;
/// let PublicKeyExpression::Xpub { derivation_path, wildcard, .. } = &expression else {
///     panic!("expected an extended public key");
/// };
/// assert_eq!(derivation_path.to_string(), "0/1'");
/// assert_eq!(*wildcard, KeyExpressionWildcard::Unhardened);
/// assert_eq!(expression.to_string(), format!("{xpub}/0/1'/*"));
/// # Ok::<(), ParsePublicKeyExpressionError>(())
/// ```
///
/// [BIP-0380]: <https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki>
/// [BIP-0386]: <https://github.com/bitcoin/bips/blob/master/bip-0386.mediawiki>
/// [SEC 2 §2.4.1]: <https://www.secg.org/sec2-v2.pdf#page=13>
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyExpression {
    /// A compressed or uncompressed public key.
    Full {
        /// The public key, including its compressedness.
        key: LegacyPublicKey,
        /// The claimed derivation origin, if provided.
        origin: Option<KeyOrigin>,
    },
    /// An x-only public key, without a parity bit.
    XOnly {
        /// The x-only public key.
        key: XOnlyPublicKey,
        /// The claimed derivation origin, if provided.
        origin: Option<KeyOrigin>,
    },
    /// An extended public key with a single derivation path.
    Xpub {
        /// The extended public key before applying the derivation suffix.
        key: Xpub,
        /// The claimed derivation origin, if provided.
        origin: Option<KeyOrigin>,
        /// Fixed steps after the extended key, excluding the origin path and wildcard.
        derivation_path: RelativeDerivationPath,
        /// The final wildcard, if any.
        wildcard: KeyExpressionWildcard,
    },
}

/// The wildcard at the end of an extended key expression.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum KeyExpressionWildcard {
    /// No wildcard.
    None,
    /// All direct unhardened children (`/*`).
    Unhardened,
    /// All direct hardened children (`/*'`).
    Hardened,
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for KeyExpressionWildcard {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        u.choose(&[Self::None, Self::Unhardened, Self::Hardened]).copied()
    }
}

impl PublicKeyExpression {
    /// Returns the claimed derivation origin, if provided.
    pub fn origin(&self) -> Option<&KeyOrigin> {
        match self {
            Self::Full { origin, .. } | Self::XOnly { origin, .. } | Self::Xpub { origin, .. } =>
                origin.as_ref(),
        }
    }
}

impl FromStr for PublicKeyExpression {
    type Err = ParsePublicKeyExpressionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use ParsePublicKeyExpressionError as Error;

        let (origin, key) = parse_origin(s).map_err(|e| match e {
            ParseOriginError::Brackets => Error::InvalidOrigin,
            ParseOriginError::Fingerprint => Error::InvalidFingerprint,
            ParseOriginError::Path => Error::InvalidOriginPath,
        })?;

        if key.starts_with("xpub") || key.starts_with("tpub") {
            let mut steps = key.split('/');
            let key = steps
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(|_| Error::InvalidExtendedPublicKey)?;
            let (derivation_path, wildcard) =
                parse_suffix(steps).ok_or(Error::InvalidDerivationPath)?;
            return Ok(Self::Xpub { key, origin, derivation_path, wildcard });
        }

        match key.len() {
            0 => Err(Error::MissingKey),
            64 => key
                .parse()
                .map(|key| Self::XOnly { key, origin })
                .map_err(|_| Error::InvalidPublicKey),
            66 | 130 => key
                .parse()
                .map(|key| Self::Full { key, origin })
                .map_err(|_| Error::InvalidPublicKey),
            _ => Err(Error::InvalidPublicKey),
        }
    }
}

pub(super) enum ParseOriginError {
    Brackets,
    Fingerprint,
    Path,
}

pub(super) fn parse_origin(s: &str) -> Result<(Option<KeyOrigin>, &str), ParseOriginError> {
    let Some(s) = s.strip_prefix('[') else {
        return if s.contains(['[', ']']) {
            Err(ParseOriginError::Brackets)
        } else {
            Ok((None, s))
        };
    };
    let (origin, key) = s.split_once(']').ok_or(ParseOriginError::Brackets)?;
    if origin.contains('[') || key.contains(['[', ']']) {
        return Err(ParseOriginError::Brackets);
    }
    let (fingerprint, path) = match origin.split_once('/') {
        Some((fingerprint, path)) => (fingerprint, Some(path)),
        None => (origin, None),
    };
    let fingerprint = fingerprint.parse().map_err(|_| ParseOriginError::Fingerprint)?;
    let path = match path {
        Some(path) => parse_path(path.split('/')).ok_or(ParseOriginError::Path)?,
        None => RelativeDerivationPath::default(),
    };
    Ok((Some(KeyOrigin { fingerprint, path }), key))
}

pub(super) fn parse_suffix(
    mut steps: core::str::Split<'_, char>,
) -> Option<(RelativeDerivationPath, KeyExpressionWildcard)> {
    let (wildcard, last_step) = match steps.next_back() {
        Some("*") => (KeyExpressionWildcard::Unhardened, None),
        Some("*'" | "*h") => (KeyExpressionWildcard::Hardened, None),
        last => (KeyExpressionWildcard::None, last),
    };
    Some((parse_path(steps.chain(last_step))?, wildcard))
}

fn parse_path<'a>(steps: impl Iterator<Item = &'a str>) -> Option<RelativeDerivationPath> {
    steps
        .map(|step| if step.starts_with('+') { None } else { step.parse::<ChildNumber>().ok() })
        .collect()
}

pub(super) fn fmt_origin(origin: Option<&KeyOrigin>, f: &mut fmt::Formatter) -> fmt::Result {
    if let Some(origin) = origin {
        write!(f, "[{}", origin.fingerprint)?;
        if !origin.path.is_empty() {
            write!(f, "/{}", origin.path)?;
        }
        f.write_str("]")?;
    }
    Ok(())
}

pub(super) fn fmt_suffix(
    derivation_path: &RelativeDerivationPath,
    wildcard: KeyExpressionWildcard,
    f: &mut fmt::Formatter,
) -> fmt::Result {
    if !derivation_path.is_empty() {
        write!(f, "/{derivation_path}")?;
    }
    f.write_str(match wildcard {
        KeyExpressionWildcard::None => "",
        KeyExpressionWildcard::Unhardened => "/*",
        KeyExpressionWildcard::Hardened => "/*'",
    })
}

impl fmt::Display for PublicKeyExpression {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt_origin(self.origin(), f)?;
        match self {
            Self::Full { key, .. } => fmt::Display::fmt(key, f),
            Self::XOnly { key, .. } => fmt::Display::fmt(key, f),
            Self::Xpub { key, derivation_path, wildcard, .. } => {
                write!(f, "{key}")?;
                fmt_suffix(derivation_path, *wildcard, f)
            }
        }
    }
}

#[cfg(feature = "serde")]
internals::serde_string_impl!(PublicKeyExpression, "a public-key expression");

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for PublicKeyExpression {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let variant = u.int_in_range(0..=2)?;
        let origin = u.arbitrary()?;
        match variant {
            0 => {
                let key: LegacyPublicKey = u.arbitrary()?;
                Ok(Self::Full { key: key.with_compressedness(u.arbitrary()?), origin })
            }
            1 => Ok(Self::XOnly { key: u.arbitrary()?, origin }),
            _ => Ok(Self::Xpub {
                key: u.arbitrary()?,
                origin,
                derivation_path: u.arbitrary()?,
                wildcard: u.arbitrary()?,
            }),
        }
    }
}

mod error {
    use core::convert::Infallible;
    use core::fmt;

    /// Error parsing a public key expression.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum ParsePublicKeyExpressionError {
        /// The key origin has malformed brackets or appears more than once.
        InvalidOrigin,
        /// The fingerprint is not exactly eight hexadecimal characters.
        InvalidFingerprint,
        /// The origin path is not a sequence of valid child numbers.
        InvalidOriginPath,
        /// No public key was provided.
        MissingKey,
        /// The key is not a valid compressed, uncompressed, or x-only public key in hex.
        InvalidPublicKey,
        /// The extended public key is not a valid BIP-0032 xpub or tpub.
        InvalidExtendedPublicKey,
        /// The derivation suffix contains an invalid child number or misplaced wildcard.
        InvalidDerivationPath,
    }

    impl From<Infallible> for ParsePublicKeyExpressionError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    internals::impl_std_error! {
        impl error::Error for ParsePublicKeyExpressionError {
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                match self {
                    Self::InvalidOrigin
                    | Self::InvalidFingerprint
                    | Self::InvalidOriginPath
                    | Self::MissingKey
                    | Self::InvalidPublicKey
                    | Self::InvalidExtendedPublicKey
                    | Self::InvalidDerivationPath => None,
                }
            }
        }
    }

    impl fmt::Display for ParsePublicKeyExpressionError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::InvalidOrigin => f.write_str("malformed or repeated key origin"),
                Self::InvalidFingerprint =>
                    f.write_str("key origin fingerprint must be eight hexadecimal characters"),
                Self::InvalidOriginPath => f.write_str("invalid key origin derivation path"),
                Self::MissingKey => f.write_str("missing public key"),
                Self::InvalidPublicKey => f.write_str("invalid public key encoding"),
                Self::InvalidExtendedPublicKey => f.write_str("invalid extended public key"),
                Self::InvalidDerivationPath =>
                    f.write_str("invalid extended public key derivation suffix"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::format;
    use alloc::string::{String, ToString};

    use network::NetworkKind;

    use super::{KeyExpressionWildcard, ParsePublicKeyExpressionError, PublicKeyExpression};
    use crate::bip32::{Xpriv, Xpub, XpubParts};

    // These fixtures encode the secp256k1 generator from SEC 2 §2.4.1 and its negation.
    // https://www.secg.org/sec2-v2.pdf#page=13
    const COMPRESSED: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const ODD_COMPRESSED: &str =
        "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
                               483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    const X_ONLY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const XPUB: &str = concat!(
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ES",
        "FjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
    );

    #[test]
    fn roundtrips_preserve_key_form_and_origin() {
        for (raw, compressed) in [(COMPRESSED, true), (ODD_COMPRESSED, true), (UNCOMPRESSED, false)]
        {
            let expr = raw.parse::<PublicKeyExpression>().unwrap();
            assert!(expr.origin().is_none());
            let PublicKeyExpression::Full { key, .. } = expr else {
                panic!("expected a full key, got {expr:?}");
            };
            assert_eq!(key.compressed(), compressed);
            assert_eq!(&*key.serialize(), hex::decode_to_vec(raw).unwrap().as_slice());
            assert_eq!(expr.to_string(), raw);
            assert_eq!(expr.to_string().parse(), Ok(expr));
        }

        let input = format!("[D34DB33F/84h/0'/1]{}", X_ONLY.to_ascii_uppercase());
        let expr = input.parse::<PublicKeyExpression>().unwrap();
        let origin = expr.origin().unwrap();
        assert_eq!(origin.fingerprint.to_string(), "d34db33f");
        assert_eq!(origin.path.to_u32_vec(), [0x8000_0054, 0x8000_0000, 1]);
        let PublicKeyExpression::XOnly { key, .. } = expr else {
            panic!("expected an x-only key, got {expr:?}");
        };
        assert_eq!(key.to_byte_array(), hex::decode_to_array::<32>(X_ONLY).unwrap());
        assert_eq!(expr.to_string(), format!("[d34db33f/84'/0'/1]{X_ONLY}"));
        assert_eq!(expr.to_string().parse(), Ok(expr));

        let fingerprint_only = format!("[d34db33f]{COMPRESSED}");
        let expr = fingerprint_only.parse::<PublicKeyExpression>().unwrap();
        assert!(expr.origin().unwrap().path.is_empty());
        assert_eq!(expr.to_string(), fingerprint_only);
    }

    #[test]
    fn accepts_leading_zeros_in_origin_path() {
        // BIP-0380 does not specify leading zeros in indices, but Bitcoin Core accepts them.
        let input = format!("[d34db33f/001/002h]{COMPRESSED}");
        let expr = input.parse::<PublicKeyExpression>().unwrap();
        assert_eq!(expr.origin().unwrap().path.to_u32_vec(), [1, 0x8000_0002]);
        assert_eq!(expr.to_string(), format!("[d34db33f/1/2']{COMPRESSED}"));
    }

    #[test]
    fn extended_public_keys_preserve_network_and_derivation() {
        use KeyExpressionWildcard::{Hardened, None, Unhardened};

        let xpub: Xpub = XPUB.parse().unwrap();
        let tpub =
            Xpub::from_parts(XpubParts { network: NetworkKind::Test, ..xpub.to_parts() }).unwrap();
        let tpub_string = tpub.to_string();
        for (encoded, expected_key) in [(XPUB, xpub), (tpub_string.as_str(), tpub)] {
            let bare = encoded.parse::<PublicKeyExpression>().unwrap();
            assert!(bare.origin().is_none());
            assert_eq!(bare.to_string(), encoded);

            for (suffix, canonical, steps, expected_wildcard) in [
                ("", "", &[][..], None),
                ("/*", "/*", &[], Unhardened),
                ("/*h", "/*'", &[], Hardened),
                ("/0/1h/2147483647", "/0/1'/2147483647", &[0, 0x8000_0001, 0x7fff_ffff], None),
                ("/2'/*'", "/2'/*'", &[0x8000_0002], Hardened),
            ] {
                let input = format!("[D34DB33F/3h]{encoded}{suffix}");
                let expr = input.parse::<PublicKeyExpression>().unwrap();
                let PublicKeyExpression::Xpub { key, derivation_path, wildcard, .. } = &expr else {
                    panic!("expected an extended public key, got {expr:?}");
                };
                assert_eq!(*key, expected_key);
                assert_eq!(expr.origin().unwrap().path.to_u32_vec(), [0x8000_0003]);
                assert_eq!(derivation_path.to_u32_vec(), steps);
                assert_eq!(*wildcard, expected_wildcard);
                assert_eq!(expr.to_string(), format!("[d34db33f/3']{encoded}{canonical}"));
                assert_eq!(expr.to_string().parse(), Ok(expr));
            }
        }
    }

    #[test]
    fn rejects_invalid_extended_public_keys_and_suffixes() {
        use ParsePublicKeyExpressionError::{InvalidDerivationPath, InvalidExtendedPublicKey};

        let bad_checksum = format!("{}9", &XPUB[..XPUB.len() - 1]);
        assert_eq!(bad_checksum.parse::<PublicKeyExpression>(), Err(InvalidExtendedPublicKey));
        for suffix in [
            "/",
            "/0/",
            "//1",
            "/m/1",
            "/+1",
            "/-1",
            "/2147483648",
            "/2147483648h",
            "/1H",
            "/*H",
            "/*/0",
            "/*h/*'",
            "/<0;1>",
        ] {
            let input = format!("{XPUB}{suffix}");
            assert_eq!(input.parse::<PublicKeyExpression>(), Err(InvalidDerivationPath), "{input}");
        }
    }

    #[test]
    fn rejects_private_and_alternate_version_extended_keys() {
        let seed = *b"public demo seed";
        let xprv = Xpriv::new_master(NetworkKind::Main, seed).to_string();
        let tprv = Xpriv::new_master(NetworkKind::Test, seed).to_string();
        let mut payload = XPUB.parse::<Xpub>().unwrap().encode();
        let ypub_version = 0x049d_7cb2u32.to_be_bytes();
        payload[..4].copy_from_slice(&ypub_version);
        let ypub = base58::Base58CkString::encode(&payload).unwrap().to_string();

        for key in [xprv, tprv, ypub] {
            assert!(key.parse::<PublicKeyExpression>().is_err());
            assert!(format!("[d34db33f]{key}/0/*").parse::<PublicKeyExpression>().is_err());
        }
    }

    #[test]
    fn rejects_malformed_origins_and_keys() {
        use ParsePublicKeyExpressionError::*;

        let out_of_field_x = "ff".repeat(32);
        for (input, expected) in [
            (format!("[d34db33f{COMPRESSED}"), InvalidOrigin),
            (format!("d34db33f]{COMPRESSED}"), InvalidOrigin),
            (format!("[d34db33f][d34db33f]{COMPRESSED}"), InvalidOrigin),
            (format!("{COMPRESSED}[d34db33f]"), InvalidOrigin),
            (format!("[d34db33]{COMPRESSED}"), InvalidFingerprint),
            (format!("[d34db33ff]{COMPRESSED}"), InvalidFingerprint),
            (format!("[g34db33f]{COMPRESSED}"), InvalidFingerprint),
            (format!("[d34dbéf]{COMPRESSED}"), InvalidFingerprint),
            (String::new(), MissingKey),
            ("[d34db33f]".to_owned(), MissingKey),
            (format!("06{}", &UNCOMPRESSED[2..]), InvalidPublicKey),
            (format!("02{out_of_field_x}"), InvalidPublicKey),
            (out_of_field_x, InvalidPublicKey),
            (format!("{COMPRESSED}/0"), InvalidPublicKey),
            (format!("{COMPRESSED}junk"), InvalidPublicKey),
            (format!(" {COMPRESSED}"), InvalidPublicKey),
            (format!("{COMPRESSED}\n"), InvalidPublicKey),
        ] {
            assert_eq!(input.parse::<PublicKeyExpression>(), Err(expected), "{input:?}");
        }

        for path in ["", "0//1", "0/", "0/*", "m/0", "+1", "-1", "2147483648", "2147483648'"] {
            let input = format!("[d34db33f/{path}]{COMPRESSED}");
            assert_eq!(input.parse::<PublicKeyExpression>(), Err(InvalidOriginPath), "{input:?}");
        }
    }
}
