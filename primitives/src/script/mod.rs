// SPDX-License-Identifier: CC0-1.0

//! Bitcoin scripts.
//!
//! # Examples
//!
//! ```rust
//! # #[cfg(feature = "alloc")]
//! # fn example() -> Result<(), bitcoin_primitives::script::WitnessScriptSizeError> {
//! use bitcoin_primitives::script::{ScriptPubKeyBuf, WScriptHash, WitnessScriptBuf};
//! use bitcoin_primitives::witness_version::WitnessVersion;
//!
//! let witness_script = WitnessScriptBuf::from_bytes(vec![0x51]);
//! let script_pubkey = ScriptPubKeyBuf::new_p2wsh(WScriptHash::from_script(&witness_script)?);
//!
//! assert_eq!(script_pubkey.witness_version(), Some(WitnessVersion::V0));
//! assert!(script_pubkey.is_witness_program());
//! assert!(script_pubkey.is_p2wsh());
//! assert!(!script_pubkey.is_p2wpkh());
//! # Ok(())
//! # }
//! # #[cfg(feature = "alloc")]
//! # example().unwrap();
//! ```

mod borrowed;
#[cfg(feature = "alloc")]
mod builder;
#[cfg(feature = "alloc")]
mod owned;
mod push_bytes;
mod tag;
#[cfg(test)]
#[cfg(feature = "alloc")]
mod tests;

pub mod error;

#[cfg(feature = "alloc")]
use core::cmp::Ordering;
use core::fmt;
#[cfg(feature = "serde")]
use core::marker::PhantomData;

#[cfg(feature = "hex")]
use hex::DisplayHex;
use internals::script::{self, PushDataLenLen};

#[cfg(feature = "alloc")]
use crate::prelude::rc::Rc;
#[cfg(feature = "alloc")]
#[cfg(target_has_atomic = "ptr")]
use crate::prelude::sync::Arc;
#[cfg(feature = "alloc")]
use crate::prelude::{Borrow, BorrowMut, Box, Cow, ToOwned, Vec};
#[cfg(feature = "alloc")]
use crate::witness_version::WitnessVersion;

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(inline)]
pub use self::{
    borrowed::{Script, ScriptEncoder},
    push_bytes::{PushBytes, PushBytesErrorReport},
    tag::{Tag, RedeemScriptTag, ScriptPubKeyTag, ScriptSigTag, SignetBlockScriptTag, TaprootLeafTag, TapScriptTag, WitnessScriptTag, ScriptCodeTag},
};
#[rustfmt::skip]                // Keep public re-exports separate.
#[cfg(feature = "alloc")]
#[doc(inline)]
pub use self::{
    builder::Builder,
    owned::{ScriptBuf, ScriptBufDecoder},
    push_bytes::PushBytesBuf,
};
#[cfg(feature = "alloc")]
#[doc(no_inline)]
pub use self::error::ScriptBufDecoderError;
#[doc(no_inline)]
pub use self::error::{
    PushBytesError, RedeemScriptError, RedeemScriptSizeError, WitnessScriptSizeError,
};
#[doc(inline)]
pub use crate::hash_types::{ScriptHash, WScriptHash};

/// A P2SH redeem script.
#[cfg(feature = "alloc")]
pub type RedeemScriptBuf = ScriptBuf<RedeemScriptTag>;

/// A reference to a P2SH redeem script.
pub type RedeemScript = Script<RedeemScriptTag>;

/// A reference to a `scriptPubKey` (locking script).
pub type ScriptPubKey = Script<ScriptPubKeyTag>;

/// A reference to a script signature (scriptSig).
pub type ScriptSig = Script<ScriptSigTag>;

/// A `scriptPubKey` (locking script).
#[cfg(feature = "alloc")]
pub type ScriptPubKeyBuf = ScriptBuf<ScriptPubKeyTag>;

/// A `scriptPubKey` decoder.
#[cfg(feature = "alloc")]
pub type ScriptPubKeyBufDecoder = ScriptBufDecoder<ScriptPubKeyTag>;

/// A script signature (scriptSig).
#[cfg(feature = "alloc")]
pub type ScriptSigBuf = ScriptBuf<ScriptSigTag>;

/// A `scriptSig` decoder.
#[cfg(feature = "alloc")]
pub type ScriptSigBufDecoder = ScriptBufDecoder<ScriptSigTag>;

/// A signet block/challenge script.
#[cfg(feature = "alloc")]
pub type SignetBlockScriptBuf = ScriptBuf<SignetBlockScriptTag>;

/// A reference to a signet block/challenge script.
pub type SignetBlockScript = Script<SignetBlockScriptTag>;

/// A Segwit v1 Taproot script.
#[cfg(feature = "alloc")]
pub type TaprootLeafBuf = ScriptBuf<TaprootLeafTag>;

/// A reference to a Segwit v1 Taproot leaf script of any version.
pub type TaprootLeaf = Script<TaprootLeafTag>;

/// A Segwit v1 Taproot script.
#[cfg(feature = "alloc")]
pub type TapScriptBuf = ScriptBuf<TapScriptTag>;

/// A reference to a Segwit v1 Taproot leaf script of version 0xc0, the Tapscript.
pub type TapScript = Script<TapScriptTag>;

/// A SegWit v0 witness script.
#[cfg(feature = "alloc")]
pub type WitnessScriptBuf = ScriptBuf<WitnessScriptTag>;

/// A reference to a SegWit v0 witness script.
pub type WitnessScript = Script<WitnessScriptTag>;

/// A reference to a script code (scriptCode) used in sighash computation.
///
/// Used for legacy and SegWit v0 signature hashing. The `AsRef` implementations on
/// [`WitnessScript`], [`RedeemScript`], [`ScriptPubKey`], and their owned `Buf` variants
/// borrow the entire script.
///
/// # `OP_CODESEPARATOR`
///
/// The caller must remove everything up to and including the last **executed**
/// `OP_CODESEPARATOR` before the signature checking opcode. If no
/// `OP_CODESEPARATOR` has executed, no prefix is removed.
///
/// For SegWit v0, all `OP_CODESEPARATOR` instructions in the remaining script are
/// kept, including those in unexecuted branches (see [BIP-0143]). For legacy
/// signature hashing, the remaining `OP_CODESEPARATOR` instructions are removed
/// when encoding the signing data.
///
/// [BIP-0143]: <https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki>
pub type ScriptCode = Script<ScriptCodeTag>;

/// The maximum allowed redeem script size for a P2SH output.
pub const MAX_REDEEM_SCRIPT_SIZE: usize = 520;
/// The maximum allowed size of a witness script.
pub const MAX_WITNESS_SCRIPT_SIZE: usize = 10_000;

/// The P2A program which is given by 0x4e73.
pub(crate) const P2A_PROGRAM: [u8; 2] = [78, 115];

/// Generates P2WSH-type of scriptPubkey with a given [`WitnessVersion`] and the program bytes.
///
/// Does not do any checks on version or program length.
///
/// Convenience method used by `new_p2a`, `new_p2wpkh`, `new_p2wsh`, `new_p2tr`, and `new_p2tr_tweaked`.
// This function is duplicated in addresses and bitcoin. If you make any changes, please update all three.
#[cfg(feature = "alloc")]
pub(crate) fn new_witness_program_unchecked<T: AsRef<PushBytes>, Tg>(
    version: WitnessVersion,
    program: T,
) -> ScriptBuf<Tg> {
    let program = program.as_ref();
    debug_assert!(program.len() >= 2 && program.len() <= 40);
    // In SegWit v0, the program must be either 20 bytes (P2WPKH) or 32 bytes (P2WSH) long.
    debug_assert!(version != WitnessVersion::V0 || program.len() == 20 || program.len() == 32);
    Builder::new().push_opcode(version.into()).push_slice(program).into_script()
}

/// Either a redeem script or a SegWit version 0 scriptpubkey.
///
/// In the case of P2SH-wrapped SegWit version outputs, we take a SegWit scriptPubKey
/// and put it in a redeem script slot. The Bitcoin script interpreter has special
/// logic to handle this case, which is reflected in our API in several methods
/// relating to P2SH and signature hashing. These methods take either a normal
/// P2SH redeem script, or a SegWit version 0 scriptpubkey.
///
/// SegWit version 1 (Taproot) and higher do **not** support P2SH-wrapping, and hashing
/// such a script with [`ScriptHash::from_script`] returns an error.
pub trait ScriptHashableTag: sealed::Sealed {}

impl ScriptHashableTag for RedeemScriptTag {}
impl ScriptHashableTag for ScriptPubKeyTag {}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::RedeemScriptTag {}
    impl Sealed for super::ScriptPubKeyTag {}
}

#[cfg(feature = "alloc")]
impl<T: ScriptHashableTag> TryFrom<ScriptBuf<T>> for ScriptHash {
    type Error = RedeemScriptError;

    #[inline]
    fn try_from(redeem_script: ScriptBuf<T>) -> Result<Self, Self::Error> {
        Self::from_script(&redeem_script)
    }
}

#[cfg(feature = "alloc")]
impl<T: ScriptHashableTag> TryFrom<&ScriptBuf<T>> for ScriptHash {
    type Error = RedeemScriptError;

    #[inline]
    fn try_from(redeem_script: &ScriptBuf<T>) -> Result<Self, Self::Error> {
        Self::from_script(redeem_script)
    }
}

impl<T: ScriptHashableTag> TryFrom<&Script<T>> for ScriptHash {
    type Error = RedeemScriptError;

    #[inline]
    fn try_from(redeem_script: &Script<T>) -> Result<Self, Self::Error> {
        Self::from_script(redeem_script)
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<WitnessScriptBuf> for WScriptHash {
    type Error = WitnessScriptSizeError;

    #[inline]
    fn try_from(witness_script: WitnessScriptBuf) -> Result<Self, Self::Error> {
        Self::from_script(&witness_script)
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<&WitnessScriptBuf> for WScriptHash {
    type Error = WitnessScriptSizeError;

    #[inline]
    fn try_from(witness_script: &WitnessScriptBuf) -> Result<Self, Self::Error> {
        Self::from_script(witness_script)
    }
}

impl TryFrom<&WitnessScript> for WScriptHash {
    type Error = WitnessScriptSizeError;

    #[inline]
    fn try_from(witness_script: &WitnessScript) -> Result<Self, Self::Error> {
        Self::from_script(witness_script)
    }
}

impl AsRef<TaprootLeaf> for TapScript {
    #[inline]
    fn as_ref(&self) -> &TaprootLeaf { TaprootLeaf::from_bytes(self.as_bytes()) }
}

#[cfg(feature = "alloc")]
impl AsRef<TaprootLeaf> for TapScriptBuf {
    #[inline]
    fn as_ref(&self) -> &TaprootLeaf { TaprootLeaf::from_bytes(self.as_bytes()) }
}

#[cfg(feature = "alloc")]
impl From<TapScriptBuf> for TaprootLeafBuf {
    #[inline]
    fn from(value: TapScriptBuf) -> Self { Self::from_bytes(value.into_bytes()) }
}

/// Borrows the entire witness script as `ScriptCode`.
impl AsRef<ScriptCode> for WitnessScript {
    #[inline]
    fn as_ref(&self) -> &ScriptCode { ScriptCode::from_bytes(self.as_bytes()) }
}

#[cfg(feature = "alloc")]
impl AsRef<ScriptCode> for WitnessScriptBuf {
    #[inline]
    fn as_ref(&self) -> &ScriptCode {
        let witness_script: &WitnessScript = self.as_script();
        witness_script.as_ref()
    }
}

/// Borrows the entire redeem script as `ScriptCode`.
impl AsRef<ScriptCode> for RedeemScript {
    #[inline]
    fn as_ref(&self) -> &ScriptCode { ScriptCode::from_bytes(self.as_bytes()) }
}

#[cfg(feature = "alloc")]
impl AsRef<ScriptCode> for RedeemScriptBuf {
    #[inline]
    fn as_ref(&self) -> &ScriptCode {
        let redeem_script: &RedeemScript = self.as_script();
        redeem_script.as_ref()
    }
}

/// Borrows the entire script pubkey as `ScriptCode`.
impl AsRef<ScriptCode> for ScriptPubKey {
    #[inline]
    fn as_ref(&self) -> &ScriptCode { ScriptCode::from_bytes(self.as_bytes()) }
}

#[cfg(feature = "alloc")]
impl AsRef<ScriptCode> for ScriptPubKeyBuf {
    #[inline]
    fn as_ref(&self) -> &ScriptCode {
        let script_pub_key: &ScriptPubKey = self.as_script();
        script_pub_key.as_ref()
    }
}

#[cfg(feature = "alloc")]
impl From<WitnessScriptBuf> for SignetBlockScriptBuf {
    #[inline]
    fn from(buf: WitnessScriptBuf) -> Self { Self::from_bytes(buf.into_bytes()) }
}

// We keep all the `Script` and `ScriptBuf` impls together since it's easier to see side-by-side.

#[cfg(feature = "alloc")]
impl<T> From<ScriptBuf<T>> for Box<Script<T>> {
    #[inline]
    fn from(v: ScriptBuf<T>) -> Self { v.into_boxed_script() }
}

#[cfg(feature = "alloc")]
impl<T> From<ScriptBuf<T>> for Cow<'_, Script<T>> {
    #[inline]
    fn from(value: ScriptBuf<T>) -> Self { Cow::Owned(value) }
}

#[cfg(feature = "alloc")]
impl<'a, T> From<Cow<'a, Script<T>>> for ScriptBuf<T> {
    #[inline]
    fn from(value: Cow<'a, Script<T>>) -> Self {
        match value {
            Cow::Owned(owned) => owned,
            Cow::Borrowed(borrowed) => borrowed.into(),
        }
    }
}

#[cfg(feature = "alloc")]
impl<'a, T> From<Cow<'a, Script<T>>> for Box<Script<T>> {
    #[inline]
    fn from(value: Cow<'a, Script<T>>) -> Self {
        match value {
            Cow::Owned(owned) => owned.into(),
            Cow::Borrowed(borrowed) => borrowed.into(),
        }
    }
}

#[cfg(feature = "alloc")]
impl<'a, T> From<&'a Script<T>> for Box<Script<T>> {
    #[inline]
    fn from(value: &'a Script<T>) -> Self { value.to_owned().into() }
}

#[cfg(feature = "alloc")]
impl<'a, T> From<&'a Script<T>> for ScriptBuf<T> {
    #[inline]
    fn from(value: &'a Script<T>) -> Self { value.to_owned() }
}

#[cfg(feature = "alloc")]
impl<'a, T> From<&'a Script<T>> for Cow<'a, Script<T>> {
    #[inline]
    fn from(value: &'a Script<T>) -> Self { Cow::Borrowed(value) }
}

#[cfg(feature = "alloc")]
#[cfg(target_has_atomic = "ptr")]
impl<'a, T> From<&'a Script<T>> for Arc<Script<T>> {
    #[inline]
    fn from(value: &'a Script<T>) -> Self { Script::from_arc_bytes(Arc::from(value.as_bytes())) }
}

#[cfg(feature = "alloc")]
impl<'a, T> From<&'a Script<T>> for Rc<Script<T>> {
    #[inline]
    fn from(value: &'a Script<T>) -> Self { Script::from_rc_bytes(Rc::from(value.as_bytes())) }
}

#[cfg(feature = "alloc")]
impl<T> From<Vec<u8>> for ScriptBuf<T> {
    #[inline]
    fn from(v: Vec<u8>) -> Self { Self::from_bytes(v) }
}

#[cfg(feature = "alloc")]
impl<T> From<ScriptBuf<T>> for Vec<u8> {
    #[inline]
    fn from(v: ScriptBuf<T>) -> Self { v.into_bytes() }
}

impl<T> AsRef<Self> for Script<T> {
    #[inline]
    fn as_ref(&self) -> &Self { self }
}

#[cfg(feature = "alloc")]
impl<T> AsRef<Script<T>> for ScriptBuf<T> {
    #[inline]
    fn as_ref(&self) -> &Script<T> { self }
}

impl<T> AsRef<[u8]> for Script<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] { self.as_bytes() }
}

#[cfg(feature = "alloc")]
impl<T> AsRef<[u8]> for ScriptBuf<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] { self.as_bytes() }
}

impl<T> AsMut<Self> for Script<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut Self { self }
}

#[cfg(feature = "alloc")]
impl<T> AsMut<Script<T>> for ScriptBuf<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut Script<T> { self }
}

impl<T> AsMut<[u8]> for Script<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] { self.as_mut_bytes() }
}

#[cfg(feature = "alloc")]
impl<T> AsMut<[u8]> for ScriptBuf<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] { self.as_mut_bytes() }
}

impl<T> fmt::Debug for Script<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Script(")?;
        fmt::Display::fmt(self, f)?;
        f.write_str(")")
    }
}

#[cfg(feature = "alloc")]
impl<T> fmt::Debug for ScriptBuf<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Debug::fmt(self.as_script(), f) }
}

impl<T> fmt::Display for Script<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // This has to be a macro because it needs to break the loop
        macro_rules! read_push_data_len {
            ($iter:expr, $size:path, $formatter:expr) => {
                match script::read_push_data_len($iter, $size) {
                    Ok(n) => match usize::try_from(n) {
                        Ok(n) => n,
                        Err(_) => {
                            $formatter.write_str(" <push past end>")?;
                            break;
                        }
                    },
                    Err(_) => {
                        $formatter.write_str(" <unexpected end>")?;
                        break;
                    }
                }
            };
        }

        let mut iter = self.as_bytes().iter();
        // Was at least one opcode emitted?
        let mut at_least_one = false;
        // `iter` needs to be borrowed in `read_push_data_len`, so we have to use `while let` instead
        // of `for`.
        while let Some(byte) = iter.next().copied() {
            use crate::opcodes::{OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4};

            if at_least_one {
                f.write_str(" ")?;
            } else {
                at_least_one = true;
            }
            // Write the opcode
            crate::opcodes::fmt_opcode(byte, f)?;

            let data_len = if byte <= 75 {
                usize::from(byte)
            } else {
                match byte {
                    OP_PUSHDATA1 => {
                        // side effects: may write and break from the loop
                        read_push_data_len!(&mut iter, PushDataLenLen::One, f)
                    }
                    OP_PUSHDATA2 => {
                        // side effects: may write and break from the loop
                        read_push_data_len!(&mut iter, PushDataLenLen::Two, f)
                    }
                    OP_PUSHDATA4 => {
                        // side effects: may write and break from the loop
                        read_push_data_len!(&mut iter, PushDataLenLen::Four, f)
                    }
                    _ => 0,
                }
            };

            // Write any pushdata
            if data_len > 0 {
                f.write_str(" ")?;
                if data_len <= iter.len() {
                    for ch in iter.by_ref().take(data_len) {
                        write!(f, "{:02x}", ch)?;
                    }
                } else {
                    f.write_str("<push past end>")?;
                    break;
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl<T> fmt::Display for ScriptBuf<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Display::fmt(self.as_script(), f) }
}

#[cfg(feature = "hex")]
impl<T> fmt::LowerHex for Script<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(&self.as_bytes().as_hex(), f)
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
impl<T> fmt::LowerHex for ScriptBuf<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::LowerHex::fmt(self.as_script(), f) }
}

#[cfg(feature = "hex")]
impl<T> fmt::UpperHex for Script<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::UpperHex::fmt(&self.as_bytes().as_hex(), f)
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "hex")]
impl<T> fmt::UpperHex for ScriptBuf<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::UpperHex::fmt(self.as_script(), f) }
}

#[cfg(feature = "alloc")]
impl<T> Borrow<Script<T>> for ScriptBuf<T> {
    #[inline]
    fn borrow(&self) -> &Script<T> { self }
}

#[cfg(feature = "alloc")]
impl<T> BorrowMut<Script<T>> for ScriptBuf<T> {
    #[inline]
    fn borrow_mut(&mut self) -> &mut Script<T> { self }
}

#[cfg(feature = "alloc")]
impl<T: PartialEq> PartialEq<ScriptBuf<T>> for Script<T> {
    #[inline]
    fn eq(&self, other: &ScriptBuf<T>) -> bool { self.eq(other.as_script()) }
}

#[cfg(feature = "alloc")]
impl<T: PartialEq> PartialEq<Script<T>> for ScriptBuf<T> {
    #[inline]
    fn eq(&self, other: &Script<T>) -> bool { self.as_script().eq(other) }
}

#[cfg(feature = "alloc")]
impl<T: PartialOrd> PartialOrd<Script<T>> for ScriptBuf<T> {
    #[inline]
    fn partial_cmp(&self, other: &Script<T>) -> Option<Ordering> {
        self.as_script().partial_cmp(other)
    }
}

#[cfg(feature = "alloc")]
impl<T: PartialOrd> PartialOrd<ScriptBuf<T>> for Script<T> {
    #[inline]
    fn partial_cmp(&self, other: &ScriptBuf<T>) -> Option<Ordering> {
        self.partial_cmp(other.as_script())
    }
}

#[cfg(feature = "serde")]
impl<T> serde::Serialize for Script<T> {
    /// User-facing serialization for [`Script`].
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.collect_str(&format_args!("{:x}", self))
        } else {
            serializer.serialize_bytes(self.as_bytes())
        }
    }
}

/// Can only deserialize borrowed bytes.
#[cfg(feature = "serde")]
impl<'de, T> serde::Deserialize<'de> for &'de Script<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor<T>(PhantomData<T>);
        impl<'de, T: 'de> serde::de::Visitor<'de> for Visitor<T> {
            type Value = &'de Script<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("borrowed bytes")
            }

            fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Script::from_bytes(v))
            }
        }

        if deserializer.is_human_readable() {
            use crate::serde::de::Error;

            return Err(D::Error::custom(
                "deserialization of `&Script` from human-readable formats is not possible",
            ));
        }

        deserializer.deserialize_bytes(Visitor(PhantomData))
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "serde")]
impl<T> serde::Serialize for ScriptBuf<T> {
    /// User-facing serialization for [`ScriptBuf`].
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        (**self).serialize(serializer)
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "serde")]
impl<'de, T> serde::Deserialize<'de> for ScriptBuf<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use core::fmt::Formatter;

        if deserializer.is_human_readable() {
            struct Visitor<T>(PhantomData<T>);
            impl<T> serde::de::Visitor<'_> for Visitor<T> {
                type Value = ScriptBuf<T>;

                fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
                    formatter.write_str("a script hex")
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    let v = hex::decode_to_vec(v).map_err(E::custom)?;
                    Ok(ScriptBuf::from(v))
                }
            }
            deserializer.deserialize_str(Visitor(PhantomData))
        } else {
            struct BytesVisitor<T>(PhantomData<T>);

            impl<T> serde::de::Visitor<'_> for BytesVisitor<T> {
                type Value = ScriptBuf<T>;

                fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
                    formatter.write_str("a script Vec<u8>")
                }

                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    Ok(ScriptBuf::from(v.to_vec()))
                }

                fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    Ok(ScriptBuf::from(v))
                }
            }
            deserializer.deserialize_byte_buf(BytesVisitor(PhantomData))
        }
    }
}
