// SPDX-License-Identifier: CC0-1.0

//! Error types for Bitcoin scripts.

#[cfg(feature = "alloc")]
use core::convert::Infallible;
#[cfg(feature = "alloc")]
use core::fmt;

#[cfg(feature = "alloc")]
use encoding::ByteVecDecoderError;
#[cfg(feature = "alloc")]
use internals::write_err;

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(inline)]
pub use crate::hash_types::{RedeemScriptError, RedeemScriptSizeError, WitnessScriptSizeError};
#[doc(inline)]
pub use super::push_bytes::PushBytesError;

/// An error consensus decoding a `ScriptBuf<T>`.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptBufDecoderError(pub(super) ByteVecDecoderError);

#[cfg(feature = "alloc")]
impl From<Infallible> for ScriptBufDecoderError {
    #[inline]
    fn from(never: Infallible) -> Self { match never {} }
}

#[cfg(feature = "alloc")]
impl fmt::Display for ScriptBufDecoderError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write_err!(f, "failed to decode script"; self.0)
    }
}

#[cfg(feature = "alloc")]
internals::impl_std_error! {
    impl error::Error for ScriptBufDecoderError {
        #[inline]
        fn source(&self) -> Option<&(dyn error::Error + 'static)> { Some(&self.0) }
    }
}
