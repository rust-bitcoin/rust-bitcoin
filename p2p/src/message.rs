// SPDX-License-Identifier: CC0-1.0

//! Bitcoin network messages.
//!
//! This module defines the `NetworkMessage` and `V1NetworkMessage` types that
//! are used for (de)serializing Bitcoin objects for transmission on the network.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::{fmt, mem};

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use encoding::{
    self, ArrayDecoder, ArrayEncoder, BytesEncoder, Decoder2, Encoder2, EncoderStatus,
    PrefixedSliceEncoder, VecDecoder, VecDecoderError,
};
use hashes::{sha256d, HashEngine};
use primitives::block::{self, Header, HeaderDecoder, HeaderEncoder};
use primitives::{transaction, Amount, FeeRate};

use self::error::{
    NetworkHeaderDecoderErrorInner, NetworkMessageDecoderErrorInner,
    V1NetworkMessageDecoderErrorInner,
};
use crate::address::{AddrV1Message, AddrV2Message, AddrV2MessageDecoderError};
use crate::bip434::{Feature, FeatureDecoder};
use crate::merkle_tree::MerkleBlock;
use crate::message_erlay::{SendTxRcnCl, SendTxRcnClDecoder};
use crate::{
    bip152, message_blockdata, message_bloom, message_compact_blocks, message_filter,
    message_network, Magic,
};

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(no_inline)]
pub use self::error::{
    AddrPayloadDecoderError, AddrV2PayloadDecoderError, CommandStringDecoderError,
    CommandStringError, FeeFilterDecoderError, HeadersMessageDecoderError,
    InventoryPayloadDecoderError, NetworkHeaderDecoderError,
    NetworkMessageDecoderError, PingDecoderError, PongDecoderError,
    V1MessageHeaderDecoderError, V1NetworkMessageDecoderError, V2NetworkMessageDecoderError
};

/// The maximum number of [`super::message_blockdata::Inventory`] items in an `inv` message.
///
/// This limit is not currently enforced by this implementation.
pub const MAX_INV_SIZE: usize = 50_000;

/// Maximum size, in bytes, of an encoded message
/// This by necessity should be larger than `MAX_VEC_SIZE`
pub const MAX_MSG_SIZE: usize = 5_000_000;

/// Contains the message command.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct CommandString([u8; 12]);

impl CommandString {
    /// The maximum length a [`CommandString`] can be once padding characters are trimmed.
    pub const MAX_LEN: usize = 12;

    // An interior null byte is a null the precedes a non-null char.
    fn contains_interior_null(buf: [u8; 12]) -> bool {
        buf.iter().skip_while(|&c| *c != 0).any(|c| *c != 0)
    }

    /// Create [`CommandString`].
    ///
    /// # Parameters
    ///
    /// * `s` - that which implents the trait bounds `AsRef`<str> + Into<String>
    ///
    /// # Errors
    ///
    /// - If `s` is more than 12 characters in length.
    /// - If `s` has non-ascii characters.
    /// - If `s` contains a null byte which preceeds a non null byte.
    fn try_from_stringly<S: AsRef<str> + Into<String>>(s: S) -> Result<Self, CommandStringError> {
        if !s.as_ref().is_ascii() || s.as_ref().len() > Self::MAX_LEN {
            Err(CommandStringError(s.into()))
        } else {
            let mut buf = [0; Self::MAX_LEN];
            buf[..s.as_ref().len()].copy_from_slice(s.as_ref().as_bytes());

            if Self::contains_interior_null(buf) {
                Err(CommandStringError(s.into()))
            } else {
                Ok(Self(buf))
            }
        }
    }
}

impl TryFrom<String> for CommandString {
    type Error = CommandStringError;

    fn try_from(s: String) -> Result<Self, Self::Error> { Self::try_from_stringly(s) }
}

impl TryFrom<Box<str>> for CommandString {
    type Error = CommandStringError;

    fn try_from(s: Box<str>) -> Result<Self, Self::Error> { Self::try_from_stringly(s) }
}

impl<'a> TryFrom<&'a str> for CommandString {
    type Error = CommandStringError;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> { Self::try_from_stringly(s) }
}

impl core::str::FromStr for CommandString {
    type Err = CommandStringError;

    fn from_str(s: &str) -> Result<Self, Self::Err> { Self::try_from_stringly(s) }
}

impl AsRef<str> for CommandString {
    fn as_ref(&self) -> &str {
        // CommandStringDecode upholds the invarient that only valid
        // ASCII characters will be decoded.
        unsafe { std::str::from_utf8_unchecked(&self.0).trim_end_matches('\0') }
    }
}

impl fmt::Display for CommandString {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str(self.as_ref()) }
}

impl encoding::Decode for CommandString {
    type Decoder = CommandStringDecoder;
}

/// Encoder for the [`CommandString`] type
// We can't use the [`encoder_newtype!`] macro due to the lifetime conflicting
// when constructing the encoder in `V1NetworkMessage`.
#[derive(Debug, Clone)]
pub struct CommandStringEncoder(encoding::ArrayEncoder<12>);

impl CommandStringEncoder {
    /// Constructs a new instance of the newtype encoder.
    pub(crate) const fn new(encoder: ArrayEncoder<12>) -> Self { Self(encoder) }
}

impl encoding::Encoder for CommandStringEncoder {
    #[inline]
    fn current_chunk(&self) -> &[u8] { self.0.current_chunk() }

    #[inline]
    fn advance(&mut self) -> EncoderStatus { self.0.advance() }
}

impl encoding::ExactSizeEncoder for CommandStringEncoder {
    #[inline]
    fn len(&self) -> usize { self.0.len() }
}

crate::decoder_newtype! {
    /// Decoder for [`CommandString`].
    #[derive(Debug, Default, Clone)]
    pub struct CommandStringDecoder(encoding::ArrayDecoder<12>);

    fn map_push_bytes_err(err: encoding::UnexpectedEofError) -> CommandStringDecoderError {
        CommandStringDecoderError::UnexpectedEof(err)
    }

    fn end(result: Result<[u8; 12], encoding::UnexpectedEofError>) -> Result<CommandString, CommandStringDecoderError>  {
        let bytes = result.map_err(CommandStringDecoderError::UnexpectedEof)?;

        let contains_interior_null = CommandString::contains_interior_null(bytes);
        if !bytes.is_ascii() || contains_interior_null {
            return Err(CommandStringDecoderError::NotAscii);
        }
        Ok(CommandString(bytes))
    }
}

impl encoding::Encode for CommandString {
    type Encoder<'e>
        = CommandStringEncoder
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> {
        CommandStringEncoder::new(ArrayEncoder::without_length_prefix(self.0))
    }
}

impl CommandStringDecoder {
    /// Constructs a new [`CommandString`] decoder.
    pub fn new() -> Self { Self(encoding::ArrayDecoder::new()) }
}

/// A v1 message header used to describe the incoming payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V1MessageHeader {
    /// The network magic, a unique 4 byte sequence.
    pub magic: Magic,
    /// The "command" used to describe the payload.
    pub command: CommandString,
    /// The length of the payload.
    pub length: u32,
    /// A checksum to the aforementioned data.
    pub checksum: [u8; 4],
}

impl V1MessageHeader {
    /// Constructs a new [`V1MessageHeader`] with computed 4 byte checksum.
    ///
    /// # Parameters
    ///
    /// * `magic` - the network magic bytes.
    /// * `message` - the message described by header.
    /// * `command` - the character string which defines the transmitted command.
    ///
    /// # Panics
    ///
    /// Panics if the payload length exceeds `u32::MAX`.
    pub fn new<T: encoding::Encode>(magic: Magic, message: &T, command: CommandString) -> Self {
        let (bytes_hashed, checksum) = sha2_checksum(message);
        let payload_len = u32::try_from(bytes_hashed).expect("network message use u32 as length");

        Self { magic, command, length: payload_len, checksum }
    }
}

impl encoding::Encode for V1MessageHeader {
    type Encoder<'e>
        = V1MessageHeaderEncoder<'e>
    where
        Self: 'e;

    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> {
        let enc = encoding::Encoder4::new(
            self.magic.encoder(),
            self.command.encoder(),
            encoding::ArrayEncoder::without_length_prefix(self.length.to_le_bytes()),
            encoding::ArrayEncoder::without_length_prefix(self.checksum),
        );

        V1MessageHeaderEncoder::new(enc)
    }
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`V1MessageHeader`] type.
    #[derive(Debug, Clone)]
    pub struct V1MessageHeaderEncoder<'e>(
        encoding::Encoder4<
            crate::MagicEncoder<'e>,
            CommandStringEncoder,
            encoding::ArrayEncoder<4>,
            encoding::ArrayEncoder<4>
    >);
}

type V1MessageHeaderInnerDecoder = encoding::Decoder4<
    encoding::ArrayDecoder<4>,
    CommandStringDecoder,
    encoding::ArrayDecoder<4>,
    encoding::ArrayDecoder<4>,
>;

crate::decoder_newtype! {
    /// The Decoder for `V1MessageHeader`
    #[derive(Debug, Default, Clone)]
    pub struct V1MessageHeaderDecoder(V1MessageHeaderInnerDecoder);

    fn end(
        result: Result<
            <V1MessageHeaderInnerDecoder as encoding::Decoder>::Output,
            <V1MessageHeaderInnerDecoder as encoding::Decoder>::Error,
        >
    ) -> Result<V1MessageHeader, V1MessageHeaderDecoderError> {
        let (magic, command, length, checksum) =
            result.map_err(V1MessageHeaderDecoderError)?;
        Ok(V1MessageHeader {
            magic: Magic(magic),
            command,
            length: u32::from_le_bytes(length),
            checksum,
        })
    }
}

impl encoding::Decode for V1MessageHeader {
    type Decoder = V1MessageHeaderDecoder;
}

/// A Network message using the v2 p2p protocol defined in BIP-0324.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V2NetworkMessage {
    payload: NetworkMessage,
}

/// A list of inventory items.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InventoryPayload(pub Vec<message_blockdata::Inventory>);

encoding::encoder_newtype! {
    /// The encoder for an [`InventoryPayload`].
    #[derive(Debug, Clone)]
    pub struct InventoryPayloadEncoder<'e>(PrefixedSliceEncoder<'e, message_blockdata::Inventory>);
}

impl encoding::Encode for InventoryPayload {
    type Encoder<'e>
        = InventoryPayloadEncoder<'e>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> {
        InventoryPayloadEncoder::new(PrefixedSliceEncoder::new(&self.0))
    }
}

type InventoryInnerDecoder = VecDecoder<message_blockdata::Inventory>;

crate::decoder_newtype! {
    /// Decoder type for [`InventoryPayload`].
    #[derive(Debug, Default, Clone)]
    pub struct InventoryPayloadDecoder(InventoryInnerDecoder);

    fn end(
        result: Result<Vec<message_blockdata::Inventory>, <InventoryInnerDecoder as encoding::Decoder>::Error>
    ) -> Result<InventoryPayload, InventoryPayloadDecoderError> {
        Ok(InventoryPayload(result.map_err(InventoryPayloadDecoderError)?))
    }
}

impl encoding::Decode for InventoryPayload {
    type Decoder = InventoryPayloadDecoder;
}

/// A list of legacy p2p address messages.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AddrPayload(pub Vec<AddrV1Message>);

encoding::encoder_newtype! {
    /// The encoder for an [`AddrPayload`].
    #[derive(Debug, Clone)]
    pub struct AddrPayloadEncoder<'e>(PrefixedSliceEncoder<'e, AddrV1Message>);
}

impl encoding::Encode for AddrPayload {
    type Encoder<'e> = AddrPayloadEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        AddrPayloadEncoder::new(PrefixedSliceEncoder::new(&self.0))
    }
}

type AddrPayloadInnerDecoder = VecDecoder<AddrV1Message>;

crate::decoder_newtype! {
    /// Decoder type for [`AddrPayload`].
    #[derive(Debug, Default, Clone)]
    pub struct AddrPayloadDecoder(AddrPayloadInnerDecoder);

    fn end(
        result: Result<Vec<AddrV1Message>, <AddrPayloadInnerDecoder as encoding::Decoder>::Error>
    ) -> Result<AddrPayload, AddrPayloadDecoderError> {
        Ok(AddrPayload(result.map_err(AddrPayloadDecoderError)?))
    }
}

impl encoding::Decode for AddrPayload {
    type Decoder = AddrPayloadDecoder;
}

/// A list of v2 address messages.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AddrV2Payload(pub Vec<AddrV2Message>);

encoding::encoder_newtype! {
    /// The encoder for an [`AddrV2Payload`].
    #[derive(Debug, Clone)]
    pub struct AddrV2PayloadEncoder<'e>(PrefixedSliceEncoder<'e, AddrV2Message>);
}

impl encoding::Encode for AddrV2Payload {
    type Encoder<'e>
        = AddrV2PayloadEncoder<'e>
    where
        Self: 'e;

    fn encoder(&self) -> Self::Encoder<'_> {
        AddrV2PayloadEncoder::new(PrefixedSliceEncoder::new(&self.0))
    }
}

type AddrV2PayloadInnerDecoder = VecDecoder<AddrV2Message>;

crate::decoder_newtype! {
    /// Decoder type for [`AddrV2Payload`].
    #[derive(Debug, Default, Clone)]
    pub struct AddrV2PayloadDecoder(AddrV2PayloadInnerDecoder);

    fn end(
        result: Result<Vec<AddrV2Message>, VecDecoderError<AddrV2MessageDecoderError>>
    ) -> Result<AddrV2Payload, AddrV2PayloadDecoderError> {
        Ok(AddrV2Payload(result.map_err(AddrV2PayloadDecoderError)?))
    }
}

impl encoding::Decode for AddrV2Payload {
    type Decoder = AddrV2PayloadDecoder;
}

/// The `feefilter` message, wrapper around [`FeeRate`] for P2P wire format encoding.
///
/// This message is used to inform peers about the minimum fee rate for transactions
/// that should be relayed which is defined in [BIP-0133].
///
/// [BIP-0133]: <https://github.com/bitcoin/bips/blob/master/bip-0133.mediawiki>
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FeeFilter(FeeRate);

impl FeeFilter {
    /// Constructs a new `FeeFilter` from a [`FeeRate`].
    pub const fn new(fee_rate: FeeRate) -> Self { Self(fee_rate) }

    /// Returns the inner [`FeeRate`].
    pub const fn fee_rate(self) -> FeeRate { self.0 }
}

impl From<FeeRate> for FeeFilter {
    fn from(fee_rate: FeeRate) -> Self { Self(fee_rate) }
}

impl From<FeeFilter> for FeeRate {
    fn from(filter: FeeFilter) -> Self { filter.0 }
}

encoding::encoder_newtype_exact! {
    /// Encoder for [`FeeFilter`] type.
    #[derive(Debug, Clone)]
    pub struct FeeFilterEncoder<'e>(encoding::ArrayEncoder<8>);
}

impl encoding::Encode for FeeFilter {
    type Encoder<'e> = FeeFilterEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        // Encode as sat/kvB in little-endian (BIP 133 wire format).
        let kvb = self.0.to_sat_per_kvb_ceil();
        FeeFilterEncoder::new(encoding::ArrayEncoder::without_length_prefix(kvb.to_le_bytes()))
    }
}

crate::decoder_newtype! {
    /// Decoder for [`FeeFilter`] type.
    #[derive(Debug, Clone)]
    pub struct FeeFilterDecoder(encoding::ArrayDecoder<8>);

    /// Constructs a new [`FeeFilter`] decoder.
    pub fn new() -> Self { Self(encoding::ArrayDecoder::new()) }

    fn map_push_bytes_err(err: encoding::UnexpectedEofError) -> FeeFilterDecoderError {
        FeeFilterDecoderError::UnexpectedEof(err)
    }

    fn end(
        result: Result<[u8; 8], encoding::UnexpectedEofError>
    ) -> Result<FeeFilter, FeeFilterDecoderError> {
        let array = result.map_err(FeeFilterDecoderError::UnexpectedEof)?;
        let kvb = u64::from_le_bytes(array);

        // BIP-0133 specifies feefilter as int64_t (signed), but negative values and values
        // exceeding Amount::MAX are invalid for fee rates.
        // https://github.com/bitcoin/bitcoin/blob/8396b7f2a3be4be7bb2ffc152f87b4cab95dd84e/src/net_processing.cpp#L4984
        if kvb > Amount::MAX.to_sat() {
            Err(FeeFilterDecoderError::InvalidFeeRate(kvb))
        } else {
            // We can't directly construct using kvb with any public constructors on FeeRate
            // because the rate can be up to Amount::MAX which overflows all of them.
            // Instead, we construct a 1 sat/kvb and multiply by our kvb.
            let fee_rate = FeeRate::from_sat_per_kvb(kvb)
                .expect("Amount::MAX * 1000 < u64::MAX");

            Ok(FeeFilter(fee_rate))
        }
    }
}

impl encoding::Decode for FeeFilter {
    type Decoder = FeeFilterDecoder;
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for FeeFilter {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        const MAX_SAT_PER_KVB: u64 = 18_446_744_073_709_551;

        let choice = u.int_in_range(0..=3)?;
        match choice {
            0 => Ok(Self(FeeRate::MIN)),
            1 => Ok(Self(FeeRate::from_sat_per_vb_u32(1))),
            2 => Ok(Self(FeeRate::from_sat_per_vb_u32(3))),
            _ => Ok(Self(FeeRate::from_sat_per_kvb(u.int_in_range(0..=MAX_SAT_PER_KVB)?).unwrap())),
        }
    }
}

/// Serializer for Ping
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ping(u64);

impl Ping {
    /// Constructs a new [`Ping`] message from nonce.
    pub fn new(nonce: u64) -> Self { Self(nonce) }
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`Ping`] type.
    #[derive(Debug, Clone)]
    pub struct PingEncoder<'e>(encoding::ArrayEncoder<8>);
}

impl encoding::Encode for Ping {
    type Encoder<'e>
        = PingEncoder<'e>
    where
        Self: 'e;
    fn encoder(&self) -> Self::Encoder<'_> {
        let nonce = encoding::ArrayEncoder::without_length_prefix(self.0.to_le_bytes());
        PingEncoder::new(nonce)
    }
}

crate::decoder_newtype! {
    /// The Decoder for [`Ping`]
    #[derive(Debug, Default, Clone)]
    pub struct PingDecoder(encoding::ArrayDecoder<8>);

    fn end(result: Result<[u8; 8], encoding::UnexpectedEofError>) -> Result<Ping, PingDecoderError> {
        let nonce = result.map_err(PingDecoderError)?;
        Ok(Ping(u64::from_le_bytes(nonce)))
    }
}

impl encoding::Decode for Ping {
    type Decoder = PingDecoder;
}

/// Serializer for Pong
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Pong(u64);

impl Pong {
    /// Construct a response [`Pong`] given a received [`Ping`].
    pub fn from_ping(ping: &Ping) -> Self {
        let nonce = ping.0;
        Self(nonce)
    }
}

encoding::encoder_newtype_exact! {
    /// The encoder for the [`Pong`] type.
    #[derive(Debug, Clone)]
    pub struct PongEncoder<'e>(encoding::ArrayEncoder<8>);
}

impl encoding::Encode for Pong {
    type Encoder<'e>
        = PongEncoder<'e>
    where
        Self: 'e;
    fn encoder(&self) -> Self::Encoder<'_> {
        let nonce = encoding::ArrayEncoder::without_length_prefix(self.0.to_le_bytes());
        PongEncoder::new(nonce)
    }
}

crate::decoder_newtype! {
    /// The Decoder for [`Pong`]
    #[derive(Debug, Default, Clone)]
    pub struct PongDecoder(encoding::ArrayDecoder<8>);

    fn end(result: Result<[u8; 8], encoding::UnexpectedEofError>) -> Result<Pong, PongDecoderError> {
        let nonce = result.map_err(PongDecoderError)?;
        Ok(Pong(u64::from_le_bytes(nonce)))
    }
}

impl encoding::Decode for Pong {
    type Decoder = PongDecoder;
}

/// A Network message payload. Proper documentation is available at
/// [Bitcoin Wiki: Protocol Specification](https://en.bitcoin.it/wiki/Protocol_specification)
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NetworkMessage {
    /// `version`
    Version(message_network::VersionMessage),
    /// `verack`
    Verack,
    /// `addr`
    Addr(AddrPayload),
    /// `inv`
    Inv(InventoryPayload),
    /// `getdata`
    GetData(InventoryPayload),
    /// `notfound`
    NotFound(InventoryPayload),
    /// `getblocks`
    GetBlocks(message_blockdata::GetBlocksMessage),
    /// `getheaders`
    GetHeaders(message_blockdata::GetHeadersMessage),
    /// `mempool`
    MemPool,
    /// tx
    Tx(transaction::Transaction),
    /// `block`
    Block(block::Block),
    /// `headers`
    Headers(HeadersMessage),
    /// `sendheaders`
    SendHeaders,
    /// `getaddr`
    GetAddr,
    /// `ping`
    Ping(Ping),
    /// `pong`
    Pong(Pong),
    /// `merkleblock`
    MerkleBlock(MerkleBlock),
    /// BIP-0037 `filterload`
    FilterLoad(message_bloom::FilterLoad),
    /// BIP-0037 `filteradd`
    FilterAdd(message_bloom::FilterAdd),
    /// BIP-0037 `filterclear`
    FilterClear,
    /// BIP-0157 getcfilters
    GetCFilters(message_filter::GetCFilters),
    /// BIP-0157 cfilter
    CFilter(message_filter::CFilter),
    /// BIP-0157 getcfheaders
    GetCFHeaders(message_filter::GetCFHeaders),
    /// BIP-0157 cfheaders
    CFHeaders(message_filter::CFHeaders),
    /// BIP-0157 getcfcheckpt
    GetCFCheckpt(message_filter::GetCFCheckpt),
    /// BIP-0157 cfcheckpt
    CFCheckpt(message_filter::CFCheckpt),
    /// BIP-0152 sendcmpct
    SendCmpct(message_compact_blocks::SendCmpct),
    /// BIP-0152 cmpctblock
    CmpctBlock(bip152::HeaderAndShortIds),
    /// BIP-0152 getblocktxn
    GetBlockTxn(bip152::BlockTransactionsRequest),
    /// BIP-0152 blocktxn
    BlockTxn(bip152::BlockTransactions),
    /// `alert`
    Alert(message_network::Alert),
    /// `reject`
    Reject(message_network::Reject),
    /// `feefilter`
    FeeFilter(FeeFilter),
    /// `wtxidrelay`
    WtxidRelay,
    /// `addrv2`
    AddrV2(AddrV2Payload),
    /// `sendaddrv2`
    SendAddrV2,
    /// `sendtxrcncl`
    SendTxRcnCl(SendTxRcnCl),
    /// `feature`
    Feature(Feature),
    /// Any other message.
    Unknown {
        /// The command of this message.
        command: CommandString,
        /// The payload of this message.
        payload: Vec<u8>,
    },
}

impl NetworkMessage {
    /// Returns the message command as a static string reference.
    ///
    /// This returns `"unknown"` for [`NetworkMessage::Unknown`],
    /// regardless of the actual command in the unknown message.
    /// Use the [`Self::command`] method to get the command for unknown messages.
    pub fn cmd(&self) -> &'static str {
        match *self {
            Self::Version(_) => "version",
            Self::Verack => "verack",
            Self::Addr(_) => "addr",
            Self::Inv(_) => "inv",
            Self::GetData(_) => "getdata",
            Self::NotFound(_) => "notfound",
            Self::GetBlocks(_) => "getblocks",
            Self::GetHeaders(_) => "getheaders",
            Self::MemPool => "mempool",
            Self::Tx(_) => "tx",
            Self::Block(_) => "block",
            Self::Headers(_) => "headers",
            Self::SendHeaders => "sendheaders",
            Self::GetAddr => "getaddr",
            Self::Ping(_) => "ping",
            Self::Pong(_) => "pong",
            Self::MerkleBlock(_) => "merkleblock",
            Self::FilterLoad(_) => "filterload",
            Self::FilterAdd(_) => "filteradd",
            Self::FilterClear => "filterclear",
            Self::GetCFilters(_) => "getcfilters",
            Self::CFilter(_) => "cfilter",
            Self::GetCFHeaders(_) => "getcfheaders",
            Self::CFHeaders(_) => "cfheaders",
            Self::GetCFCheckpt(_) => "getcfcheckpt",
            Self::CFCheckpt(_) => "cfcheckpt",
            Self::SendCmpct(_) => "sendcmpct",
            Self::CmpctBlock(_) => "cmpctblock",
            Self::GetBlockTxn(_) => "getblocktxn",
            Self::BlockTxn(_) => "blocktxn",
            Self::Alert(_) => "alert",
            Self::Reject(_) => "reject",
            Self::FeeFilter(_) => "feefilter",
            Self::WtxidRelay => "wtxidrelay",
            Self::AddrV2(_) => "addrv2",
            Self::SendAddrV2 => "sendaddrv2",
            Self::SendTxRcnCl(_) => "sendtxrcncl",
            Self::Feature(_) => "feature",
            Self::Unknown { .. } => "unknown",
        }
    }

    /// Returns the `CommandString` for the message command.
    ///
    /// # Panics
    ///
    /// Panics if the command string is invalid (should never happen for valid message types).
    pub fn command(&self) -> CommandString {
        match *self {
            Self::Unknown { command: ref c, .. } => *c,
            _ => CommandString::try_from(self.cmd()).expect("cmd returns valid commands"),
        }
    }
}

/// A Network message using the v1 p2p protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V1NetworkMessage {
    header: V1MessageHeader,
    payload: NetworkMessage,
}

impl V1NetworkMessage {
    /// Constructs a new [`V1NetworkMessage`]
    ///
    /// # Panics
    ///
    /// Panics if the payload length exceeds `u32::MAX`.
    pub fn new(magic: Magic, payload: NetworkMessage) -> Self {
        let cmd = payload.command();
        let header = V1MessageHeader::new(magic, &payload, cmd);
        Self { header, payload }
    }

    /// Consumes the [`V1NetworkMessage`] instance and returns the inner payload.
    pub fn into_payload(self) -> NetworkMessage { self.payload }

    /// The actual message data
    pub fn payload(&self) -> &NetworkMessage { &self.payload }

    /// Magic bytes to identify the network these messages are meant for
    pub fn magic(&self) -> &Magic { &self.header.magic }

    /// Returns the message command as a static string reference.
    ///
    /// This returns `"unknown"` for [`NetworkMessage::Unknown`],
    /// regardless of the actual command in the unknown message.
    /// Use the [`Self::command`] method to get the command for unknown messages.
    pub fn cmd(&self) -> &'static str { self.payload.cmd() }

    /// Returns the `CommandString` for the message command.
    pub fn command(&self) -> CommandString { self.payload.command() }
}

impl V2NetworkMessage {
    /// Constructs a new [`V2NetworkMessage`].
    pub fn new(payload: NetworkMessage) -> Self { Self { payload } }

    /// Consumes the [`V2NetworkMessage`] instance and returns the inner payload.
    pub fn into_payload(self) -> NetworkMessage { self.payload }

    /// The actual message data
    pub fn payload(&self) -> &NetworkMessage { &self.payload }

    /// Returns the message command as a static string reference.
    ///
    /// This returns `"unknown"` for [`NetworkMessage::Unknown`],
    /// regardless of the actual command in the unknown message.
    /// Use the [`Self::command`] method to get the command for unknown messages.
    pub fn cmd(&self) -> &'static str { self.payload.cmd() }

    /// Returns the `CommandString` for the message command.
    pub fn command(&self) -> CommandString { self.payload.command() }
}

impl encoding::Encode for NetworkMessage {
    type Encoder<'e> = NetworkMessageEncoder<'e>;

    #[inline]
    fn encoder(&self) -> Self::Encoder<'_> { NetworkMessageEncoder::new(self) }
}

/// Encoder for [`NetworkMessage`]
#[derive(Debug, Clone)]
pub enum NetworkMessageEncoder<'e> {
    /// Encodes [`NetworkMessage::Version`]
    Version(<message_network::VersionMessage as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Addr`]
    Addr(<AddrPayload as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Inv`]
    Inv(<InventoryPayload as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::GetData`]
    GetData(<InventoryPayload as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::NotFound`]
    NotFound(<InventoryPayload as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::GetBlocks`]
    GetBlocks(<message_blockdata::GetBlocksMessage as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::GetHeaders`]
    GetHeaders(<message_blockdata::GetHeadersMessage as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Tx`]
    Tx(<transaction::Transaction as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Block`]
    Block(<block::Block as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Headers`]
    Headers(<HeadersMessage as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Ping`]
    Ping(<Ping as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Pong`]
    Pong(<Pong as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::MerkleBlock`]
    MerkleBlock(<MerkleBlock as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::FilterLoad`]
    FilterLoad(<message_bloom::FilterLoad as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::FilterAdd`]
    FilterAdd(<message_bloom::FilterAdd as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::GetCFilters`]
    GetCFilters(<message_filter::GetCFilters as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::CFilter`]
    CFilter(<message_filter::CFilter as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::GetCFHeaders`]
    GetCFHeaders(<message_filter::GetCFHeaders as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::CFHeaders`]
    CFHeaders(<message_filter::CFHeaders as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::GetCFCheckpt`]
    GetCFCheckpt(<message_filter::GetCFCheckpt as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::CFCheckpt`]
    CFCheckpt(<message_filter::CFCheckpt as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::SendCmpct`]
    SendCmpct(<message_compact_blocks::SendCmpct as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::CmpctBlock`]
    CmpctBlock(<bip152::HeaderAndShortIds as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::GetBlockTxn`]
    GetBlockTxn(<bip152::BlockTransactionsRequest as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::BlockTxn`]
    BlockTxn(<bip152::BlockTransactions as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Alert`]
    Alert(<message_network::Alert as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Reject`]
    Reject(<message_network::Reject as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::FeeFilter`]
    FeeFilter(<FeeFilter as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::AddrV2`]
    AddrV2(<AddrV2Payload as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::SendTxRcnCl`].
    SendTxRcnCl(<SendTxRcnCl as encoding::Encode>::Encoder<'e>),
    /// Encodes [`NetworkMessage::Feature`].
    Feature(<Feature as encoding::Encode>::Encoder<'e>),
    /// Encodes zero-payload messages: verack, mempool, sendheaders, getaddr, wtxidrelay,
    /// filterclear, sendaddrv2.
    Empty,
    /// Encodes [`NetworkMessage::Unknown`]; borrows the raw payload bytes directly.
    Unknown(BytesEncoder<'e>),
}

impl<'e> NetworkMessageEncoder<'e> {
    fn new(msg: &'e NetworkMessage) -> Self {
        use encoding::Encode as _;
        match msg {
            NetworkMessage::Version(dat) => Self::Version(dat.encoder()),
            NetworkMessage::Addr(dat) => Self::Addr(dat.encoder()),
            NetworkMessage::Inv(dat) => Self::Inv(dat.encoder()),
            NetworkMessage::GetData(dat) => Self::GetData(dat.encoder()),
            NetworkMessage::NotFound(dat) => Self::NotFound(dat.encoder()),
            NetworkMessage::GetBlocks(dat) => Self::GetBlocks(dat.encoder()),
            NetworkMessage::GetHeaders(dat) => Self::GetHeaders(dat.encoder()),
            NetworkMessage::Tx(dat) => Self::Tx(dat.encoder()),
            NetworkMessage::Block(dat) => Self::Block(dat.encoder()),
            NetworkMessage::Headers(dat) => Self::Headers(dat.encoder()),
            NetworkMessage::Ping(dat) => Self::Ping(dat.encoder()),
            NetworkMessage::Pong(dat) => Self::Pong(dat.encoder()),
            NetworkMessage::MerkleBlock(dat) => Self::MerkleBlock(dat.encoder()),
            NetworkMessage::FilterLoad(dat) => Self::FilterLoad(dat.encoder()),
            NetworkMessage::FilterAdd(dat) => Self::FilterAdd(dat.encoder()),
            NetworkMessage::GetCFilters(dat) => Self::GetCFilters(dat.encoder()),
            NetworkMessage::CFilter(dat) => Self::CFilter(dat.encoder()),
            NetworkMessage::GetCFHeaders(dat) => Self::GetCFHeaders(dat.encoder()),
            NetworkMessage::CFHeaders(dat) => Self::CFHeaders(dat.encoder()),
            NetworkMessage::GetCFCheckpt(dat) => Self::GetCFCheckpt(dat.encoder()),
            NetworkMessage::CFCheckpt(dat) => Self::CFCheckpt(dat.encoder()),
            NetworkMessage::SendCmpct(dat) => Self::SendCmpct(dat.encoder()),
            NetworkMessage::CmpctBlock(dat) => Self::CmpctBlock(dat.encoder()),
            NetworkMessage::GetBlockTxn(dat) => Self::GetBlockTxn(dat.encoder()),
            NetworkMessage::BlockTxn(dat) => Self::BlockTxn(dat.encoder()),
            NetworkMessage::Alert(dat) => Self::Alert(dat.encoder()),
            NetworkMessage::Reject(dat) => Self::Reject(dat.encoder()),
            NetworkMessage::FeeFilter(dat) => Self::FeeFilter(dat.encoder()),
            NetworkMessage::AddrV2(dat) => Self::AddrV2(dat.encoder()),
            NetworkMessage::SendTxRcnCl(dat) => Self::SendTxRcnCl(dat.encoder()),
            NetworkMessage::Feature(dat) => Self::Feature(dat.encoder()),
            NetworkMessage::Verack
            | NetworkMessage::SendHeaders
            | NetworkMessage::MemPool
            | NetworkMessage::GetAddr
            | NetworkMessage::WtxidRelay
            | NetworkMessage::FilterClear
            | NetworkMessage::SendAddrV2 => Self::Empty,
            // Don't use encode_to_vec so as not to add a length prefix.
            NetworkMessage::Unknown { payload, .. } =>
                Self::Unknown(BytesEncoder::without_length_prefix(payload)),
        }
    }
}

impl encoding::Encoder for NetworkMessageEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match self {
            Self::Version(e) => e.current_chunk(),
            Self::Addr(e) => e.current_chunk(),
            Self::Inv(e) | Self::GetData(e) | Self::NotFound(e) => e.current_chunk(),
            Self::GetBlocks(e) => e.current_chunk(),
            Self::GetHeaders(e) => e.current_chunk(),
            Self::Tx(e) => e.current_chunk(),
            Self::Block(e) => e.current_chunk(),
            Self::Headers(e) => e.current_chunk(),
            Self::Ping(e) => e.current_chunk(),
            Self::Pong(e) => e.current_chunk(),
            Self::MerkleBlock(e) => e.current_chunk(),
            Self::FilterLoad(e) => e.current_chunk(),
            Self::FilterAdd(e) => e.current_chunk(),
            Self::GetCFilters(e) => e.current_chunk(),
            Self::CFilter(e) => e.current_chunk(),
            Self::GetCFHeaders(e) => e.current_chunk(),
            Self::CFHeaders(e) => e.current_chunk(),
            Self::GetCFCheckpt(e) => e.current_chunk(),
            Self::CFCheckpt(e) => e.current_chunk(),
            Self::SendCmpct(e) => e.current_chunk(),
            Self::CmpctBlock(e) => e.current_chunk(),
            Self::GetBlockTxn(e) => e.current_chunk(),
            Self::BlockTxn(e) => e.current_chunk(),
            Self::Alert(e) => e.current_chunk(),
            Self::Reject(e) => e.current_chunk(),
            Self::FeeFilter(e) => e.current_chunk(),
            Self::AddrV2(e) => e.current_chunk(),
            Self::SendTxRcnCl(e) => e.current_chunk(),
            Self::Feature(e) => e.current_chunk(),
            Self::Empty => &[],
            Self::Unknown(e) => e.current_chunk(),
        }
    }

    fn advance(&mut self) -> EncoderStatus {
        match self {
            Self::Version(e) => e.advance(),
            Self::Addr(e) => e.advance(),
            Self::Inv(e) | Self::GetData(e) | Self::NotFound(e) => e.advance(),
            Self::GetBlocks(e) => e.advance(),
            Self::GetHeaders(e) => e.advance(),
            Self::Tx(e) => e.advance(),
            Self::Block(e) => e.advance(),
            Self::Headers(e) => e.advance(),
            Self::Ping(e) => e.advance(),
            Self::Pong(e) => e.advance(),
            Self::MerkleBlock(e) => e.advance(),
            Self::FilterLoad(e) => e.advance(),
            Self::FilterAdd(e) => e.advance(),
            Self::GetCFilters(e) => e.advance(),
            Self::CFilter(e) => e.advance(),
            Self::GetCFHeaders(e) => e.advance(),
            Self::CFHeaders(e) => e.advance(),
            Self::GetCFCheckpt(e) => e.advance(),
            Self::CFCheckpt(e) => e.advance(),
            Self::SendCmpct(e) => e.advance(),
            Self::CmpctBlock(e) => e.advance(),
            Self::GetBlockTxn(e) => e.advance(),
            Self::BlockTxn(e) => e.advance(),
            Self::Alert(e) => e.advance(),
            Self::Reject(e) => e.advance(),
            Self::FeeFilter(e) => e.advance(),
            Self::AddrV2(e) => e.advance(),
            Self::SendTxRcnCl(e) => e.advance(),
            Self::Feature(e) => e.advance(),
            Self::Empty => EncoderStatus::Finished,
            Self::Unknown(e) => e.advance(),
        }
    }
}

encoding::encoder_newtype! {
    /// Encoder for [`V1NetworkMessage`].
    #[derive(Debug, Clone)]
    pub struct V1NetworkMessageEncoder<'e>(
        encoding::Encoder2<
            V1MessageHeaderEncoder<'e>,
            NetworkMessageEncoder<'e>,
        >
    );
}

impl encoding::Encode for V1NetworkMessage {
    type Encoder<'e> = V1NetworkMessageEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        V1NetworkMessageEncoder::new(encoding::Encoder2::new(
            self.header.encoder(),
            NetworkMessageEncoder::new(&self.payload),
        ))
    }
}

/// Payload decoder for [`NetworkMessage`].
///
/// Dispatches to a typed decoder based on the message command. For [`Unknown`]
/// messages, buffers the pushed bytes up to [`MAX_MSG_SIZE`]. The caller must
/// enforce framing externally.
///
/// - *V1*: Can clamp input based on the header's `payload_len`.
/// - *V2*: Relies on the BIP-324 transport packet length.
///
/// [`Unknown`]: NetworkMessageDecoder::Unknown
#[derive(Debug, Clone)]
enum NetworkMessageDecoder {
    Version(message_network::VersionMessageDecoder),
    Addr(AddrPayloadDecoder),
    Inv(InventoryPayloadDecoder),
    GetData(InventoryPayloadDecoder),
    NotFound(InventoryPayloadDecoder),
    GetBlocks(message_blockdata::GetBlocksMessageDecoder),
    GetHeaders(message_blockdata::GetHeadersMessageDecoder),
    Tx(<transaction::Transaction as encoding::Decode>::Decoder),
    Block(<block::Block as encoding::Decode>::Decoder),
    Headers(HeadersMessageDecoder),
    Ping(PingDecoder),
    Pong(PongDecoder),
    MerkleBlock(<MerkleBlock as encoding::Decode>::Decoder),
    FilterLoad(message_bloom::FilterLoadDecoder),
    FilterAdd(message_bloom::FilterAddDecoder),
    GetCFilters(message_filter::GetCFiltersDecoder),
    CFilter(message_filter::CFilterDecoder),
    GetCFHeaders(message_filter::GetCFHeadersDecoder),
    CFHeaders(message_filter::CFHeadersDecoder),
    GetCFCheckpt(message_filter::GetCFCheckptDecoder),
    CFCheckpt(message_filter::CFCheckptDecoder),
    SendCmpct(message_compact_blocks::SendCmpctDecoder),
    CmpctBlock(<bip152::HeaderAndShortIds as encoding::Decode>::Decoder),
    GetBlockTxn(<bip152::BlockTransactionsRequest as encoding::Decode>::Decoder),
    BlockTxn(<bip152::BlockTransactions as encoding::Decode>::Decoder),
    Alert(message_network::AlertDecoder),
    Reject(message_network::RejectDecoder),
    FeeFilter(FeeFilterDecoder),
    AddrV2(AddrV2PayloadDecoder),
    SendTxRcnCl(SendTxRcnClDecoder),
    Feature(FeatureDecoder),
    /// Zero-payload `verack` message.
    Verack,
    /// Zero-payload `sendheaders` message.
    SendHeaders,
    /// Zero-payload `mempool` message.
    MemPool,
    /// Zero-payload `getaddr` message.
    GetAddr,
    /// Zero-payload `wtxidrelay` message.
    WtxidRelay,
    /// Zero-payload `filterclear` message.
    FilterClear,
    /// Zero-payload `sendaddrv2` message.
    SendAddrV2,
    /// Unknown message buffers pushed bytes up to [`MAX_MSG_SIZE`].
    Unknown {
        command: CommandString,
        buffer: Vec<u8>,
    },
}

impl NetworkMessageDecoder {
    /// Creates a payload decoder for the given command.
    fn from_command(command: CommandString) -> Self {
        use encoding::Decode as _;
        match command.as_ref() {
            "version" => Self::Version(message_network::VersionMessage::decoder()),
            "verack" => Self::Verack,
            "sendheaders" => Self::SendHeaders,
            "mempool" => Self::MemPool,
            "getaddr" => Self::GetAddr,
            "wtxidrelay" => Self::WtxidRelay,
            "filterclear" => Self::FilterClear,
            "sendaddrv2" => Self::SendAddrV2,
            "addr" => Self::Addr(AddrPayload::decoder()),
            "inv" => Self::Inv(InventoryPayload::decoder()),
            "getdata" => Self::GetData(InventoryPayload::decoder()),
            "notfound" => Self::NotFound(InventoryPayload::decoder()),
            "getblocks" => Self::GetBlocks(message_blockdata::GetBlocksMessage::decoder()),
            "getheaders" => Self::GetHeaders(message_blockdata::GetHeadersMessage::decoder()),
            "tx" => Self::Tx(transaction::Transaction::decoder()),
            "block" => Self::Block(block::Block::decoder()),
            "headers" => Self::Headers(HeadersMessage::decoder()),
            "ping" => Self::Ping(Ping::decoder()),
            "pong" => Self::Pong(Pong::decoder()),
            "merkleblock" => Self::MerkleBlock(MerkleBlock::decoder()),
            "filterload" => Self::FilterLoad(message_bloom::FilterLoad::decoder()),
            "filteradd" => Self::FilterAdd(message_bloom::FilterAdd::decoder()),
            "getcfilters" => Self::GetCFilters(message_filter::GetCFilters::decoder()),
            "cfilter" => Self::CFilter(message_filter::CFilter::decoder()),
            "getcfheaders" => Self::GetCFHeaders(message_filter::GetCFHeaders::decoder()),
            "cfheaders" => Self::CFHeaders(message_filter::CFHeaders::decoder()),
            "getcfcheckpt" => Self::GetCFCheckpt(message_filter::GetCFCheckpt::decoder()),
            "cfcheckpt" => Self::CFCheckpt(message_filter::CFCheckpt::decoder()),
            "sendcmpct" => Self::SendCmpct(message_compact_blocks::SendCmpct::decoder()),
            "cmpctblock" => Self::CmpctBlock(bip152::HeaderAndShortIds::decoder()),
            "getblocktxn" => Self::GetBlockTxn(bip152::BlockTransactionsRequest::decoder()),
            "blocktxn" => Self::BlockTxn(bip152::BlockTransactions::decoder()),
            "alert" => Self::Alert(message_network::Alert::decoder()),
            "reject" => Self::Reject(message_network::Reject::decoder()),
            "feefilter" => Self::FeeFilter(FeeFilter::decoder()),
            "sendtxrcncl" => Self::SendTxRcnCl(SendTxRcnCl::decoder()),
            "addrv2" => Self::AddrV2(AddrV2Payload::decoder()),
            "feature" => Self::Feature(Feature::decoder()),
            _ => Self::Unknown { command, buffer: Vec::new() },
        }
    }
}

impl encoding::Decoder for NetworkMessageDecoder {
    type Output = NetworkMessage;
    type Error = NetworkMessageDecoderError;

    #[inline]
    #[rustfmt::skip] // Keep one decoder per line.
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<encoding::DecoderStatus, Self::Error> {
        match self {
            Self::Version(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Version(e))),
            Self::Addr(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Addr(e))),
            Self::Inv(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Inv(e))),
            Self::GetData(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetData(e))),
            Self::NotFound(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::NotFound(e))),
            Self::GetBlocks(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetBlocks(e))),
            Self::GetHeaders(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetHeaders(e))),
            Self::Tx(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Tx(e))),
            Self::Block(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Block(e))),
            Self::Headers(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Headers(e))),
            Self::Ping(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Ping(e))),
            Self::Pong(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Pong(e))),
            Self::MerkleBlock(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::MerkleBlock(e))),
            Self::FilterLoad(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::FilterLoad(e))),
            Self::FilterAdd(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::FilterAdd(e))),
            Self::GetCFilters(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetCFilters(e))),
            Self::CFilter(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CFilter(e))),
            Self::GetCFHeaders(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetCFHeaders(e))),
            Self::CFHeaders(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CFHeaders(e))),
            Self::GetCFCheckpt(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetCFCheckpt(e))),
            Self::CFCheckpt(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CFCheckpt(e))),
            Self::SendCmpct(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::SendCmpct(e))),
            Self::CmpctBlock(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CmpctBlock(e))),
            Self::GetBlockTxn(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetBlockTxn(e))),
            Self::BlockTxn(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::BlockTxn(e))),
            Self::Alert(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Alert(e))),
            Self::Reject(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Reject(e))),
            Self::FeeFilter(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::FeeFilter(e))),
            Self::AddrV2(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::AddrV2(e))),
            Self::SendTxRcnCl(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::SendTxRcnCl(e))),
            Self::Feature(d) => d.push_bytes(bytes).map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Feature(e))),
            Self::Verack | Self::SendHeaders | Self::MemPool | Self::GetAddr | Self::WtxidRelay
            | Self::FilterClear | Self::SendAddrV2 => Ok(encoding::DecoderStatus::Ready),
            Self::Unknown { buffer, .. } => {
                // Defensively never extend the buffer past MAX_MSG_SIZE.
                let remaining = MAX_MSG_SIZE - buffer.len();
                if bytes.len() > remaining {
                    return Err(NetworkMessageDecoderError(
                        NetworkMessageDecoderErrorInner::UnknownTooLarge,
                    ));
                }
                buffer.extend_from_slice(bytes);
                *bytes = &[];
                Ok(encoding::DecoderStatus::NeedsMore)
            }
        }
    }

    #[inline]
    #[rustfmt::skip] // Keep one decoder per line.
    fn end(self) -> Result<Self::Output, Self::Error> {
        match self {
            Self::Version(d) => Ok(NetworkMessage::Version(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Version(e)))?)),
            Self::Addr(d) => Ok(NetworkMessage::Addr(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Addr(e)))?)),
            Self::Inv(d) => Ok(NetworkMessage::Inv(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Inv(e)))?)),
            Self::GetData(d) => Ok(NetworkMessage::GetData(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetData(e)))?)),
            Self::NotFound(d) => Ok(NetworkMessage::NotFound(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::NotFound(e)))?)),
            Self::GetBlocks(d) => Ok(NetworkMessage::GetBlocks(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetBlocks(e)))?)),
            Self::GetHeaders(d) => Ok(NetworkMessage::GetHeaders(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetHeaders(e)))?)),
            Self::Tx(d) => Ok(NetworkMessage::Tx(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Tx(e)))?)),
            Self::Block(d) => Ok(NetworkMessage::Block(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Block(e)))?)),
            Self::Headers(d) => Ok(NetworkMessage::Headers(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Headers(e)))?)),
            Self::Ping(d) => Ok(NetworkMessage::Ping(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Ping(e)))?)),
            Self::Pong(d) => Ok(NetworkMessage::Pong(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Pong(e)))?)),
            Self::MerkleBlock(d) => Ok(NetworkMessage::MerkleBlock(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::MerkleBlock(e)))?)),
            Self::FilterLoad(d) => Ok(NetworkMessage::FilterLoad(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::FilterLoad(e)))?)),
            Self::FilterAdd(d) => Ok(NetworkMessage::FilterAdd(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::FilterAdd(e)))?)),
            Self::GetCFilters(d) => Ok(NetworkMessage::GetCFilters(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetCFilters(e)))?)),
            Self::CFilter(d) => Ok(NetworkMessage::CFilter(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CFilter(e)))?)),
            Self::GetCFHeaders(d) => Ok(NetworkMessage::GetCFHeaders(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetCFHeaders(e)))?)),
            Self::CFHeaders(d) => Ok(NetworkMessage::CFHeaders(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CFHeaders(e)))?)),
            Self::GetCFCheckpt(d) => Ok(NetworkMessage::GetCFCheckpt(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetCFCheckpt(e)))?)),
            Self::CFCheckpt(d) => Ok(NetworkMessage::CFCheckpt(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CFCheckpt(e)))?)),
            Self::SendCmpct(d) => Ok(NetworkMessage::SendCmpct(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::SendCmpct(e)))?)),
            Self::CmpctBlock(d) => Ok(NetworkMessage::CmpctBlock(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::CmpctBlock(e)))?)),
            Self::GetBlockTxn(d) => Ok(NetworkMessage::GetBlockTxn(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::GetBlockTxn(e)))?)),
            Self::BlockTxn(d) => Ok(NetworkMessage::BlockTxn(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::BlockTxn(e)))?)),
            Self::Alert(d) => Ok(NetworkMessage::Alert(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Alert(e)))?)),
            Self::Reject(d) => Ok(NetworkMessage::Reject(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Reject(e)))?)),
            Self::FeeFilter(d) => Ok(NetworkMessage::FeeFilter(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::FeeFilter(e)))?)),
            Self::AddrV2(d) => Ok(NetworkMessage::AddrV2(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::AddrV2(e)))?)),
            Self::SendTxRcnCl(d) => Ok(NetworkMessage::SendTxRcnCl(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::SendTxRcnCl(e)))?)),
            Self::Feature(d) => Ok(NetworkMessage::Feature(d.end().map_err(|e| NetworkMessageDecoderError(NetworkMessageDecoderErrorInner::Feature(e)))?)),
            Self::Verack => Ok(NetworkMessage::Verack),
            Self::SendHeaders => Ok(NetworkMessage::SendHeaders),
            Self::MemPool => Ok(NetworkMessage::MemPool),
            Self::GetAddr => Ok(NetworkMessage::GetAddr),
            Self::WtxidRelay => Ok(NetworkMessage::WtxidRelay),
            Self::FilterClear => Ok(NetworkMessage::FilterClear),
            Self::SendAddrV2 => Ok(NetworkMessage::SendAddrV2),
            Self::Unknown { command, buffer } =>
                Ok(NetworkMessage::Unknown { command, payload: buffer }),
        }
    }

    #[inline]
    fn read_limit(&self) -> usize {
        match self {
            Self::Version(d) => d.read_limit(),
            Self::Addr(d) => d.read_limit(),
            Self::Inv(d) | Self::GetData(d) | Self::NotFound(d) => d.read_limit(),
            Self::GetBlocks(d) => d.read_limit(),
            Self::GetHeaders(d) => d.read_limit(),
            Self::Tx(d) => d.read_limit(),
            Self::Block(d) => d.read_limit(),
            Self::Headers(d) => d.read_limit(),
            Self::Ping(d) => d.read_limit(),
            Self::Pong(d) => d.read_limit(),
            Self::MerkleBlock(d) => d.read_limit(),
            Self::FilterLoad(d) => d.read_limit(),
            Self::FilterAdd(d) => d.read_limit(),
            Self::GetCFilters(d) => d.read_limit(),
            Self::CFilter(d) => d.read_limit(),
            Self::GetCFHeaders(d) => d.read_limit(),
            Self::CFHeaders(d) => d.read_limit(),
            Self::GetCFCheckpt(d) => d.read_limit(),
            Self::CFCheckpt(d) => d.read_limit(),
            Self::SendCmpct(d) => d.read_limit(),
            Self::CmpctBlock(d) => d.read_limit(),
            Self::GetBlockTxn(d) => d.read_limit(),
            Self::BlockTxn(d) => d.read_limit(),
            Self::Alert(d) => d.read_limit(),
            Self::Reject(d) => d.read_limit(),
            Self::FeeFilter(d) => d.read_limit(),
            Self::AddrV2(d) => d.read_limit(),
            Self::SendTxRcnCl(d) => d.read_limit(),
            Self::Feature(d) => d.read_limit(),
            Self::Verack
            | Self::SendHeaders
            | Self::MemPool
            | Self::GetAddr
            | Self::WtxidRelay
            | Self::FilterClear
            | Self::SendAddrV2 => 0,
            Self::Unknown { buffer, .. } => MAX_MSG_SIZE - buffer.len(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
enum V1NetworkMessageDecoderState {
    Header {
        header_decoder: V1MessageHeaderDecoder,
    },
    Payload {
        magic: Magic,
        checksum: [u8; 4],
        payload_decoder: NetworkMessageDecoder,
        payload_len: usize,
        bytes_consumed: usize,
        // Hash engine to compute checksum over raw payload bytes as they arrive.
        checksum_engine: sha256d::HashEngine,
    },
}

impl Default for V1NetworkMessageDecoderState {
    fn default() -> Self { Self::Header { header_decoder: V1MessageHeaderDecoder::default() } }
}

/// Decoder for [`V1NetworkMessage`].
///
/// This decoder implements a two-phase decoding process for Bitcoin V1 P2P messages.
/// It first decodes the fixed-sized header. It then uses the payload length information
/// to decode the dynamically sized network message.
#[derive(Debug, Default, Clone)]
pub struct V1NetworkMessageDecoder {
    state: V1NetworkMessageDecoderState,
}

impl encoding::Decoder for V1NetworkMessageDecoder {
    type Output = V1NetworkMessage;
    type Error = V1NetworkMessageDecoderError;

    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<encoding::DecoderStatus, Self::Error> {
        match &mut self.state {
            V1NetworkMessageDecoderState::Header { header_decoder } => {
                let status = header_decoder
                    .push_bytes(bytes)
                    .map_err(V1NetworkMessageDecoderErrorInner::Header)
                    .map_err(V1NetworkMessageDecoderError)?;

                if status.is_ready() {
                    let decoder = core::mem::take(header_decoder);
                    let header = decoder
                        .end()
                        .map_err(V1NetworkMessageDecoderErrorInner::Header)
                        .map_err(V1NetworkMessageDecoderError)?;
                    let payload_len = usize::try_from(header.length)
                        .expect("u32 -> usize cast ok for >= 32-bit platforms");
                    if payload_len > MAX_MSG_SIZE {
                        return Err(V1NetworkMessageDecoderError(
                            V1NetworkMessageDecoderErrorInner::PayloadTooLarge,
                        ));
                    }

                    let payload_decoder = NetworkMessageDecoder::from_command(header.command);
                    self.state = V1NetworkMessageDecoderState::Payload {
                        magic: header.magic,
                        checksum: header.checksum,
                        payload_decoder,
                        payload_len,
                        bytes_consumed: 0,
                        checksum_engine: sha256d::HashEngine::new(),
                    };

                    // Continue with any remaining bytes.
                    return self.push_bytes(bytes);
                }

                Ok(status)
            }
            V1NetworkMessageDecoderState::Payload {
                payload_decoder,
                checksum_engine,
                payload_len,
                bytes_consumed,
                ..
            } => {
                // Clamp given bytes so decoder doesn't overread.
                let remaining = (*payload_len - *bytes_consumed).min(bytes.len());
                let mut clamped_bytes = &(*bytes)[..remaining];
                let status = payload_decoder
                    .push_bytes(&mut clamped_bytes)
                    .map_err(V1NetworkMessageDecoderErrorInner::Payload)
                    .map_err(V1NetworkMessageDecoderError)?;
                // Track bytes consumed and their checksum.
                let consumed = remaining - clamped_bytes.len();
                checksum_engine.input(&(*bytes)[..consumed]);
                *bytes = &(*bytes)[consumed..];
                *bytes_consumed += consumed;

                if *bytes_consumed == *payload_len {
                    return Ok(encoding::DecoderStatus::Ready);
                }
                Ok(status)
            }
        }
    }

    fn end(self) -> Result<Self::Output, Self::Error> {
        match self.state {
            V1NetworkMessageDecoderState::Header { header_decoder } => Err(header_decoder
                .end()
                .map_err(V1NetworkMessageDecoderErrorInner::Header)
                .map_err(V1NetworkMessageDecoderError)
                .expect_err("push_bytes() moves to Payload on header_decoder completion")),
            V1NetworkMessageDecoderState::Payload {
                magic,
                checksum,
                payload_decoder,
                payload_len,
                bytes_consumed,
                checksum_engine,
            } => {
                if bytes_consumed != payload_len {
                    return Err(V1NetworkMessageDecoderError(
                        V1NetworkMessageDecoderErrorInner::PayloadLengthMismatch {
                            expected: payload_len,
                            actual: bytes_consumed,
                        },
                    ));
                }
                let payload = payload_decoder
                    .end()
                    .map_err(V1NetworkMessageDecoderErrorInner::Payload)
                    .map_err(V1NetworkMessageDecoderError)?;

                let hash_bytes = checksum_engine.finalize().to_byte_array();
                let expected_checksum =
                    [hash_bytes[0], hash_bytes[1], hash_bytes[2], hash_bytes[3]];

                if checksum != expected_checksum {
                    return Err(V1NetworkMessageDecoderError(
                        V1NetworkMessageDecoderErrorInner::InvalidChecksum {
                            expected: expected_checksum,
                            actual: checksum,
                        },
                    ));
                }

                let cmd = payload.command();
                let header = V1MessageHeader::new(magic, &payload, cmd);

                Ok(V1NetworkMessage { header, payload })
            }
        }
    }

    fn read_limit(&self) -> usize {
        match &self.state {
            V1NetworkMessageDecoderState::Header { header_decoder } => header_decoder.read_limit(),
            V1NetworkMessageDecoderState::Payload {
                payload_decoder,
                payload_len,
                bytes_consumed,
                ..
            } => payload_decoder.read_limit().min(payload_len.saturating_sub(*bytes_consumed)),
        }
    }
}

impl encoding::Decode for V1NetworkMessage {
    type Decoder = V1NetworkMessageDecoder;
}

/// Encoder for [`V2NetworkMessage`].
///
/// V2 messages encode a 1-byte short ID for optimized message types (IDs 1-28),
/// or a 0-byte flag followed by a 12-byte command string for non-optimized types.
#[derive(Clone, Debug)]
pub enum V2NetworkMessageEncoder<'e> {
    /// Optimized message with a 1-byte short ID followed by the payload.
    ShortId(Encoder2<ArrayEncoder<1>, NetworkMessageEncoder<'e>>),
    /// Non-optimized message with a 0-byte flag, 12-byte command, and payload.
    FullCommand(
        Encoder2<ArrayEncoder<1>, Encoder2<CommandStringEncoder, NetworkMessageEncoder<'e>>>,
    ),
}

impl encoding::Encoder for V2NetworkMessageEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match self {
            Self::ShortId(e) => e.current_chunk(),
            Self::FullCommand(e) => e.current_chunk(),
        }
    }

    fn advance(&mut self) -> EncoderStatus {
        match self {
            Self::ShortId(e) => e.advance(),
            Self::FullCommand(e) => e.advance(),
        }
    }
}

impl encoding::Encode for V2NetworkMessage {
    type Encoder<'e> = V2NetworkMessageEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        let (short_id, full_command) = v2_command_byte(&self.payload);
        let payload_encoder = NetworkMessageEncoder::new(&self.payload);

        match full_command {
            Some(cmd) => V2NetworkMessageEncoder::FullCommand(Encoder2::new(
                ArrayEncoder::without_length_prefix([short_id]),
                Encoder2::new(cmd.encoder(), payload_encoder),
            )),
            None => V2NetworkMessageEncoder::ShortId(Encoder2::new(
                ArrayEncoder::without_length_prefix([short_id]),
                payload_encoder,
            )),
        }
    }
}

// Returns the V2 short ID byte and optional full command for a [`NetworkMessage`].
fn v2_command_byte(payload: &NetworkMessage) -> (u8, Option<CommandString>) {
    match payload {
        NetworkMessage::Addr(_) => (1u8, None),
        NetworkMessage::Block(_) => (2u8, None),
        NetworkMessage::BlockTxn(_) => (3u8, None),
        NetworkMessage::CmpctBlock(_) => (4u8, None),
        NetworkMessage::FeeFilter(_) => (5u8, None),
        NetworkMessage::FilterAdd(_) => (6u8, None),
        NetworkMessage::FilterClear => (7u8, None),
        NetworkMessage::FilterLoad(_) => (8u8, None),
        NetworkMessage::GetBlocks(_) => (9u8, None),
        NetworkMessage::GetBlockTxn(_) => (10u8, None),
        NetworkMessage::GetData(_) => (11u8, None),
        NetworkMessage::GetHeaders(_) => (12u8, None),
        NetworkMessage::Headers(_) => (13u8, None),
        NetworkMessage::Inv(_) => (14u8, None),
        NetworkMessage::MemPool => (15u8, None),
        NetworkMessage::MerkleBlock(_) => (16u8, None),
        NetworkMessage::NotFound(_) => (17u8, None),
        NetworkMessage::Ping(_) => (18u8, None),
        NetworkMessage::Pong(_) => (19u8, None),
        NetworkMessage::SendCmpct(_) => (20u8, None),
        NetworkMessage::Tx(_) => (21u8, None),
        NetworkMessage::GetCFilters(_) => (22u8, None),
        NetworkMessage::CFilter(_) => (23u8, None),
        NetworkMessage::GetCFHeaders(_) => (24u8, None),
        NetworkMessage::CFHeaders(_) => (25u8, None),
        NetworkMessage::GetCFCheckpt(_) => (26u8, None),
        NetworkMessage::CFCheckpt(_) => (27u8, None),
        NetworkMessage::AddrV2(_) => (28u8, None),
        NetworkMessage::Feature(_) => (37u8, None),
        NetworkMessage::Version(_)
        | NetworkMessage::Verack
        | NetworkMessage::SendHeaders
        | NetworkMessage::GetAddr
        | NetworkMessage::WtxidRelay
        | NetworkMessage::SendAddrV2
        | NetworkMessage::Alert(_)
        | NetworkMessage::Reject(_)
        | NetworkMessage::SendTxRcnCl(_)
        | NetworkMessage::Unknown { .. } => (0u8, Some(payload.command())),
    }
}

/// Network encoded [`Header`] with associated byte for the length of
/// transactions that follow, which is currently always zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkHeader {
    /// Block header.
    pub header: block::Header,
    /// Length of transaction list. Must be zero when decoding.
    pub length: u8,
}

impl NetworkHeader {
    /// Create a new [`NetworkHeader`] from underlying block header.
    pub const fn from_header(header: block::Header) -> Self { Self { header, length: 0 } }
}

encoding::encoder_newtype_exact! {
    /// The encoder type for a [`NetworkHeader`].
    #[derive(Debug, Clone)]
    pub struct NetworkHeaderEncoder<'e>(Encoder2<HeaderEncoder<'e>, ArrayEncoder<1>>);
}

impl encoding::Encode for NetworkHeader {
    type Encoder<'e> = NetworkHeaderEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        NetworkHeaderEncoder::new(Encoder2::new(
            self.header.encoder(),
            ArrayEncoder::without_length_prefix([self.length]),
        ))
    }
}

type NetworkHeaderInnerDecoder = Decoder2<HeaderDecoder, ArrayDecoder<1>>;

crate::decoder_newtype! {
    /// The decoder type for a [`NetworkHeader`].
    #[derive(Debug, Default, Clone)]
    pub struct NetworkHeaderDecoder(NetworkHeaderInnerDecoder);

    fn map_push_bytes_err(
        err: <NetworkHeaderInnerDecoder as encoding::Decoder>::Error
    ) -> NetworkHeaderDecoderError {
        NetworkHeaderDecoderError(NetworkHeaderDecoderErrorInner::Decode(err))
    }

    fn end(
        result: Result<(Header, [u8; 1]), <NetworkHeaderInnerDecoder as encoding::Decoder>::Error>
    ) -> Result<NetworkHeader, NetworkHeaderDecoderError> {
        let (header, length) = result.map_err(|e|
            NetworkHeaderDecoderError(NetworkHeaderDecoderErrorInner::Decode(e))
        )?;
        let length = u8::from_le_bytes(length);
        if length != 0 {
            return Err(NetworkHeaderDecoderError(
                NetworkHeaderDecoderErrorInner::InvalidTransactionCount(length)
            ));
        }
        Ok(NetworkHeader { header, length })
    }
}

impl encoding::Decode for NetworkHeader {
    type Decoder = NetworkHeaderDecoder;
}

/// A list of Bitcoin block headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersMessage(pub Vec<NetworkHeader>);

impl HeadersMessage {
    /// Does each header point to the previous block hash in the list.
    pub fn is_connected(&self) -> bool {
        self.0
            .iter()
            .zip(self.0.iter().skip(1))
            .all(|(first, second)| first.header.block_hash().eq(&second.header.prev_blockhash))
    }

    /// Take the message as an iterator of [`Header`].
    pub fn into_headers(self) -> impl Iterator<Item = block::Header> {
        self.0.into_iter().map(|network| network.header)
    }
}

encoding::encoder_newtype! {
    /// The encoder type for a [`HeadersMessage`].
    #[derive(Debug, Clone)]
    pub struct HeadersMessageEncoder<'e>(PrefixedSliceEncoder<'e, NetworkHeader>);
}

impl encoding::Encode for HeadersMessage {
    type Encoder<'e> = HeadersMessageEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        HeadersMessageEncoder::new(PrefixedSliceEncoder::new(&self.0))
    }
}

type HeadersMessageInnerDecoder = VecDecoder<NetworkHeader>;

crate::decoder_newtype! {
    /// The decoder type for a [`HeadersMessage`].
    #[derive(Debug, Default, Clone)]
    pub struct HeadersMessageDecoder(HeadersMessageInnerDecoder);

    fn end(
        result: Result<Vec<NetworkHeader>, <HeadersMessageInnerDecoder as encoding::Decoder>::Error>
    ) -> Result<HeadersMessage, HeadersMessageDecoderError> {
        let headers = result.map_err(HeadersMessageDecoderError)?;
        Ok(HeadersMessage(headers))
    }
}

impl encoding::Decode for HeadersMessage {
    type Decoder = HeadersMessageDecoder;
}

// State machine for decoding a [`V2NetworkMessage`].
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
enum V2NetworkMessageDecoderState {
    // Decoding the short-id byte, with the command string and payload decoder
    // waiting.
    ShortId(encoding::ArrayDecoder<1>),
    // Decoding the command string with the short-id byte stored, and payload
    // decoder waiting.
    CommandString(CommandStringDecoder),
    // Decoding the payload, with the short-id and command string.
    Payload(NetworkMessageDecoder),
    // Decoder has failed and cannot be used again.
    Errored,
}

impl Default for V2NetworkMessageDecoderState {
    fn default() -> Self { Self::ShortId(<encoding::ArrayDecoder<1>>::default()) }
}

/// Decoder for [`V2NetworkMessage`].
///
/// This decoder implements a multi-phase decoding process for Bitcoin V2 P2P messages.
/// It first decodes the 1-byte short ID. For optimized messages (IDs 1-28), it dispatches
/// directly to the payload decoder. For non-optimized messages (ID 0), it first reads the
/// 12-byte command string before dispatching.
///
/// # Not Self-Delimiting
///
/// Unlike V1, V2 messages carry no self-delimiting length field. The message boundary comes
/// from the BIP-324 packet, which is decoded at the transport layer, not here. Consequently
/// this decoder is *not* self-delimiting for [`NetworkMessage::Unknown`] payloads in particular.
/// For this variant, the payload decoder buffers the pushed bytes up to [`MAX_MSG_SIZE`] and
/// never reports `Ready` on its own. The caller is responsible for determining when the packet
/// ends and invoking `end`.
#[derive(Default)]
pub struct V2NetworkMessageDecoder {
    state: V2NetworkMessageDecoderState,
}

impl V2NetworkMessageDecoder {
    /// Creates a payload decoder from a short ID (1-28).
    fn payload_decoder_from_short_id(
        short_id: u8,
    ) -> Result<NetworkMessageDecoder, V2NetworkMessageDecoderError> {
        use encoding::Decode as _;
        use NetworkMessageDecoder as E;

        match short_id {
            1u8 => Ok(E::Addr(AddrPayload::decoder())),
            2u8 => Ok(E::Block(block::Block::decoder())),
            3u8 => Ok(E::BlockTxn(bip152::BlockTransactions::decoder())),
            4u8 => Ok(E::CmpctBlock(bip152::HeaderAndShortIds::decoder())),
            5u8 => Ok(E::FeeFilter(FeeFilter::decoder())),
            6u8 => Ok(E::FilterAdd(message_bloom::FilterAdd::decoder())),
            7u8 => Ok(E::FilterClear),
            8u8 => Ok(E::FilterLoad(message_bloom::FilterLoad::decoder())),
            9u8 => Ok(E::GetBlocks(message_blockdata::GetBlocksMessage::decoder())),
            10u8 => Ok(E::GetBlockTxn(bip152::BlockTransactionsRequest::decoder())),
            11u8 => Ok(E::GetData(InventoryPayload::decoder())),
            12u8 => Ok(E::GetHeaders(message_blockdata::GetHeadersMessage::decoder())),
            13u8 => Ok(E::Headers(HeadersMessage::decoder())),
            14u8 => Ok(E::Inv(InventoryPayload::decoder())),
            15u8 => Ok(E::MemPool),
            16u8 => Ok(E::MerkleBlock(MerkleBlock::decoder())),
            17u8 => Ok(E::NotFound(InventoryPayload::decoder())),
            18u8 => Ok(E::Ping(Ping::decoder())),
            19u8 => Ok(E::Pong(Pong::decoder())),
            20u8 => Ok(E::SendCmpct(message_compact_blocks::SendCmpct::decoder())),
            21u8 => Ok(E::Tx(transaction::Transaction::decoder())),
            22u8 => Ok(E::GetCFilters(message_filter::GetCFilters::decoder())),
            23u8 => Ok(E::CFilter(message_filter::CFilter::decoder())),
            24u8 => Ok(E::GetCFHeaders(message_filter::GetCFHeaders::decoder())),
            25u8 => Ok(E::CFHeaders(message_filter::CFHeaders::decoder())),
            26u8 => Ok(E::GetCFCheckpt(message_filter::GetCFCheckpt::decoder())),
            27u8 => Ok(E::CFCheckpt(message_filter::CFCheckpt::decoder())),
            28u8 => Ok(E::AddrV2(AddrV2Payload::decoder())),
            37u8 => Ok(E::Feature(Feature::decoder())),
            id => Err(V2NetworkMessageDecoderError::UnknownShortId(id)),
        }
    }
}

impl encoding::Decoder for V2NetworkMessageDecoder {
    type Output = V2NetworkMessage;
    type Error = V2NetworkMessageDecoderError;

    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<encoding::DecoderStatus, Self::Error> {
        loop {
            match &mut self.state {
                V2NetworkMessageDecoderState::ShortId(short_id_decoder) => {
                    if !short_id_decoder
                        .push_bytes(bytes)
                        .map_err(|_| V2NetworkMessageDecoderError::ShortId)?
                        .is_ready()
                    {
                        return Ok(encoding::DecoderStatus::NeedsMore);
                    }

                    match mem::replace(&mut self.state, V2NetworkMessageDecoderState::Errored) {
                        V2NetworkMessageDecoderState::ShortId(short_id) => {
                            let short_id_bytes = short_id
                                .end()
                                .map_err(|_| V2NetworkMessageDecoderError::ShortId)?;
                            let id = short_id_bytes[0];
                            if id == 0 {
                                // Non-optimized: need to read 12-byte command string next.
                                self.state = V2NetworkMessageDecoderState::CommandString(
                                    CommandStringDecoder::new(),
                                );
                            } else {
                                // Optimized short ID (1-28): skip command, go straight to payload.
                                let payload_decoder = Self::payload_decoder_from_short_id(id)?;
                                self.state = V2NetworkMessageDecoderState::Payload(payload_decoder);
                            }
                        }
                        _ => unreachable!("we know we're in First state"),
                    }
                }
                V2NetworkMessageDecoderState::CommandString(command_string_decoder) => {
                    if !command_string_decoder
                        .push_bytes(bytes)
                        .map_err(V2NetworkMessageDecoderError::Command)?
                        .is_ready()
                    {
                        return Ok(encoding::DecoderStatus::NeedsMore);
                    }
                    match mem::replace(&mut self.state, V2NetworkMessageDecoderState::Errored) {
                        V2NetworkMessageDecoderState::CommandString(command_string) => {
                            let command = command_string
                                .end()
                                .map_err(V2NetworkMessageDecoderError::Command)?;
                            let payload_decoder = NetworkMessageDecoder::from_command(command);
                            self.state = V2NetworkMessageDecoderState::Payload(payload_decoder);
                        }
                        _ => unreachable!("we know we're in the Second state"),
                    }
                }
                V2NetworkMessageDecoderState::Payload(payload_decoder) => {
                    return payload_decoder.push_bytes(bytes).map_err(|e| {
                        self.state = V2NetworkMessageDecoderState::Errored;
                        V2NetworkMessageDecoderError::Payload(e)
                    });
                }
                V2NetworkMessageDecoderState::Errored => {
                    panic!("use of failed decoder");
                }
            }
        }
    }

    fn end(self) -> Result<Self::Output, Self::Error> {
        match self.state {
            V2NetworkMessageDecoderState::ShortId(d) => {
                d.end().map_err(|_| V2NetworkMessageDecoderError::ShortId)?;
                unreachable!("incomplete ShortId decoder should error")
            }
            V2NetworkMessageDecoderState::CommandString(d) => {
                d.end().map_err(V2NetworkMessageDecoderError::Command)?;
                unreachable!("incomplete CommandString decoder should error")
            }
            V2NetworkMessageDecoderState::Payload(payload_decoder) => {
                let payload =
                    payload_decoder.end().map_err(V2NetworkMessageDecoderError::Payload)?;
                Ok(V2NetworkMessage { payload })
            }
            V2NetworkMessageDecoderState::Errored => panic!("use of failed decoder"),
        }
    }

    fn read_limit(&self) -> usize {
        match &self.state {
            V2NetworkMessageDecoderState::ShortId(short_id_decoder) =>
                short_id_decoder.read_limit(),
            V2NetworkMessageDecoderState::CommandString(command_string_decoder) =>
                command_string_decoder.read_limit(),
            V2NetworkMessageDecoderState::Payload(payload_decoder) => payload_decoder.read_limit(),
            V2NetworkMessageDecoderState::Errored => 0,
        }
    }
}

impl encoding::Decode for V2NetworkMessage {
    type Decoder = V2NetworkMessageDecoder;
}

/// Does a double-SHA256 on `data` and returns the first 4 bytes.
fn sha2_checksum(data: &impl encoding::Encode) -> (u64, [u8; 4]) {
    let mut engine = sha256d::HashEngine::new();
    hashes::encode_to_engine(data, &mut engine);
    let bytes_hashed = engine.n_bytes_hashed();
    let hash = engine.finalize();
    let checksum = hash.to_byte_array();
    let leading_bytes = [checksum[0], checksum[1], checksum[2], checksum[3]];

    (bytes_hashed, leading_bytes)
}

/// Error types for network messages.
pub mod error {
    use core::convert::Infallible;
    use core::fmt;

    use internals::write_err;
    use primitives::block::BlockDecoderError;
    use primitives::transaction::TransactionDecoderError;

    use crate::bip152::{
        BlockTransactionsDecoderError, BlockTransactionsRequestDecoderError,
        HeaderAndShortIdsDecoderError,
    };
    use crate::bip434::error::FeatureDecoderError;
    use crate::merkle_tree::MerkleBlockDecoderError;
    use crate::message_blockdata::{GetBlocksMessageDecoderError, GetHeadersMessageDecoderError};
    use crate::message_bloom::{FilterAddDecoderError, FilterLoadDecoderError};
    use crate::message_compact_blocks::SendCmpctDecoderError;
    use crate::message_erlay::error::SendTxRcnClDecoderError;
    use crate::message_filter::{
        CFCheckptDecoderError, CFHeadersDecoderError, CFilterDecoderError,
        GetCFCheckptDecoderError, GetCFHeadersDecoderError, GetCFiltersDecoderError,
    };
    use crate::message_network::{
        AlertDecoderError, RejectDecoderError, VersionMessageDecoderError,
    };

    /// Error decoding a [`CommandString`].
    ///
    /// [`CommandString`]: super::CommandString
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum CommandStringDecoderError {
        /// Unexpected end of data.
        UnexpectedEof(encoding::UnexpectedEofError),
        /// Command string contains non-ASCII characters.
        NotAscii,
    }

    impl fmt::Display for CommandStringDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::UnexpectedEof(e) => write_err!(f, "unexpected end of data"; e),
                Self::NotAscii => write!(f, "command string must be ASCII"),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for CommandStringDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::UnexpectedEof(e) => Some(e),
                Self::NotAscii => None,
            }
        }
    }

    /// Error returned when a command string is invalid.
    ///
    /// This is currently returned for command strings longer than 12.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct CommandStringError(pub(super) alloc::string::String);

    impl fmt::Display for CommandStringError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(
                f,
                "the command string '{}' has length {} which is larger than 12",
                self.0,
                self.0.len()
            )
        }
    }

    impl std::error::Error for CommandStringError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }

    /// An error consensus decoding a [`V1MessageHeader`].
    ///
    /// [`V1MessageHeader`]: super::V1MessageHeader
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct V1MessageHeaderDecoderError(
        pub(super) <super::V1MessageHeaderInnerDecoder as encoding::Decoder>::Error,
    );

    impl fmt::Display for V1MessageHeaderDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write_err!(f, "message header decoder error"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for V1MessageHeaderDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }

    /// An error decoding a [`InventoryPayload`].
    ///
    /// [`InventoryPayload`]: super::InventoryPayload
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct InventoryPayloadDecoderError(
        pub(super) <super::InventoryInnerDecoder as encoding::Decoder>::Error,
    );

    impl From<Infallible> for InventoryPayloadDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for InventoryPayloadDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write_err!(f, "inventory payload error"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for InventoryPayloadDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }

    /// An error decoding a [`AddrPayload`].
    ///
    /// [`AddrPayload`]: super::AddrPayload
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AddrPayloadDecoderError(
        pub(super) <super::AddrPayloadInnerDecoder as encoding::Decoder>::Error,
    );

    impl From<Infallible> for AddrPayloadDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for AddrPayloadDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write_err!(f, "addrv1 payload error"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for AddrPayloadDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }

    /// An error decoding a [`AddrV2Payload`].
    ///
    /// [`AddrV2Payload`]: super::AddrV2Payload
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AddrV2PayloadDecoderError(
        pub(super) <super::AddrV2PayloadInnerDecoder as encoding::Decoder>::Error,
    );

    impl From<Infallible> for AddrV2PayloadDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for AddrV2PayloadDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write_err!(f, "addrv2 payload error"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for AddrV2PayloadDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }

    /// An error consensus decoding a [`Ping`].
    ///
    /// [`Ping`]: super::Ping
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PingDecoderError(pub(super) <encoding::ArrayDecoder<8> as encoding::Decoder>::Error);

    impl From<Infallible> for PingDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for PingDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write_err!(f, "ping decoder error"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for PingDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }

    /// An error consensus decoding a [`Pong`].
    ///
    /// [`Pong`]: super::Pong
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PongDecoderError(pub(super) <encoding::ArrayDecoder<8> as encoding::Decoder>::Error);

    impl From<Infallible> for PongDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for PongDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write_err!(f, "pong decoder error"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for PongDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }

    /// An error consensus decoding a [`FeeFilter`].
    ///
    /// [`FeeFilter`]: super::FeeFilter
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FeeFilterDecoderError {
        /// Unexpected end of data.
        UnexpectedEof(encoding::UnexpectedEofError),
        /// Fee rate value is out of valid range (must be in the range 0 to [`Amount::MAX`]).
        ///
        /// If an error of this variant is thrown while decoding a `V1NetworkMessage`, the message
        /// should be ignored.
        ///
        /// [`Amount::MAX`]: primitives::Amount::MAX
        InvalidFeeRate(u64),
    }

    impl From<Infallible> for FeeFilterDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for FeeFilterDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::UnexpectedEof(e) => write_err!(f, "feefilter decoder error"; e),
                Self::InvalidFeeRate(v) => write!(f, "invalid fee rate value {}", v),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for FeeFilterDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::UnexpectedEof(e) => Some(e),
                Self::InvalidFeeRate(_) => None,
            }
        }
    }

    /// Error decoding a network message payload.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NetworkMessageDecoderError(pub(super) NetworkMessageDecoderErrorInner);

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum NetworkMessageDecoderErrorInner {
        Version(VersionMessageDecoderError),
        Addr(AddrPayloadDecoderError),
        Inv(InventoryPayloadDecoderError),
        GetData(InventoryPayloadDecoderError),
        NotFound(InventoryPayloadDecoderError),
        GetBlocks(GetBlocksMessageDecoderError),
        GetHeaders(GetHeadersMessageDecoderError),
        Tx(TransactionDecoderError),
        Block(BlockDecoderError),
        Headers(HeadersMessageDecoderError),
        Ping(PingDecoderError),
        Pong(PongDecoderError),
        MerkleBlock(MerkleBlockDecoderError),
        FilterLoad(FilterLoadDecoderError),
        FilterAdd(FilterAddDecoderError),
        GetCFilters(GetCFiltersDecoderError),
        CFilter(CFilterDecoderError),
        GetCFHeaders(GetCFHeadersDecoderError),
        CFHeaders(CFHeadersDecoderError),
        GetCFCheckpt(GetCFCheckptDecoderError),
        CFCheckpt(CFCheckptDecoderError),
        SendCmpct(SendCmpctDecoderError),
        CmpctBlock(HeaderAndShortIdsDecoderError),
        GetBlockTxn(BlockTransactionsRequestDecoderError),
        BlockTxn(BlockTransactionsDecoderError),
        Alert(AlertDecoderError),
        Reject(RejectDecoderError),
        FeeFilter(FeeFilterDecoderError),
        AddrV2(AddrV2PayloadDecoderError),
        SendTxRcnCl(SendTxRcnClDecoderError),
        Feature(FeatureDecoderError),
        /// Buffer for an unknown message exceeds the maximum allowed message size.
        UnknownTooLarge,
    }

    impl fmt::Display for NetworkMessageDecoderError {
        #[rustfmt::skip] // Keep one variant per line.
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self.0 {
                NetworkMessageDecoderErrorInner::Version(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Addr(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Inv(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::GetData(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::NotFound(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::GetBlocks(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::GetHeaders(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Tx(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Block(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Headers(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Ping(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Pong(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::MerkleBlock(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::FilterLoad(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::FilterAdd(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::GetCFilters(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::CFilter(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::GetCFHeaders(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::CFHeaders(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::GetCFCheckpt(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::CFCheckpt(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::SendCmpct(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::CmpctBlock(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::GetBlockTxn(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::BlockTxn(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Alert(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Reject(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::FeeFilter(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::AddrV2(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::SendTxRcnCl(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::Feature(ref e) => write_err!(f, "error decoding message payload"; e),
                NetworkMessageDecoderErrorInner::UnknownTooLarge =>
                    write!(f, "payload exceeds maximum allowed message size"),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for NetworkMessageDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self.0 {
                NetworkMessageDecoderErrorInner::Version(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Addr(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Inv(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::GetData(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::NotFound(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::GetBlocks(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::GetHeaders(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Tx(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Block(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Headers(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Ping(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Pong(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::MerkleBlock(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::FilterLoad(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::FilterAdd(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::GetCFilters(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::CFilter(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::GetCFHeaders(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::CFHeaders(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::GetCFCheckpt(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::CFCheckpt(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::SendCmpct(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::CmpctBlock(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::GetBlockTxn(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::BlockTxn(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Alert(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Reject(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::FeeFilter(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::AddrV2(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::SendTxRcnCl(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::Feature(ref e) => Some(e),
                NetworkMessageDecoderErrorInner::UnknownTooLarge => None,
            }
        }
    }

    /// Error decoding a raw network message.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct V1NetworkMessageDecoderError(pub(super) V1NetworkMessageDecoderErrorInner);

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum V1NetworkMessageDecoderErrorInner {
        /// Error decoding the message header.
        Header(V1MessageHeaderDecoderError),
        /// Payload length exceeds maximum allowed message size.
        PayloadTooLarge,
        /// Error decoding the message payload.
        Payload(NetworkMessageDecoderError),
        /// Message checksum did not match the one reported in the message header.
        InvalidChecksum { expected: [u8; 4], actual: [u8; 4] },
        /// Bytes decoded by the payload decoder do not match the declared payload length.
        PayloadLengthMismatch { expected: usize, actual: usize },
    }

    impl fmt::Display for V1NetworkMessageDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self.0 {
                V1NetworkMessageDecoderErrorInner::Header(ref e) => {
                    write_err!(f, "error decoding message header"; e)
                }
                V1NetworkMessageDecoderErrorInner::PayloadTooLarge => {
                    write!(f, "payload length exceeds maximum allowed message size")
                }
                V1NetworkMessageDecoderErrorInner::Payload(ref e) => {
                    write_err!(f, "error decoding message payload"; e)
                }
                V1NetworkMessageDecoderErrorInner::InvalidChecksum { expected: ref e, actual: ref a } => write!(
                    f,
                    "invalid checksum: expected {:02x}{:02x}{:02x}{:02x}, actual {:02x}{:02x}{:02x}{:02x}",
                    e[0], e[1], e[2], e[3], a[0], a[1], a[2], a[3],
                ),
                V1NetworkMessageDecoderErrorInner::PayloadLengthMismatch { expected, actual } =>
                    write!(f, "payload length mismatch: expected {expected} bytes, decoded {actual}"),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for V1NetworkMessageDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self.0 {
                V1NetworkMessageDecoderErrorInner::Header(ref e) => Some(e),
                V1NetworkMessageDecoderErrorInner::PayloadTooLarge => None,
                V1NetworkMessageDecoderErrorInner::Payload(ref e) => Some(e),
                V1NetworkMessageDecoderErrorInner::InvalidChecksum { expected: _, actual: _ } =>
                    None,
                V1NetworkMessageDecoderErrorInner::PayloadLengthMismatch { .. } => None,
            }
        }
    }

    /// Error decoding a V2 network message.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum V2NetworkMessageDecoderError {
        /// Error decoding the short ID byte.
        ShortId,
        /// Error decoding the command string.
        Command(CommandStringDecoderError),
        /// Error decoding the message payload.
        Payload(NetworkMessageDecoderError),
        /// Unknown short ID value.
        UnknownShortId(u8),
    }

    impl fmt::Display for V2NetworkMessageDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::ShortId => {
                    write!(f, "error decoding V2 message short ID")
                }
                Self::Command(e) => {
                    write_err!(f, "error decoding V2 message command string"; e)
                }
                Self::Payload(e) => {
                    write_err!(f, "error decoding V2 message payload"; e)
                }
                Self::UnknownShortId(e) => {
                    write!(f, "unknown V2 message short ID: {e}")
                }
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for V2NetworkMessageDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::ShortId => None,
                Self::Command(e) => Some(e),
                Self::Payload(e) => Some(e),
                Self::UnknownShortId(_) => None,
            }
        }
    }

    /// An error decoding a [`NetworkHeader`] message.
    ///
    /// [`NetworkHeader`]: super::NetworkHeader
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NetworkHeaderDecoderError(pub(super) NetworkHeaderDecoderErrorInner);

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum NetworkHeaderDecoderErrorInner {
        Decode(<super::NetworkHeaderInnerDecoder as encoding::Decoder>::Error),
        InvalidTransactionCount(u8),
    }

    impl From<Infallible> for NetworkHeaderDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for NetworkHeaderDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.0 {
                NetworkHeaderDecoderErrorInner::Decode(ref e) =>
                    write_err!(f, "network header error"; e),
                NetworkHeaderDecoderErrorInner::InvalidTransactionCount(count) => write!(
                    f,
                    "headers message must not contain transactions (transaction count: {})",
                    count
                ),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for NetworkHeaderDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self.0 {
                NetworkHeaderDecoderErrorInner::Decode(ref e) => Some(e),
                NetworkHeaderDecoderErrorInner::InvalidTransactionCount(_) => None,
            }
        }
    }

    /// An error decoding a [`HeadersMessage`] message.
    ///
    /// [`HeadersMessage`]: super::HeadersMessage
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HeadersMessageDecoderError(
        pub(super) <super::HeadersMessageInnerDecoder as encoding::Decoder>::Error,
    );

    impl From<Infallible> for HeadersMessageDecoderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for HeadersMessageDecoderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write_err!(f, "headersmessage error"; self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for HeadersMessageDecoderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for AddrPayload {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self(Vec::<AddrV1Message>::arbitrary(u)?))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for AddrV2Payload {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self(Vec::<AddrV2Message>::arbitrary(u)?))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for InventoryPayload {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self(Vec::<message_blockdata::Inventory>::arbitrary(u)?))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for CommandString {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut buf = [0; Self::MAX_LEN];
        let mut buf_iter = buf.iter_mut();

        // ascii `0` pads end of command.
        while let (Some(dest), ascii @ 1..) = (buf_iter.next(), u8::arbitrary(u)? % 128) {
            *dest = ascii;
        }

        Ok(Self(buf))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for NetworkHeader {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self { header: u.arbitrary()?, length: u.arbitrary()? })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for HeadersMessage {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> { Ok(Self(u.arbitrary()?)) }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for NetworkMessage {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=36)? {
            0 => Ok(Self::Version(u.arbitrary()?)),
            1 => Ok(Self::Verack),
            2 => Ok(Self::Addr(u.arbitrary()?)),
            3 => Ok(Self::Inv(u.arbitrary()?)),
            4 => Ok(Self::GetData(u.arbitrary()?)),
            5 => Ok(Self::NotFound(u.arbitrary()?)),
            6 => Ok(Self::GetBlocks(u.arbitrary()?)),
            7 => Ok(Self::GetHeaders(u.arbitrary()?)),
            8 => Ok(Self::MemPool),
            9 => Ok(Self::Tx(u.arbitrary()?)),
            10 => Ok(Self::Block(u.arbitrary()?)),
            11 => Ok(Self::Headers(u.arbitrary()?)),
            12 => Ok(Self::SendHeaders),
            13 => Ok(Self::GetAddr),
            14 => Ok(Self::Ping(Ping(u.arbitrary()?))),
            15 => Ok(Self::Pong(Pong(u.arbitrary()?))),
            16 => Ok(Self::MerkleBlock(u.arbitrary()?)),
            17 => Ok(Self::FilterLoad(u.arbitrary()?)),
            18 => Ok(Self::FilterAdd(u.arbitrary()?)),
            19 => Ok(Self::FilterClear),
            20 => Ok(Self::GetCFilters(u.arbitrary()?)),
            21 => Ok(Self::CFilter(u.arbitrary()?)),
            22 => Ok(Self::GetCFHeaders(u.arbitrary()?)),
            23 => Ok(Self::CFHeaders(u.arbitrary()?)),
            24 => Ok(Self::GetCFCheckpt(u.arbitrary()?)),
            25 => Ok(Self::CFCheckpt(u.arbitrary()?)),
            26 => Ok(Self::SendCmpct(u.arbitrary()?)),
            27 => Ok(Self::CmpctBlock(u.arbitrary()?)),
            28 => Ok(Self::GetBlockTxn(u.arbitrary()?)),
            29 => Ok(Self::BlockTxn(u.arbitrary()?)),
            30 => Ok(Self::Alert(u.arbitrary()?)),
            31 => Ok(Self::Reject(u.arbitrary()?)),
            32 => Ok(Self::FeeFilter(u.arbitrary()?)),
            33 => Ok(Self::WtxidRelay),
            34 => Ok(Self::AddrV2(u.arbitrary()?)),
            35 => Ok(Self::SendAddrV2),
            _ => Ok(Self::Unknown { command: u.arbitrary()?, payload: Vec::<u8>::arbitrary(u)? }),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for V1NetworkMessage {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::new(u.arbitrary()?, u.arbitrary()?))
    }
}

#[cfg(test)]
mod test {
    use alloc::borrow::ToOwned;
    use alloc::string::ToString;
    use alloc::vec;
    use std::net::Ipv4Addr;

    use encoding::Decoder;
    use hex::hex;
    use primitives::transaction::{Transaction, Txid};
    use primitives::{Block, BlockHash, BlockHeight};

    use super::*;
    use crate::address::{AddrV2, Address};
    use crate::bip152::BlockTransactionsRequest;
    use crate::bip434::FeatureData;
    use crate::message_blockdata::{BlockLocator, GetBlocksMessage, GetHeadersMessage, Inventory};
    use crate::message_bloom::{BloomFlags, FilterAdd, FilterLoad};
    use crate::message_compact_blocks::SendCmpct;
    use crate::message_filter::{
        CFCheckpt, CFHeaders, CFilter, FilterHash, FilterHeader, GetCFCheckpt, GetCFHeaders,
        GetCFilters,
    };
    use crate::message_network::{Alert, Reject, RejectReason, VersionMessage};
    use crate::{ProtocolVersion, ServiceFlags};

    fn hash(array: [u8; 32]) -> sha256d::Hash { sha256d::Hash::from_byte_array(array) }

    #[test]
    fn v1_message_header() {
        let magic = Magic::BITCOIN;
        let payload = Pong(314);

        let cmd = CommandString::try_from("pong").unwrap();
        let header = V1MessageHeader::new(magic, &payload, cmd);

        let target_header = V1MessageHeader {
            magic: Magic::BITCOIN,
            command: CommandString::try_from("pong").unwrap(),
            length: 8,
            checksum: [198, 34, 189, 120],
        };
        assert_eq!(header, target_header);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn full_round_ser_der_raw_network_message() {
        let version_msg: VersionMessage = encoding::decode_from_slice(&hex!("721101000100000000000000e6e0845300000000010000000000000000000000000000000000ffff0000000000000100000000000000fd87d87eeb4364f22cf54dca59412db7208d47d920cffce83ee8102f5361746f7368693a302e392e39392f2c9f040001")).unwrap();
        let tx: Transaction = encoding::decode_from_slice(&hex!("0100000001a15d57094aa7a21a28cb20b59aab8fc7d1149a3bdbcddba9c622e4f5f6a99ece010000006c493046022100f93bb0e7d8db7bd46e40132d1f8242026e045f03a0efe71bbb8e3f475e970d790221009337cd7f1f929f00cc6ff01f03729b069a7c21b59b1736ddfee5db5946c5da8c0121033b9b137ee87d5a812d6f506efdd37f0affa7ffc310711c06c7f3e097c9447c52ffffffff0100e1f505000000001976a9140389035a9225b3839e2bbf32d826a1e222031fd888ac00000000")).unwrap();
        let block: Block = encoding::decode_from_slice(&hex!("00608e2e094d41aecfbcbf8fe70cb60be57516b07db1bafee4c4de5dad760000000000004aec16eab3be95abe9c54e01cf850c14b8c5cad1bc6b2e73e811db5d5998ada404503e66fcff031b4ebd99d701010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff3402983a000404503e6604f1f617271083bc3d6600000000000000000007bb1b0a636b706f6f6c0d506f72746c616e642e484f444cffffffff0200f2052a010000001976a9142ce72b25fe97b52638c199acfaa5e3891ddfed5b88ac0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000")).unwrap();
        let header: block::Header = encoding::decode_from_slice(&hex!("010000004ddccd549d28f385ab457e98d1b11ce80bfea2c5ab93015ade4973e400000000bf4473e53794beae34e64fccc471dace6ae544180816f89591894e0f417a914cd74d6e49ffff001d323b3a7b")).unwrap();
        let script = &hex!("1976a91431a420903c05a0a7de2de40c9f02ebedbacdc17288ac");
        let merkle_block: MerkleBlock = encoding::decode_from_slice(&hex!("0100000079cda856b143d9db2c1caff01d1aecc8630d30625d10e8b4b8b0000000000000b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f196367291b4d4c86041b8fa45d630100000001b50cc069d6a3e33e3ff84a5c41d9d3febe7c770fdcc96b2c3ff60abe184f19630101")).unwrap();
        let cmptblock = encoding::decode_from_slice(&hex!("00000030d923ad36ff2d955abab07f8a0a6e813bc6e066b973e780c5e36674cad5d1cd1f6e265f2a17a0d35cbe701fe9d06e2c6324cfe135f6233e8b767bfa3fb4479b71115dc562ffff7f2006000000000000000000000000010002000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0302ee00ffffffff0100f9029500000000015100000000")).unwrap();
        let blocktxn = encoding::decode_from_slice(&hex!("2e93c0cff39ff605020072d96bc3a8d20b8447e294d08092351c8583e08d9b5a01020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff0402dc0000ffffffff0200f90295000000001976a9142b4569203694fc997e13f2c0a1383b9e16c77a0d88ac0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000")).unwrap();

        let msgs = [
            NetworkMessage::Version(version_msg),
            NetworkMessage::Verack,
            NetworkMessage::Addr(AddrPayload(vec![AddrV1Message {
                time: 45,
                address: Address::new(&([123, 255, 000, 100], 833).into(), ServiceFlags::NETWORK),
            }])),
            NetworkMessage::Inv(InventoryPayload(vec![Inventory::Block(
                BlockHash::from_byte_array(hash([8u8; 32]).to_byte_array()),
            )])),
            NetworkMessage::GetData(InventoryPayload(vec![Inventory::Transaction(
                Txid::from_byte_array(hash([45u8; 32]).to_byte_array()),
            )])),
            NetworkMessage::NotFound(InventoryPayload(vec![Inventory::Error([0u8; 32])])),
            NetworkMessage::GetBlocks(GetBlocksMessage {
                version: ProtocolVersion::from_nonstandard(70001),
                locator_hashes: BlockLocator::from(vec![
                    BlockHash::from_byte_array(hash([1u8; 32]).to_byte_array()),
                    BlockHash::from_byte_array(hash([4u8; 32]).to_byte_array()),
                ]),
                stop_hash: BlockHash::from_byte_array(hash([5u8; 32]).to_byte_array()),
            }),
            NetworkMessage::GetHeaders(GetHeadersMessage {
                version: ProtocolVersion::from_nonstandard(70001),
                locator_hashes: BlockLocator::from(vec![
                    BlockHash::from_byte_array(hash([10u8; 32]).to_byte_array()),
                    BlockHash::from_byte_array(hash([40u8; 32]).to_byte_array()),
                ]),
                stop_hash: BlockHash::from_byte_array(hash([50u8; 32]).to_byte_array()),
            }),
            NetworkMessage::MemPool,
            NetworkMessage::Tx(tx),
            NetworkMessage::Block(block),
            NetworkMessage::Headers(HeadersMessage(vec![NetworkHeader { header, length: 0 }])),
            NetworkMessage::SendHeaders,
            NetworkMessage::GetAddr,
            NetworkMessage::Ping(Ping(15)),
            NetworkMessage::Pong(Pong(23)),
            NetworkMessage::MerkleBlock(merkle_block),
            NetworkMessage::FilterLoad(FilterLoad {
                filter: hex!("03614e9b050000000000000001").to_vec(),
                hash_funcs: 1,
                tweak: 2,
                flags: BloomFlags::All,
            }),
            NetworkMessage::FilterAdd(FilterAdd { data: script.to_vec() }),
            NetworkMessage::FilterAdd(FilterAdd {
                data: hash([29u8; 32]).as_byte_array().to_vec(),
            }),
            NetworkMessage::FilterClear,
            NetworkMessage::GetCFilters(GetCFilters {
                filter_type: 2,
                start_height: BlockHeight::from(52),
                stop_hash: BlockHash::from_byte_array(hash([42u8; 32]).to_byte_array()),
            }),
            NetworkMessage::CFilter(CFilter {
                filter_type: 7,
                block_hash: BlockHash::from_byte_array(hash([25u8; 32]).to_byte_array()),
                filter: vec![1, 2, 3],
            }),
            NetworkMessage::GetCFHeaders(GetCFHeaders {
                filter_type: 4,
                start_height: BlockHeight::from(102),
                stop_hash: BlockHash::from_byte_array(hash([47u8; 32]).to_byte_array()),
            }),
            NetworkMessage::CFHeaders(CFHeaders {
                filter_type: 13,
                stop_hash: BlockHash::from_byte_array(hash([53u8; 32]).to_byte_array()),
                previous_filter_header: FilterHeader::from_byte_array(
                    hash([12u8; 32]).to_byte_array(),
                ),
                filter_hashes: vec![
                    FilterHash::from_byte_array(hash([4u8; 32]).to_byte_array()),
                    FilterHash::from_byte_array(hash([12u8; 32]).to_byte_array()),
                ],
            }),
            NetworkMessage::GetCFCheckpt(GetCFCheckpt {
                filter_type: 17,
                stop_hash: BlockHash::from_byte_array(hash([25u8; 32]).to_byte_array()),
            }),
            NetworkMessage::CFCheckpt(CFCheckpt {
                filter_type: 27,
                stop_hash: BlockHash::from_byte_array(hash([77u8; 32]).to_byte_array()),
                filter_headers: vec![
                    FilterHeader::from_byte_array(hash([3u8; 32]).to_byte_array()),
                    FilterHeader::from_byte_array(hash([99u8; 32]).to_byte_array()),
                ],
            }),
            NetworkMessage::Alert(Alert::final_alert()),
            NetworkMessage::Reject(Reject {
                message: "Test reject".into(),
                ccode: RejectReason::Duplicate,
                reason: "Cause".into(),
                hash: hash([255u8; 32]),
            }),
            NetworkMessage::FeeFilter(FeeFilter::from(FeeRate::from_sat_per_vb_u32(1))),
            NetworkMessage::WtxidRelay,
            NetworkMessage::AddrV2(AddrV2Payload(vec![AddrV2Message {
                addr: AddrV2::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
                port: 0,
                services: ServiceFlags::NONE,
                time: 0,
            }])),
            NetworkMessage::SendAddrV2,
            NetworkMessage::CmpctBlock(cmptblock),
            NetworkMessage::GetBlockTxn(BlockTransactionsRequest::from_indices_unchecked(
                BlockHash::from_byte_array(hash([11u8; 32]).to_byte_array()),
                vec![0, 1, 2, 3, 10, 3002],
            )),
            NetworkMessage::BlockTxn(blocktxn),
            NetworkMessage::SendCmpct(SendCmpct { send_compact: true, version: 8333 }),
            NetworkMessage::SendTxRcnCl(SendTxRcnCl::from_salt(224)),
            NetworkMessage::Feature(Feature {
                feature_id: "featureid".parse().unwrap(),
                feature_data: FeatureData::new(Vec::new()).unwrap(),
            }),
        ];

        for msg in &msgs {
            let raw_msg = V1NetworkMessage::new(Magic::from_bytes([57, 0, 0, 0]), msg.clone());
            // V1 messages via encoding traits.
            let encoded = encoding::encode_to_vec(&raw_msg);
            let decoded = encoding::decode_from_slice::<V1NetworkMessage>(&encoded).unwrap();
            assert_eq!(decoded, raw_msg);

            // V2 messages via encoding traits
            let v2_msg = V2NetworkMessage::new(msg.clone());

            let v2_encoded = encoding::encode_to_vec(&v2_msg);
            let v2_decoded = encoding::decode_from_slice::<V2NetworkMessage>(&v2_encoded).unwrap();
            assert_eq!(v2_decoded, v2_msg);
        }
    }

    #[test]
    fn commandstring() {
        // Test converting.
        assert_eq!(CommandString::try_from("AndrewAndrew").unwrap().as_ref(), "AndrewAndrew");
        assert!(CommandString::try_from("AndrewAndrewA").is_err());

        // Test serializing.
        let cs = CommandString::try_from("Andrew").unwrap();
        assert_eq!(
            encoding::encode_to_vec(&cs),
            [0x41u8, 0x6e, 0x64, 0x72, 0x65, 0x77, 0, 0, 0, 0, 0, 0]
        );

        // Test deserializing
        let cs: Result<CommandString, _> =
            encoding::decode_from_slice(&[0x41u8, 0x6e, 0x64, 0x72, 0x65, 0x77, 0, 0, 0, 0, 0, 0]);
        assert!(cs.is_ok());
        assert_eq!(cs.as_ref().unwrap().to_string(), "Andrew".to_owned());
        assert_eq!(cs.unwrap(), CommandString::try_from("Andrew").unwrap());

        // Test that a null ascii char cannot precede a non-null char.
        let cs: Result<CommandString, _> =
            encoding::decode_from_slice(&[0, 0x41u8, 0x6e, 0x64, 0, 0x72, 0x65, 0x77, 0, 0, 0, 0]);
        assert!(cs.is_err());
        assert!(CommandString::try_from("And\0rew").is_err());

        // Invalid CommandString, must be ASCII
        assert!(encoding::decode_from_slice::<CommandString>(&[
            0, 0x41u8, 0x6e, 0xa4, 0, 0x72, 0x65, 0x77, 0, 0, 0, 0
        ])
        .is_err());

        // Invalid CommandString, must be 12 bytes
        assert!(encoding::decode_from_slice::<CommandString>(&[
            0x41u8, 0x6e, 0x64, 0x72, 0x65, 0x77, 0, 0, 0, 0, 0
        ])
        .is_err());

        let s = "\u{1F980}";
        assert!(CommandString::try_from(s).is_err());

        let empty_buf = [0; 12];
        assert!(!CommandString::contains_interior_null(empty_buf));

        let full_buf = [1; 12];
        assert!(!CommandString::contains_interior_null(full_buf));
    }

    #[test]
    #[rustfmt::skip]
    fn serialize_verack() {
        assert_eq!(encoding::encode_to_vec(&V1NetworkMessage::new(Magic::BITCOIN, NetworkMessage::Verack)),
                       [0xf9, 0xbe, 0xb4, 0xd9, 0x76, 0x65, 0x72, 0x61,
                        0x63, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x5d, 0xf6, 0xe0, 0xe2]);
    }

    #[test]
    fn serialize_v2_verack() {
        assert_eq!(
            encoding::encode_to_vec(&V2NetworkMessage::new(NetworkMessage::Verack)),
            [
                0x00, // Full command encoding flag.
                0x76, 0x65, 0x72, 0x61, 0x63, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]
        );
    }

    #[test]
    fn roundtrip_encode_decode_ping() {
        let ping = Ping(314);
        let encoded_ping = encoding::encode_to_vec(&ping);
        let decoded_ping = encoding::decode_from_slice::<Ping>(&encoded_ping).unwrap();
        assert_eq!(decoded_ping, ping);
    }

    #[test]
    fn roundtrip_encode_decode_pong() {
        let pong = Pong(314);
        let encoded_pong = encoding::encode_to_vec(&pong);
        let decoded_pong = encoding::decode_from_slice::<Pong>(&encoded_pong).unwrap();
        assert_eq!(decoded_pong, pong);
    }

    #[test]
    fn pong_from_ping_constructors() {
        let ping = Ping::new(314);
        let pong = Pong::from_ping(&ping);
        assert_eq!(pong.0, 314);
    }

    #[test]
    #[rustfmt::skip]
    fn serialize_mempool() {
        assert_eq!(encoding::encode_to_vec(&V1NetworkMessage::new(Magic::BITCOIN, NetworkMessage::MemPool)),
                       [0xf9, 0xbe, 0xb4, 0xd9, 0x6d, 0x65, 0x6d, 0x70,
                        0x6f, 0x6f, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x5d, 0xf6, 0xe0, 0xe2]);
    }

    #[test]
    fn serialize_v2_mempool() {
        assert_eq!(
            encoding::encode_to_vec(&V2NetworkMessage::new(NetworkMessage::MemPool)),
            [
                0x0F, // MemPool command short ID
            ]
        );
    }

    #[test]
    #[rustfmt::skip]
    fn serialize_getaddr() {
        assert_eq!(encoding::encode_to_vec(&V1NetworkMessage::new(Magic::BITCOIN, NetworkMessage::GetAddr)),
                       [0xf9, 0xbe, 0xb4, 0xd9, 0x67, 0x65, 0x74, 0x61,
                        0x64, 0x64, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x5d, 0xf6, 0xe0, 0xe2]);
    }

    #[test]
    fn serialize_v2_getaddr() {
        assert_eq!(
            encoding::encode_to_vec(&V2NetworkMessage::new(NetworkMessage::GetAddr)),
            [
                0x00, // Full command encoding flag.
                0x67, 0x65, 0x74, 0x61, 0x64, 0x64, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]
        );
    }

    #[test]
    fn deserialize_getaddr() {
        #[rustfmt::skip]
        let msg = encoding::decode_from_slice(&[
            0xf9, 0xbe, 0xb4, 0xd9, 0x67, 0x65, 0x74, 0x61,
            0x64, 0x64, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x5d, 0xf6, 0xe0, 0xe2
        ]);
        assert!(msg.is_ok());
        let msg: V1NetworkMessage = msg.unwrap();

        let preimage = V1NetworkMessage::new(Magic::BITCOIN, NetworkMessage::GetAddr);
        assert_eq!(preimage.magic(), msg.magic());
        assert_eq!(preimage.payload, msg.payload);
    }

    #[test]
    fn deserialize_v2_getaddr() {
        let msg = encoding::decode_from_slice(&[
            0x00, // Full command encoding flag
            0x67, 0x65, 0x74, 0x61, 0x64, 0x64, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        assert!(msg.is_ok());
        let msg: V2NetworkMessage = msg.unwrap();

        let preimage = V2NetworkMessage::new(NetworkMessage::GetAddr);
        assert_eq!(preimage, msg);
    }

    #[test]
    fn deserialize_version() {
        #[rustfmt::skip]
        let msg = encoding::decode_from_slice::<V1NetworkMessage>(&[
            0xf9, 0xbe, 0xb4, 0xd9, 0x76, 0x65, 0x72, 0x73,
            0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x66, 0x00, 0x00, 0x00, 0xbe, 0x61, 0xb8, 0x27,
            0x7f, 0x11, 0x01, 0x00, 0x0d, 0x04, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xf0, 0x0f, 0x4d, 0x5c,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
            0x5b, 0xf0, 0x8c, 0x80, 0xb4, 0xbd, 0x0d, 0x04,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xfa, 0xa9, 0x95, 0x59, 0xcc, 0x68, 0xa1, 0xc1,
            0x10, 0x2f, 0x53, 0x61, 0x74, 0x6f, 0x73, 0x68,
            0x69, 0x3a, 0x30, 0x2e, 0x31, 0x37, 0x2e, 0x31,
            0x2f, 0x93, 0x8c, 0x08, 0x00, 0x01
        ]);

        assert!(msg.is_ok());
        let msg = msg.unwrap();
        assert_eq!(*msg.magic(), Magic::BITCOIN);
        if let NetworkMessage::Version(version_msg) = msg.payload {
            assert_eq!(version_msg.version, ProtocolVersion::INVALID_CB_NO_BAN_VERSION);
            assert_eq!(
                version_msg.services,
                ServiceFlags::NETWORK
                    | ServiceFlags::BLOOM
                    | ServiceFlags::WITNESS
                    | ServiceFlags::NETWORK_LIMITED
            );
            assert_eq!(version_msg.timestamp, 1_548_554_224);
            assert_eq!(version_msg.nonce, 13_952_548_347_456_104_954);
            assert_eq!(version_msg.user_agent.to_string(), "/Satoshi:0.17.1/");
            assert_eq!(version_msg.start_height, 560_275);
            assert!(version_msg.relay);
        } else {
            panic!("wrong message type");
        }
    }

    #[test]
    fn deserialize_v2_version() {
        #[rustfmt::skip]
        let msg = encoding::decode_from_slice::<V2NetworkMessage>(&[
            0x00, // Full command encoding flag
            0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x00, 0x00, // "version" command
            0x7f, 0x11, 0x01, 0x00, // version: 70015
            0x0d, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // services
            0xf0, 0x0f, 0x4d, 0x5c, 0x00, 0x00, 0x00, 0x00, // timestamp: 1_548_554_224
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // receiver services: NONE
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x5b, 0xf0, 0x8c, 0x80, 0xb4, 0xbd, // addr_recv
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // sender services: NONE
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // addr_from
            0xfa, 0xa9, 0x95, 0x59, 0xcc, 0x68, 0xa1, 0xc1, // nonce
            0x10, 0x2f, 0x53, 0x61, 0x74, 0x6f, 0x73, 0x68, 0x69, 0x3a, 0x30, 0x2e, 0x31, 0x37, 0x2e, 0x31, 0x2f, // user_agent: "/Satoshi:0.17.1/"
            0x93, 0x8c, 0x08, 0x00, // start_height: 560_275
            0x01 // relay: true
        ]).unwrap();

        if let NetworkMessage::Version(version_msg) = msg.payload {
            assert_eq!(version_msg.version, ProtocolVersion::INVALID_CB_NO_BAN_VERSION);
            assert_eq!(
                version_msg.services,
                ServiceFlags::NETWORK
                    | ServiceFlags::BLOOM
                    | ServiceFlags::WITNESS
                    | ServiceFlags::NETWORK_LIMITED
            );
            assert_eq!(version_msg.timestamp, 1_548_554_224);
            assert_eq!(version_msg.nonce, 13_952_548_347_456_104_954);
            assert_eq!(version_msg.user_agent.to_string(), "/Satoshi:0.17.1/");
            assert_eq!(version_msg.start_height, 560_275);
            assert!(version_msg.relay);
        } else {
            panic!("wrong message type");
        }
    }

    #[test]
    fn deserialize_partial_message() {
        #[rustfmt::skip]
        let data: [u8; 128] = [
            0xf9, 0xbe, 0xb4, 0xd9, 0x76, 0x65, 0x72, 0x73,
            0x69, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x66, 0x00, 0x00, 0x00, 0xbe, 0x61, 0xb8, 0x27,
            0x7f, 0x11, 0x01, 0x00, 0x0d, 0x04, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xf0, 0x0f, 0x4d, 0x5c,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
            0x5b, 0xf0, 0x8c, 0x80, 0xb4, 0xbd, 0x0d, 0x04,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xfa, 0xa9, 0x95, 0x59, 0xcc, 0x68, 0xa1, 0xc1,
            0x10, 0x2f, 0x53, 0x61, 0x74, 0x6f, 0x73, 0x68,
            0x69, 0x3a, 0x30, 0x2e, 0x31, 0x37, 0x2e, 0x31,
            0x2f, 0x93, 0x8c, 0x08, 0x00, 0x01, 0x00, 0x00
        ];
        let msg = encoding::decode_from_slice_unbounded::<V1NetworkMessage>(&mut data.as_ref());
        assert!(msg.is_ok());

        let msg = msg.unwrap();
        assert_eq!(encoding::encode_to_vec(&msg).len(), data.to_vec().len() - 2);
        assert_eq!(*msg.magic(), Magic::BITCOIN);
        if let NetworkMessage::Version(version_msg) = msg.payload {
            assert_eq!(version_msg.version, ProtocolVersion::INVALID_CB_NO_BAN_VERSION);
            assert_eq!(
                version_msg.services,
                ServiceFlags::NETWORK
                    | ServiceFlags::BLOOM
                    | ServiceFlags::WITNESS
                    | ServiceFlags::NETWORK_LIMITED
            );
            assert_eq!(version_msg.timestamp, 1_548_554_224);
            assert_eq!(version_msg.nonce, 13_952_548_347_456_104_954);
            assert_eq!(version_msg.user_agent.to_string(), "/Satoshi:0.17.1/");
            assert_eq!(version_msg.start_height, 560_275);
            assert!(version_msg.relay);
        } else {
            panic!("wrong message type");
        }
    }

    #[test]
    fn headers_message() {
        let block_900_000 = encoding::decode_from_slice::<block::Header>(
            &hex!("00a0ab20247d4d9f582f9750344cdf62c46d81d046be960340960100000000000000000070f96945530651135839d8adc3f40e595118ec74c7ad81a3d17bb022e554fb0c937f4268743702177ad05f92")
        ).unwrap();
        let block_900_001 = encoding::decode_from_slice::<block::Header>(
            &hex!("00e000208a96960d6d1ca4ee4a283fd83da309b8d5d2bfed380501000000000000000000371c9ffd63d75fb36c57d58eb842d23c0e7ec049daf16d94cc38805c346e9d52e880426874370217973dc83b")
        ).unwrap();
        let block_900_002 = encoding::decode_from_slice::<block::Header>(
            &hex!("0400ff3ffc834fac4e1eb2ae41f1f9776e0f8e24a6090603ffa8010000000000000000002efba7e7280aa60f0a650f29e30332d52e11af57bc58cc6e71f343851f016c676182426874370217e3615653")
        ).unwrap();
        let header_900_000 = NetworkHeader { header: block_900_000, length: 0 };
        let header_900_001 = NetworkHeader { header: block_900_001, length: 0 };
        let header_900_002 = NetworkHeader { header: block_900_002, length: 0 };
        let headers_message = HeadersMessage(vec![header_900_000, header_900_001, header_900_002]);
        assert!(headers_message.is_connected());
    }

    #[test]
    fn network_header_decode_transaction_count() {
        let header: Header = encoding::decode_from_slice(
            &hex!("00a0ab20247d4d9f582f9750344cdf62c46d81d046be960340960100000000000000000070f96945530651135839d8adc3f40e595118ec74c7ad81a3d17bb022e554fb0c937f4268743702177ad05f92"),
        ).unwrap();
        let network_header = NetworkHeader::from_header(header);
        let mut bytes = encoding::encode_to_vec(&network_header);
        assert_eq!(bytes.len(), 81);
        assert_eq!(encoding::decode_from_slice::<NetworkHeader>(&bytes).unwrap(), network_header);

        for length in [1, 255] {
            bytes[80] = length;
            let err = encoding::decode_from_slice::<NetworkHeader>(&bytes).unwrap_err();
            assert!(matches!(
                err,
                encoding::DecodeError::Parse(NetworkHeaderDecoderError(
                    NetworkHeaderDecoderErrorInner::InvalidTransactionCount(count)
                )) if count == length
            ));
        }

        // Both a truncated header and a missing transaction count must still fail.
        for len in [79, 80] {
            let err = encoding::decode_from_slice::<NetworkHeader>(&bytes[..len]).unwrap_err();
            assert!(matches!(
                err,
                encoding::DecodeError::Parse(NetworkHeaderDecoderError(
                    NetworkHeaderDecoderErrorInner::Decode(_)
                ))
            ));
        }
    }

    #[test]
    fn headers_message_decode_transaction_count() {
        let header: Header = encoding::decode_from_slice(
            &hex!("00a0ab20247d4d9f582f9750344cdf62c46d81d046be960340960100000000000000000070f96945530651135839d8adc3f40e595118ec74c7ad81a3d17bb022e554fb0c937f4268743702177ad05f92"),
        ).unwrap();

        for length in [0, 1, 255] {
            // Keep the first entry valid to check validation of subsequent entries too.
            let headers = HeadersMessage(vec![
                NetworkHeader::from_header(header),
                NetworkHeader { header, length },
            ]);
            let bytes = encoding::encode_to_vec(&headers);
            assert_eq!(encoding::decode_from_slice::<HeadersMessage>(&bytes).is_ok(), length == 0);

            let payload = NetworkMessage::Headers(headers);
            let v1 = V1NetworkMessage::new(Magic::BITCOIN, payload.clone());
            let bytes = encoding::encode_to_vec(&v1);
            assert_eq!(
                encoding::decode_from_slice::<V1NetworkMessage>(&bytes).is_ok(),
                length == 0
            );

            let v2 = V2NetworkMessage::new(payload);
            let bytes = encoding::encode_to_vec(&v2);
            assert_eq!(
                encoding::decode_from_slice::<V2NetworkMessage>(&bytes).is_ok(),
                length == 0
            );
        }
    }

    #[test]
    fn network_message_decode() {
        use encoding::Decoder;

        let data = hex!("010101010101");

        let mut decoder =
            NetworkMessageDecoder::from_command(CommandString::try_from("unknown").unwrap());
        let _ = decoder.push_bytes(&mut data.as_slice());
        let decoded = decoder.end().unwrap();

        let enc = encoding::encode_to_vec(&decoded);
        assert_eq!(data.as_slice(), enc.as_slice());
    }

    #[test]
    fn fee_filter_decode_edge_cases() {
        let max_money = primitives::Amount::MAX.to_sat();

        // 0 to Amount::MAX is valid
        let bytes = 0u64.to_le_bytes();
        assert_eq!(
            encoding::decode_from_slice::<FeeFilter>(&bytes).unwrap(),
            FeeFilter(FeeRate::ZERO)
        );
        let bytes = max_money.to_le_bytes();
        let max_feerate = FeeFilter(FeeRate::from_sat_per_kvb(Amount::MAX.to_sat()).unwrap());
        assert_eq!(encoding::decode_from_slice::<FeeFilter>(&bytes).unwrap(), max_feerate);

        // Invalid cases
        let bytes = (max_money + 1).to_le_bytes();
        assert!(matches!(
            encoding::decode_from_slice::<FeeFilter>(&bytes).unwrap_err(),
            encoding::DecodeError::Parse(FeeFilterDecoderError::InvalidFeeRate(_)),
        ));
        let bytes = u64::MAX.to_le_bytes();
        assert!(matches!(
            encoding::decode_from_slice::<FeeFilter>(&bytes).unwrap_err(),
            encoding::DecodeError::Parse(FeeFilterDecoderError::InvalidFeeRate(_)),
        ));
    }

    #[test]
    fn command_string_encoder() {
        use encoding::{Encode as _, ExactSizeEncoder as _};

        let cmd = CommandString::try_from("version").unwrap();
        let expected_bytes: [u8; 12] = [b'v', b'e', b'r', b's', b'i', b'o', b'n', 0, 0, 0, 0, 0];

        let mut encoder = cmd.encoder();
        assert_eq!(encoder.len(), expected_bytes.len());

        let encoded = encoding::drain_to_vec(&mut encoder);
        assert_eq!(encoded, expected_bytes);
    }

    #[test]
    #[rustfmt::skip]
    fn sendcmpct_v1_network_message_with_invalid_mode_bit() {
        // Wire data has a non-canonical `send_compact` (0x12 instead of 0x01 or 0).
        let raw_msg = [
            0xf9, 0xbe, 0xb4, 0xd9,
            0x73, 0x65, 0x6e, 0x64, 0x63, 0x6d, 0x70, 0x63, 0x74, 0x00, 0x00, 0x00,
            0x09, 0x00, 0x00, 0x00,
            0xf9, 0x9c, 0x95, 0x43,
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0c, // Mode byte (0x12)
        ];

        let msg = encoding::decode_from_slice::<V1NetworkMessage>(&raw_msg);
        assert!(msg.is_err());
    }

    #[test]
    #[rustfmt::skip] // Keep readable byte layout with comments.
    fn v1_message_rejects_invalid_checksum_with_noncanonical_encoding() {
        // Derived from a fuzzer crash case, a SendCmpct message with a non-canonical
        // boolean encoding (`0x0c` instead of `0x01`) and an invalid checksum.
        // The decoder should validate the checksum against the raw bytes,
        // not against re-encoded bytes, so it must reject this message.
        let malformed_v1_message = [
            217, 173, 255, 0, // Network magic.
            115, 101, 110, 100, 99, 109, 112, 99, 116, 0, 0, 0, // `sendcmpct\0\0\0`
            9, 0, 0, 0, // Length is 9 bytes.
            23, 43, 230, 232, // Invalid checksum against payload, but valid against re-encoded payload.
            12, 12, 12, 218, 12, 14, 12, 226, 0, // Payload with non-canonical bool `0x0c`.
        ];

        encoding::decode_from_slice::<V1NetworkMessage>(&malformed_v1_message)
            .expect_err("Message with invalid payload checksum should be rejected");
    }

    #[test]
    fn v1_decoder_clamps_to_header_payload_length() {
        // The V1 decoder must clamp input to the header's
        // declared payload_len, preventing the inner payload decoder from
        // consuming bytes past the boundary.

        // Encode a valid V1 ping (8-byte payload), then tamper the header to
        // declare payload_len=0. The Ping decoder needs 8 bytes for a u64
        // nonce; the clamp must prevent it from consuming any of them.
        let msg = V1NetworkMessage::new(Magic::BITCOIN, NetworkMessage::Ping(Ping(42)));
        let mut raw = encoding::encode_to_vec(&msg);

        // Overwrite payload_len (bytes 16..20) from 8 to 0.
        raw[16..20].copy_from_slice(&0u32.to_le_bytes());
        // Recompute checksum (bytes 20..24) over the empty declared payload.
        let checksum = sha256d::Hash::hash(&[]).to_byte_array();
        raw[20..24].copy_from_slice(&checksum[..4]);

        let mut decoder = V1NetworkMessageDecoder::default();
        let mut bytes: &[u8] = &raw;
        let _ = decoder.push_bytes(&mut bytes);

        // Only the 24-byte header may be consumed; the 8-byte ping payload
        // must remain unconsumed past the payload_len=0 boundary.
        assert_eq!(
            bytes.len(),
            8,
            "decoder left {} bytes unconsumed, expected 8 (ping payload)",
            bytes.len()
        );
    }

    #[test]
    fn v2_unknown_message_roundtrip() {
        let cmd = CommandString::try_from("somecmd").unwrap();
        let payload = vec![1, 2, 3, 4, 5];
        let msg = V2NetworkMessage::new(NetworkMessage::Unknown { command: cmd, payload });
        let encoded = encoding::encode_to_vec(&msg);
        let decoded = encoding::decode_from_slice::<V2NetworkMessage>(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn unknown_payload_rejects_over_max_msg_size() {
        let cmd = CommandString::try_from("somecmd").unwrap();
        let mut decoder = NetworkMessageDecoder::Unknown { command: cmd, buffer: Vec::new() };

        // Exactly at the limit is accepted.
        let bytes_at_limit = vec![0u8; MAX_MSG_SIZE];
        let mut bytes: &[u8] = &bytes_at_limit;
        assert!(decoder.push_bytes(&mut bytes).is_ok());
        assert!(bytes.is_empty());

        // One byte past the limit must fail.
        let mut bytes: &[u8] = &[0u8; 1];
        assert!(decoder.push_bytes(&mut bytes).is_err());

        // A fresh decoder at the exact limit should buffer and complete.
        let cmd2 = CommandString::try_from("cmd2").unwrap();
        let mut decoder2 = NetworkMessageDecoder::Unknown { command: cmd2, buffer: Vec::new() };
        let exact_bytes = vec![0u8; MAX_MSG_SIZE];
        let mut bytes2: &[u8] = &exact_bytes;
        assert!(decoder2.push_bytes(&mut bytes2).is_ok());
        let msg = decoder2.end().unwrap();
        match msg {
            NetworkMessage::Unknown { payload, .. } => assert_eq!(payload.len(), MAX_MSG_SIZE),
            _ => panic!("wrong message variant"),
        }
    }
}
