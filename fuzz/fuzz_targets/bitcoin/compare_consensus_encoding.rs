#![cfg_attr(fuzzing, no_main)]
#![cfg_attr(not(fuzzing), allow(unused))]

//! Fuzz target comparing consensus encoding between bitcoin 0.32 and master.
//!
//! This fuzz target compares the consensus encoding produced by `bitcoin_consensus_encoding::encode_to_vec`
//! in master branch with `bitcoin::consensus::encode::serialize` from bitcoin 0.32 for all shared types.

use bitcoin_consensus_encoding::{check_encode, decode_from_slice, Decoder};
use libfuzzer_sys::fuzz_target;

#[cfg(not(fuzzing))]
fn main() {}

/// Walk the `std::error::Error` source chain looking for a known decoder divergence.
///
/// Returns `true` if the error chain contains any of the following known cases where
/// the new decoder is stricter than the old bitcoin 0.32 decoder:
///
/// - `OutOfRangeError`: The new `AmountDecoder` validates the decoded value against
///   `Amount::MAX`; the old decoder accepted any `u64`. Affects all types that encode
///   an `Amount` anywhere in their structure (`TxOut`, `Transaction`, `Block`, …).
///
/// - `CommandStringDecoderError::NotAscii`: The new `CommandString` decoder rejects
///   non-ASCII bytes; the old decoder accepted them silently.
///
/// - `LengthPrefixExceedsMaxError`: The new decoders cap collection lengths at
///   `0x2_000_000`; the old decoders only rejected values above `u64::MAX`.
///
/// - `TransactionDecoderError` with "no outputs" or "sum of output values": The new
///   `TransactionDecoder` rejects zero-output transactions and transactions whose output
///   values sum to more than `MAX_MONEY`; the old decoder accepted both.
fn is_known_decoder_divergence(err: &(dyn std::error::Error + 'static)) -> bool {
    use bitcoin::blockdata::transaction::TransactionDecoderError;
    use bitcoin_consensus_encoding::LengthPrefixExceedsMaxError;
    use p2p::message::error::CommandStringDecoderError;

    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if e.downcast_ref::<bitcoin::amount::OutOfRangeError>().is_some() {
            return true;
        }
        if matches!(
            e.downcast_ref::<CommandStringDecoderError>(),
            Some(CommandStringDecoderError::NotAscii)
        ) {
            return true;
        }
        if e.downcast_ref::<LengthPrefixExceedsMaxError>().is_some() {
            return true;
        }
        if e.downcast_ref::<TransactionDecoderError>().is_some_and(|e| {
            let s = e.to_string();
            s == "transaction has no outputs"
                || s.starts_with("sum of output values ")
                || s.starts_with("duplicate input")
                || s.starts_with("null prevout in non-coinbase transaction")
                || s.starts_with("coinbase scriptSig too")
        }) {
            return true;
        }
        current = e.source();
    }
    false
}

/// Helper macro to compare encoding between old and new implementations for a type.
///
/// Takes raw bytes, deserialises using the old bitcoin crate, then encodes with both
/// implementations and compares the results.
macro_rules! compare_encoding {
    // Simple path for top-level types
    ($data:expr, $ty:ident) => {
        compare_encoding!($data, bitcoin::$ty, bitcoin_0_32::$ty);
    };

    // Types in submodules need this because we can't easily concatenate crate prefixes.
    ($data:expr, $new_ty:ty, $old_ty:ty) => {{
        // Try to deserialise using both bitcoin crates. Skip if it can't be deserialised
        let old_result: Result<$old_ty, _> = bitcoin_0_32::consensus::encode::deserialize($data);
        let new_result: Result<$new_ty, _> = decode_from_slice($data);

        match (old_result, new_result) {
            (Ok(old_obj), Ok(new_obj)) => {
                // Encode with old bitcoin and then compare against new encoding
                let old_encoded = bitcoin_0_32::consensus::encode::serialize(&old_obj);
                // Uncomment the following two lines if you need to see the difference
                // in serialisation.
                // let new_encoded = bitcoin_consensus_encoding::encode_to_vec(&new_obj);
                // assert_eq!(old_encoded, new_encoded);
                check_encode(&new_obj, &old_encoded);
            }
            (Ok(old_obj), Err(ref err)) =>
                if !is_known_decoder_divergence(err) {
                    panic!("Decoded with old decoder only: {:?}, {:?} {:?}", $data, old_obj, err);
                },
            (Err(err), Ok(new_obj)) => {
                panic!("Decoded with new decoder only: {:?}, {:?} {:?}", $data, new_obj, err);
            }
            (_, _) => {}
        }
    }};
}

/// Reads a compact-size integer from the front of `data`, advancing `data` past it.
fn read_compact_size(data: &mut &[u8]) -> Option<u64> {
    let mut decoder = bitcoin::encoding::CompactSizeU64Decoder::new();
    decoder.push_bytes(data).ok()?;
    decoder.end().ok()
}

/// Returns `true` if `data`, interpreted as an `AddrV2Message`, should be skipped.
///
/// `AddrV2Message` is encoded as: `time(u32) || services(compact-size u64) || AddrV2`.
/// The AddrV2 network_id follows the variable-length services field, so a fixed offset check is wrong.
///
/// Skips if:
/// - The AddrV2 network_id is 0x03 (TorV2), which was removed in bitcoin 0.33+.
/// - The services field is greater than 0x0200_0000, which the old decoder does not support.
fn addrv2_message_should_skip(data: &[u8]) -> bool {
    (|| -> Option<bool> {
        let mut rest = data.get(4..)?; // skip time (u32 LE, 4 bytes)
        let services = read_compact_size(&mut rest)?; // read services (compact-size u64)
        let network_id = *rest.first()?; // check AddrV2 network_id byte
        Some(network_id == 0x03 || services > 0x0200_0000)
    })()
    .unwrap_or(false)
}

/// Returns `true` if `err` was caused by an address that the new `AddrV2Payload` decoder ignores:
/// OnionCat and IPv4-mapped addresses sent with the IPv6 network ID, internal-in-IPv6, and CJDNS
/// outside `fc00::/8`. Bitcoin 0.32 rejects the whole payload for these addresses, so payloads
/// containing them are never compared.
fn is_ignored_addr_v2_error(err: &p2p::address::AddrV2MessageDecoderError) -> bool {
    use p2p::address::AddrV2DecoderError;

    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = source {
        if let Some(addr_err) = e.downcast_ref::<AddrV2DecoderError>() {
            return matches!(
                addr_err,
                AddrV2DecoderError::WrappedOnionCat
                    | AddrV2DecoderError::WrappedIpv4
                    | AddrV2DecoderError::InternalInIpv6
                    | AddrV2DecoderError::NotCjdns
            );
        }
        source = e.source();
    }
    false
}

/// Returns `true` if `data`, interpreted as an `AddrV2Payload` (`Vec<AddrV2Message>`),
/// contains any message that should be skipped.
///
/// Skips if any message has:
/// - A TorV2 (network_id 0x03) address, which was removed in bitcoin 0.33+.
/// - A services field greater than 0x0200_0000, which the old decoder does not support.
/// - An address ignored by the new decoder (see `is_ignored_addr_v2_error`).
fn addrv2_payload_should_skip(data: &[u8]) -> bool {
    (|| -> Option<bool> {
        let mut rest = data;
        let count = read_compact_size(&mut rest)?;
        for _ in 0..count {
            let message: p2p::address::AddrV2Message =
                match bitcoin::encoding::decode_from_slice_unbounded(&mut rest) {
                    Ok(message) => message,
                    Err(e) if is_ignored_addr_v2_error(&e) => return Some(true),
                    Err(_) => return None,
                };
            if let p2p::address::AddrV2::Unknown(addr_type, _) = message.addr {
                if addr_type == 0x03 {
                    return Some(true);
                }
            }
            if message.services.to_u64() > 0x0200_0000 {
                return Some(true);
            }
        }
        Some(false)
    })()
    .unwrap_or(false)
}

/// Returns `true` if `data` is too short for the old bitcoin 0.32 `VersionMessage` decoder.
///
/// The old decoder always requires all fields to be present. Skip inputs that end
/// before the final relay byte.
fn version_message_should_skip(data: &[u8]) -> bool {
    (|| -> Option<bool> {
        let mut rest = data.get(80..)?; // mandatory(46) + addr_from(26) + nonce(8)
        let ua_len = read_compact_size(&mut rest)? as usize; // user_agent length
                                                             // After compact-size prefix, we need: body + start_height(4) + relay(1)
        Some(rest.len() < ua_len.saturating_add(5))
    })()
    .unwrap_or(true)
}

/// Returns `true` if `V1NetworkMessage` carries a command that only the master decodes.
fn v1_network_message_should_skip(data: &[u8]) -> bool {
    const MASTER_ONLY: &[&str] = &["sendtxrcncl", "feature"];

    // A V1 header is `magic(4) || command(12) || ...`
    data.get(4..16)
        .and_then(|command| std::str::from_utf8(command).ok())
        .is_some_and(|command| MASTER_ONLY.contains(&command.trim_end_matches('\0')))
}

/// Returns `true` if `data`, interpreted as a [`Reject`] message, should be
/// skipped by the comparison fuzzer.
///
/// The old bitcoin 0.32 [`Reject`] always carries a 32‑byte hash. The new
/// [`RejectMessageType`] only carries one for `Tx` and `Block` variants.
/// Skip when the message is not `"tx"` or `"block"` (encodings will differ)
/// or when a `"tx"`/`"block"` [`Reject`] lacks the trailing hash (old decoder
/// fails while new succeeds).
fn reject_should_skip(data: &[u8]) -> bool {
    (|| -> Option<bool> {
        let mut rest = data;

        // Required message.
        let msg_len = read_compact_size(&mut rest)? as usize;
        let message = std::str::from_utf8(rest.get(..msg_len)?).ok()?;
        rest = rest.get(msg_len..)?;
        // Required ccode.
        rest = rest.get(1..)?;
        // Required reason.
        let reason_len = read_compact_size(&mut rest)? as usize;
        rest = rest.get(reason_len..)?;

        if message == "tx" || message == "block" {
            // Skip fuzzing if tx/block is missing hash.
            Some(rest.len() < 32)
        } else {
            // Skip fuzzing if not tx or block.
            Some(true)
        }
    })()
    .unwrap_or(false)
}

#[rustfmt::skip] // rustfmt butchers all of these with inconsistent newlines.
fn do_test(data: &[u8]) {
    compare_encoding!(data, Block);
    compare_encoding!(data, Transaction);
    compare_encoding!(data, TxIn);
    compare_encoding!(data, TxOut);
    compare_encoding!(data, OutPoint);
    compare_encoding!(data, Witness);
    compare_encoding!(data, Sequence);
    compare_encoding!(data, Amount);
    compare_encoding!(data, CompactTarget);
    compare_encoding!(data, BlockHash);
    compare_encoding!(data, TxMerkleNode);
    compare_encoding!(data, WitnessMerkleNode);

    compare_encoding!(data, bitcoin::block::Header, bitcoin_0_32::block::Header);
    compare_encoding!(data, bitcoin::absolute::LockTime, bitcoin_0_32::absolute::LockTime);
    compare_encoding!(data, bitcoin::block::Version, bitcoin_0_32::block::Version);
    compare_encoding!(data, bitcoin::transaction::Version, bitcoin_0_32::transaction::Version);
    compare_encoding!(data, bitcoin::taproot_primitives::TapLeafHash, bitcoin_0_32::TapLeafHash);

    // P2P types
    compare_encoding!(data, p2p::ServiceFlags, bitcoin_0_32::p2p::ServiceFlags);
    compare_encoding!(data, p2p::Magic, bitcoin_0_32::p2p::Magic);
    compare_encoding!(data, p2p::address::Address, bitcoin_0_32::p2p::address::Address);
    compare_encoding!(data, p2p::bip152::BlockTransactions, bitcoin_0_32::bip152::BlockTransactions);
    compare_encoding!(data, p2p::bip152::BlockTransactionsRequest, bitcoin_0_32::bip152::BlockTransactionsRequest);
    compare_encoding!(data, p2p::bip152::HeaderAndShortIds, bitcoin_0_32::bip152::HeaderAndShortIds);
    compare_encoding!(data, p2p::bip152::PrefilledTransaction, bitcoin_0_32::bip152::PrefilledTransaction);
    compare_encoding!(data, p2p::bip152::ShortId, bitcoin_0_32::bip152::ShortId);
    compare_encoding!(data, p2p::merkle_tree::MerkleBlock, bitcoin_0_32::MerkleBlock);
    compare_encoding!(data, p2p::merkle_tree::PartialMerkleTree, bitcoin_0_32::merkle_tree::PartialMerkleTree);
    compare_encoding!(data, p2p::message_blockdata::GetBlocksMessage, bitcoin_0_32::p2p::message_blockdata::GetBlocksMessage);
    compare_encoding!(data, p2p::message_blockdata::GetHeadersMessage, bitcoin_0_32::p2p::message_blockdata::GetHeadersMessage);
    compare_encoding!(data, p2p::message_bloom::FilterAdd, bitcoin_0_32::p2p::message_bloom::FilterAdd);
    compare_encoding!(data, p2p::message_bloom::FilterLoad, bitcoin_0_32::p2p::message_bloom::FilterLoad);
    compare_encoding!(data, p2p::message_bloom::BloomFlags, bitcoin_0_32::p2p::message_bloom::BloomFlags);
    compare_encoding!(data, p2p::message_compact_blocks::SendCmpct, bitcoin_0_32::p2p::message_compact_blocks::SendCmpct);
    compare_encoding!(data, p2p::message_filter::CFHeaders, bitcoin_0_32::p2p::message_filter::CFHeaders);
    compare_encoding!(data, p2p::message_filter::CFilter, bitcoin_0_32::p2p::message_filter::CFilter);
    compare_encoding!(data, p2p::message_filter::CFCheckpt, bitcoin_0_32::p2p::message_filter::CFCheckpt);
    compare_encoding!(data, p2p::message_filter::GetCFCheckpt, bitcoin_0_32::p2p::message_filter::GetCFCheckpt);
    compare_encoding!(data, p2p::message_filter::GetCFHeaders, bitcoin_0_32::p2p::message_filter::GetCFHeaders);
    compare_encoding!(data, p2p::message_filter::GetCFilters, bitcoin_0_32::p2p::message_filter::GetCFilters);
    compare_encoding!(data, p2p::message_filter::FilterHash, bitcoin_0_32::bip158::FilterHash);
    compare_encoding!(data, p2p::message_filter::FilterHeader, bitcoin_0_32::bip158::FilterHeader);
    if !reject_should_skip(data) {
        compare_encoding!(data, p2p::message_network::Reject, bitcoin_0_32::p2p::message_network::Reject);
    }
    compare_encoding!(data, p2p::message_network::RejectReason, bitcoin_0_32::p2p::message_network::RejectReason);
    if !version_message_should_skip(data) {
        compare_encoding!(data, p2p::message_network::VersionMessage, bitcoin_0_32::p2p::message_network::VersionMessage);
    }

    // Types that only exist in new bitcoin, but can encode the same as some known type
    compare_encoding!(data, p2p::ProtocolVersion, u32);
    compare_encoding!(data, p2p::address::AddrV1Message, (u32, bitcoin_0_32::p2p::Address));
    compare_encoding!(data, p2p::message::AddrPayload, Vec<(u32, bitcoin_0_32::p2p::Address)>);
    compare_encoding!(data, p2p::message::NetworkHeader, (bitcoin_0_32::block::Header, u8));
    compare_encoding!(data, p2p::message::Ping, u64);
    compare_encoding!(data, p2p::message::Pong, u64);
    // Skip messages unknown to bitcoin 0.32, which never fails them, while master
    // decoder parses can recognize and reject them.
    if !v1_network_message_should_skip(data) {
        compare_encoding!(data, p2p::message::V1NetworkMessage, bitcoin_0_32::p2p::message::RawNetworkMessage);
    }
    compare_encoding!(data, p2p::message_blockdata::BlockLocator, Vec<bitcoin_0_32::BlockHash>);
    compare_encoding!(data, p2p::message_network::Alert, Vec<u8>);
    compare_encoding!(data, p2p::message_network::UserAgent, String);
    compare_encoding!(data, bitcoin::BlockHeight, u32);
    compare_encoding!(data, bitcoin::BlockTime, u32);

    // TorV2 (network_id 0x03) was removed from AddrV2 in bitcoin 0.33+. Bitcoin 0.32 decodes TorV2
    // as a distinct variant whose encoding differs from the new crate's AddrV2::Unknown(3, ...).
    // ServiceFlags > 0x0200_0000 are not supported by the old decoder.
    // Skip inputs that would trigger either known divergence.
    if data.first() != Some(&0x03) {
        compare_encoding!(data, p2p::address::AddrV2, bitcoin_0_32::p2p::address::AddrV2);
    }
    if !addrv2_message_should_skip(data) {
        compare_encoding!(data, p2p::address::AddrV2Message, bitcoin_0_32::p2p::address::AddrV2Message);
    }
    if !addrv2_payload_should_skip(data) {
        compare_encoding!(data, p2p::message::AddrV2Payload, Vec<bitcoin_0_32::p2p::address::AddrV2Message>);
    }
    // Inventory::Error (type_id=0) encodes differently between old/new bitcoin: old omits the
    // 32-byte hash field, new includes it. Skip inputs that would decode as the Error variant.
    if data.get(..4) != Some(&[0u8; 4]) {
        compare_encoding!(data, p2p::message_blockdata::Inventory, bitcoin_0_32::p2p::message_blockdata::Inventory);
    }
}

fuzz_target!(|data| {
    do_test(data);
});

#[cfg(test)]
mod tests {
    fn extend_vec_from_hex(hex: &str, out: &mut Vec<u8>) {
        let mut b = 0;
        for (idx, c) in hex.as_bytes().iter().enumerate() {
            b <<= 4;
            match *c {
                b'A'..=b'F' => b |= c - b'A' + 10,
                b'a'..=b'f' => b |= c - b'a' + 10,
                b'0'..=b'9' => b |= c - b'0',
                _ => panic!("Bad hex"),
            }
            if (idx & 1) == 1 {
                out.push(b);
                b = 0;
            }
        }
    }

    #[test]
    fn v1_network_message_feature_is_skipped() {
        let mut a = Vec::new();
        extend_vec_from_hex(
            concat!(
                "1101fc00",                 // magic
                "666561747572650000000000", // command: "feature"
                "00000000",                 // payload_len: 0
                "01000000",                 // checksum
            ),
            &mut a,
        );
        super::do_test(&a);
    }

    #[test]
    fn v1_network_message_sendtxrcncl_is_skipped() {
        let mut a = Vec::new();
        extend_vec_from_hex(
            concat!(
                "1101fc00",                 // magic
                "73656e64747872636e636c00", // command: "sendtxrcncl"
                "00000000",                 // payload_len: 0
                "01000000",                 // checksum
            ),
            &mut a,
        );
        super::do_test(&a);
    }

    #[test]
    fn arbitrary_short_input_does_not_panic() {
        let mut a = Vec::new();
        extend_vec_from_hex("00003cb1133bb113", &mut a);
        super::do_test(&a);
    }
}
