#![cfg_attr(fuzzing, no_main)]
#![cfg_attr(not(fuzzing), allow(unused))]

use std::any::Any;

use bitcoin_0_32::consensus::encode::{deserialize_partial, Error, MAX_VEC_SIZE};
use bitcoin_0_32::consensus::serialize;
use bitcoin_0_32::encoding::{self, decode_from_slice_unbounded};
use bitcoin_0_32::{absolute, block, transaction, Amount, Block, ScriptBuf, Transaction};
use libfuzzer_sys::fuzz_target;

#[cfg(not(fuzzing))]
fn main() {}

/// Returns `true` if `obj`, as decoded by the legacy decoder, is or contains a transaction that
/// fails a validity check the new `TransactionDecoder` performs but the legacy decoder does not.
fn fails_new_decoder_checks(obj: &dyn Any) -> bool {
    if let Some(tx) = obj.downcast_ref::<Transaction>() {
        tx_fails_new_decoder_checks(tx)
    } else if let Some(block) = obj.downcast_ref::<Block>() {
        block.txdata.iter().any(tx_fails_new_decoder_checks)
    } else {
        false
    }
}

/// Returns `true` if the new decoder rejects `tx` because it has no outputs, a null prevout in a
/// non-coinbase transaction, a coinbase `scriptSig` outside 2-100 bytes, duplicate inputs, or
/// outputs summing to more than `MAX_MONEY`.
fn tx_fails_new_decoder_checks(tx: &Transaction) -> bool {
    let mut outpoints: Vec<_> = tx.input.iter().map(|txin| txin.previous_output).collect();
    outpoints.sort_unstable();
    let total_out =
        tx.output.iter().try_fold(Amount::ZERO, |sum, txout| sum.checked_add(txout.value));

    tx.output.is_empty()
        || (tx.input.len() > 1 && tx.input.iter().any(|txin| txin.previous_output.is_null()))
        || (tx.is_coinbase() && !(2..=100).contains(&tx.input[0].script_sig.len()))
        || outpoints.windows(2).any(|pair| pair[0] == pair[1])
        || total_out.map_or(true, |sum| sum > Amount::MAX_MONEY)
}

macro_rules! compare_encoding {
    ($data:expr, $ty:ident) => {
        compare_encoding!($data, bitcoin_0_32::$ty);
    };

    ($data:expr, $ty:ty) => {
        compare_encoding!($data, $ty, core::convert::identity);
    };

    // For types that are encoded through a borrowed form, e.g. `ScriptBuf` via `Script`.
    ($data:expr, $ty:ty, $as_encodable:expr) => {{
        // Use partial/unbounded decoding so the fuzzer can exercise the actual parsing
        // logic even when the input is longer than the encoded type. Using strict
        // deserialize() would reject any input with trailing bytes, reducing coverage.
        let old_result = deserialize_partial::<$ty>($data);
        let mut rem = &*$data;
        let new_result: Result<$ty, _> = decode_from_slice_unbounded(&mut rem);

        match (old_result, new_result) {
            (Ok((old_obj, old_consumed)), Ok(new_obj)) => {
                assert_eq!(old_obj, new_obj);
                let new_consumed = $data.len() - rem.len();
                assert_eq!(
                    old_consumed, new_consumed,
                    "decoders consumed different number of bytes: legacy={old_consumed}, new={new_consumed}"
                );
                let old_encoded = serialize(&old_obj);
                encoding::check_encode($as_encodable(&new_obj), &old_encoded);
            }
            (Err(_), Err(_)) => {}
            (Ok((old_obj, _)), Err(err)) =>
                if !fails_new_decoder_checks(&old_obj) {
                    panic!("legacy decoder accepted {old_obj:?}, new decoder failed: {err:?}");
                },
            // The legacy decoder caps the whole witness payload, including item length
            // prefixes. The new decoder limits each item separately. Only reachable with
            // inputs over `MAX_VEC_SIZE`, i.e. a raised libFuzzer `-max_len`.
            (Err(Error::OversizedVectorAllocation { .. }), Ok(_))
                if $data.len() - rem.len() > MAX_VEC_SIZE => {}
            (Err(err), Ok(new_obj)) => {
                panic!("new decoder accepted {new_obj:?}, legacy decoder failed: {err:?}");
            }
        }
    }};
}

fn do_test(data: &[u8]) {
    // Split data evenly so the fuzzer can independently explore each type's input space.
    // Each type gets its own non-overlapping sub-slice; `Amount` needs 8 bytes (u64 LE),
    // the rest need 4 bytes (u32 LE). Trailing bytes in each slice are tolerated by the
    // partial/unbounded decoders used in `compare_encoding!`.
    let n = data.len() / 4;
    compare_encoding!(&data[..n], Amount);
    compare_encoding!(&data[n..2 * n], Sequence);
    compare_encoding!(&data[2 * n..3 * n], CompactTarget);
    compare_encoding!(&data[3 * n..4 * n], absolute::LockTime);

    // The remaining types decode from the whole input so the fuzzer can build complete
    // blocks and transactions.
    compare_encoding!(data, Block);
    compare_encoding!(data, BlockHash);
    compare_encoding!(data, TxMerkleNode);
    compare_encoding!(data, WitnessMerkleNode);
    compare_encoding!(data, block::Header);
    compare_encoding!(data, block::Version);
    compare_encoding!(data, Transaction);
    compare_encoding!(data, transaction::Version);
    compare_encoding!(data, TxIn);
    compare_encoding!(data, TxOut);
    compare_encoding!(data, OutPoint);
    compare_encoding!(data, Witness);
    compare_encoding!(data, ScriptBuf, ScriptBuf::as_script);
}

fuzz_target!(|data: &[u8]| {
    do_test(data);
});

#[cfg(test)]
mod tests {
    use bitcoin_0_32::{TxIn, Witness};

    use super::*;

    #[test]
    fn witness_exceeds_legacy_limit_with_length_prefix() {
        let data = serialize(&Witness::from_slice(&[vec![0; MAX_VEC_SIZE]]));

        assert!(matches!(
            deserialize_partial::<Witness>(&data),
            Err(Error::OversizedVectorAllocation { .. })
        ));
        assert!(decode_from_slice_unbounded::<Witness>(&mut data.as_slice()).is_ok());
        do_test(&data);
    }

    #[test]
    fn transaction_rejected_only_by_new_decoder() {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![],
        };
        let data = serialize(&tx);

        assert!(deserialize_partial::<Transaction>(&data).is_ok());
        assert!(decode_from_slice_unbounded::<Transaction>(&mut data.as_slice()).is_err());
        do_test(&data);
    }
}
