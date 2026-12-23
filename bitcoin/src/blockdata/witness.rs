// SPDX-License-Identifier: CC0-1.0

//! A witness.
//!
//! This module contains the [`Witness`] struct and related methods to operate on it

use crate::crypto::ecdsa;
use crate::crypto::key::{FullPublicKey, SerializedXOnlyPublicKey};
use crate::taproot::{self, ControlBlock, LeafScript, TaprootMerkleBranch, TAPROOT_ANNEX_PREFIX};
use crate::{internal_macros, TaprootLeaf, WitnessScript};

type BorrowedControlBlock<'a> = ControlBlock<&'a TaprootMerkleBranch, &'a SerializedXOnlyPublicKey>;

#[rustfmt::skip]                // Keep public re-exports separate.
#[doc(inline)]
pub use primitives::witness::{error, Iter, Witness, WitnessDecoder, WitnessEncoder};
#[doc(no_inline)]
pub use primitives::witness::{UnexpectedEofError, WitnessDecoderError};

internal_macros::define_extension_trait! {
    /// Extension functionality for the [`Witness`] type.
    pub trait WitnessExt impl for Witness {
        /// Constructs a new witness required to spend a P2WPKH output.
        ///
        /// The witness will be made up of the DER encoded signature + sighash_type followed by the
        /// serialized public key. Also useful for spending a P2SH-P2WPKH output.
        ///
        /// It is expected that `pubkey` is related to the secret key used to create `signature`.
        fn p2wpkh(signature: ecdsa::Signature, pubkey: FullPublicKey) -> Self {
            let mut witness = Witness::new();
            witness.push(signature.serialize());
            witness.push(pubkey.to_bytes());
            witness
        }

        ///Constructs a new witness required to spend a P2WSH output.
        ///
        /// The witness will be made up of the satisfaction elements (signatures, preimages, etc.)
        /// followed by the witness script as the last element. Also useful for spending a
        /// P2SH-P2WSH output (with the appropriate scriptSig).
        ///
        /// The `satisfaction` slice should contain the script satisfaction stack items in the
        /// order they are pushed onto the stack (e.g., `&[&[][..], &sig1[..], &sig2[..]]` for a
        /// 2-of-3 multisig).
        fn p2wsh(satisfaction: &[&[u8]], witness_script: &WitnessScript) -> Self {
            let mut witness: Witness = satisfaction.iter().collect();
            witness.push(witness_script.as_bytes());
            witness
        }

        /// Constructs a new witness required to do a key path spend of a P2TR output.
        fn p2tr_key_spend(signature: &taproot::Signature) -> Self {
            let mut witness = Witness::new();
            witness.push(signature.serialize());
            witness
        }

        /// Finishes constructing the P2TR script spend witness by pushing the required items.
        fn push_p2tr_script_spend(&mut self, script: impl AsRef<TaprootLeaf>, control_block: &ControlBlock<impl AsRef<TaprootMerkleBranch>>, annex: Option<&[u8]>) {
            self.push(script.as_ref().as_bytes());
            self.push(&*control_block.encode_to_arrayvec());
            if let Some(annex) = annex {
                self.push(annex);
            }
        }

        /// Pushes, as a new element on the witness, an ECDSA signature.
        ///
        /// Pushes the DER encoded signature + sighash_type, requires an allocation.
        fn push_ecdsa_signature(&mut self, signature: ecdsa::Signature) {
            self.push(signature.serialize())
        }

        /// Returns the leaf script and version if this witness is a Taproot script spend.
        ///
        /// This method does not include the control block or annex; to obtain those, call
        /// [`Self::taproot_control_block`] and [`Self::taproot_annex`].
        ///
        /// Although this method does not have access to the output being spent, if the
        /// transaction is valid and this method returns `Some`, you can be assured that
        /// it is a real Taproot script spend (and not some other kind of output contrived
        /// to have a Taproot-shaped witness).
        /// See [BIP-0341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki),
        /// in particular footnote 7, for more information.
        fn taproot_leaf_script(&self) -> Option<LeafScript<&TaprootLeaf>> {
            match P2TrSpend::from_witness(self) {
                Some(P2TrSpend::Script { leaf_script, control_block, .. }) => {
                    Some(LeafScript { version: control_block.leaf_version, script: leaf_script, })
                },
                _ => None,
            }
        }

        /// If this witness is a Taproot script spend, return the control block.
        ///
        /// Although this method does not have access to the output being spent, if the
        /// transaction is valid and this method returns `Some`, you can be assured that
        /// it is a real Taproot script spend (and not some other kind of output contrived
        /// to have a Taproot-shaped witness).
        /// See [BIP-0341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki),
        /// in particular footnote 7, for more information.
        fn taproot_control_block(&self) -> Option<BorrowedControlBlock<'_>> {
            match P2TrSpend::from_witness(self) {
                Some(P2TrSpend::Script { control_block, .. }) => Some(control_block),
                _ => None,
            }
        }

        /// If this witness is a Taproot script spend with an annex, return that.
        fn taproot_annex(&self) -> Option<&[u8]> {
            P2TrSpend::from_witness(self)?.annex()
        }

        /// Get the SegWit version 0 witness script.
        ///
        /// Unlike the Taproot case, we do no validation to determine whether this is a
        /// witness script: it may be a Taproot control block, annex, or some other kind
        /// of object. If you are not certain whether the output being spent is SegWit v0,
        /// use [`crate::script::Script::is_p2wsh`] on the output's script.
        fn witness_script(&self) -> Option<&WitnessScript> { self.last().map(WitnessScript::from_bytes) }
    }
}

/// Represents a possible Taproot spend.
///
/// Taproot can be spent as key spend or script spend and, depending on which it is, different data
/// is in the witness. This type helps representing that data more cleanly when parsing the witness
/// because there are a lot of conditions that make reasoning hard. It's better to parse it at one
/// place and pass it along.
///
/// This type is so far private but it could be published eventually. The design is geared towards
/// it but it's not fully finished.
enum P2TrSpend<'a> {
    Key {
        // This field is technically present in witness in case of key spend but none of our code
        // uses it yet. Rather than deleting it, it's kept here commented as documentation and as
        // an easy way to add it if anything needs it - by just uncommenting.
        // signature: &'a [u8],
        annex: Option<&'a [u8]>,
    },
    Script {
        leaf_script: &'a TaprootLeaf,
        control_block: BorrowedControlBlock<'a>,
        annex: Option<&'a [u8]>,
    },
}

impl<'a> P2TrSpend<'a> {
    /// Parses `Witness` to determine what kind of Taproot spend this is.
    ///
    /// Note: this assumes `witness` is a Taproot spend. The function cannot figure it out for sure
    /// (without knowing the output), so it doesn't attempt to check anything other than what is
    /// required for the program to not crash.
    ///
    /// In other words, if the caller is certain that the witness is a valid p2tr spend (e.g.
    /// obtained from Bitcoin Core) then it's OK to unwrap this but not vice versa - `Some` does
    /// not imply correctness.
    fn from_witness(witness: &'a Witness) -> Option<Self> {
        // BIP-0341 says:
        //   If there are at least two witness elements, and the first byte of
        //   the last element is 0x50, this last element is called annex a
        //   and is removed from the witness stack.
        //
        // However here we're not removing anything, so we have to adjust the numbers to account
        // for the fact that annex is still there.
        match witness.len() {
            0 => None,
            1 => Some(P2TrSpend::Key {
                /* signature: witness.last().expect("len > 0") ,*/ annex: None,
            }),
            2 if witness.last().expect("len > 0").starts_with(&[TAPROOT_ANNEX_PREFIX]) => {
                let spend = P2TrSpend::Key {
                    // signature: witness.get_back(1).expect("len > 1"),
                    annex: witness.last(),
                };
                Some(spend)
            }
            // 2 => this is script spend without annex - same as when there are 3+ elements and the
            //   last one does NOT start with TAPROOT_ANNEX_PREFIX. This is handled in the catchall
            //   arm.
            3.. if witness.last().expect("len > 0").starts_with(&[TAPROOT_ANNEX_PREFIX]) => {
                let control_block = witness.get_back(1).expect("len > 1");
                let control_block = BorrowedControlBlock::decode_borrowed(control_block).ok()?;
                let spend = P2TrSpend::Script {
                    leaf_script: TaprootLeaf::from_bytes(witness.get_back(2).expect("len > 2")),
                    control_block,
                    annex: witness.last(),
                };
                Some(spend)
            }
            _ => {
                let control_block = witness.last().expect("len > 0");
                let control_block = BorrowedControlBlock::decode_borrowed(control_block).ok()?;
                let spend = P2TrSpend::Script {
                    leaf_script: TaprootLeaf::from_bytes(witness.get_back(1).expect("len > 1")),
                    control_block,
                    annex: None,
                };
                Some(spend)
            }
        }
    }

    fn annex(&self) -> Option<&'a [u8]> {
        match self {
            P2TrSpend::Key { annex, .. } => *annex,
            P2TrSpend::Script { annex, .. } => *annex,
        }
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Witness {}
}

#[cfg(test)]
mod test {
    use hex::hex;

    use super::*;
    use crate::sighash::EcdsaSighashType;
    use crate::taproot::LeafVersion;

    #[test]
    fn push_ecdsa_sig() {
        // The very first signature in block 734,958
        let sig_bytes =
            hex!("304402207c800d698f4b0298c5aac830b822f011bb02df41eb114ade9a6702f364d5e39c0220366900d2a60cab903e77ef7dd415d46509b1f78ac78906e3296f495aa1b1b541");
        let signature = secp256k1::ecdsa::Signature::from_der(&sig_bytes).unwrap();
        let mut witness = Witness::default();
        let signature = crate::ecdsa::Signature { signature, sighash_type: EcdsaSighashType::All };
        witness.push_ecdsa_signature(signature);
        let expected_witness = vec![hex!(
            "304402207c800d698f4b0298c5aac830b822f011bb02df41eb114ade9a6702f364d5e39c0220366900d2a60cab903e77ef7dd415d46509b1f78ac78906e3296f495aa1b1b54101")
            ];
        assert_eq!(witness.to_vec(), expected_witness);
    }

    #[test]
    fn get_taproot_leaf_script() {
        let tapscript = hex!("deadbeef");
        let control_block =
            hex!("c0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");

        let witness = Witness::from([tapscript.as_slice(), &control_block]);
        let witness_annex = Witness::from([tapscript.as_slice(), &control_block, &annex]);

        let expected_leaf_script = LeafScript {
            version: LeafVersion::TapScript,
            script: TaprootLeaf::from_bytes(&tapscript),
        };

        // With or without annex, the tapscript should be returned.
        assert_eq!(witness.taproot_leaf_script().unwrap(), expected_leaf_script);
        assert_eq!(witness_annex.taproot_leaf_script().unwrap(), expected_leaf_script);
    }

    #[test]
    fn get_control_block() {
        let tapscript = hex!("deadbeef");
        let control_block =
            hex!("c0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        let expected_control_block = BorrowedControlBlock::decode_borrowed(&control_block).unwrap();
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");
        let signature = vec![0xff; 64];

        let witness = Witness::from([tapscript.as_slice(), &control_block]);
        let witness_annex = Witness::from([tapscript.as_slice(), &control_block, &annex]);
        let witness_key_spend_annex = Witness::from([signature.as_slice(), &annex]);

        // With or without annex, the tapscript should be returned.
        assert_eq!(witness.taproot_control_block().unwrap(), expected_control_block);
        assert_eq!(witness_annex.taproot_control_block().unwrap(), expected_control_block);
        assert!(witness_key_spend_annex.taproot_control_block().is_none())
    }

    #[test]
    fn get_annex() {
        let tapscript = hex!("deadbeef");
        let control_block =
            hex!("c0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");

        let witness = Witness::from([tapscript.as_slice(), &control_block]);
        let witness_annex = Witness::from([tapscript.as_slice(), &control_block, &annex]);

        // With or without annex, the tapscript should be returned.
        assert_eq!(witness.taproot_annex(), None);
        assert_eq!(witness_annex.taproot_annex(), Some(&annex[..]));

        // Now for keyspend
        let signature = hex!("deadbeef");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");

        let witness = Witness::from([signature]);
        let witness_annex = Witness::from([signature.as_slice(), &annex]);

        // With or without annex, the tapscript should be returned.
        assert_eq!(witness.taproot_annex(), None);
        assert_eq!(witness_annex.taproot_annex(), Some(&annex[..]));
    }

    #[test]
    fn p2wsh_witness() {
        let witness_script_bytes = hex!("522103e5529d8eaa3d559903adb2e881eb06c86ac2574ffa503c45f4e942e2a693b33e2102e5f10fcdcdbab211e0af6a481f5532536ec61a5fdbf7183770cf8680fe729d8152ae");
        let witness_script = WitnessScript::from_bytes(&witness_script_bytes);
        let sig1 = hex!("304402201234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef02201234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef01");
        let sig2 = hex!("3044022011111111111111111111111111111111111111111111111111111111111111110220222222222222222222222222222222222222222222222222222222222222222201");

        // 2-of-2 multisig satisfaction: OP_0 bug push, then two sigs
        let satisfaction: &[&[u8]] = &[&[], &sig1, &sig2];
        let witness = Witness::p2wsh(satisfaction, witness_script);

        assert_eq!(witness.len(), 4); // empty push + sig1 + sig2 + witness_script
        assert_eq!(witness[0], *b"");
        assert_eq!(witness[1], sig1[..]);
        assert_eq!(witness[2], sig2[..]);
        assert_eq!(witness[3], *witness_script.as_bytes());
    }
}
