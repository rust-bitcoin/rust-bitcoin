#![cfg_attr(fuzzing, no_main)]
#![cfg_attr(not(fuzzing), allow(unused))]

use core::str::FromStr;

use key_expression::bip32::{
    AbsoluteDerivationPath, ChildNumber, EncodedXpriv, EncodedXpub, Fingerprint,
    RelativeDerivationPath, Xpriv, Xpub,
};
use key_expression::PublicKeyExpression;
use libfuzzer_sys::fuzz_target;

#[cfg(not(fuzzing))]
fn main() {}

fn do_test(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(pke) = PublicKeyExpression::from_str(s) {
            let formatted = pke.to_string();
            assert_eq!(PublicKeyExpression::from_str(&formatted), Ok(pke));
        }
        if let Ok(xpub) = Xpub::from_str(s) {
            let formatted = xpub.to_string();
            assert_eq!(Xpub::from_str(&formatted), Ok(xpub));
            assert_eq!(Xpub::decode(&xpub.encode()), Ok(xpub));
        }
        if let Ok(xpriv) = Xpriv::from_str(s) {
            let formatted = xpriv.to_string();
            assert_eq!(Xpriv::from_str(&formatted), Ok(xpriv));
            assert_eq!(Xpriv::decode(&xpriv.encode()), Ok(xpriv));
        }
        if let Ok(ex) = EncodedXpub::from_str(s) {
            let formatted = ex.to_string();
            assert_eq!(EncodedXpub::from_str(&formatted), Ok(ex));
            assert_eq!(EncodedXpub::from_byte_array(&ex.encode()), Ok(ex));
        }
        if let Ok(ex) = EncodedXpriv::from_str(s) {
            let formatted = ex.to_string();
            assert_eq!(EncodedXpriv::from_str(&formatted), Ok(ex));
            assert_eq!(EncodedXpriv::from_byte_array(&ex.encode()), Ok(ex));
        }
        if let Ok(cn) = ChildNumber::from_str(s) {
            assert_eq!(ChildNumber::from_str(&cn.to_string()), Ok(cn));
        }
        if let Ok(rp) = RelativeDerivationPath::from_str(s) {
            assert_eq!(RelativeDerivationPath::from_str(&rp.to_string()), Ok(rp));
        }
        if let Ok(ap) = AbsoluteDerivationPath::from_str(s) {
            assert_eq!(AbsoluteDerivationPath::from_str(&ap.to_string()), Ok(ap));
        }
        if let Ok(fp) = Fingerprint::from_str(s) {
            assert_eq!(Fingerprint::from_str(&fp.to_string()), Ok(fp));
        }
    }

    if data.len() >= 78 {
        let raw: &[u8; 78] = data[..78].try_into().unwrap();
        if let Ok(xpub) = Xpub::decode(raw) {
            assert_eq!(&xpub.encode(), raw);
        }
        if let Ok(xpriv) = Xpriv::decode(raw) {
            assert_eq!(&xpriv.encode(), raw);
        }
        if let Ok(ex) = EncodedXpub::from_byte_array(raw) {
            assert_eq!(&ex.encode(), raw);
        }
        if let Ok(ex) = EncodedXpriv::from_byte_array(raw) {
            assert_eq!(&ex.encode(), raw);
        }
    }
}

fuzz_target!(|data| { do_test(data) });
