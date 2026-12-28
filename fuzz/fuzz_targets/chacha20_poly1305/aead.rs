#![cfg_attr(fuzzing, no_main)]
#![cfg_attr(not(fuzzing), allow(unused))]

use chacha20_poly1305::chacha20::{ChaCha20, Key, Nonce};
use chacha20_poly1305::poly1305::Poly1305;
use chacha20_poly1305::ChaCha20Poly1305;
use libfuzzer_sys::fuzz_target;

#[cfg(not(fuzzing))]
fn main() {}

fn do_test(data: &[u8]) {
    // Need at least 32B key + 12B nonce + 1B aad_len + 1B split_seed + 4B seek = 50 bytes.
    if data.len() < 50 {
        return;
    }

    let key_bytes: [u8; 32] = data[0..32].try_into().unwrap();
    let nonce_bytes: [u8; 12] = data[32..44].try_into().unwrap();
    let aad_len = usize::from(data[44]);
    let split_step = usize::from(data[45]).saturating_add(1);
    let seek = u32::from_le_bytes(data[46..50].try_into().unwrap());
    let rest = &data[50..];

    let aad_split = aad_len.min(rest.len());
    let (aad, plaintext) = rest.split_at(aad_split);

    let key = Key::new(key_bytes);
    let nonce = Nonce::new(nonce_bytes);

    // 1. ChaCha20 streaming (chunked) vs single-shot equivalence (exercises AVX2/SSE2/NEON/scalar).
    let mut single = plaintext.to_vec();
    let mut chunked = plaintext.to_vec();
    let mut c_single = ChaCha20::new(key, nonce, seek);
    let mut c_chunked = ChaCha20::new(key, nonce, seek);
    c_single.apply_keystream(&mut single);
    for chunk in chunked.chunks_mut(split_step) {
        c_chunked.apply_keystream(chunk);
    }
    assert_eq!(single, chunked);

    // Involution check: applying the same keystream again recovers plaintext.
    let mut c_inv = ChaCha20::new(key, nonce, seek);
    c_inv.apply_keystream(&mut single);
    assert_eq!(single, plaintext);

    // 2. Poly1305 streaming (chunked) vs single-shot equivalence (exercises AVX2/NEON/scalar).
    let mut p_single = Poly1305::new(key_bytes);
    p_single.input(rest);
    let tag_single = p_single.tag();

    let mut p_chunked = Poly1305::new(key_bytes);
    for chunk in rest.chunks(split_step) {
        p_chunked.input(chunk);
    }
    assert_eq!(tag_single, p_chunked.tag());

    // 3. AEAD encrypt/decrypt round-trip and tag tamper rejection.
    let aead = ChaCha20Poly1305::new(key, nonce);
    let mut buf = plaintext.to_vec();
    let aad_opt = if aad.is_empty() && (split_step & 1) == 0 { None } else { Some(aad) };
    let tag = aead.encrypt(&mut buf, aad_opt);

    let mut bad_tag = tag;
    bad_tag[split_step % 16] ^= 1;
    let mut tampered = buf.clone();
    assert!(aead.decrypt(&mut tampered, bad_tag, aad_opt).is_err());
    assert_eq!(tampered, buf);

    aead.decrypt(&mut buf, tag, aad_opt).expect("valid ciphertext and tag must decrypt");
    assert_eq!(buf, plaintext);
}

fuzz_target!(|data| { do_test(data) });
