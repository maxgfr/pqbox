//! AEAD decryption of arbitrary input with a fixed key.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqbox::aead;

fuzz_target!(|data: &[u8]| {
    let key = [0x42u8; 32];
    assert!(aead::decrypt(&key, data, b"").is_err() || data.len() >= 6 + 12 + 16);
    if let Some((alg, rest)) = data.split_first() {
        let mut framed = b"PQB\x02\x31".to_vec();
        framed.push(alg % 3);
        framed.extend_from_slice(rest);
        assert!(
            aead::decrypt(&key, &framed, b"").is_err(),
            "forged AEAD ciphertext accepted"
        );
    }
});
