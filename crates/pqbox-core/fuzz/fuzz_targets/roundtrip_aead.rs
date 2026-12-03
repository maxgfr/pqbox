//! encrypt then decrypt returns the plaintext; a different AAD fails.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqbox::aead::{self, Algorithm};
use rand_core::UnwrapErr;

fuzz_target!(|data: &[u8]| {
    let Some((first, msg)) = data.split_first() else { return };
    let alg = if first & 1 == 0 {
        Algorithm::XChaCha20Poly1305
    } else {
        Algorithm::Aes256Gcm
    };
    let key = [*first; 32];
    let mut rng = UnwrapErr(getrandom::SysRng);
    let ct = aead::encrypt(alg, &key, msg, msg, &mut rng).unwrap();
    assert_eq!(&*aead::decrypt(&key, &ct, msg).unwrap(), msg);
    assert!(aead::decrypt(&key, &ct, &[msg, b"x"].concat()).is_err());
});
