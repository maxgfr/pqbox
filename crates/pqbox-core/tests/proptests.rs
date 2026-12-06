//! Property-based tests: round trips hold and parsers never panic on arbitrary input.

use pqbox::aead::{self, Algorithm};
use pqbox::{Suite, SuitePolicy, format, kdf, kem, seal, sign};

const ALL: SuitePolicy = SuitePolicy::ALL;
use proptest::prelude::*;
use rand_core::UnwrapErr;
use std::sync::OnceLock;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

// Paranoid keys are exercised by the negative tests and fuzzing; property tests stay fast.
const SUITES: &[Suite] = &[
    Suite::XWing,
    Suite::Max,
    #[cfg(feature = "suite-hqc")]
    Suite::Hqc,
];

fn kem_key(i: usize) -> &'static kem::SecretKey {
    static K: OnceLock<Vec<kem::SecretKey>> = OnceLock::new();
    &K.get_or_init(|| {
        SUITES
            .iter()
            .map(|s| kem::SecretKey::generate(*s, &mut rng()).unwrap())
            .collect()
    })[i]
}

fn sign_key(i: usize) -> &'static sign::SecretKey {
    static K: OnceLock<Vec<sign::SecretKey>> = OnceLock::new();
    &K.get_or_init(|| {
        SUITES
            .iter()
            .map(|s| sign::SecretKey::generate(*s, &mut rng()).unwrap())
            .collect()
    })[i]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn seal_round_trips(msg in proptest::collection::vec(any::<u8>(), 0..2048), i in 0usize..SUITES.len()) {
        let sk = kem_key(i);
        let sealed = seal::seal(sk.public_key(), &msg, &mut rng()).unwrap();
        prop_assert_eq!(&*seal::open_with_policy(sk, &sealed, ALL).unwrap(), &msg);
    }

    #[test]
    fn seal_detects_any_bit_flip(msg in proptest::collection::vec(any::<u8>(), 0..256), pos in any::<usize>(), bit in 0u8..8, i in 0usize..SUITES.len()) {
        let sk = kem_key(i);
        let mut sealed = seal::seal(sk.public_key(), &msg, &mut rng()).unwrap();
        let i = pos % sealed.len();
        sealed[i] ^= 1 << bit;
        prop_assert!(seal::open_with_policy(sk, &sealed, ALL).is_err());
    }

    #[test]
    fn aead_round_trips(key in any::<[u8; 32]>(), msg in proptest::collection::vec(any::<u8>(), 0..2048), aad in proptest::collection::vec(any::<u8>(), 0..64), aes in any::<bool>()) {
        let alg = if aes { Algorithm::Aes256Gcm } else { Algorithm::XChaCha20Poly1305 };
        let ct = aead::encrypt(alg, &key, &msg, &aad, &mut rng()).unwrap();
        prop_assert_eq!(&*aead::decrypt(&key, &ct, &aad).unwrap(), &msg);
    }

    #[test]
    fn signatures_verify_and_bind_message(msg in proptest::collection::vec(any::<u8>(), 0..512), other in proptest::collection::vec(any::<u8>(), 0..512), i in 0usize..SUITES.len()) {
        let sk = sign_key(i);
        let sig = sk.sign(&msg, &mut rng()).unwrap();
        prop_assert!(sk.public_key().verify(&msg, &sig).is_ok());
        if other != msg {
            prop_assert!(sk.public_key().verify(&other, &sig).is_err());
        }
    }

    #[test]
    fn hkdf_prefix_consistent(ikm in proptest::collection::vec(any::<u8>(), 0..64), len in 1usize..200) {
        let long = kdf::hkdf_sha256(&ikm, b"salt", b"info", 200).unwrap();
        let short = kdf::hkdf_sha256(&ikm, b"salt", b"info", len).unwrap();
        prop_assert_eq!(&long[..len], &short[..]);
    }

    #[test]
    fn parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = format::parse(&data);
        let _ = kem::PublicKey::from_bytes_with_policy(&data, ALL);
        let _ = kem::SecretKey::from_bytes_with_policy(&data, ALL);
        let _ = kem::Ciphertext::from_bytes_with_policy(&data, ALL);
        let _ = sign::PublicKey::from_bytes_with_policy(&data, ALL);
        let _ = sign::SecretKey::from_bytes_with_policy(&data, ALL);
        let _ = sign::Signature::from_bytes_with_policy(&data, ALL);
        let _ = seal::open_with_policy(kem_key(0), &data, ALL);
        let _ = seal::open_with_policy(kem_key(1), &data, ALL);
        let _ = aead::decrypt(&[0u8; 32], &data, b"");
    }

    #[test]
    fn parsers_never_panic_with_valid_header(kind in prop::sample::select(vec![0x01u8, 0x02, 0x03, 0x11, 0x12, 0x13, 0x21, 0x31]), suite in 0u8..5, body in proptest::collection::vec(any::<u8>(), 0..8192)) {
        let mut data = b"PQB\x02".to_vec();
        data.push(kind);
        data.push(suite);
        data.extend_from_slice(&body);
        let _ = kem::PublicKey::from_bytes_with_policy(&data, ALL);
        let _ = sign::PublicKey::from_bytes_with_policy(&data, ALL);
        let _ = sign::Signature::from_bytes_with_policy(&data, ALL);
        let _ = seal::open_with_policy(kem_key(0), &data, ALL);
        let _ = seal::open_with_policy(kem_key(1), &data, ALL);
        let _ = aead::decrypt(&[0u8; 32], &data, b"");
    }
}
