//! Independent HQC-256 reference vector from hqc-kem's vendored official KAT.
//! This verifies the pinned draft primitive separately from pqbox's own frozen combiner vectors.
#![cfg(feature = "suite-hqc")]

use hqc_kem::hqc256;
use serde_json::Value;
use sha3::{Digest, Sha3_256};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hqc256_reference_known_answer() {
    let v: Value = serde_json::from_str(include_str!("vectors/hqc256-reference.json")).unwrap();
    let bytes = |key: &str| hex(v[key].as_str().unwrap());
    let seed: [u8; 32] = bytes("keygen_seed").try_into().unwrap();
    let (pk, sk) = hqc256::generate_key_deterministic(&seed);
    assert_eq!(Sha3_256::digest(pk.as_ref()).as_slice(), bytes("public_key_sha3_256"));
    assert_eq!(Sha3_256::digest(sk.as_ref()).as_slice(), bytes("secret_key_sha3_256"));
    let salt: [u8; 16] = bytes("salt").try_into().unwrap();
    let (ct, ss) = pk.encapsulate_deterministic(&bytes("message"), &salt).unwrap();
    assert_eq!(Sha3_256::digest(ct.as_ref()).as_slice(), bytes("ciphertext_sha3_256"));
    assert_eq!(ss.as_ref(), bytes("shared_secret"));
    assert_eq!(sk.decapsulate(&ct).as_ref(), ss.as_ref());
}
