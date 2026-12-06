//! Frozen pqbox known answers (`tests/vectors/pqbox/`, generated once by `examples/gen-kat.rs`).
//!
//! The KEM combiners, sealed boxes, composite signatures and serializations have no external
//! vectors, so these pin their exact bytes. The first test needs no key generation: it parses
//! the frozen secret keys, decapsulates, opens and verifies, and replays the deterministic RNG to
//! re-encapsulate, re-seal and re-sign byte for byte. The second checks that key generation from
//! the same RNG still gives the frozen keys.
//!
//! Runs with any suite feature, and checks the suites compiled in.
#![cfg(any(feature = "suite-max", feature = "suite-xwing"))]

mod common;

use common::det_rng::DetRng;
use pqbox::{Suite, SuitePolicy, kem, seal, sign};
use serde_json::Value;
use sha3::{Digest, Sha3_256};

const ALL: SuitePolicy = SuitePolicy::ALL;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/pqbox")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}

/// The vectors of every suite compiled into this build.
fn vectors() -> Vec<(Suite, Value)> {
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(dir().join("kat.json")).unwrap()).unwrap();
    let all = doc["suites"].as_array().unwrap();
    assert_eq!(all.len(), 4, "one entry per suite");
    let out: Vec<_> = all
        .iter()
        .filter_map(|v| Suite::from_name(s(v, "suite")).ok().map(|suite| (suite, v.clone())))
        .collect();
    assert_eq!(out.len(), Suite::ALL.len());
    out
}

fn kem_secret_key(kem: &Value) -> Vec<u8> {
    match kem["secret_key_file"].as_str() {
        Some(file) => std::fs::read(dir().join(file)).unwrap(),
        None => hex(s(kem, "secret_key")),
    }
}

#[test]
fn frozen_answers_without_key_generation() {
    for (suite, v) in vectors() {
        let name = suite.name();
        let (k, sl, sg) = (&v["kem"], &v["seal"], &v["sign"]);

        // KEM: parse, decapsulate, and re-encapsulate with the same randomness.
        let sk_bytes = kem_secret_key(k);
        let sk = kem::SecretKey::from_bytes_with_policy(&sk_bytes, ALL).unwrap();
        assert_eq!(*sk.to_bytes(), sk_bytes, "{name}");
        let pk = sk.public_key().to_bytes();
        assert_eq!(
            hex(s(k, "public_key_sha3_256")),
            Sha3_256::digest(&pk).to_vec(),
            "{name}"
        );
        if let Some(frozen) = k["public_key"].as_str() {
            assert_eq!(pk, hex(frozen), "{name}");
            assert_eq!(kem::PublicKey::from_bytes_with_policy(&pk, ALL).unwrap().to_bytes(), pk);
        }
        let ct = kem::Ciphertext::from_bytes_with_policy(&hex(s(k, "ciphertext")), ALL).unwrap();
        let ss = hex(s(k, "shared_secret"));
        assert_eq!(sk.decapsulate(&ct).unwrap().as_bytes()[..], ss[..], "{name}");
        let (ct2, ss2) = sk
            .public_key()
            .encapsulate(&mut DetRng::new(s(k, "encaps_label")))
            .unwrap();
        assert_eq!(ct2.to_bytes(), hex(s(k, "ciphertext")), "{name}");
        assert_eq!(ss2.as_bytes()[..], ss[..], "{name}");

        // Sealed box: open, and re-seal with the same randomness.
        let sealed = hex(s(sl, "sealed"));
        let plaintext = hex(s(sl, "plaintext"));
        assert_eq!(*seal::open_with_policy(&sk, &sealed, ALL).unwrap(), plaintext, "{name}");
        let resealed = seal::seal(sk.public_key(), &plaintext, &mut DetRng::new(s(sl, "label"))).unwrap();
        assert_eq!(resealed, sealed, "{name}");

        // Composite signature: verify, and re-sign with the same randomness.
        let ssk = sign::SecretKey::from_bytes_with_policy(&hex(s(sg, "secret_key")), ALL).unwrap();
        let spk = sign::PublicKey::from_bytes_with_policy(&hex(s(sg, "public_key")), ALL).unwrap();
        assert_eq!(ssk.public_key(), &spk, "{name}");
        let msg = hex(s(sg, "message"));
        let sig = sign::Signature::from_bytes_with_policy(&hex(s(sg, "signature")), ALL).unwrap();
        spk.verify(&msg, &sig).unwrap();
        assert!(spk.verify(b"another message", &sig).is_err());
        let resigned = ssk.sign(&msg, &mut DetRng::new(s(sg, "label"))).unwrap();
        assert_eq!(resigned.to_bytes(), sig.to_bytes(), "{name}");
    }
}

#[test]
fn key_generation_reproduces_the_frozen_keys() {
    // Classic McEliece key generation needs more than the 2 MiB of a default test thread.
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(key_generation)
        .unwrap()
        .join()
        .unwrap();
}

fn key_generation() {
    for (suite, v) in vectors() {
        let name = suite.name();
        let sk = kem::SecretKey::generate(suite, &mut DetRng::new(s(&v["kem"], "keygen_label"))).unwrap();
        assert!(*sk.to_bytes() == kem_secret_key(&v["kem"]), "{name}");
        let ssk = sign::SecretKey::generate(suite, &mut DetRng::new(s(&v["sign"], "keygen_label"))).unwrap();
        assert_eq!(*ssk.to_bytes(), hex(s(&v["sign"], "secret_key")), "{name}");
    }
}
