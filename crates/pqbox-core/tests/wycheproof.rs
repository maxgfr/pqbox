//! Wycheproof vectors (C2SP/wycheproof, `testvectors_v1`), run through pqbox's own code paths
//! where pqbox exposes them, and through the pinned crates otherwise (ML-KEM, ML-DSA).
//!
//! Result handling: `valid` must pass, `invalid` must fail, `acceptable` may go either way unless
//! the test documents a stricter pqbox policy (for example, rejecting non-contributory X25519
//! results or compressed P-384 points).

use pqbox::aead::{self, Algorithm};
use pqbox::{hazmat, kdf};
use serde_json::Value;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/wycheproof/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}

fn flags(t: &Value) -> Vec<String> {
    t["flags"]
        .as_array()
        .map(|a| a.iter().map(|f| f.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

/// Iterates `(group, test, result)` and returns the number of tests seen.
fn each(file: &Value, mut f: impl FnMut(&Value, &Value, &str)) -> usize {
    let mut n = 0;
    for g in file["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            f(g, t, s(t, "result"));
            n += 1;
        }
    }
    n
}

#[test]
fn xchacha20_poly1305() {
    let file = load("xchacha20_poly1305_test.json");
    let n = each(&file, |g, t, result| {
        let id = &t["tcId"];
        if g["ivSize"] != 192 || g["keySize"] != 256 || g["tagSize"] != 128 {
            assert_eq!(result, "invalid", "tcId {id}");
            return;
        }
        let key: [u8; 32] = hex(s(t, "key")).try_into().unwrap();
        let (iv, aad, msg) = (hex(s(t, "iv")), hex(s(t, "aad")), hex(s(t, "msg")));
        let ct = [hex(s(t, "ct")), hex(s(t, "tag"))].concat();
        let dec = aead::decrypt_raw(Algorithm::XChaCha20Poly1305, &key, &iv, &aad, &ct);
        match result {
            "valid" => {
                assert_eq!(*dec.unwrap(), msg, "tcId {id}");
                let enc = aead::encrypt_raw(Algorithm::XChaCha20Poly1305, &key, &iv, &aad, &msg).unwrap();
                assert_eq!(enc, ct, "tcId {id}");
            }
            _ => assert!(dec.is_err(), "tcId {id}"),
        }
    });
    assert!(n > 100);
}

#[test]
fn aes_256_gcm() {
    let file = load("aes_gcm_test.json");
    let mut checked = 0;
    each(&file, |g, t, result| {
        if g["keySize"] != 256 {
            return;
        }
        let id = &t["tcId"];
        let key: [u8; 32] = hex(s(t, "key")).try_into().unwrap();
        let (iv, aad, msg) = (hex(s(t, "iv")), hex(s(t, "aad")), hex(s(t, "msg")));
        let ct = [hex(s(t, "ct")), hex(s(t, "tag"))].concat();
        let dec = aead::decrypt_raw(Algorithm::Aes256Gcm, &key, &iv, &aad, &ct);
        // pqbox only supports 96-bit nonces and 128-bit tags: anything else must be rejected.
        let supported = g["ivSize"] == 96 && g["tagSize"] == 128;
        match (result, supported) {
            ("valid", true) => {
                assert_eq!(*dec.unwrap(), msg, "tcId {id}");
                assert_eq!(
                    aead::encrypt_raw(Algorithm::Aes256Gcm, &key, &iv, &aad, &msg).unwrap(),
                    ct,
                    "tcId {id}"
                );
            }
            _ => assert!(dec.is_err(), "tcId {id}"),
        }
        checked += 1;
    });
    assert!(checked > 50);
}

#[test]
fn hkdf_sha256() {
    let file = load("hkdf_sha256_test.json");
    let n = each(&file, |_, t, result| {
        let id = &t["tcId"];
        let size = usize::try_from(t["size"].as_u64().unwrap()).unwrap();
        let out = kdf::hkdf_sha256(&hex(s(t, "ikm")), &hex(s(t, "salt")), &hex(s(t, "info")), size);
        match result {
            "valid" => assert_eq!(out.unwrap().to_vec(), hex(s(t, "okm")), "tcId {id}"),
            _ => assert!(out.is_err(), "tcId {id}"),
        }
    });
    assert!(n > 50);
}

#[test]
fn hmac_sha256() {
    let file = load("hmac_sha256_test.json");
    let n = each(&file, |g, t, result| {
        let id = &t["tcId"];
        let (key, msg, tag) = (hex(s(t, "key")), hex(s(t, "msg")), hex(s(t, "tag")));
        let full = kdf::hmac_sha256(&key, &msg).unwrap();
        let tag_len = usize::try_from(g["tagSize"].as_u64().unwrap() / 8).unwrap();
        let matches = full[..tag_len] == tag[..];
        if result == "valid" {
            assert!(matches, "tcId {id}");
            // pqbox's verifier only accepts full-length tags.
            assert_eq!(kdf::hmac_sha256_verify(&key, &msg, &tag), tag_len == 32, "tcId {id}");
        } else {
            assert!(!matches, "tcId {id}");
            assert!(!kdf::hmac_sha256_verify(&key, &msg, &tag), "tcId {id}");
        }
    });
    assert!(n > 50);
}

#[test]
fn ed25519_strict_verify() {
    let file = load("ed25519_test.json");
    let n = each(&file, |g, t, result| {
        let id = &t["tcId"];
        let pk: [u8; 32] = hex(s(&g["publicKey"], "pk")).try_into().unwrap();
        let ok = <[u8; 64]>::try_from(hex(s(t, "sig")))
            .is_ok_and(|sig| hazmat::ed25519_verify(&pk, &hex(s(t, "msg")), &sig));
        match result {
            "valid" => assert!(ok, "tcId {id}"),
            "invalid" => assert!(!ok, "tcId {id}"),
            _ => {}
        }
    });
    assert!(n > 100);
}

#[test]
fn x25519_rejects_low_order() {
    let file = load("x25519_test.json");
    let mut zero_rejected = 0;
    let n = each(&file, |_, t, result| {
        let id = &t["tcId"];
        let sk: [u8; 32] = hex(s(t, "private")).try_into().unwrap();
        let Ok(pk) = <[u8; 32]>::try_from(hex(s(t, "public"))) else {
            assert_eq!(result, "invalid", "tcId {id}");
            return;
        };
        let shared = hex(s(t, "shared"));
        let out = hazmat::x25519(&sk, &pk);
        if shared.iter().all(|&b| b == 0) {
            // Low-order public keys give an all-zero secret, which pqbox always rejects.
            assert!(out.is_err(), "tcId {id}");
            zero_rejected += 1;
            return;
        }
        match result {
            "valid" | "acceptable" => assert_eq!(out.unwrap().to_vec(), shared, "tcId {id}"),
            _ => assert!(out.is_err() || out.unwrap().to_vec() != shared, "tcId {id}"),
        }
    });
    assert!(n > 100);
    assert!(zero_rejected > 0, "the file contains low-order points");
}

#[test]
fn ecdh_p384_rejects_invalid_points() {
    let file = load("ecdh_secp384r1_ecpoint_test.json");
    let mut invalid_curve = 0;
    let n = each(&file, |_, t, result| {
        let id = &t["tcId"];
        let mut sk = hex(s(t, "private"));
        // ASN.1 integers may carry a leading zero byte.
        while sk.len() > 48 && sk[0] == 0 {
            sk.remove(0);
        }
        let mut padded = [0u8; 48];
        padded[48 - sk.len()..].copy_from_slice(&sk);
        let public = hex(s(t, "public"));
        let out = hazmat::ecdh_p384(&padded, &public);
        let uncompressed = public.len() == 97 && public[0] == 0x04;
        if flags(t).iter().any(|f| f == "InvalidCurveAttack") {
            invalid_curve += 1;
        }
        match (result, uncompressed) {
            ("valid", true) => assert_eq!(out.unwrap().to_vec(), hex(s(t, "shared")), "tcId {id}"),
            ("acceptable", true) => {}
            // Everything else must be rejected: invalid points, and (pqbox policy) every
            // compressed or otherwise non-uncompressed encoding, even when Wycheproof calls it valid.
            _ => assert!(out.is_err(), "tcId {id}"),
        }
    });
    assert!(n > 100);
    assert!(invalid_curve > 0, "the file contains invalid-curve points");
}

#[test]
fn ecdsa_p384_sha384_p1363() {
    let file = load("ecdsa_secp384r1_sha384_p1363_test.json");
    let mut high_s_rejected = 0;
    let n = each(&file, |g, t, result| {
        let id = &t["tcId"];
        let pk = hex(s(&g["publicKey"], "uncompressed"));
        let sig = hex(s(t, "sig"));
        let ok = hazmat::ecdsa_p384_verify(&pk, &hex(s(t, "msg")), &sig);
        // pqbox policy: only low-s signatures verify (non-malleability), even when Wycheproof
        // calls a high-s signature valid.
        let low_s = p384::ecdsa::Signature::from_slice(&sig).is_ok_and(|e| e.normalize_s() == e);
        match result {
            "valid" if low_s => assert!(ok, "tcId {id}"),
            "valid" => {
                assert!(!ok, "tcId {id}: high-s accepted");
                high_s_rejected += 1;
            }
            "invalid" => assert!(!ok, "tcId {id}"),
            _ => assert!(!ok || low_s, "tcId {id}"),
        }
    });
    assert!(n > 100);
    assert!(high_s_rejected > 0, "the file contains valid high-s signatures");
}

macro_rules! mlkem_test {
    ($test:ident, $params:ty, $file:literal) => {
        #[test]
        fn $test() {
            use ml_kem::{Decapsulate, KeyExport};
            let file = load($file);
            let n = each(&file, |_, t, result| {
                let id = &t["tcId"];
                // Invalid seed lengths must be refused by the typed seed.
                let Ok(seed) = ml_kem::Seed::try_from(&hex(s(t, "seed"))[..]) else {
                    assert_eq!(result, "invalid", "tcId {id}");
                    return;
                };
                let dk = ml_kem::DecapsulationKey::<$params>::from_seed(seed);
                let ek_ok = dk.encapsulation_key().to_bytes().as_slice() == &hex(s(t, "ek"))[..];
                let c = hex(s(t, "c"));
                let k_ok = ml_kem::Ciphertext::<$params>::try_from(&c[..])
                    .is_ok_and(|ct| <[u8; 32]>::from(dk.decapsulate(&ct)).to_vec() == hex(s(t, "K")));
                match result {
                    "valid" => assert!(ek_ok && k_ok, "tcId {id}"),
                    "invalid" => assert!(!(ek_ok && k_ok), "tcId {id}"),
                    _ => {}
                }
            });
            assert!(n > 100, $file);
        }
    };
}

mlkem_test!(mlkem_768, ml_kem::MlKem768, "mlkem_768_test.json");
mlkem_test!(mlkem_1024, ml_kem::MlKem1024, "mlkem_1024_test.json");

fn mldsa<P: ml_dsa::MlDsaParams>(name: &str) {
    let file = load(name);
    let n = each(&file, |g, t, result| {
        let id = &t["tcId"];
        let pk = hex(s(g, "publicKey"));
        let ctx = t["ctx"].as_str().map(hex).unwrap_or_default();
        let ok = ml_dsa::EncodedVerifyingKey::<P>::try_from(&pk[..]).is_ok_and(|enc| {
            let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
            ml_dsa::Signature::<P>::try_from(&hex(s(t, "sig"))[..])
                .is_ok_and(|sig| vk.verify_with_context(&hex(s(t, "msg")), &ctx, &sig))
        });
        match result {
            "valid" => assert!(ok, "tcId {id}"),
            "invalid" => assert!(!ok, "tcId {id}"),
            _ => {}
        }
    });
    assert!(n > 50, "{name}");
}

#[test]
fn mldsa_65_verify() {
    mldsa::<ml_dsa::MlDsa65>("mldsa_65_verify_test.json");
}

#[test]
fn mldsa_87_verify() {
    mldsa::<ml_dsa::MlDsa87>("mldsa_87_verify_test.json");
}
