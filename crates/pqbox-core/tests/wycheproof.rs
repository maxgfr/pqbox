//! Wycheproof vectors (C2SP/wycheproof, `testvectors_v1`), run through pqbox's own code paths
//! where pqbox exposes them (its public key parsers and KEM encapsulation for the ML-KEM encaps
//! vectors, `hazmat` for ML-DSA, ECDSA, ECDH, X25519 and Ed25519), and through the pinned crates
//! otherwise (ML-KEM key generation and decapsulation).
//!
//! Result handling: `valid` must pass, `invalid` must fail, `acceptable` may go either way unless
//! the test documents a stricter pqbox policy (for example, rejecting non-contributory X25519
//! results or compressed P-384 points).

use std::convert::Infallible;

use pqbox::aead::{self, Algorithm};
use pqbox::{Suite, hazmat, kdf, kem};
use rand_core::{TryCryptoRng, TryRng, utils};
use serde_json::Value;
use sha3::{Digest, Sha3_256};

/// Replays fixed bytes as randomness.
struct FixedRng(Vec<u8>);

impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        assert!(self.0.len() >= dest.len(), "test vector randomness exhausted");
        dest.copy_from_slice(&self.0[..dest.len()]);
        self.0.drain(..dest.len());
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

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

/// The ML-KEM-1024 key generation and decapsulation vectors again, through libcrux's portable
/// code, which `pqbox-max` and `pqbox-paranoid` use (RustCrypto's `ml-kem` above is X-Wing's).
#[test]
fn mlkem_1024_libcrux() {
    use libcrux_ml_kem::mlkem1024::{MlKem1024Ciphertext, portable};
    let file = load("mlkem_1024_test.json");
    let n = each(&file, |_, t, result| {
        let id = &t["tcId"];
        let Ok(seed) = <[u8; 64]>::try_from(&hex(s(t, "seed"))[..]) else {
            assert_eq!(result, "invalid", "tcId {id}");
            return;
        };
        let kp = portable::generate_key_pair(seed);
        let ek_ok = kp.pk()[..] == hex(s(t, "ek"))[..];
        let c = hex(s(t, "c"));
        let k_ok = MlKem1024Ciphertext::try_from(&c[..])
            .is_ok_and(|ct| portable::decapsulate(kp.private_key(), &ct)[..] == hex(s(t, "K"))[..]);
        match result {
            "valid" => assert!(ek_ok && k_ok, "tcId {id}"),
            "invalid" => assert!(!(ek_ok && k_ok), "tcId {id}"),
            _ => {}
        }
    });
    assert!(n > 100);
}

/// `(public key, message, context, signature) -> valid`.
type MlDsaVerify = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

/// ML-DSA verification through `hazmat`, the function the composite signatures call.
fn mldsa(name: &str, verify: MlDsaVerify) {
    let file = load(name);
    let n = each(&file, |g, t, result| {
        let id = &t["tcId"];
        let pk = hex(s(g, "publicKey"));
        let ctx = t["ctx"].as_str().map(hex).unwrap_or_default();
        let ok = verify(&pk, &hex(s(t, "msg")), &ctx, &hex(s(t, "sig")));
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
    mldsa("mldsa_65_verify_test.json", hazmat::mldsa65_verify);
}

#[test]
fn mldsa_87_verify() {
    mldsa("mldsa_87_verify_test.json", hazmat::mldsa87_verify);
}

type MlDsaSign = fn(&[u8; 32], &[u8], &[u8], &mut FixedRng) -> pqbox::Result<Vec<u8>>;

/// ML-DSA signing known answers (Wycheproof `mldsa_*_sign_seed`): key generation from the seed,
/// then signing through `hazmat`, the function the composite signatures call, with the
/// deterministic `rnd` (all zeros) or the vector's `rnd` for hedged vectors. `Internal` vectors
/// (a precomputed mu, no message) have no counterpart in pqbox and are skipped.
fn mldsa_sign_seed(name: &str, public_key: fn(&[u8; 32]) -> Vec<u8>, sign: MlDsaSign, verify: MlDsaVerify) {
    let file = load(name);
    let (mut signed, mut skipped) = (0, 0);
    each(&file, |g, t, result| {
        let id = &t["tcId"];
        let flags = flags(t);
        if flags.iter().any(|f| f == "Internal") {
            skipped += 1;
            return;
        }
        let Ok(seed) = <[u8; 32]>::try_from(&hex(s(g, "privateSeed"))[..]) else {
            assert_eq!(result, "invalid", "tcId {id}: a seed of the wrong length");
            return;
        };
        let msg = hex(s(t, "msg"));
        let ctx = t["ctx"].as_str().map(hex).unwrap_or_default();
        let rnd = t["rnd"].as_str().map_or_else(|| vec![0u8; 32], hex);
        let sig = sign(&seed, &msg, &ctx, &mut FixedRng(rnd));
        match result {
            "valid" => {
                let pk = hex(s(g, "publicKey"));
                assert_eq!(public_key(&seed), pk, "tcId {id}");
                let sig = sig.unwrap_or_else(|e| panic!("tcId {id}: {e}"));
                assert_eq!(sig, hex(s(t, "sig")), "tcId {id}");
                assert!(verify(&pk, &msg, &ctx, &sig), "tcId {id}");
                signed += 1;
            }
            "invalid" => assert!(sig.is_err(), "tcId {id}"),
            _ => {}
        }
    });
    assert!(signed > 50 && skipped > 0, "{name}: {signed} signed, {skipped} skipped");
}

#[test]
fn mldsa_65_sign_seed() {
    mldsa_sign_seed(
        "mldsa_65_sign_seed_test.json",
        hazmat::mldsa65_public_key,
        hazmat::mldsa65_sign,
        hazmat::mldsa65_verify,
    );
}

#[test]
fn mldsa_87_sign_seed() {
    mldsa_sign_seed(
        "mldsa_87_sign_seed_test.json",
        hazmat::mldsa87_public_key,
        hazmat::mldsa87_sign,
        hazmat::mldsa87_verify,
    );
}

/// RFC 6979 A.2.6: the P-384 key pair used as the classical half of `pqbox-max` keys.
const P384_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
const P384_PUB: &str = concat!(
    "04",
    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
);
/// RFC 7748 section 6.1: Alice's X25519 key pair, the classical half of `xwing` keys.
const X25519_SK: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const X25519_PK: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

/// Wycheproof ML-KEM encapsulation vectors through pqbox's KEM public key parser and
/// encapsulation: each `ek` becomes the ML-KEM half of a `pqbox-max` (ML-KEM-1024) or `xwing`
/// (ML-KEM-768) public key whose classical half is a fixed valid key.
///
/// - `invalid` keys (wrong length, or coefficients not reduced mod q: the FIPS 203 modulus
///   check) must be refused by the parser;
/// - `valid` keys must parse, and encapsulating with the vector's `m` must give its ML-KEM
///   ciphertext `c`, and a combined shared secret equal to the suite's combiner applied to its
///   `K` (the classical share is recomputed from the fixed key's secret half).
fn mlkem_encaps(name: &str, suite: Suite) {
    let file = load(name);
    let xwing = suite == Suite::XWing;
    // The fixed classical key pair (public half in the key, secret half to recompute the share).
    let (public_half, secret_half, label): (Vec<u8>, Vec<u8>, &[u8]) = if xwing {
        (hex(X25519_PK), hex(X25519_SK), br"\.//^\")
    } else {
        (hex(P384_PUB), hex(P384_X), kem::LABEL_MAX)
    };
    let (mut valid, mut refused) = (0, 0);
    each(&file, |_, t, result| {
        let id = &t["tcId"];
        let ek = hex(s(t, "ek"));
        let parsed = kem::PublicKey::from_raw(suite, &[&ek[..], &public_half].concat());
        match result {
            "valid" => {
                let pk = parsed.unwrap_or_else(|e| panic!("tcId {id}: {e}"));
                // ML-KEM's message m, then the classical ephemeral secret.
                let eph = if xwing {
                    vec![0x42; 32]
                } else {
                    hex(P384_X).iter().map(|b| b ^ 0x01).collect()
                };
                let mut rng = FixedRng([hex(s(t, "m")), eph].concat());
                let (ct, ss) = pk.encapsulate(&mut rng).unwrap();
                let ct = ct.as_raw();
                let c = hex(s(t, "c"));
                assert_eq!(&ct[..c.len()], &c[..], "tcId {id}");
                let ct_x = &ct[c.len()..];
                let ss_x = if xwing {
                    hazmat::x25519(&secret_half[..].try_into().unwrap(), &ct_x.try_into().unwrap())
                        .unwrap()
                        .to_vec()
                } else {
                    hazmat::ecdh_p384(&secret_half[..].try_into().unwrap(), ct_x)
                        .unwrap()
                        .to_vec()
                };
                let expected = Sha3_256::new()
                    .chain_update(hex(s(t, "K")))
                    .chain_update(&ss_x)
                    .chain_update(ct_x)
                    .chain_update(&public_half)
                    .chain_update(label)
                    .finalize();
                assert_eq!(ss.as_bytes()[..], expected[..], "tcId {id}");
                valid += 1;
            }
            "invalid" => {
                assert!(parsed.is_err(), "tcId {id}: {:?}", flags(t));
                refused += 1;
            }
            _ => {}
        }
    });
    assert!(valid > 100 && refused > 100, "{name}: {valid} valid, {refused} refused");
}

#[test]
fn mlkem_768_encaps_through_xwing_keys() {
    mlkem_encaps("mlkem_768_encaps_test.json", Suite::XWing);
}

#[test]
fn mlkem_1024_encaps_through_pqbox_max_keys() {
    mlkem_encaps("mlkem_1024_encaps_test.json", Suite::Max);
}
