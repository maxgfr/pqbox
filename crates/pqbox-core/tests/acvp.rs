//! NIST ACVP vectors for ML-KEM (FIPS 203) and ML-DSA (FIPS 204), run through pqbox's own code
//! paths where pqbox exposes them (its KEM key parsers, `hazmat` for ML-DSA), and through the
//! pinned crates otherwise. The SLH-DSA ones are in `kat.rs`.

use libcrux_ml_kem::mlkem1024::{MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey, portable};
use ml_kem::{Decapsulate, KeyExport};
use pqbox::{Suite, hazmat, kem};
use serde_json::Value;

/// The P-384 key pair of RFC 6979 A.2.6 and the X25519 base point: valid classical halves for the
/// hybrid keys that carry the vectors' ML-KEM keys.
const P384_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
const P384_PUB: &str = concat!(
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"
);
const X25519_BASE: [u8; 32] = {
    let mut u = [0; 32];
    u[0] = 9;
    u
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes(t: &Value, field: &str) -> Vec<u8> {
    hex(t[field].as_str().unwrap_or_else(|| panic!("no {field}")))
}

/// Runs `f(parameter set, group, test)` on every test of the file and checks how many there were.
fn each(name: &str, expected: usize, mut f: impl FnMut(&str, &Value, &Value)) {
    let path = format!("{}/tests/vectors/acvp/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut n = 0;
    for g in file["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            f(g["parameterSet"].as_str().unwrap(), g, t);
            n += 1;
        }
    }
    assert_eq!(n, expected, "{name}");
}

#[test]
fn ml_kem_keygen() {
    each("ML-KEM-keyGen-FIPS203", 50, |set, _, t| {
        let id = &t["tcId"];
        let seed = [bytes(t, "d"), bytes(t, "z")].concat();
        if set == "ML-KEM-1024" {
            let sk = kem::SecretKey::from_raw(Suite::Max, &[&seed[..], &hex(P384_X)].concat()).unwrap();
            assert_eq!(sk.public_key().as_raw()[..1568], bytes(t, "ek"), "tcId {id}");
            let kp = portable::generate_key_pair(seed.try_into().unwrap());
            assert_eq!(kp.sk()[..], bytes(t, "dk"), "tcId {id}");
        } else {
            let seed = ml_kem::Seed::try_from(&seed[..]).unwrap();
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed);
            assert_eq!(dk.encapsulation_key().to_bytes()[..], bytes(t, "ek"), "tcId {id}");
        }
    });
}

/// Encapsulation, decapsulation (including implicit rejection of modified ciphertexts), and the
/// encapsulation key check, which pqbox's public key parsers run.
#[test]
fn ml_kem_encap_decap() {
    each("ML-KEM-encapDecap-FIPS203", 90, |set, g, t| {
        let id = &t["tcId"];
        let max = set == "ML-KEM-1024";
        match g["function"].as_str().unwrap() {
            "encapsulation" if max => {
                let ek = MlKem1024PublicKey::try_from(&bytes(t, "ek")[..]).unwrap();
                let (c, k) = portable::encapsulate(&ek, bytes(t, "m").try_into().unwrap());
                assert_eq!(c.as_ref()[..], bytes(t, "c"), "tcId {id}");
                assert_eq!(k[..], bytes(t, "k"), "tcId {id}");
            }
            "decapsulation" if max => {
                let dk = MlKem1024PrivateKey::try_from(&bytes(t, "dk")[..]).unwrap();
                let c = MlKem1024Ciphertext::try_from(&bytes(t, "c")[..]).unwrap();
                assert_eq!(portable::decapsulate(&dk, &c)[..], bytes(t, "k"), "tcId {id}");
            }
            // The `xwing` suite has no encapsulation with a chosen `m`: Wycheproof covers it through
            // pqbox's keys.
            "encapsulation" => {}
            "decapsulation" => {
                let dk = ml_kem::ExpandedDecapsulationKey::<ml_kem::MlKem768>::try_from(&bytes(t, "dk")[..]).unwrap();
                // These vectors have no seed, the only form pqbox stores.
                #[allow(deprecated)]
                let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_expanded(&dk).unwrap();
                let c = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(&bytes(t, "c")[..]).unwrap();
                assert_eq!(dk.decapsulate(&c)[..], bytes(t, "k"), "tcId {id}");
            }
            "encapsulationKeyCheck" => {
                let (suite, classical) = if max {
                    (Suite::Max, hex(P384_PUB))
                } else {
                    (Suite::XWing, X25519_BASE.to_vec())
                };
                let parsed = kem::PublicKey::from_raw(suite, &[bytes(t, "ek"), classical].concat());
                assert_eq!(
                    parsed.is_ok(),
                    t["testPassed"].as_bool().unwrap(),
                    "tcId {id}: {}",
                    t["reason"]
                );
            }
            other => panic!("unexpected function {other}"),
        }
    });
}

#[test]
fn ml_dsa_keygen() {
    each("ML-DSA-keyGen-FIPS204", 50, |set, _, t| {
        let seed: [u8; 32] = bytes(t, "seed").try_into().unwrap();
        let pk = if set == "ML-DSA-87" {
            hazmat::mldsa87_public_key(&seed)
        } else {
            hazmat::mldsa65_public_key(&seed)
        };
        assert_eq!(pk, bytes(t, "pk"), "tcId {}", t["tcId"]);
    });
}

/// Signature verification (external interface, pure), through the function the composite
/// signatures call.
#[test]
fn ml_dsa_sigver() {
    each("ML-DSA-sigVer-FIPS204", 30, |set, _, t| {
        let verify = if set == "ML-DSA-87" {
            hazmat::mldsa87_verify
        } else {
            hazmat::mldsa65_verify
        };
        let ok = verify(
            &bytes(t, "pk"),
            &bytes(t, "message"),
            &bytes(t, "context"),
            &bytes(t, "signature"),
        );
        assert_eq!(
            ok,
            t["testPassed"].as_bool().unwrap(),
            "tcId {}: {}",
            t["tcId"],
            t["reason"]
        );
    });
}
