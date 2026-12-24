//! Runs with any set of cargo features (`--no-default-features`, each feature alone, all of
//! them). The always-compiled primitives work, and every frozen object of a suite that is compiled
//! out (`tests/vectors/pqbox/kat.json`) is refused with `Error::SuiteNotEnabled`: never parsed,
//! never read as another suite, never a panic.

use pqbox::aead::{self, Algorithm};
use pqbox::{Error, hash, kdf};
use rand_core::UnwrapErr;

#[cfg(feature = "password")]
mod common;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

#[test]
fn symmetric_primitives_are_always_compiled() {
    let key = aead::generate_key(&mut rng());
    for alg in [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm] {
        let ct = aead::encrypt(alg, &key[..], b"plaintext", b"aad", &mut rng()).unwrap();
        assert_eq!(*aead::decrypt(&key[..], &ct, b"aad").unwrap(), b"plaintext");
        assert_eq!(aead::decrypt(&key[..], &ct, b"other"), Err(Error::Decrypt));
    }
    assert_eq!(hash::sha256(b"abc")[..4], [0xba, 0x78, 0x16, 0xbf]);
    assert_eq!(hash::sha3_256(b"abc")[..4], [0x3a, 0x98, 0x5d, 0xa7]);
    assert_eq!(hash::blake3(b"abc")[..4], [0x64, 0x37, 0xb3, 0xac]);
    let okm = kdf::hkdf_sha256(b"ikm", b"salt", b"info", 42).unwrap();
    assert_eq!(okm.len(), 42);
    let tag = kdf::hmac_sha256(b"key", b"message").unwrap();
    assert!(kdf::hmac_sha256_verify(b"key", b"message", &tag));
    assert!(pqbox::ct_eq(b"same", b"same") && !pqbox::ct_eq(b"same", b"diff"));
}

#[cfg(feature = "password")]
#[test]
fn rejected_password_costs_do_not_consume_randomness() {
    use common::det_rng::DetRng;
    use pqbox::password::{self, Params};

    let mut rng = DetRng::new("invalid-cost");
    let invalid = Params {
        m_cost: 1,
        ..Params::default()
    };
    assert!(matches!(
        password::hash_password(b"pw", invalid, &mut rng),
        Err(Error::InvalidParams(_))
    ));
    assert_eq!(
        password::generate_salt(&mut rng),
        password::generate_salt(&mut DetRng::new("invalid-cost"))
    );
}

#[cfg(feature = "password")]
#[test]
fn password_hashing_with_the_password_feature() {
    use pqbox::password::{self, Params};
    let small = Params {
        m_cost: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let phc = password::hash_password(b"hunter2", small, &mut rng()).unwrap();
    password::verify_password(b"hunter2", &phc).unwrap();
    assert_eq!(
        password::verify_password(b"hunter3", &phc),
        Err(Error::PasswordMismatch)
    );
    let salt = password::generate_salt(&mut rng());
    let a = password::derive_key(b"pw", &salt, small, 32).unwrap();
    let b = password::derive_key(b"pw", &salt, small, 32).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
}

#[cfg(any(feature = "suite-max", feature = "suite-xwing"))]
mod suites {
    use pqbox::{Error, Suite, SuitePolicy, kem, seal, sign};
    use serde_json::Value;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/pqbox")
    }

    /// Every suite, and whether this build compiles it.
    const SUITES: [(&str, bool); 4] = [
        ("xwing", cfg!(feature = "suite-xwing")),
        ("pqbox-max", cfg!(feature = "suite-max")),
        ("pqbox-paranoid", cfg!(feature = "paranoid")),
        ("pqbox-hqc", cfg!(feature = "suite-hqc")),
    ];

    /// The frozen serialized objects of one suite: KEM public key, KEM secret key, KEM
    /// ciphertext, sealed box, signing public key, signing secret key and signature.
    fn objects(v: &Value) -> Vec<(&'static str, Vec<u8>)> {
        let field = |section: &str, key: &str| hex(v[section][key].as_str().unwrap());
        let kem_sk = match v["kem"]["secret_key_file"].as_str() {
            Some(file) => std::fs::read(dir().join(file)).unwrap(),
            None => field("kem", "secret_key"),
        };
        let mut out = vec![
            ("kem secret key", kem_sk),
            ("kem ciphertext", field("kem", "ciphertext")),
            ("sealed box", field("seal", "sealed")),
            ("sign public key", field("sign", "public_key")),
            ("sign secret key", field("sign", "secret_key")),
            ("signature", field("sign", "signature")),
        ];
        if v["kem"]["public_key"].is_string() {
            out.push(("kem public key", field("kem", "public_key")));
        }
        out
    }

    /// Parses `bytes` as the object `what` under `policy`.
    fn parse(what: &str, bytes: &[u8], policy: SuitePolicy) -> Result<(), Error> {
        match what {
            "kem public key" => kem::PublicKey::from_bytes_with_policy(bytes, policy).map(drop),
            "kem secret key" => kem::SecretKey::from_bytes_with_policy(bytes, policy).map(drop),
            "kem ciphertext" => kem::Ciphertext::from_bytes_with_policy(bytes, policy).map(drop),
            "sealed box" => {
                // Any key of a compiled suite: the suite byte is checked before the key is used.
                let sk = kem::SecretKey::generate(Suite::ALL[0], &mut super::rng()).unwrap();
                seal::open_with_policy(&sk, bytes, policy).map(drop)
            }
            "sign public key" => sign::PublicKey::from_bytes_with_policy(bytes, policy).map(drop),
            "sign secret key" => sign::SecretKey::from_bytes_with_policy(bytes, policy).map(drop),
            "signature" => sign::Signature::from_bytes_with_policy(bytes, policy).map(drop),
            other => panic!("unknown object {other}"),
        }
    }

    #[test]
    fn compiled_out_suites_are_refused_with_suite_not_enabled() {
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(dir().join("kat.json")).unwrap()).unwrap();
        let vectors = doc["suites"].as_array().unwrap();
        let mut compiled_out = 0;
        for (name, enabled) in SUITES {
            assert_eq!(Suite::from_name(name).is_ok(), enabled, "{name}");
            if enabled {
                continue;
            }
            compiled_out += 1;
            assert_eq!(Suite::from_name(name), Err(Error::SuiteNotEnabled(name)));
            let v = vectors.iter().find(|v| v["suite"] == name).unwrap();
            for (what, bytes) in objects(v) {
                // Refused whatever the policy: the suite is unknown to this build before any
                // policy is applied.
                for policy in [SuitePolicy::ALL, SuitePolicy::DEFAULT, SuitePolicy::NONE] {
                    assert_eq!(
                        parse(what, &bytes, policy),
                        Err(Error::SuiteNotEnabled(name)),
                        "{name} {what}"
                    );
                }
            }
        }
        assert_eq!(Suite::ALL.len(), SUITES.len() - compiled_out);
    }

    #[test]
    fn compiled_suites_round_trip() {
        let mut rng = super::rng();
        // Classic McEliece key generation is slow and covered by the frozen KATs.
        for suite in Suite::ALL.into_iter().filter(|s| s.name() != "pqbox-paranoid") {
            let policy = SuitePolicy::only(suite);
            let sk = kem::SecretKey::generate(suite, &mut rng).unwrap();
            let sealed = seal::seal(sk.public_key(), b"hello", &mut rng).unwrap();
            assert_eq!(*seal::open_with_policy(&sk, &sealed, policy).unwrap(), b"hello");
            let ssk = sign::SecretKey::generate(suite, &mut rng).unwrap();
            let sig = ssk.sign(b"hello", &mut rng).unwrap();
            let pk = sign::PublicKey::from_bytes_with_policy(&ssk.public_key().to_bytes(), policy).unwrap();
            pk.verify(b"hello", &sig).unwrap();
        }
    }
}
