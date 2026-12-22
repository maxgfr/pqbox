//! Negative tests for every suite: truncation, extension, bit flips in every field, wrong
//! version/suite/type bytes, degenerate classical keys, and each component of a composite
//! signature failing on its own.

use std::sync::OnceLock;

use pqbox::format::HEADER_LEN;
use pqbox::{Error, Suite, SuitePolicy, kem, seal, sign};
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// These tests exercise every suite on purpose, so they parse and open under a policy that
/// allows every suite compiled in; `default_policy_refuses_*` checks the default.
const ALL: SuitePolicy = SuitePolicy::ALL;

fn open_any(sk: &kem::SecretKey, sealed: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    seal::open_with_policy(sk, sealed, ALL)
}

fn kem_key(suite: Suite) -> &'static kem::SecretKey {
    static KEYS: OnceLock<Vec<kem::SecretKey>> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        Suite::ALL
            .iter()
            .map(|s| kem::SecretKey::generate(*s, &mut rng()).unwrap())
            .collect()
    });
    &keys[Suite::ALL.iter().position(|s| *s == suite).unwrap()]
}

fn sign_key(suite: Suite) -> &'static sign::SecretKey {
    static KEYS: OnceLock<Vec<sign::SecretKey>> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        Suite::ALL
            .iter()
            .map(|s| sign::SecretKey::generate(*s, &mut rng()).unwrap())
            .collect()
    });
    &keys[Suite::ALL.iter().position(|s| *s == suite).unwrap()]
}

/// Positions to flip: every header byte, both sides of every field boundary, and ~256 positions
/// spread over the whole object.
fn positions(len: usize, boundaries: &[usize]) -> Vec<usize> {
    let mut p: Vec<usize> = (0..HEADER_LEN).collect();
    for &b in boundaries {
        for d in [0usize, 1, 2] {
            if b >= d && b - d < len {
                p.push(b - d);
            }
            if b + d < len {
                p.push(b + d);
            }
        }
    }
    p.extend((0..len).step_by(len / 256 + 1));
    p.push(len - 1);
    p.sort_unstable();
    p.dedup();
    p
}

/// Every object parser rejects truncation, extension, a bad version, an unknown suite and a
/// mismatched object type.
fn check_framing<T: std::fmt::Debug>(bytes: &[u8], parse: impl Fn(&[u8]) -> Result<T, Error>) {
    parse(bytes).unwrap();
    assert!(parse(&bytes[..bytes.len() - 1]).is_err(), "truncated");
    assert!(parse(&[bytes, &[0u8]].concat()).is_err(), "extended");
    assert!(parse(&bytes[..HEADER_LEN]).is_err(), "header only");
    assert!(parse(&[]).is_err(), "empty");
    let mut b = bytes.to_vec();
    b[0] ^= 1;
    assert_eq!(parse(&b).unwrap_err(), Error::BadMagic);
    let mut b = bytes.to_vec();
    b[3] = 3;
    assert_eq!(parse(&b).unwrap_err(), Error::UnsupportedVersion(3));
    let mut b = bytes.to_vec();
    b[3] = 1;
    assert_eq!(parse(&b).unwrap_err(), Error::UnsupportedVersion(1));
    let mut b = bytes.to_vec();
    b[4] = 0x7e;
    assert_eq!(parse(&b).unwrap_err(), Error::UnknownKind(0x7e));
    let mut b = bytes.to_vec();
    b[5] = 0x09;
    assert_eq!(parse(&b).unwrap_err(), Error::UnknownSuite(9));
    // Distinct layouts reject relabeling. Max and HQC share signature layouts; their
    // signatures are instead separated by the suite-bound fingerprint and label.
    for other in Suite::ALL {
        let mut b = bytes.to_vec();
        if b[5] != other.id() {
            let same_sign_layout = matches!((b[5], other.id()), (2, 4) | (4, 2)) && matches!(b[4], 0x11..=0x13);
            b[5] = other.id();
            if !same_sign_layout {
                assert!(parse(&b).is_err(), "relabeled as {other}");
            }
        }
    }
}

#[test]
fn kem_objects_framing() {
    for suite in Suite::ALL {
        let sk = kem_key(suite);
        let (ct, _) = sk.public_key().encapsulate(&mut rng()).unwrap();
        check_framing(&sk.public_key().to_bytes(), |b| {
            kem::PublicKey::from_bytes_with_policy(b, ALL)
        });
        check_framing(&sk.to_bytes(), |b| kem::SecretKey::from_bytes_with_policy(b, ALL));
        check_framing(&ct.to_bytes(), |b| kem::Ciphertext::from_bytes_with_policy(b, ALL));
        // Mismatched key types.
        assert!(matches!(
            kem::SecretKey::from_bytes_with_policy(&sk.public_key().to_bytes(), ALL),
            Err(Error::WrongKind { .. })
        ));
        assert!(matches!(
            kem::PublicKey::from_bytes_with_policy(&sign_key(suite).public_key().to_bytes(), ALL),
            Err(Error::WrongKind { .. })
        ));
    }
}

#[test]
fn sign_objects_framing() {
    for suite in Suite::ALL {
        let sk = sign_key(suite);
        let sig = sk.sign(b"m", &mut rng()).unwrap();
        check_framing(&sk.public_key().to_bytes(), |b| {
            sign::PublicKey::from_bytes_with_policy(b, ALL)
        });
        check_framing(&sk.to_bytes(), |b| sign::SecretKey::from_bytes_with_policy(b, ALL));
        check_framing(&sig.to_bytes(), |b| sign::Signature::from_bytes_with_policy(b, ALL));
        assert!(matches!(
            sign::PublicKey::from_bytes_with_policy(&kem_key(suite).public_key().to_bytes(), ALL),
            Err(Error::WrongKind { .. })
        ));
    }
}

#[test]
fn sealed_box_every_field_flip() {
    for suite in Suite::ALL {
        let sk = kem_key(suite);
        let sealed = seal::seal(sk.public_key(), b"attack at dawn", &mut rng()).unwrap();
        let ct_len = kem::ciphertext_len(suite);
        let mut boundaries = vec![HEADER_LEN, HEADER_LEN + kem::MLKEM1024_CT_LEN, HEADER_LEN + ct_len];
        #[cfg(feature = "paranoid")]
        if suite == Suite::Paranoid {
            boundaries.push(HEADER_LEN + kem::MLKEM1024_CT_LEN + kem::MCELIECE_CT_LEN);
        }
        #[cfg(feature = "suite-hqc")]
        if suite == Suite::Hqc {
            boundaries.push(HEADER_LEN + kem::MLKEM1024_CT_LEN + kem::HQC256_CT_LEN);
        }
        boundaries.push(HEADER_LEN + ct_len + 24); // nonce | ciphertext
        boundaries.push(sealed.len() - 16); // tag
        for i in positions(sealed.len(), &boundaries) {
            for bit in [0x01u8, 0x80] {
                let mut t = sealed.clone();
                t[i] ^= bit;
                assert!(
                    open_any(sk, &t).is_err(),
                    "{suite}: flip {bit:#x} at {i} went unnoticed"
                );
            }
        }
        assert!(open_any(sk, &sealed[..sealed.len() - 1]).is_err());
        assert!(open_any(sk, &[&sealed[..], b"x"].concat()).is_err());
        assert_eq!(*open_any(sk, &sealed).unwrap(), b"attack at dawn");
    }
}

#[test]
fn sealed_box_wrong_key_and_suite() {
    for suite in Suite::ALL {
        let sealed = seal::seal(kem_key(suite).public_key(), b"x", &mut rng()).unwrap();
        let other = kem::SecretKey::generate(suite, &mut rng()).unwrap();
        assert_eq!(open_any(&other, &sealed), Err(Error::Decrypt), "{suite}");
        for s2 in Suite::ALL.into_iter().filter(|s| *s != suite) {
            assert!(
                matches!(open_any(kem_key(s2), &sealed), Err(Error::SuiteMismatch { .. })),
                "{suite} box opened with {s2} key"
            );
        }
    }
}

#[test]
fn degenerate_classical_kem_keys() {
    // X-Wing: a low-order X25519 public key (the last 32 bytes) is rejected.
    let mut pk = kem_key(Suite::XWing).public_key().as_raw().to_vec();
    let n = pk.len();
    pk[n - 32..].fill(0);
    assert_eq!(kem::PublicKey::from_raw(Suite::XWing, &pk), Err(Error::InvalidKey));
    pk[n - 32] = 1;
    assert_eq!(kem::PublicKey::from_raw(Suite::XWing, &pk), Err(Error::InvalidKey));

    for suite in Suite::ALL.into_iter().filter(|s| *s != Suite::XWing) {
        let raw = kem_key(suite).public_key().as_raw().to_vec();
        let n = raw.len();
        // Point off the curve (y changed), compressed form, identity-like encodings.
        let mut off = raw.clone();
        off[n - 1] ^= 1;
        assert_eq!(kem::PublicKey::from_raw(suite, &off), Err(Error::InvalidKey), "{suite}");
        let mut zero = raw.clone();
        zero[n - 97..].fill(0);
        assert_eq!(
            kem::PublicKey::from_raw(suite, &zero),
            Err(Error::InvalidKey),
            "{suite}"
        );
        let mut prefix = raw.clone();
        prefix[n - 97] = 0x02;
        assert_eq!(
            kem::PublicKey::from_raw(suite, &prefix),
            Err(Error::InvalidKey),
            "{suite}"
        );

        // A ciphertext whose P-384 share is not on the curve fails decapsulation.
        let sk = kem_key(suite);
        let (ct, _) = sk.public_key().encapsulate(&mut rng()).unwrap();
        let mut c = ct.as_raw().to_vec();
        let m = c.len();
        c[m - 1] ^= 1;
        let bad = kem::Ciphertext::from_raw(suite, &c).unwrap();
        assert_eq!(sk.decapsulate(&bad), Err(Error::Decrypt), "{suite}");
        c[m - 97..].fill(0);
        let bad = kem::Ciphertext::from_raw(suite, &c).unwrap();
        assert_eq!(sk.decapsulate(&bad), Err(Error::Decrypt), "{suite}");

        // A zero P-384 scalar is not a valid secret key.
        let mut skr = sk.as_raw().to_vec();
        let off = match suite {
            Suite::Max => kem::MLKEM_SEED_LEN,
            #[cfg(feature = "suite-hqc")]
            Suite::Hqc => kem::MLKEM_SEED_LEN + kem::HQC_SEED_LEN,
            #[cfg(feature = "paranoid")]
            Suite::Paranoid => kem::MLKEM_SEED_LEN + kem::MCELIECE_SK_LEN,
            Suite::XWing => unreachable!(),
        };
        skr[off..off + 48].fill(0);
        assert_eq!(kem::SecretKey::from_raw(suite, &skr).unwrap_err(), Error::InvalidKey);
    }
}

/// Field offsets of the components of a raw signature: `[(start, end)]`, PQ first.
fn sig_fields(suite: Suite) -> Vec<(usize, usize)> {
    let lens: &[usize] = match suite {
        Suite::XWing => &[3309, 64],
        Suite::Max => &[4627, 96],
        #[cfg(feature = "suite-hqc")]
        Suite::Hqc => &[4627, 96],
        #[cfg(feature = "paranoid")]
        Suite::Paranoid => &[4627, 29792, 96],
    };
    let mut out = Vec::new();
    let mut at = 0;
    for l in lens {
        out.push((at, at + l));
        at += l;
    }
    out
}

#[test]
fn each_signature_component_is_required() {
    for suite in Suite::ALL {
        let sk = sign_key(suite);
        let pk = sk.public_key();
        let good = sk.sign(b"msg", &mut rng()).unwrap();
        let other = sk.sign(b"other message", &mut rng()).unwrap();
        pk.verify(b"msg", &good).unwrap();
        let fields = sig_fields(suite);
        for (k, &(a, b)) in fields.iter().enumerate() {
            // Corrupt only component k; every other component stays valid.
            for pos in [a, usize::midpoint(a, b), b - 1] {
                let mut raw = good.as_raw().to_vec();
                raw[pos] ^= 1;
                let sig = sign::Signature::from_raw(suite, &raw).unwrap();
                assert_eq!(
                    pk.verify(b"msg", &sig),
                    Err(Error::BadSignature),
                    "{suite} component {k} @ {pos}"
                );
            }
            // Splice in component k from a valid signature over another message.
            let mut raw = good.as_raw().to_vec();
            raw[a..b].copy_from_slice(&other.as_raw()[a..b]);
            let sig = sign::Signature::from_raw(suite, &raw).unwrap();
            assert_eq!(pk.verify(b"msg", &sig), Err(Error::BadSignature), "{suite} spliced {k}");
        }
        // Zeroed components.
        for &(a, b) in &fields {
            let mut raw = good.as_raw().to_vec();
            raw[a..b].fill(0);
            let sig = sign::Signature::from_raw(suite, &raw).unwrap();
            assert_eq!(pk.verify(b"msg", &sig), Err(Error::BadSignature), "{suite} zeroed");
        }
    }
}

#[test]
fn signature_header_flips_and_wrong_keys() {
    for suite in Suite::ALL {
        let sk = sign_key(suite);
        let sig = sk.sign(b"msg", &mut rng()).unwrap().to_bytes();
        for i in 0..HEADER_LEN {
            let mut t = sig.clone();
            t[i] ^= 1;
            assert!(
                sign::Signature::from_bytes_with_policy(&t, ALL)
                    .map_or(true, |s| sk.public_key().verify(b"msg", &s).is_err()),
                "{suite}: header flip at {i}"
            );
        }
        let other = sign::SecretKey::generate(suite, &mut rng()).unwrap();
        let s = sign::Signature::from_bytes_with_policy(&sig, ALL).unwrap();
        assert_eq!(other.public_key().verify(b"msg", &s), Err(Error::BadSignature));
        for s2 in Suite::ALL.into_iter().filter(|x| *x != suite) {
            assert!(matches!(
                sign_key(s2).public_key().verify(b"msg", &s),
                Err(Error::SuiteMismatch { .. })
            ));
        }
    }
}

#[test]
fn degenerate_classical_sign_keys() {
    // Small-order Ed25519 public keys: the identity (y = 1) and the point of order 2 (y = -1).
    let mut raw = sign_key(Suite::XWing).public_key().as_raw().to_vec();
    let n = raw.len();
    raw[n - 32..].fill(0);
    raw[n - 32] = 1;
    assert_eq!(sign::PublicKey::from_raw(Suite::XWing, &raw), Err(Error::InvalidKey));
    raw[n - 32..].fill(0xff);
    raw[n - 32] = 0xec;
    raw[n - 1] = 0x7f;
    assert_eq!(sign::PublicKey::from_raw(Suite::XWing, &raw), Err(Error::InvalidKey));
    for suite in Suite::ALL.into_iter().filter(|s| *s != Suite::XWing) {
        let mut raw = sign_key(suite).public_key().as_raw().to_vec();
        let n = raw.len();
        raw[n - 1] ^= 1;
        assert_eq!(
            sign::PublicKey::from_raw(suite, &raw),
            Err(Error::InvalidKey),
            "{suite}"
        );
        raw[n - 97..].fill(0);
        assert_eq!(
            sign::PublicKey::from_raw(suite, &raw),
            Err(Error::InvalidKey),
            "{suite}"
        );
    }
}

/// Replaces the ECDSA `s` of a raw `pqbox-max`/`pqbox-paranoid` signature with `n - s`.
fn flip_ecdsa_s(raw: &[u8]) -> Vec<u8> {
    use p384::elliptic_curve::PrimeField;
    let off = raw.len() - 96;
    let e = p384::ecdsa::Signature::from_slice(&raw[off..]).unwrap();
    let (r, s) = e.split_scalars();
    let twin = p384::ecdsa::Signature::from_scalars(r.to_repr(), (-*s).to_repr()).unwrap();
    let mut out = raw.to_vec();
    out[off..].copy_from_slice(&twin.to_bytes());
    out
}

/// Regression: the high-`s` twin `(r, n - s)` of the ECDSA component verified, so anyone could
/// turn a valid composite signature into a second, different valid signature of the same message.
#[test]
fn ecdsa_high_s_twin_is_rejected() {
    for suite in Suite::ALL.into_iter().filter(|s| *s != Suite::XWing) {
        let sk = sign_key(suite);
        let rounds = if suite == Suite::Max { 16u8 } else { 2 };
        for i in 0..rounds {
            let msg = [b'm', i];
            let sig = sk.sign(&msg, &mut rng()).unwrap();
            let raw = sig.as_raw();
            let ec = &raw[raw.len() - 96..];
            // Signing always produces the low-s form.
            let parsed = p384::ecdsa::Signature::from_slice(ec).unwrap();
            assert_eq!(parsed.normalize_s(), parsed, "{suite}: high s produced");
            let twin = sign::Signature::from_raw(suite, &flip_ecdsa_s(raw)).unwrap();
            assert_ne!(twin, sig);
            assert_eq!(
                sk.public_key().verify(&msg, &twin),
                Err(Error::BadSignature),
                "{suite}: high-s twin accepted"
            );
            sk.public_key().verify(&msg, &sig).unwrap();
            // The same rule through the hazmat entry point.
            let pk = sk.public_key().as_raw();
            let ec_pk = &pk[pk.len() - 97..];
            assert!(!pqbox::hazmat::ecdsa_p384_verify(
                ec_pk,
                b"x",
                &flip_ecdsa_s(raw)[raw.len() - 96..]
            ));
        }
    }
}

/// What `README.md` and `THREAT_MODEL.md` say about signature uniqueness: recombining the components of
/// two signatures of one message gives nothing new when the classical half is deterministic, and a
/// third valid signature with `pqbox-paranoid` (ML-DSA and SLH-DSA are both randomized).
#[test]
fn recombined_signatures() {
    for suite in Suite::ALL {
        let sk = sign_key(suite);
        let [a, b] = [(); 2].map(|()| sk.sign(b"msg", &mut rng()).unwrap());
        assert_ne!(a, b, "{suite}: ML-DSA signing is hedged");
        let ml_dsa = if suite == Suite::XWing { 3309 } else { 4627 };
        let raw = [&a.as_raw()[..ml_dsa], &b.as_raw()[ml_dsa..]].concat();
        let mixed = sign::Signature::from_raw(suite, &raw).unwrap();
        sk.public_key().verify(b"msg", &mixed).unwrap();
        assert_eq!(mixed != a && mixed != b, suite.name() == "pqbox-paranoid", "{suite}");
        assert_eq!(
            sk.public_key().verify(b"other", &mixed),
            Err(Error::BadSignature),
            "{suite}"
        );
    }
}

/// The default policy accepts `pqbox-max` only: every parser and `open` refuse objects of the
/// other suites with `SuiteNotAllowed`, before looking at the body.
#[test]
fn default_policy_refuses_other_suites() {
    for suite in Suite::ALL.into_iter().filter(|s| *s != Suite::Max) {
        let refused = Error::SuiteNotAllowed(suite.name());
        let k = kem_key(suite);
        let s = sign_key(suite);
        let (ct, _) = k.public_key().encapsulate(&mut rng()).unwrap();
        let sig = s.sign(b"m", &mut rng()).unwrap();
        let sealed = seal::seal(k.public_key(), b"m", &mut rng()).unwrap();
        assert_eq!(
            kem::PublicKey::from_bytes(&k.public_key().to_bytes()).unwrap_err(),
            refused
        );
        assert_eq!(kem::SecretKey::from_bytes(&k.to_bytes()).unwrap_err(), refused);
        assert_eq!(kem::Ciphertext::from_bytes(&ct.to_bytes()).unwrap_err(), refused);
        assert_eq!(
            sign::PublicKey::from_bytes(&s.public_key().to_bytes()).unwrap_err(),
            refused
        );
        assert_eq!(sign::SecretKey::from_bytes(&s.to_bytes()).unwrap_err(), refused);
        assert_eq!(sign::Signature::from_bytes(&sig.to_bytes()).unwrap_err(), refused);
        assert_eq!(seal::open(k, &sealed).unwrap_err(), refused);
        assert_eq!(pqbox::open(k, &sealed).unwrap_err(), refused);
        // Allowing the suite explicitly is enough.
        let p = SuitePolicy::DEFAULT.allow(suite);
        assert_eq!(*seal::open_with_policy(k, &sealed, p).unwrap(), b"m");
        let pk = sign::PublicKey::from_bytes_with_policy(&s.public_key().to_bytes(), p).unwrap();
        pk.verify(
            b"m",
            &sign::Signature::from_bytes_with_policy(&sig.to_bytes(), p).unwrap(),
        )
        .unwrap();
    }
    // pqbox-max objects pass the default policy.
    let k = kem_key(Suite::Max);
    let sealed = seal::seal(k.public_key(), b"m", &mut rng()).unwrap();
    assert_eq!(*seal::open(k, &sealed).unwrap(), b"m");
    kem::SecretKey::from_bytes(&k.to_bytes()).unwrap();
    // A policy without pqbox-max refuses it too.
    assert_eq!(
        seal::open_with_policy(k, &sealed, SuitePolicy::only(Suite::XWing)).unwrap_err(),
        Error::SuiteNotAllowed("pqbox-max")
    );
}

/// Without the `paranoid` feature, paranoid objects are refused as not compiled in, whatever
/// the policy.
#[cfg(not(feature = "paranoid"))]
#[test]
fn paranoid_suite_is_not_compiled_in_by_default() {
    let k = kem_key(Suite::Max);
    let mut pk = k.public_key().to_bytes();
    pk[5] = 0x03;
    assert_eq!(
        kem::PublicKey::from_bytes_with_policy(&pk, SuitePolicy::ALL).unwrap_err(),
        Error::SuiteNotEnabled("pqbox-paranoid")
    );
    assert_eq!(
        Suite::from_name("pqbox-paranoid").unwrap_err(),
        Error::SuiteNotEnabled("pqbox-paranoid")
    );
    assert!(!Suite::ALL.iter().any(|s| s.id() == 0x03));
}

#[cfg(feature = "suite-hqc")]
#[test]
fn hqc_signatures_are_domain_separated_from_max() {
    // The raw signing key formats coincide, but signatures must not be transferable
    // even when both the public key and signature header are relabeled.
    for (source, target) in [(Suite::Max, Suite::Hqc), (Suite::Hqc, Suite::Max)] {
        let sk = sign_key(source);
        let mut pk_bytes = sk.public_key().to_bytes();
        let mut sig_bytes = sk.sign(b"test", &mut rng()).unwrap().to_bytes();
        pk_bytes[5] = target.id();
        sig_bytes[5] = target.id();
        let pk = sign::PublicKey::from_bytes_with_policy(&pk_bytes, ALL).unwrap();
        let sig = sign::Signature::from_bytes_with_policy(&sig_bytes, ALL).unwrap();
        assert_eq!(pk.verify(b"test", &sig), Err(Error::BadSignature));
    }
}

#[cfg(feature = "suite-hqc")]
#[test]
fn hqc_public_key_encoding_and_policy() {
    let sk = kem_key(Suite::Hqc);
    let pk = sk.public_key().to_bytes();
    let policy = SuitePolicy::only(Suite::Hqc);
    assert_eq!(
        kem::PublicKey::from_bytes(&pk).unwrap_err(),
        Error::SuiteNotAllowed("pqbox-hqc")
    );
    let mut malformed = pk.clone();
    malformed[HEADER_LEN + kem::MLKEM1024_EK_LEN + kem::HQC256_EK_LEN - 1] |= 0x80;
    assert_eq!(
        kem::PublicKey::from_bytes_with_policy(&malformed, policy).unwrap_err(),
        Error::InvalidKey
    );
    let ct = seal::seal(sk.public_key(), b"test", &mut rng()).unwrap();
    assert_eq!(seal::open(sk, &ct), Err(Error::SuiteNotAllowed("pqbox-hqc")));
    assert_eq!(*seal::open_with_policy(sk, &ct, policy).unwrap(), b"test");
}
