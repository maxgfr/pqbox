//! The same operations on three backends, for docs/BACKENDS.md: RustCrypto (what pqbox uses),
//! Cryspen's libcrux and AWS-LC through aws-lc-rs.
//!
//! - ML-KEM-768 and ML-KEM-1024: key generation, encapsulation, decapsulation;
//! - ML-DSA-65 and ML-DSA-87: key generation, signing and verification of a 1 KiB message, empty
//!   context, hedged (randomized) signing;
//! - P-384: ECDH (ephemeral key generation plus the shared secret, as a KEM share costs) and
//!   ECDSA with SHA-384 (signing and verification of a 1 KiB message).
//!
//! Every operation draws its randomness from the operating system, as in real use; keys,
//! ciphertexts and signatures are made once, outside the measured loop.
//!
//! `cargo bench -p pqbox-bench-compare` (the crate is a workspace member, never published).

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use rand_core::{Rng as _, UnwrapErr};

fn sys() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    sys().fill_bytes(&mut out);
    out
}

const MESSAGE: [u8; 1024] = [0x5a; 1024];

mod rustcrypto {
    use super::{random, sys};
    use ml_dsa::{MlDsaParams, SigningKey, VerifyingKey};

    pub fn dsa_keygen<P: MlDsaParams>() -> SigningKey<P> {
        SigningKey::<P>::from_seed(&ml_dsa::B32::from(random::<32>()))
    }

    pub fn sign<P: MlDsaParams>(sk: &SigningKey<P>, msg: &[u8]) -> ml_dsa::Signature<P> {
        sk.expanded_key().sign_randomized(msg, b"", &mut sys()).unwrap()
    }

    pub fn verify<P: MlDsaParams>(vk: &VerifyingKey<P>, msg: &[u8], sig: &ml_dsa::Signature<P>) -> bool {
        vk.verify_with_context(msg, b"", sig)
    }
}

fn ml_kem(c: &mut Criterion) {
    use ml_kem::{Decapsulate as _, Encapsulate as _, Seed};

    macro_rules! group {
        ($name:literal, $rc:ident, $lx:ident, $aws:expr) => {{
            let mut g = c.benchmark_group($name);

            let keygen = || ml_kem::$rc::DecapsulationKey::from_seed(Seed::from(random::<64>()));
            let dk = keygen();
            let ek = dk.encapsulation_key().clone();
            let (ct, _) = ek.encapsulate_with_rng(&mut sys());
            g.bench_function(BenchmarkId::new("keygen", "RustCrypto ml-kem"), |b| b.iter(keygen));
            g.bench_function(BenchmarkId::new("encapsulate", "RustCrypto ml-kem"), |b| {
                b.iter(|| black_box(&ek).encapsulate_with_rng(&mut sys()))
            });
            g.bench_function(BenchmarkId::new("decapsulate", "RustCrypto ml-kem"), |b| {
                b.iter(|| dk.decapsulate(black_box(&ct)))
            });

            let kp = libcrux_ml_kem::$lx::generate_key_pair(random());
            let (ct, _) = libcrux_ml_kem::$lx::encapsulate(kp.public_key(), random());
            g.bench_function(BenchmarkId::new("keygen", "libcrux-ml-kem"), |b| {
                b.iter(|| libcrux_ml_kem::$lx::generate_key_pair(random()))
            });
            g.bench_function(BenchmarkId::new("encapsulate", "libcrux-ml-kem"), |b| {
                b.iter(|| libcrux_ml_kem::$lx::encapsulate(black_box(kp.public_key()), random()))
            });
            g.bench_function(BenchmarkId::new("decapsulate", "libcrux-ml-kem"), |b| {
                b.iter(|| libcrux_ml_kem::$lx::decapsulate(kp.private_key(), black_box(&ct)))
            });

            use aws_lc_rs::kem::{Ciphertext, DecapsulationKey};
            let dk = DecapsulationKey::generate($aws).unwrap();
            let ek = dk.encapsulation_key().unwrap();
            let (ct, _) = ek.encapsulate().unwrap();
            let ct = ct.as_ref().to_vec();
            g.bench_function(BenchmarkId::new("keygen", "aws-lc-rs"), |b| {
                b.iter(|| DecapsulationKey::generate($aws).unwrap())
            });
            g.bench_function(BenchmarkId::new("encapsulate", "aws-lc-rs"), |b| {
                b.iter(|| black_box(&ek).encapsulate().unwrap())
            });
            g.bench_function(BenchmarkId::new("decapsulate", "aws-lc-rs"), |b| {
                b.iter(|| dk.decapsulate(Ciphertext::from(black_box(&ct[..]))).unwrap())
            });
            g.finish();
        }};
    }

    group!("ML-KEM-768", ml_kem_768, mlkem768, &aws_lc_rs::kem::ML_KEM_768);
    group!("ML-KEM-1024", ml_kem_1024, mlkem1024, &aws_lc_rs::kem::ML_KEM_1024);
}

fn ml_dsa(c: &mut Criterion) {
    use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, UnparsedPublicKey};
    use ml_dsa::{MlDsa65, MlDsa87};

    macro_rules! group {
        ($name:literal, $rc:ty, $lx:ident, $aws_sign:expr, $aws_verify:expr) => {{
            let mut g = c.benchmark_group($name);

            let sk = rustcrypto::dsa_keygen::<$rc>();
            let vk = sk.expanded_key().verifying_key();
            let sig = rustcrypto::sign::<$rc>(&sk, &MESSAGE);
            g.bench_function(BenchmarkId::new("keygen", "RustCrypto ml-dsa"), |b| {
                b.iter(rustcrypto::dsa_keygen::<$rc>)
            });
            g.bench_function(BenchmarkId::new("sign 1 KiB", "RustCrypto ml-dsa"), |b| {
                b.iter(|| rustcrypto::sign::<$rc>(&sk, black_box(&MESSAGE)))
            });
            g.bench_function(BenchmarkId::new("verify 1 KiB", "RustCrypto ml-dsa"), |b| {
                b.iter(|| assert!(rustcrypto::verify::<$rc>(&vk, black_box(&MESSAGE), &sig)))
            });

            let kp = libcrux_ml_dsa::$lx::generate_key_pair(random());
            let sig = libcrux_ml_dsa::$lx::sign(&kp.signing_key, &MESSAGE, b"", random()).unwrap();
            g.bench_function(BenchmarkId::new("keygen", "libcrux-ml-dsa"), |b| {
                b.iter(|| libcrux_ml_dsa::$lx::generate_key_pair(random()))
            });
            g.bench_function(BenchmarkId::new("sign 1 KiB", "libcrux-ml-dsa"), |b| {
                b.iter(|| libcrux_ml_dsa::$lx::sign(&kp.signing_key, black_box(&MESSAGE), b"", random()).unwrap())
            });
            g.bench_function(BenchmarkId::new("verify 1 KiB", "libcrux-ml-dsa"), |b| {
                b.iter(|| libcrux_ml_dsa::$lx::verify(&kp.verification_key, black_box(&MESSAGE), b"", &sig).unwrap())
            });

            let kp = PqdsaKeyPair::generate($aws_sign).unwrap();
            let mut sig = vec![0u8; $aws_sign.signature_len()];
            kp.sign(&MESSAGE, &mut sig).unwrap();
            let pk = UnparsedPublicKey::new($aws_verify, kp.public_key().as_ref().to_vec());
            g.bench_function(BenchmarkId::new("keygen", "aws-lc-rs"), |b| {
                b.iter(|| PqdsaKeyPair::generate($aws_sign).unwrap())
            });
            g.bench_function(BenchmarkId::new("sign 1 KiB", "aws-lc-rs"), |b| {
                let mut out = vec![0u8; $aws_sign.signature_len()];
                b.iter(|| kp.sign(black_box(&MESSAGE), &mut out).unwrap())
            });
            g.bench_function(BenchmarkId::new("verify 1 KiB", "aws-lc-rs"), |b| {
                b.iter(|| pk.verify(black_box(&MESSAGE), &sig).unwrap())
            });
            g.finish();
        }};
    }

    group!(
        "ML-DSA-65",
        MlDsa65,
        ml_dsa_65,
        &aws_lc_rs::signature::ML_DSA_65_SIGNING,
        &aws_lc_rs::signature::ML_DSA_65
    );
    group!(
        "ML-DSA-87",
        MlDsa87,
        ml_dsa_87,
        &aws_lc_rs::signature::ML_DSA_87_SIGNING,
        &aws_lc_rs::signature::ML_DSA_87
    );
}

fn p384(c: &mut Criterion) {
    use aws_lc_rs::agreement::{self, ECDH_P384, EphemeralPrivateKey};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, UnparsedPublicKey,
    };
    use p384::ecdsa::signature::{Signer as _, Verifier as _};
    use p384::elliptic_curve::Generate as _;

    let mut g = c.benchmark_group("P-384");

    // RustCrypto p384.
    let peer = p384::SecretKey::generate_from_rng(&mut sys()).public_key();
    g.bench_function(BenchmarkId::new("ECDH (keygen + agree)", "RustCrypto p384"), |b| {
        b.iter(|| {
            let sk = p384::SecretKey::generate_from_rng(&mut sys());
            let ss = sk.diffie_hellman(black_box(&peer));
            black_box((sk.public_key(), ss.raw_secret_bytes()[0]))
        })
    });
    let sk = p384::ecdsa::SigningKey::from(p384::SecretKey::generate_from_rng(&mut sys()));
    let vk = *sk.verifying_key();
    let sig: p384::ecdsa::Signature = sk.sign(&MESSAGE);
    g.bench_function(BenchmarkId::new("ECDSA sign 1 KiB", "RustCrypto p384"), |b| {
        b.iter(|| -> p384::ecdsa::Signature { sk.sign(black_box(&MESSAGE)) })
    });
    g.bench_function(BenchmarkId::new("ECDSA verify 1 KiB", "RustCrypto p384"), |b| {
        b.iter(|| vk.verify(black_box(&MESSAGE), &sig).unwrap())
    });

    // aws-lc-rs.
    let rng = SystemRandom::new();
    let peer = EphemeralPrivateKey::generate(&ECDH_P384, &rng)
        .unwrap()
        .compute_public_key()
        .unwrap();
    let peer = agreement::UnparsedPublicKey::new(&ECDH_P384, peer.as_ref().to_vec());
    g.bench_function(BenchmarkId::new("ECDH (keygen + agree)", "aws-lc-rs"), |b| {
        b.iter(|| {
            let sk = EphemeralPrivateKey::generate(&ECDH_P384, &rng).unwrap();
            let pk = sk.compute_public_key().unwrap();
            let ss = agreement::agree_ephemeral(sk, black_box(&peer), (), |k| Ok(k[0])).unwrap();
            black_box((pk, ss))
        })
    });
    let kp = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let sig = kp.sign(&rng, &MESSAGE).unwrap();
    let pk = UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, kp.public_key().as_ref().to_vec());
    g.bench_function(BenchmarkId::new("ECDSA sign 1 KiB", "aws-lc-rs"), |b| {
        b.iter(|| kp.sign(&rng, black_box(&MESSAGE)).unwrap())
    });
    g.bench_function(BenchmarkId::new("ECDSA verify 1 KiB", "aws-lc-rs"), |b| {
        b.iter(|| pk.verify(black_box(&MESSAGE), sig.as_ref()).unwrap())
    });
    g.finish();
}

criterion_group!(benches, ml_kem, ml_dsa, p384);
criterion_main!(benches);
