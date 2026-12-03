//! Criterion benchmarks: every suite's KEM, sealed boxes and signatures, plus the symmetric
//! primitives. The README size/timing table comes from `cargo bench -p pqbox`.

use criterion::{Criterion, criterion_group, criterion_main};
use pqbox::aead::{self, Algorithm};
use pqbox::{Suite, SuitePolicy, hash, kem, seal, sign};
use rand_core::UnwrapErr;
use std::hint::black_box;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn bench_suites(c: &mut Criterion) {
    let mut rng = rng();
    for suite in Suite::ALL {
        let mut g = c.benchmark_group(suite.name());
        #[cfg(feature = "paranoid")]
        if suite == Suite::Paranoid {
            g.sample_size(10).measurement_time(std::time::Duration::from_secs(20));
        }
        let sk = kem::SecretKey::generate(suite, &mut rng).unwrap();
        let (ct, _) = sk.public_key().encapsulate(&mut rng).unwrap();
        let msg = vec![0u8; 1024];
        let sealed = seal::seal(sk.public_key(), &msg, &mut rng).unwrap();
        g.bench_function("kem keygen", |b| {
            b.iter(|| kem::SecretKey::generate(suite, &mut rng).unwrap());
        });
        g.bench_function("kem encapsulate", |b| {
            b.iter(|| sk.public_key().encapsulate(&mut rng).unwrap());
        });
        g.bench_function("kem decapsulate", |b| {
            b.iter(|| sk.decapsulate(black_box(&ct)).unwrap());
        });
        g.bench_function("seal 1 KiB", |b| {
            b.iter(|| seal::seal(sk.public_key(), black_box(&msg), &mut rng).unwrap());
        });
        g.bench_function("open 1 KiB", |b| {
            b.iter(|| seal::open_with_policy(&sk, black_box(&sealed), SuitePolicy::ALL).unwrap());
        });

        let ssk = sign::SecretKey::generate(suite, &mut rng).unwrap();
        let sig = ssk.sign(b"benchmark message", &mut rng).unwrap();
        g.bench_function("sign keygen", |b| {
            b.iter(|| sign::SecretKey::generate(suite, &mut rng).unwrap());
        });
        g.bench_function("sign", |b| {
            b.iter(|| ssk.sign(black_box(b"benchmark message"), &mut rng).unwrap());
        });
        g.bench_function("verify", |b| {
            b.iter(|| ssk.public_key().verify(black_box(b"benchmark message"), &sig).unwrap());
        });
        g.finish();
    }
}

fn bench_symmetric(c: &mut Criterion) {
    let mut rng = rng();
    let data = vec![0u8; 64 * 1024];
    let key = [7u8; 32];
    for alg in [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm] {
        c.bench_function(&format!("{} 64 KiB", alg.name()), |b| {
            b.iter(|| aead::encrypt(alg, &key, black_box(&data), b"", &mut rng).unwrap());
        });
    }
    for alg in [
        hash::Algorithm::Sha256,
        hash::Algorithm::Sha3_256,
        hash::Algorithm::Blake3,
    ] {
        c.bench_function(&format!("{} 64 KiB", alg.name()), |b| {
            b.iter(|| hash::hash(alg, black_box(&data)));
        });
    }
}

criterion_group!(benches, bench_suites, bench_symmetric);
criterion_main!(benches);
