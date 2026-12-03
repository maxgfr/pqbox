//! Instruction-count benchmarks (gungraun, under Valgrind's Callgrind): `pqbox-max` key
//! generation, encapsulation, decapsulation, sealed boxes and composite signatures, plus the two
//! AEADs. Unlike the criterion timings in `primitives.rs`, the counts are deterministic: every
//! input, the randomness included, comes from a fixed seed, so CI can compare a pull request with
//! its base branch and fail on a regression (see the `perf` job in `.github/workflows/ci.yml`).
//!
//! Needs Linux on x86-64, Valgrind and `gungraun-runner` 0.20.1 (under Valgrind on arm64 the
//! benchmarks stop with SIGILL): `cargo bench -p pqbox --bench instructions`. In a container,
//! Valgrind also needs the `personality` system call (`--security-opt seccomp=unconfined`).

use std::convert::Infallible;
use std::hint::black_box;

use gungraun::prelude::*;
use pqbox::aead::{self, Algorithm};
use pqbox::{Suite, SuitePolicy, kem, seal, sign};
use rand_core::{TryCryptoRng, TryRng, utils};
use sha3::{Digest, Sha3_256};

/// A deterministic byte stream (SHA3-256 in counter mode), so that every run draws the same
/// randomness and ML-DSA's rejection loop takes the same number of rounds. Benchmarks only.
struct SeededRng {
    seed: &'static [u8],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

fn seeded(seed: &'static str) -> SeededRng {
    SeededRng {
        seed: seed.as_bytes(),
        counter: 0,
        block: [0; 32],
        used: 32,
    }
}

impl TryRng for SeededRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for byte in dest {
            if self.used == self.block.len() {
                self.block = Sha3_256::new()
                    .chain_update(b"pqbox-bench-rng")
                    .chain_update(self.seed)
                    .chain_update(self.counter.to_le_bytes())
                    .finalize()
                    .into();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for SeededRng {}

const SUITE: Suite = Suite::Max;
const MESSAGE: [u8; 1024] = [0x5a; 1024];

fn kem_key() -> kem::SecretKey {
    kem::SecretKey::generate(SUITE, &mut seeded("kem keygen")).unwrap()
}

fn kem_ciphertext() -> (kem::SecretKey, kem::Ciphertext) {
    let sk = kem_key();
    let (ct, _) = sk.public_key().encapsulate(&mut seeded("encapsulate")).unwrap();
    (sk, ct)
}

fn sealed_box() -> (kem::SecretKey, Vec<u8>) {
    let sk = kem_key();
    let sealed = seal::seal(sk.public_key(), &MESSAGE, &mut seeded("seal")).unwrap();
    (sk, sealed)
}

fn sign_key() -> sign::SecretKey {
    sign::SecretKey::generate(SUITE, &mut seeded("sign keygen")).unwrap()
}

fn signature() -> (sign::PublicKey, sign::Signature) {
    let sk = sign_key();
    let sig = sk.sign(&MESSAGE, &mut seeded("sign")).unwrap();
    (sk.public_key().clone(), sig)
}

#[library_benchmark]
fn kem_keygen() -> kem::SecretKey {
    black_box(kem::SecretKey::generate(SUITE, &mut seeded("kem keygen")).unwrap())
}

#[library_benchmark]
#[bench::pqbox_max(kem_key())]
fn kem_encapsulate(sk: kem::SecretKey) -> (kem::Ciphertext, kem::SharedSecret) {
    black_box(sk.public_key().encapsulate(&mut seeded("encapsulate")).unwrap())
}

#[library_benchmark]
#[bench::pqbox_max(kem_ciphertext())]
fn kem_decapsulate((sk, ct): (kem::SecretKey, kem::Ciphertext)) -> kem::SharedSecret {
    black_box(sk.decapsulate(black_box(&ct)).unwrap())
}

#[library_benchmark]
#[bench::pqbox_max_1kib(kem_key())]
fn seal_1kib(sk: kem::SecretKey) -> Vec<u8> {
    black_box(seal::seal(sk.public_key(), black_box(&MESSAGE), &mut seeded("seal")).unwrap())
}

#[library_benchmark]
#[bench::pqbox_max_1kib(sealed_box())]
fn open_1kib((sk, sealed): (kem::SecretKey, Vec<u8>)) -> usize {
    black_box(
        seal::open_with_policy(&sk, black_box(&sealed), SuitePolicy::DEFAULT)
            .unwrap()
            .len(),
    )
}

#[library_benchmark]
fn sign_keygen() -> sign::SecretKey {
    black_box(sign::SecretKey::generate(SUITE, &mut seeded("sign keygen")).unwrap())
}

#[library_benchmark]
#[bench::pqbox_max_1kib(sign_key())]
fn sign_1kib(sk: sign::SecretKey) -> sign::Signature {
    black_box(sk.sign(black_box(&MESSAGE), &mut seeded("sign")).unwrap())
}

#[library_benchmark]
#[bench::pqbox_max_1kib(signature())]
fn verify_1kib((pk, sig): (sign::PublicKey, sign::Signature)) {
    pk.verify(black_box(&MESSAGE), black_box(&sig)).unwrap();
}

const KEY: [u8; 32] = [7; 32];
const DATA: [u8; 16 * 1024] = [0xa5; 16 * 1024];

fn aead_ciphertext(alg: Algorithm) -> Vec<u8> {
    aead::encrypt(alg, &KEY, &DATA, b"aad", &mut seeded("aead")).unwrap()
}

#[library_benchmark]
#[bench::xchacha20poly1305_16kib(Algorithm::XChaCha20Poly1305)]
#[bench::aes256gcm_16kib(Algorithm::Aes256Gcm)]
fn aead_encrypt(alg: Algorithm) -> Vec<u8> {
    black_box(aead::encrypt(alg, &KEY, black_box(&DATA), b"aad", &mut seeded("aead")).unwrap())
}

#[library_benchmark]
#[bench::xchacha20poly1305_16kib(aead_ciphertext(Algorithm::XChaCha20Poly1305))]
#[bench::aes256gcm_16kib(aead_ciphertext(Algorithm::Aes256Gcm))]
fn aead_decrypt(ct: Vec<u8>) -> usize {
    black_box(aead::decrypt(&KEY, black_box(&ct), b"aad").unwrap().len())
}

library_benchmark_group!(
    name = pqbox_max,
    benchmarks = [
        kem_keygen,
        kem_encapsulate,
        kem_decapsulate,
        seal_1kib,
        open_1kib,
        sign_keygen,
        sign_1kib,
        verify_1kib
    ]
);

library_benchmark_group!(name = symmetric, benchmarks = [aead_encrypt, aead_decrypt]);

main!(library_benchmark_groups = pqbox_max, symmetric);
