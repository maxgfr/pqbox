// Shared fixtures for the fuzz targets: one key per suite, made once per process.
//
// A target makes them in the `init` block of `fuzz_target!`, which runs before libFuzzer starts
// counting `-max_total_time`, so that slow fixtures do not eat the time meant for fuzzing.
#![allow(dead_code)]

use std::sync::OnceLock;

use pqbox::{Suite, SuitePolicy, kem, sign};
use rand_core::UnwrapErr;

pub fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

pub fn suite(b: u8) -> Suite {
    Suite::ALL[usize::from(b) % Suite::ALL.len()]
}

/// The `pqbox-paranoid` key of the frozen vectors. Generating one takes from half a minute to
/// several under AddressSanitizer: Classic McEliece starts again until it finds an invertible matrix.
const PARANOID_KEY: &[u8] = include_bytes!("../../tests/vectors/pqbox/pqbox-paranoid-kem.sec");

pub fn kem_key(s: Suite) -> &'static kem::SecretKey {
    static K: OnceLock<Vec<kem::SecretKey>> = OnceLock::new();
    let keys = K.get_or_init(|| {
        Suite::ALL
            .iter()
            .map(|s| match s {
                Suite::Paranoid => kem::SecretKey::from_bytes_with_policy(PARANOID_KEY, SuitePolicy::ALL).unwrap(),
                _ => kem::SecretKey::generate(*s, &mut rng()).unwrap(),
            })
            .collect()
    });
    &keys[Suite::ALL.iter().position(|other| *other == s).unwrap()]
}

pub fn sign_key(s: Suite) -> &'static sign::SecretKey {
    static K: OnceLock<Vec<sign::SecretKey>> = OnceLock::new();
    let keys = K.get_or_init(|| {
        Suite::ALL
            .iter()
            .map(|s| sign::SecretKey::generate(*s, &mut rng()).unwrap())
            .collect()
    });
    &keys[Suite::ALL.iter().position(|other| *other == s).unwrap()]
}

/// A valid sealed box to the suite's fixture key, made once per process.
pub fn valid_box(s: Suite) -> &'static [u8] {
    static B: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    let boxes = B.get_or_init(|| {
        Suite::ALL
            .iter()
            .map(|s| pqbox::seal::seal(kem_key(*s).public_key(), b"fuzz", &mut rng()).unwrap())
            .collect()
    });
    &boxes[Suite::ALL.iter().position(|other| *other == s).unwrap()]
}

/// A valid signature over `b"fuzz"` by the suite's fixture key, made once per process.
pub fn valid_signature(s: Suite) -> &'static [u8] {
    static S: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    let sigs = S.get_or_init(|| {
        Suite::ALL
            .iter()
            .map(|s| sign_key(*s).sign(b"fuzz", &mut rng()).unwrap().to_bytes())
            .collect()
    });
    &sigs[Suite::ALL.iter().position(|other| *other == s).unwrap()]
}

/// Applies `edits` to a copy of `base`: each 3-byte chunk is a big-endian 16-bit position (modulo
/// the length) and a byte XORed in there. Returns the copy and whether it differs from `base`.
pub fn mutate(base: &[u8], edits: &[u8]) -> (Vec<u8>, bool) {
    let mut out = base.to_vec();
    for e in edits.chunks_exact(3) {
        let pos = usize::from(u16::from_be_bytes([e[0], e[1]])) % out.len();
        out[pos] ^= e[2];
    }
    let changed = out != base;
    (out, changed)
}
