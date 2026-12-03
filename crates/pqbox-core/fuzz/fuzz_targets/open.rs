//! Sealed-box opening on attacker-controlled input, for every suite: arbitrary bytes, and valid
//! boxes with fuzzer-chosen bytes changed.
#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use pqbox::seal;

fuzz_target!(|data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let suite = common::suite(*first);
    let sk = common::kem_key(suite);
    let mut framed = b"PQB\x02\x21".to_vec();
    framed.push(suite.id());
    framed.extend_from_slice(rest);
    assert!(seal::open(sk, &framed).is_err(), "forged sealed box accepted");
    let _ = seal::open(sk, rest);
    // Valid boxes with a few bytes changed get past the framing checks: any change must be rejected.
    let (mutated, changed) = common::mutate(common::valid_box(suite), rest);
    match seal::open(sk, &mutated) {
        Ok(pt) => assert!(!changed && *pt == b"fuzz", "modified sealed box accepted"),
        Err(_) => assert!(changed, "valid sealed box rejected"),
    }
});
