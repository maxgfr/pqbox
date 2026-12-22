//! Signature parsing and verification for every suite: arbitrary signatures, and valid signatures
//! with fuzzer-chosen bytes changed.
#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use pqbox::{Suite, SuitePolicy, sign};

fuzz_target!(init: common::valid_signature(Suite::Max), |data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let suite = common::suite(*first);
    let pk = common::sign_key(suite).public_key();
    if let Ok(sig) = sign::Signature::from_raw(suite, rest) {
        assert!(pk.verify(b"fuzz", &sig).is_err(), "forged signature accepted");
    }
    if let Ok(sig) = sign::Signature::from_bytes_with_policy(rest, SuitePolicy::ALL) {
        let _ = pk.verify(b"fuzz", &sig);
    }
    // Valid signatures with a few bytes changed get past the framing checks: any change must be
    // rejected, whichever component it lands in.
    let (mutated, changed) = common::mutate(common::valid_signature(suite), rest);
    let ok = sign::Signature::from_bytes_with_policy(&mutated, SuitePolicy::ALL)
        .is_ok_and(|sig| pk.verify(b"fuzz", &sig).is_ok());
    assert_eq!(ok, !changed, "changed={changed} but verification returned {ok}");
});
