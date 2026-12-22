//! Sealed-box opening on attacker-controlled input, for every suite: arbitrary bytes, and valid
//! boxes with fuzzer-chosen bytes changed.
#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use pqbox::{Suite, SuitePolicy, seal};

fuzz_target!(init: common::valid_box(Suite::Max), |data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let suite = common::suite(*first);
    let sk = common::kem_key(suite);
    let mut framed = b"PQB\x02\x21".to_vec();
    framed.push(suite.id());
    framed.extend_from_slice(rest);
    assert!(
        seal::open_with_policy(sk, &framed, SuitePolicy::ALL).is_err(),
        "forged sealed box accepted"
    );
    let _ = seal::open_with_policy(sk, rest, SuitePolicy::ALL);
    // Valid boxes with a few bytes changed get past the framing checks: any change must be rejected.
    let (mutated, changed) = common::mutate(common::valid_box(suite), rest);
    match seal::open_with_policy(sk, &mutated, SuitePolicy::ALL) {
        Ok(pt) => assert!(!changed && *pt == b"fuzz", "modified sealed box accepted"),
        Err(_) => assert!(changed, "valid sealed box rejected"),
    }
});
