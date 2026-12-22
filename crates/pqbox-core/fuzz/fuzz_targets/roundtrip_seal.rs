//! seal then open returns the plaintext, for every suite.
#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use pqbox::{Suite, SuitePolicy, seal};

fuzz_target!(init: common::kem_key(Suite::Max), |data: &[u8]| {
    let Some((first, msg)) = data.split_first() else { return };
    let sk = common::kem_key(common::suite(*first));
    let sealed = seal::seal(sk.public_key(), msg, &mut common::rng()).unwrap();
    assert_eq!(&*seal::open_with_policy(sk, &sealed, SuitePolicy::ALL).unwrap(), msg);
});
