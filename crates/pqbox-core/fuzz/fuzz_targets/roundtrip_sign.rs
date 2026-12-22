//! sign then verify succeeds, and the signature does not verify another message. SLH-DSA
//! signing is slow, so the paranoid suite is exercised on one input in 16.
#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use pqbox::Suite;

fuzz_target!(init: common::sign_key(Suite::Max), |data: &[u8]| {
    let Some((first, msg)) = data.split_first() else { return };
    let mut suite = common::suite(*first);
    if suite == Suite::Paranoid && first % 16 != 2 {
        suite = Suite::Max;
    }
    let sk = common::sign_key(suite);
    let sig = sk.sign(msg, &mut common::rng()).unwrap();
    sk.public_key().verify(msg, &sig).unwrap();
    assert!(sk.public_key().verify(&[msg, b"x"].concat(), &sig).is_err());
});
