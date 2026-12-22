//! PHC strings from an untrusted source: no panic, no costs above the limits, and no change to a
//! string makes it accept another password.
#![no_main]

#[path = "common.rs"]
mod common;

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pqbox::password::{Limits, Params, hash_password_with_limits, verify_password_with_limits};

/// Small enough for thousands of runs per second; a string asking for more is refused.
const LIMITS: Limits = Limits {
    max_m_cost: 64,
    max_t_cost: 2,
    max_p_cost: 2,
};
const PASSWORD: &[u8] = b"fuzz";

fn valid_phc() -> &'static str {
    static PHC: OnceLock<String> = OnceLock::new();
    PHC.get_or_init(|| {
        let params = Params {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        };
        hash_password_with_limits(PASSWORD, params, LIMITS, &mut common::rng()).expect("valid parameters")
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(phc) = core::str::from_utf8(data) {
        let _ = verify_password_with_limits(PASSWORD, phc, LIMITS);
        // Past the prefix, into the parameters, the salt and the hash.
        let _ = verify_password_with_limits(PASSWORD, &format!("$argon2id$v=19${phc}"), LIMITS);
        let _ = verify_password_with_limits(PASSWORD, &format!("$argon2id$v=19$m=8,t=1,p=1${phc}"), LIMITS);
    }
    let (mutated, changed) = common::mutate(valid_phc().as_bytes(), data);
    if let Ok(phc) = core::str::from_utf8(&mutated) {
        // Some changes keep the meaning (a repeated parameter, a parameter left to its default), so
        // only the other direction is checked for the right password.
        let accepted = verify_password_with_limits(PASSWORD, phc, LIMITS).is_ok();
        assert!(accepted || changed, "valid PHC string refused");
        assert!(verify_password_with_limits(b"other", phc, LIMITS).is_err(), "{phc}");
    }
});
