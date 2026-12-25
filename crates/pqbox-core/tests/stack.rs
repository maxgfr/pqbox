//! Classic McEliece key generation works on almost 2 MiB of stack. With the `paranoid` feature it
//! must cost nothing to the other suites: their keys are generated on the small stacks that
//! Windows, musl and thread pools give. An overflow aborts the whole test process.
#![cfg(feature = "paranoid")]

use pqbox::{Error, Suite, kem, sign};
use rand_core::UnwrapErr;

#[test]
fn keys_of_the_other_suites_need_little_stack() {
    for suite in Suite::ALL.into_iter().filter(|s| s.name() != "pqbox-paranoid") {
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                let mut rng = UnwrapErr(getrandom::SysRng);
                match kem::SecretKey::generate(suite, &mut rng) {
                    Err(Error::SuiteNotEnabled(_)) => return,
                    key => assert_eq!(key.unwrap().suite(), suite),
                }
                assert_eq!(sign::SecretKey::generate(suite, &mut rng).unwrap().suite(), suite);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
