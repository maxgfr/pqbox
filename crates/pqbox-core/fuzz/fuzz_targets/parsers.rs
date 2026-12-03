//! Every deserializer on arbitrary bytes, with and without a well-formed header: no panic, and
//! whatever parses re-serializes to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqbox::{SuitePolicy, format, kem, sign};

fn check(data: &[u8]) {
    let _ = format::parse(data);
    if let Ok(k) = kem::PublicKey::from_bytes_with_policy(data, SuitePolicy::ALL) {
        assert_eq!(k.to_bytes(), data);
    }
    if let Ok(k) = kem::SecretKey::from_bytes_with_policy(data, SuitePolicy::ALL) {
        assert_eq!(&k.to_bytes()[..], data);
    }
    if let Ok(c) = kem::Ciphertext::from_bytes_with_policy(data, SuitePolicy::ALL) {
        assert_eq!(c.to_bytes(), data);
    }
    if let Ok(k) = sign::PublicKey::from_bytes_with_policy(data, SuitePolicy::ALL) {
        assert_eq!(k.to_bytes(), data);
    }
    if let Ok(k) = sign::SecretKey::from_bytes_with_policy(data, SuitePolicy::ALL) {
        assert_eq!(&k.to_bytes()[..], data);
    }
    if let Ok(s) = sign::Signature::from_bytes_with_policy(data, SuitePolicy::ALL) {
        assert_eq!(s.to_bytes(), data);
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    // Steer into the type-specific parsers: first two bytes pick the type and suite.
    if let [kind, suite, rest @ ..] = data {
        let kinds = [0x01u8, 0x02, 0x03, 0x11, 0x12, 0x13, 0x21, 0x31];
        let mut framed = b"PQB\x02".to_vec();
        framed.push(kinds[usize::from(*kind) % kinds.len()]);
        framed.push(suite % 5);
        framed.extend_from_slice(rest);
        check(&framed);
    }
});
