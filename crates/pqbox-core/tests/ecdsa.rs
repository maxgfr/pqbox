//! ECDSA P-384, the classical half of the `pqbox-max` family of signatures, across `ecdsa`
//! releases.
//!
//! `ecdsa` 0.17.0, which pqbox 1.4.1 and earlier shipped, was yanked for a wrong conversion of long
//! prehashes on P-521. P-384 with SHA-384 is not affected: its order is a whole number of bytes,
//! so both releases convert the digest in the same way. These tests keep that checked: signing is
//! deterministic, so equal bytes mean that each release accepts the signatures of the other.
#![cfg(feature = "suite-max")]

mod common;

use common::det_rng::DetRng;
use p384::ecdsa::signature::Signer as _;
use pqbox::{Suite, hazmat, sign};
use rand_core::Rng as _;
use sha3::{Digest, Sha3_256};

/// SHA3-256 of the 64 signatures below, made by pqbox 1.4.1 with `ecdsa` 0.17.0. The npm package
/// `pqbox@1.4.1`, as published, gives the same value when `crypto.getRandomValues` returns the bytes
/// of `DetRng`.
const SIGNATURES_OF_0_17_0: &str = "c947f4749b78b4979611b4a7e6b0411d09a2a40e7d56067524c2a6c42ba746f4";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// RFC 6979, appendix A.2.6, with SHA-384. The RFC gives `s` as computed, and pqbox accepts only
/// its low form.
#[test]
fn rfc6979_p384_sha384() {
    let x = hex("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8\
                 96D5724E4C70A825F872C9EA60D2EDF5");
    let key = p384::ecdsa::SigningKey::from_slice(&x).unwrap();
    let public = key.verifying_key().to_sec1_point(false);
    for (message, r, s) in [
        (
            "sample",
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
             81A648152E44ACF96E36DD1E80FABE46",
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
             A329C145786E679E7B82C71A38628AC8",
        ),
        (
            "test",
            "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB\
             0542A7F0812998DA8F1DD3CA3CF023DB",
            "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0\
             6A739F040649A667BF3B828246BAA5A5",
        ),
    ] {
        let signature: p384::ecdsa::Signature = key.sign(message.as_bytes());
        assert_eq!(signature.to_bytes()[..], [hex(r), hex(s)].concat(), "{message}");
        let low = signature.normalize_s().to_bytes();
        assert!(hazmat::ecdsa_p384_verify(public.as_bytes(), message.as_bytes(), &low));
    }
}

#[test]
fn signatures_match_those_of_ecdsa_0_17_0() {
    let mut all = Sha3_256::new();
    for i in 0..64usize {
        let mut rng = DetRng::new(&format!("ecdsa-versions/{i}"));
        let key = sign::SecretKey::generate(Suite::Max, &mut rng).unwrap();
        let mut message = vec![0; i * 7];
        rng.fill_bytes(&mut message);
        let signature = key.sign(&message, &mut rng).unwrap();
        key.public_key().verify(&message, &signature).unwrap();
        all.update(signature.to_bytes());
    }
    assert_eq!(all.finalize().to_vec(), hex(SIGNATURES_OF_0_17_0));
}
