//! Known-answer tests against official vectors (see `tests/data/README.md` for sources).

use std::convert::Infallible;

use base64ct::{Base64, Encoding};
use pqbox::aead::{self, Algorithm};
use pqbox::{Suite, hash, kdf, kem, password, sign};
use rand_core::{TryCryptoRng, TryRng, utils};
use serde::Deserialize;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn pem_der(pem: &str) -> Vec<u8> {
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    Base64::decode_vec(&b64).unwrap()
}

/// Replays fixed bytes as randomness (to drive deterministic test vectors).
struct FixedRng(Vec<u8>);

impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        assert!(self.0.len() >= dest.len(), "test vector randomness exhausted");
        dest.copy_from_slice(&self.0[..dest.len()]);
        self.0.drain(..dest.len());
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

#[derive(Deserialize)]
struct XWingVector {
    seed: String,
    eseed: String,
    ss: String,
    sk: String,
    pk: String,
    ct: String,
}

/// X-Wing draft test vectors through the `kem` module.
#[test]
fn xwing_draft_vectors() {
    let vectors: Vec<XWingVector> = serde_json::from_str(include_str!("vectors/xwing-test-vectors.json")).unwrap();
    assert!(!vectors.is_empty());
    for v in vectors {
        let seed: [u8; 32] = hex(&v.seed).try_into().unwrap();
        assert_eq!(hex(&v.sk), seed.to_vec());
        let sk = kem::SecretKey::from_raw(Suite::XWing, &seed).unwrap();
        assert_eq!(sk.public_key().as_raw().to_vec(), hex(&v.pk));

        let (ct, ss) = sk.public_key().encapsulate(&mut FixedRng(hex(&v.eseed))).unwrap();
        assert_eq!(ct.as_raw().to_vec(), hex(&v.ct));
        assert_eq!(ss.as_bytes().to_vec(), hex(&v.ss));

        let ct = kem::Ciphertext::from_raw(Suite::XWing, &hex(&v.ct)).unwrap();
        assert_eq!(sk.decapsulate(&ct).unwrap().as_bytes().to_vec(), hex(&v.ss));
    }
}

/// ML-KEM-768 key generation from the IETF LAMPS example seed (checks the pinned `ml-kem`).
#[test]
fn mlkem768_lamps_example() {
    use ml_kem::kem::KeyExport;
    use ml_kem::{DecapsulationKey, MlKem768};

    let seed_der = pem_der(include_str!("vectors/ML-KEM-768-seed.priv"));
    let seed: [u8; 64] = seed_der[seed_der.len() - 64..].try_into().unwrap();
    assert_eq!(seed.to_vec(), (0u8..64).collect::<Vec<_>>());
    let spki = pem_der(include_str!("vectors/ML-KEM-768.pub"));
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
    let ek = dk.encapsulation_key().to_bytes();
    assert_eq!(ek.len(), 1184);
    assert_eq!(&spki[spki.len() - 1184..], ek.as_slice());
}

/// RFC 6979, appendix A.2.6: the P-384 key pair.
const P384_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
const P384_PUB: &str = concat!(
    "04",
    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"
);
/// RFC 8032, section 7.1, test 1.
const ED25519_SK: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const ED25519_PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn lamps_seed(pem: &str, len: usize) -> Vec<u8> {
    let der = pem_der(pem);
    der[der.len() - len..].to_vec()
}

fn lamps_pub(pem: &str, len: usize) -> Vec<u8> {
    let der = pem_der(pem);
    der[der.len() - len..].to_vec()
}

/// `pqbox-max` KEM key derivation: the ML-KEM-1024 half against the IETF LAMPS example and the
/// P-384 half against RFC 6979.
#[test]
fn pqbox_max_kem_halves_match_official_vectors() {
    let seed = lamps_seed(include_str!("vectors/ML-KEM-1024-seed.priv"), 64);
    assert_eq!(seed, (0u8..64).collect::<Vec<_>>());
    let raw = [seed, hex(P384_X)].concat();
    let sk = kem::SecretKey::from_raw(Suite::Max, &raw).unwrap();
    let pk = sk.public_key().as_raw();
    assert_eq!(
        &pk[..1568],
        &lamps_pub(include_str!("vectors/ML-KEM-1024.pub"), 1568)[..]
    );
    assert_eq!(&pk[1568..], &hex(P384_PUB)[..]);
}

/// `xwing` signing keys: ML-DSA-65 against the IETF LAMPS example, Ed25519 against RFC 8032.
#[test]
fn xwing_sign_halves_match_official_vectors() {
    let xi = lamps_seed(include_str!("vectors/ML-DSA-65-seed.priv"), 32);
    assert_eq!(xi, (0u8..32).collect::<Vec<_>>());
    let sk = sign::SecretKey::from_raw(Suite::XWing, &[xi, hex(ED25519_SK)].concat()).unwrap();
    let pk = sk.public_key().as_raw();
    assert_eq!(&pk[..1952], &lamps_pub(include_str!("vectors/ML-DSA-65.pub"), 1952)[..]);
    assert_eq!(&pk[1952..], &hex(ED25519_PK)[..]);
    let sig = sk.sign(b"", &mut FixedRng(vec![7u8; 32])).unwrap();
    sk.public_key().verify(b"", &sig).unwrap();
}

/// `pqbox-max` signing keys: ML-DSA-87 against the IETF LAMPS example, P-384 against RFC 6979.
#[test]
fn pqbox_max_sign_halves_match_official_vectors() {
    let xi = lamps_seed(include_str!("vectors/ML-DSA-87-seed.priv"), 32);
    let sk = sign::SecretKey::from_raw(Suite::Max, &[xi, hex(P384_X)].concat()).unwrap();
    let pk = sk.public_key().as_raw();
    assert_eq!(&pk[..2592], &lamps_pub(include_str!("vectors/ML-DSA-87.pub"), 2592)[..]);
    assert_eq!(&pk[2592..], &hex(P384_PUB)[..]);
}

#[cfg(feature = "paranoid")]
#[derive(Deserialize)]
struct AcvpFile<T> {
    #[serde(rename = "testGroups")]
    groups: Vec<AcvpGroup<T>>,
}

#[cfg(feature = "paranoid")]
#[derive(Deserialize)]
struct AcvpGroup<T> {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    tests: Vec<T>,
}

#[cfg(feature = "paranoid")]
#[derive(Deserialize)]
struct SlhKeyGen {
    #[serde(rename = "skSeed")]
    sk_seed: String,
    #[serde(rename = "skPrf")]
    sk_prf: String,
    #[serde(rename = "pkSeed")]
    pk_seed: String,
    sk: String,
    pk: String,
}

#[cfg(feature = "paranoid")]
#[derive(Deserialize)]
struct SlhSigVer {
    #[serde(rename = "tcId")]
    id: u32,
    #[serde(rename = "testPassed")]
    passed: bool,
    pk: String,
    message: String,
    context: String,
    signature: String,
}

/// NIST ACVP SLH-DSA-SHAKE-256s key generation, through the `slh-dsa` crate and through the
/// `pqbox-paranoid` signing key layout.
#[cfg(feature = "paranoid")]
#[test]
fn slh_dsa_shake_256s_acvp_keygen() {
    let file: AcvpFile<SlhKeyGen> =
        serde_json::from_str(include_str!("vectors/acvp/SLH-DSA-keyGen-FIPS205-SHAKE-256s.json")).unwrap();
    let mut n = 0;
    for g in file.groups {
        assert_eq!(g.parameter_set, "SLH-DSA-SHAKE-256s");
        for t in g.tests {
            let sk = slh_dsa::SigningKey::<slh_dsa::Shake256s>::slh_keygen_internal(
                &hex(&t.sk_seed),
                &hex(&t.sk_prf),
                &hex(&t.pk_seed),
            );
            assert_eq!(sk.to_bytes().to_vec(), hex(&t.sk));
            let xi = vec![0u8; 32];
            let ours = sign::SecretKey::from_raw(Suite::Paranoid, &[xi, hex(&t.sk), hex(P384_X)].concat()).unwrap();
            assert_eq!(&ours.public_key().as_raw()[2592..2656], &hex(&t.pk)[..]);
            n += 1;
        }
    }
    assert_eq!(n, 10);
}

/// NIST ACVP SLH-DSA-SHAKE-256s signature verification (external interface, pure), as used by
/// `pqbox-paranoid`.
#[cfg(feature = "paranoid")]
#[test]
fn slh_dsa_shake_256s_acvp_sigver() {
    let file: AcvpFile<SlhSigVer> =
        serde_json::from_str(include_str!("vectors/acvp/SLH-DSA-sigVer-FIPS205-SHAKE-256s.json")).unwrap();
    let mut n = 0;
    for g in file.groups {
        for t in g.tests {
            let ok = slh_dsa::VerifyingKey::<slh_dsa::Shake256s>::try_from(&hex(&t.pk)[..]).is_ok_and(|vk| {
                slh_dsa::Signature::<slh_dsa::Shake256s>::try_from(&hex(&t.signature)[..]).is_ok_and(|s| {
                    vk.try_verify_with_context(&hex(&t.message), &hex(&t.context), &s)
                        .is_ok()
                })
            });
            assert_eq!(ok, t.passed, "tcId {}", t.id);
            n += 1;
        }
    }
    assert_eq!(n, 14);
}

/// draft-irtf-cfrg-xchacha, appendix A.3.1.
#[test]
fn xchacha20poly1305_draft_vector() {
    let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .try_into()
        .unwrap();
    let nonce = hex("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = hex(concat!(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39",
        "ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
        "21f9664c97637da9768812f615c68b13b52e",
        "c0875924c1c7987947deafd8780acf49"
    ));
    let ct = aead::encrypt_raw(Algorithm::XChaCha20Poly1305, &key, &nonce, &aad, pt).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(
        *aead::decrypt_raw(Algorithm::XChaCha20Poly1305, &key, &nonce, &aad, &ct).unwrap(),
        pt.to_vec()
    );
}

/// NIST CAVP `gcmEncryptExtIV256.rsp` (96-bit IV, 128-bit plaintext, no AAD).
#[test]
fn aes256gcm_nist_vector() {
    let key: [u8; 32] = hex("31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22")
        .try_into()
        .unwrap();
    let nonce = hex("0d18e06c7c725ac9e362e1ce");
    let pt = hex("2db5168e932556f8089a0622981d017d");
    let expected = hex("fa4362189661d163fcd6a56d8bf0405ad636ac1bbedd5cc3ee727dc2ab4a9489");
    let ct = aead::encrypt_raw(Algorithm::Aes256Gcm, &key, &nonce, b"", &pt).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(
        *aead::decrypt_raw(Algorithm::Aes256Gcm, &key, &nonce, b"", &ct).unwrap(),
        pt
    );
}

/// RFC 5869, test case 1.
#[test]
fn hkdf_rfc5869_case_1() {
    let ikm = [0x0bu8; 22];
    let salt: Vec<u8> = (0x00..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let okm = kdf::hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

/// RFC 4231, test case 2.
#[test]
fn hmac_sha256_rfc4231_case_2() {
    let tag = kdf::hmac_sha256(b"Jefe", b"what do ya want for nothing?").unwrap();
    assert_eq!(
        tag.to_vec(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
}

/// FIPS 180-4 and FIPS 202 examples ("abc", and the empty string for SHA3-256).
#[test]
fn sha2_sha3_vectors() {
    assert_eq!(
        hash::sha256(b"abc").to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        hash::sha3_256(b"abc").to_vec(),
        hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );
    assert_eq!(
        hash::sha3_256(b"").to_vec(),
        hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    );
}

/// BLAKE3 reference `test_vectors.json`: input is the repeating sequence 0, 1, ..., 250.
#[test]
fn blake3_reference_vectors() {
    let cases = [
        (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
        (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
        (1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"),
        (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
        (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
    ];
    for (len, expected) in cases {
        let input: Vec<u8> = (0..len).map(|i: u32| u8::try_from(i % 251).unwrap()).collect();
        assert_eq!(hash::blake3(&input).to_vec(), hex(expected), "len {len}");
    }
}

/// Argon2id reference implementation output (`argon2 somesalt -id -t 2 -m 8 -p 1`), as used in
/// the `argon2` crate's own KATs.
#[test]
fn argon2id_reference_phc() {
    let phc = "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4";
    password::verify_password(b"password", phc).unwrap();
    assert_eq!(
        password::verify_password(b"passwore", phc),
        Err(pqbox::Error::PasswordMismatch)
    );
}
