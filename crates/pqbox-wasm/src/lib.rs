//! WebAssembly bindings of `pqbox` for the `pqbox` npm package.
//!
//! Every function takes and returns `Uint8Array`s. Errors surface as JavaScript `Error`s whose
//! message is `"<Code>: <description>"`, where `<Code>` is [`pqbox::Error::code`].
//!
//! Secret inputs (secret keys, symmetric keys, passwords, plaintexts, HKDF input key material) are
//! taken as owned `Vec<u8>`s, so the copy wasm-bindgen makes in linear memory is wiped when the
//! call returns instead of being freed as is. Secret outputs (shared secrets, plaintexts, keys) are
//! copied straight from a zeroizing buffer into a new JavaScript `Uint8Array`, so no plain copy is
//! left in linear memory either. What JavaScript does with its own copies is out of reach; see
//! THREAT_MODEL.md.
#![forbid(unsafe_code)]

use getrandom::SysRng;
use js_sys::{Object, Reflect, Uint8Array};
use pqbox::{Error, Suite, SuitePolicy, aead, kdf, kem, password};
use pqbox::{hash as hashes, seal as sealed_box, sign as signatures};
use rand_core::UnwrapErr;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn err(e: Error) -> JsError {
    JsError::new(&format!("{}: {e}", e.code()))
}

/// A JavaScript number that must be an integer in `0..=max`. Taking an `f64` instead of a
/// `usize` keeps wasm-bindgen from wrapping `-1` to `0xFFFFFFFF` (or truncating `0.5`, `NaN`,
/// `2 ** 32`) before the value can be checked; it is rejected before anything is allocated.
fn int_arg(value: f64, max: u32, what: &'static str) -> Result<u32, JsError> {
    if value.is_finite() && value.fract() == 0.0 && value >= 0.0 && value <= f64::from(max) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(value as u32)
    } else {
        Err(err(Error::InvalidParams(what)))
    }
}

fn suite(name: &str) -> Result<Suite, JsError> {
    Suite::from_name(name).map_err(err)
}

/// The suite policy of a parse or open call: `pqbox-max`, plus the suites named in
/// `allow_suites`.
fn policy(allow_suites: &[String]) -> Result<SuitePolicy, JsError> {
    SuitePolicy::DEFAULT
        .allow_names(allow_suites.iter().map(String::as_str))
        .map_err(err)
}

fn pair(a_name: &str, a: &[u8], b_name: &str, b: &[u8]) -> Result<Object, JsError> {
    let o = Object::new();
    Reflect::set(&o, &JsValue::from_str(a_name), &Uint8Array::from(a).into())
        .map_err(|_| JsError::new("Internal: cannot build result object"))?;
    Reflect::set(&o, &JsValue::from_str(b_name), &Uint8Array::from(b).into())
        .map_err(|_| JsError::new("Internal: cannot build result object"))?;
    Ok(o)
}

/// Copies secret bytes into a new JavaScript `Uint8Array` (the Rust buffer stays zeroizing).
fn js_bytes(b: &[u8]) -> Uint8Array {
    Uint8Array::from(b)
}

/// The package version.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The suites compiled into this build, by name.
#[wasm_bindgen]
#[must_use]
pub fn suites() -> Vec<String> {
    Suite::ALL.iter().map(|s| s.name().to_string()).collect()
}

/// Generates a KEM key pair: `{ publicKey, secretKey }`.
///
/// # Errors
/// `InvalidParams` for an unknown suite.
#[wasm_bindgen(js_name = kemKeygen)]
pub fn kem_keygen(suite_name: &str) -> Result<Object, JsError> {
    let sk = kem::SecretKey::generate(suite(suite_name)?, &mut rng()).map_err(err)?;
    pair("publicKey", &sk.public_key().to_bytes(), "secretKey", &sk.to_bytes())
}

/// Encapsulates to a public key: `{ ciphertext, sharedSecret }`.
///
/// # Errors
/// Parse errors of the public key, `SuiteNotAllowed`.
#[wasm_bindgen(js_name = kemEncapsulate)]
pub fn kem_encapsulate(public_key: &[u8], allow_suites: Vec<String>) -> Result<Object, JsError> {
    let pk = kem::PublicKey::from_bytes_with_policy(public_key, policy(&allow_suites)?).map_err(err)?;
    let (ct, ss) = pk.encapsulate(&mut rng()).map_err(err)?;
    pair("ciphertext", &ct.to_bytes(), "sharedSecret", ss.as_bytes())
}

/// Decapsulates a ciphertext into the 32-byte shared secret.
///
/// # Errors
/// Parse errors, `SuiteNotAllowed`, `SuiteMismatch` or `Decrypt`.
#[wasm_bindgen(js_name = kemDecapsulate)]
pub fn kem_decapsulate(
    secret_key: Vec<u8>,
    ciphertext: &[u8],
    allow_suites: Vec<String>,
) -> Result<Uint8Array, JsError> {
    let secret_key = Zeroizing::new(secret_key);
    let policy = policy(&allow_suites)?;
    let sk = kem::SecretKey::from_bytes_with_policy(&secret_key, policy).map_err(err)?;
    let ct = kem::Ciphertext::from_bytes_with_policy(ciphertext, policy).map_err(err)?;
    Ok(js_bytes(sk.decapsulate(&ct).map_err(err)?.as_bytes()))
}

/// Generates a signing key pair: `{ publicKey, secretKey }`.
///
/// # Errors
/// `InvalidParams` for an unknown suite.
#[wasm_bindgen(js_name = signKeygen)]
pub fn sign_keygen(suite_name: &str) -> Result<Object, JsError> {
    let sk = signatures::SecretKey::generate(suite(suite_name)?, &mut rng()).map_err(err)?;
    pair("publicKey", &sk.public_key().to_bytes(), "secretKey", &sk.to_bytes())
}

/// Signs a message.
///
/// # Errors
/// Parse errors of the secret key, `SuiteNotAllowed`.
#[wasm_bindgen(js_name = sign)]
pub fn sign_message(secret_key: Vec<u8>, message: &[u8], allow_suites: Vec<String>) -> Result<Vec<u8>, JsError> {
    let secret_key = Zeroizing::new(secret_key);
    let sk = signatures::SecretKey::from_bytes_with_policy(&secret_key, policy(&allow_suites)?).map_err(err)?;
    Ok(sk.sign(message, &mut rng()).map_err(err)?.to_bytes())
}

/// Verifies a signature: `false` when it does not verify, an error for malformed input.
///
/// # Errors
/// Parse errors, `SuiteNotAllowed` and `SuiteMismatch`.
#[wasm_bindgen]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8], allow_suites: Vec<String>) -> Result<bool, JsError> {
    let policy = policy(&allow_suites)?;
    let pk = signatures::PublicKey::from_bytes_with_policy(public_key, policy).map_err(err)?;
    let sig = signatures::Signature::from_bytes_with_policy(signature, policy).map_err(err)?;
    match pk.verify(message, &sig) {
        Ok(()) => Ok(true),
        Err(Error::BadSignature) => Ok(false),
        Err(e) => Err(err(e)),
    }
}

/// Seals a message to a KEM public key.
///
/// # Errors
/// Parse errors of the public key, `SuiteNotAllowed`.
#[wasm_bindgen(js_name = seal)]
pub fn seal_box(public_key: &[u8], plaintext: Vec<u8>, allow_suites: Vec<String>) -> Result<Vec<u8>, JsError> {
    let plaintext = Zeroizing::new(plaintext);
    let pk = kem::PublicKey::from_bytes_with_policy(public_key, policy(&allow_suites)?).map_err(err)?;
    sealed_box::seal(&pk, &plaintext, &mut rng()).map_err(err)
}

/// Opens a sealed box.
///
/// # Errors
/// Parse errors, `SuiteNotAllowed`, `SuiteMismatch` or `Decrypt`.
#[wasm_bindgen]
pub fn open(secret_key: Vec<u8>, sealed: &[u8], allow_suites: Vec<String>) -> Result<Uint8Array, JsError> {
    let secret_key = Zeroizing::new(secret_key);
    let policy = policy(&allow_suites)?;
    let sk = kem::SecretKey::from_bytes_with_policy(&secret_key, policy).map_err(err)?;
    Ok(js_bytes(
        &sealed_box::open_with_policy(&sk, sealed, policy).map_err(err)?,
    ))
}

/// A fresh random 32-byte AEAD key.
#[wasm_bindgen(js_name = generateKey)]
#[must_use]
pub fn generate_key() -> Uint8Array {
    js_bytes(&aead::generate_key(&mut rng())[..])
}

/// AEAD encryption with a random nonce.
///
/// # Errors
/// `InvalidParams` for an unknown algorithm, `InvalidLength` for a bad key.
#[wasm_bindgen]
pub fn encrypt(key: Vec<u8>, plaintext: Vec<u8>, aad: &[u8], algorithm: &str) -> Result<Vec<u8>, JsError> {
    let (key, plaintext) = (Zeroizing::new(key), Zeroizing::new(plaintext));
    let alg = aead::Algorithm::from_name(algorithm).map_err(err)?;
    aead::encrypt(alg, &key, &plaintext, aad, &mut rng()).map_err(err)
}

/// AEAD decryption.
///
/// # Errors
/// Parse errors or `Decrypt`.
#[wasm_bindgen]
pub fn decrypt(key: Vec<u8>, data: &[u8], aad: &[u8]) -> Result<Uint8Array, JsError> {
    let key = Zeroizing::new(key);
    Ok(js_bytes(&aead::decrypt(&key, data, aad).map_err(err)?))
}

/// HKDF-SHA-256.
///
/// # Errors
/// `InvalidParams` when `length` is not an integer in `0..=8160`.
#[wasm_bindgen(js_name = hkdfSha256)]
pub fn hkdf_sha256(ikm: Vec<u8>, salt: &[u8], info: &[u8], length: f64) -> Result<Uint8Array, JsError> {
    let ikm = Zeroizing::new(ikm);
    const MAX: u32 = 255 * 32;
    const _: () = assert!(MAX as usize == kdf::HKDF_MAX_LEN);
    let length = int_arg(length, MAX, "HKDF output too long")? as usize;
    Ok(js_bytes(&kdf::hkdf_sha256(&ikm, salt, info, length).map_err(err)?))
}

/// HMAC-SHA-256.
///
/// # Errors
/// Never in practice.
#[wasm_bindgen(js_name = hmacSha256)]
pub fn hmac_sha256(key: Vec<u8>, message: &[u8]) -> Result<Vec<u8>, JsError> {
    let key = Zeroizing::new(key);
    Ok(kdf::hmac_sha256(&key, message).map_err(err)?.to_vec())
}

/// Constant-time HMAC-SHA-256 tag check.
#[wasm_bindgen(js_name = hmacSha256Verify)]
#[must_use]
pub fn hmac_sha256_verify(key: Vec<u8>, message: &[u8], tag: &[u8]) -> bool {
    let key = Zeroizing::new(key);
    kdf::hmac_sha256_verify(&key, message, tag)
}

/// SHA-256.
#[wasm_bindgen]
#[must_use]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    hashes::sha256(data).to_vec()
}

/// SHA3-256.
#[wasm_bindgen]
#[must_use]
pub fn sha3_256(data: &[u8]) -> Vec<u8> {
    hashes::sha3_256(data).to_vec()
}

/// BLAKE3 (32 bytes).
#[wasm_bindgen]
#[must_use]
pub fn blake3(data: &[u8]) -> Vec<u8> {
    hashes::blake3(data).to_vec()
}

/// Hashes with a named algorithm (`sha256`, `sha3-256`, `blake3`).
///
/// # Errors
/// `InvalidParams` for an unknown algorithm.
#[wasm_bindgen(js_name = hash)]
pub fn hash_named(data: &[u8], algorithm: &str) -> Result<Vec<u8>, JsError> {
    let alg = hashes::Algorithm::from_name(algorithm).map_err(err)?;
    Ok(hashes::hash(alg, data).to_vec())
}

/// Argon2id password hash as a PHC string.
///
/// # Errors
/// `InvalidParams` for out-of-range costs (including costs above the default limits: 256 MiB,
/// 10 passes, 8 lanes).
#[wasm_bindgen(js_name = passwordHash)]
pub fn password_hash(password: Vec<u8>, m_cost: f64, t_cost: f64, p_cost: f64) -> Result<String, JsError> {
    let password = Zeroizing::new(password);
    let params = password::Params {
        m_cost: int_arg(m_cost, u32::MAX, "Argon2 m_cost out of range")?,
        t_cost: int_arg(t_cost, u32::MAX, "Argon2 t_cost out of range")?,
        p_cost: int_arg(p_cost, u32::MAX, "Argon2 p_cost out of range")?,
    };
    password::hash_password(&password, params, &mut rng()).map_err(err)
}

/// A fresh random 16-byte salt for [`password_derive_key`].
#[wasm_bindgen(js_name = passwordGenerateSalt)]
#[must_use]
pub fn password_generate_salt() -> Vec<u8> {
    password::generate_salt(&mut rng()).to_vec()
}

/// Derives a key from a password and a stored salt with Argon2id (version 0x13, no secret, no
/// associated data).
///
/// # Errors
/// `InvalidParams` for a salt shorter than 16 bytes, a length outside `16..=64`, or costs that
/// are out of range or above the given limits (checked before any memory is allocated).
#[wasm_bindgen(js_name = passwordDeriveKey)]
#[allow(clippy::too_many_arguments)]
pub fn password_derive_key(
    password: Vec<u8>,
    salt: &[u8],
    length: f64,
    m_cost: f64,
    t_cost: f64,
    p_cost: f64,
    max_m_cost: f64,
    max_t_cost: f64,
    max_p_cost: f64,
) -> Result<Uint8Array, JsError> {
    let password = Zeroizing::new(password);
    const MAX: u32 = 64;
    const _: () = assert!(MAX as usize == password::MAX_KEY_LEN);
    let length = int_arg(length, MAX, "derived key length out of range")? as usize;
    let params = password::Params {
        m_cost: int_arg(m_cost, u32::MAX, "Argon2 m_cost out of range")?,
        t_cost: int_arg(t_cost, u32::MAX, "Argon2 t_cost out of range")?,
        p_cost: int_arg(p_cost, u32::MAX, "Argon2 p_cost out of range")?,
    };
    let limits = password::Limits {
        max_m_cost: int_arg(max_m_cost, u32::MAX, "Argon2 maxMCost out of range")?,
        max_t_cost: int_arg(max_t_cost, u32::MAX, "Argon2 maxTCost out of range")?,
        max_p_cost: int_arg(max_p_cost, u32::MAX, "Argon2 maxPCost out of range")?,
    };
    let key = password::derive_key_with_limits(&password, salt, params, limits, length).map_err(err)?;
    Ok(js_bytes(key.as_bytes()))
}

/// Checks a password: `false` on mismatch, an error for an invalid hash string or one whose costs
/// exceed the given limits (checked before any memory is allocated).
///
/// # Errors
/// `InvalidPasswordHash`, or `InvalidParams` for limits that are not integers in `0..=2^32-1`.
#[wasm_bindgen(js_name = passwordVerify)]
pub fn password_verify(
    password: Vec<u8>,
    phc: &str,
    max_m_cost: f64,
    max_t_cost: f64,
    max_p_cost: f64,
) -> Result<bool, JsError> {
    let password = Zeroizing::new(password);
    let limits = password::Limits {
        max_m_cost: int_arg(max_m_cost, u32::MAX, "Argon2 maxMCost out of range")?,
        max_t_cost: int_arg(max_t_cost, u32::MAX, "Argon2 maxTCost out of range")?,
        max_p_cost: int_arg(max_p_cost, u32::MAX, "Argon2 maxPCost out of range")?,
    };
    match password::verify_password_with_limits(&password, phc, limits) {
        Ok(()) => Ok(true),
        Err(Error::PasswordMismatch) => Ok(false),
        Err(e) => Err(err(e)),
    }
}
