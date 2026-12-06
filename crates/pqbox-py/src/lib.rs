//! Python bindings of `pqbox`: every function takes and returns `bytes`; serialized keys,
//! ciphertexts, signatures and sealed boxes carry the `PQB` header.
#![forbid(unsafe_code)]

use pqbox::{Error, Suite, SuitePolicy, aead, hash, kdf, kem, password, sign};
use pyo3::create_exception;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};
use rand_core::UnwrapErr;
use zeroize::Zeroizing;

create_exception!(
    pqbox,
    PqboxError,
    PyValueError,
    "Raised by every pqbox operation that fails."
);

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn err(e: Error) -> PyErr {
    Python::attach(|py| {
        let exc = PqboxError::new_err(format!("{}: {e}", e.code()));
        // Best effort: the `code` attribute is a convenience on top of the message.
        let _ = exc.value(py).setattr("code", e.code());
        exc
    })
}

fn bytes<'py>(py: Python<'py>, b: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, b)
}

/// A copy of secret input (a secret key, a password, a plaintext), made so the work can run
/// without the GIL, and wiped when dropped. The Python object itself cannot be wiped.
fn secret(b: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b.to_vec())
}

/// A non-negative integer argument of at most `max`. Any Python `int` is accepted: a negative or
/// too large value raises `PqboxError` (`InvalidParams`) instead of an `OverflowError`, and it is
/// rejected before anything is allocated. Other types raise `TypeError`.
fn int_arg(value: &Bound<'_, PyAny>, max: u64, what: &'static str) -> PyResult<u64> {
    if !value.is_instance_of::<PyInt>() {
        return Err(PyTypeError::new_err(format!("{what} must be an int")));
    }
    match value.extract::<u64>() {
        Ok(v) if v <= max => Ok(v),
        _ => Err(err(Error::InvalidParams(what))),
    }
}

fn suite(name: &str) -> PyResult<Suite> {
    Suite::from_name(name).map_err(err)
}

/// The suite policy of a parse or open call: `pqbox-max`, plus the suites named in
/// `allow_suites`.
fn policy(allow_suites: Option<Vec<String>>) -> PyResult<SuitePolicy> {
    SuitePolicy::DEFAULT
        .allow_names(allow_suites.iter().flatten().map(String::as_str))
        .map_err(err)
}

/// A password given as `bytes` or `str` (encoded as UTF-8).
#[derive(FromPyObject)]
enum Password {
    Bytes(Vec<u8>),
    Text(String),
}

impl Password {
    /// The password bytes, wiped when dropped (a `str` is moved, not copied).
    fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::Bytes(b) => b,
            Self::Text(s) => s.into_bytes(),
        })
    }
}

#[pyfunction]
#[pyo3(signature = (suite = "pqbox-max"))]
fn kem_keygen<'py>(py: Python<'py>, suite: &str) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let s = self::suite(suite)?;
    let (pk, sk) = py
        .detach(|| {
            let sk = kem::SecretKey::generate(s, &mut rng())?;
            Ok::<_, Error>((sk.public_key().to_bytes(), sk.to_bytes()))
        })
        .map_err(err)?;
    Ok((bytes(py, &pk), bytes(py, &sk)))
}

#[pyfunction]
#[pyo3(signature = (public_key, *, allow_suites = None))]
fn kem_encapsulate<'py>(
    py: Python<'py>,
    public_key: &[u8],
    allow_suites: Option<Vec<String>>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (pk, policy) = (public_key.to_vec(), policy(allow_suites)?);
    let (ct, ss) = py
        .detach(|| {
            let pk = kem::PublicKey::from_bytes_with_policy(&pk, policy)?;
            let (ct, ss) = pk.encapsulate(&mut rng())?;
            Ok::<_, Error>((ct.to_bytes(), ss))
        })
        .map_err(err)?;
    Ok((bytes(py, &ct), bytes(py, ss.as_bytes())))
}

#[pyfunction]
#[pyo3(signature = (secret_key, ciphertext, *, allow_suites = None))]
fn kem_decapsulate<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    ciphertext: &[u8],
    allow_suites: Option<Vec<String>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (sk, ct, policy) = (secret(secret_key), ciphertext.to_vec(), policy(allow_suites)?);
    let ss = py
        .detach(|| {
            let sk = kem::SecretKey::from_bytes_with_policy(&sk, policy)?;
            sk.decapsulate(&kem::Ciphertext::from_bytes_with_policy(&ct, policy)?)
        })
        .map_err(err)?;
    Ok(bytes(py, ss.as_bytes()))
}

#[pyfunction]
#[pyo3(signature = (suite = "pqbox-max"))]
fn sign_keygen<'py>(py: Python<'py>, suite: &str) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let s = self::suite(suite)?;
    let (pk, sk) = py
        .detach(|| {
            let sk = sign::SecretKey::generate(s, &mut rng())?;
            Ok::<_, Error>((sk.public_key().to_bytes(), sk.to_bytes()))
        })
        .map_err(err)?;
    Ok((bytes(py, &pk), bytes(py, &sk)))
}

#[pyfunction(name = "sign")]
#[pyo3(signature = (secret_key, message, *, allow_suites = None))]
fn sign_message<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    message: &[u8],
    allow_suites: Option<Vec<String>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (sk, msg, policy) = (secret(secret_key), message.to_vec(), policy(allow_suites)?);
    let sig = py
        .detach(|| sign::SecretKey::from_bytes_with_policy(&sk, policy)?.sign(&msg, &mut rng()))
        .map_err(err)?;
    Ok(bytes(py, &sig.to_bytes()))
}

#[pyfunction]
#[pyo3(signature = (public_key, message, signature, *, allow_suites = None))]
fn verify(
    py: Python<'_>,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    allow_suites: Option<Vec<String>>,
) -> PyResult<bool> {
    let (pk, msg, sig) = (public_key.to_vec(), message.to_vec(), signature.to_vec());
    let policy = policy(allow_suites)?;
    let res = py.detach(|| {
        let pk = sign::PublicKey::from_bytes_with_policy(&pk, policy)?;
        pk.verify(&msg, &sign::Signature::from_bytes_with_policy(&sig, policy)?)
    });
    match res {
        Ok(()) => Ok(true),
        Err(Error::BadSignature) => Ok(false),
        Err(e) => Err(err(e)),
    }
}

#[pyfunction]
#[pyo3(signature = (public_key, plaintext, *, allow_suites = None))]
fn seal<'py>(
    py: Python<'py>,
    public_key: &[u8],
    plaintext: &[u8],
    allow_suites: Option<Vec<String>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (pk, pt, policy) = (public_key.to_vec(), secret(plaintext), policy(allow_suites)?);
    let out = py
        .detach(|| pqbox::seal(&kem::PublicKey::from_bytes_with_policy(&pk, policy)?, &pt, &mut rng()))
        .map_err(err)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
#[pyo3(signature = (secret_key, sealed, *, allow_suites = None))]
fn open<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    sealed: &[u8],
    allow_suites: Option<Vec<String>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (sk, data, policy) = (secret(secret_key), sealed.to_vec(), policy(allow_suites)?);
    let out = py
        .detach(|| {
            let sk = kem::SecretKey::from_bytes_with_policy(&sk, policy)?;
            pqbox::open_with_policy(&sk, &data, policy)
        })
        .map_err(err)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn generate_key(py: Python<'_>) -> Bound<'_, PyBytes> {
    bytes(py, &aead::generate_key(&mut rng())[..])
}

#[pyfunction]
#[pyo3(signature = (key, plaintext, aad = b"".as_slice(), algorithm = "xchacha20poly1305"))]
fn encrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    algorithm: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let alg = aead::Algorithm::from_name(algorithm).map_err(err)?;
    let out = aead::encrypt(alg, key, plaintext, aad, &mut rng()).map_err(err)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
#[pyo3(signature = (key, data, aad = b"".as_slice()))]
fn decrypt<'py>(py: Python<'py>, key: &[u8], data: &[u8], aad: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let out = aead::decrypt(key, data, aad).map_err(err)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
#[pyo3(signature = (ikm, salt = b"".as_slice(), info = b"".as_slice(), length = None))]
fn hkdf_sha256<'py>(
    py: Python<'py>,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let length = match length {
        None => 32,
        Some(v) => usize::try_from(int_arg(v, kdf::HKDF_MAX_LEN as u64, "HKDF output too long")?)
            .map_err(|_| err(Error::InvalidParams("HKDF output too long")))?,
    };
    let out = kdf::hkdf_sha256(ikm, salt, info, length).map_err(err)?;
    Ok(bytes(py, &out))
}

#[pyfunction]
fn hmac_sha256<'py>(py: Python<'py>, key: &[u8], message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    Ok(bytes(py, &kdf::hmac_sha256(key, message).map_err(err)?))
}

#[pyfunction]
fn hmac_sha256_verify(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    kdf::hmac_sha256_verify(key, message, tag)
}

#[pyfunction]
fn sha256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    bytes(py, &hash::sha256(data))
}

#[pyfunction]
fn sha3_256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    bytes(py, &hash::sha3_256(data))
}

#[pyfunction]
fn blake3<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    bytes(py, &hash::blake3(data))
}

#[pyfunction(name = "hash")]
#[pyo3(signature = (data, algorithm = "sha256"))]
fn hash_data<'py>(py: Python<'py>, data: &[u8], algorithm: &str) -> PyResult<Bound<'py, PyBytes>> {
    let alg = hash::Algorithm::from_name(algorithm).map_err(err)?;
    Ok(bytes(py, &hash::hash(alg, data)))
}

fn cost_arg(value: Option<&Bound<'_, PyAny>>, default: u32, what: &'static str) -> PyResult<u32> {
    match value {
        None => Ok(default),
        Some(v) => u32::try_from(int_arg(v, u64::from(u32::MAX), what)?).map_err(|_| err(Error::InvalidParams(what))),
    }
}

#[pyfunction]
#[pyo3(signature = (password, m_cost = None, t_cost = None, p_cost = None))]
fn password_hash(
    py: Python<'_>,
    password: Password,
    m_cost: Option<&Bound<'_, PyAny>>,
    t_cost: Option<&Bound<'_, PyAny>>,
    p_cost: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let params = password::Params {
        m_cost: cost_arg(m_cost, password::DEFAULT_M_COST, "Argon2 m_cost out of range")?,
        t_cost: cost_arg(t_cost, password::DEFAULT_T_COST, "Argon2 t_cost out of range")?,
        p_cost: cost_arg(p_cost, password::DEFAULT_P_COST, "Argon2 p_cost out of range")?,
    };
    let pw = password.into_bytes();
    py.detach(|| password::hash_password(&pw, params, &mut rng()))
        .map_err(err)
}

#[pyfunction]
#[pyo3(signature = (password, phc, *, max_m_cost = None, max_t_cost = None, max_p_cost = None))]
fn password_verify(
    py: Python<'_>,
    password: Password,
    phc: &str,
    max_m_cost: Option<&Bound<'_, PyAny>>,
    max_t_cost: Option<&Bound<'_, PyAny>>,
    max_p_cost: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let limits = password::Limits {
        max_m_cost: cost_arg(max_m_cost, password::MAX_M_COST, "Argon2 max_m_cost out of range")?,
        max_t_cost: cost_arg(max_t_cost, password::MAX_T_COST, "Argon2 max_t_cost out of range")?,
        max_p_cost: cost_arg(max_p_cost, password::MAX_P_COST, "Argon2 max_p_cost out of range")?,
    };
    let pw = password.into_bytes();
    let phc = phc.to_owned();
    match py.detach(|| password::verify_password_with_limits(&pw, &phc, limits)) {
        Ok(()) => Ok(true),
        Err(Error::PasswordMismatch) => Ok(false),
        Err(e) => Err(err(e)),
    }
}

#[pyfunction]
fn password_generate_salt<'py>(py: Python<'py>) -> Bound<'py, PyBytes> {
    bytes(py, &password::generate_salt(&mut rng()))
}

#[pyfunction]
#[pyo3(signature = (
    password,
    salt,
    *,
    length = None,
    m_cost = None,
    t_cost = None,
    p_cost = None,
    max_m_cost = None,
    max_t_cost = None,
    max_p_cost = None
))]
#[allow(clippy::too_many_arguments)]
fn password_derive_key<'py>(
    py: Python<'py>,
    password: Password,
    salt: &[u8],
    length: Option<&Bound<'py, PyAny>>,
    m_cost: Option<&Bound<'py, PyAny>>,
    t_cost: Option<&Bound<'py, PyAny>>,
    p_cost: Option<&Bound<'py, PyAny>>,
    max_m_cost: Option<&Bound<'py, PyAny>>,
    max_t_cost: Option<&Bound<'py, PyAny>>,
    max_p_cost: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let length = match length {
        None => password::DEFAULT_KEY_LEN,
        Some(v) => usize::try_from(int_arg(
            v,
            password::MAX_KEY_LEN as u64,
            "derived key length out of range",
        )?)
        .map_err(|_| err(Error::InvalidParams("derived key length out of range")))?,
    };
    let params = password::Params {
        m_cost: cost_arg(m_cost, password::DEFAULT_M_COST, "Argon2 m_cost out of range")?,
        t_cost: cost_arg(t_cost, password::DEFAULT_T_COST, "Argon2 t_cost out of range")?,
        p_cost: cost_arg(p_cost, password::DEFAULT_P_COST, "Argon2 p_cost out of range")?,
    };
    let limits = password::Limits {
        max_m_cost: cost_arg(max_m_cost, password::MAX_M_COST, "Argon2 max_m_cost out of range")?,
        max_t_cost: cost_arg(max_t_cost, password::MAX_T_COST, "Argon2 max_t_cost out of range")?,
        max_p_cost: cost_arg(max_p_cost, password::MAX_P_COST, "Argon2 max_p_cost out of range")?,
    };
    let pw = password.into_bytes();
    let salt = salt.to_vec();
    let key = py
        .detach(|| password::derive_key_with_limits(&pw, &salt, params, limits, length))
        .map_err(err)?;
    Ok(bytes(py, key.as_bytes()))
}

/// Post-quantum crypto toolkit: hybrid KEMs, sealed boxes, composite signatures, AEAD, KDF,
/// hashing and Argon2id.
#[pymodule(name = "pqbox")]
fn pqbox_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    // Every suite compiled into this build, including explicitly enabled experimental suites.
    let suites: Vec<&str> = Suite::ALL.iter().map(|s| s.name()).collect();
    m.add("SUITES", pyo3::types::PyTuple::new(m.py(), suites)?)?;
    m.add("DEFAULT_SUITE", Suite::default().name())?;
    m.add("HKDF_MAX_LENGTH", kdf::HKDF_MAX_LEN)?;
    m.add("ARGON2_MAX_M_COST", password::MAX_M_COST)?;
    m.add("ARGON2_MAX_T_COST", password::MAX_T_COST)?;
    m.add("ARGON2_MAX_P_COST", password::MAX_P_COST)?;
    m.add("ARGON2_MIN_SALT_LENGTH", password::MIN_SALT_LEN)?;
    m.add("ARGON2_MIN_KEY_LENGTH", password::MIN_KEY_LEN)?;
    m.add("ARGON2_MAX_KEY_LENGTH", password::MAX_KEY_LEN)?;
    m.add("PqboxError", m.py().get_type::<PqboxError>())?;
    m.add_function(wrap_pyfunction!(kem_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(kem_encapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(kem_decapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(sign_keygen, m)?)?;
    m.add_function(wrap_pyfunction!(sign_message, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(seal, m)?)?;
    m.add_function(wrap_pyfunction!(open, m)?)?;
    m.add_function(wrap_pyfunction!(generate_key, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(hkdf_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sha256_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sha256, m)?)?;
    m.add_function(wrap_pyfunction!(sha3_256, m)?)?;
    m.add_function(wrap_pyfunction!(blake3, m)?)?;
    m.add_function(wrap_pyfunction!(hash_data, m)?)?;
    m.add_function(wrap_pyfunction!(password_hash, m)?)?;
    m.add_function(wrap_pyfunction!(password_verify, m)?)?;
    m.add_function(wrap_pyfunction!(password_generate_salt, m)?)?;
    m.add_function(wrap_pyfunction!(password_derive_key, m)?)?;
    Ok(())
}
