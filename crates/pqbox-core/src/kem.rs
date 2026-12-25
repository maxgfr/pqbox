//! Hybrid key encapsulation, one construction per [`Suite`].
//!
//! | Suite | Components | Combiner |
//! |---|---|---|
//! | `xwing` (compat) | X-Wing: ML-KEM-768 + X25519 (`x-wing` crate) | X-Wing's own (IETF draft) |
//! | `pqbox-max` (default) | ML-KEM-1024 (`libcrux-ml-kem`, portable) + ECDH P-384 (`p384`) | `SHA3-256(ss_mlkem ‖ ss_p384 ‖ ct_p384 ‖ pk_p384 ‖ "pqbox/v1/kem-max")` |
//! | `pqbox-paranoid` | ML-KEM-1024 + Classic McEliece 8192128 (`classic-mceliece-rust`) + ECDH P-384 | `SHA3-256(ss_mlkem ‖ ss_mceliece ‖ ss_p384 ‖ ct_p384 ‖ pk_p384 ‖ SHA3-256(ct_mlkem) ‖ SHA3-256(ct_mceliece) ‖ "pqbox/v1/kem-paranoid")` |
//! | `pqbox-hqc` (experimental) | ML-KEM-1024 + HQC-256 (`hqc-kem` 0.1.0-rc.3) + ECDH P-384 | `SHA3-256(ss_mlkem ‖ ss_hqc ‖ ss_p384 ‖ SHA3-256(raw_pk) ‖ SHA3-256(raw_ct) ‖ "pqbox/v1/kem-hqc")` |
//!
//! The custom pqbox combiners are modeled on X-Wing but are not
//! IETF-standardized. No post-quantum algorithm is implemented here: only the combiners.
//!
//! ML-KEM-1024 comes from Cryspen's formally verified `libcrux-ml-kem`, always through its
//! portable code (the module `mlkem1024::portable`, whatever features the build enables). The
//! ML-KEM-768 inside X-Wing comes from RustCrypto's `ml-kem`, which the `x-wing` crate is built on.
//! Both implement FIPS 203 exactly, so keys, ciphertexts and shared secrets do not depend on the
//! backend.
//!
//! Wire format (version 2), after the six-byte header (`kind`, `suite`):
//!
//! | Suite | Public key | Secret key | Ciphertext |
//! |---|---|---|---|
//! | `xwing` | X-Wing key (1216) | X-Wing seed (32) | X-Wing ciphertext (1120) |
//! | `pqbox-max` | ML-KEM-1024 ek (1568) ‖ P-384 point (97, uncompressed SEC1) | ML-KEM seed d‖z (64) ‖ P-384 scalar (48) | ML-KEM ct (1568) ‖ P-384 ephemeral point (97) |
//! | `pqbox-paranoid` | ML-KEM ek (1568) ‖ McEliece pk (1357824) ‖ P-384 point (97) | ML-KEM seed (64) ‖ McEliece sk (14120) ‖ P-384 scalar (48) ‖ McEliece pk (1357824) ‖ public key fingerprint (32) | ML-KEM ct (1568) ‖ McEliece ct (208) ‖ P-384 point (97) |
//! | `pqbox-hqc` | ML-KEM ek (1568) ‖ HQC ek (7237) ‖ P-384 point (97) | ML-KEM seed (64) ‖ HQC seed (32) ‖ P-384 scalar (48) | ML-KEM ct (1568) ‖ HQC ct (14421) ‖ P-384 point (97) |
//!
//! The HQC seed reconstructs the entire HQC keypair using the pinned draft backend.
//! The paranoid secret key embeds the McEliece public key, which cannot be cheaply recomputed
//! from the McEliece secret key, followed by the fingerprint of the whole public key
//! ([`PublicKey::fingerprint`]: SHA3-256 of its serialized form, every component included).
//! Parsing recomputes the ML-KEM encapsulation key from the seed and the P-384 point from the
//! scalar, rebuilds the public key with the embedded McEliece key and refuses the secret key
//! unless its fingerprint matches. A McEliece public key from another key pair, a corrupted one,
//! or an ML-KEM seed or P-384 scalar that does not belong with them is caught at parse time
//! instead of silently producing a key that cannot open what is sealed to it. (The McEliece
//! secret key and the ML-KEM implicit-rejection seed `z` do not show in the public key, so they
//! cannot be checked this way; a corrupted McEliece secret key makes `open` fail with
//! [`Error::Decrypt`].)

#[cfg(feature = "suite-hqc")]
use hqc_kem::hqc256;
#[cfg(feature = "suite-max")]
use libcrux_ml_kem::mlkem1024::{MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey, portable as mlkem1024};
#[cfg(feature = "suite-max")]
use p384::elliptic_curve::Generate;
#[cfg(feature = "suite-max")]
use p384::elliptic_curve::sec1::ToSec1Point;
use sha3::{Digest, Sha3_256};
#[cfg(feature = "suite-xwing")]
use x_wing::{DecapsulationKeyRejectNonContrib, Decapsulator, KeyExport, TryDecapsulate};
#[cfg(feature = "suite-max")]
use zeroize::Zeroize;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::format::{self, Kind, VERSION_2, fields};
use crate::{Error, Result, Rng, Suite, SuitePolicy};

/// Shared secret length (all suites).
pub const SHARED_SECRET_LEN: usize = 32;
/// ML-KEM-1024 encapsulation key length.
pub const MLKEM1024_EK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext length.
pub const MLKEM1024_CT_LEN: usize = 1568;
/// ML-KEM seed (d ‖ z) length.
pub const MLKEM_SEED_LEN: usize = 64;
/// Uncompressed SEC1 P-384 point length.
pub const P384_POINT_LEN: usize = 97;
/// P-384 scalar length.
pub const P384_SCALAR_LEN: usize = 48;
/// Classic McEliece 8192128 public key length.
pub const MCELIECE_PK_LEN: usize = 1_357_824;
/// Classic McEliece 8192128 secret key length.
pub const MCELIECE_SK_LEN: usize = 14_120;
/// Classic McEliece 8192128 ciphertext length.
pub const MCELIECE_CT_LEN: usize = 208;
#[cfg(feature = "paranoid")]
const _: () = assert!(
    MCELIECE_PK_LEN == classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES
        && MCELIECE_SK_LEN == classic_mceliece_rust::CRYPTO_SECRETKEYBYTES
        && MCELIECE_CT_LEN == classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES
);
/// Public key fingerprint length (SHA3-256), as bound in a `pqbox-paranoid` secret key.
pub const FINGERPRINT_LEN: usize = 32;
/// Combiner label of `pqbox-max`.
pub const LABEL_MAX: &[u8] = b"pqbox/v1/kem-max";
/// Combiner label of `pqbox-paranoid`.
pub const LABEL_PARANOID: &[u8] = b"pqbox/v1/kem-paranoid";
/// HQC-256 public key length (pinned draft).
pub const HQC256_EK_LEN: usize = 7237;
/// HQC-256 ciphertext length (pinned draft).
pub const HQC256_CT_LEN: usize = 14421;
/// HQC deterministic key generation seed length.
pub const HQC_SEED_LEN: usize = 32;
/// Combiner label of the experimental `pqbox-hqc` suite.
pub const LABEL_HQC: &[u8] = b"pqbox/v1/kem-hqc";
#[cfg(feature = "suite-hqc")]
const _: () = assert!(
    HQC256_EK_LEN == hqc256::PUBLIC_KEY_SIZE
        && HQC256_CT_LEN == hqc256::CIPHERTEXT_SIZE
        && SHARED_SECRET_LEN == hqc256::SHARED_SECRET_SIZE
);

/// Raw public key length for a suite.
#[must_use]
pub fn public_key_len(suite: Suite) -> usize {
    match suite {
        #[cfg(feature = "suite-xwing")]
        Suite::XWing => x_wing::ENCAPSULATION_KEY_SIZE,
        #[cfg(feature = "suite-max")]
        Suite::Max => MLKEM1024_EK_LEN + P384_POINT_LEN,
        #[cfg(feature = "paranoid")]
        Suite::Paranoid => MLKEM1024_EK_LEN + MCELIECE_PK_LEN + P384_POINT_LEN,
        #[cfg(feature = "suite-hqc")]
        Suite::Hqc => MLKEM1024_EK_LEN + HQC256_EK_LEN + P384_POINT_LEN,
    }
}

/// Raw secret key length for a suite.
#[must_use]
pub fn secret_key_len(suite: Suite) -> usize {
    match suite {
        #[cfg(feature = "suite-xwing")]
        Suite::XWing => x_wing::DECAPSULATION_KEY_SIZE,
        #[cfg(feature = "suite-max")]
        Suite::Max => MLKEM_SEED_LEN + P384_SCALAR_LEN,
        #[cfg(feature = "paranoid")]
        Suite::Paranoid => MLKEM_SEED_LEN + MCELIECE_SK_LEN + P384_SCALAR_LEN + MCELIECE_PK_LEN + FINGERPRINT_LEN,
        #[cfg(feature = "suite-hqc")]
        Suite::Hqc => MLKEM_SEED_LEN + HQC_SEED_LEN + P384_SCALAR_LEN,
    }
}

/// Raw ciphertext length for a suite.
#[must_use]
pub fn ciphertext_len(suite: Suite) -> usize {
    match suite {
        #[cfg(feature = "suite-xwing")]
        Suite::XWing => x_wing::CIPHERTEXT_SIZE,
        #[cfg(feature = "suite-max")]
        Suite::Max => MLKEM1024_CT_LEN + P384_POINT_LEN,
        #[cfg(feature = "paranoid")]
        Suite::Paranoid => MLKEM1024_CT_LEN + MCELIECE_CT_LEN + P384_POINT_LEN,
        #[cfg(feature = "suite-hqc")]
        Suite::Hqc => MLKEM1024_CT_LEN + HQC256_CT_LEN + P384_POINT_LEN,
    }
}

/// A 32-byte shared secret. Zeroized on drop; compared in constant time.
#[derive(Clone)]
pub struct SharedSecret(Zeroizing<[u8; SHARED_SECRET_LEN]>);

impl ZeroizeOnDrop for SharedSecret {}

impl SharedSecret {
    /// Copies a 32-byte secret into a new zeroizing buffer (the caller keeps the source wrapped
    /// in `Zeroizing` too, so neither copy outlives its use).
    #[cfg(feature = "suite-xwing")]
    fn copy_from(bytes: &[u8]) -> Result<Self> {
        let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        if bytes.len() != SHARED_SECRET_LEN {
            return Err(Error::InvalidLength("shared secret"));
        }
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// The secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        crate::ct_eq(&*self.0, &*other.0)
    }
}
impl Eq for SharedSecret {}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

#[cfg(feature = "suite-max")]
type MlEk = MlKem1024PublicKey;

/// An ML-KEM-1024 decapsulation key (the expanded FIPS 203 `dk`, as libcrux keeps it), zeroized
/// on drop. libcrux's own key types do it too since 0.0.13; this does not depend on it.
#[cfg(feature = "suite-max")]
struct MlDk(MlKem1024PrivateKey);

#[cfg(feature = "suite-max")]
impl Zeroize for MlDk {
    fn zeroize(&mut self) {
        // `IndexMut<RangeFrom<usize>>` is libcrux's mutable view of the key bytes; `0..` cannot
        // panic.
        core::ops::IndexMut::index_mut(&mut self.0, 0..).zeroize();
    }
}

#[cfg(feature = "suite-max")]
impl Drop for MlDk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "suite-max")]
impl ZeroizeOnDrop for MlDk {}

#[derive(Clone)]
enum PkInner {
    #[cfg(feature = "suite-xwing")]
    XWing(Box<x_wing::EncapsulationKey>),
    #[cfg(feature = "suite-max")]
    Max { ml: Box<MlEk>, ec: p384::PublicKey },
    #[cfg(feature = "suite-hqc")]
    Hqc {
        ml: Box<MlEk>,
        hqc: Box<hqc256::EncapsulationKey>,
        ec: p384::PublicKey,
    },
    #[cfg(feature = "paranoid")]
    Paranoid {
        ml: Box<MlEk>,
        mce: Box<[u8; MCELIECE_PK_LEN]>,
        ec: p384::PublicKey,
    },
}

/// A KEM public (encapsulation) key.
#[derive(Clone)]
pub struct PublicKey {
    suite: Suite,
    inner: PkInner,
    raw: Vec<u8>,
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.suite == other.suite && self.raw == other.raw
    }
}
impl Eq for PublicKey {}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "kem::PublicKey({}, {} bytes)", self.suite, self.raw.len())
    }
}

/// SHA3-256 of a serialized public key (header included), from its raw body.
fn fingerprint(suite: Suite, raw: &[u8]) -> [u8; FINGERPRINT_LEN] {
    let header = format::Header::current(Kind::KemPublicKey, suite.id()).to_bytes();
    Sha3_256::new().chain_update(header).chain_update(raw).finalize().into()
}

/// Parses an ML-KEM-1024 encapsulation key, with the FIPS 203 modulus check (section 7.2).
#[cfg(feature = "suite-max")]
fn mlkem_ek(raw: &[u8]) -> Result<Box<MlEk>> {
    let key = MlEk::try_from(raw).map_err(|_| Error::InvalidLength("ML-KEM-1024 public key"))?;
    if !mlkem1024::validate_public_key(&key) {
        return Err(Error::InvalidKey);
    }
    Ok(Box::new(key))
}

/// ML-KEM-1024 encapsulation. Draws the 32-byte message `m` from `rng` in one call, as RustCrypto's
/// `ml-kem` did, so a seeded RNG gives the same ciphertext as before.
#[cfg(feature = "suite-max")]
fn mlkem_encapsulate<R: Rng + ?Sized>(ek: &MlEk, rng: &mut R) -> (MlKem1024Ciphertext, Zeroizing<[u8; 32]>) {
    let m = Zeroizing::new(crate::random::<32, R>(rng));
    let (ct, ss) = mlkem1024::encapsulate(ek, *m);
    (ct, Zeroizing::new(ss))
}

/// Parses an uncompressed SEC1 P-384 point: on the curve, not the identity.
#[cfg(feature = "suite-max")]
pub(crate) fn p384_point(raw: &[u8]) -> Result<p384::PublicKey> {
    if raw.len() != P384_POINT_LEN || raw.first() != Some(&0x04) {
        return Err(Error::InvalidKey);
    }
    p384::PublicKey::from_sec1_bytes(raw).map_err(|_| Error::InvalidKey)
}

#[cfg(feature = "suite-max")]
fn p384_encode(pk: &p384::PublicKey) -> Vec<u8> {
    pk.to_sec1_point(false).as_bytes().to_vec()
}

#[cfg(feature = "paranoid")]
fn boxed_array<const N: usize>(raw: &[u8], what: &'static str) -> Result<Box<[u8; N]>> {
    raw.to_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength(what))
}

impl PublicKey {
    /// Parses a raw public key of `suite` (no header).
    ///
    /// # Errors
    /// [`Error::InvalidLength`] or [`Error::InvalidKey`] (including low-order X25519 points and
    /// P-384 points off the curve).
    pub fn from_raw(suite: Suite, raw: &[u8]) -> Result<Self> {
        let inner = match suite {
            #[cfg(feature = "suite-xwing")]
            Suite::XWing => {
                let [_, x] = fields(raw, [x_wing::ENCAPSULATION_KEY_SIZE - 32, 32], "KEM public key")?;
                let x: [u8; 32] = x.try_into().map_err(|_| Error::InvalidLength("KEM public key"))?;
                crate::hazmat::x25519_check_public(&x)?;
                PkInner::XWing(Box::new(
                    x_wing::EncapsulationKey::try_from(raw).map_err(|_| Error::InvalidKey)?,
                ))
            }
            #[cfg(feature = "suite-max")]
            Suite::Max => {
                let [ml, ec] = fields(raw, [MLKEM1024_EK_LEN, P384_POINT_LEN], "KEM public key")?;
                PkInner::Max {
                    ml: mlkem_ek(ml)?,
                    ec: p384_point(ec)?,
                }
            }
            #[cfg(feature = "suite-hqc")]
            Suite::Hqc => {
                let [ml, hqc, ec] = fields(raw, [MLKEM1024_EK_LEN, HQC256_EK_LEN, P384_POINT_LEN], "KEM public key")?;
                // HQC-256 serializes a 57637-bit polynomial: the upper three padding bits
                // must be zero to give each public key exactly one encoding.
                if hqc.last().is_some_and(|b| b & 0xe0 != 0) {
                    return Err(Error::InvalidKey);
                }
                PkInner::Hqc {
                    ml: mlkem_ek(ml)?,
                    hqc: Box::new(hqc256::EncapsulationKey::try_from(hqc).map_err(|_| Error::InvalidKey)?),
                    ec: p384_point(ec)?,
                }
            }
            #[cfg(feature = "paranoid")]
            Suite::Paranoid => {
                let [ml, mce, ec] = fields(
                    raw,
                    [MLKEM1024_EK_LEN, MCELIECE_PK_LEN, P384_POINT_LEN],
                    "KEM public key",
                )?;
                PkInner::Paranoid {
                    ml: mlkem_ek(ml)?,
                    mce: boxed_array(mce, "KEM public key")?,
                    ec: p384_point(ec)?,
                }
            }
        };
        Ok(Self {
            suite,
            inner,
            raw: raw.to_vec(),
        })
    }

    /// The suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The raw key (no header).
    #[must_use]
    pub fn as_raw(&self) -> &[u8] {
        &self.raw
    }

    /// SHA3-256 of the serialized key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint(self.suite, &self.raw)
    }

    /// Serializes with the `PQB` header.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        format::encode(Kind::KemPublicKey, self.suite.id(), &[&self.raw])
    }

    /// Parses a serialized public key, accepting only the suites of [`SuitePolicy::DEFAULT`]
    /// (`pqbox-max`). Use [`Self::from_bytes_with_policy`] to accept other suites.
    ///
    /// # Errors
    /// Header errors, [`Error::UnknownSuite`], [`Error::SuiteNotAllowed`], [`Error::InvalidLength`] or [`Error::InvalidKey`].
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        Self::from_bytes_with_policy(data, SuitePolicy::DEFAULT)
    }

    /// Parses a serialized public key whose suite `policy` allows.
    ///
    /// # Errors
    /// Header errors, [`Error::UnknownSuite`], [`Error::SuiteNotAllowed`], [`Error::InvalidLength`] or [`Error::InvalidKey`].
    pub fn from_bytes_with_policy(data: &[u8], policy: SuitePolicy) -> Result<Self> {
        match format::expect(data, Kind::KemPublicKey)? {
            (h, body) if h.version == VERSION_2 => Self::from_raw(policy.suite_from_id(h.suite)?, body),
            (h, _) => Err(Error::UnsupportedVersion(h.version)),
        }
    }

    /// Encapsulates a fresh shared secret to this key.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if a classical share is degenerate (not reachable with a key that
    /// passed parsing).
    pub fn encapsulate<R: Rng + ?Sized>(&self, rng: &mut R) -> Result<(Ciphertext, SharedSecret)> {
        match &self.inner {
            #[cfg(feature = "suite-xwing")]
            PkInner::XWing(ek) => {
                let (ct, ss) = x_wing::Encapsulate::encapsulate_with_rng(&**ek, rng);
                let ss = Zeroizing::new(ss);
                Ok((
                    Ciphertext {
                        suite: self.suite,
                        raw: ct.to_vec(),
                    },
                    SharedSecret::copy_from(&ss)?,
                ))
            }
            #[cfg(feature = "suite-max")]
            PkInner::Max { ml, ec } => {
                let (ct_m, ss_m) = mlkem_encapsulate(ml, rng);
                let (ct_x, ss_x) = p384_encapsulate(ec, rng);
                let pk_x = p384_encode(ec);
                let ss = combine_max(&*ss_m, &ss_x, &ct_x, &pk_x);
                Ok((
                    Ciphertext {
                        suite: self.suite,
                        raw: [ct_m.as_ref(), &ct_x].concat(),
                    },
                    ss,
                ))
            }
            #[cfg(feature = "suite-hqc")]
            PkInner::Hqc { ml, hqc, ec } => {
                let (ct_m, ss_m) = mlkem_encapsulate(ml, rng);
                // The backend accepts a Sized RNG; a reborrow adapts our ?Sized caller.
                let mut rng_ref = &mut *rng;
                let (ct_h, ss_h) = hqc.encapsulate(&mut rng_ref);
                let (ct_x, ss_x) = p384_encapsulate(ec, rng);
                let raw = [ct_m.as_ref(), ct_h.as_ref(), &ct_x].concat();
                let ss = combine_hqc(&*ss_m, ss_h.as_ref(), &ss_x, &self.raw, &raw);
                Ok((Ciphertext { suite: self.suite, raw }, ss))
            }
            #[cfg(feature = "paranoid")]
            PkInner::Paranoid { ml, mce, ec } => {
                let (ct_m, ss_m) = mlkem_encapsulate(ml, rng);
                let mce_pk = classic_mceliece_rust::PublicKey::from(mce.clone());
                let (ct_c, ss_c) = classic_mceliece_rust::encapsulate_boxed(&mce_pk, &mut Rng06(rng));
                let (ct_x, ss_x) = p384_encapsulate(ec, rng);
                let pk_x = p384_encode(ec);
                let ss = combine_paranoid(
                    &*ss_m,
                    ss_c.as_array(),
                    &ss_x,
                    &ct_x,
                    &pk_x,
                    ct_m.as_ref(),
                    ct_c.as_array(),
                );
                Ok((
                    Ciphertext {
                        suite: self.suite,
                        raw: [ct_m.as_ref(), ct_c.as_array(), &ct_x].concat(),
                    },
                    ss,
                ))
            }
        }
    }
}

#[cfg(feature = "suite-max")]
fn p384_encapsulate<R: Rng + ?Sized>(pk: &p384::PublicKey, rng: &mut R) -> (Vec<u8>, Zeroizing<[u8; 48]>) {
    let esk = <p384::ecdh::EphemeralSecret as Generate>::generate_from_rng(rng);
    let ct = p384_encode(&esk.public_key());
    let ss = esk.diffie_hellman(pk);
    let mut out = Zeroizing::new([0u8; 48]);
    out.copy_from_slice(ss.raw_secret_bytes());
    (ct, out)
}

#[cfg(feature = "suite-max")]
fn combine_max(ss_m: &[u8], ss_x: &[u8; 48], ct_x: &[u8], pk_x: &[u8]) -> SharedSecret {
    let ss: [u8; 32] = Sha3_256::new()
        .chain_update(ss_m)
        .chain_update(ss_x)
        .chain_update(ct_x)
        .chain_update(pk_x)
        .chain_update(LABEL_MAX)
        .finalize()
        .into();
    SharedSecret(Zeroizing::new(ss))
}

#[cfg(feature = "paranoid")]
fn combine_paranoid(
    ss_m: &[u8],
    ss_c: &[u8],
    ss_x: &[u8; 48],
    ct_x: &[u8],
    pk_x: &[u8],
    ct_m: &[u8],
    ct_c: &[u8],
) -> SharedSecret {
    let ss: [u8; 32] = Sha3_256::new()
        .chain_update(ss_m)
        .chain_update(ss_c)
        .chain_update(ss_x)
        .chain_update(ct_x)
        .chain_update(pk_x)
        .chain_update(Sha3_256::digest(ct_m))
        .chain_update(Sha3_256::digest(ct_c))
        .chain_update(LABEL_PARANOID)
        .finalize()
        .into();
    SharedSecret(Zeroizing::new(ss))
}

// Bind all three component keys and ciphertexts, including the two PQ components, to the
// shared secret under a distinct label. All shared-secret and hash fields are fixed length.
// This experimental combiner is not a standardized or independently reviewed construction.
#[cfg(feature = "suite-hqc")]
fn combine_hqc(ss_m: &[u8], ss_h: &[u8], ss_x: &[u8; 48], pk: &[u8], ct: &[u8]) -> SharedSecret {
    let ss: [u8; 32] = Sha3_256::new()
        .chain_update(ss_m)
        .chain_update(ss_h)
        .chain_update(ss_x)
        .chain_update(Sha3_256::digest(pk))
        .chain_update(Sha3_256::digest(ct))
        .chain_update(LABEL_HQC)
        .finalize()
        .into();
    SharedSecret(Zeroizing::new(ss))
}

/// A KEM ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext {
    suite: Suite,
    raw: Vec<u8>,
}

impl core::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "kem::Ciphertext({}, {} bytes)", self.suite, self.raw.len())
    }
}

impl Ciphertext {
    /// Wraps a raw ciphertext of `suite`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`].
    pub fn from_raw(suite: Suite, raw: &[u8]) -> Result<Self> {
        if raw.len() != ciphertext_len(suite) {
            return Err(Error::InvalidLength("KEM ciphertext"));
        }
        Ok(Self {
            suite,
            raw: raw.to_vec(),
        })
    }

    /// The suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The raw ciphertext.
    #[must_use]
    pub fn as_raw(&self) -> &[u8] {
        &self.raw
    }

    /// Serializes with the `PQB` header.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        format::encode(Kind::KemCiphertext, self.suite.id(), &[&self.raw])
    }

    /// Parses a serialized ciphertext, accepting only the suites of [`SuitePolicy::DEFAULT`]
    /// (`pqbox-max`). Use [`Self::from_bytes_with_policy`] to accept other suites.
    ///
    /// # Errors
    /// Header errors, [`Error::UnknownSuite`], [`Error::SuiteNotAllowed`] or [`Error::InvalidLength`].
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        Self::from_bytes_with_policy(data, SuitePolicy::DEFAULT)
    }

    /// Parses a serialized ciphertext whose suite `policy` allows.
    ///
    /// # Errors
    /// Header errors, [`Error::UnknownSuite`], [`Error::SuiteNotAllowed`] or [`Error::InvalidLength`].
    pub fn from_bytes_with_policy(data: &[u8], policy: SuitePolicy) -> Result<Self> {
        match format::expect(data, Kind::KemCiphertext)? {
            (h, body) if h.version == VERSION_2 => Self::from_raw(policy.suite_from_id(h.suite)?, body),
            (h, _) => Err(Error::UnsupportedVersion(h.version)),
        }
    }
}

enum SkInner {
    #[cfg(feature = "suite-xwing")]
    XWing(Box<DecapsulationKeyRejectNonContrib>),
    #[cfg(feature = "suite-max")]
    Max { ml: Box<MlDk>, ec: p384::SecretKey },
    #[cfg(feature = "suite-hqc")]
    Hqc {
        ml: Box<MlDk>,
        hqc: Box<hqc256::DecapsulationKey>,
        ec: p384::SecretKey,
    },
    #[cfg(feature = "paranoid")]
    Paranoid {
        ml: Box<MlDk>,
        mce: classic_mceliece_rust::SecretKey<'static>,
        ec: p384::SecretKey,
    },
}

/// A KEM secret (decapsulation) key.
///
/// Every component key zeroizes itself on drop, and so does the serialized form kept here.
pub struct SecretKey {
    inner: SkInner,
    secret: Zeroizing<Vec<u8>>,
    public: PublicKey,
}

impl ZeroizeOnDrop for SecretKey {}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "kem::SecretKey({}, <redacted>)", self.public.suite)
    }
}

/// Adapts this crate's `rand_core` 0.10 RNG to the `rand_core` 0.6 traits that
/// `classic-mceliece-rust` expects. No randomness is transformed.
#[cfg(feature = "paranoid")]
struct Rng06<'a, R: ?Sized>(&'a mut R);

#[cfg(feature = "paranoid")]
impl<R: Rng + ?Sized> rand_core_06::RngCore for Rng06<'_, R> {
    fn next_u32(&mut self) -> u32 {
        rand_core::Rng::next_u32(self.0)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core::Rng::next_u64(self.0)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand_core::Rng::fill_bytes(self.0, dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core_06::Error> {
        rand_core::Rng::fill_bytes(self.0, dest);
        Ok(())
    }
}
#[cfg(feature = "paranoid")]
impl<R: Rng + ?Sized> rand_core_06::CryptoRng for Rng06<'_, R> {}

/// Classic McEliece key generation, which works on almost 2 MiB of stack. It is never inlined:
/// inside [`SecretKey::generate`] its stack frame would be reserved for every other suite too.
#[cfg(feature = "paranoid")]
#[inline(never)]
fn mceliece_keypair<R: Rng + ?Sized>(
    rng: &mut R,
) -> (
    classic_mceliece_rust::PublicKey<'static>,
    classic_mceliece_rust::SecretKey<'static>,
) {
    classic_mceliece_rust::keypair_boxed(&mut Rng06(rng))
}

/// Expands an ML-KEM-1024 seed `d ‖ z` (FIPS 203 `ML-KEM.KeyGen_internal`) into the
/// decapsulation key and the bytes of the encapsulation key.
#[cfg(feature = "suite-max")]
fn mlkem_keypair(seed: &[u8]) -> Result<(Box<MlDk>, Vec<u8>)> {
    let seed: Zeroizing<[u8; MLKEM_SEED_LEN]> =
        Zeroizing::new(seed.try_into().map_err(|_| Error::InvalidLength("KEM secret key"))?);
    let (dk, ek) = mlkem1024::generate_key_pair(*seed).into_parts();
    Ok((Box::new(MlDk(dk)), ek.as_ref().to_vec()))
}

#[cfg(feature = "suite-max")]
fn p384_secret(raw: &[u8]) -> Result<p384::SecretKey> {
    p384::SecretKey::from_slice(raw).map_err(|_| Error::InvalidKey)
}

impl SecretKey {
    /// Generates a fresh key of `suite`.
    ///
    /// `pqbox-paranoid` key generation runs Classic McEliece key generation, which takes
    /// hundreds of milliseconds, allocates a 1.3 MB public key and works on almost 2 MiB of stack:
    /// call it on a thread of 8 MiB ([`std::thread::Builder::stack_size`]), since a smaller stack
    /// aborts the process. The other suites run on small stacks.
    ///
    /// # Errors
    /// Never in practice; kept fallible so that every suite shares one signature.
    pub fn generate<R: Rng + ?Sized>(suite: Suite, rng: &mut R) -> Result<Self> {
        match suite {
            #[cfg(feature = "suite-xwing")]
            Suite::XWing => {
                let seed = Zeroizing::new(crate::random::<32, R>(rng));
                Self::from_raw(suite, &seed[..])
            }
            #[cfg(feature = "suite-max")]
            Suite::Max => {
                let seed = Zeroizing::new(crate::random::<MLKEM_SEED_LEN, R>(rng));
                let ec = <p384::SecretKey as Generate>::generate_from_rng(rng);
                let ec_bytes = Zeroizing::new(ec.to_bytes());
                let raw = Zeroizing::new([&seed[..], &ec_bytes[..]].concat());
                Self::from_raw(suite, &raw)
            }
            #[cfg(feature = "suite-hqc")]
            Suite::Hqc => {
                let seed = Zeroizing::new(crate::random::<MLKEM_SEED_LEN, R>(rng));
                let hqc_seed = Zeroizing::new(crate::random::<HQC_SEED_LEN, R>(rng));
                let ec = <p384::SecretKey as Generate>::generate_from_rng(rng);
                let ec_bytes = Zeroizing::new(ec.to_bytes());
                let raw = Zeroizing::new([&seed[..], &hqc_seed[..], &ec_bytes[..]].concat());
                Self::from_raw(suite, &raw)
            }
            #[cfg(feature = "paranoid")]
            Suite::Paranoid => {
                let seed = Zeroizing::new(crate::random::<MLKEM_SEED_LEN, R>(rng));
                let ec = <p384::SecretKey as Generate>::generate_from_rng(rng);
                let (mce_public, mce_secret) = mceliece_keypair(rng);
                let ec_bytes = Zeroizing::new(ec.to_bytes());
                let public = [
                    mlkem_keypair(&seed[..])?.1,
                    mce_public.as_array().to_vec(),
                    p384_encode(&ec.public_key()),
                ]
                .concat();
                let raw = Zeroizing::new(
                    [
                        &seed[..],
                        mce_secret.as_array(),
                        &ec_bytes[..],
                        mce_public.as_array(),
                        &fingerprint(suite, &public),
                    ]
                    .concat(),
                );
                Self::from_raw(suite, &raw)
            }
        }
    }

    /// Parses a raw secret key of `suite` (no header).
    ///
    /// # Errors
    /// [`Error::InvalidLength`] or [`Error::InvalidKey`] (for `pqbox-paranoid`, also when the
    /// public key fingerprint bound in the secret key does not match its components).
    pub fn from_raw(suite: Suite, raw: &[u8]) -> Result<Self> {
        let (inner, public_raw, bound_fingerprint): (SkInner, Vec<u8>, Option<&[u8]>) = match suite {
            #[cfg(feature = "suite-xwing")]
            Suite::XWing => {
                let seed: Zeroizing<[u8; 32]> =
                    Zeroizing::new(raw.try_into().map_err(|_| Error::InvalidLength("KEM secret key"))?);
                let dk = DecapsulationKeyRejectNonContrib::from(*seed);
                let pk = KeyExport::to_bytes(dk.encapsulation_key()).to_vec();
                (SkInner::XWing(Box::new(dk)), pk, None)
            }
            #[cfg(feature = "suite-max")]
            Suite::Max => {
                let [seed, ec] = fields(raw, [MLKEM_SEED_LEN, P384_SCALAR_LEN], "KEM secret key")?;
                let (ml, ml_pk) = mlkem_keypair(seed)?;
                let ec = p384_secret(ec)?;
                let pk = [ml_pk, p384_encode(&ec.public_key())].concat();
                (SkInner::Max { ml, ec }, pk, None)
            }
            #[cfg(feature = "suite-hqc")]
            Suite::Hqc => {
                let [seed, hqc_seed, ec] =
                    fields(raw, [MLKEM_SEED_LEN, HQC_SEED_LEN, P384_SCALAR_LEN], "KEM secret key")?;
                let (ml, ml_pk) = mlkem_keypair(seed)?;
                let ec = p384_secret(ec)?;
                let hqc_seed: Zeroizing<[u8; HQC_SEED_LEN]> =
                    Zeroizing::new(hqc_seed.try_into().map_err(|_| Error::InvalidLength("HQC seed"))?);
                let (hqc_pk, hqc) = hqc256::generate_key_deterministic(&hqc_seed);
                let pk = [ml_pk.as_slice(), hqc_pk.as_ref(), &p384_encode(&ec.public_key())].concat();
                (
                    SkInner::Hqc {
                        ml,
                        hqc: Box::new(hqc),
                        ec,
                    },
                    pk,
                    None,
                )
            }
            #[cfg(feature = "paranoid")]
            Suite::Paranoid => {
                let [seed, mce_secret, ec, mce_public, bound] = fields(
                    raw,
                    [
                        MLKEM_SEED_LEN,
                        MCELIECE_SK_LEN,
                        P384_SCALAR_LEN,
                        MCELIECE_PK_LEN,
                        FINGERPRINT_LEN,
                    ],
                    "KEM secret key",
                )?;
                let (ml, ml_pk) = mlkem_keypair(seed)?;
                let ec = p384_secret(ec)?;
                let mce = classic_mceliece_rust::SecretKey::from(boxed_array::<MCELIECE_SK_LEN>(
                    mce_secret,
                    "KEM secret key",
                )?);
                let pk = [ml_pk, mce_public.to_vec(), p384_encode(&ec.public_key())].concat();
                (SkInner::Paranoid { ml, mce, ec }, pk, Some(bound))
            }
        };
        let public = PublicKey::from_raw(suite, &public_raw)?;
        if let Some(bound) = bound_fingerprint
            && !crate::ct_eq(&public.fingerprint(), bound)
        {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            inner,
            secret: Zeroizing::new(raw.to_vec()),
            public,
        })
    }

    /// The suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.public.suite
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The raw secret key (no header).
    #[must_use]
    pub fn as_raw(&self) -> &[u8] {
        &self.secret
    }

    /// Serializes with the `PQB` header. The buffer is zeroized on drop.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(format::encode(Kind::KemSecretKey, self.suite().id(), &[&self.secret]))
    }

    /// Parses a serialized secret key, accepting only the suites of [`SuitePolicy::DEFAULT`]
    /// (`pqbox-max`). Use [`Self::from_bytes_with_policy`] to accept other suites.
    ///
    /// # Errors
    /// Header errors, [`Error::UnknownSuite`], [`Error::SuiteNotAllowed`], [`Error::InvalidLength`] or [`Error::InvalidKey`].
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        Self::from_bytes_with_policy(data, SuitePolicy::DEFAULT)
    }

    /// Parses a serialized secret key whose suite `policy` allows.
    ///
    /// # Errors
    /// Header errors, [`Error::UnknownSuite`], [`Error::SuiteNotAllowed`], [`Error::InvalidLength`] or [`Error::InvalidKey`].
    pub fn from_bytes_with_policy(data: &[u8], policy: SuitePolicy) -> Result<Self> {
        match format::expect(data, Kind::KemSecretKey)? {
            (h, body) if h.version == VERSION_2 => Self::from_raw(policy.suite_from_id(h.suite)?, body),
            (h, _) => Err(Error::UnsupportedVersion(h.version)),
        }
    }

    /// Recovers the shared secret from a ciphertext.
    ///
    /// A ciphertext made for another key of the same suite yields an unrelated secret rather
    /// than an error (ML-KEM's implicit rejection); authenticate what you derive from it.
    ///
    /// # Errors
    /// [`Error::SuiteMismatch`] for a ciphertext of another suite, [`Error::Decrypt`] for a
    /// degenerate classical share (non-contributory X25519, invalid P-384 point).
    pub fn decapsulate(&self, ct: &Ciphertext) -> Result<SharedSecret> {
        if ct.suite != self.suite() {
            return Err(Error::SuiteMismatch {
                expected: self.suite().name(),
                found: ct.suite.name(),
            });
        }
        match &self.inner {
            #[cfg(feature = "suite-xwing")]
            SkInner::XWing(dk) => {
                let c = x_wing::Ciphertext::try_from(ct.raw.as_slice())
                    .map_err(|_| Error::InvalidLength("KEM ciphertext"))?;
                let ss = Zeroizing::new(dk.try_decapsulate(&c).map_err(|_| Error::Decrypt)?);
                SharedSecret::copy_from(&ss)
            }
            #[cfg(feature = "suite-max")]
            SkInner::Max { ml, ec } => {
                let [ct_m, ct_x] = fields(&ct.raw, [MLKEM1024_CT_LEN, P384_POINT_LEN], "KEM ciphertext")?;
                let ss_m = mlkem_decapsulate(ml, ct_m)?;
                let ss_x = p384_decapsulate(ec, ct_x)?;
                let pk_x = p384_encode(&ec.public_key());
                Ok(combine_max(&*ss_m, &ss_x, ct_x, &pk_x))
            }
            #[cfg(feature = "suite-hqc")]
            SkInner::Hqc { ml, hqc, ec } => {
                let [ct_m, ct_h, ct_x] = fields(
                    &ct.raw,
                    [MLKEM1024_CT_LEN, HQC256_CT_LEN, P384_POINT_LEN],
                    "KEM ciphertext",
                )?;
                let ss_m = mlkem_decapsulate(ml, ct_m)?;
                let ss_x = p384_decapsulate(ec, ct_x)?;
                let ct_h = hqc256::Ciphertext::try_from(ct_h).map_err(|_| Error::InvalidLength("HQC ciphertext"))?;
                let ss_h = hqc.decapsulate(&ct_h);
                Ok(combine_hqc(&*ss_m, ss_h.as_ref(), &ss_x, self.public.as_raw(), &ct.raw))
            }
            #[cfg(feature = "paranoid")]
            SkInner::Paranoid { ml, mce, ec } => {
                let [ct_m, ct_c, ct_x] = fields(
                    &ct.raw,
                    [MLKEM1024_CT_LEN, MCELIECE_CT_LEN, P384_POINT_LEN],
                    "KEM ciphertext",
                )?;
                let ss_m = mlkem_decapsulate(ml, ct_m)?;
                let ct_c_arr: [u8; MCELIECE_CT_LEN] =
                    ct_c.try_into().map_err(|_| Error::InvalidLength("KEM ciphertext"))?;
                let ss_c = classic_mceliece_rust::decapsulate_boxed(&ct_c_arr.into(), mce);
                let ss_x = p384_decapsulate(ec, ct_x)?;
                let pk_x = p384_encode(&ec.public_key());
                Ok(combine_paranoid(
                    &*ss_m,
                    ss_c.as_array(),
                    &ss_x,
                    ct_x,
                    &pk_x,
                    ct_m,
                    ct_c,
                ))
            }
        }
    }
}

#[cfg(feature = "suite-max")]
fn mlkem_decapsulate(dk: &MlDk, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let ct = MlKem1024Ciphertext::try_from(ct).map_err(|_| Error::InvalidLength("KEM ciphertext"))?;
    Ok(Zeroizing::new(mlkem1024::decapsulate(&dk.0, &ct)))
}

#[cfg(feature = "suite-max")]
fn p384_decapsulate(sk: &p384::SecretKey, ct: &[u8]) -> Result<Zeroizing<[u8; 48]>> {
    let point = p384_point(ct).map_err(|_| Error::Decrypt)?;
    let ss = sk.diffie_hellman(&point);
    let mut out = Zeroizing::new([0u8; 48]);
    out.copy_from_slice(ss.raw_secret_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::rng;

    fn suites() -> impl Iterator<Item = Suite> {
        Suite::ALL.into_iter()
    }

    #[test]
    fn round_trip_every_suite() {
        let mut rng = rng();
        for suite in suites() {
            let sk = SecretKey::generate(suite, &mut rng).unwrap();
            assert_eq!(sk.as_raw().len(), secret_key_len(suite));
            assert_eq!(sk.public_key().as_raw().len(), public_key_len(suite));
            let (ct, ss) = sk.public_key().encapsulate(&mut rng).unwrap();
            assert_eq!(ct.as_raw().len(), ciphertext_len(suite));
            assert_eq!(sk.decapsulate(&ct).unwrap(), ss);
            let all = SuitePolicy::ALL;
            let sk2 = SecretKey::from_bytes_with_policy(&sk.to_bytes(), all).unwrap();
            assert_eq!(sk2.public_key(), sk.public_key());
            let pk = PublicKey::from_bytes_with_policy(&sk.public_key().to_bytes(), all).unwrap();
            assert_eq!(&pk, sk.public_key());
            assert_eq!(Ciphertext::from_bytes_with_policy(&ct.to_bytes(), all).unwrap(), ct);
            // The default policy accepts pqbox-max only.
            let default = PublicKey::from_bytes(&sk.public_key().to_bytes());
            if suite.id() == 0x02 {
                assert_eq!(default.unwrap(), pk);
            } else {
                assert_eq!(default.unwrap_err(), Error::SuiteNotAllowed(suite.name()));
                assert_eq!(
                    SecretKey::from_bytes(&sk.to_bytes()).unwrap_err(),
                    Error::SuiteNotAllowed(suite.name())
                );
                assert_eq!(
                    Ciphertext::from_bytes(&ct.to_bytes()).unwrap_err(),
                    Error::SuiteNotAllowed(suite.name())
                );
            }
        }
    }

    #[test]
    fn wrong_key_gives_unrelated_secret() {
        let mut rng = rng();
        for suite in suites() {
            let a = SecretKey::generate(suite, &mut rng).unwrap();
            let b = SecretKey::generate(suite, &mut rng).unwrap();
            let (ct, ss) = a.public_key().encapsulate(&mut rng).unwrap();
            assert_ne!(b.decapsulate(&ct).unwrap(), ss);
        }
    }

    /// ML-KEM decapsulation must compare the whole re-encrypted ciphertext before it returns the
    /// real shared secret. An implementation that skips the last bytes (wolfSSL's SIMD code, ePrint
    /// 2026/1682) returns the real secret for a ciphertext whose unchecked tail was changed, which
    /// leaks the secret key. A change anywhere in the ML-KEM ciphertext must give an unrelated
    /// secret (implicit rejection).
    #[test]
    fn mlkem_ciphertext_tail_is_checked() {
        let mut rng = rng();
        for suite in suites() {
            // The ML-KEM ciphertext comes first in every suite: ML-KEM-768 in X-Wing, ML-KEM-1024
            // in the others.
            let mlkem_ct_len = if suite.id() == 0x01 { 1088 } else { MLKEM1024_CT_LEN };
            let sk = SecretKey::generate(suite, &mut rng).unwrap();
            let (ct, ss) = sk.public_key().encapsulate(&mut rng).unwrap();
            for i in [mlkem_ct_len - 32, mlkem_ct_len - 2, mlkem_ct_len - 1] {
                for bit in [0x01u8, 0x80] {
                    let mut raw = ct.as_raw().to_vec();
                    raw[i] ^= bit;
                    let tampered = Ciphertext::from_raw(suite, &raw).unwrap();
                    assert_ne!(sk.decapsulate(&tampered).unwrap(), ss, "{suite}: flip {bit:#x} at {i}");
                }
            }
        }
    }

    #[cfg(all(feature = "suite-max", feature = "suite-xwing"))]
    #[test]
    fn cross_suite_is_rejected() {
        let mut rng = rng();
        let x = SecretKey::generate(Suite::XWing, &mut rng).unwrap();
        let m = SecretKey::generate(Suite::Max, &mut rng).unwrap();
        let (ct, _) = x.public_key().encapsulate(&mut rng).unwrap();
        assert!(matches!(m.decapsulate(&ct), Err(Error::SuiteMismatch { .. })));
        // A serialized key relabeled with another suite fails to parse (lengths differ).
        let mut relabeled = m.public_key().to_bytes();
        relabeled[5] = Suite::XWing.id();
        assert_eq!(
            PublicKey::from_bytes_with_policy(&relabeled, SuitePolicy::ALL),
            Err(Error::InvalidLength("KEM public key"))
        );
    }

    /// Regression: the McEliece public key embedded in a `pqbox-paranoid` secret key was not
    /// checked, so a key carrying another key pair's McEliece public key parsed fine and then
    /// could not open anything sealed to its own public key.
    #[cfg(feature = "paranoid")]
    #[test]
    fn paranoid_secret_key_binds_its_public_key() {
        let mut rng = rng();
        let a = SecretKey::generate(Suite::Paranoid, &mut rng).unwrap();
        let b = SecretKey::generate(Suite::Paranoid, &mut rng).unwrap();
        let start = MLKEM_SEED_LEN + MCELIECE_SK_LEN + P384_SCALAR_LEN;
        let mce = start..start + MCELIECE_PK_LEN;
        assert_eq!(a.as_raw().len(), mce.end + FINGERPRINT_LEN);
        assert_eq!(&a.as_raw()[mce.end..], a.public_key().fingerprint());

        // b's McEliece public key in a's secret key (the reviewer's "franken" key).
        let mut franken = a.as_raw().to_vec();
        franken[mce.clone()].copy_from_slice(&b.as_raw()[mce.clone()]);
        assert_eq!(
            SecretKey::from_raw(Suite::Paranoid, &franken).unwrap_err(),
            Error::InvalidKey
        );

        // One flipped bit in the embedded McEliece key, the ML-KEM seed's `d` half (its `z` half
        // only drives implicit rejection and does not show in the public key), the P-384 scalar
        // or the fingerprint itself.
        for pos in [
            mce.start,
            mce.start + MCELIECE_PK_LEN / 2,
            mce.end - 1,
            0,
            31,
            start - 1,
            mce.end,
            a.as_raw().len() - 1,
        ] {
            let mut raw = a.as_raw().to_vec();
            raw[pos] ^= 1;
            assert!(
                matches!(SecretKey::from_raw(Suite::Paranoid, &raw), Err(Error::InvalidKey)),
                "flip at {pos} accepted"
            );
        }
        assert_eq!(
            SecretKey::from_raw(Suite::Paranoid, a.as_raw()).unwrap().public_key(),
            a.public_key()
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut rng = rng();
        let sk = SecretKey::generate(Suite::ALL[0], &mut rng).unwrap();
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("redacted"));
        let hex = crate::test_util::to_hex(&sk.as_raw()[..8]);
        assert!(!dbg.contains(&hex));
        let (_, ss) = sk.public_key().encapsulate(&mut rng).unwrap();
        assert_eq!(format!("{ss:?}"), "SharedSecret(<redacted>)");
    }

    #[test]
    fn secret_types_zeroize_on_drop() {
        fn assert_zod<T: ZeroizeOnDrop>() {}
        assert_zod::<SecretKey>();
        assert_zod::<SharedSecret>();
        #[cfg(feature = "suite-max")]
        assert_zod::<MlDk>();
        #[cfg(feature = "suite-max")]
        assert_zod::<p384::SecretKey>();
        #[cfg(feature = "suite-xwing")]
        assert_zod::<x_wing::DecapsulationKey>();
        #[cfg(feature = "paranoid")]
        assert_zod::<classic_mceliece_rust::SecretKey<'static>>();
    }

    /// The `MlDk` wrapper wipes every byte of libcrux's decapsulation key.
    #[cfg(feature = "suite-max")]
    #[test]
    fn mlkem_decapsulation_key_zeroizes() {
        let (mut dk, _) = mlkem_keypair(&[7u8; MLKEM_SEED_LEN]).unwrap();
        assert!(dk.0.as_slice().iter().any(|&b| b != 0));
        dk.zeroize();
        assert!(dk.0.as_slice().iter().all(|&b| b == 0));
    }
}
