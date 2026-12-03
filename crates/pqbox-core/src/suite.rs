//! Cipher suites. One byte in every object header names the suite, so a key, a ciphertext or a
//! signature can never be used with another suite's algorithms.
//!
//! | Id | Name | KEM | Signature |
//! |---|---|---|---|
//! | `0x01` | `xwing` (compat only) | X-Wing (ML-KEM-768 + X25519, IETF draft) | ML-DSA-65 + Ed25519 |
//! | `0x02` | `pqbox-max` (default) | ML-KEM-1024 + ECDH P-384 | ML-DSA-87 + ECDSA P-384 |
//! | `0x03` | `pqbox-paranoid` | ML-KEM-1024 + Classic McEliece 8192128 + ECDH P-384 | ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-384 |
//!
//! A hybrid stays secure as long as one of its components holds: KEM shared secrets are combined
//! so that breaking one component is not enough, and every signature in a suite must verify.
//! The `xwing` suite exists only for interoperability with X-Wing (hush, age-style tooling); its
//! classical half is a 256-bit curve, so its security rests on ML-KEM-768 and ML-DSA-65 alone.

use crate::{Error, Result};

/// A cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum Suite {
    /// `0x01`, compat only: X-Wing KEM and ML-DSA-65 + Ed25519 (NIST category 3), for
    /// interoperability with the X-Wing IETF draft and with hush. Never the default; its security
    /// rests on ML-KEM-768 and ML-DSA-65.
    XWing = 0x01,
    /// `0x02` (default): ML-KEM-1024 + ECDH P-384 and ML-DSA-87 + ECDSA P-384 (NIST category 5).
    #[default]
    Max = 0x02,
    /// `0x03`: adds Classic McEliece 8192128 to the KEM and SLH-DSA-SHAKE-256s to the signatures,
    /// so security survives a break of lattice cryptography as well as of elliptic curves.
    /// Keys and signatures are large (a 1.3 MB public key, 34 KB signatures).
    Paranoid = 0x03,
}

impl Suite {
    /// Every suite, in id order.
    pub const ALL: [Suite; 3] = [Suite::XWing, Suite::Max, Suite::Paranoid];

    /// Parses a suite id.
    ///
    /// # Errors
    /// [`Error::UnknownSuite`].
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            0x01 => Ok(Self::XWing),
            0x02 => Ok(Self::Max),
            0x03 => Ok(Self::Paranoid),
            other => Err(Error::UnknownSuite(other)),
        }
    }

    /// The suite id.
    #[must_use]
    pub fn id(self) -> u8 {
        self as u8
    }

    /// The canonical name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::XWing => "xwing",
            Self::Max => "pqbox-max",
            Self::Paranoid => "pqbox-paranoid",
        }
    }

    /// The KEM components, post-quantum first.
    #[must_use]
    pub fn kem_components(self) -> &'static [&'static str] {
        match self {
            Self::XWing => &["ML-KEM-768", "X25519"],
            Self::Max => &["ML-KEM-1024", "ECDH-P384"],
            Self::Paranoid => &["ML-KEM-1024", "Classic-McEliece-8192128", "ECDH-P384"],
        }
    }

    /// The signature components, post-quantum first.
    #[must_use]
    pub fn signature_components(self) -> &'static [&'static str] {
        match self {
            Self::XWing => &["ML-DSA-65", "Ed25519"],
            Self::Max => &["ML-DSA-87", "ECDSA-P384-SHA384"],
            Self::Paranoid => &["ML-DSA-87", "SLH-DSA-SHAKE-256s", "ECDSA-P384-SHA384"],
        }
    }

    /// Whether this suite is kept only for interoperability (never a default).
    #[must_use]
    pub fn is_compat_only(self) -> bool {
        self == Self::XWing
    }

    /// Parses a suite name: `xwing`, `pqbox-max` (or `max`), `pqbox-paranoid` (or `paranoid`).
    ///
    /// # Errors
    /// [`Error::InvalidParams`] for an unknown name.
    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().replace('_', "-").as_str() {
            "xwing" | "x-wing" => Ok(Self::XWing),
            "pqbox-max" | "max" => Ok(Self::Max),
            "pqbox-paranoid" | "paranoid" => Ok(Self::Paranoid),
            _ => Err(Error::InvalidParams("unknown suite")),
        }
    }
}

impl core::fmt::Display for Suite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

impl core::str::FromStr for Suite {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::from_name(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_names_round_trip() {
        for s in Suite::ALL {
            assert_eq!(Suite::from_id(s.id()).unwrap(), s);
            assert_eq!(Suite::from_name(s.name()).unwrap(), s);
        }
        assert_eq!(Suite::default(), Suite::Max);
        assert_eq!(Suite::from_id(0), Err(Error::UnknownSuite(0)));
        assert_eq!(Suite::from_id(4), Err(Error::UnknownSuite(4)));
        assert!(Suite::from_name("rsa").is_err());
    }

    /// No default or recommended suite relies on a 256-bit curve, and every one carries ML-KEM
    /// and ML-DSA at category 5.
    #[test]
    fn non_compat_suites_are_post_quantum_with_p384() {
        assert!(!Suite::default().is_compat_only());
        for s in Suite::ALL.into_iter().filter(|s| !s.is_compat_only()) {
            assert!(s.kem_components().contains(&"ML-KEM-1024"), "{s}");
            assert!(s.signature_components().contains(&"ML-DSA-87"), "{s}");
            for c in s.kem_components().iter().chain(s.signature_components()) {
                assert!(!["X25519", "Ed25519", "P-256", "secp256k1"].contains(c), "{s}: {c}");
            }
            assert!(s.kem_components().contains(&"ECDH-P384"), "{s}");
            assert!(s.signature_components().contains(&"ECDSA-P384-SHA384"), "{s}");
        }
        // Every suite, compat included, has a post-quantum KEM and signature.
        for s in Suite::ALL {
            assert!(s.kem_components()[0].starts_with("ML-KEM"), "{s}");
            assert!(s.signature_components()[0].starts_with("ML-DSA"), "{s}");
        }
    }
}
