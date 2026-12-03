//! Hash functions: SHA-256 (`sha2`), SHA3-256 (`sha3`) and BLAKE3 (`blake3`).

use sha2::Digest;

use crate::{Error, Result};

/// Digest length of every supported hash.
pub const DIGEST_LEN: usize = 32;

/// A supported hash function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    /// SHA-256 (FIPS 180-4).
    #[default]
    Sha256,
    /// SHA3-256 (FIPS 202).
    Sha3_256,
    /// BLAKE3 (32-byte output).
    Blake3,
}

impl Algorithm {
    /// Parses `sha256`, `sha3-256` or `blake3` (case-insensitive; `sha-256`, `sha3_256` also work).
    ///
    /// # Errors
    /// [`Error::InvalidParams`] for an unknown name.
    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().replace('_', "-").as_str() {
            "sha256" | "sha-256" => Ok(Self::Sha256),
            "sha3-256" | "sha3" => Ok(Self::Sha3_256),
            "blake3" => Ok(Self::Blake3),
            _ => Err(Error::InvalidParams("unknown hash algorithm")),
        }
    }

    /// The canonical name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha3_256 => "sha3-256",
            Self::Blake3 => "blake3",
        }
    }
}

/// Hashes `data` with `alg`.
#[must_use]
pub fn hash(alg: Algorithm, data: &[u8]) -> [u8; DIGEST_LEN] {
    match alg {
        Algorithm::Sha256 => sha256(data),
        Algorithm::Sha3_256 => sha3_256(data),
        Algorithm::Blake3 => blake3(data),
    }
}

/// SHA-256.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    sha256_parts(&[data])
}

/// SHA-256 over the concatenation of `parts`.
#[must_use]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// SHA3-256.
#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; DIGEST_LEN] {
    sha3::Sha3_256::digest(data).into()
}

/// BLAKE3 with the default 32-byte output.
#[must_use]
pub fn blake3(data: &[u8]) -> [u8; DIGEST_LEN] {
    *::blake3::hash(data).as_bytes()
}

/// A streaming hasher, for inputs that do not fit in memory.
#[derive(Clone)]
pub enum Hasher {
    /// SHA-256 state.
    Sha256(sha2::Sha256),
    /// SHA3-256 state.
    Sha3_256(sha3::Sha3_256),
    /// BLAKE3 state.
    Blake3(Box<::blake3::Hasher>),
}

impl Hasher {
    /// A fresh hasher.
    #[must_use]
    pub fn new(alg: Algorithm) -> Self {
        match alg {
            Algorithm::Sha256 => Self::Sha256(sha2::Sha256::new()),
            Algorithm::Sha3_256 => Self::Sha3_256(sha3::Sha3_256::new()),
            Algorithm::Blake3 => Self::Blake3(Box::new(::blake3::Hasher::new())),
        }
    }

    /// Absorbs more data.
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha3_256(h) => h.update(data),
            Self::Blake3(h) => {
                h.update(data);
            }
        }
    }

    /// The digest.
    #[must_use]
    pub fn finalize(self) -> [u8; DIGEST_LEN] {
        match self {
            Self::Sha256(h) => h.finalize().into(),
            Self::Sha3_256(h) => h.finalize().into(),
            Self::Blake3(h) => *h.finalize().as_bytes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    #[test]
    fn names() {
        for a in [Algorithm::Sha256, Algorithm::Sha3_256, Algorithm::Blake3] {
            assert_eq!(Algorithm::from_name(a.name()).unwrap(), a);
        }
        assert!(Algorithm::from_name("md5").is_err());
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        for a in [Algorithm::Sha256, Algorithm::Sha3_256, Algorithm::Blake3] {
            let mut h = Hasher::new(a);
            for chunk in data.chunks(333) {
                h.update(chunk);
            }
            assert_eq!(h.finalize(), hash(a, &data));
        }
    }

    #[test]
    fn sha256_parts_concatenates() {
        assert_eq!(
            sha256_parts(&[b"ab", b"c"]).to_vec(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }
}
