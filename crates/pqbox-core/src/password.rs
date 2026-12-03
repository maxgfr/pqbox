//! Password hashing with Argon2id (`argon2`, RFC 9106), producing PHC strings such as
//! `$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>`.

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, PasswordHasher, PasswordVerifier, Version};

use crate::{Error, Result, Rng};

/// Default memory cost: 64 MiB (in KiB).
pub const DEFAULT_M_COST: u32 = 64 * 1024;
/// Default time cost (passes).
pub const DEFAULT_T_COST: u32 = 3;
/// Default parallelism.
pub const DEFAULT_P_COST: u32 = 1;
/// Salt length.
pub const SALT_LEN: usize = 16;
/// The most memory [`verify_password`] agrees to spend (4 GiB, in KiB), so a hostile hash string
/// cannot exhaust memory.
pub const MAX_M_COST: u32 = 4 * 1024 * 1024;
/// The most passes [`verify_password`] agrees to run.
pub const MAX_T_COST: u32 = 64;
/// The most lanes [`verify_password`] agrees to use.
pub const MAX_P_COST: u32 = 64;

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            m_cost: DEFAULT_M_COST,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }
}

impl Params {
    fn argon2(self) -> Result<Argon2<'static>> {
        if self.m_cost > MAX_M_COST || self.t_cost > MAX_T_COST || self.p_cost > MAX_P_COST {
            return Err(Error::InvalidParams("Argon2 cost above the supported maximum"));
        }
        let p = argon2::Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| Error::InvalidParams("Argon2 parameters out of range"))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, p))
    }
}

/// Hashes `password` with a fresh random salt, returning a PHC string.
///
/// # Errors
/// [`Error::InvalidParams`] when the costs are out of range.
pub fn hash_password<R: Rng + ?Sized>(password: &[u8], params: Params, rng: &mut R) -> Result<String> {
    let salt: [u8; SALT_LEN] = crate::random(rng);
    let hash = params
        .argon2()?
        .hash_password_with_salt(password, &salt)
        .map_err(|_| Error::InvalidParams("Argon2 hashing failed"))?;
    Ok(hash.to_string())
}

/// Checks `password` against an Argon2id PHC string (constant-time comparison inside `argon2`).
///
/// # Errors
/// [`Error::InvalidPasswordHash`] for a malformed string, another algorithm than Argon2id or
/// costs above the maxima; [`Error::PasswordMismatch`] for a wrong password.
pub fn verify_password(password: &[u8], phc: &str) -> Result<()> {
    let hash = PasswordHash::new(phc).map_err(|_| Error::InvalidPasswordHash)?;
    if hash.algorithm.as_str() != "argon2id" {
        return Err(Error::InvalidPasswordHash);
    }
    let params = argon2::Params::try_from(&hash).map_err(|_| Error::InvalidPasswordHash)?;
    Params {
        m_cost: params.m_cost(),
        t_cost: params.t_cost(),
        p_cost: params.p_cost(),
    }
    .argon2()
    .map_err(|_| Error::InvalidPasswordHash)?;
    Argon2::default().verify_password(password, &hash).map_err(|e| match e {
        argon2::password_hash::Error::PasswordInvalid => Error::PasswordMismatch,
        _ => Error::InvalidPasswordHash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::rng;

    const FAST: Params = Params {
        m_cost: 256,
        t_cost: 1,
        p_cost: 1,
    };

    #[test]
    fn round_trip() {
        let mut rng = rng();
        let phc = hash_password(b"correct horse", FAST, &mut rng).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=256,t=1,p=1$"));
        verify_password(b"correct horse", &phc).unwrap();
        assert_eq!(verify_password(b"wrong", &phc), Err(Error::PasswordMismatch));
    }

    #[test]
    fn defaults() {
        assert_eq!(
            Params::default(),
            Params {
                m_cost: 65536,
                t_cost: 3,
                p_cost: 1
            }
        );
    }

    #[test]
    fn rejects_bad_strings() {
        assert_eq!(verify_password(b"x", "nope"), Err(Error::InvalidPasswordHash));
        // Argon2i is refused.
        assert_eq!(
            verify_password(
                b"x",
                "$argon2i$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"
            ),
            Err(Error::InvalidPasswordHash)
        );
        // Memory cost above the cap is refused before any work.
        assert_eq!(
            verify_password(
                b"x",
                "$argon2id$v=19$m=4294967295,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"
            ),
            Err(Error::InvalidPasswordHash)
        );
        let mut rng = rng();
        assert!(hash_password(b"x", Params { m_cost: 1, ..FAST }, &mut rng).is_err());
    }
}
