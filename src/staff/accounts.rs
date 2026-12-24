use std::{fmt, sync::Arc};

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use tokio::sync::Semaphore;
use zeroize::{Zeroize, Zeroizing};

use super::StaffError;

/// Maximum UTF-8 byte length accepted for staff passwords.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Maximum byte length accepted for normalized staff usernames.
pub const MAX_NAME_BYTES: usize = 64;

/// Reviewed Argon2id parameters: 19 MiB memory, 2 iterations, parallelism 1.
pub const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
pub const ARGON2_ITERATIONS: u32 = 2;
pub const ARGON2_PARALLELISM: u32 = 1;

const SALT_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Moderator,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Moderator => "moderator",
        }
    }
}

impl TryFrom<&str> for Role {
    type Error = StaffError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "admin" => Ok(Self::Admin),
            "moderator" => Ok(Self::Moderator),
            _ => Err(StaffError::Unavailable),
        }
    }
}

/// Redacted, zeroize-on-drop password wrapper.
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Validates and normalizes a staff account name into its canonical ASCII lowercase form.
///
/// The same normalization is enforced for account uniqueness and login rate-limit keys.
pub fn normalize_name(raw: &str) -> Result<String, StaffError> {
    if raw.is_empty() || raw.len() > MAX_NAME_BYTES {
        return Err(StaffError::InvalidName);
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(StaffError::InvalidName);
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err(StaffError::InvalidName);
    }
    Ok(raw.to_ascii_lowercase())
}

pub(crate) fn validate_password(secret: &Secret) -> Result<(), StaffError> {
    let raw = secret.expose();
    if raw.is_empty() || raw.len() > MAX_PASSWORD_BYTES || raw.contains('\0') {
        return Err(StaffError::InvalidPassword);
    }
    Ok(())
}

fn argon2_instance() -> Result<Argon2<'static>, StaffError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        None,
    )
    .map_err(|_| StaffError::Unavailable)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hashes a validated password with Argon2id and a fresh OS CSPRNG salt, bounded by `permits`.
pub(crate) async fn hash_password(
    permits: &Arc<Semaphore>,
    password: Secret,
) -> Result<Zeroizing<String>, StaffError> {
    validate_password(&password)?;
    let permit = permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| StaffError::Busy)?;

    let hashed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut salt_bytes = [0u8; SALT_BYTES];
        if getrandom::fill(&mut salt_bytes).is_err() {
            salt_bytes.zeroize();
            return Err(StaffError::Unavailable);
        }
        let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| StaffError::Unavailable);
        salt_bytes.zeroize();
        let salt = salt?;
        let argon2 = argon2_instance()?;
        let hash = argon2
            .hash_password(password.expose().as_bytes(), &salt)
            .map_err(|_| StaffError::Unavailable)?;
        Ok(Zeroizing::new(hash.to_string()))
    })
    .await
    .map_err(|_| StaffError::Unavailable)??;

    Ok(hashed)
}

/// Verifies a candidate password against a stored Argon2id v1.3 PHC hash in constant time,
/// bounded by `permits` on a blocking worker thread.
pub(crate) async fn verify_password(
    permits: &Arc<Semaphore>,
    password: Secret,
    phc: &str,
) -> Result<bool, StaffError> {
    if validate_password(&password).is_err() {
        return Ok(false);
    }
    let permit = permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| StaffError::Busy)?;
    let phc = Zeroizing::new(phc.to_owned());

    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Ok(parsed) = PasswordHash::new(phc.as_str()) else {
            return Ok(false);
        };
        if parsed.algorithm != Algorithm::Argon2id.ident()
            || parsed.version != Some(Version::V0x13.into())
        {
            return Ok(false);
        }
        let argon2 = argon2_instance()?;
        Ok(argon2
            .verify_password(password.expose().as_bytes(), &parsed)
            .is_ok())
    })
    .await
    .map_err(|_| StaffError::Unavailable)?
}
