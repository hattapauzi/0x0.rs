use std::{fmt, sync::Arc};

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use sqlx::{Postgres, Row, Transaction};
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{
    Permission, StaffError,
    audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
    sessions,
};

/// Maximum UTF-8 byte length accepted for staff passwords.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Maximum byte length accepted for normalized staff usernames.
pub const MAX_NAME_BYTES: usize = 64;
/// Maximum number of accounts returned in a single page.
pub const MAX_ACCOUNT_PAGE_LIMIT: u32 = 100;

/// Reviewed Argon2id parameters: 19 MiB memory, 2 iterations, parallelism 1.
pub const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
pub const ARGON2_ITERATIONS: u32 = 2;
pub const ARGON2_PARALLELISM: u32 = 1;

const SALT_BYTES: usize = 16;
const STAFF_ACCOUNT_ADVISORY_LOCK: i64 = 7_418_293_105_912_349;

/// Pre-encoded Argon2id v0x13 hash with matching parameters for constant-work absent-user checks.
pub(crate) const DUMMY_PHC_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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

    pub const fn allows(self, permission: Permission) -> bool {
        match self {
            Self::Admin => true,
            Self::Moderator => matches!(permission, Permission::ReadSelf | Permission::Moderate),
        }
    }
}

impl TryFrom<&str> for Role {
    type Error = StaffError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "admin" => Ok(Self::Admin),
            "moderator" => Ok(Self::Moderator),
            _ => Err(StaffError::InvalidRole),
        }
    }
}

/// Redacted, zeroize-on-drop secret wrapper.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub id: Uuid,
    pub name: String,
    pub role: Role,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountPage {
    pub accounts: Vec<AccountSummary>,
    pub next_after: Option<Uuid>,
}

pub struct AccountUpdate {
    pub role: Option<Role>,
    pub enabled: Option<bool>,
    pub password: Option<Secret>,
}

impl fmt::Debug for AccountUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountUpdate")
            .field("role", &self.role)
            .field("enabled", &self.enabled)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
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

pub(crate) async fn lock_account_serialization(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), StaffError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(STAFF_ACCOUNT_ADVISORY_LOCK)
        .execute(&mut **tx)
        .await
        .map_err(|_| StaffError::Unavailable)?;
    Ok(())
}

pub(crate) async fn list(
    pool: &sqlx::PgPool,
    principal: &sessions::Principal,
    after: Option<Uuid>,
    limit: u32,
) -> Result<AccountPage, StaffError> {
    principal.require(Permission::ManageAccounts)?;
    if limit == 0 || limit > MAX_ACCOUNT_PAGE_LIMIT {
        return Err(StaffError::InvalidInput);
    }

    let fetch_limit = i64::from(limit) + 1;
    let rows = match after {
        Some(cursor) => sqlx::query(
            "SELECT id, name, role, enabled
                 FROM fhost.staff_accounts
                 WHERE id > $1
                 ORDER BY id ASC
                 LIMIT $2",
        )
        .bind(cursor)
        .bind(fetch_limit)
        .fetch_all(pool)
        .await
        .map_err(|_| StaffError::Unavailable)?,
        None => sqlx::query(
            "SELECT id, name, role, enabled
                 FROM fhost.staff_accounts
                 ORDER BY id ASC
                 LIMIT $1",
        )
        .bind(fetch_limit)
        .fetch_all(pool)
        .await
        .map_err(|_| StaffError::Unavailable)?,
    };

    let mut accounts = Vec::with_capacity(rows.len().min(limit as usize));
    let mut has_more = false;
    for (idx, row) in rows.into_iter().enumerate() {
        if idx == limit as usize {
            has_more = true;
            break;
        }
        let role_str: String = row.get("role");
        let role = Role::try_from(role_str.as_str()).map_err(|_| StaffError::Unavailable)?;
        accounts.push(AccountSummary {
            id: row.get("id"),
            name: row.get("name"),
            role,
            enabled: row.get("enabled"),
        });
    }
    let next_after = if has_more {
        accounts.last().map(|a| a.id)
    } else {
        None
    };

    Ok(AccountPage {
        accounts,
        next_after,
    })
}

pub(crate) async fn create(
    pool: &sqlx::PgPool,
    permits: &Arc<Semaphore>,
    principal: &sessions::Principal,
    name: &str,
    role: Role,
    password: Secret,
) -> Result<AccountSummary, StaffError> {
    principal.require(Permission::ManageAccounts)?;
    let normalized = normalize_name(name)?;
    let password_hash = hash_password(permits, password).await?;

    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    lock_account_serialization(&mut tx).await?;
    let (actor_role, now) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !actor_role.allows(Permission::ManageAccounts) {
        return Err(StaffError::Forbidden);
    }

    let account_id = Uuid::new_v4();
    let res = sqlx::query(
        "INSERT INTO fhost.staff_accounts (id, name, role, password_hash, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $5)",
    )
    .bind(account_id)
    .bind(&normalized)
    .bind(role.as_str())
    .bind(password_hash.as_str())
    .bind(now)
    .execute(&mut *tx)
    .await;

    if let Err(err) = res {
        if let sqlx::Error::Database(db_err) = &err
            && db_err.code().as_deref() == Some("23505")
        {
            return Err(StaffError::DuplicateName);
        }
        return Err(StaffError::Unavailable);
    }

    audit::append(
        &mut tx,
        AuditEvent::new(
            AuditActor::Staff(principal.account_id()),
            account_id,
            AuditAction::AccountCreate,
            AuditReason::Administration,
        ),
    )
    .await?;

    tx.commit().await.map_err(|_| StaffError::Unavailable)?;
    Ok(AccountSummary {
        id: account_id,
        name: normalized,
        role,
        enabled: true,
    })
}

pub(crate) async fn update(
    pool: &sqlx::PgPool,
    permits: &Arc<Semaphore>,
    principal: &sessions::Principal,
    target_id: Uuid,
    update: AccountUpdate,
) -> Result<AccountSummary, StaffError> {
    principal.require(Permission::ManageAccounts)?;
    if update.role.is_none() && update.enabled.is_none() && update.password.is_none() {
        return Err(StaffError::InvalidInput);
    }

    let new_password_hash = match update.password {
        Some(password) => Some(hash_password(permits, password).await?),
        None => None,
    };

    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    // Global account serialization lock MUST be acquired before revalidating the actor's
    // own session and role so two admins cannot simultaneously disable or demote each other.
    lock_account_serialization(&mut tx).await?;
    let (actor_role, now) =
        sessions::revalidate_actor_tx(&mut tx, principal, target_id == principal.account_id())
            .await?;
    if !actor_role.allows(Permission::ManageAccounts) {
        return Err(StaffError::Forbidden);
    }

    let target_row = sqlx::query(
        "SELECT name, role, enabled
         FROM fhost.staff_accounts
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(target_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    let Some(target_row) = target_row else {
        return Err(StaffError::NotFound);
    };

    let name: String = target_row.get("name");
    let old_role_str: String = target_row.get("role");
    let old_role = Role::try_from(old_role_str.as_str()).map_err(|_| StaffError::Unavailable)?;
    let old_enabled: bool = target_row.get("enabled");

    let new_role = update.role.unwrap_or(old_role);
    let new_enabled = update.enabled.unwrap_or(old_enabled);

    if old_role == Role::Admin && old_enabled && (new_role != Role::Admin || !new_enabled) {
        let other_admin_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM fhost.staff_accounts
                WHERE role = 'admin' AND enabled = true AND id <> $1
            )",
        )
        .bind(target_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| StaffError::Unavailable)?;

        if !other_admin_exists {
            return Err(StaffError::LastAdmin);
        }
    }

    sqlx::query(
        "UPDATE fhost.staff_accounts
         SET role = $2,
             enabled = $3,
             password_hash = COALESCE($4, password_hash),
             auth_revision = auth_revision + 1,
             updated_at = $5
         WHERE id = $1",
    )
    .bind(target_id)
    .bind(new_role.as_str())
    .bind(new_enabled)
    .bind(new_password_hash.as_deref())
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    sqlx::query(
        "UPDATE fhost.staff_sessions
         SET revoked_at = $2
         WHERE account_id = $1 AND revoked_at IS NULL",
    )
    .bind(target_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    audit::append(
        &mut tx,
        AuditEvent::new(
            AuditActor::Staff(principal.account_id()),
            target_id,
            AuditAction::AccountUpdate,
            AuditReason::Administration,
        ),
    )
    .await?;

    tx.commit().await.map_err(|_| StaffError::Unavailable)?;

    Ok(AccountSummary {
        id: target_id,
        name,
        role: new_role,
        enabled: new_enabled,
    })
}
