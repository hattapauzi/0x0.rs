pub mod accounts;
pub mod audit;

use std::{fmt, sync::Arc};

use sqlx::PgPool;
use tokio::sync::Semaphore;
use uuid::Uuid;

pub use accounts::{MAX_NAME_BYTES, MAX_PASSWORD_BYTES, Role, Secret, normalize_name};
pub use audit::{AuditAction, AuditActor, AuditEvent, AuditReason, AuditRecord};

const DEFAULT_HASH_CONCURRENCY: usize = 4;
const STAFF_BOOTSTRAP_ADVISORY_LOCK: i64 = 7_418_293_105_912_348;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaffError {
    InvalidName,
    InvalidPassword,
    DuplicateName,
    AlreadyBootstrapped,
    Busy,
    Unavailable,
}

impl fmt::Display for StaffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "staff: invalid account name",
            Self::InvalidPassword => "staff: invalid password",
            Self::DuplicateName => "staff: account name already exists",
            Self::AlreadyBootstrapped => "staff: installation already bootstrapped",
            Self::Busy => "staff: password hashing capacity saturated",
            Self::Unavailable => "staff: operation unavailable",
        })
    }
}

impl std::error::Error for StaffError {}

#[derive(Clone)]
pub struct Staff {
    pool: PgPool,
    hash_permits: Arc<Semaphore>,
}

impl Staff {
    pub fn new(pool: PgPool) -> Self {
        Self::with_hash_concurrency(pool, DEFAULT_HASH_CONCURRENCY)
    }

    pub fn with_hash_concurrency(pool: PgPool, max_concurrent_hashes: usize) -> Self {
        Self {
            pool,
            hash_permits: Arc::new(Semaphore::new(max_concurrent_hashes.max(1))),
        }
    }

    /// Provisions the initial administrator account on an empty installation.
    ///
    /// Password hashing completes before taking the SQL serialization lock. Requires zero
    /// existing accounts (including disabled ones) and records the bootstrap audit event
    /// in the same transaction.
    pub async fn bootstrap(&self, name: &str, password: Secret) -> Result<Uuid, StaffError> {
        let normalized = normalize_name(name)?;
        let password_hash = accounts::hash_password(&self.hash_permits, password).await?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| StaffError::Unavailable)?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(STAFF_BOOTSTRAP_ADVISORY_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|_| StaffError::Unavailable)?;

        sqlx::query("LOCK TABLE fhost.staff_accounts IN EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .map_err(|_| StaffError::Unavailable)?;

        let has_any_account: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM fhost.staff_accounts)")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| StaffError::Unavailable)?;

        if has_any_account {
            return Err(StaffError::AlreadyBootstrapped);
        }

        let account_id = Uuid::new_v4();
        let insert_res = sqlx::query(
            "INSERT INTO fhost.staff_accounts (id, name, role, password_hash)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(account_id)
        .bind(&normalized)
        .bind(Role::Admin.as_str())
        .bind(password_hash.as_str())
        .execute(&mut *tx)
        .await;

        if let Err(err) = insert_res {
            if let sqlx::Error::Database(db_err) = &err
                && db_err.code().as_deref() == Some("23505")
            {
                return Err(StaffError::AlreadyBootstrapped);
            }
            return Err(StaffError::Unavailable);
        }

        audit::append(
            &mut tx,
            AuditEvent::new(
                AuditActor::System,
                account_id,
                AuditAction::StaffBootstrap,
                AuditReason::Bootstrap,
            ),
        )
        .await?;

        tx.commit().await.map_err(|_| StaffError::Unavailable)?;
        Ok(account_id)
    }

    /// Verifies a password against a stored Argon2id v1.3 PHC hash on a bounded blocking pool.
    pub async fn verify_password_hash(
        &self,
        password: Secret,
        phc: &str,
    ) -> Result<bool, StaffError> {
        accounts::verify_password(&self.hash_permits, password, phc).await
    }

    /// Acquires a hash concurrency permit (intended for deterministic saturation tests).
    #[doc(hidden)]
    pub async fn acquire_hash_permit_for_test(&self) -> tokio::sync::OwnedSemaphorePermit {
        self.hash_permits.clone().acquire_owned().await.unwrap()
    }
}
