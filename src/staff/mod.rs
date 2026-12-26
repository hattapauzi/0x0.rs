pub mod accounts;
pub mod audit;
pub mod impact;
pub mod preview;
pub mod sessions;
pub mod status;
pub mod tokens;

use std::{fmt, net::IpAddr, sync::Arc};

use sqlx::PgPool;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::limits::Limiter;

pub use accounts::{
    AccountPage, AccountSummary, AccountUpdate, MAX_ACCOUNT_PAGE_LIMIT, MAX_NAME_BYTES,
    MAX_PASSWORD_BYTES, Role, Secret, normalize_name,
};
pub use audit::{AuditAction, AuditActor, AuditEvent, AuditReason, AuditRecord};
pub use sessions::{Credential, LoginResult, Principal, SESSION_COOKIE_NAME, SESSION_TTL};
pub use tokens::{
    IssuedToken, MAX_TOKEN_NAME_CHARS, MAX_TOKEN_PAGE_LIMIT, TOKEN_PREFIX, TokenPage, TokenScope,
    TokenSummary,
};

const DEFAULT_HASH_CONCURRENCY: usize = 4;
const STAFF_BOOTSTRAP_ADVISORY_LOCK: i64 = 7_418_293_105_912_348;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    ReadSelf,
    ManageAccounts,
    ManageTokens,
    Moderate,
    Purge,
    ReleaseMalware,
    ReleaseHold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaffError {
    InvalidName,
    InvalidPassword,
    InvalidRole,
    InvalidTokenName,
    InvalidTokenScope,
    InvalidInput,
    DuplicateName,
    AlreadyBootstrapped,
    Unauthenticated,
    Forbidden,
    NotFound,
    LastAdmin,
    RateLimited(u32),
    Saturated(u32),
    Busy,
    Unavailable,
}

impl fmt::Display for StaffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "staff: invalid account name",
            Self::InvalidPassword => "staff: invalid password",
            Self::InvalidRole => "staff: invalid role",
            Self::InvalidTokenName => "staff: invalid token name",
            Self::InvalidTokenScope => "staff: invalid token scope",
            Self::InvalidInput => "staff: invalid input",
            Self::DuplicateName => "staff: account name already exists",
            Self::AlreadyBootstrapped => "staff: installation already bootstrapped",
            Self::Unauthenticated => "staff: unauthenticated",
            Self::Forbidden => "staff: forbidden",
            Self::NotFound => "staff: not found",
            Self::LastAdmin => "staff: cannot disable or demote the last enabled administrator",
            Self::RateLimited(_) => "staff: too many attempts",
            Self::Saturated(_) => "staff: service busy",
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

    pub fn pool(&self) -> &PgPool {
        &self.pool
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

    /// Authenticates a staff user by name and password, enforcing client and account login limits
    /// and rechecking account status and `auth_revision` under `FOR UPDATE` before inserting the session.
    pub async fn login(
        &self,
        limiter: &Limiter,
        client_ip: IpAddr,
        name: &str,
        password: Secret,
    ) -> Result<LoginResult, StaffError> {
        sessions::login(
            &self.pool,
            &self.hash_permits,
            limiter,
            client_ip,
            name,
            password,
        )
        .await
    }

    /// Authenticates an opaque staff session credential against active, unrevoked, matching-revision state.
    pub async fn authenticate(&self, credential: Credential) -> Result<Principal, StaffError> {
        sessions::authenticate(&self.pool, credential).await
    }

    /// Revokes the authenticated principal's current session after revalidating account and session state.
    pub async fn logout(&self, principal: &Principal) -> Result<(), StaffError> {
        sessions::logout(&self.pool, principal).await
    }

    /// Returns a bounded page of staff accounts (never including credential verifiers).
    pub async fn list_accounts(
        &self,
        principal: &Principal,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<AccountPage, StaffError> {
        accounts::list(&self.pool, principal, after, limit).await
    }

    /// Provisions a new staff account as an administrator.
    pub async fn create_account(
        &self,
        principal: &Principal,
        name: &str,
        role: Role,
        password: Secret,
    ) -> Result<AccountSummary, StaffError> {
        accounts::create(
            &self.pool,
            &self.hash_permits,
            principal,
            name,
            role,
            password,
        )
        .await
    }

    /// Updates an account's role, enabled state, or password, serializing account mutations and
    /// protecting the last enabled administrator.
    pub async fn update_account(
        &self,
        principal: &Principal,
        target_id: Uuid,
        update: AccountUpdate,
    ) -> Result<AccountSummary, StaffError> {
        accounts::update(&self.pool, &self.hash_permits, principal, target_id, update).await
    }

    /// Issues an individually named scoped API token whose secret is returned once.
    pub async fn issue_token(
        &self,
        principal: &Principal,
        name: &str,
        scope: TokenScope,
    ) -> Result<IssuedToken, StaffError> {
        tokens::issue(&self.pool, principal, name, scope).await
    }

    /// Returns a bounded page of API token metadata (never including secrets or verifiers).
    pub async fn list_tokens(
        &self,
        principal: &Principal,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<TokenPage, StaffError> {
        tokens::list(&self.pool, principal, after, limit).await
    }

    /// Revokes an API token by UUID.
    pub async fn revoke_token(
        &self,
        principal: &Principal,
        token_id: Uuid,
    ) -> Result<(), StaffError> {
        tokens::revoke(&self.pool, principal, token_id).await
    }

    /// Verifies a `0x0_...` bearer secret with `fetch` scope, returning its token UUID.
    pub async fn verify_fetch(&self, bearer: &str) -> Result<Uuid, StaffError> {
        tokens::verify_fetch(&self.pool, bearer).await
    }

    /// Acquires a hash concurrency permit (intended for deterministic saturation tests).
    #[doc(hidden)]
    pub async fn acquire_hash_permit_for_test(&self) -> tokio::sync::OwnedSemaphorePermit {
        self.hash_permits.clone().acquire_owned().await.unwrap()
    }
}
