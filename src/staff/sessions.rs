use std::{fmt, net::IpAddr, sync::Arc, time::Duration};

use sha2::{Digest, Sha256};
use sqlx::{
    PgPool, Postgres, Row, Transaction,
    types::chrono::{DateTime, Utc},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::limits::{Class, LimitError, Limiter, RateKey};

use super::{
    Permission, StaffError,
    accounts::{DUMMY_PHC_HASH, Role, Secret, normalize_name, verify_password},
};

/// Cookie name used for private staff sessions.
pub const SESSION_COOKIE_NAME: &str = "__Host-0x0";
/// Absolute lifetime for staff sessions (8 hours).
pub const SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);

const TOKEN_BYTES: usize = 32;

/// Authenticated staff identity constructed only by [`super::Staff::authenticate`] or login.
#[derive(Clone, PartialEq, Eq)]
pub struct Principal {
    account_id: Uuid,
    session_id: Uuid,
    role: Role,
    auth_revision: i64,
    name: String,
    csrf_token: Zeroizing<String>,
    expires_at: DateTime<Utc>,
}

impl Principal {
    fn new(
        account_id: Uuid,
        session_id: Uuid,
        role: Role,
        auth_revision: i64,
        name: String,
        csrf_token: String,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            account_id,
            session_id,
            role,
            auth_revision,
            name,
            csrf_token: Zeroizing::new(csrf_token),
            expires_at,
        }
    }

    pub fn account_id(&self) -> Uuid {
        self.account_id
    }

    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn auth_revision(&self) -> i64 {
        self.auth_revision
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    /// When the session ends, however much it is used.
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Enforces that this principal's role grants `permission`.
    pub fn require(&self, permission: Permission) -> Result<(), StaffError> {
        if self.role.allows(permission) {
            Ok(())
        } else {
            Err(StaffError::Forbidden)
        }
    }

    /// Verifies a presented CSRF header value against the session-bound token in constant time.
    pub fn verify_csrf(&self, candidate: &str) -> Result<(), StaffError> {
        let expected = self.csrf_token.as_bytes();
        let actual = candidate.as_bytes();
        if actual.len() == expected.len() && bool::from(actual.ct_eq(expected)) {
            Ok(())
        } else {
            Err(StaffError::Forbidden)
        }
    }
}

impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Principal")
            .field("account_id", &self.account_id)
            .field("session_id", &self.session_id)
            .field("role", &self.role)
            .field("auth_revision", &self.auth_revision)
            .field("csrf_token", &"[REDACTED]")
            .finish()
    }
}

/// Credential presented for staff authentication.
pub enum Credential {
    Session(Secret),
    Bearer(Secret),
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(_) => f.write_str("Credential::Session([REDACTED])"),
            Self::Bearer(_) => f.write_str("Credential::Bearer([REDACTED])"),
        }
    }
}

pub struct LoginResult {
    pub principal: Principal,
    pub session_secret: Secret,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for LoginResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResult")
            .field("principal", &self.principal)
            .field("session_secret", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

pub(crate) fn random_hex_32() -> Result<(Zeroizing<String>, [u8; 32]), StaffError> {
    let mut raw = [0u8; TOKEN_BYTES];
    if getrandom::fill(&mut raw).is_err() {
        raw.zeroize();
        return Err(StaffError::Unavailable);
    }
    let digest: [u8; 32] = Sha256::digest(raw).into();
    let hex = encode_lower_hex(&raw);
    raw.zeroize();
    Ok((Zeroizing::new(hex), digest))
}

pub(crate) fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != TOKEN_BYTES * 2 {
        return None;
    }
    let mut out = [0u8; TOKEN_BYTES];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn map_limit_err(err: LimitError) -> StaffError {
    match err {
        LimitError::ClientRateLimited { retry_after_secs } => {
            StaffError::RateLimited(retry_after_secs)
        }
        LimitError::GlobalSaturated { retry_after_secs } => StaffError::Saturated(retry_after_secs),
        LimitError::Unavailable => StaffError::Unavailable,
    }
}

pub(crate) async fn login(
    pool: &PgPool,
    permits: &Arc<Semaphore>,
    limiter: &Limiter,
    client_ip: IpAddr,
    name: &str,
    password: Secret,
) -> Result<LoginResult, StaffError> {
    // Charged before hashing so that concurrent guesses stay bounded; only a success is refunded.
    let client_charge = limiter
        .reserve(RateKey::client(client_ip), Class::Login)
        .await
        .map_err(map_limit_err)?;

    let Ok(normalized) = normalize_name(name) else {
        let _ = verify_password(permits, password, DUMMY_PHC_HASH).await?;
        return Err(StaffError::Unauthenticated);
    };

    let account_charge = limiter
        .reserve(RateKey::account(&normalized), Class::Login)
        .await
        .map_err(map_limit_err)?;

    let account = sqlx::query(
        "SELECT id, password_hash, enabled, auth_revision
         FROM fhost.staff_accounts
         WHERE name = $1",
    )
    .bind(&normalized)
    .fetch_optional(pool)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    let (candidate_id, phc, pre_enabled, pre_revision) = match account {
        Some(row) => {
            let id: Uuid = row.get("id");
            let phc: String = row.get("password_hash");
            let enabled: bool = row.get("enabled");
            let auth_revision: i64 = row.get("auth_revision");
            (Some(id), Zeroizing::new(phc), enabled, auth_revision)
        }
        None => (None, Zeroizing::new(DUMMY_PHC_HASH.to_string()), false, 0),
    };

    let valid = verify_password(permits, password, phc.as_str()).await?;
    let Some(account_id) = candidate_id else {
        return Err(StaffError::Unauthenticated);
    };
    if !valid || !pre_enabled {
        return Err(StaffError::Unauthenticated);
    }

    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    let locked = sqlx::query(
        "SELECT role, enabled, auth_revision, clock_timestamp() AS now
         FROM fhost.staff_accounts
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    let Some(locked) = locked else {
        return Err(StaffError::Unauthenticated);
    };
    let enabled: bool = locked.get("enabled");
    let auth_revision: i64 = locked.get("auth_revision");
    if !enabled || auth_revision != pre_revision {
        return Err(StaffError::Unauthenticated);
    }
    let role_str: String = locked.get("role");
    let role = Role::try_from(role_str.as_str()).map_err(|_| StaffError::Unavailable)?;
    let now: DateTime<Utc> = locked.get("now");

    let (session_hex, verifier_hash) = random_hex_32()?;
    let (csrf_hex, _) = random_hex_32()?;
    let session_id = Uuid::new_v4();
    let ttl_ms = i64::try_from(SESSION_TTL.as_millis()).map_err(|_| StaffError::Unavailable)?;

    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO fhost.staff_sessions
             (id, account_id, verifier_hash, csrf_token, auth_revision, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $6 + $7::bigint * interval '1 millisecond')
         RETURNING expires_at",
    )
    .bind(session_id)
    .bind(account_id)
    .bind(verifier_hash.as_slice())
    .bind(csrf_hex.as_str())
    .bind(auth_revision)
    .bind(now)
    .bind(ttl_ms)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    tx.commit().await.map_err(|_| StaffError::Unavailable)?;

    for charge in [client_charge, account_charge] {
        if charge.refund().await.is_err() {
            tracing::warn!("login limit refund failed; the attempt stays counted");
        }
    }

    let principal = Principal::new(
        account_id,
        session_id,
        role,
        auth_revision,
        normalized,
        csrf_hex.to_string(),
        expires_at,
    );

    Ok(LoginResult {
        principal,
        session_secret: Secret::new(session_hex.to_string()),
        expires_at,
    })
}

pub(crate) async fn authenticate(
    pool: &PgPool,
    credential: Credential,
) -> Result<Principal, StaffError> {
    let secret = match credential {
        Credential::Session(secret) => secret,
        // Scoped API tokens (e.g. fetch) can never establish a staff session.
        Credential::Bearer(_) => return Err(StaffError::Unauthenticated),
    };

    let Some(mut raw) = decode_hex_32(secret.expose()) else {
        return Err(StaffError::Unauthenticated);
    };
    let verifier_hash = sha256_bytes(&raw);
    raw.zeroize();

    let row = sqlx::query(
        "SELECT s.id AS session_id,
                s.account_id,
                s.csrf_token,
                s.auth_revision,
                s.expires_at,
                a.name,
                a.role
         FROM fhost.staff_sessions s
         JOIN fhost.staff_accounts a ON a.id = s.account_id
         WHERE s.verifier_hash = $1
           AND s.revoked_at IS NULL
           AND s.expires_at > clock_timestamp()
           AND a.enabled = true
           AND s.auth_revision = a.auth_revision",
    )
    .bind(verifier_hash.as_slice())
    .fetch_optional(pool)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    let Some(row) = row else {
        return Err(StaffError::Unauthenticated);
    };

    let role_str: String = row.get("role");
    let role = Role::try_from(role_str.as_str()).map_err(|_| StaffError::Unavailable)?;

    Ok(Principal::new(
        row.get("account_id"),
        row.get("session_id"),
        role,
        row.get("auth_revision"),
        row.get("name"),
        row.get("csrf_token"),
        row.get("expires_at"),
    ))
}

pub(crate) async fn logout(pool: &PgPool, principal: &Principal) -> Result<(), StaffError> {
    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    // Exclusive from the start: two logouts upgrading a shared session lock would deadlock.
    let (_, now) = revalidate_tx(&mut tx, principal, false, true).await?;

    let updated = sqlx::query(
        "UPDATE fhost.staff_sessions
         SET revoked_at = $3
         WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
    )
    .bind(principal.session_id())
    .bind(principal.account_id())
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    if updated.rows_affected() != 1 {
        return Err(StaffError::Unauthenticated);
    }

    tx.commit().await.map_err(|_| StaffError::Unavailable)?;
    Ok(())
}

/// Deletes up to `limit` sessions that expired over 24 hours before `now`, with their
/// confirmations. A session in use is left for a later run.
pub(crate) async fn delete_expired_tx(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<u64, sqlx::Error> {
    // Sessions are locked first, matching the order staff actions take.
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM fhost.staff_sessions
         WHERE expires_at <= $1 - interval '24 hours'
         LIMIT $2 FOR UPDATE SKIP LOCKED",
    )
    .bind(now)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM fhost.action_confirmations WHERE session_id = ANY($1)")
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    let deleted = sqlx::query("DELETE FROM fhost.staff_sessions WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    Ok(deleted.rows_affected())
}

/// Revalidates the actor's account and session inside a mutation transaction while holding
/// row locks (`staff_accounts` then `staff_sessions`) until commit.
pub async fn revalidate_actor_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &Principal,
    lock_actor_for_update: bool,
) -> Result<(Role, DateTime<Utc>), StaffError> {
    revalidate_tx(tx, principal, lock_actor_for_update, false).await
}

async fn revalidate_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &Principal,
    lock_actor_for_update: bool,
    lock_session_for_update: bool,
) -> Result<(Role, DateTime<Utc>), StaffError> {
    let account_sql = if lock_actor_for_update {
        "SELECT role, enabled, auth_revision
         FROM fhost.staff_accounts
         WHERE id = $1
         FOR UPDATE"
    } else {
        "SELECT role, enabled, auth_revision
         FROM fhost.staff_accounts
         WHERE id = $1
         FOR SHARE"
    };

    let account_row = sqlx::query(account_sql)
        .bind(principal.account_id())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| StaffError::Unavailable)?;

    let Some(account_row) = account_row else {
        return Err(StaffError::Unauthenticated);
    };
    let enabled: bool = account_row.get("enabled");
    let account_rev: i64 = account_row.get("auth_revision");
    let role_str: String = account_row.get("role");
    let role = Role::try_from(role_str.as_str()).map_err(|_| StaffError::Unavailable)?;

    if !enabled || account_rev != principal.auth_revision() {
        return Err(StaffError::Unauthenticated);
    }

    let session_sql = if lock_session_for_update {
        "SELECT account_id, auth_revision, expires_at, revoked_at
         FROM fhost.staff_sessions
         WHERE id = $1
         FOR UPDATE"
    } else {
        "SELECT account_id, auth_revision, expires_at, revoked_at
         FROM fhost.staff_sessions
         WHERE id = $1
         FOR SHARE"
    };
    let session_row = sqlx::query(session_sql)
        .bind(principal.session_id())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| StaffError::Unavailable)?;

    let Some(session_row) = session_row else {
        return Err(StaffError::Unauthenticated);
    };

    let session_account: Uuid = session_row.get("account_id");
    let session_rev: i64 = session_row.get("auth_revision");
    let expires_at: DateTime<Utc> = session_row.get("expires_at");
    let revoked_at: Option<DateTime<Utc>> = session_row.get("revoked_at");
    // Its own statement: a clock read beside a locking SELECT predates the lock wait.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| StaffError::Unavailable)?;

    if session_account != principal.account_id()
        || session_rev != account_rev
        || revoked_at.is_some()
        || expires_at <= now
    {
        return Err(StaffError::Unauthenticated);
    }

    Ok((role, now))
}
