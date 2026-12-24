use std::fmt;

use sqlx::{
    PgPool, Row,
    types::chrono::{DateTime, Utc},
};
use uuid::Uuid;
use zeroize::Zeroize;

use super::{
    Permission, StaffError,
    accounts::Secret,
    audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
    sessions,
};

/// Prefix applied to all issued API tokens.
pub const TOKEN_PREFIX: &str = "0x0_";
/// Maximum character length accepted for token names (matches `0007_staff.sql`).
pub const MAX_TOKEN_NAME_CHARS: usize = 128;
/// Maximum number of tokens returned in a single page.
pub const MAX_TOKEN_PAGE_LIMIT: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenScope {
    #[default]
    Fetch,
}

impl TokenScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
        }
    }
}

impl TryFrom<&str> for TokenScope {
    type Error = StaffError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "fetch" => Ok(Self::Fetch),
            _ => Err(StaffError::InvalidTokenScope),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSummary {
    pub id: Uuid,
    pub name: String,
    pub scope: TokenScope,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<Uuid>,
}

pub struct IssuedToken {
    pub token: Secret,
    pub summary: TokenSummary,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &"[REDACTED]")
            .field("summary", &self.summary)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenPage {
    pub tokens: Vec<TokenSummary>,
    pub next_after: Option<Uuid>,
}

pub(crate) fn validate_token_name(raw: &str) -> Result<(), StaffError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw != trimmed
        || raw.chars().count() > MAX_TOKEN_NAME_CHARS
        || raw.chars().any(char::is_control)
    {
        return Err(StaffError::InvalidTokenName);
    }
    Ok(())
}

pub(crate) async fn issue(
    pool: &PgPool,
    principal: &sessions::Principal,
    name: &str,
    scope: TokenScope,
) -> Result<IssuedToken, StaffError> {
    principal.require(Permission::ManageTokens)?;
    validate_token_name(name)?;

    let (secret_hex, verifier_hash) = sessions::random_hex_32()?;
    let full_token = Secret::new(format!("{TOKEN_PREFIX}{}", secret_hex.as_str()));

    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    let (actor_role, now) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !actor_role.allows(Permission::ManageTokens) {
        return Err(StaffError::Forbidden);
    }

    let token_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.api_tokens (id, name, scope, verifier_hash, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(token_id)
    .bind(name)
    .bind(scope.as_str())
    .bind(verifier_hash.as_slice())
    .bind(principal.account_id())
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    audit::append(
        &mut tx,
        AuditEvent::new(
            AuditActor::Staff(principal.account_id()),
            token_id,
            AuditAction::TokenIssue,
            AuditReason::Administration,
        ),
    )
    .await?;

    tx.commit().await.map_err(|_| StaffError::Unavailable)?;

    Ok(IssuedToken {
        token: full_token,
        summary: TokenSummary {
            id: token_id,
            name: name.to_owned(),
            scope,
            created_by: principal.account_id(),
            created_at: now,
            revoked_at: None,
            revoked_by: None,
        },
    })
}

pub(crate) async fn list(
    pool: &PgPool,
    principal: &sessions::Principal,
    after: Option<Uuid>,
    limit: u32,
) -> Result<TokenPage, StaffError> {
    principal.require(Permission::ManageTokens)?;
    if limit == 0 || limit > MAX_TOKEN_PAGE_LIMIT {
        return Err(StaffError::InvalidInput);
    }

    let fetch_limit = i64::from(limit) + 1;
    let rows = match after {
        Some(cursor) => sqlx::query(
            "SELECT id, name, scope, created_by, created_at, revoked_at, revoked_by
                 FROM fhost.api_tokens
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
            "SELECT id, name, scope, created_by, created_at, revoked_at, revoked_by
                 FROM fhost.api_tokens
                 ORDER BY id ASC
                 LIMIT $1",
        )
        .bind(fetch_limit)
        .fetch_all(pool)
        .await
        .map_err(|_| StaffError::Unavailable)?,
    };

    let mut tokens = Vec::with_capacity(rows.len().min(limit as usize));
    let mut has_more = false;
    for (idx, row) in rows.into_iter().enumerate() {
        if idx == limit as usize {
            has_more = true;
            break;
        }
        let scope_str: String = row.get("scope");
        let scope =
            TokenScope::try_from(scope_str.as_str()).map_err(|_| StaffError::Unavailable)?;
        tokens.push(TokenSummary {
            id: row.get("id"),
            name: row.get("name"),
            scope,
            created_by: row.get("created_by"),
            created_at: row.get("created_at"),
            revoked_at: row.get("revoked_at"),
            revoked_by: row.get("revoked_by"),
        });
    }
    let next_after = if has_more {
        tokens.last().map(|t| t.id)
    } else {
        None
    };

    Ok(TokenPage { tokens, next_after })
}

pub(crate) async fn revoke(
    pool: &PgPool,
    principal: &sessions::Principal,
    token_id: Uuid,
) -> Result<(), StaffError> {
    principal.require(Permission::ManageTokens)?;

    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    let (actor_role, now) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !actor_role.allows(Permission::ManageTokens) {
        return Err(StaffError::Forbidden);
    }

    let row = sqlx::query(
        "SELECT revoked_at
         FROM fhost.api_tokens
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(token_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    let Some(row) = row else {
        return Err(StaffError::NotFound);
    };
    let already_revoked: Option<DateTime<Utc>> = row.get("revoked_at");
    if already_revoked.is_none() {
        sqlx::query(
            "UPDATE fhost.api_tokens
             SET revoked_at = $2, revoked_by = $3
             WHERE id = $1",
        )
        .bind(token_id)
        .bind(now)
        .bind(principal.account_id())
        .execute(&mut *tx)
        .await
        .map_err(|_| StaffError::Unavailable)?;

        audit::append(
            &mut tx,
            AuditEvent::new(
                AuditActor::Staff(principal.account_id()),
                token_id,
                AuditAction::TokenRevoke,
                AuditReason::Administration,
            ),
        )
        .await?;
    }

    tx.commit().await.map_err(|_| StaffError::Unavailable)?;
    Ok(())
}

pub(crate) async fn verify_fetch(pool: &PgPool, bearer: &str) -> Result<Uuid, StaffError> {
    let Some(hex) = bearer.strip_prefix(TOKEN_PREFIX) else {
        return Err(StaffError::Unauthenticated);
    };
    let Some(mut raw) = sessions::decode_hex_32(hex) else {
        return Err(StaffError::Unauthenticated);
    };
    let verifier_hash = sessions::sha256_bytes(&raw);
    raw.zeroize();

    let token_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id
         FROM fhost.api_tokens
         WHERE verifier_hash = $1
           AND scope = 'fetch'
           AND revoked_at IS NULL",
    )
    .bind(verifier_hash.as_slice())
    .fetch_optional(pool)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    token_id.ok_or(StaffError::Unauthenticated)
}
