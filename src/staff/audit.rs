use sqlx::{
    PgPool, Postgres, Row, Transaction,
    types::chrono::{DateTime, Utc},
};
use uuid::Uuid;

use super::{Permission, Principal, StaffError, sessions};

/// Maximum number of audit events returned in one page.
pub const MAX_AUDIT_PAGE_LIMIT: u32 = 100;

/// Actions a moderator may see; account and token administration is admin-only.
const MODERATOR_ACTIONS: &[AuditAction] = &[
    AuditAction::NetworkBlock,
    AuditAction::NetworkUnblock,
    AuditAction::AttributionRead,
    AuditAction::AttributionScrub,
    AuditAction::LinkRemove,
    AuditAction::ContentQuarantine,
    AuditAction::ContentBan,
    AuditAction::HoldSet,
    AuditAction::HoldRelease,
    AuditAction::RestrictionRestore,
    AuditAction::ContentPurge,
    AuditAction::MalwareBlock,
    AuditAction::NsfwBlock,
    AuditAction::NsfwAllow,
    AuditAction::MalwareRecheck,
    AuditAction::ContentReview,
    AuditAction::ContentPreview,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditActor {
    System,
    Staff(Uuid),
}

impl AuditActor {
    pub const fn kind_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Staff(_) => "staff",
        }
    }

    pub const fn id(self) -> Option<Uuid> {
        match self {
            Self::System => None,
            Self::Staff(id) => Some(id),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    StaffBootstrap,
    AccountCreate,
    AccountUpdate,
    TokenIssue,
    TokenRevoke,
    NetworkBlock,
    NetworkUnblock,
    AttributionRead,
    AttributionScrub,
    LinkRemove,
    ContentQuarantine,
    ContentBan,
    HoldSet,
    HoldRelease,
    RestrictionRestore,
    ContentPurge,
    /// A scan found malware; the system is the actor.
    MalwareBlock,
    /// The NSFW check blocked a stored file; the system is the actor.
    NsfwBlock,
    NsfwAllow,
    MalwareRecheck,
    ContentReview,
    ContentPreview,
}

impl AuditAction {
    pub const ALL: [Self; 22] = [
        Self::StaffBootstrap,
        Self::AccountCreate,
        Self::AccountUpdate,
        Self::TokenIssue,
        Self::TokenRevoke,
        Self::NetworkBlock,
        Self::NetworkUnblock,
        Self::AttributionRead,
        Self::AttributionScrub,
        Self::LinkRemove,
        Self::ContentQuarantine,
        Self::ContentBan,
        Self::HoldSet,
        Self::HoldRelease,
        Self::RestrictionRestore,
        Self::ContentPurge,
        Self::MalwareBlock,
        Self::NsfwBlock,
        Self::NsfwAllow,
        Self::MalwareRecheck,
        Self::ContentReview,
        Self::ContentPreview,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaffBootstrap => "staff_bootstrap",
            Self::AccountCreate => "account_create",
            Self::AccountUpdate => "account_update",
            Self::TokenIssue => "token_issue",
            Self::TokenRevoke => "token_revoke",
            Self::NetworkBlock => "network_block",
            Self::NetworkUnblock => "network_unblock",
            Self::AttributionRead => "attribution_read",
            Self::AttributionScrub => "attribution_scrub",
            Self::LinkRemove => "link_remove",
            Self::ContentQuarantine => "content_quarantine",
            Self::ContentBan => "content_ban",
            Self::HoldSet => "hold_set",
            Self::HoldRelease => "hold_release",
            Self::RestrictionRestore => "restriction_restore",
            Self::ContentPurge => "content_purge",
            Self::MalwareBlock => "malware_block",
            Self::NsfwBlock => "nsfw_block",
            Self::NsfwAllow => "nsfw_allow",
            Self::MalwareRecheck => "malware_recheck",
            Self::ContentReview => "content_review",
            Self::ContentPreview => "content_preview",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditReason {
    Bootstrap,
    Administration,
    PolicyViolation,
    Abuse,
    Spam,
    Malware,
    Nsfw,
    Copyright,
    Investigation,
    FalsePositive,
    OperatorRequest,
    RetentionCutoff,
}

impl AuditReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::Administration => "administration",
            Self::PolicyViolation => "policy_violation",
            Self::Abuse => "abuse",
            Self::Spam => "spam",
            Self::Malware => "malware",
            Self::Nsfw => "nsfw",
            Self::Copyright => "copyright",
            Self::Investigation => "investigation",
            Self::FalsePositive => "false_positive",
            Self::OperatorRequest => "operator_request",
            Self::RetentionCutoff => "retention_cutoff",
        }
    }
}

impl TryFrom<&str> for AuditReason {
    type Error = StaffError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "bootstrap" => Ok(Self::Bootstrap),
            "administration" => Ok(Self::Administration),
            "policy_violation" => Ok(Self::PolicyViolation),
            "abuse" => Ok(Self::Abuse),
            "spam" => Ok(Self::Spam),
            "malware" => Ok(Self::Malware),
            "nsfw" => Ok(Self::Nsfw),
            "copyright" => Ok(Self::Copyright),
            "investigation" => Ok(Self::Investigation),
            "false_positive" => Ok(Self::FalsePositive),
            "operator_request" => Ok(Self::OperatorRequest),
            "retention_cutoff" => Ok(Self::RetentionCutoff),
            _ => Err(StaffError::InvalidInput),
        }
    }
}

/// Structured, immutable audit event written with PostgreSQL server time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEvent {
    pub actor: AuditActor,
    pub subject_id: Uuid,
    pub action: AuditAction,
    pub reason: AuditReason,
}

impl AuditEvent {
    pub const fn new(
        actor: AuditActor,
        subject_id: Uuid,
        action: AuditAction,
        reason: AuditReason,
    ) -> Self {
        Self {
            actor,
            subject_id,
            action,
            reason,
        }
    }
}

/// Persisted structured audit record including database sequence and server timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: i64,
    pub occurred_at: DateTime<Utc>,
    pub actor: AuditActor,
    pub subject_id: Uuid,
    pub action: AuditAction,
    pub reason: AuditReason,
}

/// Appends an immutable structured audit event inside an active database transaction.
///
/// Server time is assigned by PostgreSQL (`clock_timestamp()`) inside the transaction.
pub async fn append(
    tx: &mut Transaction<'_, Postgres>,
    event: AuditEvent,
) -> Result<(), StaffError> {
    sqlx::query(
        "INSERT INTO fhost.staff_audit (actor_kind, actor_id, subject_id, action, reason)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(event.actor.kind_str())
    .bind(event.actor.id())
    .bind(event.subject_id)
    .bind(event.action.as_str())
    .bind(event.reason.as_str())
    .execute(&mut **tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;

    Ok(())
}

/// One audit event as listed to staff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub occurred_at: DateTime<Utc>,
    pub actor_kind: String,
    pub actor_id: Option<Uuid>,
    pub actor_name: Option<String>,
    pub subject_id: Uuid,
    pub action: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPage {
    pub events: Vec<AuditEntry>,
    pub next_before: Option<i64>,
}

fn audit_page(rows: Vec<sqlx::postgres::PgRow>, limit: u32) -> AuditPage {
    let has_more = rows.len() > limit as usize;
    let events: Vec<AuditEntry> = rows
        .into_iter()
        .take(limit as usize)
        .map(|row| AuditEntry {
            seq: row.get("seq"),
            occurred_at: row.get("occurred_at"),
            actor_kind: row.get("actor_kind"),
            actor_id: row.get("actor_id"),
            actor_name: row.get("actor_name"),
            subject_id: row.get("subject_id"),
            action: row.get("action"),
            reason: row.get("reason"),
        })
        .collect();
    let next_before = events.last().filter(|_| has_more).map(|e| e.seq);
    AuditPage {
        events,
        next_before,
    }
}

/// Returns newest-first audit events visible to the principal's current role.
pub async fn list(
    pool: &PgPool,
    principal: &Principal,
    before: Option<i64>,
    subject: Option<Uuid>,
    limit: u32,
) -> Result<AuditPage, StaffError> {
    if limit == 0 || limit > MAX_AUDIT_PAGE_LIMIT {
        return Err(StaffError::InvalidInput);
    }
    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !role.allows(Permission::Moderate) {
        return Err(StaffError::Forbidden);
    }
    let visible: Vec<&str> = MODERATOR_ACTIONS.iter().map(|a| a.as_str()).collect();
    let rows = sqlx::query(
        "SELECT a.seq, a.occurred_at, a.actor_kind, a.actor_id, sa.name AS actor_name,
                a.subject_id, a.action, a.reason
         FROM fhost.staff_audit a
         LEFT JOIN fhost.staff_accounts sa ON sa.id = a.actor_id
         WHERE ($1::bigint IS NULL OR a.seq < $1)
           AND ($2::uuid IS NULL OR a.subject_id = $2)
           AND ($3 OR a.action = ANY($4))
         ORDER BY a.seq DESC
         LIMIT $5",
    )
    .bind(before)
    .bind(subject)
    .bind(role.allows(Permission::ManageAccounts))
    .bind(visible)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;
    tx.commit().await.map_err(|_| StaffError::Unavailable)?;

    Ok(audit_page(rows, limit))
}

/// Returns newest-first audit events for a file, all its links, and its restrictions.
pub async fn file_history(
    pool: &PgPool,
    principal: &Principal,
    subject: Uuid,
    before: Option<i64>,
    limit: u32,
) -> Result<AuditPage, StaffError> {
    if limit == 0 || limit > MAX_AUDIT_PAGE_LIMIT {
        return Err(StaffError::InvalidInput);
    }
    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !role.allows(Permission::Moderate) {
        return Err(StaffError::Forbidden);
    }
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest FROM fhost.payloads WHERE subject_id = $1
         UNION ALL
         SELECT digest FROM fhost.links WHERE subject_id = $1
         LIMIT 1",
    )
    .bind(subject)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?
    .ok_or(StaffError::NotFound)?;

    let visible: Vec<&str> = MODERATOR_ACTIONS.iter().map(|a| a.as_str()).collect();
    let rows = sqlx::query(
        "WITH subjects AS (
             SELECT subject_id AS id FROM fhost.payloads WHERE digest = $1
             UNION
             SELECT subject_id AS id FROM fhost.links WHERE digest = $1
             UNION
             SELECT id FROM fhost.restrictions WHERE digest = $1
         )
         SELECT a.seq, a.occurred_at, a.actor_kind, a.actor_id, sa.name AS actor_name,
                a.subject_id, a.action, a.reason
         FROM fhost.staff_audit a
         LEFT JOIN fhost.staff_accounts sa ON sa.id = a.actor_id
         WHERE a.subject_id = ANY(ARRAY(SELECT id FROM subjects))
           AND ($2::bigint IS NULL OR a.seq < $2)
           AND ($3 OR a.action = ANY($4))
         ORDER BY a.seq DESC
         LIMIT $5",
    )
    .bind(digest)
    .bind(before)
    .bind(role.allows(Permission::ManageAccounts))
    .bind(visible)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;
    tx.commit().await.map_err(|_| StaffError::Unavailable)?;

    Ok(audit_page(rows, limit))
}
