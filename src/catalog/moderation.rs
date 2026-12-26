use std::{
    fmt,
    time::{Duration, SystemTime},
};

use sqlx::{
    Postgres, Row, Transaction,
    types::chrono::{DateTime, Utc},
};
use uuid::Uuid;

use super::{
    Catalog, Error,
    facts::{DbFacts, decode_facts},
    nsfw,
    publish::lock_digest,
    scan::{self, Cleared},
};
use crate::{
    staff::{
        Permission, Principal, Role, StaffError,
        audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
        sessions,
    },
    storage::StoreError,
};

/// Maximum finite investigation hold duration accepted for moderation actions (10 years).
pub const MAX_HOLD_DURATION_SECONDS: u64 = 3650 * 86_400;

const RESTORE_ATTEMPTS: usize = 8;

/// Finite investigation hold deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldDeadline {
    At(DateTime<Utc>),
    DurationSeconds(u64),
}

/// Typed staff moderation actions resolved strictly via opaque subject or restriction UUIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    RemoveLink {
        subject_id: Uuid,
        reason: AuditReason,
    },
    Quarantine {
        subject_id: Uuid,
        reason: AuditReason,
        hold: Option<HoldDeadline>,
    },
    Ban {
        subject_id: Uuid,
        reason: AuditReason,
    },
    SetHold {
        subject_id: Uuid,
        deadline: HoldDeadline,
        reason: AuditReason,
    },
    Restore {
        restriction_id: Uuid,
        reason: AuditReason,
    },
}

/// Summary returned after applying a moderation action. Contains only opaque IDs and states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub subject_id: Uuid,
    pub restriction_id: Option<Uuid>,
    pub link_restricted: Option<bool>,
    pub digest_blocked: bool,
    pub hold_until: Option<DateTime<Utc>>,
    pub visible_links_remaining: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModerationError {
    InvalidInput,
    Unauthenticated,
    Forbidden,
    NotFound,
    NoPresentGeneration,
    NoActiveHold,
    PurgePending,
    /// An unresolved hold or protected operation vetoes a purge.
    Protected,
    // Why a release of blocked malware was refused.
    NoScanner,
    ScannerUnavailable,
    SignaturesStale,
    ScanLimit,
    StillInfected,
    BytesGone,
    // Why a recheck of blocked malware was refused.
    NotMalware,
    CopyStored,
    /// A copy that is not stored: being uploaded or removed.
    CopyPending,
    OtherBlock,
    /// The score rule of migration 0019 refused the change.
    NotScored,
    NotUnchecked,
    Conflict,
    Absent,
    Integrity,
    Unavailable,
}

impl fmt::Display for ModerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "moderation: invalid input",
            Self::Unauthenticated => "moderation: unauthenticated",
            Self::Forbidden => "moderation: forbidden",
            Self::NotFound => "moderation: target not found",
            Self::NoPresentGeneration => "moderation: no present ordinary generation for hold",
            Self::NoActiveHold => "moderation: no active hold to release",
            Self::PurgePending => "moderation: pending purge prevents unblocking digest",
            Self::Protected => "moderation: hold or protected operation prevents purge",
            Self::NoScanner => "moderation: no scanner is configured",
            Self::ScannerUnavailable => "moderation: scanner unavailable",
            Self::SignaturesStale => "moderation: scanner signatures are out of date",
            Self::ScanLimit => "moderation: file exceeds the scan limits",
            Self::StillInfected => "moderation: still detected as malware",
            Self::BytesGone => "moderation: stored bytes are gone",
            Self::NotMalware => "moderation: content is not blocked as malware",
            Self::CopyStored => "moderation: a copy is still stored",
            Self::CopyPending => "moderation: a copy is being uploaded or removed",
            Self::OtherBlock => "moderation: another block is on the content",
            Self::NotScored => "moderation: content has not passed NSFW scoring",
            Self::NotUnchecked => "moderation: content is not in the unchecked list",
            Self::Conflict => "moderation: concurrent state conflict",
            Self::Absent => "moderation: backing object absent",
            Self::Integrity => "moderation: backing object integrity check failed",
            Self::Unavailable => "moderation: catalog or storage unavailable",
        })
    }
}

impl std::error::Error for ModerationError {}

impl From<StaffError> for ModerationError {
    fn from(err: StaffError) -> Self {
        match err {
            StaffError::Unauthenticated => Self::Unauthenticated,
            StaffError::Forbidden => Self::Forbidden,
            StaffError::NotFound => Self::NotFound,
            StaffError::InvalidInput => Self::InvalidInput,
            _ => Self::Unavailable,
        }
    }
}

impl From<sqlx::Error> for ModerationError {
    fn from(err: sqlx::Error) -> Self {
        match err
            .as_database_error()
            .and_then(|db_err| db_err.code())
            .as_deref()
        {
            Some("23505" | "40001") => Self::Conflict,
            Some("ZS002") => Self::NotScored,
            _ => Self::Unavailable,
        }
    }
}

impl From<Error> for ModerationError {
    fn from(err: Error) -> Self {
        match err {
            Error::Conflict => Self::Conflict,
            Error::Absent => Self::Absent,
            Error::Integrity => Self::Integrity,
            Error::NotFound => Self::NotFound,
            Error::Input => Self::InvalidInput,
            _ => Self::Unavailable,
        }
    }
}

impl From<StoreError> for ModerationError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Absent => Self::Absent,
            StoreError::Integrity | StoreError::InvalidRange => Self::Integrity,
            _ => Self::Unavailable,
        }
    }
}

fn validate_hold_pre(deadline: HoldDeadline) -> Result<(), ModerationError> {
    if let HoldDeadline::DurationSeconds(secs) = deadline
        && (secs == 0 || secs > MAX_HOLD_DURATION_SECONDS)
    {
        return Err(ModerationError::InvalidInput);
    }
    Ok(())
}

pub(crate) fn resolve_hold_timestamp(
    deadline: HoldDeadline,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ModerationError> {
    let max_hold = SystemTime::from(now)
        .checked_add(Duration::from_secs(MAX_HOLD_DURATION_SECONDS))
        .map(DateTime::<Utc>::from)
        .ok_or(ModerationError::InvalidInput)?;

    let target = match deadline {
        HoldDeadline::At(ts) => ts,
        HoldDeadline::DurationSeconds(secs) => {
            if secs == 0 || secs > MAX_HOLD_DURATION_SECONDS {
                return Err(ModerationError::InvalidInput);
            }
            SystemTime::from(now)
                .checked_add(Duration::from_secs(secs))
                .map(DateTime::<Utc>::from)
                .ok_or(ModerationError::InvalidInput)?
        }
    };
    if target <= now || target > max_hold {
        return Err(ModerationError::InvalidInput);
    }
    Ok(target)
}

pub(crate) async fn resolve_digest_subject_unlocked(
    tx: &mut Transaction<'_, Postgres>,
    subject_id: Uuid,
) -> Result<([u8; 32], Uuid), ModerationError> {
    let row: Option<(Vec<u8>, Uuid)> = sqlx::query_as(
        "SELECT p.digest, p.subject_id
         FROM fhost.payloads p
         WHERE p.subject_id = $1
         UNION ALL
         SELECT p.digest, p.subject_id
         FROM fhost.links l
         JOIN fhost.payloads p ON p.digest = l.digest
         WHERE l.subject_id = $1
         LIMIT 1",
    )
    .bind(subject_id)
    .fetch_optional(&mut **tx)
    .await?;

    let Some((digest_vec, payload_subject_id)) = row else {
        return Err(ModerationError::NotFound);
    };
    let digest: [u8; 32] = digest_vec
        .try_into()
        .map_err(|_| ModerationError::Integrity)?;
    Ok((digest, payload_subject_id))
}

pub(crate) async fn lock_digest_mod(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<(), ModerationError> {
    lock_digest(tx, digest).await.map_err(ModerationError::from)
}

/// Checks whether a digest currently has a pending purge.
///
/// Must be called under the digest lock (`lock_digest`). The column is set and cleared
/// with the `fhost.purges` row, only in `catalog::purge`.
pub(super) async fn has_pending_purge_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<bool, ModerationError> {
    let pending: bool =
        sqlx::query_scalar("SELECT purge_pending FROM fhost.payloads WHERE digest = $1")
            .bind(digest.as_slice())
            .fetch_one(&mut **tx)
            .await?;
    Ok(pending)
}

async fn recompute_link_restricted_tx(
    tx: &mut Transaction<'_, Postgres>,
    link_id: &str,
) -> Result<bool, ModerationError> {
    let restricted: bool = sqlx::query_scalar(
        "UPDATE fhost.links
         SET restricted = EXISTS (
             SELECT 1 FROM fhost.restrictions r
             WHERE r.link_id = $1 AND r.scope = 'link' AND r.lifted_at IS NULL
         )
         WHERE id = $1
         RETURNING restricted",
    )
    .bind(link_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(restricted)
}

pub(super) async fn recompute_payload_blocked_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<bool, ModerationError> {
    let blocked: bool = sqlx::query_scalar(
        "UPDATE fhost.payloads
         SET blocked = EXISTS (
             SELECT 1 FROM fhost.restrictions r
             WHERE r.digest = $1 AND r.scope = 'digest' AND r.lifted_at IS NULL
         )
         WHERE digest = $1
         RETURNING blocked",
    )
    .bind(digest.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    Ok(blocked)
}

async fn apply_hold_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
    requested_hold: DateTime<Utc>,
) -> Result<(DateTime<Utc>, bool), ModerationError> {
    let gen_row: Option<(Uuid, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT g.generation, g.hold_until
         FROM fhost.payloads p
         JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
         WHERE p.digest = $1 AND g.state = 'present' AND g.zone = 'ordinary'
         FOR UPDATE OF g",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut **tx)
    .await?;

    let Some((gen_id, prev_hold)) = gen_row else {
        return Err(ModerationError::NoPresentGeneration);
    };

    let new_hold: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE fhost.generations
         SET hold_until = GREATEST(COALESCE(hold_until, $2), $2)
         WHERE generation = $1
         RETURNING hold_until",
    )
    .bind(gen_id)
    .bind(requested_hold)
    .fetch_one(&mut **tx)
    .await?;

    let changed = prev_hold != Some(new_hold);
    Ok((new_hold, changed))
}

async fn current_hold_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<Option<DateTime<Utc>>, ModerationError> {
    let hold: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT g.hold_until
         FROM fhost.payloads p
         JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
         WHERE p.digest = $1 AND g.state = 'present' AND g.zone = 'ordinary'",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .flatten();
    Ok(hold)
}

async fn visible_links_remaining_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
    now: DateTime<Utc>,
) -> Result<bool, ModerationError> {
    let visible: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM fhost.payloads p
             JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
             JOIN fhost.links l ON l.digest = p.digest
             WHERE p.digest = $1
               AND NOT p.blocked
               AND g.state = 'present'
               AND g.zone = 'ordinary'
               AND NOT l.restricted
               AND l.state = 'active'
               AND (l.expires_at IS NULL OR l.expires_at > $2)
               AND NOT EXISTS (
                   SELECT 1 FROM fhost.restrictions r
                   WHERE r.lifted_at IS NULL
                     AND ((r.scope = 'link' AND r.link_id = l.id)
                       OR (r.scope = 'digest' AND r.digest = p.digest))
               )
         )",
    )
    .bind(digest.as_slice())
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;
    Ok(visible)
}

pub(super) async fn insert_digest_restriction_tx(
    tx: &mut Transaction<'_, Postgres>,
    kind: &str,
    digest: [u8; 32],
    reason: AuditReason,
    actor_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(Uuid, bool), ModerationError> {
    // A block by staff withdraws an earlier allowance and removes any review mark.
    let withdrawn = sqlx::query(
        "UPDATE fhost.media_scores SET allowed_at = NULL
         WHERE digest = $1 AND allowed_at IS NOT NULL",
    )
    .bind(digest.as_slice())
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1;
    sqlx::query("DELETE FROM fhost.reviews WHERE digest = $1")
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await?;
    let new_id = Uuid::new_v4();
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO fhost.restrictions (
             id, scope, source, kind, digest, link_id, canonical_name, extension,
             reason, created_by_kind, created_by, created_at
         )
         VALUES ($1, 'digest', 'manual', $2, $3, NULL, NULL, NULL, $4, 'staff', $5, $6)
         ON CONFLICT (digest, kind) WHERE lifted_at IS NULL AND scope = 'digest'
         DO NOTHING
         RETURNING id",
    )
    .bind(new_id)
    .bind(kind)
    .bind(digest.as_slice())
    .bind(reason.as_str())
    .bind(actor_id)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(id) = inserted {
        return Ok((id, true));
    }

    let existing: Uuid = sqlx::query_scalar(
        "SELECT id FROM fhost.restrictions
         WHERE digest = $1 AND scope = 'digest' AND kind = $2 AND lifted_at IS NULL",
    )
    .bind(digest.as_slice())
    .bind(kind)
    .fetch_one(&mut **tx)
    .await?;
    Ok((existing, withdrawn))
}

async fn check_generation_facts_tx(
    tx: &mut Transaction<'_, Postgres>,
    generation: Uuid,
    coarse_kind: Option<&str>,
) -> Result<(), ModerationError> {
    let row = sqlx::query(
        "SELECT revision, byte_kind, byte_class, media_kind, media_width, media_height, media_duration_ms
         FROM fhost.generation_facts
         WHERE generation = $1
         FOR SHARE",
    )
    .bind(generation)
    .fetch_optional(&mut **tx)
    .await?;

    let db_facts = match row {
        Some(row) => DbFacts {
            revision: row.try_get("revision")?,
            byte_kind: row.try_get("byte_kind")?,
            byte_class: row.try_get("byte_class")?,
            media_kind: row.try_get("media_kind")?,
            media_width: row.try_get("media_width")?,
            media_height: row.try_get("media_height")?,
            media_duration_ms: row.try_get("media_duration_ms")?,
        },
        None => DbFacts {
            revision: None,
            byte_kind: None,
            byte_class: None,
            media_kind: None,
            media_width: None,
            media_height: None,
            media_duration_ms: None,
        },
    };
    decode_facts(coarse_kind, db_facts).map_err(ModerationError::from)?;
    Ok(())
}

/// Restricts one link. The caller holds the digest lock and has revalidated the actor.
pub(crate) async fn remove_link_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    subject_id: Uuid,
    reason: AuditReason,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    let link_row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id, canonical_name, extension
         FROM fhost.links
         WHERE subject_id = $1 AND digest = $2
         FOR UPDATE",
    )
    .bind(subject_id)
    .bind(digest.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let Some((link_id, canonical_name, extension)) = link_row else {
        return Err(ModerationError::NotFound);
    };

    // Mark elapsed link expired while keeping its restriction scope active.
    sqlx::query(
        "UPDATE fhost.links
         SET state = 'expired'
         WHERE id = $1 AND state = 'active' AND expires_at IS NOT NULL AND expires_at <= $2",
    )
    .bind(&link_id)
    .bind(now)
    .execute(&mut **tx)
    .await?;

    let new_id = Uuid::new_v4();
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO fhost.restrictions (
             id, scope, source, kind, digest, link_id, canonical_name, extension,
             reason, created_by_kind, created_by, created_at
         )
         VALUES ($1, 'link', 'manual', 'link_remove', $2, $3, $4, $5, $6, 'staff', $7, $8)
         ON CONFLICT (link_id, kind) WHERE lifted_at IS NULL AND scope = 'link'
         DO NOTHING
         RETURNING id",
    )
    .bind(new_id)
    .bind(digest.as_slice())
    .bind(&link_id)
    .bind(&canonical_name)
    .bind(&extension)
    .bind(reason.as_str())
    .bind(actor_id)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;

    let (restriction_id, changed) = if let Some(id) = inserted {
        (id, true)
    } else {
        let existing: Uuid = sqlx::query_scalar(
            "SELECT id FROM fhost.restrictions
             WHERE link_id = $1 AND scope = 'link' AND kind = 'link_remove' AND lifted_at IS NULL",
        )
        .bind(&link_id)
        .fetch_one(&mut **tx)
        .await?;
        (existing, false)
    };

    let link_restricted = recompute_link_restricted_tx(tx, &link_id).await?;
    let digest_blocked = recompute_payload_blocked_tx(tx, digest).await?;
    let hold_until = current_hold_tx(tx, digest).await?;
    let visible_links_remaining = visible_links_remaining_tx(tx, digest, now).await?;

    if changed {
        audit::append(
            tx,
            AuditEvent::new(
                AuditActor::Staff(actor_id),
                subject_id,
                AuditAction::LinkRemove,
                reason,
            ),
        )
        .await?;
    }

    Ok(Outcome {
        subject_id,
        restriction_id: Some(restriction_id),
        link_restricted: Some(link_restricted),
        digest_blocked,
        hold_until,
        visible_links_remaining,
    })
}

/// Quarantines a digest. The caller holds the digest lock and has revalidated the actor.
pub(crate) async fn quarantine_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    payload_subject_id: Uuid,
    reason: AuditReason,
    hold: Option<HoldDeadline>,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    lock_score_tx(tx, digest).await?;
    let mut hold_changed = false;
    let hold_until = if let Some(deadline) = hold {
        let requested = resolve_hold_timestamp(deadline, now)?;
        let (resulting_hold, changed) = apply_hold_tx(tx, digest, requested).await?;
        hold_changed = changed;
        Some(resulting_hold)
    } else {
        current_hold_tx(tx, digest).await?
    };

    let (restriction_id, inserted) =
        insert_digest_restriction_tx(tx, "quarantine", digest, reason, actor_id, now).await?;

    let digest_blocked = recompute_payload_blocked_tx(tx, digest).await?;
    let visible_links_remaining = visible_links_remaining_tx(tx, digest, now).await?;

    if inserted || hold_changed {
        audit::append(
            tx,
            AuditEvent::new(
                AuditActor::Staff(actor_id),
                payload_subject_id,
                AuditAction::ContentQuarantine,
                reason,
            ),
        )
        .await?;
    }

    Ok(Outcome {
        subject_id: payload_subject_id,
        restriction_id: Some(restriction_id),
        link_restricted: None,
        digest_blocked,
        hold_until,
        visible_links_remaining,
    })
}

/// Bans a digest. The caller holds the digest lock and has revalidated the actor.
pub(crate) async fn ban_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    payload_subject_id: Uuid,
    reason: AuditReason,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    let (restriction_id, inserted) =
        insert_digest_restriction_tx(tx, "ban", digest, reason, actor_id, now).await?;

    let digest_blocked = recompute_payload_blocked_tx(tx, digest).await?;
    let hold_until = current_hold_tx(tx, digest).await?;
    let visible_links_remaining = visible_links_remaining_tx(tx, digest, now).await?;

    if inserted {
        audit::append(
            tx,
            AuditEvent::new(
                AuditActor::Staff(actor_id),
                payload_subject_id,
                AuditAction::ContentBan,
                reason,
            ),
        )
        .await?;
    }

    Ok(Outcome {
        subject_id: payload_subject_id,
        restriction_id: Some(restriction_id),
        link_restricted: None,
        digest_blocked,
        hold_until,
        visible_links_remaining,
    })
}

/// Extends the investigation hold. The caller holds the digest lock and has revalidated the actor.
pub(crate) async fn set_hold_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    payload_subject_id: Uuid,
    deadline: HoldDeadline,
    reason: AuditReason,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    let requested = resolve_hold_timestamp(deadline, now)?;
    let (hold_until, _) = apply_hold_tx(tx, digest, requested).await?;

    let digest_blocked: bool =
        sqlx::query_scalar("SELECT blocked FROM fhost.payloads WHERE digest = $1")
            .bind(digest.as_slice())
            .fetch_one(&mut **tx)
            .await?;
    let visible_links_remaining = visible_links_remaining_tx(tx, digest, now).await?;

    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::Staff(actor_id),
            payload_subject_id,
            AuditAction::HoldSet,
            reason,
        ),
    )
    .await?;

    Ok(Outcome {
        subject_id: payload_subject_id,
        restriction_id: None,
        link_restricted: None,
        digest_blocked,
        hold_until: Some(hold_until),
        visible_links_remaining,
    })
}

/// Ends every active hold on the digest's stored copies, including replaced ones, and nothing
/// else. The caller holds the digest and generation locks, has revalidated an admin and read `now` after those locks.
pub(crate) async fn release_hold_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    payload_subject_id: Uuid,
    reason: AuditReason,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    let released = sqlx::query(
        "UPDATE fhost.generations SET hold_until = NULL
         WHERE digest = $1 AND state <> 'absent' AND hold_until > $2",
    )
    .bind(digest.as_slice())
    .bind(now)
    .execute(&mut **tx)
    .await?;
    if released.rows_affected() == 0 {
        return Err(ModerationError::NoActiveHold);
    }

    let digest_blocked: bool =
        sqlx::query_scalar("SELECT blocked FROM fhost.payloads WHERE digest = $1")
            .bind(digest.as_slice())
            .fetch_one(&mut **tx)
            .await?;
    let visible_links_remaining = visible_links_remaining_tx(tx, digest, now).await?;

    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::Staff(actor_id),
            payload_subject_id,
            AuditAction::HoldRelease,
            reason,
        ),
    )
    .await?;

    Ok(Outcome {
        subject_id: payload_subject_id,
        restriction_id: None,
        link_restricted: None,
        digest_blocked,
        hold_until: None,
        visible_links_remaining,
    })
}

/// Generation identity, size and digest that restore must verify in storage, and whether
/// it must also scan them.
pub(crate) type Verification = (Uuid, u64, [u8; 32], bool);
/// A passed [`Verification`], with the clean scan if one was wanted.
pub(crate) type Checked = (Verification, Option<Cleared>);

pub(crate) enum RestoreStep {
    /// Nothing was changed; roll back, verify outside SQL locks and run again.
    Verify(Verification),
    Done(Outcome),
}

/// Locks the score row, which comes directly after the scan row and before links.
async fn lock_score_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<(), ModerationError> {
    sqlx::query("SELECT 1 FROM fhost.media_scores WHERE digest = $1 FOR UPDATE")
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Lifts one restriction. The caller holds the digest lock and has revalidated the actor.
pub(crate) async fn restore_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_role: Role,
    restriction_id: Uuid,
    digest: [u8; 32],
    reason: AuditReason,
    verified: &[Checked],
) -> Result<RestoreStep, ModerationError> {
    // A release writes the scan row, which comes before links and restrictions.
    sqlx::query("SELECT 1 FROM fhost.scans WHERE digest = $1 FOR UPDATE")
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await?;
    lock_score_tx(tx, digest).await?;
    let r_row = sqlx::query(
        "SELECT r.scope, r.source, r.kind, r.link_id, r.lifted_at,
                p.subject_id AS payload_subject_id,
                p.generation AS payload_generation,
                p.size AS payload_size,
                p.kind AS payload_kind,
                p.blocked AS payload_blocked
         FROM fhost.restrictions r
         JOIN fhost.payloads p ON p.digest = r.digest
         WHERE r.id = $1 AND r.digest = $2
         FOR UPDATE OF r",
    )
    .bind(restriction_id)
    .bind(digest.as_slice())
    .fetch_optional(&mut **tx)
    .await?;

    let Some(r_row) = r_row else {
        return Err(ModerationError::NotFound);
    };

    let scope: String = r_row.get("scope");
    let source: String = r_row.get("source");
    let link_id: Option<String> = r_row.get("link_id");
    let lifted_at: Option<DateTime<Utc>> = r_row.get("lifted_at");
    let payload_subject_id: Uuid = r_row.get("payload_subject_id");
    let payload_generation: Option<Uuid> = r_row.get("payload_generation");
    let payload_size: Option<i64> = r_row.get("payload_size");
    let payload_kind: Option<String> = r_row.get("payload_kind");
    let payload_blocked: bool = r_row.get("payload_blocked");

    if lifted_at.is_some() {
        return Err(ModerationError::Conflict);
    }
    // Of the scanner's blocks, an nsfw one is lifted like a manual one; malware only by an
    // admin and after a fresh scan.
    let kind: String = r_row.get("kind");
    let nsfw = source == "scanner" && kind == "nsfw";
    let malware = source == "scanner" && kind == "malware";
    if source != "manual" && !nsfw && !(malware && actor_role.allows(Permission::Purge)) {
        return Err(ModerationError::Forbidden);
    }
    // Lifting the ban that an admin-only purge left is admin only too.
    if scope == "digest"
        && !actor_role.allows(Permission::Purge)
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM fhost.purges WHERE digest = $1)",
        )
        .bind(digest.as_slice())
        .fetch_one(&mut **tx)
        .await?
    {
        return Err(ModerationError::Forbidden);
    }
    if scope == "digest" && has_pending_purge_tx(tx, digest).await? {
        return Err(ModerationError::PurgePending);
    }

    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;

    // Lock link rows before generation row to respect lock order.
    let (audit_subject_id, any_unblocked_unexpired_link) = if scope == "link" {
        let target_link_id = link_id.as_deref().ok_or(ModerationError::Integrity)?;
        let link_row = sqlx::query(
            "SELECT subject_id, state, expires_at
             FROM fhost.links
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(target_link_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ModerationError::Integrity)?;

        let link_subject_id: Uuid = link_row.get("subject_id");
        let state: String = link_row.get("state");
        let expires_at: Option<DateTime<Utc>> = link_row.get("expires_at");
        let is_unexpired = state == "active" && expires_at.is_none_or(|exp| exp > now);

        let other_link_restriction: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM fhost.restrictions r
                 WHERE r.link_id = $1 AND r.scope = 'link' AND r.id <> $2 AND r.lifted_at IS NULL
             )",
        )
        .bind(target_link_id)
        .bind(restriction_id)
        .fetch_one(&mut **tx)
        .await?;

        let any_digest_restriction: bool = payload_blocked
            || sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (
                     SELECT 1 FROM fhost.restrictions r
                     WHERE r.digest = $1 AND r.scope = 'digest' AND r.lifted_at IS NULL
                 )",
            )
            .bind(digest.as_slice())
            .fetch_one(&mut **tx)
            .await?;

        (
            link_subject_id,
            is_unexpired && !other_link_restriction && !any_digest_restriction,
        )
    } else {
        let link_rows = sqlx::query(
            "SELECT id, state, expires_at, restricted
             FROM fhost.links
             WHERE digest = $1
             ORDER BY id
             FOR UPDATE",
        )
        .bind(digest.as_slice())
        .fetch_all(&mut **tx)
        .await?;

        let other_digest_restriction: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM fhost.restrictions r
                 WHERE r.digest = $1 AND r.scope = 'digest' AND r.id <> $2 AND r.lifted_at IS NULL
             )",
        )
        .bind(digest.as_slice())
        .bind(restriction_id)
        .fetch_one(&mut **tx)
        .await?;

        let mut any_live_unrestricted = false;
        if !other_digest_restriction {
            for lr in link_rows {
                let lid: String = lr.get("id");
                let state: String = lr.get("state");
                let expires_at: Option<DateTime<Utc>> = lr.get("expires_at");
                let restricted_flag: bool = lr.get("restricted");
                if state == "active" && expires_at.is_none_or(|exp| exp > now) && !restricted_flag {
                    let active_link_r: bool = sqlx::query_scalar(
                        "SELECT EXISTS (
                             SELECT 1 FROM fhost.restrictions r
                             WHERE r.link_id = $1 AND r.scope = 'link' AND r.lifted_at IS NULL
                         )",
                    )
                    .bind(&lid)
                    .fetch_one(&mut **tx)
                    .await?;
                    if !active_link_r {
                        any_live_unrestricted = true;
                        break;
                    }
                }
            }
        }
        (payload_subject_id, any_live_unrestricted)
    };

    let present_gen: Option<(Uuid, i64)> = if let Some(gen_id) = payload_generation {
        sqlx::query_as(
            "SELECT generation, size
             FROM fhost.generations
             WHERE generation = $1 AND digest = $2 AND state = 'present' AND zone = 'ordinary'
             FOR UPDATE",
        )
        .bind(gen_id)
        .bind(digest.as_slice())
        .fetch_optional(&mut **tx)
        .await?
    } else {
        None
    };

    // A release needs the bytes, whether or not a link would show them.
    if malware && present_gen.is_none() {
        return Err(ModerationError::BytesGone);
    }
    if (malware || any_unblocked_unexpired_link)
        && let Some((gen_id, gen_size)) = present_gen
    {
        let expected_size = u64::try_from(gen_size)
            .ok()
            .filter(|&s| s > 0 && payload_size == Some(gen_size))
            .ok_or(ModerationError::Integrity)?;
        check_generation_facts_tx(tx, gen_id, payload_kind.as_deref()).await?;

        let needed = (gen_id, expected_size, digest, malware);
        let Some((_, cleared)) = verified.iter().find(|(done, _)| *done == needed) else {
            return Ok(RestoreStep::Verify(needed));
        };
        if let Some(cleared) = cleared
            && !scan::record_release_tx(tx, cleared).await?
        {
            return Err(ModerationError::Conflict);
        }
    }

    // Mark elapsed links expired before removing the final restriction flag.
    if scope == "link" {
        let target_link_id = link_id.as_deref().ok_or(ModerationError::Integrity)?;
        sqlx::query(
            "UPDATE fhost.links
             SET state = 'expired'
             WHERE id = $1 AND state = 'active' AND expires_at IS NOT NULL AND expires_at <= $2",
        )
        .bind(target_link_id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE fhost.links
             SET state = 'expired'
             WHERE digest = $1 AND state = 'active' AND expires_at IS NOT NULL AND expires_at <= $2",
        )
        .bind(digest.as_slice())
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }

    let updated = sqlx::query(
        "UPDATE fhost.restrictions
         SET lifted_by_kind = 'staff',
             lifted_by = $2,
             lifted_at = $3,
             lift_reason = $4
         WHERE id = $1 AND lifted_at IS NULL",
    )
    .bind(restriction_id)
    .bind(actor_id)
    .bind(now)
    .bind(reason.as_str())
    .execute(&mut **tx)
    .await?;

    if updated.rows_affected() != 1 {
        return Err(ModerationError::Conflict);
    }

    let link_restricted = if let Some(target_link_id) = link_id.as_deref() {
        Some(recompute_link_restricted_tx(tx, target_link_id).await?)
    } else {
        None
    };
    let digest_blocked = recompute_payload_blocked_tx(tx, digest).await?;
    let hold_until = current_hold_tx(tx, digest).await?;
    let visible_links_remaining = visible_links_remaining_tx(tx, digest, now).await?;
    // Or the job would block it again.
    if nsfw {
        allow_digest_tx(tx, digest, now).await?;
    }
    if !digest_blocked {
        nsfw::note_unscored_tx(tx, digest).await?;
    }

    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::Staff(actor_id),
            audit_subject_id,
            AuditAction::RestrictionRestore,
            reason,
        ),
    )
    .await?;

    Ok(RestoreStep::Done(Outcome {
        subject_id: audit_subject_id,
        restriction_id: Some(restriction_id),
        link_restricted,
        digest_blocked,
        hold_until,
        visible_links_remaining,
    }))
}

/// Allows the content whatever it scores; whether that is new.
async fn allow_digest_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
    now: DateTime<Utc>,
) -> Result<bool, ModerationError> {
    let allowed = sqlx::query(
        "INSERT INTO fhost.media_scores AS s (digest, allowed_at) VALUES ($1, $2)
         ON CONFLICT (digest) DO UPDATE SET allowed_at = $2 WHERE s.allowed_at IS NULL",
    )
    .bind(digest.as_slice())
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(allowed.rows_affected() == 1)
}

/// Allows the content and lifts its nsfw block, with the checks of a restore. No other
/// block is touched. The caller holds what [`restore_tx`] asks for.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn allow_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_role: Role,
    digest: [u8; 32],
    payload_subject_id: Uuid,
    reason: AuditReason,
    now: DateTime<Utc>,
    verified: &[Checked],
) -> Result<RestoreStep, ModerationError> {
    let block: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM fhost.restrictions
         WHERE digest = $1 AND scope = 'digest' AND kind = 'nsfw' AND lifted_at IS NULL",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let (outcome, changed) = match block {
        Some(block) => {
            let step = restore_tx(tx, actor_id, actor_role, block, digest, reason, verified);
            match step.await? {
                RestoreStep::Done(outcome) => (outcome, true),
                verify => return Ok(verify),
            }
        }
        None => {
            let changed = allow_digest_tx(tx, digest, now).await?;
            let outcome = Outcome {
                subject_id: payload_subject_id,
                restriction_id: None,
                link_restricted: None,
                digest_blocked: recompute_payload_blocked_tx(tx, digest).await?,
                hold_until: current_hold_tx(tx, digest).await?,
                visible_links_remaining: visible_links_remaining_tx(tx, digest, now).await?,
            };
            (outcome, changed)
        }
    };
    if changed {
        audit::append(
            tx,
            AuditEvent::new(
                AuditActor::Staff(actor_id),
                payload_subject_id,
                AuditAction::NsfwAllow,
                reason,
            ),
        )
        .await?;
    }
    Ok(RestoreStep::Done(outcome))
}

/// Whether blocked malware may be forgotten, so that the next upload of it is scanned: it
/// is the only block, no copy is stored to release instead, and a scanner is required. The
/// caller holds the digest lock.
pub(crate) async fn check_recheckable_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<(), ModerationError> {
    let (malware, other): (bool, bool) = sqlx::query_as(
        "SELECT coalesce(bool_or(kind = 'malware'), false),
                coalesce(bool_or(kind <> 'malware'), false)
         FROM fhost.restrictions
         WHERE digest = $1 AND scope = 'digest' AND lifted_at IS NULL",
    )
    .bind(digest.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    if !malware {
        return Err(ModerationError::NotMalware);
    }
    if has_pending_purge_tx(tx, digest).await? {
        return Err(ModerationError::PurgePending);
    }
    if other {
        return Err(ModerationError::OtherBlock);
    }
    let (stored, pending, scanned): (bool, bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM fhost.generations
                        WHERE digest = $1 AND state = 'present'),
                EXISTS (SELECT 1 FROM fhost.generations
                        WHERE digest = $1 AND state <> 'absent'),
                coalesce((SELECT virus FROM fhost.scan_policies
                          ORDER BY revision DESC LIMIT 1), false)",
    )
    .bind(digest.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    if stored {
        return Err(ModerationError::CopyStored);
    }
    if pending {
        return Err(ModerationError::CopyPending);
    }
    if !scanned {
        return Err(ModerationError::NoScanner);
    }
    Ok(())
}

/// Lifts the malware block of bytes that are gone and forgets what was found of them, so
/// that nothing but a new scan can publish them. The caller holds the digest lock, the scan
/// row and the links, has revalidated an admin and has passed [`check_recheckable_tx`].
pub(crate) async fn recheck_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    payload_subject_id: Uuid,
    reason: AuditReason,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    let restriction_id: Uuid = sqlx::query_scalar(
        "UPDATE fhost.restrictions
         SET lifted_by_kind = 'staff', lifted_by = $2, lifted_at = $3, lift_reason = $4
         WHERE digest = $1 AND scope = 'digest' AND kind = 'malware' AND lifted_at IS NULL
         RETURNING id",
    )
    .bind(digest.as_slice())
    .bind(actor_id)
    .bind(now)
    .bind(reason.as_str())
    .fetch_one(&mut **tx)
    .await?;
    // The whole row: an earlier clean result would publish the next upload unscanned.
    sqlx::query("DELETE FROM fhost.scans WHERE digest = $1")
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE fhost.links SET state = 'expired'
         WHERE digest = $1 AND state = 'active' AND expires_at IS NOT NULL AND expires_at <= $2",
    )
    .bind(digest.as_slice())
    .bind(now)
    .execute(&mut **tx)
    .await?;
    let digest_blocked = recompute_payload_blocked_tx(tx, digest).await?;
    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::Staff(actor_id),
            payload_subject_id,
            AuditAction::MalwareRecheck,
            reason,
        ),
    )
    .await?;
    Ok(Outcome {
        subject_id: payload_subject_id,
        restriction_id: Some(restriction_id),
        link_restricted: None,
        digest_blocked,
        hold_until: None,
        visible_links_remaining: false,
    })
}

/// Marks an unchecked file as reviewed for its current check failures.
/// The caller holds the digest, scan, score, link, and generation locks and has revalidated
/// a moderator or admin.
pub(crate) async fn review_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    payload_subject_id: Uuid,
    reason: AuditReason,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    let (scan_failure, nsfw_failure) = crate::staff::impact::unchecked_failures_tx(tx, digest)
        .await?
        .ok_or(ModerationError::NotUnchecked)?;

    sqlx::query(
        "INSERT INTO fhost.reviews (digest, scan_failure, nsfw_failure, reviewed_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (digest) DO UPDATE
         SET scan_failure = excluded.scan_failure,
             nsfw_failure = excluded.nsfw_failure,
             reviewed_at = excluded.reviewed_at",
    )
    .bind(digest.as_slice())
    .bind(scan_failure.as_deref())
    .bind(nsfw_failure.as_deref())
    .bind(now)
    .execute(&mut **tx)
    .await?;

    let hold_until = current_hold_tx(tx, digest).await?;
    let visible_links_remaining = visible_links_remaining_tx(tx, digest, now).await?;

    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::Staff(actor_id),
            payload_subject_id,
            AuditAction::ContentReview,
            reason,
        ),
    )
    .await?;

    Ok(Outcome {
        subject_id: payload_subject_id,
        restriction_id: None,
        link_restricted: None,
        digest_blocked: false,
        hold_until,
        visible_links_remaining,
    })
}

impl Catalog {
    /// Applies a typed moderation action using opaque target IDs (`subject_id` or restriction UUID).
    ///
    /// Lock order: `actor/session -> digest lock -> restriction/link/generation rows`.
    /// Storage verification for restore visibility transitions runs outside SQL locks,
    /// then pointer, restrictions, deadline, and authorization are rechecked under lock.
    pub async fn apply_action(
        &self,
        principal: &Principal,
        action: Action,
    ) -> Result<Outcome, ModerationError> {
        principal.require(Permission::Moderate)?;

        match action {
            Action::RemoveLink { subject_id, reason } => {
                self.apply_remove_link(principal, subject_id, reason).await
            }
            Action::Quarantine {
                subject_id,
                reason,
                hold,
            } => {
                self.apply_quarantine(principal, subject_id, reason, hold)
                    .await
            }
            Action::Ban { subject_id, reason } => {
                self.apply_ban(principal, subject_id, reason).await
            }
            Action::SetHold {
                subject_id,
                deadline,
                reason,
            } => {
                self.apply_set_hold(principal, subject_id, deadline, reason)
                    .await
            }
            Action::Restore {
                restriction_id,
                reason,
            } => self.apply_restore(principal, restriction_id, reason).await,
        }
    }

    async fn apply_remove_link(
        &self,
        principal: &Principal,
        subject_id: Uuid,
        reason: AuditReason,
    ) -> Result<Outcome, ModerationError> {
        let mut tx = self.pool.begin().await?;
        let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
        if !role.allows(Permission::Moderate) {
            return Err(ModerationError::Forbidden);
        }

        let digest_vec: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT digest FROM fhost.links WHERE subject_id = $1")
                .bind(subject_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(digest_vec) = digest_vec else {
            return Err(ModerationError::NotFound);
        };
        let digest: [u8; 32] = digest_vec
            .try_into()
            .map_err(|_| ModerationError::Integrity)?;

        lock_digest_mod(&mut tx, digest).await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;

        let outcome = remove_link_tx(
            &mut tx,
            principal.account_id(),
            digest,
            subject_id,
            reason,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn apply_quarantine(
        &self,
        principal: &Principal,
        subject_id: Uuid,
        reason: AuditReason,
        hold: Option<HoldDeadline>,
    ) -> Result<Outcome, ModerationError> {
        if let Some(deadline) = hold {
            validate_hold_pre(deadline)?;
        }

        let mut tx = self.pool.begin().await?;
        let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
        if !role.allows(Permission::Moderate) {
            return Err(ModerationError::Forbidden);
        }

        let (digest, payload_subject_id) =
            resolve_digest_subject_unlocked(&mut tx, subject_id).await?;
        lock_digest_mod(&mut tx, digest).await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;

        let outcome = quarantine_tx(
            &mut tx,
            principal.account_id(),
            digest,
            payload_subject_id,
            reason,
            hold,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn apply_ban(
        &self,
        principal: &Principal,
        subject_id: Uuid,
        reason: AuditReason,
    ) -> Result<Outcome, ModerationError> {
        let mut tx = self.pool.begin().await?;
        let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
        if !role.allows(Permission::Moderate) {
            return Err(ModerationError::Forbidden);
        }

        let (digest, payload_subject_id) =
            resolve_digest_subject_unlocked(&mut tx, subject_id).await?;
        lock_digest_mod(&mut tx, digest).await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;

        let outcome = ban_tx(
            &mut tx,
            principal.account_id(),
            digest,
            payload_subject_id,
            reason,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn apply_set_hold(
        &self,
        principal: &Principal,
        subject_id: Uuid,
        deadline: HoldDeadline,
        reason: AuditReason,
    ) -> Result<Outcome, ModerationError> {
        validate_hold_pre(deadline)?;

        let mut tx = self.pool.begin().await?;
        let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
        if !role.allows(Permission::Moderate) {
            return Err(ModerationError::Forbidden);
        }

        let (digest, payload_subject_id) =
            resolve_digest_subject_unlocked(&mut tx, subject_id).await?;
        lock_digest_mod(&mut tx, digest).await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;

        let outcome = set_hold_tx(
            &mut tx,
            principal.account_id(),
            digest,
            payload_subject_id,
            deadline,
            reason,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn apply_restore(
        &self,
        principal: &Principal,
        restriction_id: Uuid,
        reason: AuditReason,
    ) -> Result<Outcome, ModerationError> {
        let mut verified = Vec::new();

        for _ in 0..RESTORE_ATTEMPTS {
            let mut tx = self.pool.begin().await?;
            scan::queue_for_restore_tx(&mut tx, &[restriction_id]).await?;
            let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
            if !role.allows(Permission::Moderate) {
                return Err(ModerationError::Forbidden);
            }

            let digest_vec: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT digest FROM fhost.restrictions WHERE id = $1")
                    .bind(restriction_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            let Some(digest_vec) = digest_vec else {
                return Err(ModerationError::NotFound);
            };
            let digest: [u8; 32] = digest_vec
                .try_into()
                .map_err(|_| ModerationError::Integrity)?;

            lock_digest_mod(&mut tx, digest).await?;

            match restore_tx(
                &mut tx,
                principal.account_id(),
                role,
                restriction_id,
                digest,
                reason,
                &verified,
            )
            .await?
            {
                RestoreStep::Verify(needed) => {
                    // Release all SQL locks before verifying generation bytes in storage.
                    tx.rollback().await?;
                    verified.push(self.verify_generation_for_restore(needed).await?);
                }
                RestoreStep::Done(outcome) => {
                    tx.commit().await?;
                    self.queue_scoring();
                    return Ok(outcome);
                }
            }
        }

        Err(ModerationError::Conflict)
    }

    /// Runs outside SQL locks.
    pub(crate) async fn verify_generation_for_restore(
        &self,
        needed: Verification,
    ) -> Result<Checked, ModerationError> {
        let (generation, size, digest, scan) = needed;
        tokio::time::timeout(
            self.limits.total,
            self.store.verify(generation, size, digest),
        )
        .await
        .unwrap_or(Err(StoreError::Unavailable))
        .map_err(|error| match error {
            StoreError::Absent if scan => ModerationError::BytesGone,
            error => error.into(),
        })?;
        let cleared = match scan {
            true => Some(self.scan_for_release(needed).await?),
            false => None,
        };
        Ok((needed, cleared))
    }
}
