//! Staff file inspection and the preview/confirm path for moderation actions.
//!
//! A preview stores a single-use confirmation bound to the staff session, the typed request,
//! its reason and a fingerprint of the affected rows. Apply takes, in order, the actor/session,
//! confirmation, IP policy, digest (ascending bytes), link and generation locks, resolves the
//! selection again and refuses to run unless the fingerprint is unchanged.

use std::{collections::HashMap, fmt};

use sqlx::{
    PgPool, Postgres, QueryBuilder, Row, Transaction,
    postgres::PgRow,
    types::chrono::{DateTime, Utc},
};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use super::{
    Permission, Principal, Role, StaffError,
    audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
    sessions,
};
use crate::catalog::{
    Attribution, Catalog, ConfirmedPurge, HoldDeadline, ModerationError, Outcome, attribution,
    moderation::{self, Checked, RestoreStep},
    purge, scan,
};
use crate::names;

/// Maximum explicit or network-resolved targets in one atomic batch.
pub const MAX_SELECTION: usize = 100;
/// Maximum rows returned in one inspection page, and aliases listed by one preview.
pub const MAX_FILE_PAGE_LIMIT: u32 = 100;

const CONFIRMATION_SECONDS: i32 = 300;
/// Each pass verifies every generation it found it needs, so a few passes always settle.
const APPLY_ATTEMPTS: usize = 8;

/// Stored operation, reason, resolved hold, impact fingerprint and expiry.
type StoredConfirmation = (
    String,
    String,
    Option<DateTime<Utc>>,
    Vec<u8>,
    DateTime<Utc>,
);

/// Confirmable operations. Add a variant here to put another operation behind a preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    RemoveLink,
    Quarantine,
    Ban,
    SetHold,
    /// Ends an active hold early. Admin only.
    ReleaseHold,
    Restore,
    /// Irreversible and admin only.
    Purge,
    /// Allows content whatever it scores, and lifts its nsfw block.
    Allow,
    /// Forgets that bytes which are gone were detected as malware. Admin only.
    Recheck,
    /// Marks an unchecked file as reviewed for its current check failures.
    Review,
}

impl ActionKind {
    const ALL: [Self; 10] = [
        Self::RemoveLink,
        Self::Quarantine,
        Self::Ban,
        Self::SetHold,
        Self::ReleaseHold,
        Self::Restore,
        Self::Purge,
        Self::Allow,
        Self::Recheck,
        Self::Review,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RemoveLink => "remove_link",
            Self::Quarantine => "quarantine",
            Self::Ban => "ban",
            Self::SetHold => "set_hold",
            Self::ReleaseHold => "release_hold",
            Self::Restore => "restore",
            Self::Purge => "purge",
            Self::Allow => "allow",
            Self::Recheck => "recheck",
            Self::Review => "review",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }

    /// The restriction a network selection skips because the link already carries it.
    const fn restriction_kind(self) -> Option<&'static str> {
        match self {
            Self::RemoveLink => Some("link_remove"),
            Self::Quarantine => Some("quarantine"),
            Self::Ban => Some("ban"),
            Self::SetHold
            | Self::ReleaseHold
            | Self::Restore
            | Self::Purge
            | Self::Allow
            | Self::Recheck
            | Self::Review => None,
        }
    }

    const fn permission(self) -> Permission {
        match self {
            Self::Purge => Permission::Purge,
            Self::ReleaseHold => Permission::ReleaseHold,
            Self::Recheck => Permission::ReleaseMalware,
            _ => Permission::Moderate,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Link or content subject IDs; restriction IDs for [`ActionKind::Restore`].
    Ids(Vec<Uuid>),
    /// Links attributed to a network ban.
    Network(Uuid),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    kind: ActionKind,
    selection: Selection,
    hold: Option<HoldDeadline>,
}

impl Request {
    pub fn new(
        kind: ActionKind,
        mut selection: Selection,
        hold: Option<HoldDeadline>,
    ) -> Result<Self, ActionError> {
        match &mut selection {
            Selection::Ids(ids) => {
                if ids.is_empty() || ids.len() > MAX_SELECTION {
                    return Err(ActionError::InvalidSelection);
                }
                ids.sort_unstable();
                ids.dedup();
            }
            Selection::Network(_) if kind.restriction_kind().is_none() => {
                return Err(ActionError::InvalidTarget);
            }
            Selection::Network(_) => {}
        }
        let hold_allowed = match kind {
            ActionKind::Quarantine => true,
            ActionKind::SetHold => hold.is_some(),
            _ => hold.is_none(),
        };
        if !hold_allowed {
            return Err(ActionError::InvalidTarget);
        }
        Ok(Self {
            kind,
            selection,
            hold,
        })
    }

    /// Canonical stored form: apply must present exactly the previewed request.
    fn operation(&self) -> String {
        let selection = match &self.selection {
            Selection::Ids(ids) => {
                let ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
                format!("ids:{}", ids.join(","))
            }
            Selection::Network(id) => format!("network:{id}"),
        };
        let hold = match self.hold {
            None => "none".to_owned(),
            Some(HoldDeadline::At(at)) => format!("at:{}", at.timestamp_micros()),
            Some(HoldDeadline::DurationSeconds(secs)) => format!("seconds:{secs}"),
        };
        format!("{} {selection} {hold}", self.kind.as_str())
    }

    fn is_bulk(&self) -> bool {
        match &self.selection {
            Selection::Ids(ids) => ids.len() > 1,
            Selection::Network(_) => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionError {
    InvalidSelection,
    InvalidTarget,
    NothingSelected,
    ConsentRequired,
    /// The request or reason differs from the previewed one.
    Mismatch,
    /// Expired confirmation, or the impact changed.
    Stale,
    /// Used, unknown or foreign confirmation. A request sent twice gets this for the second.
    Used,
    Moderation(ModerationError),
}

impl From<ModerationError> for ActionError {
    fn from(err: ModerationError) -> Self {
        Self::Moderation(err)
    }
}

impl From<StaffError> for ActionError {
    fn from(err: StaffError) -> Self {
        Self::Moderation(err.into())
    }
}

impl From<sqlx::Error> for ActionError {
    fn from(err: sqlx::Error) -> Self {
        Self::Moderation(err.into())
    }
}

impl From<crate::catalog::Error> for ActionError {
    fn from(err: crate::catalog::Error) -> Self {
        Self::Moderation(err.into())
    }
}

/// A link as shown to staff; never carries digests or storage identifiers.
#[derive(Clone, PartialEq, Eq)]
pub struct Alias {
    pub subject: Uuid,
    pub content_subject: Uuid,
    pub id: String,
    pub extension: String,
    pub canonical_name: String,
    pub state: String,
    pub restricted: bool,
    pub expires_at: Option<DateTime<Utc>>,
    /// `<type>/<code>`, unless the link is an older or imported one.
    pub short: Option<String>,
}

/// The public ID and names are a capability and a filename: never in diagnostics.
impl fmt::Debug for Alias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alias")
            .field("subject", &self.subject)
            .field("content_subject", &self.content_subject)
            .field("id", &"[REDACTED]")
            .field("extension", &"[REDACTED]")
            .field("canonical_name", &"[REDACTED]")
            .field("state", &self.state)
            .field("restricted", &self.restricted)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn alias(row: &PgRow) -> Alias {
    Alias {
        subject: row.get("subject_id"),
        content_subject: row.get("content_subject"),
        id: row.get("id"),
        extension: row.get("extension"),
        canonical_name: row.get("canonical_name"),
        state: row.get("state"),
        restricted: row.get("restricted"),
        expires_at: row.get("expires_at"),
        short: row
            .get::<Option<String>, _>("short_code")
            .map(|code| format!("{}/{code}", names::short_kind(row.get("extension")))),
    }
}

/// What a previewed action would touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Affected {
    /// Link, content or restriction IDs the batch will act on.
    pub targets: Vec<Uuid>,
    /// First [`MAX_FILE_PAGE_LIMIT`] affected aliases.
    pub aliases: Vec<Alias>,
    pub alias_count: i64,
    /// The network selection holds more links than one batch.
    pub more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deadlines {
    /// Exact hold this action requests.
    pub hold_until: Option<DateTime<Utc>>,
    /// Holds currently protecting each affected content subject.
    pub content: Vec<(Uuid, Option<DateTime<Utc>>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    pub confirmation: Uuid,
    pub expires_at: DateTime<Utc>,
    pub affected: Affected,
    pub scope: &'static str,
    pub reversible: bool,
    /// Lasts until explicitly lifted.
    pub permanent: bool,
    pub rename_bypass: bool,
    pub irreversible: Vec<&'static str>,
    pub deadlines: Deadlines,
    pub future_uploads: &'static str,
    pub requires_bulk_consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Target {
    // Field order makes batches run in digest order.
    digest: [u8; 32],
    link_id: Option<String>,
    subject: Uuid,
}

struct Selected {
    targets: Vec<Target>,
    more: bool,
}

/// Locked, re-resolved state of a request.
struct Locked {
    selected: Selected,
    digests: Vec<Vec<u8>>,
    /// Affected links are these IDs plus every alias of `alias_digests`.
    link_ids: Vec<String>,
    alias_digests: Vec<Vec<u8>>,
    fingerprint: Vec<u8>,
}

fn digest_of(bytes: Vec<u8>) -> Result<[u8; 32], ModerationError> {
    bytes.try_into().map_err(|_| ModerationError::Integrity)
}

async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    request: &Request,
    attribution_days: u32,
) -> Result<Selected, ActionError> {
    let mut targets = Vec::new();
    let mut more = false;
    match (&request.selection, request.kind) {
        (Selection::Network(ban_id), kind) => {
            let restriction = kind.restriction_kind().ok_or(ActionError::InvalidTarget)?;
            let now = clock(tx).await?;
            let mut links = attribution::network_selection_tx(
                tx,
                *ban_id,
                restriction,
                attribution_days,
                now,
                MAX_SELECTION as i64 + 1,
            )
            .await?
            .ok_or(ModerationError::NotFound)?;
            more = links.len() > MAX_SELECTION;
            links.truncate(MAX_SELECTION);
            for link in links {
                let (subject, link_id) = if kind == ActionKind::RemoveLink {
                    (link.link_subject, Some(link.link_id))
                } else {
                    (link.content_subject, None)
                };
                targets.push(Target {
                    digest: digest_of(link.digest)?,
                    link_id,
                    subject,
                });
            }
        }
        (Selection::Ids(ids), ActionKind::RemoveLink) => {
            let rows: Vec<(Vec<u8>, String, Uuid)> = sqlx::query_as(
                "SELECT digest, id, subject_id FROM fhost.links WHERE subject_id = ANY($1)",
            )
            .bind(ids)
            .fetch_all(&mut **tx)
            .await?;
            if rows.len() != ids.len() {
                return Err(ModerationError::NotFound.into());
            }
            for (digest, link_id, subject) in rows {
                targets.push(Target {
                    digest: digest_of(digest)?,
                    link_id: Some(link_id),
                    subject,
                });
            }
        }
        (Selection::Ids(ids), ActionKind::Restore) => {
            let rows: Vec<(Vec<u8>, Option<String>, Uuid)> = sqlx::query_as(
                "SELECT digest, link_id, id FROM fhost.restrictions WHERE id = ANY($1)",
            )
            .bind(ids)
            .fetch_all(&mut **tx)
            .await?;
            if rows.len() != ids.len() {
                return Err(ModerationError::NotFound.into());
            }
            for (digest, link_id, subject) in rows {
                targets.push(Target {
                    digest: digest_of(digest)?,
                    link_id,
                    subject,
                });
            }
        }
        (Selection::Ids(ids), _) => {
            for id in ids {
                let (digest, subject) =
                    moderation::resolve_digest_subject_unlocked(tx, *id).await?;
                targets.push(Target {
                    digest,
                    link_id: None,
                    subject,
                });
            }
        }
    }
    targets.sort();
    targets.dedup();
    if targets.is_empty() {
        return Err(ActionError::NothingSelected);
    }
    Ok(Selected { targets, more })
}

async fn clock(tx: &mut Transaction<'_, Postgres>) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await
}

/// Takes the digest, link and generation locks, then resolves and checks the selection again.
/// The caller already holds the actor, confirmation and IP policy locks.
async fn lock_impact(
    tx: &mut Transaction<'_, Postgres>,
    request: &Request,
    role: Role,
    attribution_days: u32,
) -> Result<Locked, ActionError> {
    let observed = resolve(tx, request, attribution_days).await?;
    let mut ordered: Vec<[u8; 32]> = observed.targets.iter().map(|t| t.digest).collect();
    ordered.dedup();
    for digest in &ordered {
        moderation::lock_digest_mod(tx, *digest).await?;
    }
    let digests: Vec<Vec<u8>> = ordered.iter().map(|d| d.to_vec()).collect();
    // These write scan rows (or fingerprint them), which come before links.
    if matches!(
        request.kind,
        ActionKind::Restore | ActionKind::Allow | ActionKind::Recheck | ActionKind::Review
    ) {
        sqlx::query(
            "SELECT digest FROM fhost.scans WHERE digest = ANY($1) ORDER BY digest FOR UPDATE",
        )
        .bind(&digests)
        .execute(&mut **tx)
        .await?;
    }
    // Then score rows, also before links.
    sqlx::query(
        "SELECT digest FROM fhost.media_scores WHERE digest = ANY($1) ORDER BY digest FOR UPDATE",
    )
    .bind(&digests)
    .execute(&mut **tx)
    .await?;
    sqlx::query("SELECT id FROM fhost.links WHERE digest = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&digests)
        .execute(&mut **tx)
        .await?;
    // A release ends holds on replaced copies too, so it locks every copy, not only the current.
    let releasing = request.kind == ActionKind::ReleaseHold;
    sqlx::query(if releasing {
        "SELECT generation FROM fhost.generations
         WHERE digest = ANY($1) AND state <> 'absent'
         ORDER BY digest, generation FOR UPDATE"
    } else {
        "SELECT g.generation FROM fhost.payloads p
         JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
         WHERE p.digest = ANY($1)
         ORDER BY p.digest FOR UPDATE OF g"
    })
    .bind(&digests)
    .execute(&mut **tx)
    .await?;

    let selected = resolve(tx, request, attribution_days).await?;
    if selected
        .targets
        .iter()
        .any(|t| !ordered.contains(&t.digest))
    {
        return Err(ActionError::Stale);
    }
    check_preconditions(tx, request, role, &digests).await?;

    let (mut link_ids, mut alias_digests) = (Vec::new(), Vec::new());
    for target in &selected.targets {
        match &target.link_id {
            Some(id) => link_ids.push(id.clone()),
            None => alias_digests.push(target.digest.to_vec()),
        }
    }
    let subjects: Vec<Uuid> = selected.targets.iter().map(|t| t.subject).collect();
    let now = clock(tx).await?;
    let reviewing = request.kind == ActionKind::Review;
    let fingerprint: Vec<u8> = sqlx::query_scalar(
        "SELECT sha256(convert_to(COALESCE(string_agg(line, ';' ORDER BY line COLLATE \"C\"), ''), 'UTF8'))
         FROM (
             SELECT concat_ws('|', 'payload', p.subject_id, p.blocked, p.purge_pending,
                              g.generation, extract(epoch FROM g.hold_until)) AS line
             FROM fhost.payloads p
             LEFT JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
                  AND g.state = 'present' AND g.zone = 'ordinary'
             WHERE p.digest = ANY($1)
             UNION ALL
             SELECT concat_ws('|', 'link', subject_id, state, restricted,
                              extract(epoch FROM expires_at),
                              expires_at IS NULL OR expires_at > $4)
             FROM fhost.links
             WHERE id = ANY($2) OR digest = ANY($3)
             UNION ALL
             SELECT concat_ws('|', 'restriction', id)
             FROM fhost.restrictions
             WHERE lifted_at IS NULL
               AND (link_id = ANY($2) OR (scope = 'digest' AND digest = ANY($1)) OR digest = ANY($3))
             UNION ALL
             SELECT concat_ws('|', 'target', target) FROM unnest($5::uuid[]) AS target
             UNION ALL
             SELECT concat_ws('|', 'hold', generation, extract(epoch FROM hold_until))
             FROM fhost.generations
             WHERE $6 AND digest = ANY($1) AND state <> 'absent' AND hold_until IS NOT NULL
             UNION ALL
             SELECT concat_ws('|', 'review', p.digest,
                              coalesce((SELECT s.failure FROM fhost.scans s WHERE s.digest = p.digest), ''),
                              coalesce((SELECT m.failure FROM fhost.media_scores m WHERE m.digest = p.digest), ''))
             FROM fhost.payloads p
             WHERE $7 AND p.digest = ANY($1)
         ) AS impact",
    )
    .bind(&digests)
    .bind(&link_ids)
    .bind(&alias_digests)
    .bind(now)
    .bind(&subjects)
    .bind(releasing)
    .bind(reviewing)
    .fetch_one(&mut **tx)
    .await?;

    Ok(Locked {
        selected,
        digests,
        link_ids,
        alias_digests,
        fingerprint,
    })
}

async fn check_preconditions(
    tx: &mut Transaction<'_, Postgres>,
    request: &Request,
    role: Role,
    digests: &[Vec<u8>],
) -> Result<(), ActionError> {
    if request.kind == ActionKind::Purge {
        for digest in digests {
            purge::check_purgeable_tx(tx, digest_of(digest.clone())?).await?;
        }
    }
    // As `restore_tx` will judge lifting the block, so that a preview promises no more.
    if request.kind == ActionKind::Allow {
        let (purging, purged): (bool, bool) = sqlx::query_as(
            "SELECT coalesce(bool_or(p.purge_pending), false),
                    coalesce(bool_or(
                        EXISTS (SELECT 1 FROM fhost.purges q WHERE q.digest = p.digest)
                        AND EXISTS (SELECT 1 FROM fhost.restrictions r
                            WHERE r.digest = p.digest AND r.scope = 'digest'
                                AND r.kind = 'nsfw' AND r.lifted_at IS NULL)), false)
             FROM fhost.payloads p WHERE p.digest = ANY($1)",
        )
        .bind(digests)
        .fetch_one(&mut **tx)
        .await?;
        if purged && !role.allows(Permission::Purge) {
            return Err(ModerationError::Forbidden.into());
        }
        if purging {
            return Err(ModerationError::PurgePending.into());
        }
    }
    if request.kind == ActionKind::Recheck {
        for digest in digests {
            moderation::check_recheckable_tx(tx, digest_of(digest.clone())?).await?;
        }
    }
    if request.kind == ActionKind::Review {
        for digest in digests {
            if unchecked_failures_tx(tx, digest_of(digest.clone())?)
                .await?
                .is_none()
            {
                return Err(ModerationError::NotUnchecked.into());
            }
        }
    }
    if let (Selection::Ids(ids), ActionKind::Restore) = (&request.selection, request.kind) {
        let rows: Vec<(bool, String, String, bool, bool)> = sqlx::query_as(
            "SELECT r.lifted_at IS NOT NULL, r.source, r.kind,
                    r.scope = 'digest' AND p.purge_pending,
                    r.scope = 'digest'
                    AND EXISTS (SELECT 1 FROM fhost.purges q WHERE q.digest = r.digest)
             FROM fhost.restrictions r JOIN fhost.payloads p ON p.digest = r.digest
             WHERE r.id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&mut **tx)
        .await?;
        let admin = role.allows(Permission::Purge);
        for (lifted, source, kind, purging, purged) in rows {
            if lifted {
                return Err(ModerationError::Conflict.into());
            }
            let releasable = source == "manual" || kind == "nsfw" || (kind == "malware" && admin);
            if !releasable || (purged && !admin) {
                return Err(ModerationError::Forbidden.into());
            }
            if purging {
                return Err(ModerationError::PurgePending.into());
            }
        }
    }
    if request.kind == ActionKind::ReleaseHold {
        // Its own statement, so the clock it reads follows every lock wait.
        // The same copies whose holds veto a purge.
        let held: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT digest) FROM fhost.generations
             WHERE digest = ANY($1) AND state <> 'absent' AND hold_until > clock_timestamp()",
        )
        .bind(digests)
        .fetch_one(&mut **tx)
        .await?;
        if held != digests.len() as i64 {
            return Err(ModerationError::NoActiveHold.into());
        }
    }
    if request.hold.is_some() {
        let present: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM fhost.payloads p
             JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
             WHERE p.digest = ANY($1) AND g.state = 'present' AND g.zone = 'ordinary'",
        )
        .bind(digests)
        .fetch_one(&mut **tx)
        .await?;
        if present != digests.len() as i64 {
            return Err(ModerationError::NoPresentGeneration.into());
        }
    }
    Ok(())
}

/// Opens a transaction holding the revalidated actor's locks.
async fn staff_tx<'a>(
    pool: &'a PgPool,
    principal: &Principal,
    permission: Permission,
) -> Result<(Transaction<'a, Postgres>, Role), StaffError> {
    principal.require(permission)?;
    let mut tx = pool.begin().await.map_err(|_| StaffError::Unavailable)?;
    let role = actor_role(&mut tx, principal, permission).await?;
    Ok((tx, role))
}

async fn actor_role(
    tx: &mut Transaction<'_, Postgres>,
    principal: &Principal,
    permission: Permission,
) -> Result<Role, StaffError> {
    let (role, _) = sessions::revalidate_actor_tx(tx, principal, false).await?;
    if !role.allows(permission) {
        return Err(StaffError::Forbidden);
    }
    Ok(role)
}

async fn lock_network_policy(tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM fhost.network_policy WHERE id = 1 FOR SHARE")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn audit_attribution(
    tx: &mut Transaction<'_, Postgres>,
    principal: &Principal,
    subject: Uuid,
) -> Result<(), StaffError> {
    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::Staff(principal.account_id()),
            subject,
            AuditAction::AttributionRead,
            AuditReason::Investigation,
        ),
    )
    .await
}

/// Reports the impact of `request` and stores a five-minute single-use confirmation for it.
pub async fn preview(
    catalog: &Catalog,
    principal: &Principal,
    request: &Request,
    reason: AuditReason,
    attribution_days: u32,
) -> Result<Impact, ActionError> {
    let permission = request.kind.permission();
    let (mut tx, role) = staff_tx(catalog.pool(), principal, permission).await?;
    sqlx::query(
        "DELETE FROM fhost.action_confirmations WHERE id IN (
             SELECT id FROM fhost.action_confirmations
             WHERE expires_at <= clock_timestamp()
             LIMIT 100 FOR UPDATE SKIP LOCKED
         )",
    )
    .execute(&mut *tx)
    .await?;
    lock_network_policy(&mut tx).await?;
    let locked = lock_impact(&mut tx, request, role, attribution_days).await?;

    let now = clock(&mut tx).await?;
    let hold_until = request
        .hold
        .map(|deadline| moderation::resolve_hold_timestamp(deadline, now))
        .transpose()?;

    let rows = sqlx::query(
        "SELECT l.subject_id, p.subject_id AS content_subject, l.id, l.extension,
                l.canonical_name, l.state, l.restricted, l.expires_at, l.short_code,
                count(*) OVER () AS total
         FROM fhost.links l JOIN fhost.payloads p ON p.digest = l.digest
         WHERE l.id = ANY($1) OR l.digest = ANY($2)
         ORDER BY l.subject_id
         LIMIT $3",
    )
    .bind(&locked.link_ids)
    .bind(&locked.alias_digests)
    .bind(i64::from(MAX_FILE_PAGE_LIMIT))
    .fetch_all(&mut *tx)
    .await?;
    let alias_count = rows.first().map_or(0, |row| row.get("total"));
    // A release shows the latest deadline it ends, whichever copy carries it.
    let content: Vec<(Uuid, Option<DateTime<Utc>>)> =
        sqlx::query_as(if request.kind == ActionKind::ReleaseHold {
            "SELECT p.subject_id, max(g.hold_until)
         FROM fhost.payloads p
         JOIN fhost.generations g ON g.digest = p.digest AND g.state <> 'absent'
         WHERE p.digest = ANY($1)
         GROUP BY p.subject_id
         ORDER BY p.subject_id"
        } else {
            "SELECT p.subject_id, g.hold_until
         FROM fhost.payloads p
         LEFT JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
              AND g.state = 'present' AND g.zone = 'ordinary'
         WHERE p.digest = ANY($1)
         ORDER BY p.subject_id"
        })
        .bind(&locked.digests)
        .fetch_all(&mut *tx)
        .await?;

    if let Selection::Network(ban_id) = request.selection {
        audit_attribution(&mut tx, principal, ban_id).await?;
    }

    let confirmation = Uuid::new_v4();
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO fhost.action_confirmations
             (id, account_id, session_id, operation, reason, hold_until, impact_hash,
              created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8 + make_interval(secs => $9))
         RETURNING expires_at",
    )
    .bind(confirmation)
    .bind(principal.account_id())
    .bind(principal.session_id())
    .bind(request.operation())
    .bind(reason.as_str())
    .bind(hold_until)
    .bind(&locked.fingerprint)
    .bind(now)
    .bind(f64::from(CONFIRMATION_SECONDS))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let held = hold_until.is_some();
    let (scope, reversible, permanent, rename_bypass, irreversible, future_uploads) =
        match request.kind {
            ActionKind::RemoveLink => (
                "link",
                true,
                true,
                true,
                vec!["expired_links_are_not_revived"],
                "same_name_and_bytes_blocked",
            ),
            ActionKind::Quarantine | ActionKind::Ban => {
                let mut irreversible = vec!["link_expiry_continues"];
                if held {
                    irreversible.push("only_an_admin_can_end_the_hold_early");
                }
                (
                    "digest",
                    true,
                    true,
                    false,
                    irreversible,
                    "identical_bytes_blocked",
                )
            }
            ActionKind::SetHold => (
                "digest",
                false,
                false,
                false,
                vec!["only_an_admin_can_end_the_hold_early"],
                "unchanged",
            ),
            ActionKind::ReleaseHold => (
                "digest",
                false,
                false,
                false,
                vec!["bytes_lose_cleanup_and_purge_protection"],
                "unchanged",
            ),
            ActionKind::Purge => (
                "digest",
                false,
                true,
                false,
                vec!["bytes_and_derivatives_destroyed", "existing_links_retired"],
                "identical_bytes_blocked",
            ),
            ActionKind::Restore => (
                "restriction",
                true,
                false,
                false,
                vec!["expired_links_are_not_revived"],
                "allowed_unless_other_restrictions_remain",
            ),
            // Quarantine takes it back.
            ActionKind::Allow => (
                "digest",
                true,
                true,
                false,
                vec!["expired_links_are_not_revived"],
                "allowed_unless_other_restrictions_remain",
            ),
            ActionKind::Recheck => (
                "digest",
                false,
                false,
                false,
                vec![
                    "detection_record_is_deleted",
                    "unexpired_links_serve_a_clean_reupload",
                ],
                "scanned_again",
            ),
            ActionKind::Review => ("digest", true, false, false, vec![], "unchanged"),
        };

    Ok(Impact {
        confirmation,
        expires_at,
        affected: Affected {
            targets: locked.selected.targets.iter().map(|t| t.subject).collect(),
            aliases: rows.iter().map(alias).collect(),
            alias_count,
            more: locked.selected.more,
        },
        scope,
        reversible,
        permanent,
        rename_bypass,
        irreversible,
        deadlines: Deadlines {
            hold_until,
            content,
        },
        future_uploads,
        requires_bulk_consent: request.is_bulk(),
    })
}

/// The reason for [`ActionError::Used`]. Clients read it as "may have been applied".
pub const CONFIRMATION_USED: &str = "confirmation was already used or is not known any more";

/// The committed result of [`apply`].
#[derive(Debug)]
pub struct Applied {
    pub outcomes: Vec<Outcome>,
    /// Set for a purge, whose bytes [`Catalog::purge`] still has to destroy.
    pub purge: Option<ConfirmedPurge>,
}

/// Applies a previewed request atomically, consuming its confirmation.
pub async fn apply(
    catalog: &Catalog,
    principal: &Principal,
    request: &Request,
    reason: AuditReason,
    confirmation: Uuid,
    confirm_bulk: bool,
    attribution_days: u32,
) -> Result<Applied, ActionError> {
    let mut verified: Vec<Checked> = Vec::new();
    for _ in 0..APPLY_ATTEMPTS {
        let permission = request.kind.permission();
        principal.require(permission)?;
        let mut tx = catalog.pool().begin().await?;
        match (&request.selection, request.kind) {
            (Selection::Ids(ids), ActionKind::Restore) => {
                scan::queue_for_restore_tx(&mut tx, ids).await?;
            }
            // The blocks it will lift.
            (Selection::Ids(ids), ActionKind::Allow) => {
                let blocks: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM fhost.restrictions
                     WHERE scope = 'digest' AND kind = 'nsfw' AND lifted_at IS NULL
                         AND digest IN (
                             SELECT digest FROM fhost.payloads WHERE subject_id = ANY($1)
                             UNION
                             SELECT digest FROM fhost.links WHERE subject_id = ANY($1))",
                )
                .bind(ids)
                .fetch_all(&mut *tx)
                .await?;
                scan::queue_for_restore_tx(&mut tx, &blocks).await?;
            }
            _ => {}
        }
        let role = actor_role(&mut tx, principal, permission).await?;
        let found: Option<StoredConfirmation> = sqlx::query_as(
            "SELECT operation, reason, hold_until, impact_hash, expires_at
             FROM fhost.action_confirmations
             WHERE id = $1 AND account_id = $2 AND session_id = $3 AND consumed_at IS NULL
             FOR UPDATE",
        )
        .bind(confirmation)
        .bind(principal.account_id())
        .bind(principal.session_id())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((operation, stored_reason, hold_until, impact_hash, expires_at)) = found else {
            return Err(ActionError::Used);
        };
        if operation != request.operation() || stored_reason != reason.as_str() {
            return Err(ActionError::Mismatch);
        }
        if request.is_bulk() && !confirm_bulk {
            return Err(ActionError::ConsentRequired);
        }

        lock_network_policy(&mut tx).await?;
        // A target that vanished or changed state since the preview means a fresh preview.
        let locked = match lock_impact(&mut tx, request, role, attribution_days).await {
            Err(
                ActionError::NothingSelected
                | ActionError::Moderation(
                    ModerationError::NotFound
                    | ModerationError::Conflict
                    | ModerationError::NoPresentGeneration
                    | ModerationError::NoActiveHold
                    | ModerationError::PurgePending
                    | ModerationError::Protected
                    | ModerationError::NotUnchecked,
                ),
            ) => return Err(ActionError::Stale),
            other => other?,
        };
        if locked.fingerprint != impact_hash {
            return Err(ActionError::Stale);
        }

        // Both deadlines are decided by the clock read after every lock wait.
        let now = clock(&mut tx).await?;
        if expires_at <= now || hold_until.is_some_and(|deadline| deadline <= now) {
            return Err(ActionError::Stale);
        }
        let hold = hold_until.map(HoldDeadline::At);
        let actor = principal.account_id();
        let mut outcomes = Vec::with_capacity(locked.selected.targets.len());
        let mut needed = Vec::new();
        for target in &locked.selected.targets {
            let Target {
                digest, subject, ..
            } = *target;
            let outcome = match request.kind {
                ActionKind::RemoveLink => {
                    moderation::remove_link_tx(&mut tx, actor, digest, subject, reason, now).await?
                }
                ActionKind::Quarantine => {
                    moderation::quarantine_tx(&mut tx, actor, digest, subject, reason, hold, now)
                        .await?
                }
                ActionKind::Ban => {
                    moderation::ban_tx(&mut tx, actor, digest, subject, reason, now).await?
                }
                ActionKind::Purge => {
                    purge::purge_tx(&mut tx, actor, digest, subject, reason, now).await?
                }
                ActionKind::SetHold => {
                    let deadline = hold.ok_or(ActionError::InvalidTarget)?;
                    moderation::set_hold_tx(&mut tx, actor, digest, subject, deadline, reason, now)
                        .await?
                }
                ActionKind::ReleaseHold => {
                    moderation::release_hold_tx(&mut tx, actor, digest, subject, reason, now)
                        .await?
                }
                ActionKind::Restore => {
                    match moderation::restore_tx(
                        &mut tx, actor, role, subject, digest, reason, &verified,
                    )
                    .await?
                    {
                        RestoreStep::Verify(verification) => {
                            needed.push(verification);
                            continue;
                        }
                        RestoreStep::Done(outcome) => outcome,
                    }
                }
                ActionKind::Allow => {
                    match moderation::allow_tx(
                        &mut tx, actor, role, digest, subject, reason, now, &verified,
                    )
                    .await?
                    {
                        RestoreStep::Verify(verification) => {
                            needed.push(verification);
                            continue;
                        }
                        RestoreStep::Done(outcome) => outcome,
                    }
                }
                ActionKind::Recheck => {
                    moderation::recheck_tx(&mut tx, actor, digest, subject, reason, now).await?
                }
                ActionKind::Review => {
                    moderation::review_tx(&mut tx, actor, digest, subject, reason, now).await?
                }
            };
            outcomes.push(outcome);
        }

        if !needed.is_empty() {
            // Release all SQL locks, including the confirmation, before touching storage.
            tx.rollback().await?;
            // shortcut: release scans run one after another inside the confirmation's five
            // minutes and each one's lease; release large files one at a time if it bites.
            needed.sort_unstable();
            needed.dedup();
            for verification in needed {
                verified.push(catalog.verify_generation_for_restore(verification).await?);
            }
            continue;
        }

        sqlx::query(
            "UPDATE fhost.action_confirmations SET consumed_at = clock_timestamp() WHERE id = $1",
        )
        .bind(confirmation)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        if request.kind == ActionKind::Restore {
            catalog.queue_scoring();
        }
        let purge = (request.kind == ActionKind::Purge).then(|| {
            let digests = locked.selected.targets.iter().map(|t| t.digest).collect();
            ConfirmedPurge::new(actor, digests)
        });
        return Ok(Applied { outcomes, purge });
    }
    Err(ModerationError::Conflict.into())
}

/// Why a file is in the unchecked list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unchecked {
    /// `"malware"` or `"nsfw"`.
    pub check: &'static str,
    pub failure: String,
    pub retry_at: Option<DateTime<Utc>>,
}

/// Active content-level block summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub kind: String,
    pub source: String,
    pub created_at: DateTime<Utc>,
}

/// One content subject as listed to staff.
#[derive(Clone, PartialEq)]
pub struct FileSummary {
    pub subject: Uuid,
    pub name: Option<String>,
    pub stored_since: Option<DateTime<Utc>>,
    pub size: Option<i64>,
    pub kind: Option<String>,
    /// Of the name, in lower case and without its dot.
    pub extension: Option<String>,
    /// What the content is, when the extension says something else.
    pub really: Option<&'static str>,
    pub blocked: bool,
    /// An ordinary generation is present.
    pub stored: bool,
    pub hold_until: Option<DateTime<Utc>>,
    pub link_count: i64,
    pub restriction_count: i64,
    /// The highest of its frames' NSFW scores, if it was ever scored.
    pub nsfw_score: Option<f32>,
    pub unchecked: Vec<Unchecked>,
    pub block: Option<Block>,
}

/// Names are filenames: never in diagnostics.
impl fmt::Debug for FileSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSummary")
            .field("subject", &self.subject)
            .field("name", &self.name.as_ref().map(|_| "[REDACTED]"))
            .field("stored_since", &self.stored_since)
            .field("size", &self.size)
            .field("kind", &self.kind)
            .field("extension", &self.extension)
            .field("really", &self.really)
            .field("blocked", &self.blocked)
            .field("stored", &self.stored)
            .field("hold_until", &self.hold_until)
            .field("link_count", &self.link_count)
            .field("restriction_count", &self.restriction_count)
            .field("nsfw_score", &self.nsfw_score)
            .field("unchecked", &self.unchecked)
            .field("block", &self.block)
            .finish()
    }
}

/// Which content subjects a list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFilter {
    All,
    /// Stored files, newest `stored_since` first.
    Newest,
    /// Scored over the current threshold, neither allowed nor blocked; highest first.
    Flagged,
    /// Stored, not blocked files whose malware scan or NSFW check failed and were not reviewed.
    Unchecked,
    /// Content with an active digest block, newest block first.
    Blocked,
    /// Blocked as malware only, with no stored copy left: what `recheck` takes.
    Recheck,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FilePage {
    pub files: Vec<FileSummary>,
    pub next_after: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictionSummary {
    pub id: Uuid,
    pub scope: String,
    pub source: String,
    pub kind: String,
    pub link_subject: Option<Uuid>,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

/// An active malware block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malware {
    pub detection: String,
    pub detected_at: DateTime<Utc>,
    /// When `reclaim` may delete the bytes; none when a purge has them or they are gone.
    pub deletes_at: Option<DateTime<Utc>>,
}

/// Why the last scan of the content gave no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanFailure {
    /// `limit`, `scanner` or `storage`.
    pub failure: String,
    /// When the job may try again; none for a file too large.
    pub retry_at: Option<DateTime<Utc>>,
}

/// What the score row says of the content.
#[derive(Debug, Clone, PartialEq)]
pub struct Nsfw {
    pub score: Option<f32>,
    /// The threshold now, not the one in force when it was scored.
    pub threshold: Option<f32>,
    /// Times of the frames over the threshold of the moment it was scored: none here does
    /// not mean that none is over the current one.
    pub flagged_ms: Option<Vec<i64>>,
    pub model: Option<String>,
    pub allowed_at: Option<DateTime<Utc>>,
    /// Why the last scoring gave no score.
    pub failure: Option<String>,
    pub retry_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FileDetail {
    pub file: FileSummary,
    /// One page of aliases with attribution, masked once outside the window.
    pub links: Vec<(Alias, Option<Attribution>)>,
    /// Active digest restrictions plus those of the listed links.
    pub restrictions: Vec<RestrictionSummary>,
    pub malware: Option<Malware>,
    pub scan_failure: Option<ScanFailure>,
    /// The last scan that found nothing; a later failure or detection leaves it.
    pub clean_at: Option<DateTime<Utc>>,
    pub nsfw: Option<Nsfw>,
    pub next_after: Option<Uuid>,
}

macro_rules! scan_active_failure {
    () => {
        "coalesce((SELECT virus FROM fhost.scan_policies ORDER BY revision DESC LIMIT 1), false)
         AND sc.failure IS NOT NULL
         AND g.state = 'present' AND g.zone = 'ordinary'
         AND NOT p.blocked
         AND NOT (sc.infected_at IS NOT NULL
             AND (sc.clean_at IS NULL OR sc.infected_at > sc.clean_at))"
    };
}

macro_rules! nsfw_active_failure {
    () => {
        "EXISTS (SELECT 1 FROM (SELECT mode FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1) np
                 WHERE np.mode <> 'off')
         AND ms.failure IS NOT NULL
         AND g.state = 'present' AND g.zone = 'ordinary'
         AND NOT p.blocked
         AND ms.allowed_at IS NULL
         AND (ms.score IS NOT NULL AND (ms.frame_seconds, ms.max_frames) = (
             SELECT frame_seconds, max_frames FROM fhost.nsfw_policies
             ORDER BY revision DESC LIMIT 1
         )) IS NOT TRUE
         AND (ms.score IS NOT NULL
             OR EXISTS (SELECT 1 FROM fhost.links l
                 WHERE l.digest = p.digest AND l.state = 'active'
                   AND fhost.is_media(NULL, l.extension))
             OR EXISTS (SELECT 1 FROM fhost.generations c
                 JOIN fhost.generation_facts f ON f.generation = c.generation
                 WHERE c.digest = p.digest AND fhost.is_media(f.byte_class, NULL)))"
    };
}

macro_rules! scan_unchecked_cond {
    () => {
        concat!(
            scan_active_failure!(),
            " AND (rv.digest IS NULL OR sc.failure IS DISTINCT FROM rv.scan_failure)"
        )
    };
}

macro_rules! nsfw_unchecked_cond {
    () => {
        concat!(
            nsfw_active_failure!(),
            " AND (rv.digest IS NULL OR ms.failure IS DISTINCT FROM rv.nsfw_failure)"
        )
    };
}

type UncheckedFailureRow = (
    Option<String>,
    Option<String>,
    bool,
    Option<String>,
    Option<String>,
);

/// Active unchecked check failures for `digest` if it is currently in the unchecked list.
pub(crate) async fn unchecked_failures_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<Option<(Option<String>, Option<String>)>, sqlx::Error> {
    let row: Option<UncheckedFailureRow> = sqlx::query_as(&format!(
        "SELECT CASE WHEN {scan_active} THEN sc.failure END,
                CASE WHEN {nsfw_active} THEN ms.failure END,
                rv.digest IS NOT NULL,
                rv.scan_failure,
                rv.nsfw_failure
         FROM fhost.payloads p
         LEFT JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
              AND g.state = 'present' AND g.zone = 'ordinary'
         LEFT JOIN fhost.scans sc ON sc.digest = p.digest
         LEFT JOIN fhost.media_scores ms ON ms.digest = p.digest
         LEFT JOIN fhost.reviews rv ON rv.digest = p.digest
         WHERE p.digest = $1",
        scan_active = scan_active_failure!(),
        nsfw_active = nsfw_active_failure!(),
    ))
    .bind(digest.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let Some((scan_fail, nsfw_fail, has_review, rev_scan, rev_nsfw)) = row else {
        return Ok(None);
    };
    let is_unchecked = (scan_fail.is_some() && (!has_review || scan_fail != rev_scan))
        || (nsfw_fail.is_some() && (!has_review || nsfw_fail != rev_nsfw));
    Ok(is_unchecked.then_some((scan_fail, nsfw_fail)))
}

/// The one definition of "in the unchecked list": digests of stored, unblocked files
/// whose active malware scan or NSFW check failed and has not been reviewed for the same reason.
pub const UNCHECKED_SQL: &str = concat!(
    "SELECT sc.digest
     FROM fhost.scans sc
     JOIN fhost.payloads p ON p.digest = sc.digest
     JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
     LEFT JOIN fhost.reviews rv ON rv.digest = p.digest
     WHERE ",
    scan_unchecked_cond!(),
    " UNION
     SELECT ms.digest
     FROM fhost.media_scores ms
     JOIN fhost.payloads p ON p.digest = ms.digest
     JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
     LEFT JOIN fhost.reviews rv ON rv.digest = p.digest
     WHERE ",
    nsfw_unchecked_cond!(),
);

macro_rules! summary_columns {
    () => {
        concat!(
            "p.subject_id, p.size, p.kind, p.blocked, g.generation IS NOT NULL AS stored,
             g.hold_until, g.lease_until AS stored_since,
             shown.canonical_name AS name, shown.extension,
             (SELECT f.byte_class FROM fhost.generations c
              JOIN fhost.generation_facts f ON f.generation = c.generation
              WHERE c.digest = p.digest
              ORDER BY c.generation = p.generation DESC NULLS LAST, c.generation DESC
              LIMIT 1) AS content,
             (SELECT count(*) FROM fhost.links l WHERE l.digest = p.digest) AS link_count,
             (SELECT count(*) FROM fhost.restrictions r
               WHERE r.digest = p.digest AND r.lifted_at IS NULL) AS restriction_count,
             ms.score AS nsfw_score,
             blk.block_kind, blk.block_source, blk.block_created_at,
             CASE WHEN ",
            scan_active_failure!(),
            " THEN sc.failure END AS unchecked_scan_failure,
             sc.next_at AS unchecked_scan_retry_at,
             CASE WHEN ",
            nsfw_active_failure!(),
            " THEN ms.failure END AS unchecked_nsfw_failure,
             ms.next_at AS unchecked_nsfw_retry_at,
             rv.digest IS NOT NULL AS has_review,
             rv.scan_failure AS reviewed_scan_failure,
             rv.nsfw_failure AS reviewed_nsfw_failure"
        )
    };
}

/// `$first` puts one of the links before the others, to show its name.
macro_rules! summary_joins {
    ($first:literal) => {
        concat!(
            "LEFT JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
             AND g.state = 'present' AND g.zone = 'ordinary'
         LEFT JOIN fhost.scans sc ON sc.digest = p.digest
         LEFT JOIN fhost.media_scores ms ON ms.digest = p.digest
         LEFT JOIN fhost.reviews rv ON rv.digest = p.digest
         LEFT JOIN LATERAL (
             SELECT r.kind AS block_kind, r.source AS block_source,
                    r.created_at AS block_created_at
             FROM fhost.restrictions r
             WHERE p.blocked AND r.digest = p.digest AND r.scope = 'digest'
               AND r.lifted_at IS NULL
             ORDER BY r.created_at DESC, r.id DESC
             LIMIT 1
         ) blk ON true
         LEFT JOIN LATERAL (
             SELECT l.canonical_name, l.extension FROM fhost.links l
             WHERE l.digest = p.digest
             ORDER BY ",
            $first,
            "(l.state = 'active'
                 AND (l.expires_at IS NULL OR l.expires_at > clock_timestamp())) DESC,
                 l.expires_at DESC NULLS FIRST,
                 l.id
             LIMIT 1
         ) shown ON true"
        )
    };
}

const SUMMARY_SQL: &str = concat!(
    "SELECT ",
    summary_columns!(),
    " FROM fhost.payloads p ",
    summary_joins!(""),
);

const SUMMARY_PAGE_SQL: &str = concat!(
    "SELECT ",
    summary_columns!(),
    " FROM page JOIN fhost.payloads p ON p.digest = page.digest ",
    summary_joins!(""),
);

/// Of the links in `page`, in its order.
const SEARCH_SQL: &str = concat!(
    "WITH page AS (
         SELECT * FROM unnest($1::bytea[], $2::text[]) WITH ORDINALITY AS u (digest, link, place)
     ) SELECT ",
    summary_columns!(),
    " FROM page JOIN fhost.payloads p ON p.digest = page.digest ",
    summary_joins!("l.id = page.link DESC, "),
    " ORDER BY page.place",
);

fn summary(row: &PgRow) -> FileSummary {
    let scan_failure: Option<String> = row.get("unchecked_scan_failure");
    let scan_retry_at: Option<DateTime<Utc>> = row.get("unchecked_scan_retry_at");
    let nsfw_failure: Option<String> = row.get("unchecked_nsfw_failure");
    let nsfw_retry_at: Option<DateTime<Utc>> = row.get("unchecked_nsfw_retry_at");
    let has_review: bool = row.get("has_review");
    let reviewed_scan: Option<String> = row.get("reviewed_scan_failure");
    let reviewed_nsfw: Option<String> = row.get("reviewed_nsfw_failure");
    let is_unchecked = !has_review
        || scan_failure
            .as_ref()
            .is_some_and(|f| Some(f) != reviewed_scan.as_ref())
        || nsfw_failure
            .as_ref()
            .is_some_and(|f| Some(f) != reviewed_nsfw.as_ref());
    let mut unchecked = Vec::new();
    if is_unchecked {
        if let Some(failure) = scan_failure {
            unchecked.push(Unchecked {
                check: "malware",
                failure,
                retry_at: scan_retry_at,
            });
        }
        if let Some(failure) = nsfw_failure {
            unchecked.push(Unchecked {
                check: "nsfw",
                failure,
                retry_at: nsfw_retry_at,
            });
        }
    }
    let block_kind: Option<String> = row.get("block_kind");
    let block = block_kind.map(|kind| Block {
        kind,
        source: row.get("block_source"),
        created_at: row.get("block_created_at"),
    });
    let extension: Option<String> = row.get("extension");
    let content: Option<String> = row.get("content");
    FileSummary {
        subject: row.get("subject_id"),
        name: row.get("name"),
        really: extension
            .as_deref()
            .zip(content.as_deref())
            .and_then(|(extension, content)| names::contradiction(extension, content)),
        extension: extension.map(|extension| names::short_kind(&extension)),
        stored_since: row.get("stored_since"),
        size: row.get("size"),
        kind: row.get("kind"),
        blocked: row.get("blocked"),
        stored: row.get("stored"),
        hold_until: row.get("hold_until"),
        link_count: row.get("link_count"),
        restriction_count: row.get("restriction_count"),
        nsfw_score: row.get("nsfw_score"),
        unchecked,
        block,
    }
}

/// Where a flagged list goes on after `subject`: its score and digest.
// shortcut: a file scored again between two pages moves in the list; a cursor that carries
// the score would hold the place, if a change of model or sampling makes that matter.
async fn flagged_position(
    tx: &mut Transaction<'_, Postgres>,
    subject: Uuid,
) -> Result<(f32, Vec<u8>), StaffError> {
    sqlx::query_as(
        "SELECT m.score, m.digest FROM fhost.media_scores m
         JOIN fhost.payloads p ON p.digest = m.digest
         WHERE p.subject_id = $1 AND m.score IS NOT NULL",
    )
    .bind(subject)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| StaffError::Unavailable)?
    .ok_or(StaffError::NotFound)
}

async fn newest_position(
    tx: &mut Transaction<'_, Postgres>,
    subject: Uuid,
) -> Result<(DateTime<Utc>, Uuid), StaffError> {
    sqlx::query_as(
        "SELECT g.lease_until, g.generation
         FROM fhost.payloads p
         JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
         WHERE p.subject_id = $1 AND g.state = 'present' AND g.zone = 'ordinary'",
    )
    .bind(subject)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| StaffError::Unavailable)?
    .ok_or(StaffError::NotFound)
}

async fn unchecked_position(
    tx: &mut Transaction<'_, Postgres>,
    subject: Uuid,
) -> Result<Vec<u8>, StaffError> {
    sqlx::query_scalar("SELECT digest FROM fhost.payloads WHERE subject_id = $1")
        .bind(subject)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| StaffError::Unavailable)?
        .ok_or(StaffError::NotFound)
}

async fn blocked_position(
    tx: &mut Transaction<'_, Postgres>,
    subject: Uuid,
) -> Result<(DateTime<Utc>, Uuid), StaffError> {
    sqlx::query_as(
        "SELECT r.created_at, r.id
         FROM fhost.payloads p
         JOIN fhost.restrictions r ON r.digest = p.digest
         WHERE p.subject_id = $1 AND r.scope = 'digest' AND r.lifted_at IS NULL
         ORDER BY r.created_at DESC, r.id DESC
         LIMIT 1",
    )
    .bind(subject)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| StaffError::Unavailable)?
    .ok_or(StaffError::NotFound)
}

/// Keyset page of content subjects.
pub async fn list_files(
    pool: &PgPool,
    principal: &Principal,
    filter: FileFilter,
    after: Option<Uuid>,
    limit: u32,
) -> Result<FilePage, StaffError> {
    if limit == 0 || limit > MAX_FILE_PAGE_LIMIT {
        return Err(StaffError::InvalidInput);
    }
    let (mut tx, _) = staff_tx(pool, principal, Permission::Moderate).await?;
    let fetch = i64::from(limit) + 1;
    let rows = match filter {
        FileFilter::All => {
            sqlx::query(&format!(
                "{SUMMARY_SQL} WHERE $1::uuid IS NULL OR p.subject_id > $1
                 ORDER BY p.subject_id LIMIT $2"
            ))
            .bind(after)
            .bind(fetch)
            .fetch_all(&mut *tx)
            .await
        }
        FileFilter::Newest => match after {
            None => {
                sqlx::query(&format!(
                    "WITH page AS (
                         SELECT g.digest, g.lease_until, g.generation
                         FROM fhost.generations g
                         JOIN fhost.payloads p ON p.digest = g.digest AND p.generation = g.generation
                         WHERE g.state = 'present' AND g.zone = 'ordinary'
                         ORDER BY g.lease_until DESC, g.generation DESC
                         LIMIT $1
                     )
                     {SUMMARY_PAGE_SQL}
                     ORDER BY page.lease_until DESC, page.generation DESC"
                ))
                .bind(fetch)
                .fetch_all(&mut *tx)
                .await
            }
            Some(subject) => {
                let (lease_until, generation) = newest_position(&mut tx, subject).await?;
                sqlx::query(&format!(
                    "WITH page AS (
                         SELECT g.digest, g.lease_until, g.generation
                         FROM fhost.generations g
                         JOIN fhost.payloads p ON p.digest = g.digest AND p.generation = g.generation
                         WHERE g.state = 'present' AND g.zone = 'ordinary'
                           AND (g.lease_until, g.generation) < ($2, $3)
                         ORDER BY g.lease_until DESC, g.generation DESC
                         LIMIT $1
                     )
                     {SUMMARY_PAGE_SQL}
                     ORDER BY page.lease_until DESC, page.generation DESC"
                ))
                .bind(fetch)
                .bind(lease_until)
                .bind(generation)
                .fetch_all(&mut *tx)
                .await
            }
        },
        FileFilter::Flagged => {
            // No score is above the first start, so the walk begins at the highest.
            let (score, digest) = match after {
                Some(subject) => flagged_position(&mut tx, subject).await?,
                None => (f32::INFINITY, Vec::new()),
            };
            // Walks `media_scores_flagged` backwards.
            sqlx::query(&format!(
                "{SUMMARY_SQL} JOIN fhost.media_scores s ON s.digest = p.digest
                 WHERE NOT p.blocked AND s.score IS NOT NULL AND s.allowed_at IS NULL
                     AND s.score > (SELECT threshold FROM fhost.nsfw_policies
                                    ORDER BY revision DESC LIMIT 1)
                     AND (s.score, s.digest) < ($1, $2)
                 ORDER BY s.score DESC, s.digest DESC LIMIT $3"
            ))
            .bind(score)
            .bind(digest)
            .bind(fetch)
            .fetch_all(&mut *tx)
            .await
        }
        FileFilter::Unchecked => {
            let after_digest = match after {
                Some(subject) => unchecked_position(&mut tx, subject).await?,
                None => Vec::new(),
            };
            let scan_cond = scan_unchecked_cond!();
            let nsfw_cond = nsfw_unchecked_cond!();
            sqlx::query(&format!(
                "WITH scan_hits AS (
                     SELECT sc.digest
                     FROM fhost.scans sc
                     JOIN fhost.payloads p ON p.digest = sc.digest
                     JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
                     LEFT JOIN fhost.reviews rv ON rv.digest = p.digest
                     WHERE {scan_cond} AND sc.digest > $2
                     ORDER BY sc.digest
                     LIMIT $1
                 ),
                 nsfw_hits AS (
                     SELECT ms.digest
                     FROM fhost.media_scores ms
                     JOIN fhost.payloads p ON p.digest = ms.digest
                     JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
                     LEFT JOIN fhost.reviews rv ON rv.digest = p.digest
                     WHERE {nsfw_cond} AND ms.digest > $2
                     ORDER BY ms.digest
                     LIMIT $1
                 ),
                 page AS (
                     SELECT digest FROM scan_hits
                     UNION
                     SELECT digest FROM nsfw_hits
                     ORDER BY digest
                     LIMIT $1
                 )
                 {SUMMARY_PAGE_SQL}
                 ORDER BY p.digest"
            ))
            .bind(fetch)
            .bind(after_digest)
            .fetch_all(&mut *tx)
            .await
        }
        FileFilter::Blocked => match after {
            None => {
                sqlx::query(&format!(
                    "WITH page AS (
                         SELECT r.digest, r.created_at, r.id
                         FROM fhost.restrictions r
                         WHERE r.scope = 'digest' AND r.lifted_at IS NULL
                           AND NOT EXISTS (
                               SELECT 1 FROM fhost.restrictions newer
                               WHERE newer.digest = r.digest
                                 AND newer.scope = 'digest'
                                 AND newer.lifted_at IS NULL
                                 AND (newer.created_at, newer.id) > (r.created_at, r.id)
                           )
                         ORDER BY r.created_at DESC, r.id DESC
                         LIMIT $1
                     )
                     {SUMMARY_PAGE_SQL}
                     ORDER BY page.created_at DESC, page.id DESC"
                ))
                .bind(fetch)
                .fetch_all(&mut *tx)
                .await
            }
            Some(subject) => {
                let (created_at, id) = blocked_position(&mut tx, subject).await?;
                sqlx::query(&format!(
                    "WITH page AS (
                         SELECT r.digest, r.created_at, r.id
                         FROM fhost.restrictions r
                         WHERE r.scope = 'digest' AND r.lifted_at IS NULL
                           AND (r.created_at, r.id) < ($2, $3)
                           AND NOT EXISTS (
                               SELECT 1 FROM fhost.restrictions newer
                               WHERE newer.digest = r.digest
                                 AND newer.scope = 'digest'
                                 AND newer.lifted_at IS NULL
                                 AND (newer.created_at, newer.id) > (r.created_at, r.id)
                           )
                         ORDER BY r.created_at DESC, r.id DESC
                         LIMIT $1
                     )
                     {SUMMARY_PAGE_SQL}
                     ORDER BY page.created_at DESC, page.id DESC"
                ))
                .bind(fetch)
                .bind(created_at)
                .bind(id)
                .fetch_all(&mut *tx)
                .await
            }
        },
        FileFilter::Recheck => {
            // From the malware blocks, which are few, not from every file.
            sqlx::query(&format!(
                "{SUMMARY_SQL} WHERE p.digest = ANY (ARRAY(
                         SELECT digest FROM fhost.restrictions
                         WHERE scope = 'digest' AND kind = 'malware' AND lifted_at IS NULL))
                     AND ($1::uuid IS NULL OR p.subject_id > $1) AND NOT p.purge_pending
                     AND NOT EXISTS (SELECT 1 FROM fhost.restrictions o
                         WHERE o.digest = p.digest AND o.scope = 'digest'
                             AND o.kind <> 'malware' AND o.lifted_at IS NULL)
                     AND NOT EXISTS (SELECT 1 FROM fhost.generations c
                         WHERE c.digest = p.digest AND c.state <> 'absent')
                 ORDER BY p.subject_id LIMIT $2"
            ))
            .bind(after)
            .bind(fetch)
            .fetch_all(&mut *tx)
            .await
        }
    }
    .map_err(|_| StaffError::Unavailable)?;
    tx.commit().await.map_err(|_| StaffError::Unavailable)?;

    let has_more = rows.len() > limit as usize;
    let files: Vec<FileSummary> = rows.iter().take(limit as usize).map(summary).collect();
    let next_after = files.last().filter(|_| has_more).map(|f| f.subject);
    Ok(FilePage { files, next_after })
}

/// Files whose names match, best first.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub files: Vec<FileSummary>,
    /// There are more than these.
    pub more: bool,
}

/// How a name may match, from the closest to the loosest.
#[derive(Clone, Copy, PartialEq)]
enum Match {
    /// Every word is in the name.
    Words,
    /// The letters of every word are in the name, in order.
    Letters,
    /// The name has something like the text.
    Alike,
}

/// Puts a backslash before what `LIKE` or a regular expression would take for a command.
fn literal(c: char) -> String {
    match c {
        'a'..='z' | 'A'..='Z' | '0'..='9' => c.to_string(),
        _ if c.is_ascii() => format!("\\{c}"),
        _ => c.to_string(),
    }
}

const NAME: &str = r#"(l.canonical_name COLLATE "default")"#;

/// The query for links that match, the best link of each content. `seen` is left out.
fn search_query<'a>(how: Match, text: &'a str, seen: &'a [Vec<u8>]) -> QueryBuilder<'a, Postgres> {
    let words: Vec<String> = text
        .split_whitespace()
        .map(|word| word.to_lowercase())
        .collect();
    let spelled = |word: &str, between: &str| {
        let letters: Vec<String> = word.chars().map(literal).collect();
        letters.join(between)
    };
    let mut query = QueryBuilder::new(
        "SELECT digest, id FROM (SELECT DISTINCT ON (l.digest) l.digest, l.id, l.canonical_name, ",
    );
    // Smaller is better.
    match how {
        Match::Words => {
            query.push(format!("({NAME} !~* "));
            query.push_bind(format!("(^|[^[:alnum:]]){}", spelled(&words[0], "")));
            query.push(")::integer::real");
        }
        Match::Letters => {
            for (at, word) in words.iter().enumerate() {
                query.push(if at == 0 { "(" } else { " + " });
                query.push(format!("coalesce(length(substring(lower({NAME}) FROM "));
                query.push_bind(spelled(word, ".*?"));
                query.push(")), 255)");
            }
            query.push(")::real");
        }
        Match::Alike => {
            query.push("(1 - word_similarity(");
            query.push_bind(text);
            query.push(format!(", {NAME}))"));
        }
    }
    query.push(" AS distance FROM fhost.links l WHERE l.digest <> ALL (");
    query.push_bind(seen);
    query.push(")");
    if how == Match::Alike {
        query.push(" AND ");
        query.push_bind(text);
        query.push(format!(" <% {NAME}"));
    } else {
        let between = if how == Match::Words { "" } else { "%" };
        for word in &words {
            query.push(format!(" AND {NAME} ILIKE "));
            query.push_bind(format!("%{}%", spelled(word, between)));
        }
    }
    query.push(
        " ORDER BY l.digest, distance, length(l.canonical_name), l.id) best
         ORDER BY distance, length(canonical_name), canonical_name, id LIMIT ",
    );
    query.push_bind(i64::from(MAX_FILE_PAGE_LIMIT) + 1 - seen.len() as i64);
    query
}

/// Finds files by a part of a name, whatever became of them: first names with every word of
/// `text`, then those with its letters in order, then those spelled alike.
pub async fn search_files(
    pool: &PgPool,
    principal: &Principal,
    text: &str,
) -> Result<Found, StaffError> {
    let text: String = text.trim().nfc().collect();
    if text.is_empty() || text.contains(char::is_control) {
        return Err(StaffError::InvalidInput);
    }
    let (mut tx, _) = staff_tx(pool, principal, Permission::Moderate).await?;
    // Longer than any name.
    if text.len() > names::MAX_BASENAME_BYTES {
        return Ok(Found {
            files: Vec::new(),
            more: false,
        });
    }
    // Somebody who types on does not wait for it.
    sqlx::query(
        "SELECT set_config('statement_timeout', '10s', true),
                set_config('pg_trgm.word_similarity_threshold', '0.3', true)",
    )
    .execute(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;
    let limit = MAX_FILE_PAGE_LIMIT as usize;
    let (mut digests, mut links) = (Vec::new(), Vec::new());
    for how in [Match::Words, Match::Letters, Match::Alike] {
        // Three letters are like too much.
        if digests.len() > limit || (how == Match::Alike && text.chars().count() < 4) {
            break;
        }
        let found: Vec<(Vec<u8>, String)> = search_query(how, &text, &digests)
            .build_query_as()
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| StaffError::Unavailable)?;
        for (digest, link) in found {
            digests.push(digest);
            links.push(link);
        }
    }
    let more = digests.len() > limit;
    digests.truncate(limit);
    links.truncate(limit);
    let rows = sqlx::query(SEARCH_SQL)
        .bind(&digests)
        .bind(&links)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| StaffError::Unavailable)?;
    tx.commit().await.map_err(|_| StaffError::Unavailable)?;
    Ok(Found {
        files: rows.iter().map(summary).collect(),
        more,
    })
}

/// Finds one link by its exact `<id><ext>` or `<type>/<code>`, whatever its state. Discloses no attribution.
/// `restricted` here is what the public sees: the link, its content or a purge denies it.
pub async fn find_file(
    pool: &PgPool,
    principal: &Principal,
    link: &str,
) -> Result<Alias, StaffError> {
    let short = names::short_link(link);
    if short.is_none() && !names::is_link_name(link) {
        return Err(StaffError::InvalidInput);
    }
    let (id, extension) = match short {
        Some(_) => ("", ""),
        None => link.split_at(64),
    };
    let (mut tx, _) = staff_tx(pool, principal, Permission::Moderate).await?;
    let row = sqlx::query(
        "SELECT l.subject_id, p.subject_id AS content_subject, l.id, l.extension,
                l.canonical_name, l.state,
                l.restricted OR l.purged OR p.blocked AS restricted, l.expires_at,
                l.short_code
         FROM fhost.links l JOIN fhost.payloads p ON p.digest = l.digest
         WHERE (l.id = $1 AND l.extension = $2) OR l.short_code = $3",
    )
    .bind(id)
    .bind(extension)
    .bind(short.map(|(_, code)| code))
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| StaffError::Unavailable)?;
    tx.commit().await.map_err(|_| StaffError::Unavailable)?;
    row.as_ref()
        .map(alias)
        .filter(|alias| short.is_none() || alias.short.as_deref() == Some(link))
        .ok_or(StaffError::NotFound)
}

/// Inspects a content or link subject. Disclosing attribution is audited in the same transaction.
pub async fn get_file(
    pool: &PgPool,
    principal: &Principal,
    subject: Uuid,
    after: Option<Uuid>,
    limit: u32,
    attribution_days: u32,
) -> Result<FileDetail, StaffError> {
    if limit == 0 || limit > MAX_FILE_PAGE_LIMIT {
        return Err(StaffError::InvalidInput);
    }
    let unavailable = |_: sqlx::Error| StaffError::Unavailable;
    let (mut tx, _) = staff_tx(pool, principal, Permission::Moderate).await?;
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest FROM fhost.payloads WHERE subject_id = $1
         UNION ALL
         SELECT digest FROM fhost.links WHERE subject_id = $1
         LIMIT 1",
    )
    .bind(subject)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .ok_or(StaffError::NotFound)?;

    let file = sqlx::query(&format!("{SUMMARY_SQL} WHERE p.digest = $1"))
        .bind(&digest)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
    let file = summary(&file);

    let rows = sqlx::query(
        "SELECT subject_id, $1::uuid AS content_subject, id, extension, canonical_name, state,
                restricted, expires_at, short_code
         FROM fhost.links
         WHERE digest = $2 AND ($3::uuid IS NULL OR subject_id > $3)
         ORDER BY subject_id
         LIMIT $4",
    )
    .bind(file.subject)
    .bind(&digest)
    .bind(after)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    let has_more = rows.len() > limit as usize;
    let aliases: Vec<Alias> = rows.iter().take(limit as usize).map(alias).collect();
    let next_after = aliases.last().filter(|_| has_more).map(|a| a.subject);
    let link_ids: Vec<String> = aliases.iter().map(|a| a.id.clone()).collect();

    let restrictions = sqlx::query(
        "SELECT r.id, r.scope, r.source, r.kind, l.subject_id AS link_subject, r.reason,
                r.created_at
         FROM fhost.restrictions r
         LEFT JOIN fhost.links l ON l.id = r.link_id
         WHERE r.digest = $1 AND r.lifted_at IS NULL
           AND (r.scope = 'digest' OR r.link_id = ANY($2))
         ORDER BY r.created_at, r.id",
    )
    .bind(&digest)
    .bind(&link_ids)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?
    .iter()
    .map(|row| RestrictionSummary {
        id: row.get("id"),
        scope: row.get("scope"),
        source: row.get("source"),
        kind: row.get("kind"),
        link_subject: row.get("link_subject"),
        reason: row.get("reason"),
        created_at: row.get("created_at"),
    })
    .collect();

    // `greatest` skips NULL: with no hold the bytes have been due since the detection.
    let malware = sqlx::query(
        "SELECT COALESCE(s.detection, 'unnamed') AS detection, r.created_at,
                CASE WHEN g.generation IS NOT NULL AND NOT p.purge_pending
                    THEN greatest(g.hold_until, g.operation_until, r.created_at)
                END AS deletes_at
         FROM fhost.restrictions r
         JOIN fhost.payloads p ON p.digest = r.digest
         LEFT JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
              AND g.state = 'present'
         LEFT JOIN fhost.scans s ON s.digest = r.digest
         WHERE r.digest = $1 AND r.scope = 'digest' AND r.kind = 'malware'
           AND r.lifted_at IS NULL",
    )
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .map(|row| Malware {
        detection: row.get("detection"),
        detected_at: row.get("created_at"),
        deletes_at: row.get("deletes_at"),
    });

    let scan = sqlx::query("SELECT failure, next_at, clean_at FROM fhost.scans WHERE digest = $1")
        .bind(&digest)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
    let clean_at = scan.as_ref().and_then(|row| row.get("clean_at"));
    let scan_failure = scan.and_then(|row| {
        let failure: Option<String> = row.get("failure");
        failure.map(|failure| ScanFailure {
            failure,
            retry_at: row.get("next_at"),
        })
    });

    let nsfw = sqlx::query(
        "SELECT score, flagged_ms, model, allowed_at, failure, next_at,
                (SELECT threshold FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1)
                    AS threshold
         FROM fhost.media_scores WHERE digest = $1",
    )
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .map(|row| Nsfw {
        score: row.get("score"),
        threshold: row.get("threshold"),
        flagged_ms: row.get("flagged_ms"),
        model: row.get("model"),
        allowed_at: row.get("allowed_at"),
        failure: row.get("failure"),
        retry_at: row.get("next_at"),
    });

    let now = clock(&mut tx).await.map_err(unavailable)?;
    let mut attributed: HashMap<String, Attribution> =
        attribution::link_attribution_tx(&mut tx, &link_ids, attribution_days, now)
            .await
            .map_err(|_| StaffError::Unavailable)?;
    if !attributed.is_empty() {
        audit_attribution(&mut tx, principal, file.subject).await?;
    }
    tx.commit().await.map_err(unavailable)?;

    let links = aliases
        .into_iter()
        .map(|a| {
            let creator = attributed.remove(&a.id);
            (a, creator)
        })
        .collect();
    Ok(FileDetail {
        file,
        links,
        restrictions,
        malware,
        scan_failure,
        clean_at,
        nsfw,
        next_after,
    })
}
