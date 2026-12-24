//! Irreversible removal of a digest's bytes and derivatives, keeping its block and audit.
//!
//! The confirmed apply commits the block, the target, the audit event and the detachment of
//! every generation before any storage I/O. A purge stays pending until each of those
//! generations is confirmed absent and derivatives made before it have aged out.

use std::time::Duration;

use sqlx::{
    Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

use super::{
    Catalog, Error, ModerationError, Outcome,
    cleanup::{DELETE_LEASE_SECONDS, DeleteClaim, Deletion},
    moderation::{
        has_pending_purge_tx, insert_digest_restriction_tx, lock_digest_mod,
        recompute_payload_blocked_tx, resolve_digest_subject_unlocked,
    },
};
use crate::{
    csv::{CsvCache, MAX_INDEX_DURATION},
    jobs::{JobError, Lease},
    media::{POSTER_SOURCE_DEADLINE, PosterCache, sandbox::JOB_TIMEOUT},
    staff::{
        Permission, Principal,
        audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
        sessions,
    },
};

/// How long a replica may keep a CSV index or poster, counted from its insertion.
pub const DERIVATIVE_TTL: Duration = Duration::from_secs(10 * 60);
/// How long after initiation a purge may complete: the TTL plus room for work that was
/// already deriving from the bytes when the purge committed.
pub const MAX_DERIVATIVE_LIFETIME: Duration = Duration::from_secs(15 * 60);

// Every deadline on in-flight derivation must fit in that room. A poster fetches its
// source and then runs one job, which the sidecar client allows two extra seconds.
const _: () = {
    let room = MAX_DERIVATIVE_LIFETIME.as_secs() - DERIVATIVE_TTL.as_secs();
    assert!(MAX_INDEX_DURATION.as_secs() < room);
    assert!(POSTER_SOURCE_DEADLINE.as_secs() + JOB_TIMEOUT.as_secs() + 2 < room);
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeStatus {
    Pending,
    Complete,
}

impl PurgeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Complete => "complete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeRecord {
    /// The content subject, whichever subject was asked about.
    pub subject: Uuid,
    pub status: PurgeStatus,
    pub initiated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Proof that a confirmed purge is durably committed. Only the confirmation apply makes one.
#[derive(Debug)]
pub struct ConfirmedPurge {
    account_id: Uuid,
    digests: Vec<[u8; 32]>,
}

impl ConfirmedPurge {
    pub(crate) fn new(account_id: Uuid, digests: Vec<[u8; 32]>) -> Self {
        Self {
            account_id,
            digests,
        }
    }
}

/// The job lease and time budget a background purge deletes under.
#[derive(Clone, Copy)]
pub(crate) struct Pace<'a> {
    pub lease: &'a Lease,
    pub until: Instant,
    pub stop: &'a watch::Receiver<bool>,
}

/// Why [`Catalog::destroy`] ended early.
pub(crate) enum Stop {
    /// The job lease, checked before each object.
    Lease(JobError),
    /// The time budget, after at least one object, or a request to stop.
    Budget,
    Catalog(ModerationError),
}

impl From<ModerationError> for Stop {
    fn from(error: ModerationError) -> Self {
        Self::Catalog(error)
    }
}

impl From<sqlx::Error> for Stop {
    fn from(error: sqlx::Error) -> Self {
        Self::Catalog(error.into())
    }
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Catalog(error.into())
    }
}

impl From<Stop> for ModerationError {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Catalog(error) => error,
            // Only a paced deletion stops for these.
            Stop::Lease(_) | Stop::Budget => Self::Unavailable,
        }
    }
}

/// Refuses a second pending purge, and bytes that a hold or operation still protects.
/// The caller holds the digest lock.
pub(crate) async fn check_purgeable_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<(), ModerationError> {
    if has_pending_purge_tx(tx, digest).await? {
        return Err(ModerationError::PurgePending);
    }
    let protected: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM fhost.generations
             WHERE digest = $1 AND state <> 'absent'
               AND (hold_until > clock_timestamp() OR operation_until > clock_timestamp())
         )",
    )
    .bind(digest.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    if protected {
        return Err(ModerationError::Protected);
    }
    Ok(())
}

/// Commits one purge. The caller holds the digest, link and generation locks, has
/// revalidated an admin and has passed [`check_purgeable_tx`].
pub(crate) async fn purge_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    digest: [u8; 32],
    subject_id: Uuid,
    reason: AuditReason,
    now: DateTime<Utc>,
) -> Result<Outcome, ModerationError> {
    let (restriction_id, _) =
        insert_digest_restriction_tx(tx, "ban", digest, reason, actor_id, now).await?;
    let digest_blocked = recompute_payload_blocked_tx(tx, digest).await?;
    sqlx::query(
        "UPDATE fhost.payloads SET purge_pending = true, generation = NULL WHERE digest = $1",
    )
    .bind(digest.as_slice())
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE fhost.links SET state = 'expired', purged = true WHERE digest = $1")
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await?;
    // Claimable at once, by this purge or by ordinary cleanup.
    sqlx::query(
        "UPDATE fhost.generations SET state = 'deleting', delete_token = NULL, lease_until = $2
         WHERE digest = $1 AND state <> 'absent'",
    )
    .bind(digest.as_slice())
    .bind(now)
    .execute(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO fhost.purges (id, digest, initiated_at) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4())
        .bind(digest.as_slice())
        .bind(now)
        .execute(&mut **tx)
        .await?;
    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::Staff(actor_id),
            subject_id,
            AuditAction::ContentPurge,
            reason,
        ),
    )
    .await?;

    Ok(Outcome {
        subject_id,
        restriction_id: Some(restriction_id),
        link_restricted: None,
        digest_blocked,
        hold_until: None,
        visible_links_remaining: false,
    })
}

async fn lock_generations_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<Vec<String>, ModerationError> {
    Ok(sqlx::query_scalar(
        "SELECT state FROM fhost.generations WHERE digest = $1 ORDER BY generation FOR UPDATE",
    )
    .bind(digest.as_slice())
    .fetch_all(&mut **tx)
    .await?)
}

/// Reads the latest purge of a digest, completing it if nothing is left to wait for.
/// The caller holds the digest lock. Locks generations before the purge row.
async fn refresh_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<Option<(PurgeStatus, DateTime<Utc>, Option<DateTime<Utc>>)>, ModerationError> {
    let states = lock_generations_tx(tx, digest).await?;
    let row: Option<(Uuid, DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT id, initiated_at, completed_at FROM fhost.purges WHERE digest = $1
         ORDER BY completed_at IS NULL DESC, initiated_at DESC LIMIT 1 FOR UPDATE",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let Some((id, initiated_at, completed_at)) = row else {
        return Ok(None);
    };
    if completed_at.is_some() {
        return Ok(Some((PurgeStatus::Complete, initiated_at, completed_at)));
    }
    let completed_at: Option<DateTime<Utc>> = if states.iter().all(|state| state == "absent") {
        sqlx::query_scalar(
            "UPDATE fhost.purges SET completed_at = clock_timestamp()
             WHERE id = $1 AND initiated_at + make_interval(secs => $2) <= clock_timestamp()
             RETURNING completed_at",
        )
        .bind(id)
        .bind(MAX_DERIVATIVE_LIFETIME.as_secs_f64())
        .fetch_optional(&mut **tx)
        .await?
    } else {
        None
    };
    let status = if completed_at.is_some() {
        sqlx::query("UPDATE fhost.payloads SET purge_pending = false WHERE digest = $1")
            .bind(digest.as_slice())
            .execute(&mut **tx)
            .await?;
        PurgeStatus::Complete
    } else {
        PurgeStatus::Pending
    };
    Ok(Some((status, initiated_at, completed_at)))
}

impl Catalog {
    /// Destroys the bytes of a just-confirmed purge. The purge is already durable, so a
    /// failure here leaves it pending for [`Catalog::retry_purge`] rather than failing.
    pub async fn purge(
        &self,
        principal: &Principal,
        confirmed: ConfirmedPurge,
    ) -> Result<PurgeStatus, ModerationError> {
        if confirmed.account_id != principal.account_id() {
            return Err(ModerationError::Forbidden);
        }
        let mut status = PurgeStatus::Complete;
        for digest in confirmed.digests {
            let done = async {
                self.destroy(digest, None).await?;
                self.refresh(digest).await
            }
            .await;
            if !matches!(done, Ok(Some(PurgeStatus::Complete))) {
                status = PurgeStatus::Pending;
            }
        }
        Ok(status)
    }

    /// Deletes what confirmed, pending purges still hold in storage and completes those
    /// whose derivatives have aged out, reading them `limit` at a time. Returns how many
    /// completed. The 15-minute minimum, holds and the block apply as for [`Catalog::purge`].
    pub async fn advance_purges(&self, limit: u32) -> Result<u64, Error> {
        let mut after = None;
        let mut completed = 0;
        loop {
            let digests = self.pending_purges(after, limit).await?;
            let Some(last) = digests.last().copied() else {
                return Ok(completed);
            };
            after = Some(last);
            for digest in digests {
                self.destroy(digest, None)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let status = self.refresh(digest).await.map_err(|_| Error::Unavailable)?;
                completed += u64::from(status == Some(PurgeStatus::Complete));
            }
        }
    }

    pub(crate) async fn pending_purges(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, Error> {
        let digests: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT digest FROM fhost.purges
             WHERE completed_at IS NULL AND digest > $1
             ORDER BY digest LIMIT $2",
        )
        .bind(after.as_ref().map_or(&[][..], |digest| &digest[..]))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        digests
            .into_iter()
            .map(|digest| digest.try_into().map_err(|_| Error::Integrity))
            .collect()
    }

    /// Completes the digest's purge if nothing is left to wait for.
    pub(crate) async fn refresh(
        &self,
        digest: [u8; 32],
    ) -> Result<Option<PurgeStatus>, ModerationError> {
        let mut tx = self.pool.begin().await?;
        lock_digest_mod(&mut tx, digest).await?;
        let record = refresh_tx(&mut tx, digest).await?;
        tx.commit().await?;
        Ok(record.map(|(status, ..)| status))
    }

    /// Admin view of the latest purge of a link or content subject.
    pub async fn purge_status(
        &self,
        principal: &Principal,
        subject_id: Uuid,
    ) -> Result<PurgeRecord, ModerationError> {
        Ok(self.inspect_purge(principal, subject_id).await?.1)
    }

    /// Deletes what a purge still has in storage, ignoring cleanup backoff, including
    /// copies uploaded after completion. Safe to repeat: keys are never reused.
    pub async fn retry_purge(
        &self,
        principal: &Principal,
        subject_id: Uuid,
    ) -> Result<PurgeRecord, ModerationError> {
        let (digest, _) = self.inspect_purge(principal, subject_id).await?;
        self.destroy(digest, None).await?;
        self.purge_status(principal, subject_id).await
    }

    async fn inspect_purge(
        &self,
        principal: &Principal,
        subject_id: Uuid,
    ) -> Result<([u8; 32], PurgeRecord), ModerationError> {
        principal.require(Permission::Purge)?;
        let mut tx = self.pool.begin().await?;
        let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
        if !role.allows(Permission::Purge) {
            return Err(ModerationError::Forbidden);
        }
        let (digest, subject) = resolve_digest_subject_unlocked(&mut tx, subject_id).await?;
        lock_digest_mod(&mut tx, digest).await?;
        let (status, initiated_at, completed_at) = refresh_tx(&mut tx, digest)
            .await?
            .ok_or(ModerationError::NotFound)?;
        tx.commit().await?;
        let record = PurgeRecord {
            subject,
            status,
            initiated_at,
            completed_at,
        };
        Ok((digest, record))
    }

    /// Takes over the delete token of each remaining generation of a purged digest, then
    /// deletes outside SQL locks. A pending purge takes them all. A completed one takes
    /// only unattached copies, and unfinished uploads only while the digest is blocked.
    /// Returns the worst outcome among them.
    pub(crate) async fn destroy(
        &self,
        digest: [u8; 32],
        pace: Option<(Pace<'_>, &mut bool)>,
    ) -> Result<Deletion, Stop> {
        let mut tx = self.pool.begin().await?;
        lock_digest_mod(&mut tx, digest).await?;
        let pending = has_pending_purge_tx(&mut tx, digest).await?;
        lock_generations_tx(&mut tx, digest).await?;
        let claims: Vec<(Uuid, String, Uuid)> = sqlx::query_as(
            "UPDATE fhost.generations g SET state = 'deleting', delete_token = gen_random_uuid(),
                 lease_until = clock_timestamp() + $2::bigint * interval '1 second'
             FROM fhost.payloads p
             WHERE p.digest = $1 AND g.digest = p.digest AND g.state <> 'absent'
               AND (g.hold_until IS NULL OR g.hold_until <= clock_timestamp())
               AND (g.operation_until IS NULL OR g.operation_until <= clock_timestamp())
               AND ($3 OR (p.generation IS DISTINCT FROM g.generation
                    AND (g.state = 'deleting' OR p.blocked)))
             RETURNING g.generation, g.storage_key, g.delete_token",
        )
        .bind(digest.as_slice())
        .bind(DELETE_LEASE_SECONDS)
        .bind(pending)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut pace = pace;
        let mut worst = Deletion::Done;
        for (generation, key, token) in claims {
            // Claims left behind by stopping lapse and are taken again.
            if let Some((pace, attempted)) = &mut pace {
                if *pace.stop.borrow() || (**attempted && Instant::now() >= pace.until) {
                    return Err(Stop::Budget);
                }
                pace.lease.renew().await.map_err(Stop::Lease)?;
                **attempted = true;
            }
            let claim = DeleteClaim {
                generation,
                key,
                token,
            };
            worst = worst.max(self.delete_claimed(claim).await?);
        }
        Ok(worst)
    }

    /// Drops this process's expired derivatives and those of detached generations. The
    /// database is rechecked each time, so no replica depends on being told about a purge.
    pub async fn retire_derivatives(&self, csv: &CsvCache, posters: &PosterCache) {
        let mut cached = csv.sweep();
        cached.extend(posters.sweep());
        if cached.is_empty() {
            return;
        }
        let detached: Result<Vec<Uuid>, _> = sqlx::query_scalar(
            "SELECT generation FROM fhost.generations
             WHERE generation = ANY($1) AND state <> 'present'",
        )
        .bind(&cached)
        .fetch_all(&self.pool)
        .await;
        // Expiry still bounds every entry while the database is unreachable.
        for generation in detached.unwrap_or_default() {
            csv.invalidate(generation);
            posters.invalidate(generation);
        }
    }
}
