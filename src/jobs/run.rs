//! What each job kind does, one short fenced batch at a time.

use std::time::Duration;

use sqlx::{
    PgPool, Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use tokio::time::Instant;
use uuid::Uuid;

use super::{Failure, JobError, JobKind, Lease, claim};
use crate::{
    catalog::{Catalog, Error, Pace, Reclaimed, Stop, attribution},
    staff::sessions,
};

/// Most rows one batch deletes.
const BATCH: u32 = 1000;
/// A longer run goes back to the queue, so it cannot starve the other kinds.
const RUN_BUDGET: Duration = Duration::from_secs(60);
/// Candidates read per discovery query.
const PAGE: u32 = 1000;
/// This many storage refusals in a row end a run: the backend is likely down.
const REFUSALS: u32 = 20;

/// How a run that kept its lease ended.
enum End {
    Done,
    Again,
    Failed(Failure),
}

pub struct Maintenance {
    pub catalog: Catalog,
    pub pool: PgPool,
    /// `0` removes all attribution.
    pub attribution_days: u32,
    pub expired_link_days: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    Idle,
    Done(JobKind),
    /// Work is left and the job is queued again.
    Again(JobKind),
    Failed(JobKind),
}

impl Maintenance {
    /// Claims one due job and runs it.
    pub async fn run_one(&self) -> Result<Ran, JobError> {
        match claim(&self.pool).await? {
            Some(lease) => self.run(lease).await,
            None => Ok(Ran::Idle),
        }
    }

    /// Runs a claimed job. `Stale` means another worker owns it: nothing was recorded.
    pub async fn run(&self, lease: Lease) -> Result<Ran, JobError> {
        let kind = lease.kind();
        let started = Instant::now();
        let end = match kind {
            // A setting no scrub accepts is not the database's fault.
            JobKind::Attribution
                if self.attribution_days > attribution::MAX_CATALOG_ATTRIBUTION_DAYS =>
            {
                Ok(End::Failed(Failure::Internal))
            }
            JobKind::Attribution | JobKind::Bans | JobKind::Housekeeping => {
                self.batches(&lease, started).await
            }
            JobKind::Reclaim => self.reclaim(&lease, started).await,
            JobKind::Purges => self.purges(&lease, started + RUN_BUDGET).await,
        };
        let failure = match end {
            Ok(End::Done) => {
                lease.complete().await?;
                return Ok(Ran::Done(kind));
            }
            Ok(End::Again) => {
                lease.again().await?;
                return Ok(Ran::Again(kind));
            }
            Ok(End::Failed(failure)) => failure,
            Err(JobError::Stale) => return Err(JobError::Stale),
            Err(JobError::Unavailable) => Failure::Database,
        };
        lease.fail(failure).await?;
        Ok(Ran::Failed(kind))
    }

    async fn batches(&self, lease: &Lease, started: Instant) -> Result<End, JobError> {
        while self.batch(lease).await? {
            if started.elapsed() >= RUN_BUDGET {
                return Ok(End::Again);
            }
        }
        Ok(End::Done)
    }

    /// Expires and forgets links, then deletes the bytes nothing keeps.
    async fn reclaim(&self, lease: &Lease, started: Instant) -> Result<End, JobError> {
        let unavailable = |_| JobError::Unavailable;
        for forget in [false, true] {
            loop {
                let mut tx = lease.begin().await?;
                let changed = if forget {
                    self.catalog
                        .forget_links(&mut tx, self.expired_link_days, BATCH)
                        .await
                } else {
                    self.catalog.expire_links(&mut tx, BATCH).await
                }
                .map_err(unavailable)?;
                tx.commit().await?;
                if changed == 0 {
                    break;
                }
                if started.elapsed() >= RUN_BUDGET {
                    return Ok(End::Again);
                }
            }
        }

        let mut attempted = false;
        let mut refused = false;
        let mut streak = 0;
        let end = |refused, otherwise| {
            if refused {
                End::Failed(Failure::Storage)
            } else {
                otherwise
            }
        };
        // From a random point and around, so objects that keep failing cannot
        // always be first and hold back the rest.
        let start = Uuid::new_v4();
        for (mut after, last) in [(Some(start), Uuid::max()), (None, start)] {
            loop {
                let (found, next) = self
                    .catalog
                    .reclaimable(after, PAGE)
                    .await
                    .map_err(unavailable)?;
                for generation in found.into_iter().take_while(|id| *id <= last) {
                    if attempted && started.elapsed() >= RUN_BUDGET {
                        return Ok(end(refused, End::Again));
                    }
                    lease.renew().await?;
                    attempted = true;
                    match self.catalog.try_reclaim(generation).await {
                        Ok(Reclaimed::Deleted) => streak = 0,
                        Ok(Reclaimed::Refused(_)) => {
                            refused = true;
                            streak += 1;
                            if streak == REFUSALS {
                                return Ok(end(refused, End::Done));
                            }
                        }
                        // A claim taken over is finished by its new owner.
                        Ok(Reclaimed::Skipped) | Err(Error::Stale) => {}
                        Err(_) => return Err(JobError::Unavailable),
                    }
                }
                match next.filter(|next| *next < last) {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
        }
        Ok(end(refused, End::Done))
    }

    /// Moves every pending, confirmed purge as far as it can go now.
    async fn purges(&self, lease: &Lease, until: Instant) -> Result<End, JobError> {
        let pace = Pace { lease, until };
        let mut attempted = false;
        let mut refused = false;
        let mut after = None;
        let end = |refused, otherwise| {
            if refused {
                End::Failed(Failure::Storage)
            } else {
                otherwise
            }
        };
        loop {
            let digests = self
                .catalog
                .pending_purges(after, PAGE)
                .await
                .map_err(|_| JobError::Unavailable)?;
            let Some(last) = digests.last().copied() else {
                return Ok(end(refused, End::Done));
            };
            after = Some(last);
            for digest in digests {
                lease.renew().await?;
                match self
                    .catalog
                    .destroy(digest, Some((pace, &mut attempted)))
                    .await
                {
                    Ok(deleted) => refused |= !deleted,
                    Err(Stop::Budget) => return Ok(end(refused, End::Again)),
                    Err(Stop::Lease(error)) => return Err(error),
                    Err(Stop::Catalog(_)) => return Err(JobError::Unavailable),
                }
                self.catalog
                    .refresh(digest)
                    .await
                    .map_err(|_| JobError::Unavailable)?;
            }
        }
    }

    /// Deletes up to `BATCH` rows in one transaction and reports whether more may remain.
    async fn batch(&self, lease: &Lease) -> Result<bool, JobError> {
        let mut tx = lease.begin().await?;
        let more = match lease.kind() {
            JobKind::Attribution => {
                let deleted = attribution::scrub_tx(&mut tx, self.attribution_days, BATCH)
                    .await
                    .map_err(|_| JobError::Unavailable)?;
                deleted == u64::from(BATCH)
            }
            JobKind::Bans => ended_bans(&mut tx).await? == u64::from(BATCH),
            JobKind::Housekeeping => housekeeping(&mut tx).await?,
            JobKind::Reclaim | JobKind::Purges => return Err(JobError::Unavailable),
        };
        tx.commit().await?;
        Ok(more)
    }
}

async fn clock(tx: &mut Transaction<'_, Postgres>) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await
}

async fn ended_bans(tx: &mut Transaction<'_, Postgres>) -> Result<u64, sqlx::Error> {
    sqlx::query("SELECT 1 FROM fhost.network_policy WHERE id = 1 FOR UPDATE")
        .execute(&mut **tx)
        .await?;
    let now = clock(tx).await?;
    let deleted = sqlx::query(
        "DELETE FROM fhost.network_bans WHERE id IN (
             SELECT id FROM fhost.network_bans WHERE expires_at <= $1 LIMIT $2)",
    )
    .bind(now)
    .bind(i64::from(BATCH))
    .execute(&mut **tx)
    .await?;
    Ok(deleted.rows_affected())
}

/// A session or confirmation in use right now is skipped and waits for the next daily
/// run. Deleting a session's confirmations can still wait for a preview that is
/// pruning the same rows.
async fn housekeeping(tx: &mut Transaction<'_, Postgres>) -> Result<bool, sqlx::Error> {
    let now = clock(tx).await?;
    let mut left = u64::from(BATCH);
    left -= sqlx::query(
        // Materialized: a rescanned subquery would skip past its limit.
        "WITH doomed AS MATERIALIZED (
             SELECT id FROM fhost.action_confirmations WHERE expires_at <= $1
             LIMIT $2 FOR UPDATE SKIP LOCKED
         )
         DELETE FROM fhost.action_confirmations c USING doomed WHERE c.id = doomed.id",
    )
    .bind(now)
    .bind(left as i64)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    left -= sessions::delete_expired_tx(tx, now, left as i64).await?;
    // The newest finished job of each kind stays, however old.
    left -= sqlx::query(
        "WITH doomed AS MATERIALIZED (
             SELECT id FROM fhost.jobs j
             WHERE state IN ('succeeded', 'failed')
               AND finished_at <= $1 - interval '30 days'
               AND EXISTS (SELECT 1 FROM fhost.jobs n
                           WHERE n.kind = j.kind AND n.state IN ('succeeded', 'failed')
                             AND (n.finished_at, n.id) > (j.finished_at, j.id))
             LIMIT $2 FOR UPDATE SKIP LOCKED
         )
         DELETE FROM fhost.jobs j USING doomed WHERE j.id = doomed.id",
    )
    .bind(now)
    .bind(left as i64)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(left == 0)
}
