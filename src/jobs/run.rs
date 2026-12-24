//! What each job kind does, one short fenced batch at a time.

use std::time::Duration;

use sqlx::{
    PgPool, Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use tokio::time::Instant;

use super::{Failure, JobError, JobKind, Lease, claim};
use crate::{
    catalog::{Catalog, attribution},
    staff::sessions,
};

/// Most rows one batch deletes.
const BATCH: u32 = 1000;
/// A longer run goes back to the queue, so it cannot starve the other kinds.
const RUN_BUDGET: Duration = Duration::from_secs(60);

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
        let failure = match kind {
            // No handler yet.
            JobKind::Reclaim | JobKind::Purges => Failure::Internal,
            // A setting no scrub accepts is not the database's fault.
            JobKind::Attribution
                if self.attribution_days > attribution::MAX_CATALOG_ATTRIBUTION_DAYS =>
            {
                Failure::Internal
            }
            JobKind::Attribution | JobKind::Bans | JobKind::Housekeeping => {
                let started = Instant::now();
                loop {
                    match self.batch(&lease).await {
                        Ok(false) => {
                            lease.complete().await?;
                            return Ok(Ran::Done(kind));
                        }
                        Ok(true) if started.elapsed() < RUN_BUDGET => {}
                        Ok(true) => {
                            lease.again().await?;
                            return Ok(Ran::Again(kind));
                        }
                        Err(JobError::Stale) => return Err(JobError::Stale),
                        Err(JobError::Unavailable) => break Failure::Database,
                    }
                }
            }
        };
        lease.fail(failure).await?;
        Ok(Ran::Failed(kind))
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
