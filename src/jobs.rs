//! The job queue and its fenced leases. What each kind does lives in `run`.

mod run;

use std::{fmt, time::Duration};

use sqlx::{
    PgExecutor, PgPool, Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use uuid::Uuid;

pub use run::{EXPIRED_LINK_DAYS, Maintenance, Ran, scheduler};

const LEASE_SECONDS: i32 = 120;
const MAX_ATTEMPTS: i32 = 5;
/// Doubles with each further failed attempt.
const FIRST_RETRY_SECONDS: i32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    Reclaim,
    Attribution,
    Bans,
    Purges,
    Housekeeping,
    Scans,
    Nsfw,
}

impl JobKind {
    pub const ALL: [Self; 7] = [
        Self::Reclaim,
        Self::Attribution,
        Self::Bans,
        Self::Purges,
        Self::Housekeeping,
        Self::Scans,
        Self::Nsfw,
    ];

    /// How often the scheduler queues this kind.
    pub fn cadence(self) -> Duration {
        Duration::from_secs(match self {
            Self::Reclaim | Self::Attribution | Self::Bans | Self::Scans | Self::Nsfw => 60 * 60,
            Self::Purges => 15 * 60,
            Self::Housekeeping => 24 * 60 * 60,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reclaim => "reclaim",
            Self::Attribution => "attribution",
            Self::Bans => "bans",
            Self::Purges => "purges",
            Self::Housekeeping => "housekeeping",
            Self::Scans => "scans",
            Self::Nsfw => "nsfw",
        }
    }

    pub fn parse(kind: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == kind)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueued {
    Created(Uuid),
    Existing(Uuid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobError {
    /// The lease expired or another worker owns the job now.
    Stale,
    Unavailable,
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stale => f.write_str("job lease lost"),
            Self::Unavailable => f.write_str("job queue unavailable"),
        }
    }
}

impl std::error::Error for JobError {}

impl From<sqlx::Error> for JobError {
    // Driver text is dropped on purpose.
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Database,
    Storage,
    Internal,
    /// The daemon could not be reached, or its signatures are too old.
    Scanner,
    /// The NSFW scorer or the frame decoder could not be used.
    Scorer,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Storage => "storage",
            Self::Internal => "internal",
            Self::Scanner => "scanner",
            Self::Scorer => "scorer",
        }
    }
}

/// Queues `kind` unless a job of that kind is already pending or running.
pub async fn enqueue(pool: &PgPool, kind: JobKind) -> Result<Enqueued, JobError> {
    // A second round is only needed if the conflicting job finished in between.
    for _ in 0..4 {
        // Read first: an insert conflicting with a running batch would wait for it.
        let existing: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM fhost.jobs WHERE kind = $1 AND state IN ('pending', 'running')",
        )
        .bind(kind.as_str())
        .fetch_optional(pool)
        .await?;
        if let Some(id) = existing {
            return Ok(Enqueued::Existing(id));
        }
        if let Some(id) = insert(pool, kind).await? {
            return Ok(Enqueued::Created(id));
        }
    }
    Err(JobError::Unavailable)
}

/// `None` if a job of that kind is already pending or running.
pub(crate) async fn insert(
    executor: impl PgExecutor<'_>,
    kind: JobKind,
) -> Result<Option<Uuid>, JobError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO fhost.jobs (id, kind) VALUES ($1, $2)
         ON CONFLICT (kind) WHERE state IN ('pending', 'running') DO NOTHING
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(kind.as_str())
    .fetch_optional(executor)
    .await?)
}

/// Puts off the queued job of `kind`.
async fn postpone(pool: &PgPool, kind: JobKind, delay: Duration) -> Result<(), JobError> {
    sqlx::query(
        "UPDATE fhost.jobs SET run_after = clock_timestamp() + make_interval(secs => $2)
         WHERE kind = $1 AND state = 'pending'",
    )
    .bind(kind.as_str())
    .bind(delay.as_secs_f64())
    .execute(pool)
    .await?;
    Ok(())
}

/// Queues every kind whose current interval no job covers yet, and returns how
/// many jobs it created. Missed intervals are not replayed. A kind that fails
/// does not stop the others; the first error is returned.
pub async fn schedule_due(pool: &PgPool) -> Result<u32, JobError> {
    let mut created = 0;
    let mut failed = None;
    for kind in JobKind::ALL {
        match schedule(pool, kind).await {
            Ok(new) => created += u32::from(new),
            Err(error) => failed = failed.or(Some(error)),
        }
    }
    failed.map_or(Ok(created), Err)
}

/// One transaction: the schedule row lock serializes schedulers.
async fn schedule(pool: &PgPool, kind: JobKind) -> Result<bool, JobError> {
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO fhost.job_schedules (kind) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(kind.as_str())
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT kind FROM fhost.job_schedules WHERE kind = $1 FOR UPDATE")
        .bind(kind.as_str())
        .execute(&mut *tx)
        .await?;
    // A statement of its own, so the clock is read after any wait for that lock.
    // A clock that stepped back gives an earlier interval, which is never due.
    let due: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT now.interval
         FROM fhost.job_schedules s,
              (SELECT to_timestamp(floor(extract(epoch FROM clock_timestamp()) / $2) * $2)
                   AS interval) now
         WHERE s.kind = $1 AND (s.last_interval IS NULL OR s.last_interval < now.interval)",
    )
    .bind(kind.as_str())
    .bind(kind.cadence().as_secs() as i64)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(interval) = due else {
        return Ok(false);
    };
    // As in `enqueue`, another round is only needed if a job appeared after the read.
    for _ in 0..4 {
        // Not locked: a running batch holds its job row.
        let active: Option<String> = sqlx::query_scalar(
            "SELECT state FROM fhost.jobs WHERE kind = $1 AND state IN ('pending', 'running')",
        )
        .bind(kind.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let created = match active.as_deref() {
            // It may have started before this interval: leave the interval due.
            Some("running") => return Ok(false),
            // It has not started, so it will cover this interval.
            Some(_) => false,
            None if insert(&mut *tx, kind).await?.is_some() => true,
            None => continue,
        };
        sqlx::query("UPDATE fhost.job_schedules SET last_interval = $2 WHERE kind = $1")
            .bind(kind.as_str())
            .bind(interval)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(created);
    }
    Err(JobError::Unavailable)
}

/// One kind's line of `maintenance status`.
pub struct Status {
    pub kind: String,
    /// Of the unfinished job, else of the latest finished one.
    pub state: String,
    pub last_success: Option<DateTime<Utc>>,
    pub attempts: i32,
    pub failure: Option<String>,
    /// `ok` or `working`, or why not.
    pub health: String,
}

/// Every kind, judged by the database clock in one statement. A scans or nsfw job is
/// `working` while its pass gets results, however long that pass lasts.
pub async fn status(pool: &PgPool) -> Result<Vec<Status>, JobError> {
    type Row = (
        String,
        String,
        Option<DateTime<Utc>>,
        i32,
        Option<String>,
        String,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "WITH now AS (SELECT clock_timestamp() AS at)
         SELECT k.kind,
             CASE WHEN a.state = 'running' AND a.lease_until <= now.at THEN 'stalled'
                  ELSE coalesce(a.state, f.state, 'none') END,
             s.at,
             coalesce(a.attempts, f.attempts, 0),
             coalesce(a.failure, f.failure),
             CASE WHEN a.state = 'running' AND a.lease_until <= now.at THEN 'stalled'
                  WHEN j.last_interval > now.at THEN 'clock-jumped'
                  WHEN k.kind IN ('scans', 'nsfw') AND a.failure IS NULL
                      AND a.progress_at >= now.at - make_interval(secs => 2 * k.cadence)
                      THEN 'working'
                  WHEN f.state = 'failed' THEN 'failed'
                  WHEN s.at IS NULL THEN 'never-succeeded'
                  WHEN s.at < now.at - make_interval(secs => 2 * k.cadence) THEN 'overdue'
                  ELSE 'ok' END
         FROM unnest($1::text[], $2::float8[]) WITH ORDINALITY AS k(kind, cadence, n)
         CROSS JOIN now
         LEFT JOIN fhost.jobs a ON a.kind = k.kind AND a.state IN ('pending', 'running')
         LEFT JOIN LATERAL (
             SELECT state, attempts, failure FROM fhost.jobs
             WHERE kind = k.kind AND state IN ('succeeded', 'failed')
             ORDER BY finished_at DESC, id DESC LIMIT 1) f ON true
         LEFT JOIN LATERAL (
             SELECT max(finished_at) AS at FROM fhost.jobs
             WHERE kind = k.kind AND state = 'succeeded') s ON true
         LEFT JOIN fhost.job_schedules j ON j.kind = k.kind
         ORDER BY k.n",
    )
    .bind(JobKind::ALL.map(JobKind::as_str).to_vec())
    .bind(
        JobKind::ALL
            .map(|kind| kind.cadence().as_secs_f64())
            .to_vec(),
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(kind, state, last_success, attempts, failure, health)| Status {
                kind,
                state,
                last_success,
                attempts,
                failure,
                health,
            },
        )
        .collect())
}

/// Takes the longest-due job, including one whose owner's lease has elapsed.
pub async fn claim(pool: &PgPool) -> Result<Option<Lease>, JobError> {
    Ok(sweep_and_claim(pool, None).await?.1)
}

/// [`claim`] that also says how many abandoned jobs it ended as `failed`. With `scoring`,
/// only the `nsfw` job (`true`) or only the other kinds (`false`).
async fn sweep_and_claim(
    pool: &PgPool,
    scoring: Option<bool>,
) -> Result<(u64, Option<Lease>), JobError> {
    // A job abandoned on its last attempt fails instead of running again.
    let abandoned = sqlx::query(
        "UPDATE fhost.jobs SET state = 'failed', failure = 'internal',
             lease_token = NULL, lease_until = NULL, finished_at = clock_timestamp()
         WHERE id IN (
             SELECT id FROM fhost.jobs
             WHERE state = 'running' AND lease_until <= clock_timestamp() AND attempts >= $1
             FOR UPDATE SKIP LOCKED)",
    )
    .bind(MAX_ATTEMPTS)
    .execute(pool)
    .await?
    .rows_affected();
    let token = Uuid::new_v4();
    let row: Option<(Uuid, String)> = sqlx::query_as(
        "UPDATE fhost.jobs SET state = 'running', attempts = attempts + 1,
             progress_at = coalesce(progress_at, clock_timestamp()),
             lease_token = $1, lease_until = clock_timestamp() + make_interval(secs => $2)
         WHERE id = (
             SELECT id FROM fhost.jobs
             WHERE ((state = 'pending' AND coalesce(due_after, run_after) <= clock_timestamp())
                    OR (state = 'running' AND lease_until <= clock_timestamp() AND attempts < $3))
                 AND ($4::boolean IS NULL OR (kind = 'nsfw') = $4)
             ORDER BY coalesce(due_after, run_after)
             FOR UPDATE SKIP LOCKED
             LIMIT 1)
         RETURNING id, kind",
    )
    .bind(token)
    .bind(f64::from(LEASE_SECONDS))
    .bind(MAX_ATTEMPTS)
    .bind(scoring)
    .fetch_optional(pool)
    .await?;
    let Some((id, kind)) = row else {
        return Ok((abandoned, None));
    };
    let lease = Lease {
        pool: pool.clone(),
        id,
        kind: JobKind::parse(&kind).ok_or(JobError::Unavailable)?,
        token,
    };
    Ok((abandoned, Some(lease)))
}

/// Ownership of one running job. Every method fails with `Stale` once it is lost.
pub struct Lease {
    pool: PgPool,
    id: Uuid,
    kind: JobKind,
    token: Uuid,
}

impl Lease {
    pub fn kind(&self) -> JobKind {
        self.kind
    }

    /// Renews the lease and hands over the transaction, which keeps the job row
    /// locked until the batch commits or rolls back.
    pub async fn begin(&self) -> Result<Transaction<'static, Postgres>, JobError> {
        let mut tx = self.pool.begin().await?;
        self.extend(&mut *tx).await?;
        Ok(tx)
    }

    pub async fn renew(&self) -> Result<(), JobError> {
        self.extend(&self.pool).await
    }

    pub async fn complete(self) -> Result<(), JobError> {
        self.complete_in(&self.pool).await
    }

    /// [`Lease::complete`] on `executor`, such as a transaction from [`Lease::begin`].
    async fn complete_in(&self, executor: impl PgExecutor<'_>) -> Result<(), JobError> {
        let sql = fenced(
            "state = 'succeeded', failure = NULL, finished_at = clock_timestamp(),
             lease_token = NULL, lease_until = NULL",
        );
        let changed = sqlx::query(&sql)
            .bind(self.id)
            .bind(self.token)
            .execute(executor)
            .await?;
        owned(changed.rows_affected())
    }

    /// Back to pending now with a full set of attempts, for work left to do.
    pub async fn again(self) -> Result<(), JobError> {
        self.update(
            "state = 'pending', attempts = 0, failure = NULL, run_after = clock_timestamp(),
             lease_token = NULL, lease_until = NULL",
        )
        .await
    }

    /// Notes that this run of the job got somewhere.
    async fn progressed(&self) -> Result<(), JobError> {
        self.update("progress_at = clock_timestamp()").await
    }

    /// Back to pending now without counting this attempt, for a worker shutting down.
    pub async fn release(self) -> Result<(), JobError> {
        self.update(
            "state = 'pending', attempts = attempts - 1, run_after = clock_timestamp(),
             lease_token = NULL, lease_until = NULL",
        )
        .await
    }

    /// Schedules a retry, or ends the job as `failed` on its last attempt.
    pub async fn fail(self, failure: Failure) -> Result<(), JobError> {
        let sql = fenced(
            "state = CASE WHEN attempts >= $3 THEN 'failed' ELSE 'pending' END,
             finished_at = CASE WHEN attempts >= $3 THEN clock_timestamp() END,
             run_after = clock_timestamp() + make_interval(secs => $4 * power(2, attempts - 1)),
             failure = $5, lease_token = NULL, lease_until = NULL",
        );
        let changed = sqlx::query(&sql)
            .bind(self.id)
            .bind(self.token)
            .bind(MAX_ATTEMPTS)
            .bind(f64::from(FIRST_RETRY_SECONDS))
            .bind(failure.as_str())
            .execute(&self.pool)
            .await?;
        owned(changed.rows_affected())
    }

    async fn extend(&self, executor: impl PgExecutor<'_>) -> Result<(), JobError> {
        let sql = fenced("lease_until = clock_timestamp() + make_interval(secs => $3)");
        let changed = sqlx::query(&sql)
            .bind(self.id)
            .bind(self.token)
            .bind(f64::from(LEASE_SECONDS))
            .execute(executor)
            .await?;
        owned(changed.rows_affected())
    }

    async fn update(&self, assignments: &'static str) -> Result<(), JobError> {
        let changed = sqlx::query(&fenced(assignments))
            .bind(self.id)
            .bind(self.token)
            .execute(&self.pool)
            .await?;
        owned(changed.rows_affected())
    }
}

/// An update of the job `$1` owned by token `$2`. The row is locked before the
/// lease is judged: a waiter's plain WHERE is not rechecked if the blocker
/// changed nothing.
fn fenced(assignments: &str) -> String {
    format!(
        "WITH owned AS MATERIALIZED (
             SELECT id, lease_until FROM fhost.jobs
             WHERE id = $1 AND lease_token = $2 AND state = 'running' FOR UPDATE
         )
         UPDATE fhost.jobs j SET {assignments}
         FROM owned WHERE j.id = owned.id AND owned.lease_until > clock_timestamp()"
    )
}

fn owned(rows: u64) -> Result<(), JobError> {
    if rows == 0 {
        Err(JobError::Stale)
    } else {
        Ok(())
    }
}
