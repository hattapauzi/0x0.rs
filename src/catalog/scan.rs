//! The scan policy, shared by every server through PostgreSQL.

use sqlx::{PgExecutor, PgPool, Postgres, Transaction};

use super::{Catalog, Error};

/// Held shared by whatever publishes and exclusively by [`apply`]. `fhost.require_scan`
/// (migration 0017) takes the same number for servers that do not.
const SCAN_POLICY_LOCK: i64 = 7_418_293_105_912_350;

/// The newest row of `fhost.scan_policies`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct Policy {
    pub revision: i32,
    pub virus: bool,
    pub rescan_days: i32,
}

/// Every stored file, linked or not, each counted once. Blocked content counts only as
/// infected, so the numbers need not add up to every file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct Coverage {
    #[sqlx(flatten)]
    pub policy: Policy,
    pub clean: i64,
    pub never_scanned: i64,
    /// Scanned clean, but too long ago or under an earlier revision.
    pub overdue: i64,
    pub too_large: i64,
    pub failing: i64,
    pub infected: i64,
    /// Some file has been overdue, or waiting for its first scan, for more than a day.
    pub late: bool,
}

async fn newest(executor: impl PgExecutor<'_>) -> Result<Option<Policy>, Error> {
    Ok(sqlx::query_as(
        "SELECT revision, virus, rescan_days FROM fhost.scan_policies
         ORDER BY revision DESC LIMIT 1",
    )
    .fetch_optional(executor)
    .await?)
}

impl Catalog {
    pub async fn policy(&self) -> Result<Option<Policy>, Error> {
        newest(&self.pool).await
    }
}

/// The policy, which cannot change until this transaction ends. Take it before any digest.
pub(super) async fn lock_policy_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<Policy>, Error> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(SCAN_POLICY_LOCK)
        .execute(&mut **tx)
        .await?;
    newest(&mut **tx).await
}

/// Makes this the policy of every server, or returns `None` because it already is.
/// Waits for links being published under the one before.
pub async fn apply(pool: &PgPool, virus: bool, rescan_days: i32) -> Result<Option<Policy>, Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SCAN_POLICY_LOCK)
        .execute(&mut *tx)
        .await?;
    let current = newest(&mut *tx).await?;
    if current.is_some_and(|policy| (policy.virus, policy.rescan_days) == (virus, rescan_days)) {
        return Ok(None);
    }
    let policy = sqlx::query_as(
        "INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES ($1, $2)
         RETURNING revision, virus, rescan_days",
    )
    .bind(virus)
    .bind(rescan_days)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(policy))
}

/// One statement, so one snapshot and one reading of the clock. `None`: never configured.
pub async fn coverage(pool: &PgPool) -> Result<Option<Coverage>, Error> {
    Ok(sqlx::query_as(
        "WITH clock AS (SELECT clock_timestamp() AS at),
         policy AS (
             SELECT revision, virus, rescan_days,
                 -- Since when scans have been required without a break.
                 (SELECT min(activated_at) FROM fhost.scan_policies
                  WHERE virus AND revision > coalesce(
                      (SELECT max(revision) FROM fhost.scan_policies WHERE NOT virus), 0))
                     AS required_since
             FROM fhost.scan_policies
             ORDER BY revision DESC LIMIT 1),
         revisions AS (
             SELECT revision, rescan_days,
                 lead(activated_at) OVER (ORDER BY revision) AS superseded_at
             FROM fhost.scan_policies),
         files AS (
             SELECT CASE
                     WHEN s.infected_at IS NOT NULL
                         AND (s.clean_at IS NULL OR s.infected_at > s.clean_at) THEN 'infected'
                     WHEN p.blocked THEN 'blocked'
                     WHEN s.failure = 'limit' THEN 'too_large'
                     WHEN s.failure IS NOT NULL THEN 'failing'
                     WHEN s.clean_at IS NULL THEN 'never_scanned'
                     ELSE 'clean'
                 END AS state,
                 -- Since when a scan is owed; never while scanning is off. A clean result
                 -- lasts as its own revision said, or until a later one replaced that.
                 -- `least` skips the NULL of a revision that still holds. A file never
                 -- scanned predates the requirement, which lets no new one out unscanned.
                 CASE
                     WHEN NOT policy.virus THEN NULL
                     WHEN s.clean_at IS NULL THEN policy.required_since
                     ELSE greatest(policy.required_since,
                         least(r.superseded_at,
                             s.clean_at + make_interval(days => r.rescan_days)))
                 END AS due
             FROM policy
             CROSS JOIN fhost.payloads p
             JOIN fhost.generations g
                 ON g.generation = p.generation AND g.digest = p.digest AND g.state = 'present'
             LEFT JOIN fhost.scans s ON s.digest = p.digest
             LEFT JOIN revisions r ON r.revision = s.clean_revision),
         judged AS (
             SELECT CASE WHEN state = 'clean' AND due <= at THEN 'overdue' ELSE state END AS state,
                 due <= at - interval '24 hours' AS late
             FROM files CROSS JOIN clock),
         counts AS (
             SELECT count(*) FILTER (WHERE state = 'clean') AS clean,
                 count(*) FILTER (WHERE state = 'never_scanned') AS never_scanned,
                 count(*) FILTER (WHERE state = 'overdue') AS overdue,
                 count(*) FILTER (WHERE state = 'too_large') AS too_large,
                 count(*) FILTER (WHERE state = 'failing') AS failing,
                 count(*) FILTER (WHERE state = 'infected') AS infected,
                 coalesce(bool_or(late AND state IN ('overdue', 'never_scanned')), false) AS late
             FROM judged)
         SELECT revision, virus, rescan_days, counts.* FROM policy CROSS JOIN counts",
    )
    .fetch_optional(pool)
    .await?)
}
