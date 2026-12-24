//! The scan policy and the scan results, shared by every server through PostgreSQL.

use std::{panic::AssertUnwindSafe, sync::Arc, time::Duration};

use futures_util::FutureExt;
use sqlx::{
    PgExecutor, PgPool, Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use tokio::time::{Instant, sleep, timeout};
use uuid::Uuid;

use super::{
    Catalog, Error, ModerationError, Staged, moderation::Verification, publish::lock_digest,
};
use crate::{
    scan::{Engine, ScanError, Scanner, Verdict},
    staff::audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
};

/// How often a waiting upload looks at the row again.
const POLL: Duration = Duration::from_millis(500);
/// Outlives [`SCAN_BUDGET`] with room to record the result.
const LEASE_SECONDS: f64 = 330.0;
/// Opening the staged copy and the client's own 280 s limit.
const SCAN_BUDGET: Duration = Duration::from_secs(300);
/// Tries, and the pause between them, to record a result through a database blip.
const RECORD_ATTEMPTS: u32 = 10;
const RECORD_PAUSE: Duration = Duration::from_secs(1);
/// Upload scans one server runs at once.
// shortcut: files that are slow to scan can fill every slot, and a `limit` result is not
// reused; only the upload rate bounds one client. Cap running scans per client if it bites.
pub(super) const SCAN_SLOTS: usize = 4;
const MAX_SIGNATURE_AGE: Duration = Duration::from_secs(48 * 3600);
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(10 * 60);
const DAY: Duration = Duration::from_secs(24 * 3600);
/// How long content that had a link is kept after a detection.
const INFECTED_HOLD_DAYS: i32 = 30;

/// Why a staged upload may not be published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanGate {
    /// Found infected, or already blocked for any reason.
    Infected,
    TooLarge,
    Unavailable,
}

/// Why the daemon cannot vouch for anything right now.
enum Unfit {
    Down,
    Stale,
    Database,
}

/// A clean scan for a release, not stored until [`record_release_tx`] records it in the
/// transaction that lifts the block.
#[derive(Debug, Clone)]
pub(crate) struct Cleared {
    digest: [u8; 32],
    token: Uuid,
    revision: i32,
    engine: Engine,
}

/// A row of `fhost.scans`, and the database clock as it was read.
#[derive(sqlx::FromRow)]
pub(super) struct Record {
    clean_at: Option<DateTime<Utc>>,
    clean_revision: Option<i32>,
    engine: Option<String>,
    signatures: Option<i64>,
    infected_at: Option<DateTime<Utc>>,
    failure: Option<String>,
    failures: i32,
    lease_until: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
}

const RECORD: &str = "SELECT clean_at, clean_revision, engine, signatures, infected_at, failure,
     failures, lease_until, clock_timestamp() AS now FROM fhost.scans WHERE digest = $1";

impl Record {
    pub(super) fn infected(&self) -> bool {
        self.infected_at
            .is_some_and(|infected| self.clean_at.is_none_or(|clean| infected > clean))
    }

    /// Clean under this revision, recently enough, and nothing has gone wrong since.
    pub(super) fn usable(&self, policy: Policy, now: DateTime<Utc>) -> bool {
        let lasts = DAY * policy.rescan_days.unsigned_abs();
        !self.infected()
            && self.failure.is_none()
            && self.clean_revision == Some(policy.revision)
            && self.clean_at.is_some_and(|clean| clean + lasts > now)
    }

    /// Found by this engine's version, with its signatures or newer ones: servers with
    /// daemons of their own would otherwise rescan each other's files in turn.
    fn by(&self, engine: &Engine) -> bool {
        self.engine.as_deref() == Some(engine.version.as_str())
            && self.signatures >= Some(engine.signatures.into())
    }
}

/// The scan row, held until the transaction ends. Take the digest first.
pub(super) async fn lock_record_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<Option<Record>, Error> {
    Ok(sqlx::query_as(&format!("{RECORD} FOR SHARE"))
        .bind(digest.as_slice())
        .fetch_optional(&mut **tx)
        .await?)
}

/// What a scan answered within its budget. A panic is no answer, and so gets recorded and
/// frees the digest.
async fn verdict_of(
    scan: impl Future<Output = Result<Verdict, ScanError>>,
) -> Result<Verdict, ScanError> {
    match AssertUnwindSafe(timeout(SCAN_BUDGET, scan))
        .catch_unwind()
        .await
    {
        Ok(Ok(verdict)) => verdict,
        _ => Err(ScanError::Unavailable),
    }
}

fn unavailable<E>(_: E) -> ScanGate {
    ScanGate::Unavailable
}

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

    /// The daemon's engine, if it answers and its signatures are current by database time.
    pub async fn scan_health(&self, scanner: &Scanner) -> Result<Engine, ScanGate> {
        self.health(scanner, &mut false).await
    }

    /// [`Catalog::scan_health`] that logs only while `warned` is unset.
    async fn health(&self, scanner: &Scanner, warned: &mut bool) -> Result<Engine, ScanGate> {
        let why = match self.check_engine(scanner).await {
            Ok(engine) => return Ok(engine),
            Err(Unfit::Down) => "scanner unavailable",
            Err(Unfit::Stale) => "scanner signatures are out of date",
            Err(Unfit::Database) => return Err(ScanGate::Unavailable),
        };
        if !std::mem::replace(warned, true) {
            tracing::warn!("{why}");
        }
        Err(ScanGate::Unavailable)
    }

    async fn check_engine(&self, scanner: &Scanner) -> Result<Engine, Unfit> {
        let engine = scanner.recent_engine().await.map_err(|_| Unfit::Down)?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.pool)
            .await
            .map_err(|_| Unfit::Database)?;
        if engine.signed_at < now - MAX_SIGNATURE_AGE || engine.signed_at > now + MAX_CLOCK_SKEW {
            return Err(Unfit::Stale);
        }
        Ok(engine)
    }

    /// Returns once the staged bytes have a usable clean result, scanning them if nobody
    /// else is, or says why not. Waits at most `wait`. A scan that was started goes on and
    /// records its result even if the caller stops waiting.
    pub async fn ensure_scanned(
        &self,
        scanner: &Scanner,
        staged: &Staged,
        wait: Duration,
    ) -> Result<(), ScanGate> {
        if !Arc::ptr_eq(&self.origin, &staged.origin) {
            return Err(ScanGate::Unavailable);
        }
        timeout(wait, self.scan_or_follow(scanner, staged))
            .await
            .unwrap_or(Err(ScanGate::Unavailable))
    }

    async fn scan_or_follow(&self, scanner: &Scanner, staged: &Staged) -> Result<(), ScanGate> {
        let mut failures_before = None;
        let mut warned = false;
        // Kept across rounds to hold our place in the queue.
        let mut queued = None;
        loop {
            let Some(policy) = self.policy().await.map_err(unavailable)? else {
                return Ok(());
            };
            if !policy.virus {
                return Ok(());
            }
            let record: Option<Record> = sqlx::query_as(RECORD)
                .bind(staged.digest.as_slice())
                .fetch_optional(&self.pool)
                .await
                .map_err(unavailable)?;
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM fhost.payloads WHERE digest = $1 AND blocked)",
            )
            .bind(staged.digest.as_slice())
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)?;
            if blocked || record.as_ref().is_some_and(Record::infected) {
                self.discard_staged(staged).await;
                return Err(ScanGate::Infected);
            }
            let failures = record.as_ref().map_or(0, |record| record.failures);
            let before = *failures_before.get_or_insert(failures);
            let mut leased = false;
            if let Some(record) = &record {
                // Another upload of these bytes found them too large while we waited.
                if record.failure.as_deref() == Some("limit") && record.failures > before {
                    return Err(ScanGate::TooLarge);
                }
                leased = record.lease_until.is_some_and(|until| until > record.now);
            }
            let engine = match self.health(scanner, &mut warned).await {
                Ok(engine) => engine,
                // The scan under way may still serve us: one missed answer decides nothing.
                Err(_) if leased => {
                    queued = None;
                    sleep(POLL).await;
                    continue;
                }
                Err(gate) => return Err(gate),
            };
            if record.is_some_and(|record| record.usable(policy, record.now) && record.by(&engine))
            {
                return Ok(());
            }
            if leased {
                // A slot must not sit in a queue place that nobody polls.
                queued = None;
                sleep(POLL).await;
                continue;
            }
            // The slot comes before the lease: a queued upload holds no digest.
            let slot =
                queued.get_or_insert_with(|| Box::pin(self.scan_slots.clone().acquire_owned()));
            let slot = tokio::select! {
                slot = slot => slot.map_err(unavailable)?,
                () = sleep(POLL) => continue,
            };
            queued = None;
            let catalog = self.clone();
            let scanner = scanner.clone();
            let copy = Staged {
                origin: staged.origin.clone(),
                ..*staged
            };
            // Detached, so that a client that goes away stops nothing.
            let leader = tokio::spawn(async move {
                let _slot = slot;
                catalog.lead_scan(&scanner, copy, engine).await
            });
            match leader.await.map_err(unavailable)? {
                Some(result) => return result,
                None => sleep(POLL).await,
            }
        }
    }

    /// Scans under the lease of the staged digest. `None` if there is nothing to take:
    /// somebody else holds it, or a result has arrived.
    async fn lead_scan(
        &self,
        scanner: &Scanner,
        staged: Staged,
        engine: Engine,
    ) -> Option<Result<(), ScanGate>> {
        let (token, revision) = match self.take_lease(staged.digest, &engine).await {
            Ok(lease) => lease?,
            Err(_) => return Some(Err(ScanGate::Unavailable)),
        };
        // Set after the database's lease began, so it does not end before that one.
        let lease_over = Instant::now() + Duration::from_secs_f64(LEASE_SECONDS);
        let scan = async {
            let bytes = self
                .staged_stream(&staged)
                .await
                .map_err(|_| ScanError::Source)?;
            scanner.scan(bytes, staged.size, staged.digest).await
        };
        let verdict = verdict_of(scan).await;
        if let Err(error) = &verdict {
            tracing::warn!(%error, "upload scan gave no verdict");
        }
        // `engine` was asked before the scan, so an update meanwhile makes the result
        // older, never newer.
        let record = || self.record_scan(staged.digest, token, revision, &engine, &verdict);
        // `record_scan` itself gives up once the lease is over.
        let mut recorded = record().await;
        let infected = matches!(verdict, Ok(Verdict::Infected(_)));
        let mut tries = 1;
        // A detection is not to be dropped while its lease could still record it.
        while recorded.is_err()
            && if infected {
                Instant::now() < lease_over
            } else {
                tries < RECORD_ATTEMPTS
            }
        {
            tries += 1;
            sleep(RECORD_PAUSE).await;
            recorded = record().await;
        }
        if !matches!(recorded, Ok(true)) {
            tracing::warn!("scan result was not recorded");
        }
        // Here, so that a client that went away leaves no infected copy behind.
        if infected {
            self.discard_staged(&staged).await;
        }
        Some(match verdict {
            // Refused even if it could not be recorded.
            Ok(Verdict::Infected(_)) => Err(ScanGate::Infected),
            Ok(Verdict::Clean) if matches!(recorded, Ok(true)) => Ok(()),
            Err(ScanError::Limit) => Err(ScanGate::TooLarge),
            _ => Err(ScanGate::Unavailable),
        })
    }

    /// The lease token and the policy revision the result will belong to.
    async fn take_lease(
        &self,
        digest: [u8; 32],
        engine: &Engine,
    ) -> Result<Option<(Uuid, i32)>, Error> {
        let mut tx = self.pool.begin().await?;
        lock_digest(&mut tx, digest).await?;
        sqlx::query("INSERT INTO fhost.scans (digest) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(digest.as_slice())
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT 1 FROM fhost.scans WHERE digest = $1 FOR UPDATE")
            .bind(digest.as_slice())
            .execute(&mut *tx)
            .await?;
        // Read after the lock, the clock included.
        let record: Record = sqlx::query_as(RECORD)
            .bind(digest.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        let blocked: bool =
            sqlx::query_scalar("SELECT blocked FROM fhost.payloads WHERE digest = $1")
                .bind(digest.as_slice())
                .fetch_one(&mut *tx)
                .await?;
        let Some(policy) = newest(&mut *tx).await?.filter(|policy| policy.virus) else {
            return Ok(None);
        };
        if blocked
            || record.infected()
            || (record.usable(policy, record.now) && record.by(engine))
            || record.lease_until.is_some_and(|until| until > record.now)
        {
            return Ok(None);
        }
        let token = Uuid::new_v4();
        sqlx::query(
            "UPDATE fhost.scans SET lease_token = $2,
                 lease_until = clock_timestamp() + make_interval(secs => $3)
             WHERE digest = $1",
        )
        .bind(digest.as_slice())
        .bind(token)
        .bind(LEASE_SECONDS)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some((token, policy.revision)))
    }

    /// Stores the outcome and ends the lease; `false` if the lease was no longer ours.
    async fn record_scan(
        &self,
        digest: [u8; 32],
        token: Uuid,
        revision: i32,
        engine: &Engine,
        verdict: &Result<Verdict, ScanError>,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await?;
        lock_digest(&mut tx, digest).await?;
        let until: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT lease_until FROM fhost.scans
             WHERE digest = $1 AND lease_token = $2 FOR UPDATE",
        )
        .bind(digest.as_slice())
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;
        if until.is_none_or(|until| until <= now) {
            return Ok(false);
        }
        let current: Record = sqlx::query_as(RECORD)
            .bind(digest.as_slice())
            .fetch_one(&mut *tx)
            .await?;
        // A result still usable and from newer signatures stays, unless this one is a
        // detection. The version does not matter: older signatures know less.
        let outranked = !matches!(verdict, Ok(Verdict::Infected(_)))
            && current.signatures > Some(engine.signatures.into())
            && newest(&mut *tx)
                .await?
                .is_some_and(|policy| current.usable(policy, current.now));
        if outranked {
            sqlx::query(
                "UPDATE fhost.scans SET lease_token = NULL, lease_until = NULL WHERE digest = $1",
            )
            .bind(digest.as_slice())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(true);
        }
        match verdict {
            Ok(Verdict::Clean) => {
                sqlx::query(
                    "UPDATE fhost.scans SET lease_token = NULL, lease_until = NULL,
                         clean_at = greatest(clock_timestamp(), infected_at),
                         clean_revision = $2, engine = $3,
                         signatures = $4, failure = NULL, failures = 0, next_at = NULL
                     WHERE digest = $1",
                )
                .bind(digest.as_slice())
                .bind(revision)
                .bind(&engine.version)
                .bind(i64::from(engine.signatures))
                .execute(&mut *tx)
                .await?;
            }
            Ok(Verdict::Infected(detection)) => {
                block_infected_tx(&mut tx, digest, detection).await?;
            }
            Err(error) => {
                let failure = match error {
                    ScanError::Limit => "limit",
                    ScanError::Unavailable => "scanner",
                    ScanError::Source => "storage",
                };
                sqlx::query(
                    "UPDATE fhost.scans SET lease_token = NULL, lease_until = NULL,
                         failure = $2, failures = failures + 1
                     WHERE digest = $1",
                )
                .bind(digest.as_slice())
                .bind(failure)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(true)
    }
}

/// Records a detection and blocks the content everywhere. Upload scans and rescans both
/// end here, so it is the one writer of `infected_at`. The caller holds the digest lock.
///
/// Blocked content is not scanned again, and a repeat changes only the scan row. A present
/// copy of content that ever had a link is held for [`INFECTED_HOLD_DAYS`], or longer if
/// a hold already says so; `reclaim` deletes it afterwards, whatever its links say.
pub(super) async fn block_infected_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
    detection: &str,
) -> Result<(), Error> {
    // Ends any lease: a clean scan already running must not override this.
    sqlx::query(
        "INSERT INTO fhost.scans AS s (digest, infected_at, detection)
         VALUES ($1, clock_timestamp(), $2)
         ON CONFLICT (digest) DO UPDATE SET lease_token = NULL, lease_until = NULL,
             infected_at = greatest(clock_timestamp(), s.clean_at + interval '1 microsecond'),
             detection = $2, failure = NULL, failures = 0, next_at = NULL",
    )
    .bind(digest.as_slice())
    .bind(detection)
    .execute(&mut **tx)
    .await?;
    let blocked_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "INSERT INTO fhost.restrictions
             (id, scope, source, kind, digest, reason, created_by_kind, created_at)
         VALUES ($1, 'digest', 'scanner', 'malware', $2, $3, 'system', clock_timestamp())
         ON CONFLICT (digest, kind) WHERE lifted_at IS NULL AND scope = 'digest'
         DO NOTHING
         RETURNING created_at",
    )
    .bind(Uuid::new_v4())
    .bind(digest.as_slice())
    .bind(AuditReason::Malware.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(blocked_at) = blocked_at else {
        return Ok(());
    };
    let subject: Uuid = sqlx::query_scalar(
        "UPDATE fhost.payloads SET blocked = true WHERE digest = $1 RETURNING subject_id",
    )
    .bind(digest.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    // `greatest` skips a NULL hold. A purge has detached its copies, which are not present.
    sqlx::query(
        "UPDATE fhost.generations
         SET hold_until = greatest(hold_until, $2 + make_interval(days => $3))
         WHERE digest = $1 AND state = 'present'
           AND EXISTS (SELECT 1 FROM fhost.links WHERE digest = $1)",
    )
    .bind(digest.as_slice())
    .bind(blocked_at)
    .bind(INFECTED_HOLD_DAYS)
    .execute(&mut **tx)
    .await?;
    audit::append(
        tx,
        AuditEvent::new(
            AuditActor::System,
            subject,
            AuditAction::MalwareBlock,
            AuditReason::Malware,
        ),
    )
    .await
    .map_err(|_| Error::Unavailable)
}

/// Stores the clean result of a release scan, if nothing has touched the scan row since
/// that scan began. The caller holds the digest lock and lifts the block in `tx`.
pub(super) async fn record_release_tx(
    tx: &mut Transaction<'_, Postgres>,
    cleared: &Cleared,
) -> Result<bool, sqlx::Error> {
    // Read after the digest lock; no one writes the row without it.
    let recorded = sqlx::query(
        "UPDATE fhost.scans SET lease_token = NULL, lease_until = NULL,
             clean_at = greatest(clock_timestamp(), infected_at + interval '1 microsecond'),
             clean_revision = $3, engine = $4, signatures = $5,
             failure = NULL, failures = 0, next_at = NULL
         WHERE digest = $1 AND lease_token = $2 AND lease_until > clock_timestamp()",
    )
    .bind(cleared.digest.as_slice())
    .bind(cleared.token)
    .bind(cleared.revision)
    .bind(&cleared.engine.version)
    .bind(i64::from(cleared.engine.signatures))
    .execute(&mut **tx)
    .await?;
    Ok(recorded.rows_affected() == 1)
}

impl Catalog {
    /// Scans the stored bytes of blocked content for a release, outside any transaction.
    /// Its lease replaces any other, and whoever writes the row next ends it.
    pub(crate) async fn scan_for_release(
        &self,
        (generation, size, digest, _): Verification,
    ) -> Result<Cleared, ModerationError> {
        let scanner = self.scanner.as_ref().ok_or(ModerationError::NoScanner)?;
        let engine = self
            .check_engine(scanner)
            .await
            .map_err(|unfit| match unfit {
                Unfit::Down => ModerationError::ScannerUnavailable,
                Unfit::Stale => ModerationError::SignaturesStale,
                Unfit::Database => ModerationError::Unavailable,
            })?;
        let token = Uuid::new_v4();
        let mut tx = self.pool.begin().await?;
        lock_digest(&mut tx, digest).await?;
        let revision = newest(&mut *tx)
            .await?
            .ok_or(ModerationError::Unavailable)?
            .revision;
        sqlx::query(
            "INSERT INTO fhost.scans AS s (digest, lease_token, lease_until)
             VALUES ($1, $2, clock_timestamp() + make_interval(secs => $3))
             ON CONFLICT (digest) DO UPDATE
                 SET lease_token = excluded.lease_token, lease_until = excluded.lease_until",
        )
        .bind(digest.as_slice())
        .bind(token)
        .bind(LEASE_SECONDS)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let verdict = verdict_of(async {
            let bytes = self
                .store
                .range(generation, 0..size)
                .await
                .map_err(|_| ScanError::Source)?;
            scanner.scan(bytes, size, digest).await
        })
        .await;
        let refusal = match verdict {
            Ok(Verdict::Clean) => {
                return Ok(Cleared {
                    digest,
                    token,
                    revision,
                    engine,
                });
            }
            Ok(Verdict::Infected(_)) => ModerationError::StillInfected,
            Err(ScanError::Limit) => ModerationError::ScanLimit,
            Err(ScanError::Unavailable) => ModerationError::ScannerUnavailable,
            // The bytes passed their verification just before: storage is failing now.
            Err(ScanError::Source) => ModerationError::Unavailable,
        };
        // Nothing to record: only give the lease back.
        sqlx::query(
            "UPDATE fhost.scans SET lease_token = NULL, lease_until = NULL
             WHERE digest = $1 AND lease_token = $2",
        )
        .bind(digest.as_slice())
        .bind(token)
        .execute(&self.pool)
        .await?;
        Err(refusal)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_scan_that_panics_is_unavailable() {
        let verdict = verdict_of(async { panic!("scan") }).await;
        assert_eq!(verdict, Err(ScanError::Unavailable));
    }
}
