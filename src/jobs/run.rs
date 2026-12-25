//! What each job kind does, one short fenced batch at a time.

use std::{collections::HashSet, time::Duration};

use sqlx::{
    PgPool, Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use tokio::{
    sync::watch,
    time::{Instant, timeout},
};
use uuid::Uuid;

use super::{Failure, JobError, JobKind, Lease, claim, postpone, schedule_due, sweep_and_claim};
use crate::{
    catalog::{
        Catalog, Deletion, DuePhase, Error, Pace, Reclaimed, Rescan, ScorePhase, Stop, attribution,
        nsfw::{self, Mode},
    },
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
/// The range of `expired_link_days`.
pub const EXPIRED_LINK_DAYS: std::ops::RangeInclusive<u32> = 1..=3650;
/// How often an idle worker looks for a job.
const WORKER_POLL: Duration = Duration::from_secs(5);
/// A drain stops taking the scans and nsfw jobs up after this long, so that the pass of a
/// systemd timer ends and the next one can queue the other kinds.
const DRAIN_SCAN_BUDGET: Duration = Duration::from_secs(10 * 60);
/// Long enough for the drain to end, short enough for the next timer to find the job due.
const DRAIN_SCAN_PAUSE: Duration = Duration::from_secs(60);
/// This many files in a row that could not be scanned or scored end a run.
const SCAN_FAILURES: u32 = 20;
const SCHEDULER_POLL: Duration = Duration::from_secs(30);
/// Doubles with each further database failure, up to the maximum.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// How a run that kept its lease ended.
enum End {
    Done,
    /// Done, unless the NSFW policy is no longer the one of `revision`: then again.
    /// `results`: the run got some.
    Scored {
        revision: Option<i32>,
        results: bool,
    },
    Again,
    /// Asked to stop with work left.
    Stopped,
    Failed(Failure),
}

pub struct Maintenance {
    pub catalog: Catalog,
    pub pool: PgPool,
    /// `0` removes all attribution.
    pub attribution_days: u32,
    pub expired_link_days: u32,
    /// Turns `true` to stop: between batches and objects the job goes back to the queue.
    pub stop: watch::Receiver<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    Idle,
    Done(JobKind),
    /// Work is left and the job is queued again.
    Again(JobKind),
    /// Stopped on request: the job is queued again and the attempt not counted.
    Released(JobKind),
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

    /// Runs due jobs until asked to stop or, with `drain`, until none is due.
    /// `false` if a drain did not get that far or one of its jobs did not succeed.
    pub async fn work(&self, drain: bool) -> bool {
        self.work_within(drain, RUN_BUDGET, DRAIN_SCAN_BUDGET).await
    }

    /// [`Maintenance::work`] with the time a run may take, and the time after which a
    /// drain puts the scans job off.
    pub async fn work_within(&self, drain: bool, run: Duration, scans: Duration) -> bool {
        let began = Instant::now();
        // Scoring can take hours, so it has a lane of its own and holds up no other kind.
        let (scored, mut scoring_ended) = watch::channel(false);
        let scoring = async {
            let clean = self.lane(true, drain, run, (began, scans)).await;
            scored.send_replace(true);
            clean
        };
        // A drain goes on serving the other kinds while it scores: no timer starts another
        // process until this one has ended.
        let others = async {
            let mut clean = true;
            loop {
                let last = !drain || *scoring_ended.borrow();
                clean &= self.lane(false, drain, run, (began, scans)).await;
                if last || self.stopping() {
                    return clean;
                }
                let _ = timeout(WORKER_POLL, scoring_ended.wait_for(|ended| *ended)).await;
            }
        };
        let (others, scoring) = tokio::join!(others, scoring);
        others && scoring
    }

    async fn lane(
        &self,
        scoring: bool,
        drain: bool,
        run: Duration,
        (began, scans): (Instant, Duration),
    ) -> bool {
        let mut clean = true;
        let mut drained = false;
        repeat(&self.stop, async || {
            // A claim that errs may still have committed.
            let (abandoned, lease) = sweep_and_claim(&self.pool, Some(scoring))
                .await
                .inspect_err(|_| clean = false)?;
            if abandoned > 0 {
                clean = false;
                tracing::warn!("job failed");
            }
            let Some(lease) = lease else {
                drained = drain;
                return Ok(if drain {
                    Next::Exit
                } else {
                    Next::After(WORKER_POLL)
                });
            };
            let kind = lease.kind().as_str();
            match self.run_within(lease, run).await {
                Ok(Ran::Done(_)) => tracing::info!(kind, "job succeeded"),
                Ok(Ran::Again(done)) => {
                    tracing::info!(kind, "job has work left");
                    if drain
                        && matches!(done, JobKind::Scans | JobKind::Nsfw)
                        && began.elapsed() >= scans
                    {
                        postpone(&self.pool, done, DRAIN_SCAN_PAUSE).await?;
                    }
                }
                Ok(Ran::Released(_)) => tracing::info!(kind, "job released"),
                Ok(Ran::Failed(_)) => {
                    clean = false;
                    tracing::warn!(kind, "job failed");
                }
                Ok(Ran::Idle) => {}
                Err(error) => {
                    // The end of the job was not recorded.
                    clean &= error == JobError::Stale;
                    return Err(error);
                }
            }
            Ok(Next::Now)
        })
        .await;
        !drain || (drained && clean)
    }

    /// Runs a claimed job. `Stale` means the lease was lost, lapsed or taken over:
    /// nothing was recorded.
    pub async fn run(&self, lease: Lease) -> Result<Ran, JobError> {
        self.run_within(lease, RUN_BUDGET).await
    }

    async fn run_within(&self, lease: Lease, budget: Duration) -> Result<Ran, JobError> {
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
                self.batches(&lease, started + budget).await
            }
            JobKind::Reclaim if !EXPIRED_LINK_DAYS.contains(&self.expired_link_days) => {
                Ok(End::Failed(Failure::Internal))
            }
            JobKind::Reclaim => self.reclaim(&lease, started + budget).await,
            JobKind::Purges => self.purges(&lease, started + budget).await,
            JobKind::Scans => {
                let mut recorded = false;
                let end = self.scans(&lease, started + budget, &mut recorded).await;
                // What a result has just cleared may be media that waited for it.
                if recorded {
                    nsfw::queue_if_on(&self.pool).await;
                }
                end
            }
            JobKind::Nsfw => self.scores(&lease, started + budget).await,
        };
        let failure = match end {
            Ok(End::Done) => {
                lease.complete().await?;
                return Ok(Ran::Done(kind));
            }
            Ok(End::Scored { revision, results }) => {
                return self.complete_scoring(lease, revision, results).await;
            }
            Ok(End::Again) => {
                lease.again().await?;
                return Ok(Ran::Again(kind));
            }
            Ok(End::Stopped) => {
                lease.release().await?;
                return Ok(Ran::Released(kind));
            }
            Ok(End::Failed(failure)) => failure,
            Err(JobError::Stale) => return Err(JobError::Stale),
            Err(JobError::Unavailable) => Failure::Database,
        };
        lease.fail(failure).await?;
        Ok(Ran::Failed(kind))
    }

    /// Completes the `nsfw` job only while the policy it worked under is the newest: a
    /// `policy apply` that finds the job running queues nothing.
    async fn complete_scoring(
        &self,
        lease: Lease,
        revision: Option<i32>,
        results: bool,
    ) -> Result<Ran, JobError> {
        let mut tx = lease.begin().await?;
        let now = nsfw::locked_revision(&mut tx)
            .await
            .map_err(|_| JobError::Unavailable)?;
        if now == revision {
            lease.complete_in(&mut *tx).await?;
            tx.commit().await?;
            return Ok(Ran::Done(JobKind::Nsfw));
        }
        // Ends the lock on the job row, which the next two take.
        tx.rollback().await?;
        if results {
            lease.progressed().await?;
        }
        lease.again().await?;
        Ok(Ran::Again(JobKind::Nsfw))
    }

    async fn batches(&self, lease: &Lease, until: Instant) -> Result<End, JobError> {
        while self.batch(lease).await? {
            if self.stopping() {
                return Ok(End::Stopped);
            }
            if Instant::now() >= until {
                return Ok(End::Again);
            }
        }
        Ok(End::Done)
    }

    /// Expires and forgets links, then deletes the bytes nothing keeps.
    async fn reclaim(&self, lease: &Lease, until: Instant) -> Result<End, JobError> {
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
                if self.stopping() {
                    return Ok(End::Stopped);
                }
                if Instant::now() >= until {
                    return Ok(End::Again);
                }
            }
        }

        // Nothing is claimed for deletion before this.
        if !self.right_storage().await? {
            return Ok(End::Failed(Failure::Storage));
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
                    .reclaimable_to(after, last, PAGE)
                    .await
                    .map_err(unavailable)?;
                for generation in found {
                    if self.stopping() {
                        return Ok(End::Stopped);
                    }
                    if attempted && Instant::now() >= until {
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
                match next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
        }
        // Earlier refusals still in backoff were not found, and still count.
        refused = refused || self.catalog.deletion_refused().await.map_err(unavailable)?;
        Ok(end(refused, End::Done))
    }

    /// Moves every pending, confirmed purge as far as it can go now.
    async fn purges(&self, lease: &Lease, until: Instant) -> Result<End, JobError> {
        if !self.right_storage().await? {
            return Ok(End::Failed(Failure::Storage));
        }
        let pace = Pace {
            lease,
            until,
            stop: &self.stop,
        };
        let mut attempted = false;
        let mut processed = false;
        let mut worst = Deletion::Done;
        let end = |worst, otherwise| match worst {
            Deletion::Refused => End::Failed(Failure::Storage),
            // A copy another worker holds is work left.
            Deletion::TakenOver => End::Again,
            Deletion::Done => otherwise,
        };
        // Random start and around, as in `reclaim`: hanging objects cannot always be first.
        let mut start = [0; 32];
        getrandom::fill(&mut start).map_err(|_| JobError::Unavailable)?;
        for (mut after, last) in [(Some(start), [0xff; 32]), (None, start)] {
            loop {
                let digests = self
                    .catalog
                    .pending_purges(after, PAGE)
                    .await
                    .map_err(|_| JobError::Unavailable)?;
                after = digests.last().copied();
                let more = after.is_some_and(|after| after < last);
                for digest in digests.into_iter().take_while(|digest| *digest <= last) {
                    if self.stopping() {
                        return Ok(End::Stopped);
                    }
                    if processed && Instant::now() >= until {
                        return Ok(end(worst, End::Again));
                    }
                    processed = true;
                    lease.renew().await?;
                    match self
                        .catalog
                        .destroy(digest, Some((pace, &mut attempted)))
                        .await
                    {
                        Ok(outcome) => worst = worst.max(outcome),
                        Err(Stop::Budget) if self.stopping() => return Ok(End::Stopped),
                        Err(Stop::Budget) => return Ok(end(worst, End::Again)),
                        Err(Stop::Lease(error)) => return Err(error),
                        Err(Stop::Catalog(_)) => return Err(JobError::Unavailable),
                    }
                    self.catalog
                        .refresh(digest)
                        .await
                        .map_err(|_| JobError::Unavailable)?;
                }
                if !more {
                    break;
                }
            }
        }
        Ok(end(worst, End::Done))
    }

    /// Scans the stored files that are due, one at a time: files never scanned first, then
    /// the oldest results, then retries. Every file taken up leaves that list, or ends the
    /// run, or is passed by the cursor, so none can hold back the others.
    async fn scans(
        &self,
        lease: &Lease,
        until: Instant,
        recorded: &mut bool,
    ) -> Result<End, JobError> {
        let unavailable = |_| JobError::Unavailable;
        let Some(policy) = self.catalog.policy().await.map_err(unavailable)? else {
            return Ok(End::Done);
        };
        if !policy.virus {
            return Ok(End::Done);
        }
        let Some(scanner) = self.catalog.scanner() else {
            tracing::warn!("scans are required, and this worker has no scanner socket");
            return Ok(End::Failed(Failure::Scanner));
        };
        // Once before anything is touched: an outage leaves every result as it was.
        if self.catalog.fit_engine(scanner).await?.is_none() {
            return Ok(End::Failed(Failure::Scanner));
        }
        if !self.right_storage().await? {
            return Ok(End::Failed(Failure::Storage));
        }
        let pace = Pace {
            lease,
            until,
            stop: &self.stop,
        };
        let mut attempted = false;
        let mut streak = 0;
        for phase in DuePhase::ALL {
            let mut after = None;
            loop {
                let (due, next) = self
                    .catalog
                    .due_files(policy, phase, after.as_ref(), PAGE)
                    .await
                    .map_err(unavailable)?;
                for digest in due {
                    if self.stopping() {
                        return Ok(End::Stopped);
                    }
                    if attempted && Instant::now() >= until {
                        if *recorded {
                            lease.progressed().await?;
                        }
                        return Ok(End::Again);
                    }
                    match self.catalog.rescan(scanner, digest, pace).await? {
                        // A recorded file has renewed the lease with its result, so only
                        // this needs a commit of its own.
                        Rescan::Skipped => lease.renew().await?,
                        Rescan::Recorded => {
                            *recorded = true;
                            streak = 0;
                        }
                        // Broken files that are tried again say nothing about the rest.
                        Rescan::Failed(failure) if phase != DuePhase::Retry => {
                            streak += 1;
                            if streak == SCAN_FAILURES {
                                return Ok(End::Failed(failure));
                            }
                        }
                        Rescan::Failed(_) => {}
                        Rescan::Unfit => return Ok(End::Failed(Failure::Scanner)),
                        Rescan::Stopped => return Ok(End::Stopped),
                    }
                    attempted = true;
                }
                match next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
        }
        Ok(End::Done)
    }

    /// Blocks what stored scores show under `reject`, then scores what is due: files with no
    /// current score newest first, then retries, then the newest again while uploads keep
    /// arriving.
    async fn scores(&self, lease: &Lease, until: Instant) -> Result<End, JobError> {
        let unavailable = |_| JobError::Unavailable;
        let policy = self.catalog.nsfw_policy().await.map_err(unavailable)?;
        let revision = policy.map(|policy| policy.revision);
        let Some(policy) = policy.filter(|policy| policy.mode != Mode::Off) else {
            return Ok(End::Scored {
                revision,
                results: false,
            });
        };
        let pace = Pace {
            lease,
            until,
            stop: &self.stop,
        };
        let phases: &[ScorePhase] = match policy.mode {
            // First, as it needs no scorer.
            Mode::Reject => &[ScorePhase::Flagged, ScorePhase::New, ScorePhase::Retry],
            _ => &[ScorePhase::New, ScorePhase::Retry],
        };
        // Without this, every upload would cost a walk of everything stored.
        let whole = self.catalog.whole_walk_due(policy.revision).await;
        let whole = whole.map_err(unavailable)?;
        let mut model = String::new();
        let mut attempted = false;
        let mut results = false;
        let mut streak = 0;
        // Frames that could not be taken, of pictures and of videos.
        let mut undecoded = [0; 2];
        let mut unfit = false;
        // What the run has come to, so that looking again cannot go round for ever.
        let mut seen = HashSet::new();
        for round in 0.. {
            // After the lists, the newest once more: uploads during the run found this job
            // running and queued nothing.
            let (phase, again) = match phases.get(round) {
                Some(&phase) => (phase, false),
                None => (ScorePhase::New, true),
            };
            if phase == ScorePhase::New && !again {
                let Some((scorer, _)) = self.catalog.scoring() else {
                    tracing::warn!("NSFW scoring is on, and this worker has no scorer socket");
                    return Ok(End::Failed(Failure::Scorer));
                };
                // Once before any file is touched: an outage is held against none.
                let Ok(found) = scorer.model().await else {
                    tracing::warn!("NSFW scorer unavailable");
                    return Ok(End::Failed(Failure::Scorer));
                };
                model = found.as_str().to_owned();
                if !self.right_storage().await? {
                    return Ok(End::Failed(Failure::Storage));
                }
            }
            let mut found = false;
            let mut after = None;
            while !phase.given_up(undecoded) {
                let (due, next) = self
                    .catalog
                    .due_scores(policy, &model, phase, after.as_ref(), PAGE)
                    .await
                    .map_err(unavailable)?;
                // Pages with nothing due add up too.
                if self.stopping() {
                    return Ok(End::Stopped);
                }
                lease.renew().await?;
                let nothing = due.iter().all(|(digest, _)| seen.contains(digest));
                for (digest, video) in due {
                    if self.stopping() {
                        return Ok(End::Stopped);
                    }
                    if attempted && Instant::now() >= until {
                        if results {
                            lease.progressed().await?;
                        }
                        return Ok(End::Again);
                    }
                    if phase == ScorePhase::Flagged {
                        self.catalog.block_flagged(lease, digest).await?;
                        attempted = true;
                        results = true;
                        continue;
                    }
                    if phase.given_up(undecoded) {
                        break;
                    }
                    let new = seen.insert(digest);
                    if (again && !new) || nsfw::skips_video(video, undecoded) {
                        continue;
                    }
                    found = true;
                    match self
                        .catalog
                        .rescore(digest, &mut undecoded, &mut unfit, pace)
                        .await?
                    {
                        Rescan::Skipped => lease.renew().await?,
                        Rescan::Recorded => {
                            attempted = true;
                            results = true;
                            streak = 0;
                        }
                        Rescan::Failed(failure) => {
                            attempted = true;
                            // Broken files that are tried again say nothing about the rest.
                            if phase != ScorePhase::Retry {
                                streak += 1;
                                if streak == SCAN_FAILURES {
                                    return Ok(End::Failed(failure));
                                }
                            }
                        }
                        Rescan::Unfit => return Ok(End::Failed(Failure::Scorer)),
                        Rescan::Stopped => return Ok(End::Stopped),
                    }
                }
                match next {
                    // Unless this run reads the whole list, a page with nothing due ends it.
                    Some(next) if phase != ScorePhase::New || (whole && !again) || !nothing => {
                        after = Some(next);
                    }
                    _ => break,
                }
            }
            if again && !found {
                break;
            }
        }
        if unfit {
            return Ok(End::Failed(Failure::Scorer));
        }
        Ok(End::Scored { revision, results })
    }

    /// The server's marker, then a sample of the known files: the sample also covers a server
    /// and a worker that share the same wrong settings.
    async fn right_storage(&self) -> Result<bool, JobError> {
        let unavailable = |_| JobError::Unavailable;
        Ok(self
            .catalog
            .storage_is_marked()
            .await
            .map_err(unavailable)?
            && self
                .catalog
                .storage_holds_files()
                .await
                .map_err(unavailable)?)
    }

    fn stopping(&self) -> bool {
        *self.stop.borrow()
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
            JobKind::Reclaim | JobKind::Purges | JobKind::Scans | JobKind::Nsfw => {
                return Err(JobError::Unavailable);
            }
        };
        tx.commit().await?;
        Ok(more)
    }
}

/// Queues due jobs every 30 s until asked to stop.
pub async fn scheduler(pool: &PgPool, stop: &watch::Receiver<bool>) {
    repeat(stop, async || {
        let queued = schedule_due(pool).await?;
        if queued > 0 {
            tracing::info!(queued, "jobs queued");
        }
        Ok(Next::After(SCHEDULER_POLL))
    })
    .await;
}

enum Next {
    Now,
    After(Duration),
    Exit,
}

/// Repeats `step` until it or `stop` says to end. A database that goes away is
/// waited for; a stop request cuts any wait short.
async fn repeat(
    stop: &watch::Receiver<bool>,
    mut step: impl AsyncFnMut() -> Result<Next, JobError>,
) {
    let mut stop = stop.clone();
    let mut backoff = FIRST_BACKOFF;
    while !*stop.borrow() {
        let wait = match step().await {
            Ok(next) => {
                backoff = FIRST_BACKOFF;
                match next {
                    Next::Now => continue,
                    Next::After(wait) => wait,
                    Next::Exit => return,
                }
            }
            // The lease lapsed or was taken over; a later claim deals with the job.
            Err(JobError::Stale) => {
                tracing::warn!("job lease lost");
                continue;
            }
            Err(JobError::Unavailable) => {
                tracing::warn!("database unavailable; retrying");
                let wait = backoff;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                wait
            }
        };
        let _ = timeout(wait, stop.wait_for(|stopping| *stopping)).await;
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
    left -= nsfw::forget_scores_tx(tx, now, left as i64).await?;
    Ok(left == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn repeat_backs_off_and_stops_at_once() {
        let (stop, stopped) = watch::channel(false);
        let stop = std::sync::Arc::new(stop);
        let mut calls = Vec::new();
        repeat(&stopped, async || {
            calls.push(Instant::now());
            match calls.len() {
                // Eight failures, a success, a failure again, then a long wait.
                9 => Ok(Next::After(Duration::from_secs(5))),
                11 => {
                    let stop = stop.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        stop.send_replace(true);
                    });
                    Ok(Next::After(Duration::from_secs(3600)))
                }
                _ => Err(JobError::Unavailable),
            }
        })
        .await;
        let mut waits: Vec<u64> = calls.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
        waits.push(calls[10].elapsed().as_secs());
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60, 5, 1, 10]);
    }
}
