mod support;

use futures_util::future::join_all;
use sqlx::{Connection, PgPool, postgres::PgPoolOptions};
use support::{WAIT, session, wait_for_blocker};
use tokio::time::timeout;
use uuid::Uuid;
use zero_host::jobs::{Enqueued, Failure, JobError, JobKind, Lease, claim, enqueue, schedule_due};

async fn second_pool(pool: &PgPool) -> PgPool {
    PgPoolOptions::new()
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap()
}

async fn claimed(pool: &PgPool) -> Lease {
    claim(pool).await.unwrap().expect("a claimable job")
}

async fn expire(pool: &PgPool) {
    sqlx::query(
        "UPDATE fhost.jobs SET lease_until = clock_timestamp() - interval '1 second'
         WHERE state = 'running'",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Every column of every row, to show that nothing changed.
async fn rows(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT j::text FROM fhost.jobs j ORDER BY created_at")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// State, attempts, failure and seconds until `run_after` of the newest job.
async fn job(pool: &PgPool) -> (String, i32, Option<String>, f64) {
    sqlx::query_as(
        "SELECT state, attempts, failure,
                EXTRACT(EPOCH FROM run_after - clock_timestamp())::float8
         FROM fhost.jobs ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test]
async fn duplicate_triggers_make_one_job(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    let results = timeout(
        WAIT,
        join_all((0..16).map(|i| {
            let pool = if i % 2 == 0 { &pool_a } else { &pool_b };
            enqueue(pool, JobKind::Reclaim)
        })),
    )
    .await
    .unwrap();

    let mut created: Vec<Uuid> = Vec::new();
    let mut existing: Vec<Uuid> = Vec::new();
    for result in results {
        match result.unwrap() {
            Enqueued::Created(id) => created.push(id),
            Enqueued::Existing(id) => existing.push(id),
        }
    }
    assert_eq!(created.len(), 1);
    assert_eq!(existing, vec![created[0]; 15]);
}

#[sqlx::test]
async fn every_kind_is_stored_and_claimed(pool: PgPool) {
    for kind in [
        JobKind::Reclaim,
        JobKind::Attribution,
        JobKind::Bans,
        JobKind::Purges,
        JobKind::Housekeeping,
        JobKind::Scans,
    ] {
        enqueue(&pool, kind).await.unwrap();
        let lease = claimed(&pool).await;
        assert_eq!(lease.kind(), kind);
        lease.complete().await.unwrap();
        assert_eq!(job(&pool).await.0, "succeeded");
    }
}

/// A v0.5 worker takes any job that is due, and knows nothing of `scans`.
#[sqlx::test]
async fn a_v05_worker_does_not_claim_the_scans_job(pool: PgPool) {
    // The claim of v0.5, as it shipped.
    let v05 = async || {
        sqlx::query_scalar::<_, String>(
            "UPDATE fhost.jobs SET state = 'running', attempts = attempts + 1,
                 lease_token = gen_random_uuid(),
                 lease_until = clock_timestamp() + make_interval(secs => 120)
             WHERE id = (
                 SELECT id FROM fhost.jobs
                 WHERE (state = 'pending' AND run_after <= clock_timestamp())
                    OR (state = 'running' AND lease_until <= clock_timestamp() AND attempts < 5)
                 ORDER BY run_after
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1)
             RETURNING kind",
        )
        .fetch_optional(&pool)
        .await
        .unwrap()
    };
    enqueue(&pool, JobKind::Scans).await.unwrap();
    assert_eq!(v05().await, None);
    // Nor after the job has gone back to the queue.
    claimed(&pool).await.again().await.unwrap();
    assert_eq!(v05().await, None);
    claimed(&pool).await.release().await.unwrap();
    assert_eq!(v05().await, None);
    claimed(&pool).await.fail(Failure::Storage).await.unwrap();
    assert_eq!(v05().await, None);
    enqueue(&pool, JobKind::Bans).await.unwrap();
    assert_eq!(v05().await.as_deref(), Some("bans"));
}

/// A scanner that is still starting is asked again soon, not only at the next interval.
#[sqlx::test]
async fn a_scanner_failure_is_retried_like_any_other(pool: PgPool) {
    enqueue(&pool, JobKind::Scans).await.unwrap();
    for (attempt, delay) in [30.0, 60.0, 120.0, 240.0].into_iter().enumerate() {
        claimed(&pool).await.fail(Failure::Scanner).await.unwrap();
        let (state, attempts, failure, _) = job(&pool).await;
        assert_eq!(
            (state.as_str(), attempts, failure.as_deref()),
            ("pending", attempt as i32 + 1, Some("scanner"))
        );
        // The scans job keeps its time in `due_after`.
        let due: f64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM due_after - clock_timestamp())::float8 FROM fhost.jobs",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(due > delay - 10.0 && due <= delay, "{due}");
        sqlx::query("UPDATE fhost.jobs SET run_after = clock_timestamp()")
            .execute(&pool)
            .await
            .unwrap();
    }
    claimed(&pool).await.fail(Failure::Scanner).await.unwrap();
    let (state, attempts, ..) = job(&pool).await;
    assert_eq!((state.as_str(), attempts), ("failed", 5));
}

#[sqlx::test]
async fn one_claimer_wins(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    enqueue(&pool_a, JobKind::Bans).await.unwrap();
    let (a, b) = timeout(WAIT, async { tokio::join!(claim(&pool_a), claim(&pool_b)) })
        .await
        .unwrap();
    assert_eq!(
        u8::from(a.unwrap().is_some()) + u8::from(b.unwrap().is_some()),
        1
    );
}

#[sqlx::test]
async fn a_stale_worker_changes_nothing(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    for method in ["begin", "renew", "complete", "again", "release", "fail"] {
        enqueue(&pool_a, JobKind::Reclaim).await.unwrap();
        let stale = claimed(&pool_a).await;
        expire(&pool_a).await;
        // Expiry alone ends ownership, before anyone takes over.
        assert_eq!(stale.renew().await, Err(JobError::Stale));
        let owner = claimed(&pool_b).await;
        let before = rows(&pool_a).await;
        let result = match method {
            "begin" => stale.begin().await.map(drop),
            "renew" => stale.renew().await,
            "complete" => stale.complete().await,
            "again" => stale.again().await,
            "release" => stale.release().await,
            _ => stale.fail(Failure::Storage).await,
        };
        assert_eq!(result, Err(JobError::Stale), "{method}");
        assert_eq!(rows(&pool_a).await, before, "{method}");
        owner.complete().await.unwrap();
    }
}

/// The row is locked, not changed, so PostgreSQL does not recheck a waiter's
/// WHERE clause: the lease must be judged after the lock is granted.
#[sqlx::test]
async fn a_lease_that_expires_during_a_lock_wait_is_stale(pool: PgPool) {
    let mut blocker = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut blocker)
        .await
        .unwrap();
    let mut outcomes = Vec::new();
    for method in ["begin", "renew", "complete", "again", "release", "fail"] {
        enqueue(&pool, JobKind::Reclaim).await.unwrap();
        let lease = claimed(&pool).await;
        sqlx::query(
            "UPDATE fhost.jobs SET lease_until = clock_timestamp() + interval '2 seconds'
             WHERE state = 'running'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let before = rows(&pool).await;
        let mut lock = blocker.begin().await.unwrap();
        sqlx::query("SELECT id FROM fhost.jobs WHERE state = 'running' FOR UPDATE")
            .execute(&mut *lock)
            .await
            .unwrap();
        let call = async {
            match method {
                "begin" => lease.begin().await.map(drop),
                "renew" => lease.renew().await,
                "complete" => lease.complete().await,
                "again" => lease.again().await,
                "release" => lease.release().await,
                _ => lease.fail(Failure::Storage).await,
            }
        };
        let elapse = async {
            wait_for_blocker(&pool, pid).await;
            // The wait must have started while the lease was still live.
            let live: bool = sqlx::query_scalar(
                "SELECT lease_until > clock_timestamp() FROM fhost.jobs WHERE state = 'running'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!(live, "{method}");
            sqlx::query(
                "SELECT pg_sleep_until(lease_until + interval '100 milliseconds')
                 FROM fhost.jobs WHERE state = 'running'",
            )
            .execute(&pool)
            .await
            .unwrap();
            lock.rollback().await.unwrap();
        };
        let (result, ()) = timeout(WAIT, async { tokio::join!(call, elapse) })
            .await
            .unwrap();
        outcomes.push((method, result, rows(&pool).await == before));
        sqlx::query("DELETE FROM fhost.jobs")
            .execute(&pool)
            .await
            .unwrap();
    }
    for (method, result, unchanged) in &outcomes {
        assert!(
            *result == Err(JobError::Stale) && *unchanged,
            "{method}: {outcomes:?}"
        );
    }
}

#[sqlx::test]
async fn completion_races_new_triggers(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    for _ in 0..20 {
        enqueue(&pool_a, JobKind::Reclaim).await.unwrap();
        let lease = claimed(&pool_a).await;
        let (completed, triggers) = timeout(WAIT, async {
            tokio::join!(
                lease.complete(),
                join_all((0..4).map(|_| enqueue(&pool_b, JobKind::Reclaim)))
            )
        })
        .await
        .unwrap();
        completed.unwrap();
        for trigger in triggers {
            trigger.unwrap();
        }
        let active: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM fhost.jobs WHERE state IN ('pending', 'running')",
        )
        .fetch_one(&pool_a)
        .await
        .unwrap();
        assert!(active <= 1, "{active}");
        sqlx::query("DELETE FROM fhost.jobs")
            .execute(&pool_a)
            .await
            .unwrap();
    }
}

#[sqlx::test]
async fn takeover_waits_for_an_open_batch(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    enqueue(&pool_a, JobKind::Reclaim).await.unwrap();
    let lease = claimed(&pool_a).await;
    sqlx::query("UPDATE fhost.jobs SET lease_until = clock_timestamp() + interval '3 seconds'")
        .execute(&pool_a)
        .await
        .unwrap();
    let batch = lease.begin().await.unwrap();
    assert!(
        timeout(WAIT, claim(&pool_b))
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    // The committed lease has now elapsed; only the batch's row lock protects the job.
    sqlx::query("SELECT pg_sleep(3.1)")
        .execute(&pool_b)
        .await
        .unwrap();
    assert!(
        timeout(WAIT, claim(&pool_b))
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    // A duplicate trigger must not wait for the batch either.
    assert!(matches!(
        timeout(WAIT, enqueue(&pool_b, JobKind::Reclaim))
            .await
            .unwrap(),
        Ok(Enqueued::Existing(_))
    ));
    batch.commit().await.unwrap();
    // The batch renewed the lease, so it is still ours.
    assert!(claim(&pool_b).await.unwrap().is_none());
    lease.complete().await.unwrap();
}

#[sqlx::test]
async fn retries_are_bounded(pool: PgPool) {
    enqueue(&pool, JobKind::Purges).await.unwrap();
    for (attempt, wait) in [30.0, 60.0, 120.0, 240.0].into_iter().enumerate() {
        claimed(&pool).await.fail(Failure::Database).await.unwrap();
        let (state, attempts, failure, ahead) = job(&pool).await;
        assert_eq!(state, "pending");
        assert_eq!(attempts, attempt as i32 + 1);
        assert_eq!(failure.as_deref(), Some("database"));
        assert!(ahead > wait - 5.0 && ahead <= wait, "{ahead} for {wait}");
        assert!(claim(&pool).await.unwrap().is_none());
        sqlx::query("UPDATE fhost.jobs SET run_after = clock_timestamp()")
            .execute(&pool)
            .await
            .unwrap();
    }
    claimed(&pool).await.fail(Failure::Internal).await.unwrap();
    let (state, attempts, failure, _) = job(&pool).await;
    assert_eq!((state.as_str(), attempts), ("failed", 5));
    assert_eq!(failure.as_deref(), Some("internal"));
    assert!(claim(&pool).await.unwrap().is_none());

    assert!(matches!(
        enqueue(&pool, JobKind::Purges).await,
        Ok(Enqueued::Created(_))
    ));
    for attempt in 1..=5 {
        let _abandoned = claimed(&pool).await;
        assert_eq!(job(&pool).await.1, attempt);
        expire(&pool).await;
    }
    assert!(claim(&pool).await.unwrap().is_none());
    let (state, attempts, failure, _) = job(&pool).await;
    assert_eq!((state.as_str(), attempts), ("failed", 5));
    assert_eq!(failure.as_deref(), Some("internal"));
    assert!(matches!(
        enqueue(&pool, JobKind::Purges).await,
        Ok(Enqueued::Created(_))
    ));
}

#[sqlx::test]
async fn release_and_again_do_not_use_up_attempts(pool: PgPool) {
    enqueue(&pool, JobKind::Housekeeping).await.unwrap();
    claimed(&pool).await.fail(Failure::Storage).await.unwrap();
    sqlx::query("UPDATE fhost.jobs SET run_after = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();

    claimed(&pool).await.release().await.unwrap();
    let (state, attempts, _, ahead) = job(&pool).await;
    assert_eq!((state.as_str(), attempts), ("pending", 1));
    assert!(ahead <= 0.0);

    claimed(&pool).await.again().await.unwrap();
    let (state, attempts, failure, ahead) = job(&pool).await;
    assert_eq!((state.as_str(), attempts, failure), ("pending", 0, None));
    assert!(ahead <= 0.0);
}

const KINDS: [JobKind; 7] = [
    JobKind::Reclaim,
    JobKind::Attribution,
    JobKind::Bans,
    JobKind::Purges,
    JobKind::Housekeeping,
    JobKind::Scans,
    JobKind::Nsfw,
];

async fn scheduled(pool: &PgPool) -> u32 {
    timeout(WAIT, schedule_due(pool)).await.unwrap().unwrap()
}

/// `last_interval` of every kind, to show which intervals were marked covered.
async fn intervals(pool: &PgPool) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT kind, to_char(last_interval AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
         FROM fhost.job_schedules ORDER BY kind",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn interval(pool: &PgPool, kind: JobKind) -> String {
    let all = intervals(pool).await;
    let found = all.into_iter().find(|(name, _)| name == kind.as_str());
    found.and_then(|(_, at)| at).expect("a covered interval")
}

async fn set_clock(pool: &PgPool, at: &str) {
    sqlx::query("UPDATE public.test_clock SET at = $1::timestamptz")
        .bind(at)
        .execute(pool)
        .await
        .unwrap();
}

/// A pool whose unqualified `clock_timestamp()` reads a settable table, in a
/// session time zone with an odd offset from UTC.
async fn clocked(pool: &PgPool, at: &str) -> PgPool {
    for sql in [
        "CREATE TABLE public.test_clock (at timestamptz NOT NULL)",
        "INSERT INTO public.test_clock VALUES (now())",
        "CREATE FUNCTION public.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
         AS 'SELECT at FROM public.test_clock'",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    set_clock(pool, at).await;
    let options = pool.connect_options().as_ref().clone().options([
        ("search_path", "public,pg_catalog"),
        ("TimeZone", "Asia/Kathmandu"),
    ]);
    PgPoolOptions::new().connect_with(options).await.unwrap()
}

#[sqlx::test]
async fn first_run_enqueues_every_kind(pool: PgPool) {
    assert_eq!(scheduled(&pool).await, 7);
    for kind in KINDS {
        assert!(matches!(
            enqueue(&pool, kind).await,
            Ok(Enqueued::Existing(_))
        ));
    }
    assert_eq!(scheduled(&pool).await, 0);
}

#[sqlx::test]
async fn downtime_catches_up_once(pool: PgPool) {
    scheduled(&pool).await;
    while let Some(lease) = claim(&pool).await.unwrap() {
        lease.complete().await.unwrap();
    }
    sqlx::query("UPDATE fhost.job_schedules SET last_interval = last_interval - interval '3 days'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(scheduled(&pool).await, 7);
    assert_eq!(scheduled(&pool).await, 0);
}

#[sqlx::test]
async fn two_schedulers_do_not_duplicate(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    let results = timeout(
        WAIT,
        join_all((0..8).map(|i| schedule_due(if i % 2 == 0 { &pool_a } else { &pool_b }))),
    )
    .await
    .unwrap();
    let created: u32 = results.into_iter().map(Result::unwrap).sum();
    assert_eq!(created, 7);
    assert_eq!(rows(&pool_a).await.len(), 7);
}

#[sqlx::test]
async fn a_running_job_does_not_swallow_an_interval(pool: PgPool) {
    sqlx::query("INSERT INTO fhost.job_schedules VALUES ('reclaim', '2020-01-01 00:00:00+00')")
        .execute(&pool)
        .await
        .unwrap();
    enqueue(&pool, JobKind::Reclaim).await.unwrap();
    let lease = claimed(&pool).await;
    enqueue(&pool, JobKind::Bans).await.unwrap();
    // Five are created; pending bans counts as covered, running reclaim does not.
    assert_eq!(scheduled(&pool).await, 5);
    let old = "2020-01-01 00:00:00";
    assert_eq!(interval(&pool, JobKind::Reclaim).await, old);
    for kind in KINDS {
        assert_eq!(interval(&pool, kind).await == old, kind == JobKind::Reclaim);
    }
    lease.complete().await.unwrap();
    assert_eq!(scheduled(&pool).await, 1);
    assert_ne!(interval(&pool, JobKind::Reclaim).await, old);
}

#[sqlx::test]
async fn one_failing_kind_does_not_stop_the_others(pool: PgPool) {
    // Reclaim is scheduled first, so every other kind comes after the error.
    for sql in [
        "CREATE FUNCTION public.refuse() RETURNS trigger LANGUAGE plpgsql
         AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$",
        "CREATE TRIGGER refuse BEFORE INSERT ON fhost.jobs
         FOR EACH ROW WHEN (NEW.kind = 'reclaim') EXECUTE FUNCTION public.refuse()",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    assert_eq!(
        timeout(WAIT, schedule_due(&pool)).await.unwrap(),
        Err(JobError::Unavailable)
    );
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM fhost.jobs ORDER BY kind")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        kinds,
        [
            "attribution",
            "bans",
            "housekeeping",
            "nsfw",
            "purges",
            "scans"
        ]
    );
}

/// A job appears between the scheduler's read and its insert.
#[sqlx::test]
async fn a_job_queued_during_scheduling_is_judged_again(pool: PgPool) {
    let mut blocker = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut blocker)
        .await
        .unwrap();
    for (state, covered) in [("pending", true), ("running", false)] {
        let mut lock = blocker.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO fhost.jobs (id, kind, state, lease_token, lease_until)
             VALUES ($1, 'reclaim', $2,
                     CASE WHEN $2 = 'running' THEN $1 END,
                     CASE WHEN $2 = 'running' THEN clock_timestamp() END)",
        )
        .bind(Uuid::new_v4())
        .bind(state)
        .execute(&mut *lock)
        .await
        .unwrap();
        let commit = async {
            wait_for_blocker(&pool, pid).await;
            lock.commit().await.unwrap();
        };
        let (created, ()) = timeout(WAIT, async { tokio::join!(scheduled(&pool), commit) })
            .await
            .unwrap();
        assert_eq!(created, 6, "{state}");
        let marked = intervals(&pool)
            .await
            .iter()
            .any(|(kind, at)| kind == "reclaim" && at.is_some());
        assert_eq!(marked, covered, "{state}");
        sqlx::query("TRUNCATE fhost.jobs, fhost.job_schedules")
            .execute(&pool)
            .await
            .unwrap();
    }
}

#[sqlx::test]
async fn intervals_are_floored_to_the_cadence_in_utc(pool: PgPool) {
    let clock = clocked(&pool, "2026-03-04 10:44:59.9+00").await;
    assert_eq!(scheduled(&clock).await, 7);
    for (kind, expected) in KINDS.into_iter().zip([
        "2026-03-04 10:00:00",
        "2026-03-04 10:00:00",
        "2026-03-04 10:00:00",
        "2026-03-04 10:30:00",
        "2026-03-04 00:00:00",
        "2026-03-04 10:00:00",
        "2026-03-04 10:00:00",
    ]) {
        assert_eq!(interval(&pool, kind).await, expected, "{}", kind.as_str());
    }
}

#[sqlx::test]
async fn a_clock_step_back_creates_nothing(pool: PgPool) {
    let clock = clocked(&pool, "2026-03-04 10:05+00").await;
    assert_eq!(scheduled(&clock).await, 7);
    sqlx::query("DELETE FROM fhost.jobs")
        .execute(&pool)
        .await
        .unwrap();
    let before = intervals(&pool).await;
    set_clock(&pool, "2026-03-01 10:05+00").await;
    assert_eq!(scheduled(&clock).await, 0);
    assert_eq!(intervals(&pool).await, before);
}

#[sqlx::test]
async fn the_interval_is_judged_after_the_schedule_lock(pool: PgPool) {
    let clock = clocked(&pool, "2026-03-04 10:05+00").await;
    scheduled(&clock).await;
    sqlx::query("DELETE FROM fhost.jobs")
        .execute(&pool)
        .await
        .unwrap();
    let mut blocker = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut blocker)
        .await
        .unwrap();
    // Kinds are scheduled in order, so this stops the call at its first one.
    let mut lock = blocker.begin().await.unwrap();
    sqlx::query("SELECT kind FROM fhost.job_schedules WHERE kind = 'reclaim' FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    // Already due before the wait, and a later interval by the end of it.
    set_clock(&pool, "2026-03-04 11:05+00").await;
    let advance = async {
        wait_for_blocker(&pool, pid).await;
        set_clock(&pool, "2026-03-04 12:05+00").await;
        lock.rollback().await.unwrap();
    };
    let (created, ()) = timeout(WAIT, async { tokio::join!(scheduled(&clock), advance) })
        .await
        .unwrap();
    // Housekeeping's day has not changed.
    assert_eq!(created, 6);
    assert_eq!(
        interval(&pool, JobKind::Reclaim).await,
        "2026-03-04 12:00:00"
    );
}
