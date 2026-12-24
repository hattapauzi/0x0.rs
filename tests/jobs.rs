use std::time::Duration;

use futures_util::future::join_all;
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::time::timeout;
use uuid::Uuid;
use zero_host::jobs::{Enqueued, Failure, JobError, JobKind, Lease, claim, enqueue};

const WAIT: Duration = Duration::from_secs(5);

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
    ] {
        enqueue(&pool, kind).await.unwrap();
        let lease = claimed(&pool).await;
        assert_eq!(lease.kind(), kind);
        lease.complete().await.unwrap();
        assert_eq!(job(&pool).await.0, "succeeded");
    }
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

#[sqlx::test]
async fn takeover_waits_for_an_open_batch(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    enqueue(&pool_a, JobKind::Reclaim).await.unwrap();
    let lease = claimed(&pool_a).await;
    sqlx::query("UPDATE fhost.jobs SET lease_until = clock_timestamp() + interval '1 second'")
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
    sqlx::query("SELECT pg_sleep(1.1)")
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
