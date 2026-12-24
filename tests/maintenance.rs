mod support;

use std::{net::IpAddr, time::Duration};

use sqlx::{Connection, PgPool};
use support::{WAIT, catalog, session, wait_for_blocker};
use tokio::time::timeout;
use uuid::Uuid;
use zero_host::{
    catalog::{Error, Limits},
    jobs::{JobError, JobKind, Maintenance, Ran, claim, enqueue},
    limits::{LimitConfig, Limiter},
    staff::{Credential, Secret, Staff},
};

fn maintenance(pool: &PgPool, attribution_days: u32) -> (tempfile::TempDir, Maintenance) {
    let (root, catalog) = catalog(pool, Limits::default());
    let maintenance = Maintenance {
        catalog,
        pool: pool.clone(),
        attribution_days,
        expired_link_days: 30,
    };
    (root, maintenance)
}

async fn run(m: &Maintenance, kind: JobKind) -> Ran {
    enqueue(&m.pool, kind).await.unwrap();
    timeout(WAIT, m.run_one()).await.unwrap().unwrap()
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

async fn strings(pool: &PgPool, sql: &str) -> Vec<String> {
    sqlx::query_scalar(sql).fetch_all(pool).await.unwrap()
}

/// A link with attribution stored `age` ago and disclosable for 30 days from then.
async fn attributed(pool: &PgPool, id: &str, age: &str) {
    exec(
        pool,
        "INSERT INTO fhost.payloads (digest) VALUES (sha256('x')) ON CONFLICT DO NOTHING",
    )
    .await;
    sqlx::query(
        "INSERT INTO fhost.links (id, digest, canonical_name, extension, state)
         VALUES ($1, sha256('x'), $1, '.txt', 'active')",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
         SELECT $1, '192.0.2.1', at, at + interval '30 days'
         FROM (SELECT clock_timestamp() - $2::interval AS at) stored",
    )
    .bind(id)
    .bind(age)
    .execute(pool)
    .await
    .unwrap();
}

async fn attributions(pool: &PgPool) -> Vec<String> {
    strings(
        pool,
        "SELECT link_id FROM fhost.link_attribution ORDER BY 1",
    )
    .await
}

async fn account(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO fhost.staff_accounts (id, name, role, password_hash)
         VALUES (gen_random_uuid(), 'seed', 'admin', 'unused') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A ban of `network` that ends `ends` from now; permanent without it.
async fn ban(pool: &PgPool, by: Uuid, network: &str, ends: Option<&str>) {
    sqlx::query(
        "INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at, expires_at)
         VALUES (gen_random_uuid(), $1::cidr, 'spam', $2,
                 clock_timestamp() - interval '1 day', clock_timestamp() + $3::interval)",
    )
    .bind(network)
    .bind(by)
    .bind(ends)
    .execute(pool)
    .await
    .unwrap();
}

async fn bans(pool: &PgPool) -> Vec<String> {
    strings(
        pool,
        "SELECT network::text FROM fhost.network_bans ORDER BY 1",
    )
    .await
}

async fn job(pool: &PgPool) -> (String, Option<String>) {
    sqlx::query_as("SELECT state, failure FROM fhost.jobs ORDER BY created_at DESC LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn zero_days_removes_all_attribution(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 0);
    attributed(&pool, "fresh", "0 seconds").await;
    attributed(&pool, "older", "3 days").await;
    ban(&pool, account(&pool).await, "192.0.2.0/24", None).await;
    assert_eq!(
        run(&m, JobKind::Attribution).await,
        Ran::Done(JobKind::Attribution)
    );
    assert!(attributions(&pool).await.is_empty());
    assert_eq!(bans(&pool).await, ["192.0.2.0/24"]);
    let audited = strings(&pool, "SELECT action FROM fhost.staff_audit").await;
    assert_eq!(audited, ["attribution_scrub"]);
    assert_eq!(job(&pool).await.0, "succeeded");
}

#[sqlx::test]
async fn attribution_boundary(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7);
    attributed(&pool, "past", "7 days 1 second").await;
    attributed(&pool, "inside", "7 days -1 minute").await;
    run(&m, JobKind::Attribution).await;
    assert_eq!(attributions(&pool).await, ["inside"]);
}

/// A row another scrub holds, and then gives back, is waited for and removed.
#[sqlx::test]
async fn a_locked_row_is_not_reported_as_scrubbed(pool: PgPool) {
    let mut other = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut other)
        .await
        .unwrap();
    // Every row goes at 0 days; at 7 only the age of these two makes them eligible.
    for days in [0, 7] {
        let (_root, m) = maintenance(&pool, days);
        attributed(&pool, &format!("held{days}"), "8 days").await;
        attributed(&pool, &format!("free{days}"), "8 days").await;
        let mut lock = other.begin().await.unwrap();
        sqlx::query("SELECT link_id FROM fhost.link_attribution WHERE link_id = $1 FOR UPDATE")
            .bind(format!("held{days}"))
            .execute(&mut *lock)
            .await
            .unwrap();
        let release = async {
            wait_for_blocker(&pool, pid).await;
            lock.rollback().await.unwrap();
        };
        let (ran, ()) = tokio::join!(run(&m, JobKind::Attribution), release);
        assert_eq!(ran, Ran::Done(JobKind::Attribution), "{days}");
        assert!(attributions(&pool).await.is_empty(), "{days}");
    }
}

#[sqlx::test]
async fn ended_bans_are_removed(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7);
    let by = account(&pool).await;
    ban(&pool, by, "192.0.2.0/24", Some("-1 second")).await;
    ban(&pool, by, "198.51.100.0/24", Some("1 hour")).await;
    ban(&pool, by, "203.0.113.0/24", None).await;
    // Enforcement does not wait for the job.
    let check = async |ip: &str| {
        m.catalog
            .check_network_ban(ip.parse::<IpAddr>().unwrap())
            .await
    };
    assert_eq!(check("192.0.2.1").await, Ok(()));
    assert_eq!(check("198.51.100.1").await, Err(Error::Restricted));

    assert_eq!(run(&m, JobKind::Bans).await, Ran::Done(JobKind::Bans));
    assert_eq!(bans(&pool).await, ["198.51.100.0/24", "203.0.113.0/24"]);
}

/// The budget runs out while the first batch waits for the policy lock.
#[sqlx::test]
async fn a_long_run_deletes_one_batch_and_goes_again(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7);
    sqlx::query(
        "INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at, expires_at)
         SELECT gen_random_uuid(), '192.0.2.0/24', 'spam', $1,
                clock_timestamp() - interval '1 day', clock_timestamp() - interval '1 second'
         FROM generate_series(1, 1001)",
    )
    .bind(account(&pool).await)
    .execute(&pool)
    .await
    .unwrap();
    enqueue(&pool, JobKind::Bans).await.unwrap();
    let mut blocker = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut blocker)
        .await
        .unwrap();
    let mut lock = blocker.begin().await.unwrap();
    sqlx::query("SELECT id FROM fhost.network_policy FOR SHARE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let release = async {
        wait_for_blocker(&pool, pid).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
        lock.rollback().await.unwrap();
    };
    let (ran, ()) = tokio::join!(m.run_one(), release);
    assert_eq!(ran, Ok(Ran::Again(JobKind::Bans)));
    assert_eq!(bans(&pool).await.len(), 1);
    assert_eq!(job(&pool).await, ("pending".into(), None));

    assert_eq!(m.run_one().await, Ok(Ran::Done(JobKind::Bans)));
    assert!(bans(&pool).await.is_empty());
    assert_eq!(m.run_one().await, Ok(Ran::Idle));
}

#[sqlx::test]
async fn a_stale_batch_rolls_back(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 0);
    attributed(&pool, "kept", "1 day").await;
    let by = account(&pool).await;
    ban(&pool, by, "192.0.2.0/24", Some("-1 second")).await;
    let expired = expired_session(&pool, by, "25 hours").await;
    for kind in [
        JobKind::Attribution,
        JobKind::Bans,
        JobKind::Housekeeping,
        JobKind::Reclaim,
    ] {
        enqueue(&pool, kind).await.unwrap();
        let stale = claim(&pool).await.unwrap().unwrap();
        exec(
            &pool,
            "UPDATE fhost.jobs SET lease_until = clock_timestamp() - interval '1 second'
             WHERE state = 'running'",
        )
        .await;
        let owner = claim(&pool).await.unwrap().unwrap();
        assert_eq!(
            timeout(WAIT, m.run(stale)).await.unwrap(),
            Err(JobError::Stale)
        );
        // The new owner's job is untouched.
        assert_eq!(job(&pool).await, ("running".into(), None));
        owner.complete().await.unwrap();
    }
    assert_eq!(attributions(&pool).await, ["kept"]);
    assert_eq!(bans(&pool).await, ["192.0.2.0/24"]);
    assert_eq!(ids(&pool, "fhost.staff_sessions").await, sorted(&[expired]));
    assert_eq!(ids(&pool, "fhost.action_confirmations").await.len(), 1);
}

#[sqlx::test]
async fn invalid_days_are_an_internal_failure(pool: PgPool) {
    let (_root, m) = maintenance(&pool, u32::MAX);
    assert_eq!(
        run(&m, JobKind::Attribution).await,
        Ran::Failed(JobKind::Attribution)
    );
    assert_eq!(
        job(&pool).await,
        ("pending".into(), Some("internal".into()))
    );
}

#[sqlx::test]
async fn failures_are_recorded(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7);
    ban(
        &pool,
        account(&pool).await,
        "192.0.2.0/24",
        Some("-1 second"),
    )
    .await;
    exec(
        &pool,
        "CREATE FUNCTION public.refuse() RETURNS trigger LANGUAGE plpgsql
         AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$",
    )
    .await;
    exec(
        &pool,
        "CREATE TRIGGER refuse BEFORE DELETE ON fhost.network_bans
         EXECUTE FUNCTION public.refuse()",
    )
    .await;
    assert_eq!(run(&m, JobKind::Bans).await, Ran::Failed(JobKind::Bans));
    assert_eq!(
        job(&pool).await,
        ("pending".into(), Some("database".into()))
    );
    assert_eq!(bans(&pool).await.len(), 1);

    // Not implemented yet, so never reported as done.
    for kind in [JobKind::Reclaim, JobKind::Purges] {
        assert_eq!(run(&m, kind).await, Ran::Failed(kind));
        assert_eq!(
            job(&pool).await,
            ("pending".into(), Some("internal".into()))
        );
    }
}

/// A session of `account` that expired `ago`, with one confirmation that expired too.
async fn expired_session(pool: &PgPool, account: Uuid, ago: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.staff_sessions
             (id, account_id, verifier_hash, csrf_token, auth_revision, expires_at)
         VALUES ($1, $2, sha256($1::text::bytea), repeat('c', 32), 1,
                 clock_timestamp() - $3::interval)",
    )
    .bind(id)
    .bind(account)
    .bind(ago)
    .execute(pool)
    .await
    .unwrap();
    confirmation(pool, account, id, "-1 second").await;
    id
}

/// A confirmation that expires `ends` from now.
async fn confirmation(pool: &PgPool, account: Uuid, session: Uuid, ends: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO fhost.action_confirmations
             (id, account_id, session_id, operation, reason, impact_hash, created_at, expires_at)
         VALUES (gen_random_uuid(), $1, $2, 'ban', 'spam', sha256('x'),
                 clock_timestamp() - interval '1 day', clock_timestamp() + $3::interval)
         RETURNING id",
    )
    .bind(account)
    .bind(session)
    .bind(ends)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn ids(pool: &PgPool, table: &str) -> Vec<String> {
    strings(pool, &format!("SELECT id::text FROM {table} ORDER BY 1")).await
}

fn sorted(ids: &[Uuid]) -> Vec<String> {
    let mut ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
    ids.sort();
    ids
}

#[sqlx::test]
async fn housekeeping(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7);
    let staff = Staff::new(pool.clone());
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    staff
        .bootstrap("admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();
    let login = staff
        .login(
            &limiter,
            "192.0.2.1".parse().unwrap(),
            "admin",
            Secret::new("admin-secret-pw".into()),
        )
        .await
        .unwrap();
    let (account, live) = (login.principal.account_id(), login.principal.session_id());
    let pending = confirmation(&pool, account, live, "5 minutes").await;
    confirmation(&pool, account, live, "-1 second").await;
    expired_session(&pool, account, "25 hours").await;
    let recent = expired_session(&pool, account, "23 hours").await;

    // Finished jobs: (kind, days ago). Only the newest of a kind outlives 30 days.
    for (kind, days) in [
        ("reclaim", 31),
        ("reclaim", 29),
        ("bans", 40),
        ("bans", 31),
        ("purges", 31),
    ] {
        sqlx::query(
            "INSERT INTO fhost.jobs (id, kind, state, finished_at)
             VALUES (gen_random_uuid(), $1, 'succeeded',
                     clock_timestamp() - make_interval(days => $2))",
        )
        .bind(kind)
        .bind(days)
        .execute(&pool)
        .await
        .unwrap();
    }

    assert_eq!(
        run(&m, JobKind::Housekeeping).await,
        Ran::Done(JobKind::Housekeeping)
    );
    assert_eq!(
        ids(&pool, "fhost.staff_sessions").await,
        sorted(&[live, recent])
    );
    assert_eq!(
        ids(&pool, "fhost.action_confirmations").await,
        sorted(&[pending])
    );
    let jobs = strings(
        &pool,
        "SELECT kind || ' ' || round(extract(epoch FROM clock_timestamp() - finished_at) / 86400)
         FROM fhost.jobs ORDER BY 1",
    )
    .await;
    assert_eq!(
        jobs,
        ["bans 31", "housekeeping 0", "purges 31", "reclaim 29"]
    );
    let cookie = Secret::new(login.session_secret.expose().to_owned());
    staff
        .authenticate(Credential::Session(cookie))
        .await
        .unwrap();
}

/// An apply holds its session and confirmation locks: the job passes over both.
#[sqlx::test]
async fn housekeeping_skips_rows_in_use(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7);
    let account = account(&pool).await;
    let in_use = expired_session(&pool, account, "25 hours").await;
    let mut other = session(&pool).await;
    let mut lock = other.begin().await.unwrap();
    sqlx::query("SELECT id FROM fhost.staff_sessions FOR SHARE")
        .execute(&mut *lock)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM fhost.action_confirmations FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    assert_eq!(
        run(&m, JobKind::Housekeeping).await,
        Ran::Done(JobKind::Housekeeping)
    );
    assert_eq!(ids(&pool, "fhost.staff_sessions").await, sorted(&[in_use]));
    assert_eq!(ids(&pool, "fhost.action_confirmations").await.len(), 1);
    lock.rollback().await.unwrap();
    run(&m, JobKind::Housekeeping).await;
    assert!(ids(&pool, "fhost.staff_sessions").await.is_empty());
}
