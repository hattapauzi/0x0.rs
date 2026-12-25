mod support;

use std::{
    net::IpAddr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection, PgPool};
use support::{WAIT, catalog, replica::database_url, session, wait_for_blocker};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, ChildStderr, Command},
    sync::watch,
    time::{sleep, timeout},
};
use uuid::Uuid;
use zero_host::{
    catalog::{
        Action, ByteKind, CanonicalName, Catalog, Error, Limits, Link, ModerationError, PurgeStatus,
    },
    jobs::{Failure, JobError, JobKind, Maintenance, Ran, claim, enqueue},
    limits::{LimitConfig, Limiter},
    retention::Retention,
    staff::{
        AuditReason, Credential, Principal, Secret, Staff,
        impact::{self, ActionKind, Request, Selection},
    },
};

/// Maintenance on storage that carries the marker, as after a server start.
async fn maintenance(pool: &PgPool, attribution_days: u32) -> (tempfile::TempDir, Maintenance) {
    let (root, m) = unmarked(pool, attribution_days);
    m.catalog.ensure_storage_marker().await.unwrap();
    (root, m)
}

fn unmarked(pool: &PgPool, attribution_days: u32) -> (tempfile::TempDir, Maintenance) {
    let (root, catalog) = catalog(pool, Limits::default());
    let maintenance = Maintenance {
        catalog,
        pool: pool.clone(),
        attribution_days,
        expired_link_days: 30,
        stop: watch::channel(false).1,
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
    let (_root, m) = maintenance(&pool, 0).await;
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
    let (_root, m) = maintenance(&pool, 7).await;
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
        let (_root, m) = maintenance(&pool, days).await;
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
    let (_root, m) = maintenance(&pool, 7).await;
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
    let (_root, m) = maintenance(&pool, 7).await;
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
    let (_root, m) = maintenance(&pool, 0).await;
    attributed(&pool, "kept", "1 day").await;
    let by = account(&pool).await;
    ban(&pool, by, "192.0.2.0/24", Some("-1 second")).await;
    let expired = expired_session(&pool, by, "25 hours").await;
    for kind in [
        JobKind::Attribution,
        JobKind::Bans,
        JobKind::Housekeeping,
        JobKind::Reclaim,
        JobKind::Purges,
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
    let (_root, m) = maintenance(&pool, u32::MAX).await;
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
    let (_root, m) = maintenance(&pool, 7).await;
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
    let (_root, m) = maintenance(&pool, 7).await;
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

/// Refused uploads leave score rows for content that is not stored.
#[sqlx::test]
async fn housekeeping_forgets_old_scores_of_nothing_stored(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7).await;
    const SCORE: &str = "model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at";
    let scored =
        |ago: &str| format!("repeat('1', 64), 5, 120, 0.9, 1, '{{}}', now() - interval '{ago}'");
    let old = scored("31 days");
    // Name, the state of its only copy, when that copy was last touched, and the row.
    let rows: [(&str, &str, i32, &str, String); 15] = [
        ("scored", "absent", 31, SCORE, old.clone()),
        (
            "unsupported",
            "absent",
            31,
            "failure",
            "'unsupported'".into(),
        ),
        (
            "failed",
            "absent",
            31,
            "failure, next_at",
            "'decoder', now() - interval '31 days'".into(),
        ),
        (
            "lapsed",
            "absent",
            31,
            "lease_token, lease_until",
            "gen_random_uuid(), now() - interval '1 second'".into(),
        ),
        ("young-score", "absent", 31, SCORE, scored("29 days")),
        (
            "young-failure",
            "absent",
            31,
            "failure, next_at",
            "'decoder', now() - interval '29 days'".into(),
        ),
        (
            "waiting",
            "absent",
            31,
            "failure, next_at",
            "'scorer', now() + interval '1 day'".into(),
        ),
        ("young-upload", "absent", 29, "failure", "'limit'".into()),
        ("stored", "present", 31, SCORE, old.clone()),
        ("staged", "verified", 31, SCORE, old.clone()),
        ("leaving", "deleting", 31, SCORE, old.clone()),
        (
            "allowed",
            "absent",
            31,
            "allowed_at",
            "now() - interval '31 days'".into(),
        ),
        (
            "leased",
            "absent",
            31,
            "lease_token, lease_until",
            "gen_random_uuid(), now() + interval '1 minute'".into(),
        ),
        ("in-use", "absent", 31, SCORE, old.clone()),
        ("retrying", "absent", 31, "failure", "'scorer'".into()),
    ];
    for (name, state, days, columns, values) in rows {
        let digest = Sha256::digest(name).to_vec();
        sqlx::query("INSERT INTO fhost.payloads (digest) VALUES ($1)")
            .bind(&digest)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO fhost.generations
                 (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
             SELECT g, 'private/' || g::text, 'ordinary', $1, g,
                    now() - make_interval(days => $2), $3, 1
             FROM (SELECT gen_random_uuid() AS g) id",
        )
        .bind(state)
        .bind(days)
        .bind(&digest)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(&format!(
            "INSERT INTO fhost.media_scores (digest, {columns}) VALUES ($1, {values})"
        ))
        .bind(&digest)
        .execute(&pool)
        .await
        .unwrap();
    }
    let digest = |name: &str| Sha256::digest(name).to_vec();
    let mut other = session(&pool).await;
    let mut lock = other.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM fhost.payloads WHERE digest = $1 FOR UPDATE")
        .bind(digest("in-use"))
        .execute(&mut *lock)
        .await
        .unwrap();
    // As `policy retry` holds them: the score row and not its digest.
    sqlx::query("SELECT 1 FROM fhost.media_scores WHERE digest = $1 FOR UPDATE")
        .bind(digest("retrying"))
        .execute(&mut *lock)
        .await
        .unwrap();

    assert_eq!(
        run(&m, JobKind::Housekeeping).await,
        Ran::Done(JobKind::Housekeeping)
    );
    let left: Vec<Vec<u8>> = sqlx::query_scalar("SELECT digest FROM fhost.media_scores")
        .fetch_all(&pool)
        .await
        .unwrap();
    for (name, kept) in [
        ("scored", false),
        ("unsupported", false),
        ("failed", false),
        ("lapsed", false),
        ("young-score", true),
        ("young-failure", true),
        ("waiting", true),
        ("young-upload", true),
        ("stored", true),
        ("staged", true),
        ("leaving", true),
        ("allowed", true),
        ("leased", true),
        ("in-use", true),
        ("retrying", true),
    ] {
        assert_eq!(left.contains(&digest(name)), kept, "{name}");
    }
}

/// An apply holds its session and confirmation locks: the job passes over both.
#[sqlx::test]
async fn housekeeping_skips_rows_in_use(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7).await;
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

async fn upload(catalog: &Catalog, bytes: &'static [u8], name: &str) -> Link {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
        .await
        .unwrap();
    catalog
        .publish(
            staged,
            CanonicalName::new(name, ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap()
}

/// Moves the link's expiry `ago` into the past.
async fn expire(pool: &PgPool, link: &Link, ago: &str) {
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - $2::interval WHERE id = $1",
    )
    .bind(&link.id)
    .bind(ago)
    .execute(pool)
    .await
    .unwrap();
}

const MARKER: &[u8] = b"0x0 storage marker\n";

/// Stored objects other than markers.
fn objects(root: &tempfile::TempDir) -> usize {
    std::fs::read_dir(root.path().join("private"))
        .unwrap()
        .filter(|entry| {
            let path = entry.as_ref().unwrap().path();
            std::fs::read(path).ok().as_deref() != Some(MARKER)
        })
        .count()
}

async fn generations(pool: &PgPool, state: &str) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT generation FROM fhost.generations WHERE state = $1 ORDER BY 1")
        .bind(state)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn found(catalog: &Catalog) -> Vec<Uuid> {
    catalog.reclaimable(None, 1000).await.unwrap().0
}

async fn answer(catalog: &Catalog, link: &Link) -> Option<Error> {
    catalog
        .resolve(&format!("{}{}", link.id, link.extension))
        .await
        .err()
}

/// A directory in the object's place makes the local backend refuse the delete.
fn jam(root: &tempfile::TempDir, generation: Uuid) {
    let path = root.path().join(format!("private/{generation}"));
    let _ = std::fs::remove_file(&path);
    std::fs::create_dir_all(path.join("x")).unwrap();
}

async fn pid(connection: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await
        .unwrap()
}

#[sqlx::test]
async fn duplicate_uploads_leave_one_copy(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let mut link = upload(&m.catalog, b"same", "a").await;
    for _ in 0..4 {
        link = upload(&m.catalog, b"same", "a").await;
    }
    // Refused copies may already be gone; make every object name exist again.
    for generation in generations(&pool, "deleting").await {
        std::fs::write(root.path().join(format!("private/{generation}")), b"same").unwrap();
    }
    assert_eq!(objects(&root), 5);
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(objects(&root), 1);
    assert_eq!(answer(&m.catalog, &link).await, None);
}

#[sqlx::test]
async fn expired_files_leave_disk(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let first = upload(&m.catalog, b"shared", "a").await;
    let alias = upload(&m.catalog, b"shared", "b").await;
    run(&m, JobKind::Reclaim).await;
    expire(&pool, &first, "1 second").await;
    assert_eq!(answer(&m.catalog, &first).await, Some(Error::NotFound));
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(objects(&root), 1);
    assert_eq!(answer(&m.catalog, &alias).await, None);
    expire(&pool, &alias, "1 second").await;
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(objects(&root), 0);
    for link in [&first, &alias] {
        assert_eq!(answer(&m.catalog, link).await, Some(Error::NotFound));
    }
    let states = strings(&pool, "SELECT state FROM fhost.links").await;
    assert_eq!(states, ["expired", "expired"]);
}

#[sqlx::test]
async fn abandoned_uploads_are_swept(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    std::fs::create_dir_all(root.path().join("private")).unwrap();
    let generation = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.generations
             (generation, storage_key, zone, state, owner_token, lease_until)
         VALUES ($1, 'private/' || $1::text, 'ordinary', 'pending', gen_random_uuid(),
                 clock_timestamp() + interval '1 hour')",
    )
    .bind(generation)
    .execute(&pool)
    .await
    .unwrap();
    let partial = root.path().join(format!("private/{generation}.partial"));
    std::fs::write(&partial, b"half").unwrap();
    run(&m, JobKind::Reclaim).await;
    assert!(partial.exists());
    exec(
        &pool,
        "UPDATE fhost.generations SET lease_until = clock_timestamp()",
    )
    .await;
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert!(!partial.exists());
    assert_eq!(generations(&pool, "absent").await, [generation]);
}

#[sqlx::test]
async fn hold_and_reuse_win(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let held = upload(&m.catalog, b"held", "a").await;
    let reused = upload(&m.catalog, b"reused", "b").await;
    expire(&pool, &held, "1 second").await;
    expire(&pool, &reused, "1 second").await;
    let candidates = found(&m.catalog).await;
    assert_eq!(candidates.len(), 2);

    // Between discovery and deletion: a hold on one, the same bytes again for the other.
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 hour'
         WHERE digest = sha256('held')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let again = upload(&m.catalog, b"reused", "b").await;
    let kept = generations(&pool, "present").await;
    assert_eq!(kept.len(), 2);
    for generation in candidates {
        assert!(!m.catalog.reclaim(generation).await.unwrap());
    }
    assert_eq!(generations(&pool, "present").await, kept);
    assert_eq!(answer(&m.catalog, &again).await, None);
    // A held file is neither a failure nor a candidate.
    run(&m, JobKind::Reclaim).await;
    assert_eq!(job(&pool).await.0, "succeeded");
    assert_eq!(objects(&root), 2);

    // The hold ends at this moment: the bytes go.
    exec(
        &pool,
        "UPDATE fhost.generations SET hold_until = clock_timestamp()
         WHERE digest = sha256('held')",
    )
    .await;
    let due = found(&m.catalog).await;
    assert_eq!(due.len(), 1);
    assert!(m.catalog.reclaim(due[0]).await.unwrap());
    assert_eq!(objects(&root), 1);
}

/// Whatever changes while the reclaim waits for the digest is seen by it.
#[sqlx::test]
async fn reclaim_judges_again_after_the_digest_lock(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let link = upload(&m.catalog, b"raced", "a").await;
    let mut other = session(&pool).await;
    let holder = pid(&mut other).await;
    for protect in [
        "UPDATE fhost.generations SET operation_until = clock_timestamp() + interval '1 hour'",
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 hour'",
    ] {
        exec(&pool, "UPDATE fhost.generations SET operation_until = NULL").await;
        expire(&pool, &link, "1 second").await;
        let due = found(&m.catalog).await;
        assert_eq!(due.len(), 1);
        let mut tx = other.begin().await.unwrap();
        sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
            .execute(&mut *tx)
            .await
            .unwrap();
        let catalog = m.catalog.clone();
        let reclaim = tokio::spawn(async move { catalog.reclaim(due[0]).await });
        wait_for_blocker(&pool, holder).await;
        sqlx::query(protect).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(timeout(WAIT, reclaim).await.unwrap().unwrap(), Ok(false));
        assert_eq!(objects(&root), 1);
    }
}

#[sqlx::test]
async fn expiry_judges_again_after_the_digest_lock(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7).await;
    let link = upload(&m.catalog, b"extended", "a").await;
    expire(&pool, &link, "1 second").await;
    let mut other = session(&pool).await;
    let holder = pid(&mut other).await;
    let mut lock = other.begin().await.unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let expiry = async {
        let mut tx = pool.begin().await.unwrap();
        let expired = m.catalog.expire_links(&mut tx, 10).await.unwrap();
        tx.commit().await.unwrap();
        expired
    };
    let extend = async {
        wait_for_blocker(&pool, holder).await;
        sqlx::query("UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 hour'")
            .execute(&mut *lock)
            .await
            .unwrap();
        lock.commit().await.unwrap();
    };
    let (expired, ()) = timeout(WAIT, async { tokio::join!(expiry, extend) })
        .await
        .unwrap();
    assert_eq!(expired, 0);
    assert_eq!(answer(&m.catalog, &link).await, None);
}

#[sqlx::test]
async fn one_bad_object_does_not_stop_the_rest(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    for (bytes, name) in [(b"one", "a"), (b"two", "b"), (b"six", "c")] {
        let link = upload(&m.catalog, bytes, name).await;
        expire(&pool, &link, "1 second").await;
    }
    let bad = found(&m.catalog).await[1];
    jam(&root, bad);
    assert_eq!(
        run(&m, JobKind::Reclaim).await,
        Ran::Failed(JobKind::Reclaim)
    );
    assert_eq!(job(&pool).await, ("pending".into(), Some("storage".into())));
    assert_eq!(objects(&root), 1);
    assert_eq!(generations(&pool, "deleting").await, [bad]);
}

#[sqlx::test]
async fn twenty_refusals_in_a_row_end_the_run(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    exec(
        &pool,
        "INSERT INTO fhost.generations
             (generation, storage_key, zone, state, owner_token, lease_until)
         SELECT g, 'private/' || g::text, 'ordinary', 'pending', g, clock_timestamp()
         FROM (SELECT gen_random_uuid() AS g FROM generate_series(1, 25)) ids",
    )
    .await;
    for generation in generations(&pool, "pending").await {
        jam(&root, generation);
    }
    assert_eq!(
        run(&m, JobKind::Reclaim).await,
        Ran::Failed(JobKind::Reclaim)
    );
    assert_eq!(generations(&pool, "deleting").await.len(), 20);
    assert_eq!(generations(&pool, "pending").await.len(), 5);
}

/// A store whose deletes, while in flight, end the job lease or, with `stop`, ask to stop.
async fn interrupting_store(
    pool: &PgPool,
    stop: Option<Arc<watch::Sender<bool>>>,
) -> (Catalog, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    use axum::{Router, http::StatusCode, routing::delete};
    let deletes = Arc::new(AtomicUsize::new(0));
    let router = Router::new().route(
        "/test-bucket/private/{id}",
        delete({
            let (pool, deletes) = (pool.clone(), deletes.clone());
            move || async move {
                deletes.fetch_add(1, Ordering::Relaxed);
                match stop {
                    Some(stop) => {
                        stop.send_replace(true);
                    }
                    None => {
                        exec(
                            &pool,
                            "UPDATE fhost.jobs SET lease_until = clock_timestamp()
                             WHERE state = 'running'",
                        )
                        .await
                    }
                }
                StatusCode::NO_CONTENT
            }
        })
        .head(|| async {
            (
                StatusCode::OK,
                [
                    ("content-length", "1"),
                    ("etag", "\"fixture\""),
                    ("last-modified", "Wed, 23 Dec 2026 00:00:00 GMT"),
                ],
            )
        }),
    );
    let (store, server) = support::s3_endpoint(router).await;
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    (catalog, deletes, server)
}

#[sqlx::test]
async fn a_lost_lease_stops_before_the_next_object(pool: PgPool) {
    let (root, mut m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let purged = upload(&m.catalog, b"purged", "p").await;
    upload(&m.catalog, b"purged", "p").await;
    for (bytes, name) in [(b"one", "a"), (b"two", "b")] {
        let link = upload(&m.catalog, bytes, name).await;
        expire(&pool, &link, "1 second").await;
    }
    let (catalog, deletes, server) = interrupting_store(&pool, None).await;
    purge(&m.catalog, &admin, &purged).await;
    m.catalog = catalog;
    for (done, kind) in [JobKind::Purges, JobKind::Reclaim].into_iter().enumerate() {
        enqueue(&pool, kind).await.unwrap();
        let lease = claim(&pool).await.unwrap().unwrap();
        assert_eq!(
            timeout(WAIT, m.run(lease)).await.unwrap(),
            Err(JobError::Stale)
        );
        assert_eq!(deletes.load(Ordering::Relaxed), done + 1, "{kind:?}");
        assert_eq!(job(&pool).await, ("running".into(), None));
        exec(&pool, "DELETE FROM fhost.jobs").await;
    }
    drop(root);
    server.abort();
}

async fn admin(pool: &PgPool) -> Principal {
    let staff = Staff::new(pool.clone());
    let password = || Secret::new("admin-secret-pw".into());
    staff.bootstrap("admin", password()).await.unwrap();
    staff
        .login(
            &Limiter::new(pool.clone(), LimitConfig::default()),
            "192.0.2.1".parse().unwrap(),
            "admin",
            password(),
        )
        .await
        .unwrap()
        .principal
}

async fn subject(pool: &PgPool, link: &Link) -> Uuid {
    sqlx::query_scalar("SELECT subject_id FROM fhost.links WHERE id = $1")
        .bind(&link.id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Previews and applies a purge without deleting anything from storage.
async fn purge(catalog: &Catalog, admin: &Principal, link: &Link) {
    let subject = subject(catalog.pool(), link).await;
    let request = Request::new(ActionKind::Purge, Selection::Ids(vec![subject]), None).unwrap();
    let reason = AuditReason::Abuse;
    let impact = impact::preview(catalog, admin, &request, reason, 7)
        .await
        .unwrap();
    impact::apply(
        catalog,
        admin,
        &request,
        reason,
        impact.confirmation,
        false,
        7,
    )
    .await
    .unwrap();
}

async fn initiated(pool: &PgPool, ago: &str) {
    sqlx::query("UPDATE fhost.purges SET initiated_at = clock_timestamp() - $1::interval")
        .bind(ago)
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test]
async fn purges_finish_alone(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let link = upload(&m.catalog, b"purged", "a").await;
    purge(&m.catalog, &admin, &link).await;
    let status = async || {
        let subject = subject(&pool, &link).await;
        m.catalog
            .purge_status(&admin, subject)
            .await
            .unwrap()
            .status
    };
    let completed = async || {
        strings(
            &pool,
            "SELECT (completed_at IS NOT NULL)::text FROM fhost.purges",
        )
        .await
    };

    initiated(&pool, "14 minutes").await;
    assert_eq!(run(&m, JobKind::Purges).await, Ran::Done(JobKind::Purges));
    assert_eq!(objects(&root), 0);
    assert_eq!(completed().await, ["false"]);

    initiated(&pool, "16 minutes").await;
    assert_eq!(run(&m, JobKind::Purges).await, Ran::Done(JobKind::Purges));
    assert_eq!(completed().await, ["true"]);
    assert_eq!(status().await, PurgeStatus::Complete);
    assert_eq!(answer(&m.catalog, &link).await, Some(Error::Restricted));

    // Several at once: none completes early, and all of them do later.
    for (bytes, name) in [(b"two", "b"), (b"six", "c")] {
        let link = upload(&m.catalog, bytes, name).await;
        purge(&m.catalog, &admin, &link).await;
    }
    sqlx::query(
        "UPDATE fhost.purges SET initiated_at = clock_timestamp() WHERE completed_at IS NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(run(&m, JobKind::Purges).await, Ran::Done(JobKind::Purges));
    assert_eq!(objects(&root), 0);
    assert_eq!(completed_purges(&pool).await.len(), 1);
    initiated(&pool, "16 minutes").await;
    assert_eq!(run(&m, JobKind::Purges).await, Ran::Done(JobKind::Purges));
    assert_eq!(completed_purges(&pool).await.len(), 3);
}

#[sqlx::test]
async fn a_purge_that_cannot_delete_fails_the_job(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let stuck = upload(&m.catalog, b"stuck", "a").await;
    let other = upload(&m.catalog, b"other", "b").await;
    purge(&m.catalog, &admin, &stuck).await;
    jam(&root, generations(&pool, "deleting").await[0]);
    purge(&m.catalog, &admin, &other).await;
    initiated(&pool, "16 minutes").await;
    assert_eq!(run(&m, JobKind::Purges).await, Ran::Failed(JobKind::Purges));
    assert_eq!(job(&pool).await, ("pending".into(), Some("storage".into())));
    let completed = strings(
        &pool,
        "SELECT (digest = sha256('other'))::text FROM fhost.purges WHERE completed_at IS NOT NULL",
    )
    .await;
    assert_eq!(completed, ["true"]);
    assert_eq!(objects(&root), 1);
}

async fn forget(m: &Maintenance, days: u32) -> u64 {
    let mut tx = m.pool.begin().await.unwrap();
    let forgotten = m.catalog.forget_links(&mut tx, days, 100).await.unwrap();
    tx.commit().await.unwrap();
    forgotten
}

async fn names(pool: &PgPool) -> Vec<String> {
    strings(pool, "SELECT canonical_name FROM fhost.links ORDER BY 1").await
}

#[sqlx::test]
async fn old_expired_links_are_forgotten(pool: PgPool) {
    let (_root, mut m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let mut links = Vec::new();
    let files: [(&[u8], &str); 5] = [
        (b"old", "old"),
        (b"young", "young"),
        (b"purged", "purged"),
        (b"restored", "restored"),
        (b"removed", "removed"),
    ];
    for (bytes, name) in files {
        links.push(upload(&m.catalog, bytes, name).await);
    }
    // One lifted restriction, one active.
    for (link, lift) in [(&links[3], true), (&links[4], false)] {
        let action = Action::RemoveLink {
            subject_id: subject(&pool, link).await,
            reason: AuditReason::Abuse,
        };
        let outcome = m.catalog.apply_action(&admin, action).await.unwrap();
        if lift {
            let action = Action::Restore {
                restriction_id: outcome.restriction_id.unwrap(),
                reason: AuditReason::FalsePositive,
            };
            m.catalog.apply_action(&admin, action).await.unwrap();
        }
    }
    for link in &links {
        expire(&pool, link, "31 days").await;
    }
    expire(&pool, &links[1], "29 days").await;
    exec(
        &pool,
        "UPDATE fhost.links SET purged = true WHERE canonical_name = 'purged'",
    )
    .await;
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(
        names(&pool).await,
        ["purged", "removed", "restored", "young"]
    );
    m.expired_link_days = 10;
    run(&m, JobKind::Reclaim).await;
    assert_eq!(names(&pool).await, ["purged", "removed", "restored"]);
}

#[sqlx::test]
async fn forgetting_and_staff_actions_do_not_fail_each_other(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;

    // Forgetting is first: the staff action waits and finds the link gone.
    let link = upload(&m.catalog, b"first", "a").await;
    expire(&pool, &link, "31 days").await;
    exec(&pool, "UPDATE fhost.links SET state = 'expired'").await;
    let action = Action::RemoveLink {
        subject_id: subject(&pool, &link).await,
        reason: AuditReason::Abuse,
    };
    let mut other = session(&pool).await;
    let holder = pid(&mut other).await;
    let mut tx = other.begin().await.unwrap();
    assert_eq!(m.catalog.forget_links(&mut tx, 30, 10).await.unwrap(), 1);
    let catalog = m.catalog.clone();
    let principal = admin.clone();
    let staff = tokio::spawn(async move { catalog.apply_action(&principal, action).await });
    wait_for_blocker(&pool, holder).await;
    tx.commit().await.unwrap();
    assert_eq!(
        timeout(WAIT, staff).await.unwrap().unwrap().err(),
        Some(ModerationError::NotFound)
    );

    // Staff are first: the link they named stays.
    let link = upload(&m.catalog, b"second", "b").await;
    expire(&pool, &link, "31 days").await;
    exec(&pool, "UPDATE fhost.links SET state = 'expired'").await;
    let mut tx = other.begin().await.unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads WHERE digest = sha256('second') FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let restrict = async {
        wait_for_blocker(&pool, holder).await;
        sqlx::query(
            "INSERT INTO fhost.restrictions
                 (id, scope, kind, digest, link_id, canonical_name, extension, reason,
                  created_by_kind)
             SELECT gen_random_uuid(), 'link', 'link_remove', digest, id, canonical_name,
                    extension, 'abuse', 'system'
             FROM fhost.links WHERE id = $1",
        )
        .bind(&link.id)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    };
    let (forgotten, ()) = timeout(WAIT, async { tokio::join!(forget(&m, 30), restrict) })
        .await
        .unwrap();
    assert_eq!(forgotten, 0);
    assert_eq!(names(&pool).await, ["b"]);
}

/// Both delete attribution rows, in different orders: one has to wait for the other whole.
#[sqlx::test]
async fn scrubbing_and_forgetting_take_turns(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 0).await;
    attributed(&pool, "held", "8 days").await;
    exec(
        &pool,
        "UPDATE fhost.links SET state = 'expired',
             expires_at = clock_timestamp() - interval '31 days'",
    )
    .await;
    let mut other = session(&pool).await;
    let holder = pid(&mut other).await;
    let mut lock = other.begin().await.unwrap();
    sqlx::query("SELECT link_id FROM fhost.link_attribution FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let scrub = m.catalog.scrub_attribution(0, 10);
    let forgetting = async {
        wait_for_blocker(&pool, holder).await;
        forget(&m, 30).await
    };
    let release = async {
        // Forgetting queues on the scrub's own lock, before any row.
        timeout(WAIT, async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database
                 WHERE d.datname = current_database() AND l.locktype = 'advisory'
                   AND NOT l.granted)",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
            {}
        })
        .await
        .expect("forgetting did not wait for the scrub");
        lock.rollback().await.unwrap();
    };
    let (scrubbed, forgotten, ()) =
        timeout(WAIT, async { tokio::join!(scrub, forgetting, release) })
            .await
            .unwrap();
    assert_eq!((scrubbed, forgotten), (Ok(1), 1));
}

#[sqlx::test]
async fn discovery_is_one_pass(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    std::fs::create_dir_all(root.path().join("private")).unwrap();
    exec(
        &pool,
        "WITH f AS MATERIALIZED (
             SELECT n, sha256(n::text::bytea) AS digest, gen_random_uuid() AS g
             FROM generate_series(1, 5010) n
         ), g AS (
             INSERT INTO fhost.generations
                 (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
             SELECT g, 'private/' || g::text, 'ordinary', 'present', g, clock_timestamp(),
                    digest, 1 FROM f
         ), p AS (
             INSERT INTO fhost.payloads (digest, size, kind, generation)
             SELECT digest, 1, 'text', g FROM f
         )
         INSERT INTO fhost.links (id, digest, canonical_name, extension, state, expires_at)
         SELECT n::text, digest, n::text, '.txt', 'active',
                clock_timestamp() + CASE WHEN n > 5000 THEN '-1 second'::interval
                                         ELSE '1 day' END
         FROM f",
    )
    .await;
    // Storage that holds none of the known files is refused.
    for generation in generations(&pool, "present").await {
        std::fs::write(root.path().join(format!("private/{generation}")), b"x").unwrap();
    }
    let walk = async |limit| {
        let (mut after, mut pages, mut all) = (None, 0, Vec::new());
        loop {
            let (ids, next) = m.catalog.reclaimable(after, limit).await.unwrap();
            pages += 1;
            all.extend(ids);
            let Some(next) = next else {
                return (pages, all);
            };
            after = Some(next);
        }
    };
    assert_eq!(walk(1000).await.0, 1);
    let (pages, all) = walk(4).await;
    assert_eq!((pages, all.len()), (3, 10));
    assert!(all.is_sorted());

    record_statements();
    SENT.take();
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    // One pass, split where the sweep starts: a page on each side of it.
    let sent = String::from_utf8(SENT.take()).unwrap();
    assert_eq!(sent.matches("OFFSET GREATEST").count(), 2);
    assert_eq!(generations(&pool, "absent").await, all);
    assert_eq!(generations(&pool, "present").await.len(), 5000);
}

/// The budget runs out while the first object waits for its digest.
#[sqlx::test]
async fn a_long_run_stops_between_objects(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let purged = upload(&m.catalog, b"purged", "p").await;
    upload(&m.catalog, b"purged", "p").await;
    purge(&m.catalog, &admin, &purged).await;
    for generation in generations(&pool, "deleting").await {
        std::fs::write(root.path().join(format!("private/{generation}")), b"purged").unwrap();
    }
    let mut blocker = session(&pool).await;
    let holder = pid(&mut blocker).await;
    for (left, kind) in [(1, JobKind::Purges), (2, JobKind::Reclaim)] {
        if kind == JobKind::Reclaim {
            for (bytes, name) in [(b"one", "a"), (b"two", "b"), (b"six", "c")] {
                let link = upload(&m.catalog, bytes, name).await;
                expire(&pool, &link, "1 second").await;
            }
            exec(&pool, "UPDATE fhost.links SET state = 'expired'").await;
        }
        enqueue(&pool, kind).await.unwrap();
        let mut lock = blocker.begin().await.unwrap();
        sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
            .execute(&mut *lock)
            .await
            .unwrap();
        let release = async {
            wait_for_blocker(&pool, holder).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(61)).await;
            tokio::time::resume();
            lock.rollback().await.unwrap();
        };
        let (ran, ()) = tokio::join!(m.run_one(), release);
        assert_eq!(ran, Ok(Ran::Again(kind)));
        assert_eq!(objects(&root), left, "{kind:?}");
        assert_eq!(job(&pool).await, ("pending".into(), None));
        assert_eq!(m.run_one().await, Ok(Ran::Done(kind)));
        assert_eq!(objects(&root), 0, "{kind:?}");
    }
}

thread_local! {
    /// What this test's thread logged; `sqlx::test` runs each test on its own.
    static SENT: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct Sent;

impl std::io::Write for Sent {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        SENT.with_borrow_mut(|sent| sent.extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// SQLx logs each statement it sends. Global, because a scoped subscriber races the
/// callsite cache that tests on other threads fill.
fn record_statements() {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(|| Sent)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
}

async fn due(pool: &PgPool) {
    exec(pool, "UPDATE fhost.jobs SET run_after = clock_timestamp()").await;
}

#[sqlx::test]
async fn a_refusal_in_backoff_is_not_success(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    // A jammed file looks absent: keep one that the storage check can find.
    upload(&m.catalog, b"kept", "k").await;
    let link = upload(&m.catalog, b"stuck", "a").await;
    expire(&pool, &link, "1 second").await;
    let generation = found(&m.catalog).await[0];
    jam(&root, generation);
    // The longest backoff: the job's retry finds nothing to try.
    exec(&pool, "UPDATE fhost.generations SET delete_failures = 7").await;
    let failed = ("pending".into(), Some("storage".into()));
    assert_eq!(
        run(&m, JobKind::Reclaim).await,
        Ran::Failed(JobKind::Reclaim)
    );
    due(&pool).await;
    assert_eq!(m.run_one().await, Ok(Ran::Failed(JobKind::Reclaim)));
    assert_eq!(job(&pool).await, failed);

    // A held one is kept on purpose.
    exec(
        &pool,
        "UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 hour'",
    )
    .await;
    due(&pool).await;
    assert_eq!(m.run_one().await, Ok(Ran::Done(JobKind::Reclaim)));

    std::fs::remove_dir_all(root.path().join(format!("private/{generation}"))).unwrap();
    exec(
        &pool,
        "UPDATE fhost.generations SET hold_until = NULL, lease_until = clock_timestamp()",
    )
    .await;
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(generations(&pool, "absent").await, [generation]);
}

/// A confirmed purge of a made-up digest, old enough to complete, with one copy to delete.
async fn seeded_purge(pool: &PgPool, byte: u8, copy: Option<Uuid>) {
    let digest = [byte; 32];
    sqlx::query(
        "INSERT INTO fhost.payloads (digest, size, kind, purge_pending)
         VALUES ($1, 1, 'text', true)",
    )
    .bind(digest)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.purges (id, digest, initiated_at)
         VALUES (gen_random_uuid(), $1, clock_timestamp() - interval '1 hour')",
    )
    .bind(digest)
    .execute(pool)
    .await
    .unwrap();
    if let Some(generation) = copy {
        sqlx::query(
            "INSERT INTO fhost.generations
                 (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
             VALUES ($1, 'private/' || $1::text, 'ordinary', 'deleting', $1,
                     clock_timestamp(), $2, 1)",
        )
        .bind(generation)
        .bind(digest)
        .execute(pool)
        .await
        .unwrap();
    }
}

async fn completed_purges(pool: &PgPool) -> Vec<String> {
    strings(
        pool,
        "SELECT encode(substr(digest, 1, 1), 'hex') FROM fhost.purges
         WHERE completed_at IS NOT NULL ORDER BY 1",
    )
    .await
}

/// An S3 endpoint whose deletes run `on_delete` with the generation and then answer.
async fn delete_store<F, A>(pool: &PgPool, on_delete: F) -> (Catalog, tokio::task::JoinHandle<()>)
where
    F: Fn(Uuid) -> A + Clone + Send + Sync + 'static,
    A: Future<Output = axum::http::StatusCode> + Send + 'static,
{
    use axum::{Router, extract::Path, http::StatusCode, routing::delete};
    let router = Router::new().route(
        "/test-bucket/private/{id}",
        delete(move |Path(id): Path<String>| on_delete(Uuid::parse_str(&id).unwrap())).head(
            || async {
                (
                    StatusCode::OK,
                    [
                        ("content-length", "1"),
                        ("etag", "\"fixture\""),
                        ("last-modified", "Wed, 23 Dec 2026 00:00:00 GMT"),
                    ],
                )
            },
        ),
    );
    let (store, server) = support::s3_endpoint(router).await;
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    (catalog, server)
}

/// Each hanging delete costs 31 s of a 60 s budget, on a paused clock.
#[sqlx::test]
async fn hanging_purges_do_not_block_later_ones(pool: PgPool) {
    use axum::http::StatusCode;
    let (_root, mut m) = maintenance(&pool, 7).await;
    let hanging = [Uuid::new_v4(), Uuid::new_v4()];
    // The sweep starts at a random digest: all but certainly between the second and third.
    seeded_purge(&pool, 0x00, Some(hanging[0])).await;
    seeded_purge(&pool, 0x01, Some(hanging[1])).await;
    seeded_purge(&pool, 0xff, Some(Uuid::new_v4())).await;
    let (catalog, server) = delete_store(&pool, move |id| async move {
        if !hanging.contains(&id) {
            return StatusCode::NO_CONTENT;
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        StatusCode::SERVICE_UNAVAILABLE
    })
    .await;
    m.catalog = catalog;
    for _ in 0..3 {
        exec(&pool, "DELETE FROM fhost.jobs").await;
        enqueue(&pool, JobKind::Purges).await.unwrap();
        // No timeout of its own: the advanced clock would fire it.
        m.run_one().await.unwrap();
    }
    assert_eq!(completed_purges(&pool).await, ["ff"]);
    server.abort();
}

#[sqlx::test]
async fn a_taken_over_copy_is_not_reported_as_gone(pool: PgPool) {
    use axum::http::StatusCode;
    let (_root, mut m) = maintenance(&pool, 7).await;
    let copy = Uuid::new_v4();
    seeded_purge(&pool, 0x10, Some(copy)).await;
    let taken = Arc::new(AtomicUsize::new(0));
    let (catalog, server) = delete_store(&pool, {
        let pool = pool.clone();
        move |_| {
            let (pool, first) = (pool.clone(), taken.fetch_add(1, Ordering::Relaxed) == 0);
            async move {
                if first {
                    exec(
                        &pool,
                        "UPDATE fhost.generations SET delete_token = gen_random_uuid()",
                    )
                    .await;
                }
                StatusCode::NO_CONTENT
            }
        }
    })
    .await;
    m.catalog = catalog;
    assert_eq!(run(&m, JobKind::Purges).await, Ran::Again(JobKind::Purges));
    assert_eq!(generations(&pool, "deleting").await, [copy]);
    assert_eq!(m.run_one().await, Ok(Ran::Done(JobKind::Purges)));
    assert_eq!(completed_purges(&pool).await, ["10"]);
    server.abort();
}

/// The budget also ends a run between purges that have nothing left to delete.
#[sqlx::test]
async fn a_long_run_stops_between_purges(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7).await;
    seeded_purge(&pool, 0x20, None).await;
    seeded_purge(&pool, 0x30, None).await;
    let mut blocker = session(&pool).await;
    let holder = pid(&mut blocker).await;
    let mut lock = blocker.begin().await.unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    enqueue(&pool, JobKind::Purges).await.unwrap();
    let release = async {
        wait_for_blocker(&pool, holder).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
        lock.rollback().await.unwrap();
    };
    let (ran, ()) = tokio::join!(m.run_one(), release);
    assert_eq!(ran, Ok(Ran::Again(JobKind::Purges)));
    assert_eq!(completed_purges(&pool).await.len(), 1);
    assert_eq!(m.run_one().await, Ok(Ran::Done(JobKind::Purges)));
    assert_eq!(completed_purges(&pool).await.len(), 2);
}

#[sqlx::test]
async fn restricted_and_held_content_keeps_its_links(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let files: [(&[u8], &str); 4] = [
        (b"banned", "banned"),
        (b"lifted", "lifted"),
        (b"held", "held"),
        (b"plain", "plain"),
    ];
    for (bytes, name) in files {
        let link = upload(&m.catalog, bytes, name).await;
        if name == "banned" || name == "lifted" {
            let action = Action::Ban {
                subject_id: subject(&pool, &link).await,
                reason: AuditReason::Abuse,
            };
            let outcome = m.catalog.apply_action(&admin, action).await.unwrap();
            if name == "lifted" {
                let action = Action::Restore {
                    restriction_id: outcome.restriction_id.unwrap(),
                    reason: AuditReason::FalsePositive,
                };
                m.catalog.apply_action(&admin, action).await.unwrap();
            }
        }
        expire(&pool, &link, "31 days").await;
    }
    exec(&pool, "UPDATE fhost.links SET state = 'expired'").await;
    exec(
        &pool,
        "UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 hour'
         WHERE digest = sha256('held')",
    )
    .await;
    assert_eq!(forget(&m, 30).await, 1);
    assert_eq!(names(&pool).await, ["banned", "held", "lifted"]);
    exec(
        &pool,
        "UPDATE fhost.generations SET hold_until = clock_timestamp()
         WHERE digest = sha256('held')",
    )
    .await;
    assert_eq!(forget(&m, 30).await, 1);
    assert_eq!(names(&pool).await, ["banned", "lifted"]);
}

/// A hold or a content restriction that lands while forgetting waits for the digest wins.
#[sqlx::test]
async fn forgetting_judges_content_again_after_the_digest_lock(pool: PgPool) {
    let (_root, m) = maintenance(&pool, 7).await;
    let link = upload(&m.catalog, b"raced", "a").await;
    expire(&pool, &link, "31 days").await;
    exec(&pool, "UPDATE fhost.links SET state = 'expired'").await;
    let mut other = session(&pool).await;
    let holder = pid(&mut other).await;
    for protect in [
        "UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 hour'",
        "INSERT INTO fhost.restrictions (id, scope, kind, digest, reason, created_by_kind)
         SELECT gen_random_uuid(), 'digest', 'ban', digest, 'abuse', 'system'
         FROM fhost.payloads",
    ] {
        exec(&pool, "UPDATE fhost.generations SET hold_until = NULL").await;
        let mut lock = other.begin().await.unwrap();
        sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
            .execute(&mut *lock)
            .await
            .unwrap();
        let change = async {
            wait_for_blocker(&pool, holder).await;
            sqlx::query(protect).execute(&mut *lock).await.unwrap();
            lock.commit().await.unwrap();
        };
        let (forgotten, ()) = timeout(WAIT, async { tokio::join!(forget(&m, 30), change) })
            .await
            .unwrap();
        assert_eq!(forgotten, 0, "{protect}");
    }
}

#[sqlx::test]
async fn invalid_link_days_are_an_internal_failure(pool: PgPool) {
    let (_root, mut m) = maintenance(&pool, 7).await;
    let link = upload(&m.catalog, b"kept", "a").await;
    expire(&pool, &link, "1 day").await;
    for days in [0, 3651, u32::MAX] {
        m.expired_link_days = days;
        exec(&pool, "DELETE FROM fhost.jobs").await;
        assert_eq!(
            run(&m, JobKind::Reclaim).await,
            Ran::Failed(JobKind::Reclaim),
            "{days}"
        );
        assert_eq!(
            job(&pool).await,
            ("pending".into(), Some("internal".into()))
        );
        assert_eq!(names(&pool).await, ["a"]);
    }
}

/// A stop request during one delete lets it finish and starts no other.
#[sqlx::test]
async fn a_stop_releases_between_objects(pool: PgPool) {
    let (root, mut m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let purged = upload(&m.catalog, b"purged", "p").await;
    upload(&m.catalog, b"purged", "p").await;
    for (bytes, name) in [(b"one", "a"), (b"two", "b")] {
        let link = upload(&m.catalog, bytes, name).await;
        expire(&pool, &link, "1 second").await;
    }
    purge(&m.catalog, &admin, &purged).await;
    for (done, kind) in [JobKind::Purges, JobKind::Reclaim].into_iter().enumerate() {
        let (stop, stopped) = watch::channel(false);
        let (catalog, deletes, server) = interrupting_store(&pool, Some(Arc::new(stop))).await;
        (m.catalog, m.stop) = (catalog, stopped);
        assert_eq!(run(&m, kind).await, Ran::Released(kind), "{done}");
        assert_eq!(deletes.load(Ordering::Relaxed), 1, "{kind:?}");
        assert_released(&pool).await;
        exec(&pool, "DELETE FROM fhost.jobs").await;
        server.abort();
    }
    drop(root);
}

#[sqlx::test]
async fn a_stop_releases_between_batches(pool: PgPool) {
    let (_root, mut m) = maintenance(&pool, 7).await;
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
    m.stop = watch::channel(true).1;
    assert_eq!(run(&m, JobKind::Bans).await, Ran::Released(JobKind::Bans));
    assert_eq!(bans(&pool).await.len(), 1);
    assert_released(&pool).await;
}

/// Pending, due at once, and the interrupted attempt not counted.
async fn assert_released(pool: &PgPool) {
    let row: (String, i32, bool, bool) = sqlx::query_as(
        "SELECT state, attempts, run_after <= clock_timestamp(), lease_token IS NULL
         FROM fhost.jobs ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(row, ("pending".into(), 0, true, true));
}

/// Ample for a spawned binary on a slow machine.
const LONG: Duration = Duration::from_secs(60);

/// A spawned `0x0`, killed when the test ends however it ends.
struct Process {
    child: Child,
    lines: tokio::io::Lines<BufReader<ChildStderr>>,
    log: String,
    /// The worker's, which must lie outside the storage root.
    _scratch: tempfile::TempDir,
}

impl Process {
    fn spawn(url: &str, root: &tempfile::TempDir, args: &[&str], vars: &[(&str, &str)]) -> Self {
        let scratch = tempfile::tempdir().unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_0x0"));
        command.args(args);
        if args[0] == "worker" || args[0] == "serve" {
            command
                .args(["--storage-backend", "local", "--storage-root"])
                .arg(root.path())
                .arg("--storage-scratch")
                .arg(scratch.path());
        }
        let mut child = command
            .current_dir(root.path())
            .env_clear()
            .envs(vars.iter().copied())
            .env("DATABASE_URL", url)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        Self {
            child,
            lines,
            log: String::new(),
            _scratch: scratch,
        }
    }

    /// Reads the log up to the next line containing `text`.
    async fn line(&mut self, text: &str) {
        timeout(LONG, async {
            loop {
                let line = self.lines.next_line().await.unwrap();
                let line = line.unwrap_or_else(|| panic!("exited before {text:?}: {}", self.log));
                self.log.push_str(&line);
                self.log.push('\n');
                if line.contains(text) {
                    return;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {text:?} in: {}", self.log));
    }

    fn signal(&self, signal: i32) {
        let pid = self.child.id().expect("still running") as i32;
        // SAFETY: `kill` only takes plain integers.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    }

    /// Waits for the exit and returns its code and everything logged.
    async fn exit(mut self) -> (Option<i32>, String) {
        let status = timeout(LONG, async {
            while let Some(line) = self.lines.next_line().await.unwrap() {
                self.log.push_str(&line);
                self.log.push('\n');
            }
            self.child.wait().await.unwrap()
        })
        .await
        .unwrap_or_else(|_| panic!("did not exit: {}", self.log));
        (status.code(), self.log)
    }
}

async fn until(pool: &PgPool, condition: &str) {
    timeout(LONG, async {
        while !sqlx::query_scalar::<_, bool>(&format!("SELECT {condition}"))
            .fetch_one(pool)
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never true: {condition}"));
}

async fn succeeded(pool: &PgPool, kind: &str) {
    until(
        pool,
        &format!("EXISTS (SELECT 1 FROM fhost.jobs WHERE kind = '{kind}' AND state = 'succeeded')"),
    )
    .await;
}

/// Runs a command that ends by itself and returns its code, stdout and stderr.
async fn command(url: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let empty = tempfile::tempdir().unwrap();
    let output = timeout(
        LONG,
        Command::new(env!("CARGO_BIN_EXE_0x0"))
            .args(args)
            .current_dir(empty.path())
            .env_clear()
            .env("DATABASE_URL", url)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (
        output.status.code(),
        text(output.stdout),
        text(output.stderr),
    )
}

#[sqlx::test]
async fn prune_then_drain(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let url = database_url(&pool).await;
    for (bytes, name, ago) in [
        (b"old".as_slice(), "old", "2 days"),
        (b"new", "new", "1 second"),
    ] {
        let link = upload(&m.catalog, bytes, name).await;
        expire(&pool, &link, ago).await;
    }
    upload(&m.catalog, b"kept", "kept").await;
    let (code, stdout, _) = command(&url, &["prune"]).await;
    assert_eq!(code, Some(0));
    assert_eq!(stdout.matches(" created\n").count(), 7, "{stdout}");

    // A day is not the default: `old` is forgotten only if the setting arrives.
    let days = [("MAINTENANCE_EXPIRED_LINK_DAYS", "1")];
    let drain = || Process::spawn(&url, &root, &["worker", "--drain"], &days);
    let (code, log) = drain().exit().await;
    assert_eq!(code, Some(0), "{log}");
    assert_eq!(objects(&root), 1);
    assert_eq!(names(&pool).await, ["kept", "new"]);
    let states = strings(&pool, "SELECT DISTINCT state FROM fhost.jobs").await;
    assert_eq!(states, ["succeeded"]);

    // A job that fails is not waited for, does not stop the others and fails the drain.
    let link = upload(&m.catalog, b"stuck", "stuck").await;
    expire(&pool, &link, "1 second").await;
    let present = sqlx::query_scalar(
        "SELECT generation FROM fhost.generations WHERE digest = sha256('stuck')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    jam(&root, present);
    for kind in [JobKind::Reclaim, JobKind::Bans] {
        enqueue(&pool, kind).await.unwrap();
    }
    let (code, log) = drain().exit().await;
    assert_eq!(code, Some(1), "{log}");
    assert_eq!(log.matches("job failed").count(), 1, "{log}");
    let rows = strings(
        &pool,
        "SELECT kind || ' ' || state || ' ' || coalesce(failure, '-') FROM fhost.jobs
         WHERE created_at > (SELECT max(finished_at) FROM fhost.jobs WHERE kind = 'housekeeping')
         ORDER BY 1",
    )
    .await;
    assert_eq!(rows, ["bans succeeded -", "reclaim pending storage"]);
}

/// Two expired files, with the first delete held back by the digest lock.
async fn blocked_worker(
    pool: &PgPool,
    m: &Maintenance,
    root: &tempfile::TempDir,
    blocker: &mut PgConnection,
) -> Process {
    for (bytes, name) in [(b"one", "a"), (b"two", "b")] {
        let link = upload(&m.catalog, bytes, name).await;
        expire(pool, &link, "1 second").await;
    }
    // Already expired, so the first thing to need a digest lock is a deletion.
    exec(pool, "UPDATE fhost.links SET state = 'expired'").await;
    let holder = pid(blocker).await;
    exec_on(blocker, "BEGIN").await;
    exec_on(blocker, "SELECT digest FROM fhost.payloads FOR UPDATE").await;
    enqueue(pool, JobKind::Reclaim).await.unwrap();
    let worker = Process::spawn(&database_url(pool).await, root, &["worker"], &[]);
    wait_until_blocking(pool, holder).await;
    worker
}

async fn exec_on(connection: &mut PgConnection, sql: &str) {
    sqlx::query(sql).execute(connection).await.unwrap();
}

/// As `wait_for_blocker`, but for a spawned binary.
async fn wait_until_blocking(pool: &PgPool, holder: i32) {
    until(
        pool,
        &format!(
            "EXISTS (SELECT 1 FROM pg_stat_activity
             WHERE datname = current_database() AND {holder} = ANY(pg_blocking_pids(pid)))"
        ),
    )
    .await;
}

#[sqlx::test]
async fn sigterm_returns_the_job(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let mut blocker = session(&pool).await;
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let mut worker = blocked_worker(&pool, &m, &root, &mut blocker).await;
        worker.signal(signal);
        worker.line("stopping").await;
        exec_on(&mut blocker, "ROLLBACK").await;
        let (code, log) = worker.exit().await;
        assert_eq!(code, Some(0), "{log}");
        assert_eq!(objects(&root), 1, "the current object only: {log}");
        assert_released(&pool).await;
        // Clear what is left for the next signal.
        assert_eq!(m.run_one().await, Ok(Ran::Done(JobKind::Reclaim)));
        assert_eq!(objects(&root), 0);
        exec(&pool, "DELETE FROM fhost.jobs").await;
    }
}

#[sqlx::test]
async fn sigkill_is_recovered(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let mut blocker = session(&pool).await;
    let mut killed = blocked_worker(&pool, &m, &root, &mut blocker).await;
    killed.child.kill().await.unwrap();
    assert_eq!(job(&pool).await.0, "running");
    let url = database_url(&pool).await;
    let second = Process::spawn(&url, &root, &["worker"], &[]);
    exec(
        &pool,
        "UPDATE fhost.jobs SET lease_until = clock_timestamp()",
    )
    .await;
    exec_on(&mut blocker, "ROLLBACK").await;
    succeeded(&pool, "reclaim").await;
    assert_eq!(objects(&root), 0);
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM fhost.jobs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    second.signal(libc::SIGTERM);
    assert_eq!(second.exit().await.0, Some(0));
}

/// Both sleep between rounds, the scheduler for 30 s: a signal cuts that short.
#[sqlx::test]
async fn idle_processes_stop_promptly(pool: PgPool) {
    let (root, _m) = maintenance(&pool, 7).await;
    let url = database_url(&pool).await;
    for signal in [libc::SIGTERM, libc::SIGINT] {
        exec(&pool, "DELETE FROM fhost.jobs").await;
        exec(&pool, "DELETE FROM fhost.job_schedules").await;
        let scheduler = Process::spawn(&url, &root, &["scheduler"], &[]);
        until(&pool, "(SELECT count(*) = 7 FROM fhost.jobs)").await;
        let worker = Process::spawn(&url, &root, &["worker"], &[]);
        until(
            &pool,
            "(SELECT count(*) = 7 FROM fhost.jobs WHERE state = 'succeeded')",
        )
        .await;
        for process in [scheduler, worker] {
            process.signal(signal);
            let (code, log) = timeout(Duration::from_secs(20), process.exit())
                .await
                .unwrap();
            assert_eq!(code, Some(0), "{log}");
        }
    }
}

/// Seeds one successful job of every kind, finished just now.
async fn healthy(pool: &PgPool) {
    exec(pool, "DELETE FROM fhost.jobs").await;
    exec(pool, "DELETE FROM fhost.job_schedules").await;
    exec(
        pool,
        "INSERT INTO fhost.jobs (id, kind, state, attempts, finished_at)
         SELECT gen_random_uuid(), kind, 'succeeded', 1, clock_timestamp()
         FROM unnest(ARRAY[
             'reclaim', 'attribution', 'bans', 'purges', 'housekeeping', 'scans', 'nsfw']) kind",
    )
    .await;
}

/// The exit code of `maintenance status` and the line of one kind.
async fn line_of(url: &str, kind: &str) -> (Option<i32>, String) {
    let (code, stdout, _) = command(url, &["maintenance", "status"]).await;
    let line = stdout.lines().find(|line| line.starts_with(kind)).unwrap();
    (code, line.to_owned())
}

/// Every kind healthy but `scans`, which is queued and has never succeeded.
async fn first_backfill(pool: &PgPool) {
    healthy(pool).await;
    exec(pool, "DELETE FROM fhost.jobs WHERE kind = 'scans'").await;
    enqueue(pool, JobKind::Scans).await.unwrap();
}

#[sqlx::test]
async fn a_backfill_in_progress_is_healthy(pool: PgPool) {
    let url = database_url(&pool).await;
    first_backfill(&pool).await;
    let working = |state: &str| {
        (
            Some(0),
            format!(
                "scans state={state} last_success=never attempts={} failure=none health=working",
                i32::from(state == "running")
            ),
        )
    };
    let lease = claim(&pool).await.unwrap().unwrap();
    assert_eq!(line_of(&url, "scans").await, working("running"));
    lease.again().await.unwrap();
    assert_eq!(line_of(&url, "scans").await, working("pending"));
}

#[sqlx::test]
async fn a_scans_job_nobody_takes_is_not(pool: PgPool) {
    let url = database_url(&pool).await;
    first_backfill(&pool).await;
    let alarms = async |health: &str| {
        let (code, line) = line_of(&url, "scans").await;
        assert_eq!(code, Some(1), "{line}");
        assert!(line.ends_with(&format!(" health={health}")), "{line}");
    };
    let later = "UPDATE fhost.jobs SET progress_at = progress_at - interval '121 minutes'
                 WHERE kind = 'scans'";
    // Never claimed.
    alarms("never-succeeded").await;
    // Claimed once, then left alone.
    claim(&pool).await.unwrap().unwrap().again().await.unwrap();
    exec(&pool, later).await;
    alarms("never-succeeded").await;
    // Its worker is gone.
    let _lease = claim(&pool).await.unwrap().unwrap();
    exec(
        &pool,
        "UPDATE fhost.jobs SET lease_until = clock_timestamp() WHERE state = 'running'",
    )
    .await;
    alarms("stalled").await;
    // Waiting after a failure.
    let lease = claim(&pool).await.unwrap().unwrap();
    lease.fail(Failure::Database).await.unwrap();
    alarms("never-succeeded").await;
    // Failed, and the next one not yet claimed.
    exec(&pool, "DELETE FROM fhost.jobs WHERE kind = 'scans'").await;
    enqueue(&pool, JobKind::Scans).await.unwrap();
    for _ in 0..5 {
        exec(
            &pool,
            "UPDATE fhost.jobs SET run_after = clock_timestamp() WHERE state = 'pending'",
        )
        .await;
        let lease = claim(&pool).await.unwrap().unwrap();
        lease.fail(Failure::Scanner).await.unwrap();
    }
    enqueue(&pool, JobKind::Scans).await.unwrap();
    alarms("failed").await;
}

#[sqlx::test]
async fn a_backfill_hides_no_other_kind(pool: PgPool) {
    let url = database_url(&pool).await;
    first_backfill(&pool).await;
    let _lease = claim(&pool).await.unwrap().unwrap();
    exec(
        &pool,
        "INSERT INTO fhost.jobs (id, kind, state, attempts, failure, finished_at)
         VALUES (gen_random_uuid(), 'reclaim', 'failed', 5, 'storage', clock_timestamp())",
    )
    .await;
    let (code, line) = line_of(&url, "reclaim").await;
    assert_eq!(code, Some(1));
    assert!(line.ends_with(" health=failed"), "{line}");
    assert!(line_of(&url, "scans").await.1.ends_with(" health=working"));
}

#[sqlx::test]
async fn status_judges_each_kind(pool: PgPool) {
    let url = database_url(&pool).await;
    let status = async || {
        let (code, stdout, stderr) = command(&url, &["maintenance", "status"]).await;
        assert_eq!(stderr, "");
        let lines: Vec<String> = stdout.lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 7, "{stdout}");
        (code, lines)
    };
    healthy(&pool).await;
    let (code, lines) = status().await;
    assert_eq!(code, Some(0), "{lines:?}");
    let last: String = sqlx::query_scalar(
        "SELECT to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
         FROM fhost.jobs WHERE kind = 'reclaim'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        lines[0],
        format!("reclaim state=succeeded last_success={last} attempts=1 failure=none health=ok")
    );

    let age = |kind: &str, ago: &str| {
        format!(
            "UPDATE fhost.jobs SET finished_at = clock_timestamp() - interval '{ago}'
             WHERE kind = '{kind}'"
        )
    };
    let add = |state: &str, attempts: i32, failure: &str, lease: &str| {
        format!(
            "INSERT INTO fhost.jobs
                 (id, kind, state, attempts, failure, lease_token, lease_until, finished_at)
             VALUES (gen_random_uuid(), 'reclaim', '{state}', {attempts}, {failure},
                 CASE WHEN '{state}' = 'running' THEN gen_random_uuid() END,
                 CASE WHEN '{state}' = 'running' THEN clock_timestamp() + interval '{lease}' END,
                 CASE WHEN '{state}' = 'failed' THEN clock_timestamp() END)"
        )
    };
    let failed = add("failed", 5, "'storage'", "0 s");
    let clock = |ahead: &str| {
        format!(
            "INSERT INTO fhost.job_schedules (kind, last_interval)
             VALUES ('reclaim', clock_timestamp() + interval '{ahead}')"
        )
    };
    // The statements, and what the line of `reclaim` or `purges` then says.
    for (change, line, expected, healthy_now) in [
        (
            vec![age("reclaim", "119 minutes")],
            0,
            "attempts=1 failure=none health=ok",
            true,
        ),
        (
            vec![age("reclaim", "121 minutes")],
            0,
            "health=overdue",
            false,
        ),
        (vec![age("purges", "29 minutes")], 3, "health=ok", true),
        (
            vec![age("purges", "31 minutes")],
            3,
            "health=overdue",
            false,
        ),
        (
            vec!["DELETE FROM fhost.jobs WHERE kind = 'reclaim'".into()],
            0,
            "state=none last_success=never attempts=0 failure=none health=never-succeeded",
            false,
        ),
        (
            vec![failed.clone()],
            0,
            "attempts=5 failure=storage health=failed",
            false,
        ),
        // A later job waiting to run does not hide the failure.
        (
            vec![failed.clone(), add("pending", 0, "NULL", "0 s")],
            0,
            "state=pending",
            false,
        ),
        // A retry of a job that has not finished is not yet a failure.
        (
            vec![add("pending", 1, "'database'", "0 s")],
            0,
            "attempts=1 failure=database health=ok",
            true,
        ),
        (
            vec![add("running", 1, "NULL", "1 hour")],
            0,
            "state=running",
            true,
        ),
        (
            vec![add("running", 1, "NULL", "-1 second")],
            0,
            "state=stalled",
            false,
        ),
        (vec![clock("1 hour")], 0, "health=clock-jumped", false),
        (vec![clock("-1 hour")], 0, "health=ok", true),
    ] {
        healthy(&pool).await;
        for sql in &change {
            exec(&pool, sql).await;
        }
        let (code, lines) = status().await;
        assert!(lines[line].contains(expected), "{expected}: {lines:?}");
        assert_eq!(code, Some(i32::from(!healthy_now)), "{expected}: {lines:?}");
    }
}

#[sqlx::test]
async fn status_shows_failure(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let url = database_url(&pool).await;
    let link = upload(&m.catalog, b"private", "private-name").await;
    sqlx::query(
        "INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
         VALUES ($1, '192.0.2.77', clock_timestamp(), clock_timestamp() + interval '1 day')
         ON CONFLICT (link_id) DO NOTHING",
    )
    .bind(&link.id)
    .execute(&pool)
    .await
    .unwrap();
    expire(&pool, &link, "1 second").await;
    let (generation, digest): (Uuid, String) =
        sqlx::query_as("SELECT generation, encode(digest, 'hex') FROM fhost.generations")
            .fetch_one(&pool)
            .await
            .unwrap();
    jam(&root, generation);
    enqueue(&pool, JobKind::Reclaim).await.unwrap();
    // The last attempt, so this failure finishes the job.
    exec(&pool, "UPDATE fhost.jobs SET attempts = 4").await;
    let (code, log) = Process::spawn(&url, &root, &["worker", "--drain"], &[])
        .exit()
        .await;
    assert_eq!(code, Some(1), "{log}");

    let (code, stdout, stderr) = command(&url, &["maintenance", "status"]).await;
    assert_eq!(code, Some(1));
    assert!(
        stdout.starts_with(
            "reclaim state=failed last_success=never attempts=5 failure=storage health=failed\n"
        ),
        "{stdout}"
    );
    let output = format!("{log}{stdout}{stderr}");
    for secret in [
        "private-name",
        &link.id,
        "192.0.2.77",
        &digest,
        &generation.to_string(),
        "private/",
        "postgres",
        "://",
        root.path().to_str().unwrap(),
    ] {
        assert!(!output.contains(secret), "{secret}: {output}");
    }
}

/// Forwards to PostgreSQL while `up`; otherwise connections are cut and refused.
async fn proxy(url: &str) -> (String, watch::Sender<bool>) {
    let start = url.rfind('@').unwrap() + 1;
    let end = start + url[start..].find('/').unwrap();
    let server = url[start..end].to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let through = format!(
        "{}{}{}",
        &url[..start],
        listener.local_addr().unwrap(),
        &url[end..]
    );
    let (up, state) = watch::channel(true);
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let (server, mut state) = (server.clone(), state.clone());
            if !*state.borrow() {
                continue;
            }
            tokio::spawn(async move {
                let mut server = tokio::net::TcpStream::connect(server).await.unwrap();
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                    _ = state.wait_for(|up| !up) => {}
                }
            });
        }
    });
    (through, up)
}

/// The worker and the scheduler share the loop this exercises.
#[sqlx::test]
async fn database_outage_is_survived(pool: PgPool) {
    const LINE: &str = "database unavailable; retrying";
    let root = tempfile::tempdir().unwrap();
    let (url, up) = proxy(&database_url(&pool).await).await;
    enqueue(&pool, JobKind::Bans).await.unwrap();
    let mut worker = Process::spawn(&url, &root, &["worker"], &[]);
    succeeded(&pool, "bans").await;

    up.send(false).unwrap();
    worker.line(LINE).await;
    worker.line(LINE).await;
    up.send(true).unwrap();
    enqueue(&pool, JobKind::Housekeeping).await.unwrap();
    succeeded(&pool, "housekeeping").await;

    // A signal cuts the backoff short.
    up.send(false).unwrap();
    worker.line(LINE).await;
    worker.signal(libc::SIGTERM);
    let (code, log) = worker.exit().await;
    assert_eq!(code, Some(0), "{log}");
    assert!(!log.contains("://"), "{log}");
}

/// A job abandoned on its last attempt is ended by the claim itself, which then finds nothing.
#[sqlx::test]
async fn a_drain_fails_on_an_abandoned_job(pool: PgPool) {
    let root = tempfile::tempdir().unwrap();
    enqueue(&pool, JobKind::Bans).await.unwrap();
    exec(
        &pool,
        "UPDATE fhost.jobs SET state = 'running', attempts = 5,
             lease_token = gen_random_uuid(), lease_until = clock_timestamp()",
    )
    .await;
    let url = database_url(&pool).await;
    let (code, log) = Process::spawn(&url, &root, &["worker", "--drain"], &[])
        .exit()
        .await;
    assert_eq!(code, Some(1), "{log}");
    assert_eq!(log.matches("job failed").count(), 1, "{log}");
    assert_eq!(job(&pool).await, ("failed".into(), Some("internal".into())));
}

/// A claim that errs may still have committed, so the drain cannot vouch for it.
#[sqlx::test]
async fn a_drain_fails_after_a_claim_error(pool: PgPool) {
    let root = tempfile::tempdir().unwrap();
    let url = database_url(&pool).await;
    exec(&pool, "ALTER TABLE fhost.jobs RENAME TO jobs_away").await;
    let mut worker = Process::spawn(&url, &root, &["worker", "--drain"], &[]);
    worker.line("database unavailable; retrying").await;
    exec(&pool, "ALTER TABLE fhost.jobs_away RENAME TO jobs").await;
    let (code, log) = worker.exit().await;
    assert_eq!(code, Some(1), "{log}");
}

async fn rows(pool: &PgPool) -> Vec<String> {
    strings(
        pool,
        "SELECT concat_ws(' ', generation, state, delete_token, lease_until)
         FROM fhost.generations
         UNION ALL SELECT concat_ws(' ', digest, completed_at) FROM fhost.purges
         ORDER BY 1",
    )
    .await
}

/// A delete in storage that never held the file succeeds: nothing may be claimed there.
#[sqlx::test]
async fn a_worker_on_other_storage_deletes_nothing(pool: PgPool) {
    let (root, mut m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    upload(&m.catalog, b"live", "l").await;
    let expired = upload(&m.catalog, b"expired", "e").await;
    expire(&pool, &expired, "1 second").await;
    let purged = upload(&m.catalog, b"purged", "p").await;
    purge(&m.catalog, &admin, &purged).await;
    initiated(&pool, "16 minutes").await;
    let before = rows(&pool).await;

    // A server and a worker that share the same wrong settings.
    let (_other_root, other) = catalog(&pool, Limits::default());
    other.ensure_storage_marker().await.unwrap();
    let right = std::mem::replace(&mut m.catalog, other);
    for kind in [JobKind::Reclaim, JobKind::Purges] {
        assert_eq!(run(&m, kind).await, Ran::Failed(kind));
        assert_eq!(job(&pool).await, ("pending".into(), Some("storage".into())));
        assert_eq!(rows(&pool).await, before, "{kind:?}");
        exec(&pool, "DELETE FROM fhost.jobs").await;
    }
    assert_eq!(objects(&root), 3);

    m.catalog = right;
    m.catalog.ensure_storage_marker().await.unwrap();
    for kind in [JobKind::Reclaim, JobKind::Purges] {
        assert_eq!(run(&m, kind).await, Ran::Done(kind));
    }
    assert_eq!(objects(&root), 1);
    assert_eq!(completed_purges(&pool).await.len(), 1);
}

#[sqlx::test]
async fn one_missing_file_does_not_block_cleanup(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    upload(&m.catalog, b"lost", "a").await;
    let lost = generations(&pool, "present").await[0];
    upload(&m.catalog, b"kept", "b").await;
    let expired = upload(&m.catalog, b"expired", "c").await;
    expire(&pool, &expired, "1 second").await;
    std::fs::remove_file(root.path().join(format!("private/{lost}"))).unwrap();
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(objects(&root), 1);
}

const OBJECT_HEADERS: [(&str, &str); 3] = [
    ("content-length", "1"),
    ("etag", "\"fixture\""),
    ("last-modified", "Wed, 23 Dec 2026 00:00:00 GMT"),
];

/// An S3 endpoint whose lookups run `sql` and then answer `status`.
async fn head_store(
    pool: &PgPool,
    sql: &'static str,
    status: axum::http::StatusCode,
) -> (Catalog, tokio::task::JoinHandle<()>) {
    use axum::{extract::Path, http::StatusCode};
    let pool_ = pool.clone();
    let marker = marker(pool).await.to_string();
    let router = axum::Router::new().route(
        "/test-bucket/private/{id}",
        axum::routing::head(move |Path(id): Path<String>| async move {
            if id == marker {
                return (StatusCode::OK, OBJECT_HEADERS);
            }
            exec(&pool_, sql).await;
            (status, OBJECT_HEADERS)
        }),
    );
    let (store, server) = support::s3_endpoint(router).await;
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    (catalog, server)
}

#[sqlx::test]
async fn a_file_another_worker_deleted_is_not_missing(pool: PgPool) {
    use axum::http::StatusCode;
    let (_root, mut m) = maintenance(&pool, 7).await;
    upload(&m.catalog, b"taken", "a").await;
    for (sql, status, ran) in [
        // Storage that cannot answer is not storage that agrees.
        (
            "SELECT 1",
            StatusCode::FORBIDDEN,
            Ran::Failed(JobKind::Reclaim),
        ),
        (
            "UPDATE fhost.generations SET state = 'absent', sweep_pending = false",
            StatusCode::NOT_FOUND,
            Ran::Done(JobKind::Reclaim),
        ),
    ] {
        let (catalog, server) = head_store(&pool, sql, status).await;
        m.catalog = catalog;
        exec(&pool, "DELETE FROM fhost.jobs").await;
        assert_eq!(run(&m, JobKind::Reclaim).await, ran);
        server.abort();
    }
}

/// An upload that has written links goes on to generations while the indexes are built.
#[sqlx::test]
async fn the_index_migration_does_not_deadlock_with_writers(pool: PgPool) {
    // In the order each request path writes them: uploads, then link removal and restore.
    for [first, then] in [["links", "generations"], ["links", "restrictions"]] {
        exec(
            &pool,
            "DROP INDEX fhost.generations_recovery_id, fhost.links_active_expiry,
                 fhost.links_forgettable, fhost.restrictions_link_idx",
        )
        .await;
        let mut writer = session(&pool).await;
        let holder = pid(&mut writer).await;
        let mut tx = writer.begin().await.unwrap();
        let write = |table| format!("DELETE FROM fhost.{table} WHERE false");
        sqlx::query(&write(first)).execute(&mut *tx).await.unwrap();
        let migration = async {
            let mut tx = pool.begin().await.unwrap();
            sqlx::raw_sql(include_str!("../migrations/0015_reclaim.sql"))
                .execute(&mut *tx)
                .await?;
            tx.commit().await
        };
        let upload = async {
            wait_for_blocker(&pool, holder).await;
            sqlx::query(&write(then)).execute(&mut *tx).await?;
            tx.commit().await
        };
        let (migrated, wrote) = timeout(WAIT, async { tokio::join!(migration, upload) })
            .await
            .unwrap();
        wrote.unwrap();
        migrated.unwrap();
    }
}

/// A reader that has gone away is not a crash.
#[sqlx::test]
async fn a_closed_stdout_does_not_panic(pool: PgPool) {
    let url = database_url(&pool).await;
    for (args, code) in [
        (["maintenance", "status"], 1),
        (["maintenance", "scrub-attribution"], 0),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let empty = tempfile::tempdir().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_0x0"))
            .args(args)
            .current_dir(empty.path())
            .env_clear()
            .env("DATABASE_URL", &url)
            .stdout(writer)
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let output = timeout(WAIT, child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{args:?}: {log}");
    }
}

async fn marker(pool: &PgPool) -> Uuid {
    sqlx::query_scalar("SELECT marker FROM fhost.storage_marker")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn marker_object(root: &tempfile::TempDir, marker: Uuid) -> std::path::PathBuf {
    root.path().join(format!("private/{marker}"))
}

fn files(root: &tempfile::TempDir) -> Vec<String> {
    std::fs::read_dir(root.path().join("private"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

/// Both cleanup jobs fail for storage and leave every generation and purge as it was.
async fn assert_refused(m: &Maintenance) {
    let before = rows(&m.pool).await;
    for kind in [JobKind::Reclaim, JobKind::Purges] {
        assert_eq!(run(m, kind).await, Ran::Failed(kind));
        assert_eq!(
            job(&m.pool).await,
            ("pending".into(), Some("storage".into()))
        );
        assert_eq!(rows(&m.pool).await, before, "{kind:?}");
        exec(&m.pool, "DELETE FROM fhost.jobs").await;
    }
}

/// With the only file just purged there is nothing left to sample.
#[sqlx::test]
async fn an_empty_root_is_refused_when_nothing_is_left_to_sample(pool: PgPool) {
    let (root, mut m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let link = upload(&m.catalog, b"purged", "p").await;
    purge(&m.catalog, &admin, &link).await;
    initiated(&pool, "16 minutes").await;
    let (_other_root, other) = catalog(&pool, Limits::default());
    let right = std::mem::replace(&mut m.catalog, other);
    assert_refused(&m).await;
    assert!(completed_purges(&pool).await.is_empty());
    assert_eq!(objects(&root), 1);

    m.catalog = right;
    assert_eq!(run(&m, JobKind::Purges).await, Ran::Done(JobKind::Purges));
    assert_eq!(completed_purges(&pool).await.len(), 1);
    assert_eq!(objects(&root), 0);
}

/// The server moved to a copy made without the marker. The old place still has the files.
#[sqlx::test]
async fn after_the_storage_changes_the_old_copy_is_refused(pool: PgPool) {
    let (old_root, mut m) = maintenance(&pool, 7).await;
    upload(&m.catalog, b"live", "l").await;
    let expired = upload(&m.catalog, b"expired", "e").await;
    expire(&pool, &expired, "1 second").await;
    let old = marker(&pool).await;
    let (new_root, moved) = catalog(&pool, Limits::default());
    std::fs::create_dir_all(new_root.path().join("private")).unwrap();
    for name in files(&old_root) {
        if name != old.to_string() {
            let name = format!("private/{name}");
            std::fs::copy(old_root.path().join(&name), new_root.path().join(&name)).unwrap();
        }
    }

    moved.ensure_storage_marker().await.unwrap();
    let new = marker(&pool).await;
    assert_ne!(new, old);
    assert!(marker_object(&new_root, new).exists());
    moved.ensure_storage_marker().await.unwrap();
    assert_eq!(marker(&pool).await, new);

    assert_refused(&m).await;
    assert_eq!(objects(&old_root), 2);
    m.catalog = moved;
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(objects(&new_root), 1);
}

/// Both servers have looked and written their object before either can record it.
#[sqlx::test]
async fn servers_starting_together_share_one_marker(pool: PgPool) {
    let (root, m) = unmarked(&pool, 7);
    let second = Catalog::new(
        pool.clone(),
        zero_host::storage::Store::local(root.path()).unwrap(),
        Limits::default(),
    )
    .unwrap();
    let mut blocker = session(&pool).await;
    let holder = pid(&mut blocker).await;
    // First with no row, then with a row whose object is gone.
    for round in ["insert", "replace"] {
        let mut lock = blocker.begin().await.unwrap();
        sqlx::query("LOCK TABLE fhost.storage_marker IN EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .unwrap();
        let release = async {
            until(
                &pool,
                &format!(
                    "(SELECT count(*) = 2 FROM pg_stat_activity
                      WHERE datname = current_database() AND {holder} = ANY(pg_blocking_pids(pid)))"
                ),
            )
            .await;
            lock.rollback().await.unwrap();
        };
        let (a, b, ()) = tokio::join!(
            m.catalog.ensure_storage_marker(),
            second.ensure_storage_marker(),
            release
        );
        assert_eq!((a, b), (Ok(()), Ok(())), "{round}");
        let marker = marker(&pool).await;
        assert_eq!(files(&root), [marker.to_string()], "{round}");
        std::fs::remove_file(marker_object(&root, marker)).unwrap();
    }
}

async fn serve(pool: &PgPool, root: &tempfile::TempDir) -> Process {
    let (public, admin) = support::replica::server_addrs();
    let (public, admin) = (public.to_string(), admin.to_string());
    let origin = format!("http://{public}");
    let args = [
        "serve",
        "--public-bind",
        &public,
        "--admin-bind",
        &admin,
        "--public-origin",
        &origin,
    ];
    let mut server = Process::spawn(&database_url(pool).await, root, &args, &[]);
    server.line("listeners bound").await;
    server
}

async fn stop(server: Process) -> String {
    server.signal(libc::SIGTERM);
    let (code, log) = server.exit().await;
    assert_eq!(code, Some(0), "{log}");
    log
}

#[sqlx::test]
async fn cleanup_waits_for_the_server_to_mark_storage(pool: PgPool) {
    let (root, m) = unmarked(&pool, 7);
    let link = upload(&m.catalog, b"expired", "e").await;
    expire(&pool, &link, "1 second").await;
    assert_refused(&m).await;
    // A worker never writes the marker.
    enqueue(&pool, JobKind::Reclaim).await.unwrap();
    let url = database_url(&pool).await;
    let (code, log) = Process::spawn(&url, &root, &["worker", "--drain"], &[])
        .exit()
        .await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("v0.5.1 server has not started"), "{log}");
    assert_eq!(files(&root).len(), 1);

    let server = serve(&pool, &root).await;
    until(&pool, "EXISTS (SELECT 1 FROM fhost.storage_marker)").await;
    let marker = marker(&pool).await;
    let log = format!("{log}{}", stop(server).await);
    for secret in [
        &marker.to_string(),
        "private/",
        root.path().to_str().unwrap(),
    ] {
        assert!(!log.contains(secret), "{secret}: {log}");
    }
    exec(&pool, "DELETE FROM fhost.jobs").await;
    assert_eq!(run(&m, JobKind::Reclaim).await, Ran::Done(JobKind::Reclaim));
    assert_eq!(objects(&root), 0);
}

#[sqlx::test]
async fn a_server_starts_without_the_marker_and_retries(pool: PgPool) {
    let root = tempfile::tempdir().unwrap();
    // A file where the objects go: nothing can be stored.
    std::fs::write(root.path().join("private"), b"").unwrap();
    let mut server = serve(&pool, &root).await;
    server.line("storage marker not ensured").await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.storage_marker")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    std::fs::remove_file(root.path().join("private")).unwrap();
    until(&pool, "EXISTS (SELECT 1 FROM fhost.storage_marker)").await;
    assert_eq!(files(&root), [marker(&pool).await.to_string()]);
    stop(server).await;
}

#[sqlx::test]
async fn errors_while_ensuring_change_nothing(pool: PgPool) {
    use axum::{Router, http::Method, http::StatusCode, routing::any};
    // A database that refuses the row leaves no object behind.
    let (root, m) = unmarked(&pool, 7);
    exec(
        &pool,
        "ALTER TABLE fhost.storage_marker ADD CONSTRAINT refuse CHECK (false)",
    )
    .await;
    assert!(m.catalog.ensure_storage_marker().await.is_err());
    assert!(files(&root).is_empty());
    exec(
        &pool,
        "ALTER TABLE fhost.storage_marker DROP CONSTRAINT refuse",
    )
    .await;
    m.catalog.ensure_storage_marker().await.unwrap();
    let old = marker(&pool).await;

    // Storage that cannot say whether the object is there.
    for status in [StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE] {
        let writes = Arc::new(AtomicUsize::new(0));
        let router = Router::new().route(
            "/test-bucket/private/{id}",
            any({
                let writes = writes.clone();
                move |method: Method| async move {
                    if method != Method::HEAD {
                        writes.fetch_add(1, Ordering::Relaxed);
                    }
                    status
                }
            }),
        );
        let (store, server) = support::s3_endpoint(router).await;
        let unsure = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        assert!(unsure.ensure_storage_marker().await.is_err());
        assert_eq!(marker(&pool).await, old);
        assert_eq!(writes.load(Ordering::Relaxed), 0);
        server.abort();
    }
}

#[sqlx::test]
async fn cleanup_keeps_the_marker(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7).await;
    let admin = admin(&pool).await;
    let marker = marker(&pool).await;
    let expired = upload(&m.catalog, b"expired", "e").await;
    expire(&pool, &expired, "40 days").await;
    let purged = upload(&m.catalog, b"purged", "p").await;
    purge(&m.catalog, &admin, &purged).await;
    initiated(&pool, "16 minutes").await;
    for kind in JobKind::ALL {
        assert_eq!(run(&m, kind).await, Ran::Done(kind));
    }
    assert!(!m.catalog.reconcile_one().await.unwrap());
    assert_eq!(files(&root), [marker.to_string()]);
}

/// The documented move: copy everything, delete the row, start the server on the copy.
#[sqlx::test]
async fn a_moved_storage_with_its_row_deleted_refuses_the_old_worker(pool: PgPool) {
    let (old_root, m) = maintenance(&pool, 7).await;
    let link = upload(&m.catalog, b"expired", "e").await;
    expire(&pool, &link, "1 second").await;
    let new_root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(new_root.path().join("private")).unwrap();
    for name in files(&old_root) {
        let name = format!("private/{name}");
        std::fs::copy(old_root.path().join(&name), new_root.path().join(&name)).unwrap();
    }
    let old = marker(&pool).await;
    exec(&pool, "DELETE FROM fhost.storage_marker").await;

    let server = serve(&pool, &new_root).await;
    until(&pool, "EXISTS (SELECT 1 FROM fhost.storage_marker)").await;
    assert_ne!(marker(&pool).await, old);
    stop(server).await;
    assert_refused(&m).await;
    assert_eq!(objects(&old_root), 1);
}

#[sqlx::test]
async fn sigterm_cuts_a_marker_retry_short(pool: PgPool) {
    let root = tempfile::tempdir().unwrap();
    // A file where the objects go: every attempt fails.
    std::fs::write(root.path().join("private"), b"").unwrap();
    let mut server = serve(&pool, &root).await;
    // The fifth failure starts a wait of 16 s, longer than the exit is given.
    for _ in 0..5 {
        server.line("storage marker not ensured").await;
    }
    timeout(Duration::from_secs(10), stop(server))
        .await
        .expect("the retry delayed the stop");
}
