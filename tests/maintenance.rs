mod support;

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::{Connection, PgConnection, PgPool};
use support::{WAIT, catalog, session, wait_for_blocker};
use tokio::time::timeout;
use uuid::Uuid;
use zero_host::{
    catalog::{
        Action, ByteKind, CanonicalName, Catalog, Error, Limits, Link, ModerationError, PurgeStatus,
    },
    jobs::{JobError, JobKind, Maintenance, Ran, claim, enqueue},
    limits::{LimitConfig, Limiter},
    retention::Retention,
    staff::{
        AuditReason, Credential, Principal, Secret, Staff,
        impact::{self, ActionKind, Request, Selection},
    },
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

fn objects(root: &tempfile::TempDir) -> usize {
    std::fs::read_dir(root.path().join("private"))
        .unwrap()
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
    let (root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (_root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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

/// Deletes over S3 that end the running job's lease as they arrive.
async fn lease_ending_store(
    pool: &PgPool,
) -> (Catalog, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    use axum::{Router, http::StatusCode, routing::delete};
    let deletes = Arc::new(AtomicUsize::new(0));
    let router = Router::new().route(
        "/test-bucket/private/{id}",
        delete({
            let (pool, deletes) = (pool.clone(), deletes.clone());
            move || async move {
                deletes.fetch_add(1, Ordering::Relaxed);
                exec(
                    &pool,
                    "UPDATE fhost.jobs SET lease_until = clock_timestamp() WHERE state = 'running'",
                )
                .await;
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
    let (root, mut m) = maintenance(&pool, 7);
    let admin = admin(&pool).await;
    let purged = upload(&m.catalog, b"purged", "p").await;
    upload(&m.catalog, b"purged", "p").await;
    for (bytes, name) in [(b"one", "a"), (b"two", "b")] {
        let link = upload(&m.catalog, bytes, name).await;
        expire(&pool, &link, "1 second").await;
    }
    let (catalog, deletes, server) = lease_ending_store(&pool).await;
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
    let (root, m) = maintenance(&pool, 7);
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

    // The same without a job: pages of one, and only completions are counted.
    for (bytes, name) in [(b"two", "b"), (b"six", "c")] {
        let link = upload(&m.catalog, bytes, name).await;
        purge(&m.catalog, &admin, &link).await;
    }
    assert_eq!(m.catalog.advance_purges(1).await, Ok(0));
    assert_eq!(objects(&root), 0);
    initiated(&pool, "16 minutes").await;
    assert_eq!(m.catalog.advance_purges(1).await, Ok(2));
}

#[sqlx::test]
async fn a_purge_that_cannot_delete_fails_the_job(pool: PgPool) {
    let (root, m) = maintenance(&pool, 7);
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
    let (_root, mut m) = maintenance(&pool, 7);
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
    let (_root, m) = maintenance(&pool, 7);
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
    let (_root, m) = maintenance(&pool, 0);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (root, m) = maintenance(&pool, 7);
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
    let (_root, mut m) = maintenance(&pool, 7);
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
    let (_root, mut m) = maintenance(&pool, 7);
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
    let (_root, m) = maintenance(&pool, 7);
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
    let (_root, m) = maintenance(&pool, 7);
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
    let (_root, m) = maintenance(&pool, 7);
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
    let (_root, mut m) = maintenance(&pool, 7);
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
