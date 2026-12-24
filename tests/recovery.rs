mod support;

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use sqlx::{Connection, PgConnection, PgPool};
use support::{WAIT, catalog, session, wait_for_blocker};
use tokio::{
    sync::{Barrier, Notify},
    time::timeout,
};
use uuid::Uuid;
use zero_host::{
    catalog::{
        Action, ByteKind, CanonicalName, Catalog, Error, HoldDeadline, Limits, Link, Staged,
    },
    limits::{LimitConfig, Limiter},
    retention::Retention,
    staff::{AuditReason, Secret, Staff},
};

async fn stage(catalog: &Catalog) -> Staged {
    catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"hello"))]).boxed())
        .await
        .unwrap()
}

async fn publish(catalog: &Catalog, staged: Staged, name: &str) -> Link {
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

async fn current(pool: &PgPool) -> Option<Uuid> {
    sqlx::query_scalar("SELECT generation FROM fhost.payloads")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn expire(pool: &PgPool, link: &Link) {
    sqlx::query("UPDATE fhost.links SET expires_at = clock_timestamp() WHERE id = $1")
        .bind(&link.id)
        .execute(pool)
        .await
        .unwrap();
}

async fn readable(catalog: &Catalog, link: &Link) {
    let opened = catalog
        .open(&format!("{}{}", link.id, link.extension), None)
        .await
        .unwrap();
    let bytes: Vec<Bytes> = opened.stream.try_collect().await.unwrap();
    assert_eq!(bytes.concat(), b"hello");
}

// Test-only restore uses the same payload row lock, then checks the unexpired link
// and its attached generation. It changes neither lifetime nor attachment.
async fn restore(connection: &mut PgConnection, link: &Link) -> bool {
    let mut tx = connection.begin().await.unwrap();
    sqlx::query(
        "SELECT p.digest FROM fhost.payloads p JOIN fhost.links l USING (digest)
                 WHERE l.id = $1 FOR UPDATE OF p",
    )
    .bind(&link.id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let restored = sqlx::query(
        "UPDATE fhost.links l SET restricted = false
        FROM fhost.payloads p JOIN fhost.generations g USING (digest, generation)
        WHERE l.id = $1 AND l.digest = p.digest AND l.restricted AND l.state = 'active'
        AND (l.expires_at IS NULL OR l.expires_at > clock_timestamp()) AND g.state = 'present'",
    )
    .bind(&link.id)
    .execute(&mut *tx)
    .await
    .unwrap()
    .rows_affected()
        == 1;
    tx.commit().await.unwrap();
    restored
}

#[sqlx::test]
async fn restore_race(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let link = publish(&catalog, stage(&catalog).await, "old").await;
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!catalog.reconcile_one().await.unwrap());
    assert!(restore(&mut session(&pool).await, &link).await);
    readable(&catalog, &link).await;
    expire(&pool, &link).await;
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(!catalog.reconcile_one().await.unwrap());
    assert!(!restore(&mut session(&pool).await, &link).await);
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp(),
        operation_until = clock_timestamp() + interval '1 hour'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(!catalog.reconcile_one().await.unwrap());
    sqlx::query("UPDATE fhost.generations SET operation_until = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();

    let mut connection = session(&pool).await;
    let mut lock = connection.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let cleanup = tokio::spawn(async move { catalog.reconcile_one().await });
    wait_for_blocker(&pool, pid).await;
    let mut restore_session = session(&pool).await;
    let restore_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut restore_session)
        .await
        .unwrap();
    let racing_link = Link {
        id: link.id.clone(),
        extension: link.extension.clone(),
        expires_ms: link.expires_ms,
    };
    let restoring = tokio::spawn(async move { restore(&mut restore_session, &racing_link).await });
    timeout(WAIT, async {
        while !sqlx::query_scalar::<_, bool>("SELECT cardinality(pg_blocking_pids($1)) > 0")
            .bind(restore_pid)
            .fetch_one(&pool)
            .await
            .unwrap()
        {}
    })
    .await
    .unwrap();
    lock.commit().await.unwrap();
    assert!(timeout(WAIT, cleanup).await.unwrap().unwrap().unwrap());
    assert!(!timeout(WAIT, restoring).await.unwrap().unwrap());
    assert_eq!(current(&pool).await, None);

    // Isolate the attachment guard: expiry and state now permit restoration.
    sqlx::query("UPDATE fhost.links SET state = 'active', expires_at = NULL WHERE id = $1")
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!restore(&mut session(&pool).await, &link).await);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT restricted FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
}

#[sqlx::test]
async fn duplicate_loser(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let (a, b) = tokio::join!(stage(&catalog), stage(&catalog));
    let gate = Barrier::new(2);
    let send = |staged| async {
        gate.wait().await;
        publish(&catalog, staged, "shared").await
    };
    let (a, b) = timeout(WAIT, async { tokio::join!(send(a), send(b)) })
        .await
        .unwrap();
    assert_eq!(a.id, b.id);
    let first = current(&pool).await.unwrap();
    let alias = publish(&catalog, stage(&catalog).await, "alias").await;
    expire(&pool, &a).await;
    // Reuse won before the first link expired; cleanup can only remove losers.
    for _ in 0..2 {
        assert!(catalog.reconcile_one().await.unwrap());
    }
    assert!(!catalog.reconcile_one().await.unwrap());
    readable(&catalog, &alias).await;
    expire(&pool, &alias).await;
    let fresh = publish(&catalog, stage(&catalog).await, "shared").await;
    assert_ne!(fresh.id, a.id);
    assert_eq!(current(&pool).await, Some(first));
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(!catalog.reconcile_one().await.unwrap());
    assert_eq!(
        std::fs::read_dir(root.path().join("private"))
            .unwrap()
            .count(),
        1
    );
    readable(&catalog, &fresh).await;
}

#[sqlx::test]
async fn abandoned_upload(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let polled = std::sync::Arc::new(Notify::new());
    let input_polled = polled.clone();
    let mut pending = Box::pin(
        catalog.stage(
            stream::once(async move {
                input_polled.notify_one();
                std::future::pending().await
            })
            .boxed(),
        ),
    );
    // Observe the pending reservation from a separate session before cancellation.
    timeout(WAIT, async {
        tokio::select! {
            _ = &mut pending => panic!("stage unexpectedly finished"),
            _ = polled.notified() => {}
        }
    })
    .await
    .unwrap();
    let late: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let partial = root.path().join(format!("{late}.partial"));
    assert!(partial.is_file());
    drop(pending);
    std::fs::write(&partial, b"crashed process partial").unwrap();
    drop(stage(&catalog).await);
    let verified: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'verified'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let verified = root.path().join(verified);
    assert!(verified.is_file());
    sqlx::query("UPDATE fhost.generations SET lease_until = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(!catalog.reconcile_one().await.unwrap());
    let late = root.path().join(late);
    assert!(!verified.exists());
    assert!(!partial.exists());
    assert!(!late.exists());
    std::fs::write(&late, b"late completion").unwrap();
    assert!(!catalog.reconcile_one().await.unwrap());
    sqlx::query(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE state = 'absent'",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Both absent generations are swept again, in no particular order.
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(!late.exists());
    assert!(!catalog.reconcile_one().await.unwrap());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM fhost.links")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
}

struct DeleteEndpoint {
    arrived: std::sync::Arc<Notify>,
    resume: std::sync::Arc<Notify>,
    retry_arrived: std::sync::Arc<Notify>,
    retry_resume: std::sync::Arc<Notify>,
    cleaner: Catalog,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for DeleteEndpoint {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn delete_endpoint(
    pool: &PgPool,
    root: &std::path::Path,
    generation: Uuid,
    stale: bool,
) -> DeleteEndpoint {
    use axum::{Router, extract::Path, http::StatusCode, routing::delete};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use zero_host::storage::Store;
    let arrived = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let retry_arrived = Arc::new(Notify::new());
    let retry_resume = Arc::new(Notify::new());
    let local = Store::local(root).unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let router = Router::new().route(
        "/test-bucket/private/{id}",
        delete({
            let arrived = arrived.clone();
            let resume = resume.clone();
            let retry_arrived = retry_arrived.clone();
            let retry_resume = retry_resume.clone();
            move |Path(id): Path<String>| async move {
                if Uuid::parse_str(&id).ok() != Some(generation) {
                    return StatusCode::BAD_REQUEST;
                }
                let id = generation;
                match requests.fetch_add(1, Ordering::Relaxed) {
                    0 if stale => {
                        local.delete(id).await.unwrap();
                        arrived.notify_one();
                        resume.notified().await;
                    }
                    0 => {
                        arrived.notify_one();
                        resume.notified().await;
                        local.delete(id).await.unwrap();
                    }
                    1 if stale => return StatusCode::SERVICE_UNAVAILABLE,
                    2 if stale => {
                        local.delete(id).await.unwrap();
                        retry_arrived.notify_one();
                        retry_resume.notified().await;
                    }
                    _ => local.delete(id).await.unwrap(),
                }
                StatusCode::NO_CONTENT
            }
        })
        .head(
            move |axum::extract::Path(id): axum::extract::Path<String>| async move {
                if Uuid::parse_str(&id).ok() != Some(generation) {
                    return (StatusCode::BAD_REQUEST, [("content-length", "0"); 3]);
                }
                (
                    StatusCode::OK,
                    [
                        ("content-length", "5"),
                        ("etag", "\"fixture\""),
                        ("last-modified", "Wed, 23 Dec 2026 00:00:00 GMT"),
                    ],
                )
            },
        ),
    );
    let (store, server) = support::s3_endpoint(router).await;
    DeleteEndpoint {
        arrived,
        resume,
        retry_arrived,
        retry_resume,
        cleaner: Catalog::new(pool.clone(), store, Limits::default()).unwrap(),
        server,
    }
}

#[sqlx::test]
async fn delayed_delete(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let old = publish(&catalog, stage(&catalog).await, "same").await;
    let original = current(&pool).await.unwrap();
    expire(&pool, &old).await;
    let endpoint = delete_endpoint(&pool, root.path(), original, false).await;
    let cleaner = endpoint.cleaner.clone();
    let deletion = tokio::spawn(async move { cleaner.reconcile_one().await });
    timeout(WAIT, endpoint.arrived.notified()).await.unwrap();
    assert_eq!(current(&pool).await, None);
    let new = timeout(WAIT, async {
        publish(&catalog, stage(&catalog).await, "same").await
    })
    .await
    .unwrap();
    assert_ne!(new.id, old.id);
    assert_ne!(current(&pool).await, Some(original));
    endpoint.resume.notify_one();
    assert!(timeout(WAIT, deletion).await.unwrap().unwrap().unwrap());
    assert!(!root.path().join(format!("private/{original}")).exists());
    readable(&catalog, &new).await;
}

#[sqlx::test]
async fn stale_claim(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let link = publish(&catalog, stage(&catalog).await, "old").await;
    let generation = current(&pool).await.unwrap();
    expire(&pool, &link).await;
    let endpoint = delete_endpoint(&pool, root.path(), generation, true).await;
    let cleaner = endpoint.cleaner.clone();
    let old = tokio::spawn(async move { cleaner.reconcile_one().await });
    timeout(WAIT, endpoint.arrived.notified()).await.unwrap();
    assert!(!root.path().join(format!("private/{generation}")).exists());
    assert!(!endpoint.cleaner.reconcile_one().await.unwrap());
    let make_due = || {
        sqlx::query(
            "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE generation = $1",
        )
        .bind(generation)
        .execute(&pool)
    };
    make_due().await.unwrap();
    assert_eq!(
        endpoint.cleaner.reconcile_one().await,
        Err(Error::Unavailable)
    );
    assert!(!endpoint.cleaner.reconcile_one().await.unwrap());
    make_due().await.unwrap();
    let cleaner = endpoint.cleaner.clone();
    let retry = tokio::spawn(async move { cleaner.reconcile_one().await });
    timeout(WAIT, endpoint.retry_arrived.notified())
        .await
        .unwrap();
    endpoint.resume.notify_one();
    assert_eq!(
        timeout(WAIT, old).await.unwrap().unwrap(),
        Err(Error::Stale)
    );
    endpoint.retry_resume.notify_one();
    assert!(timeout(WAIT, retry).await.unwrap().unwrap().unwrap());
    assert!(!endpoint.cleaner.reconcile_one().await.unwrap());
}

#[sqlx::test]
async fn cleanup_rechecks_hold_after_digest_lock(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let link = publish(&catalog, stage(&catalog).await, "held").await;
    expire(&pool, &link).await;
    let original = current(&pool).await.unwrap();
    let mut session = session(&pool).await;
    let mut tx = session.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let cleanup = tokio::spawn(async move { catalog.reconcile_one().await });
    wait_for_blocker(&pool, pid).await;
    sqlx::query("UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 hour' WHERE generation = $1")
        .bind(original).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(!timeout(WAIT, cleanup).await.unwrap().unwrap().unwrap());
    assert_eq!(current(&pool).await, Some(original));
}

#[sqlx::test]
async fn cleanup_refuses_mismatched_recorded_key(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let link = publish(&catalog, stage(&catalog).await, "old").await;
    let generation = current(&pool).await.unwrap();
    expire(&pool, &link).await;
    // Simulate corrupt metadata in an otherwise normally constrained database.
    sqlx::query("ALTER TABLE fhost.generations RENAME COLUMN storage_key TO original_key")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE fhost.generations ADD COLUMN storage_key text")
        .execute(&pool)
        .await
        .unwrap();
    let unrelated = format!("private/{}", Uuid::new_v4());
    std::fs::write(root.path().join(&unrelated), b"unrelated").unwrap();
    sqlx::query("UPDATE fhost.generations SET storage_key = $1 WHERE generation = $2")
        .bind(&unrelated)
        .bind(generation)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(catalog.reconcile_one().await, Err(Error::Integrity));
    assert_eq!(
        std::fs::read(root.path().join(unrelated)).unwrap(),
        b"unrelated"
    );
    assert_eq!(
        std::fs::read(root.path().join(format!("private/{generation}"))).unwrap(),
        b"hello"
    );
}

#[sqlx::test]
async fn interrupted_after_physical_delete(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let link = publish(&catalog, stage(&catalog).await, "old").await;
    let generation = current(&pool).await.unwrap();
    expire(&pool, &link).await;
    let endpoint = delete_endpoint(&pool, root.path(), generation, true).await;
    let cleaner = endpoint.cleaner.clone();
    let interrupted = tokio::spawn(async move { cleaner.reconcile_one().await });
    timeout(WAIT, endpoint.arrived.notified()).await.unwrap();
    interrupted.abort();
    assert!(
        timeout(WAIT, interrupted)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    assert!(!root.path().join(format!("private/{generation}")).exists());
    assert!(!catalog.reconcile_one().await.unwrap());
    sqlx::query(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE generation = $1",
    )
    .bind(generation)
    .execute(&pool)
    .await
    .unwrap();
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(!catalog.reconcile_one().await.unwrap());
    assert_eq!(current(&pool).await, None);
}

#[sqlx::test]
async fn cleanup_fences_with_moderation_hold_and_restrictions(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let staff = Staff::new(pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    let admin = staff
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "admin",
            Secret::new("admin-secret-123".into()),
        )
        .await
        .unwrap()
        .principal;

    let link = publish(&catalog, stage(&catalog).await, "fenced").await;
    let payload_sub: Uuid = sqlx::query_scalar(
        "SELECT p.subject_id FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = $1",
    )
    .bind(&link.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let link_sub: Uuid = sqlx::query_scalar("SELECT subject_id FROM fhost.links WHERE id = $1")
        .bind(&link.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let gen_id = current(&pool).await.unwrap();

    // Remove link and quarantine digest with an investigation hold.
    catalog
        .apply_action(
            &admin,
            Action::RemoveLink {
                subject_id: link_sub,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap();
    catalog
        .apply_action(
            &admin,
            Action::Quarantine {
                subject_id: payload_sub,
                reason: AuditReason::Investigation,
                hold: Some(HoldDeadline::DurationSeconds(3600)),
            },
        )
        .await
        .unwrap();

    // Even after the link expires, the explicit hold protects the generation from cleanup.
    expire(&pool, &link).await;
    assert!(!catalog.reconcile_one().await.unwrap());
    assert_eq!(current(&pool).await, Some(gen_id));
    assert!(root.path().join(format!("private/{gen_id}")).is_file());

    // Once hold_until passes, cleanup detaches and deletes the generation while preserving
    // all durable restrictions and summary denial flags.
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(!catalog.reconcile_one().await.unwrap());
    assert_eq!(current(&pool).await, None);
    assert!(!root.path().join(format!("private/{gen_id}")).exists());

    let (link_state, link_restricted): (String, bool) =
        sqlx::query_as("SELECT state, restricted FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(link_state, "expired");
    assert!(link_restricted);

    let payload_blocked: bool =
        sqlx::query_scalar("SELECT blocked FROM fhost.payloads WHERE subject_id = $1")
            .bind(payload_sub)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(payload_blocked);

    let active_restrictions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.restrictions WHERE lifted_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active_restrictions, 2);

    assert_eq!(
        catalog
            .open(&format!("{}{}", link.id, link.extension), None)
            .await
            .err(),
        Some(Error::Restricted)
    );
}
