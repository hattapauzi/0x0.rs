mod support;

use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::replica::*;
use tokio::{
    sync::Notify,
    time::{sleep, timeout},
};
use uuid::Uuid;
use zero_host::{
    catalog::{
        ByteClass, ByteKind, CanonicalName, Catalog, ConfirmedPurge, Error, FileFacts, Limits,
        Link, ModerationError, PurgeStatus, Staged,
    },
    limits::{LimitConfig, Limiter},
    retention::Retention,
    staff::{
        AuditReason, Principal, Role, Secret, Staff,
        impact::{self, ActionError, ActionKind, Request, Selection},
    },
    storage::Store,
};

fn purge_of(subject: &str) -> Value {
    json!({ "type": "purge", "subjects": [subject] })
}

/// Moves initiation far enough into the past for every derivative to have aged out.
async fn pass_derivative_lifetime(pool: &PgPool) {
    sqlx::query("UPDATE fhost.purges SET initiated_at = initiated_at - interval '1 hour'")
        .execute(pool)
        .await
        .unwrap();
}

async fn status(addr: SocketAddr, admin: &Session, subject: &str) -> Value {
    let (status, body) = get(addr, admin, &format!("/api/v1/purges/{subject}")).await;
    assert_eq!(status, 200, "{body}");
    body
}

/// Stored objects other than the server's storage marker.
fn objects(site: &Site) -> usize {
    std::fs::read_dir(site.dir.path().join("data/private"))
        .unwrap()
        .filter(|entry| {
            let path = entry.as_ref().unwrap().path();
            std::fs::read(path).ok().as_deref() != Some(b"0x0 storage marker\n")
        })
        .count()
}

async fn create_admin(addr: SocketAddr, admin: &Session, name: &str) -> String {
    let (status, account) = send(
        addr,
        admin,
        "POST",
        "/api/v1/accounts",
        &json!({ "name": name, "role": Role::Admin.as_str(), "password": PASSWORD }),
    )
    .await;
    assert_eq!(status, 201, "{account}");
    account["id"].as_str().unwrap().to_owned()
}

/// Lifting the ban that an admin-only purge left behind is itself admin only.
#[sqlx::test]
async fn purged_digest_restore_is_admin_only(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;
    let link = site.publish(b"purge-then-lift", "a.txt").await;
    let other = site.publish(b"only-banned", "b.txt").await;
    let subject = site.content_subject(&link).await;
    for (kind, target) in [
        ("quarantine", subject.clone()),
        ("purge", subject.clone()),
        ("ban", site.content_subject(&other).await),
    ] {
        let action = json!({ "type": kind, "subjects": [target] });
        let impact = previewed(addr, &admin, &action).await;
        let (code, body) = apply(addr, &admin, &action, "abuse", &impact, false).await;
        assert_eq!(code, 200, "{body}");
    }
    let restrictions: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT r.id, p.subject_id = $1::uuid FROM fhost.restrictions r
         JOIN fhost.payloads p USING (digest)
         WHERE r.lifted_at IS NULL AND r.scope = 'digest'",
    )
    .bind(&subject)
    .fetch_all(&pool)
    .await
    .unwrap();
    let restore = |id: Uuid| json!({ "type": "restore", "restriction_ids": [id.to_string()] });

    // Pending and completed purges alike.
    for completed in [false, true] {
        if completed {
            pass_derivative_lifetime(&pool).await;
            assert_eq!(status(addr, &admin, &subject).await["status"], "complete");
        }
        for (id, _) in restrictions.iter().filter(|(_, purged)| *purged) {
            let (code, body) = preview(addr, &moderator, &restore(*id), "abuse").await;
            assert_eq!(code, 403, "{completed}: {body}");
        }
    }

    // The catalog's direct path decides on the same locked role.
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    let principal = Staff::new(pool.clone())
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "mod1",
            Secret::new(PASSWORD.into()),
        )
        .await
        .unwrap()
        .principal;
    for (id, purged) in &restrictions {
        if *purged {
            let action = zero_host::catalog::Action::Restore {
                restriction_id: *id,
                reason: AuditReason::FalsePositive,
            };
            assert_eq!(
                site.catalog.apply_action(&principal, action).await.err(),
                Some(ModerationError::Forbidden)
            );
        } else {
            // Restores of anything never purged are unchanged.
            let impact = previewed(addr, &moderator, &restore(*id)).await;
            let (code, body) =
                apply(addr, &moderator, &restore(*id), "abuse", &impact, false).await;
            assert_eq!(code, 200, "{body}");
        }
    }
    let lifted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.restrictions WHERE lifted_at IS NULL AND id = ANY($1)",
    )
    .bind(
        restrictions
            .iter()
            .filter(|(_, p)| *p)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lifted, 2);
    for (id, _) in restrictions.iter().filter(|(_, purged)| *purged) {
        let impact = previewed(addr, &admin, &restore(*id)).await;
        let (code, body) = apply(addr, &admin, &restore(*id), "abuse", &impact, false).await;
        assert_eq!(code, 200, "{body}");
    }
}

#[sqlx::test]
async fn purge_roles(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;
    let other_id = create_admin(addr, &admin, "admin2").await;
    let other = login(addr, "admin2").await;

    // A permanent lifetime does not veto an explicit purge.
    let link = site.publish(b"purge-roles", "a.txt").await;
    sqlx::query("UPDATE fhost.links SET expires_at = NULL")
        .execute(&pool)
        .await
        .unwrap();
    let subject = site.content_subject(&link).await;
    let action = purge_of(&subject);
    let status_path = format!("/api/v1/purges/{subject}");
    let retry_path = format!("{status_path}/retry");

    let (code, body) = preview(addr, &moderator, &action, "abuse").await;
    assert_eq!(code, 403, "{body}");
    let impact = previewed(addr, &admin, &action).await;
    assert_eq!(impact["reversible"], false);
    assert_eq!(impact["permanent"], true);
    let (code, _) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(code, 403);
    assert_eq!(get(addr, &moderator, &status_path).await.0, 403);
    let retried = send(addr, &moderator, "POST", &retry_path, &json!({})).await;
    assert_eq!(retried.0, 403);
    assert_eq!(get(addr, &admin, &status_path).await.0, 404);

    // Demoted between preview and apply, even without a session revocation.
    let pending = previewed(addr, &other, &action).await;
    sqlx::query("UPDATE fhost.staff_accounts SET role = 'moderator' WHERE id = $1::uuid")
        .bind(&other_id)
        .execute(&pool)
        .await
        .unwrap();
    let (code, body) = apply(addr, &other, &action, "abuse", &pending, false).await;
    assert_eq!(code, 403, "{body}");

    // Stale impact.
    let stale = previewed(addr, &admin, &action).await;
    site.publish(b"purge-roles", "b.txt").await;
    let (code, body) = apply(addr, &admin, &action, "abuse", &stale, false).await;
    assert_eq!(code, 409, "{body}");

    // Unresolved holds and protected operations veto, both at preview and at apply.
    for column in ["hold_until", "operation_until"] {
        let fresh = previewed(addr, &admin, &action).await;
        sqlx::query(&format!(
            "UPDATE fhost.generations SET {column} = clock_timestamp() + interval '1 hour'"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let (code, body) = apply(addr, &admin, &action, "abuse", &fresh, false).await;
        assert_eq!(code, 409, "{column}: {body}");
        let (code, body) = preview(addr, &admin, &action, "abuse").await;
        assert_eq!(code, 409, "{column}: {body}");
        sqlx::query(&format!("UPDATE fhost.generations SET {column} = NULL"))
            .execute(&pool)
            .await
            .unwrap();
    }
    assert_eq!(site.blocked_payloads().await, 0);
    // The bytes and the duplicate upload's redundant copy are both untouched.
    assert_eq!(objects(&site), 2);

    let network = json!({ "type": "purge", "network_id": subject });
    assert_eq!(preview(addr, &admin, &network, "abuse").await.0, 422);

    let impact = previewed(addr, &admin, &action).await;
    let (code, body) = apply(addr, &admin, &action, "abuse", &impact, false).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["purge_status"], "pending");
    assert_eq!(objects(&site), 0);
    let (code, _) = apply(addr, &admin, &action, "abuse", &impact, false).await;
    assert_eq!(code, 409);
    assert_eq!(status(addr, &admin, &subject).await["status"], "pending");
    let (code, body) = preview(addr, &admin, &action, "abuse").await;
    assert_eq!(code, 409, "{body}");
    let (code, body) = send(addr, &admin, "POST", &retry_path, &json!({})).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["status"], "pending");
}

async fn publish_csv(site: &Site, name: &str) -> Result<Link, Error> {
    let staged = site
        .catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"h1,h2\nsecret,value\n"))]).boxed())
        .await?;
    let facts = FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    };
    site.catalog.save_staged_facts(&staged, &facts).await?;
    site.catalog
        .publish_inspected(
            staged,
            CanonicalName::new(name, ".csv"),
            facts,
            Retention::Fixed { days: 7 },
        )
        .await
}

fn has_csv_index(root: &Path) -> bool {
    std::fs::read_dir(root).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry.file_name().to_string_lossy().starts_with("0x0-csv-")
                || (entry.path().is_dir() && has_csv_index(&entry.path()))
        })
    })
}

#[sqlx::test]
async fn purge_derivatives(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratches = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let first = site.replica_with_scratch(scratches[0].path()).await;
    let second = site.replica_with_scratch(scratches[1].path()).await;
    let admin = login(first.admin, "admin").await;
    let link = publish_csv(&site, "data.csv").await.unwrap();
    let path = format!("{}.csv", link.id);
    let csv = format!("/csv/{path}?rb=0&cb=0");

    for (replica, scratch) in [&first, &second].into_iter().zip(&scratches) {
        let (code, body) = raw(replica.public, "GET", &csv, &[], "").await;
        assert_eq!(code, 200, "{body}");
        assert!(has_csv_index(scratch.path()), "replica was not primed");
    }

    let subject = site.content_subject(&link).await;
    let action = purge_of(&subject);
    let impact = previewed(first.admin, &admin, &action).await;
    let (code, body) = apply(first.admin, &admin, &action, "abuse", &impact, false).await;
    assert_eq!(code, 200, "{body}");

    for replica in [&first, &second] {
        for method in ["GET", "HEAD"] {
            for url in [
                csv.clone(),
                format!("/{path}"),
                format!("/raw/{path}"),
                format!("/download/{path}"),
            ] {
                let (code, _) = raw(replica.public, method, &url, &[], "").await;
                assert_eq!(code, 451, "{method} {url}");
            }
        }
    }
    assert_eq!(objects(&site), 0);

    // Both replicas drop their derivatives on their own, without being asked for them.
    timeout(Duration::from_secs(15), async {
        while scratches.iter().any(|s| has_csv_index(s.path())) {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("derivatives were not retired");

    // Confirmed absence alone does not complete a purge before derivatives age out.
    assert_eq!(
        status(first.admin, &admin, &subject).await["status"],
        "pending"
    );
    pass_derivative_lifetime(&pool).await;
    let done = status(second.admin, &login(second.admin, "admin").await, &subject).await;
    assert_eq!(done["status"], "complete");
    assert!(done["completed_at"].is_string());

    // The block, the audit trail and the retired identity all survive completion.
    assert_eq!(site.blocked_payloads().await, 1);
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.staff_audit WHERE action = 'content_purge'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audited, 1);
    assert_eq!(
        publish_csv(&site, "data.csv").await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        raw(first.public, "GET", &format!("/{path}"), &[], "")
            .await
            .0,
        451
    );

    // Even once an admin lifts the block, the purged URL stays 451 and its ID is not reused.
    let restriction: String = sqlx::query_scalar(
        "SELECT id::text FROM fhost.restrictions WHERE lifted_at IS NULL AND scope = 'digest'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let restore = json!({ "type": "restore", "restriction_ids": [restriction] });
    let impact = previewed(first.admin, &admin, &restore).await;
    let (code, body) = apply(first.admin, &admin, &restore, "abuse", &impact, false).await;
    assert_eq!(code, 200, "{body}");
    let replacement = publish_csv(&site, "data.csv").await.unwrap();
    assert_ne!(replacement.id, link.id);
    assert_eq!(
        raw(first.public, "GET", &format!("/{path}"), &[], "")
            .await
            .0,
        451
    );
    let fresh = format!("/csv/{}.csv?rb=0&cb=0", replacement.id);
    assert_eq!(raw(first.public, "GET", &fresh, &[], "").await.0, 200);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The backend refuses the delete.
    Deny,
    /// The object is deleted but the response is an error.
    LostResponse,
    /// The delete is applied only once `resume` fires.
    Stall,
}

/// An S3 endpoint over the site's local objects whose deletes can be made to fail.
struct Backend {
    fault: Arc<Mutex<Fault>>,
    deletes: Arc<Mutex<Vec<Uuid>>>,
    arrived: Arc<Notify>,
    resume: Arc<Notify>,
    catalog: Catalog,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Backend {
    async fn new(site: &Site) -> Self {
        use axum::{Router, extract::Path, http::StatusCode, routing::delete};

        let root = site.dir.path().join("data");
        let local = Store::local(&root).unwrap();
        let fault = Arc::new(Mutex::new(Fault::None));
        let deletes = Arc::new(Mutex::new(Vec::new()));
        let (arrived, resume) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let router = Router::new().route(
            "/test-bucket/private/{id}",
            delete({
                let (fault, deletes) = (fault.clone(), deletes.clone());
                let (arrived, resume) = (arrived.clone(), resume.clone());
                move |Path(raw): Path<String>| async move {
                    let id = Uuid::parse_str(&raw).unwrap();
                    deletes.lock().unwrap().push(id);
                    let current = *fault.lock().unwrap();
                    match current {
                        Fault::Deny => return StatusCode::FORBIDDEN,
                        Fault::LostResponse => {
                            local.delete(id).await.unwrap();
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        Fault::Stall => {
                            arrived.notify_one();
                            resume.notified().await;
                        }
                        Fault::None => {}
                    }
                    local.delete(id).await.unwrap();
                    StatusCode::NO_CONTENT
                }
            })
            .head(move |Path(id): Path<String>| async move {
                let found = root.join(format!("private/{id}")).exists();
                let status = if found {
                    StatusCode::OK
                } else {
                    StatusCode::NOT_FOUND
                };
                (
                    status,
                    [
                        ("content-length", "1"),
                        ("etag", "\"fixture\""),
                        ("last-modified", "Wed, 23 Dec 2026 00:00:00 GMT"),
                    ],
                )
            }),
        );
        let (store, server) = support::s3_endpoint(router).await;
        Self {
            fault,
            deletes,
            arrived,
            resume,
            catalog: Catalog::new(site.pool.clone(), store, Limits::default()).unwrap(),
            server,
        }
    }

    fn set(&self, fault: Fault) {
        *self.fault.lock().unwrap() = fault;
    }

    fn deleted(&self) -> Vec<Uuid> {
        self.deletes.lock().unwrap().clone()
    }
}

async fn principal(pool: &PgPool) -> Principal {
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    Staff::new(pool.clone())
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "admin",
            Secret::new(PASSWORD.into()),
        )
        .await
        .unwrap()
        .principal
}

/// Previews and durably applies a purge of one subject, without touching storage.
async fn confirm(
    catalog: &Catalog,
    admin: &Principal,
    subject: Uuid,
) -> Result<ConfirmedPurge, ActionError> {
    let request = Request::new(ActionKind::Purge, Selection::Ids(vec![subject]), None)?;
    let reason = AuditReason::Abuse;
    let impact = impact::preview(catalog, admin, &request, reason, 7).await?;
    let applied = impact::apply(
        catalog,
        admin,
        &request,
        reason,
        impact.confirmation,
        false,
        7,
    )
    .await?;
    Ok(applied.purge.expect("purge apply yields a confirmed purge"))
}

async fn content(site: &Site, link: &Link) -> Uuid {
    site.content_subject(link).await.parse().unwrap()
}

async fn generation(pool: &PgPool, link: &Link) -> Uuid {
    sqlx::query_scalar(
        "SELECT p.generation FROM fhost.payloads p JOIN fhost.links l USING (digest)
         WHERE l.id = $1",
    )
    .bind(&link.id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn status_of(catalog: &Catalog, admin: &Principal, subject: Uuid) -> PurgeStatus {
    catalog.purge_status(admin, subject).await.unwrap().status
}

async fn retried(catalog: &Catalog, admin: &Principal, subject: Uuid) -> PurgeStatus {
    catalog.retry_purge(admin, subject).await.unwrap().status
}

#[sqlx::test]
async fn purge_recovery(pool: PgPool) {
    let site = Site::new(&pool).await;
    let admin = principal(&pool).await;
    let backend = Backend::new(&site).await;
    let catalog = &backend.catalog;

    // Injected denial: durably blocked and detached, but never reported as removed.
    let link = site.publish(b"recover", "a.txt").await;
    let subject = content(&site, &link).await;
    // A restore previewed before the purge must not apply after it.
    let banned = catalog
        .apply_action(
            &admin,
            zero_host::catalog::Action::Ban {
                subject_id: subject,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap();
    let early_restore = Request::new(
        ActionKind::Restore,
        Selection::Ids(vec![banned.restriction_id.unwrap()]),
        None,
    )
    .unwrap();
    let early = impact::preview(catalog, &admin, &early_restore, AuditReason::Abuse, 7)
        .await
        .unwrap();
    let target = generation(&pool, &link).await;
    let object = site.dir.path().join(format!("data/private/{target}"));
    let path = format!("{}.txt", link.id);
    let confirmed = confirm(catalog, &admin, subject).await.unwrap();
    backend.set(Fault::Deny);
    assert_eq!(
        catalog.purge(&admin, confirmed).await.unwrap(),
        PurgeStatus::Pending
    );
    assert!(object.exists());
    assert_eq!(catalog.resolve(&path).await.err(), Some(Error::Restricted));
    pass_derivative_lifetime(&pool).await;
    assert_eq!(
        status_of(catalog, &admin, subject).await,
        PurgeStatus::Pending
    );

    // Nothing may race the pending work: no restore, replacement or second purge.
    let raced = impact::apply(
        catalog,
        &admin,
        &early_restore,
        AuditReason::Abuse,
        early.confirmation,
        false,
        7,
    )
    .await;
    assert_eq!(raced.err(), Some(ActionError::Stale));
    let restriction: Uuid = sqlx::query_scalar(
        "SELECT id FROM fhost.restrictions WHERE lifted_at IS NULL AND scope = 'digest'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let restore = zero_host::catalog::Action::Restore {
        restriction_id: restriction,
        reason: AuditReason::FalsePositive,
    };
    assert_eq!(
        catalog.apply_action(&admin, restore).await.err(),
        Some(ModerationError::PurgePending)
    );
    assert_eq!(
        confirm(catalog, &admin, subject).await.err(),
        Some(ActionError::Moderation(ModerationError::PurgePending))
    );
    let staged = site
        .catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"recover"))]).boxed())
        .await
        .unwrap();
    let republished = site
        .catalog
        .publish(
            staged,
            CanonicalName::new("a.txt", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 7 },
        )
        .await;
    assert_eq!(republished.err(), Some(Error::Restricted));

    // Lost response: bytes are gone but absence is unconfirmed.
    backend.set(Fault::LostResponse);
    assert_eq!(
        retried(catalog, &admin, subject).await,
        PurgeStatus::Pending
    );
    assert!(!object.exists());

    // Restart: a new process retries at once, ignoring cleanup backoff.
    backend.set(Fault::None);
    let restarted = Backend::new(&site).await;
    sqlx::query("UPDATE fhost.purges SET initiated_at = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        retried(&restarted.catalog, &admin, subject).await,
        PurgeStatus::Pending,
        "completed before derivatives could age out"
    );
    pass_derivative_lifetime(&pool).await;
    assert_eq!(
        retried(&restarted.catalog, &admin, subject).await,
        PurgeStatus::Complete
    );
    assert_eq!(objects(&site), 0);
    // The restart found the key already gone, so only the first process asked for deletes.
    assert!(backend.deleted().contains(&target));
    assert!(restarted.deleted().is_empty());

    // Ordinary cleanup may finalize first; status reconciles with it.
    let link = site.publish(b"cleanup-first", "c.txt").await;
    let subject = content(&site, &link).await;
    confirm(&site.catalog, &admin, subject).await.unwrap();
    assert!(site.catalog.reconcile_one().await.unwrap());
    pass_derivative_lifetime(&pool).await;
    assert_eq!(
        status_of(&site.catalog, &admin, subject).await,
        PurgeStatus::Complete
    );

    // A late old delete cannot touch replacement bytes, and retry only names the old key.
    let link = site.publish(b"late-delete", "l.txt").await;
    let subject = content(&site, &link).await;
    let old = generation(&pool, &link).await;
    let bystander = site.publish(b"bystander", "b.txt").await;
    let stalled = Backend::new(&site).await;
    let confirmed = confirm(&stalled.catalog, &admin, subject).await.unwrap();
    stalled.set(Fault::Stall);
    let worker = tokio::spawn({
        let (catalog, admin) = (stalled.catalog.clone(), admin.clone());
        async move { catalog.purge(&admin, confirmed).await }
    });
    timeout(WAIT, stalled.arrived.notified()).await.unwrap();
    assert_eq!(
        retried(&site.catalog, &admin, subject).await,
        PurgeStatus::Pending
    );
    pass_derivative_lifetime(&pool).await;
    assert_eq!(
        status_of(&site.catalog, &admin, subject).await,
        PurgeStatus::Complete
    );
    let restriction: Uuid = sqlx::query_scalar(
        "SELECT r.id FROM fhost.restrictions r JOIN fhost.links l ON l.digest = r.digest
         WHERE l.id = $1 AND r.lifted_at IS NULL",
    )
    .bind(&link.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    site.catalog
        .apply_action(
            &admin,
            zero_host::catalog::Action::Restore {
                restriction_id: restriction,
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();
    let replacement = site.publish(b"late-delete", "l.txt").await;
    assert_ne!(replacement.id, link.id);
    let new = generation(&pool, &replacement).await;
    assert_ne!(new, old);
    stalled.resume.notify_one();
    timeout(WAIT, worker).await.unwrap().unwrap().unwrap();
    assert_eq!(stalled.deleted(), vec![old]);
    for readable in [&replacement, &bystander] {
        site.catalog
            .open(&format!("{}.txt", readable.id), None)
            .await
            .unwrap();
    }
    assert_eq!(
        site.catalog
            .resolve(&format!("{}.txt", link.id))
            .await
            .err(),
        Some(Error::Restricted)
    );
}

const BYTES: &[u8] = b"leftover";

async fn stage_copy(site: &Site) -> Staged {
    site.catalog
        .stage(stream::iter([Ok(Bytes::from_static(BYTES))]).boxed())
        .await
        .unwrap()
}

async fn publish_copy(site: &Site, staged: Staged) -> Result<Link, Error> {
    site.catalog
        .publish(
            staged,
            CanonicalName::new("l.txt", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 7 },
        )
        .await
}

async fn expire_verified_leases(pool: &PgPool) {
    sqlx::query(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE state = 'verified'",
    )
    .execute(pool)
    .await
    .unwrap();
}

fn writable(dir: &Path, writable: bool) {
    let mode = if writable { 0o700 } else { 0o500 };
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Refused uploads of a purged digest must not leave its bytes behind.
#[sqlx::test]
async fn purge_leftovers(pool: PgPool) {
    let site = Site::new(&pool).await;
    let admin = principal(&pool).await;
    let catalog = &site.catalog;
    let link = site.publish(BYTES, "l.txt").await;
    let subject = content(&site, &link).await;

    // Verified before the purge commits and published after it: the stale refusal.
    let before = stage_copy(&site).await;
    let confirmed = confirm(catalog, &admin, subject).await.unwrap();
    assert_eq!(publish_copy(&site, before).await.err(), Some(Error::Stale));
    assert_eq!(objects(&site), 1, "stale upload left its copy");

    // Uploaded while pending: refused and removed, so it cannot hold the purge open.
    let during = stage_copy(&site).await;
    assert_eq!(
        publish_copy(&site, during).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(objects(&site), 1, "refused upload left its copy");

    // An upload whose digest is still unknown when the purge completes.
    let (release, held) = tokio::sync::oneshot::channel::<()>();
    let input = stream::once(async move {
        held.await.unwrap();
        Ok(Bytes::from_static(BYTES))
    })
    .boxed();
    let spanning = tokio::spawn({
        let catalog = catalog.clone();
        async move { catalog.stage(input).await }
    });
    timeout(WAIT, async {
        while sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM fhost.generations WHERE state = 'pending'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
            == 0
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    catalog.purge(&admin, confirmed).await.unwrap();
    pass_derivative_lifetime(&pool).await;
    assert_eq!(
        status_of(catalog, &admin, subject).await,
        PurgeStatus::Complete
    );
    release.send(()).unwrap();
    let spanned = timeout(WAIT, spanning).await.unwrap().unwrap().unwrap();
    assert_eq!(
        publish_copy(&site, spanned).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        objects(&site),
        0,
        "upload spanning completion left its copy"
    );

    // Uploaded after completion, both refusals.
    let after = stage_copy(&site).await;
    assert_eq!(
        publish_copy(&site, after).await.err(),
        Some(Error::Restricted)
    );
    let lapsed = stage_copy(&site).await;
    expire_verified_leases(&pool).await;
    assert_eq!(publish_copy(&site, lapsed).await.err(), Some(Error::Stale));
    assert_eq!(objects(&site), 0);

    // Storage denies the cleanup: still refused, still claimable, removed by retry.
    let denied = stage_copy(&site).await;
    let private = site.dir.path().join("data/private");
    writable(&private, false);
    let refused = publish_copy(&site, denied).await;
    writable(&private, true);
    assert_eq!(refused.err(), Some(Error::Restricted));
    assert_eq!(objects(&site), 1);
    let claimable: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.generations WHERE state = 'deleting' AND delete_token IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(claimable, 1);
    assert_eq!(
        retried(catalog, &admin, subject).await,
        PurgeStatus::Complete
    );
    assert_eq!(objects(&site), 0);

    // An upload that died before publishing: only a retry can find it.
    stage_copy(&site).await;
    assert_eq!(objects(&site), 1);
    retried(catalog, &admin, subject).await;
    assert_eq!(objects(&site), 0, "retry did not sweep after completion");

    // Once the block is lifted, a retry leaves new uploads and publications alone.
    let restriction: Uuid = sqlx::query_scalar(
        "SELECT id FROM fhost.restrictions WHERE lifted_at IS NULL AND scope = 'digest'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    catalog
        .apply_action(
            &admin,
            zero_host::catalog::Action::Restore {
                restriction_id: restriction,
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();
    let replacement = publish_copy(&site, stage_copy(&site).await).await.unwrap();
    let in_flight = stage_copy(&site).await;
    retried(catalog, &admin, subject).await;
    assert_eq!(objects(&site), 2);
    catalog
        .open(&format!("{}.txt", replacement.id), None)
        .await
        .unwrap();
    publish_copy(&site, in_flight).await.unwrap();
}
