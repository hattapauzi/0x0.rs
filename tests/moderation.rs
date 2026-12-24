mod support;

use std::{borrow::Cow, sync::Arc};

use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Method, StatusCode},
    response::Response,
    routing::any,
};
use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use sqlx::{
    Connection, PgPool,
    migrate::Migrator,
    types::chrono::{DateTime, Utc},
};
use support::{WAIT, catalog, s3_endpoint, session, wait_for_blocker};
use tokio::{sync::Notify, time::timeout};
use uuid::Uuid;
use zero_host::{
    catalog::{
        Action, ByteKind, CanonicalName, Catalog, Error, HoldDeadline, Limits, Link,
        ModerationError, Staged,
    },
    limits::{LimitConfig, Limiter},
    retention::Retention,
    staff::{AuditAction, AuditReason, Principal, Role, Secret, Staff},
};

static MIGRATOR: Migrator = sqlx::migrate!();
const FIXED: Retention = Retention::Fixed { days: 7 };

async fn stage_bytes(catalog: &Catalog, bytes: &'static [u8]) -> Staged {
    catalog
        .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
        .await
        .unwrap()
}

async fn publish_text(catalog: &Catalog, bytes: &'static [u8], name: &str) -> Link {
    let staged = stage_bytes(catalog, bytes).await;
    catalog
        .publish(
            staged,
            CanonicalName::new(name, ".txt"),
            ByteKind::Text,
            FIXED,
        )
        .await
        .unwrap()
}

async fn try_publish_text(
    catalog: &Catalog,
    bytes: &'static [u8],
    name: &str,
) -> Result<Link, Error> {
    let staged = stage_bytes(catalog, bytes).await;
    catalog
        .publish(
            staged,
            CanonicalName::new(name, ".txt"),
            ByteKind::Text,
            FIXED,
        )
        .await
}

fn link_path(link: &Link) -> String {
    format!("{}{}", link.id, link.extension)
}

async fn link_subject(pool: &PgPool, link: &Link) -> Uuid {
    sqlx::query_scalar("SELECT subject_id FROM fhost.links WHERE id = $1")
        .bind(&link.id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn payload_subject(pool: &PgPool, link: &Link) -> Uuid {
    sqlx::query_scalar(
        "SELECT p.subject_id FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = $1",
    )
    .bind(&link.id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn bootstrap_moderator(pool: &PgPool) -> (Staff, Principal) {
    let staff = Staff::new(pool.clone());
    let admin_id = staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    let admin_login = staff
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "admin",
            Secret::new("admin-secret-123".into()),
        )
        .await
        .unwrap();
    staff
        .create_account(
            &admin_login.principal,
            "mod1",
            Role::Moderator,
            Secret::new("mod-secret-123".into()),
        )
        .await
        .unwrap();
    let mod_login = staff
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "mod1",
            Secret::new("mod-secret-123".into()),
        )
        .await
        .unwrap();
    let _ = admin_id;
    (staff, mod_login.principal)
}

async fn assert_readable(catalog: &Catalog, link: &Link, expected: &[u8]) {
    let opened = catalog.open(&link_path(link), None).await.unwrap();
    let bytes: Vec<Bytes> = opened.stream.try_collect().await.unwrap();
    assert_eq!(bytes.concat(), expected);
}

#[sqlx::test]
async fn overlap(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let (_staff, moderator) = bootstrap_moderator(&pool).await;

    // Order 1: lift quarantine -> ban -> link_remove.
    let link_a = publish_text(&catalog, b"overlap-one", "one-a.txt").await;
    let link_b = publish_text(&catalog, b"overlap-one", "one-b.txt").await;
    let sub_a = link_subject(&pool, &link_a).await;
    let payload_sub = payload_subject(&pool, &link_a).await;

    let out_remove = catalog
        .apply_action(
            &moderator,
            Action::RemoveLink {
                subject_id: sub_a,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap();
    let r_remove = out_remove.restriction_id.unwrap();
    assert_eq!(out_remove.link_restricted, Some(true));
    assert!(!out_remove.digest_blocked);

    // Only link_a is restricted so far; link_b remains readable.
    assert_eq!(
        catalog.open(&link_path(&link_a), None).await.err(),
        Some(Error::Restricted)
    );
    assert_readable(&catalog, &link_b, b"overlap-one").await;

    let out_quar = catalog
        .apply_action(
            &moderator,
            Action::Quarantine {
                subject_id: payload_sub,
                reason: AuditReason::Investigation,
                hold: None,
            },
        )
        .await
        .unwrap();
    let r_quar = out_quar.restriction_id.unwrap();
    assert!(out_quar.digest_blocked);

    let out_ban = catalog
        .apply_action(
            &moderator,
            Action::Ban {
                subject_id: sub_a, // resolve digest via link subject_id too
                reason: AuditReason::PolicyViolation,
            },
        )
        .await
        .unwrap();
    let r_ban = out_ban.restriction_id.unwrap();
    assert!(out_ban.digest_blocked);
    assert_ne!(r_remove, r_quar);
    assert_ne!(r_quar, r_ban);

    // Both aliases blocked; uploads blocked.
    assert_eq!(
        catalog.open(&link_path(&link_a), None).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        catalog.open(&link_path(&link_b), None).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        try_publish_text(&catalog, b"overlap-one", "one-c.txt")
            .await
            .err(),
        Some(Error::Restricted)
    );

    // Lift quarantine -> ban + link_remove remain.
    let lift_quar = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r_quar,
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();
    assert!(lift_quar.digest_blocked);
    assert_eq!(
        catalog.open(&link_path(&link_b), None).await.err(),
        Some(Error::Restricted)
    );

    // Lift ban -> digest unblocked; link_b readable, renamed alias works, link_a STILL restricted!
    let lift_ban = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r_ban,
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();
    assert!(!lift_ban.digest_blocked);
    assert_readable(&catalog, &link_b, b"overlap-one").await;
    assert_eq!(
        catalog.open(&link_path(&link_a), None).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        try_publish_text(&catalog, b"overlap-one", "one-a.txt")
            .await
            .err(),
        Some(Error::Restricted)
    );
    let renamed = try_publish_text(&catalog, b"overlap-one", "one-renamed.txt")
        .await
        .unwrap();
    assert_readable(&catalog, &renamed, b"overlap-one").await;

    // Lift link_remove -> link_a readable again and reusable.
    let lift_remove = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r_remove,
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();
    assert_eq!(lift_remove.link_restricted, Some(false));
    assert!(!lift_remove.digest_blocked);
    assert_readable(&catalog, &link_a, b"overlap-one").await;
    let reused = try_publish_text(&catalog, b"overlap-one", "one-a.txt")
        .await
        .unwrap();
    assert_eq!(reused.id, link_a.id);

    // Order 2: lift link_remove first -> ban -> quarantine.
    let link_c = publish_text(&catalog, b"overlap-two", "two-c.txt").await;
    let link_d = publish_text(&catalog, b"overlap-two", "two-d.txt").await;
    let sub_c = link_subject(&pool, &link_c).await;
    let payload_two = payload_subject(&pool, &link_c).await;

    let r2_remove = catalog
        .apply_action(
            &moderator,
            Action::RemoveLink {
                subject_id: sub_c,
                reason: AuditReason::Spam,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();
    let r2_quar = catalog
        .apply_action(
            &moderator,
            Action::Quarantine {
                subject_id: payload_two,
                reason: AuditReason::Investigation,
                hold: None,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();
    let r2_ban = catalog
        .apply_action(
            &moderator,
            Action::Ban {
                subject_id: payload_two,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();

    // Lift link_remove while digest is still quarantined & banned.
    let lift2_remove = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r2_remove,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    assert_eq!(lift2_remove.link_restricted, Some(false));
    assert!(lift2_remove.digest_blocked);
    assert_eq!(
        catalog.open(&link_path(&link_c), None).await.err(),
        Some(Error::Restricted)
    );

    // Lift ban while quarantine remains.
    let lift2_ban = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r2_ban,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    assert!(lift2_ban.digest_blocked);
    assert_eq!(
        catalog.open(&link_path(&link_c), None).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        catalog.open(&link_path(&link_d), None).await.err(),
        Some(Error::Restricted)
    );

    // Lift quarantine -> both links become readable.
    let lift2_quar = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r2_quar,
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();
    assert!(!lift2_quar.digest_blocked);
    assert_readable(&catalog, &link_c, b"overlap-two").await;
    assert_readable(&catalog, &link_d, b"overlap-two").await;
}

#[sqlx::test]
async fn renamed_alias(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let (_staff, moderator) = bootstrap_moderator(&pool).await;

    let link_a = publish_text(&catalog, b"alias-payload", "a.txt").await;
    let link_b = publish_text(&catalog, b"alias-payload", "b.txt").await;
    let sub_a = link_subject(&pool, &link_a).await;

    let r_a = catalog
        .apply_action(
            &moderator,
            Action::RemoveLink {
                subject_id: sub_a,
                reason: AuditReason::Copyright,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();

    // Exact link and identical canonical-name/digest/extension denied.
    assert_eq!(
        catalog.open(&link_path(&link_a), None).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        try_publish_text(&catalog, b"alias-payload", "a.txt")
            .await
            .err(),
        Some(Error::Restricted)
    );
    // Existing other alias and new renamed alias remain allowed.
    assert_readable(&catalog, &link_b, b"alias-payload").await;
    let link_c = try_publish_text(&catalog, b"alias-payload", "c.txt")
        .await
        .unwrap();
    assert_ne!(link_c.id, link_a.id);
    assert_readable(&catalog, &link_c, b"alias-payload").await;

    // Expire link_a while still restricted: exact path AND same-name reupload stay 451!
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(&link_a.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        catalog.open(&link_path(&link_a), None).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        try_publish_text(&catalog, b"alias-payload", "a.txt")
            .await
            .err(),
        Some(Error::Restricted)
    );
    // Renamed alias after expiry of link_a still succeeds.
    let link_d = try_publish_text(&catalog, b"alias-payload", "d.txt")
        .await
        .unwrap();
    assert_readable(&catalog, &link_d, b"alias-payload").await;

    // Restore link_a after expiry: link_a is NOT reactivated (404), and a.txt reupload mints a fresh ID.
    catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r_a,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        catalog.open(&link_path(&link_a), None).await.err(),
        Some(Error::NotFound)
    );
    let state_a: String = sqlx::query_scalar("SELECT state FROM fhost.links WHERE id = $1")
        .bind(&link_a.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state_a, "expired");

    let link_a_fresh = try_publish_text(&catalog, b"alias-payload", "a.txt")
        .await
        .unwrap();
    assert_ne!(link_a_fresh.id, link_a.id);
    assert_readable(&catalog, &link_a_fresh, b"alias-payload").await;
}

#[sqlx::test]
async fn hold_race(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let (_staff, moderator) = bootstrap_moderator(&pool).await;

    // 1. SetHold extends hold_until only, not expires_at or access, and uses GREATEST.
    let link = publish_text(&catalog, b"held-payload", "held.txt").await;
    let payload_sub = payload_subject(&pool, &link).await;
    let orig_expires: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap();

    let out_long = catalog
        .apply_action(
            &moderator,
            Action::SetHold {
                subject_id: payload_sub,
                deadline: HoldDeadline::DurationSeconds(5 * 3600),
                reason: AuditReason::Investigation,
            },
        )
        .await
        .unwrap();
    let long_hold = out_long.hold_until.unwrap();
    assert!(!out_long.digest_blocked);
    assert_readable(&catalog, &link, b"held-payload").await;

    let expires_after: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(expires_after, orig_expires);

    // Shorter hold must never shorten the longer hold.
    let out_short = catalog
        .apply_action(
            &moderator,
            Action::SetHold {
                subject_id: payload_sub,
                deadline: HoldDeadline::DurationSeconds(60),
                reason: AuditReason::Investigation,
            },
        )
        .await
        .unwrap();
    assert_eq!(out_short.hold_until.unwrap(), long_hold);

    // Quarantine with optional hold sets both atomically, and hold expiry does not unblock.
    let out_quar = catalog
        .apply_action(
            &moderator,
            Action::Quarantine {
                subject_id: payload_sub,
                reason: AuditReason::Investigation,
                hold: Some(HoldDeadline::DurationSeconds(6 * 3600)),
            },
        )
        .await
        .unwrap();
    assert!(out_quar.digest_blocked);
    assert!(out_quar.hold_until.unwrap() >= long_hold);
    assert_eq!(
        catalog.open(&link_path(&link), None).await.err(),
        Some(Error::Restricted)
    );

    // Expire hold_until in DB; quarantine block MUST remain active!
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        catalog.open(&link_path(&link), None).await.err(),
        Some(Error::Restricted)
    );

    // Lift quarantine so we can race cleanup vs explicit hold.
    catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: out_quar.restriction_id.unwrap(),
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();

    // 2. Race SetHold winning before cleanup on an expired link.
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(&link.id)
    .execute(&pool)
    .await
    .unwrap();

    let mut conn = session(&pool).await;
    let mut blocker = conn.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
        .execute(&mut *blocker)
        .await
        .unwrap();

    let cat_hold = catalog.clone();
    let mod_hold = moderator.clone();
    let hold_task = tokio::spawn(async move {
        cat_hold
            .apply_action(
                &mod_hold,
                Action::SetHold {
                    subject_id: payload_sub,
                    deadline: HoldDeadline::DurationSeconds(3600),
                    reason: AuditReason::Investigation,
                },
            )
            .await
    });
    wait_for_blocker(&pool, pid).await;
    blocker.commit().await.unwrap();
    timeout(WAIT, hold_task).await.unwrap().unwrap().unwrap();
    // Cleanup must not delete the held generation even though link is expired.
    assert!(!catalog.reconcile_one().await.unwrap());
    let gen_after_hold: Option<Uuid> =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE subject_id = $1")
            .bind(payload_sub)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(gen_after_hold.is_some());

    // 3. Race cleanup winning before SetHold after hold expires.
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut conn2 = session(&pool).await;
    let mut blocker2 = conn2.begin().await.unwrap();
    let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker2)
        .await
        .unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
        .execute(&mut *blocker2)
        .await
        .unwrap();

    let cat_clean = catalog.clone();
    let clean_task = tokio::spawn(async move { cat_clean.reconcile_one().await });
    wait_for_blocker(&pool, pid2).await;
    blocker2.commit().await.unwrap();
    assert!(timeout(WAIT, clean_task).await.unwrap().unwrap().unwrap());

    // Now there is no present generation: SetHold and Quarantine(Some(hold)) fail atomically!
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::SetHold {
                    subject_id: payload_sub,
                    deadline: HoldDeadline::DurationSeconds(3600),
                    reason: AuditReason::Investigation,
                },
            )
            .await
            .err(),
        Some(ModerationError::NoPresentGeneration)
    );
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::Quarantine {
                    subject_id: payload_sub,
                    reason: AuditReason::Investigation,
                    hold: Some(HoldDeadline::DurationSeconds(3600)),
                },
            )
            .await
            .err(),
        Some(ModerationError::NoPresentGeneration)
    );
    // Quarantine WITHOUT hold still works when no bytes are present, and blocks future uploads.
    let no_bytes_quar = catalog
        .apply_action(
            &moderator,
            Action::Quarantine {
                subject_id: payload_sub,
                reason: AuditReason::PolicyViolation,
                hold: None,
            },
        )
        .await
        .unwrap();
    assert!(no_bytes_quar.digest_blocked);
    assert_eq!(
        try_publish_text(&catalog, b"held-payload", "reup.txt")
            .await
            .err(),
        Some(Error::Restricted)
    );
}

#[sqlx::test]
async fn restore_preconditions(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let (_staff, moderator) = bootstrap_moderator(&pool).await;

    // 1. Expired link with absent bytes (generation = NULL): restore succeeds without present generation,
    // marks link expired, never reactivates it.
    let exp_link = publish_text(&catalog, b"expired-absent", "exp.txt").await;
    let exp_sub = link_subject(&pool, &exp_link).await;
    let r_exp = catalog
        .apply_action(
            &moderator,
            Action::RemoveLink {
                subject_id: exp_sub,
                reason: AuditReason::Spam,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(&exp_link.id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(catalog.reconcile_one().await.unwrap());
    let gen_null: Option<Uuid> =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE subject_id = $1")
            .bind(payload_subject(&pool, &exp_link).await)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(gen_null.is_none());

    let out_exp = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r_exp,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    assert_eq!(out_exp.link_restricted, Some(false));
    assert_eq!(
        catalog.open(&link_path(&exp_link), None).await.err(),
        Some(Error::NotFound)
    );
    let exp_state: String = sqlx::query_scalar("SELECT state FROM fhost.links WHERE id = $1")
        .bind(&exp_link.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(exp_state, "expired");

    // 2. Unexpired link with missing or corrupt bytes on disk: restore refuses visibility transition!
    let missing_link = publish_text(&catalog, b"missing-bytes", "missing.txt").await;
    let missing_sub = link_subject(&pool, &missing_link).await;
    let missing_gen: Uuid = sqlx::query_scalar(
        "SELECT p.generation FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = $1",
    )
    .bind(&missing_link.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let r_missing = catalog
        .apply_action(
            &moderator,
            Action::RemoveLink {
                subject_id: missing_sub,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();
    let missing_file = root.path().join(format!("private/{missing_gen}"));
    let parked = root.path().join("parked-missing");
    std::fs::rename(&missing_file, &parked).unwrap();
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::Restore {
                    restriction_id: r_missing,
                    reason: AuditReason::FalsePositive,
                },
            )
            .await
            .err(),
        Some(ModerationError::Absent)
    );
    assert_eq!(
        catalog.open(&link_path(&missing_link), None).await.err(),
        Some(Error::Restricted)
    );

    // Corrupt bytes on disk -> Integrity, stays restricted!
    std::fs::write(&missing_file, b"corrupted-bytes").unwrap();
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::Restore {
                    restriction_id: r_missing,
                    reason: AuditReason::FalsePositive,
                },
            )
            .await
            .err(),
        Some(ModerationError::Integrity)
    );
    assert_eq!(
        catalog.open(&link_path(&missing_link), None).await.err(),
        Some(Error::Restricted)
    );

    // 3. Unexpired link whose generation was detached (NULL) in DB: no link becomes visible, restore succeeds.
    sqlx::query("UPDATE fhost.payloads SET generation = NULL WHERE generation = $1")
        .bind(missing_gen)
        .execute(&pool)
        .await
        .unwrap();
    catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r_missing,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        catalog.open(&link_path(&missing_link), None).await.err(),
        Some(Error::NotFound)
    );

    // 4. Changed generation & concurrent restriction during outside-SQL verification.
    let race_data = b"race-restore-bytes";
    let race_link = publish_text(&catalog, race_data, "race.txt").await;
    let race_payload_sub = payload_subject(&pool, &race_link).await;
    let gen1: Uuid =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE subject_id = $1")
            .bind(race_payload_sub)
            .fetch_one(&pool)
            .await
            .unwrap();
    let r_race_quar = catalog
        .apply_action(
            &moderator,
            Action::Quarantine {
                subject_id: race_payload_sub,
                reason: AuditReason::Investigation,
                hold: None,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();

    // Create a second generation gen2 in DB with corrupt bytes on disk so if restore uses stale gen1
    // verification it would wrongly expose corrupt gen2!
    let gen2 = Uuid::new_v4();
    let digest: Vec<u8> =
        sqlx::query_scalar("SELECT digest FROM fhost.payloads WHERE subject_id = $1")
            .bind(race_payload_sub)
            .fetch_one(&pool)
            .await
            .unwrap();
    std::fs::write(
        root.path().join(format!("private/{gen2}")),
        b"corrupt-gen2-data",
    )
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::uuid::text, 'ordinary', 'present', $2, clock_timestamp() + interval '1 hour', $3, $4)",
    )
    .bind(gen2)
    .bind(Uuid::new_v4())
    .bind(&digest)
    .bind(race_data.len() as i64)
    .execute(&pool)
    .await
    .unwrap();

    let get_arrived = Arc::new(Notify::new());
    let get_resume = Arc::new(Notify::new());
    let router = Router::new().route(
        "/test-bucket/private/{id}",
        any({
            let get_arrived = Arc::clone(&get_arrived);
            let get_resume = Arc::clone(&get_resume);
            let root_path = root.path().to_path_buf();
            move |method: Method, Path(id): Path<String>| {
                let get_arrived = Arc::clone(&get_arrived);
                let get_resume = Arc::clone(&get_resume);
                let root_path = root_path.clone();
                async move {
                    let parsed = Uuid::parse_str(&id).unwrap();
                    let body_bytes = if parsed == gen1 {
                        race_data.to_vec()
                    } else {
                        std::fs::read(root_path.join(format!("private/{id}"))).unwrap()
                    };
                    if method == Method::HEAD {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header("content-length", body_bytes.len().to_string())
                            .body(Body::empty())
                            .unwrap();
                    }
                    if parsed == gen1 {
                        get_arrived.notify_one();
                        get_resume.notified().await;
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-length", body_bytes.len().to_string())
                        .body(Body::from(body_bytes))
                        .unwrap()
                }
            }
        }),
    );
    let (s3_store, _server) = s3_endpoint(router).await;
    let s3_catalog = Catalog::new(pool.clone(), s3_store, Limits::default()).unwrap();
    let mod_clone = moderator.clone();
    let restore_task = tokio::spawn(async move {
        s3_catalog
            .apply_action(
                &mod_clone,
                Action::Restore {
                    restriction_id: r_race_quar,
                    reason: AuditReason::FalsePositive,
                },
            )
            .await
    });
    timeout(WAIT, get_arrived.notified()).await.unwrap();
    // Swap pointer to corrupt gen2 while gen1 verification is paused outside SQL.
    sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE subject_id = $2")
        .bind(gen2)
        .bind(race_payload_sub)
        .execute(&pool)
        .await
        .unwrap();
    get_resume.notify_one();

    // Restore must recheck pointer, detect gen2, verify gen2, fail with Integrity, and NOT lift quarantine!
    assert_eq!(
        timeout(WAIT, restore_task).await.unwrap().unwrap().err(),
        Some(ModerationError::Integrity)
    );
    assert_eq!(
        catalog.open(&link_path(&race_link), None).await.err(),
        Some(Error::Restricted)
    );

    // Now make gen2 valid and test concurrent restriction arriving during gen2 verification.
    std::fs::write(root.path().join(format!("private/{gen2}")), race_data).unwrap();
    let get2_arrived = Arc::new(Notify::new());
    let get2_resume = Arc::new(Notify::new());
    let router2 = Router::new().route(
        "/test-bucket/private/{id}",
        any({
            let get2_arrived = Arc::clone(&get2_arrived);
            let get2_resume = Arc::clone(&get2_resume);
            move |method: Method, Path(_id): Path<String>| {
                let get2_arrived = Arc::clone(&get2_arrived);
                let get2_resume = Arc::clone(&get2_resume);
                async move {
                    if method == Method::HEAD {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header("content-length", race_data.len().to_string())
                            .body(Body::empty())
                            .unwrap();
                    }
                    get2_arrived.notify_one();
                    get2_resume.notified().await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-length", race_data.len().to_string())
                        .body(Body::from(race_data.to_vec()))
                        .unwrap()
                }
            }
        }),
    );
    let (s3_store2, _server2) = s3_endpoint(router2).await;
    let s3_catalog2 = Catalog::new(pool.clone(), s3_store2, Limits::default()).unwrap();
    let mod_clone2 = moderator.clone();
    let restore_task2 = tokio::spawn(async move {
        s3_catalog2
            .apply_action(
                &mod_clone2,
                Action::Restore {
                    restriction_id: r_race_quar,
                    reason: AuditReason::FalsePositive,
                },
            )
            .await
    });
    timeout(WAIT, get2_arrived.notified()).await.unwrap();
    // Concurrently add a Ban while quarantine restore is verifying outside SQL.
    let r_concurrent_ban = catalog
        .apply_action(
            &moderator,
            Action::Ban {
                subject_id: race_payload_sub,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap()
        .restriction_id
        .unwrap();
    get2_resume.notify_one();
    let out_conc = timeout(WAIT, restore_task2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(out_conc.digest_blocked);
    assert_eq!(
        catalog.open(&link_path(&race_link), None).await.err(),
        Some(Error::Restricted)
    );

    // 5. Pending purge prevents lifting a digest block (checked under digest lock).
    sqlx::query("UPDATE fhost.payloads SET purge_pending = true WHERE subject_id = $1")
        .bind(race_payload_sub)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::Restore {
                    restriction_id: r_concurrent_ban,
                    reason: AuditReason::FalsePositive,
                },
            )
            .await
            .err(),
        Some(ModerationError::PurgePending)
    );
    sqlx::query("UPDATE fhost.payloads SET purge_pending = false WHERE subject_id = $1")
        .bind(race_payload_sub)
        .execute(&pool)
        .await
        .unwrap();

    // 6. Future scanner denial cannot be lifted by manual Restore and keeps digest blocked.
    let scanner_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.restrictions (id, scope, source, kind, digest, reason, created_by_kind)
         VALUES ($1, 'digest', 'scanner', 'malware', $2, 'malware', 'system')",
    )
    .bind(scanner_id)
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::Restore {
                    restriction_id: scanner_id,
                    reason: AuditReason::FalsePositive,
                },
            )
            .await
            .err(),
        Some(ModerationError::Forbidden)
    );
    let after_ban_lift = catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: r_concurrent_ban,
                reason: AuditReason::FalsePositive,
            },
        )
        .await
        .unwrap();
    assert!(after_ban_lift.digest_blocked);
    assert_eq!(
        catalog.open(&link_path(&race_link), None).await.err(),
        Some(Error::Restricted)
    );

    // 7. Atomic rollback on audit failure.
    let audit_link = publish_text(&catalog, b"audit-rollback", "audit.txt").await;
    let audit_link_sub = link_subject(&pool, &audit_link).await;
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION fhost.fail_audit_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'simulated audit failure';
        END; $$;
        CREATE TRIGGER fail_audit_insert BEFORE INSERT ON fhost.staff_audit
            FOR EACH ROW EXECUTE FUNCTION fhost.fail_audit_insert();
    "#,
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        catalog
            .apply_action(
                &moderator,
                Action::RemoveLink {
                    subject_id: audit_link_sub,
                    reason: AuditReason::Abuse,
                },
            )
            .await
            .is_err()
    );
    assert_readable(&catalog, &audit_link, b"audit-rollback").await;
    let r_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.restrictions WHERE link_id = $1")
            .bind(&audit_link.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(r_count, 0);
}

#[sqlx::test]
async fn role_and_target_validation(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let (staff, moderator) = bootstrap_moderator(&pool).await;
    let link = publish_text(&catalog, b"auth-check", "auth.txt").await;
    let payload_sub = payload_subject(&pool, &link).await;

    // RemoveLink rejects payload subject_id (link-only action).
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::RemoveLink {
                    subject_id: payload_sub,
                    reason: AuditReason::Abuse,
                },
            )
            .await
            .err(),
        Some(ModerationError::NotFound)
    );

    // Unknown subject_id rejected.
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::Ban {
                    subject_id: Uuid::new_v4(),
                    reason: AuditReason::Abuse,
                },
            )
            .await
            .err(),
        Some(ModerationError::NotFound)
    );

    // Revoked session is rejected inside mutation.
    staff.logout(&moderator).await.unwrap();
    assert_eq!(
        catalog
            .apply_action(
                &moderator,
                Action::Ban {
                    subject_id: payload_sub,
                    reason: AuditReason::Abuse,
                },
            )
            .await
            .err(),
        Some(ModerationError::Unauthenticated)
    );
    let _ = AuditAction::LinkRemove;
}

#[sqlx::test(migrations = false)]
async fn upgrade_flags(pool: PgPool) {
    // Migrate only up to 0008 (pre-restrictions), seed v0.3-style marked rows, then migrate 0009.
    let pre_0009 = Migrator {
        migrations: Cow::Borrowed(&MIGRATOR.migrations[..8]),
        ..Migrator::DEFAULT
    };
    let mut conn = session(&pool).await;
    sqlx::query("SET search_path TO public")
        .execute(&mut conn)
        .await
        .unwrap();
    pre_0009.run(&mut conn).await.unwrap();

    let (root, catalog) = catalog(&pool, Limits::default());
    let seed = |name: &str, data: &[u8], link_restricted: bool, payload_blocked: bool| {
        let pool = &pool;
        let root_path = root.path().to_path_buf();
        let name = name.to_owned();
        let data = data.to_vec();
        async move {
            use sha2::{Digest, Sha256};
            let gen_id = Uuid::new_v4();
            let digest: [u8; 32] = Sha256::digest(&data).into();
            let link_id: String = std::iter::repeat_n(
                match name.as_bytes()[0] {
                    b'a' => 'a',
                    b'b' => 'b',
                    b'c' => 'c',
                    _ => 'd',
                },
                64,
            )
            .collect();
            let private_dir = root_path.join("private");
            std::fs::create_dir_all(&private_dir).unwrap();
            std::fs::write(private_dir.join(gen_id.to_string()), &data).unwrap();
            sqlx::query(
                "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
                 VALUES ($1, 'private/' || $1::uuid::text, 'ordinary', 'present', $2, clock_timestamp() + interval '1 hour', $3, $4)",
            )
            .bind(gen_id)
            .bind(Uuid::new_v4())
            .bind(digest.as_slice())
            .bind(data.len() as i64)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO fhost.payloads (digest, size, kind, generation, blocked)
                 VALUES ($1, $2, 'text', $3, $4)",
            )
            .bind(digest.as_slice())
            .bind(data.len() as i64)
            .bind(gen_id)
            .bind(payload_blocked)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO fhost.links (id, digest, canonical_name, extension, state, restricted, expires_at)
                 VALUES ($1, $2, $3, '.txt', 'active', $4, clock_timestamp() + interval '7 days')",
            )
            .bind(&link_id)
            .bind(digest.as_slice())
            .bind(&name)
            .bind(link_restricted)
            .execute(pool)
            .await
            .unwrap();
            link_id
        }
    };

    let id_link_only = seed("a_link.txt", b"v03-link-only", true, false).await;
    let id_payload_only = seed("b_payload.txt", b"v03-payload-only", false, true).await;
    let id_both = seed("c_both.txt", b"v03-both", true, true).await;
    let id_clean = seed("d_clean.txt", b"v03-clean", false, false).await;

    MIGRATOR.run(&mut conn).await.unwrap();
    drop(conn);

    // Every link and payload now has a unique non-null subject_id, and denials survive upgrade.
    for denied in [&id_link_only, &id_payload_only, &id_both] {
        assert_eq!(
            catalog.open(&format!("{denied}.txt"), None).await.err(),
            Some(Error::Restricted)
        );
    }
    let clean_opened = catalog
        .open(&format!("{id_clean}.txt"), None)
        .await
        .unwrap();
    let clean_bytes: Vec<Bytes> = clean_opened.stream.try_collect().await.unwrap();
    assert_eq!(clean_bytes.concat(), b"v03-clean");

    // Durable restriction records exist and can be lifted cleanly.
    let (_staff, moderator) = bootstrap_moderator(&pool).await;
    let link_only_r: Uuid =
        sqlx::query_scalar("SELECT id FROM fhost.restrictions WHERE link_id = $1")
            .bind(&id_link_only)
            .fetch_one(&pool)
            .await
            .unwrap();
    catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: link_only_r,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    let restored_opened = catalog
        .open(&format!("{id_link_only}.txt"), None)
        .await
        .unwrap();
    let restored_bytes: Vec<Bytes> = restored_opened.stream.try_collect().await.unwrap();
    assert_eq!(restored_bytes.concat(), b"v03-link-only");

    // For id_both, lifting only the link restriction leaves the payload ban active!
    let both_link_r: Uuid = sqlx::query_scalar(
        "SELECT id FROM fhost.restrictions WHERE link_id = $1 AND scope = 'link'",
    )
    .bind(&id_both)
    .fetch_one(&pool)
    .await
    .unwrap();
    let both_digest_r: Uuid = sqlx::query_scalar(
        "SELECT r.id FROM fhost.restrictions r JOIN fhost.links l USING (digest)
         WHERE l.id = $1 AND r.scope = 'digest'",
    )
    .bind(&id_both)
    .fetch_one(&pool)
    .await
    .unwrap();
    catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: both_link_r,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        catalog.open(&format!("{id_both}.txt"), None).await.err(),
        Some(Error::Restricted)
    );
    catalog
        .apply_action(
            &moderator,
            Action::Restore {
                restriction_id: both_digest_r,
                reason: AuditReason::Administration,
            },
        )
        .await
        .unwrap();
    let both_opened = catalog.open(&format!("{id_both}.txt"), None).await.unwrap();
    let both_bytes: Vec<Bytes> = both_opened.stream.try_collect().await.unwrap();
    assert_eq!(both_bytes.concat(), b"v03-both");
}
