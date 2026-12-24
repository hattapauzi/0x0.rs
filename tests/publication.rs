mod support;

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::PgPool;
use support::{WAIT, catalog, session, wait_for_blocker};
use tokio::{sync::Barrier, time::timeout};
use zero_host::{
    catalog::{
        ByteClass, ByteKind, CanonicalName, Catalog, Error, FileFacts, Limits, Link, MediaFacts,
        Staged,
    },
    retention::Retention,
};

const FIXED: Retention = Retention::Fixed { days: 1 };

async fn stage(catalog: &Catalog) -> Staged {
    catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"hello"))]).boxed())
        .await
        .unwrap()
}

async fn publish(
    catalog: &Catalog,
    staged: Staged,
    basename: &str,
    ext: &str,
    policy: Retention,
) -> Result<Link, Error> {
    catalog
        .publish(
            staged,
            CanonicalName::new(basename, ext),
            ByteKind::Text,
            policy,
        )
        .await
}

async fn submit(
    catalog: &Catalog,
    basename: &str,
    ext: &str,
    policy: Retention,
) -> Result<Link, Error> {
    publish(catalog, stage(catalog).await, basename, ext, policy).await
}

#[sqlx::test]
async fn publish_rejects_stage_from_another_catalog(pool: PgPool) {
    let (origin_root, origin) = catalog(&pool, Limits::default());
    let (other_root, other) = catalog(&pool, Limits::default());
    let staged = stage(&origin).await;
    let key: String = sqlx::query_scalar("SELECT storage_key FROM fhost.generations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(origin_root.path().join(&key).is_file());
    assert!(!other_root.path().join(&key).exists());
    assert_eq!(
        publish(&other, staged, "hello.txt", ".txt", FIXED)
            .await
            .unwrap_err(),
        Error::Stale
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let state: String = sqlx::query_scalar("SELECT state FROM fhost.generations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state, "verified");

    let staged = stage(&origin).await;
    assert!(
        publish(&origin.clone(), staged, "hello.txt", ".txt", FIXED)
            .await
            .is_ok()
    );
}

#[sqlx::test]
async fn concurrent_reuse(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let (a, b) = tokio::join!(stage(&catalog), stage(&catalog));
    let gate = Barrier::new(2);
    let send = |staged| async {
        gate.wait().await;
        publish(&catalog, staged, "hello.txt", ".txt", FIXED)
            .await
            .unwrap()
    };
    let (a, b) = timeout(WAIT, async { tokio::join!(send(a), send(b)) })
        .await
        .unwrap();
    assert_eq!(a.id, b.id);
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM fhost.links WHERE state = 'active'),
                (SELECT count(*) FROM fhost.payloads p JOIN fhost.generations g USING(digest, generation) WHERE g.state = 'present'),
                (SELECT count(*) FROM fhost.generations WHERE state = 'deleting' AND storage_key IS NOT NULL)"
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (1, 1, 1));
}

#[sqlx::test]
async fn alias_lifetime(pool: PgPool) {
    let (_root, catalog) = catalog(
        &pool,
        Limits {
            bytes: 10,
            ..Limits::default()
        },
    );
    let a = submit(&catalog, "hello.Tar.Gz", ".Tar.Gz", FIXED)
        .await
        .unwrap();
    let b = submit(&catalog, "hello.tar.gz", ".tar.gz", FIXED)
        .await
        .unwrap();
    let c = submit(&catalog, "other.Tar.Gz", ".Tar.Gz", FIXED)
        .await
        .unwrap();
    assert_ne!(a.id, b.id);
    assert_ne!(a.id, c.id);
    assert_eq!(a.extension, ".Tar.Gz");
    let before = db_time_ms(&pool).await;
    let renewed = submit(
        &catalog,
        "hello.Tar.Gz",
        ".Tar.Gz",
        Retention::Dynamic {
            min_days: 30,
            max_days: 365,
        },
    )
    .await
    .unwrap();
    assert_eq!(a.id, renewed.id);
    let after = db_time_ms(&pool).await;
    // Five bytes out of ten: 71.875 days, measured from the DB clock.
    let renewed_from = renewed.expires_ms.unwrap() - 6_210_000_000;
    assert!((before..=after).contains(&renewed_from));
    let shorter = submit(&catalog, "hello.Tar.Gz", ".Tar.Gz", FIXED)
        .await
        .unwrap();
    assert_eq!(shorter.expires_ms, renewed.expires_ms);
    for policy in [Retention::Permanent, FIXED] {
        let link = submit(&catalog, "hello.Tar.Gz", ".Tar.Gz", policy)
            .await
            .unwrap();
        assert_eq!(link.id, a.id);
        assert_eq!(link.expires_ms, None);
    }
    for original in [b, c] {
        let expires = expiry(&pool, &original.id).await;
        assert_eq!(expires, original.expires_ms);
    }
}

async fn db_time_ms(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn expiry(pool: &PgPool, id: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM expires_at) * 1000)::bigint FROM fhost.links WHERE id = $1")
        .bind(id).fetch_one(pool).await.unwrap()
}

#[sqlx::test]
async fn expires_under_lock(pool: PgPool) {
    use sqlx::Connection;
    let (_root, catalog) = catalog(&pool, Limits::default());
    let old = submit(&catalog, "hello.txt", ".txt", FIXED).await.unwrap();
    let candidate = stage(&catalog).await;
    let mut conn = session(&pool).await;
    let mut blocker = conn.begin().await.unwrap();
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads FOR UPDATE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let task = tokio::spawn(async move {
        publish(&catalog, candidate, "hello.txt", ".txt", FIXED)
            .await
            .unwrap()
    });
    wait_for_blocker(&pool, pid).await;
    // Put the deadline after the blocked transaction started, then release only
    // after DB wall time has passed it. Transaction-start time would reuse the ID.
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '20 milliseconds'",
    )
    .execute(&mut *blocker)
    .await
    .unwrap();
    timeout(WAIT, async {
        while sqlx::query_scalar::<_, bool>(
            "SELECT expires_at > clock_timestamp() FROM fhost.links",
        )
        .fetch_one(&mut *blocker)
        .await
        .unwrap()
        {}
    })
    .await
    .unwrap();
    blocker.commit().await.unwrap();
    let fresh = timeout(WAIT, task).await.unwrap().unwrap();
    assert_ne!(old.id, fresh.id);
    let state: String = sqlx::query_scalar("SELECT state FROM fhost.links WHERE id = $1")
        .bind(old.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state, "expired");
}

#[sqlx::test]
async fn collision_retry(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let occupied = submit(&catalog, "occupied.txt", ".txt", FIXED)
        .await
        .unwrap();
    // Force the first attempted INSERT to use the occupied ID. Sequence advances
    // survive the failed transaction, so the retry uses the fresh proposed ID.
    sqlx::raw_sql(
        r#"
        CREATE SEQUENCE fhost.force_collision;
        CREATE FUNCTION fhost.force_collision() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF nextval('fhost.force_collision') = 1 THEN
                SELECT id INTO NEW.id FROM fhost.links;
            END IF;
            RETURN NEW;
        END; $$;
        CREATE TRIGGER force_collision BEFORE INSERT ON fhost.links
            FOR EACH ROW EXECUTE FUNCTION fhost.force_collision();
    "#,
    )
    .execute(&pool)
    .await
    .unwrap();
    let fresh = submit(&catalog, "hello.txt", ".txt", FIXED).await.unwrap();
    let id = fresh.id;
    assert_ne!(id, occupied.id);
    assert!(
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let attempts: i64 = sqlx::query_scalar("SELECT last_value FROM fhost.force_collision")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(expiry(&pool, &occupied.id).await, occupied.expires_ms);
}

#[sqlx::test]
async fn stale_and_restricted_candidates_cannot_refresh(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let link = submit(&catalog, "hello.txt", ".txt", FIXED).await.unwrap();
    for (update, error) in [
        (
            "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE state = 'verified'",
            Error::Stale,
        ),
        (
            "UPDATE fhost.generations SET owner_token = generation WHERE state = 'verified'",
            Error::Stale,
        ),
        (
            "UPDATE fhost.links SET restricted = true WHERE canonical_name = 'hello.txt'",
            Error::Restricted,
        ),
    ] {
        let staged = stage(&catalog).await;
        sqlx::query(update).execute(&pool).await.unwrap();
        assert_eq!(
            publish(&catalog, staged, "hello.txt", ".txt", Retention::Permanent)
                .await
                .unwrap_err(),
            error
        );
        assert_eq!(expiry(&pool, &link.id).await, link.expires_ms);
    }
    // A retained name restriction still denies an expired alias, without blocking others.
    sqlx::query("UPDATE fhost.links SET state = 'expired'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        submit(&catalog, "hello.txt", ".txt", Retention::Permanent)
            .await
            .unwrap_err(),
        Error::Restricted
    );
    let other = submit(&catalog, "other.txt", ".txt", FIXED).await.unwrap();
    sqlx::query("UPDATE fhost.payloads SET blocked = true")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        submit(&catalog, "other.txt", ".txt", Retention::Permanent)
            .await
            .unwrap_err(),
        Error::Restricted
    );
    assert_eq!(expiry(&pool, &other.id).await, other.expires_ms);
}

#[sqlx::test]
async fn cancellation_before_commit_leaves_no_link(pool: PgPool) {
    use sqlx::Connection;
    let (_root, catalog) = catalog(&pool, Limits::default());
    let staged = stage(&catalog).await;
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION fhost.pause_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM pg_advisory_xact_lock(413);
            RETURN NEW;
        END; $$;
        CREATE TRIGGER pause_insert AFTER INSERT ON fhost.links
            FOR EACH ROW EXECUTE FUNCTION fhost.pause_insert();
    "#,
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut conn = session(&pool).await;
    let mut blocker = conn.begin().await.unwrap();
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(413)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let publisher = catalog.clone();
    let task =
        tokio::spawn(async move { publish(&publisher, staged, "hello.txt", ".txt", FIXED).await });
    wait_for_blocker(&pool, pid).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    blocker.commit().await.unwrap();
    // A second publisher must be able to take that same lock, so any publication
    // transaction from the dropped future has finished before we count links.
    let other = timeout(WAIT, async {
        submit(&catalog, "other.txt", ".txt", FIXED).await.unwrap()
    })
    .await
    .unwrap();
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM fhost.links")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids, [other.id]);
}

#[sqlx::test]
async fn missing_or_deleting_generation_is_not_reused(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    for state in ["present", "deleting"] {
        let first = submit(&catalog, "hello.txt", ".txt", FIXED).await.unwrap();
        let (generation, key): (uuid::Uuid, String) = sqlx::query_as("SELECT generation, storage_key FROM fhost.generations JOIN fhost.payloads USING (digest, generation)")
            .fetch_one(&pool).await.unwrap();
        if state == "present" {
            tokio::fs::remove_file(root.path().join(key)).await.unwrap();
        } else {
            sqlx::query("UPDATE fhost.generations SET state = 'deleting' WHERE generation = $1")
                .bind(generation)
                .execute(&pool)
                .await
                .unwrap();
        }
        let renewed = submit(&catalog, "hello.txt", ".txt", FIXED).await.unwrap();
        assert_eq!(first.id, renewed.id);
        let replacement: uuid::Uuid = sqlx::query_scalar("SELECT generation FROM fhost.payloads")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_ne!(generation, replacement);
    }
}

#[sqlx::test]
async fn corrupt_generation_cannot_refresh_alias(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let link = submit(&catalog, "hello.txt", ".txt", FIXED).await.unwrap();
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    for corrupt in [b"HELLO".as_slice(), b"hello!"] {
        tokio::fs::write(root.path().join(&key), corrupt)
            .await
            .unwrap();
        assert_eq!(
            submit(&catalog, "hello.txt", ".txt", Retention::Permanent)
                .await
                .unwrap_err(),
            Error::Integrity
        );
        assert_eq!(expiry(&pool, &link.id).await, link.expires_ms);
    }
}

#[sqlx::test]
async fn missing_staged_object_cannot_become_authoritative(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let mut original = None;
    for repairing in [false, true] {
        if repairing {
            let link = submit(&catalog, "first", ".txt", FIXED).await.unwrap();
            let (generation, key): (uuid::Uuid, String) = sqlx::query_as(
                "SELECT generation, storage_key FROM fhost.generations WHERE state = 'present'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            tokio::fs::remove_file(root.path().join(key)).await.unwrap();
            original = Some((generation, link));
        }
        let staged = stage(&catalog).await;
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT storage_key FROM fhost.generations WHERE state = 'verified'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let key = keys
            .into_iter()
            .map(|key| root.path().join(key))
            .find(|path| path.is_file())
            .unwrap();
        tokio::fs::remove_file(key).await.unwrap();
        assert_eq!(
            publish(&catalog, staged, "new", ".txt", Retention::Permanent)
                .await
                .unwrap_err(),
            Error::Integrity
        );
        let pointer: Option<uuid::Uuid> =
            sqlx::query_scalar("SELECT generation FROM fhost.payloads")
                .fetch_optional(&pool)
                .await
                .unwrap()
                .flatten();
        assert_eq!(
            pointer,
            original.as_ref().map(|(generation, _)| *generation)
        );
        let links: Vec<String> = sqlx::query_scalar("SELECT id FROM fhost.links")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(
            links,
            original
                .as_ref()
                .map(|(_, link)| link.id.clone())
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
}

#[sqlx::test]
async fn dedup_loser_does_not_overwrite_winner_facts(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let winner_staged = stage(&catalog).await;
    let loser_staged = stage(&catalog).await;

    let winner_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("png".into()),
        revision: Some(1),
        media: Some(MediaFacts::Image {
            width: 16,
            height: 16,
        }),
    };
    let loser_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Binary,
        revision: Some(2),
        media: None,
    };

    catalog
        .save_staged_facts(&winner_staged, &winner_facts)
        .await
        .unwrap();
    catalog
        .save_staged_facts(&loser_staged, &loser_facts)
        .await
        .unwrap();

    // Lower revision cannot overwrite higher revision on the same staged upload.
    assert_eq!(
        catalog
            .save_staged_facts(&loser_staged, &winner_facts)
            .await
            .err(),
        Some(Error::Conflict)
    );
    // Invalid facts rejected.
    assert_eq!(
        catalog
            .save_staged_facts(&loser_staged, &FileFacts::legacy(ByteKind::Binary))
            .await
            .err(),
        Some(Error::Input)
    );
    assert_eq!(
        catalog
            .save_staged_facts(
                &loser_staged,
                &FileFacts {
                    kind: ByteKind::Binary,
                    class: ByteClass::Format("image/png".into()),
                    revision: Some(3),
                    media: None,
                },
            )
            .await
            .err(),
        Some(Error::Input)
    );

    let first = catalog
        .publish(
            winner_staged,
            CanonicalName::new("img.png", ".png"),
            ByteKind::Binary,
            FIXED,
        )
        .await
        .unwrap();
    let second = catalog
        .publish(
            loser_staged,
            CanonicalName::new("img.png", ".png"),
            ByteKind::Binary,
            FIXED,
        )
        .await
        .unwrap();
    assert_eq!(first.id, second.id);

    let resolved = catalog
        .resolve(&format!("{}{}", first.id, first.extension))
        .await
        .unwrap();
    assert_eq!(resolved.facts, winner_facts);
}

#[sqlx::test]
async fn repair_uses_only_matching_generation_facts(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let first_staged = stage(&catalog).await;
    let first_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("png".into()),
        revision: Some(1),
        media: Some(MediaFacts::Image {
            width: 10,
            height: 20,
        }),
    };
    catalog
        .save_staged_facts(&first_staged, &first_facts)
        .await
        .unwrap();
    let link = catalog
        .publish(
            first_staged,
            CanonicalName::new("img.png", ".png"),
            ByteKind::Binary,
            FIXED,
        )
        .await
        .unwrap();
    let path = format!("{}{}", link.id, link.extension);
    let r1 = catalog.resolve(&path).await.unwrap();
    assert_eq!(r1.facts, first_facts);

    // Delete backing object and repair with a legacy publish (no facts).
    let key1: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    tokio::fs::remove_file(root.path().join(key1))
        .await
        .unwrap();
    let legacy_repair = stage(&catalog).await;
    let link2 = catalog
        .publish(
            legacy_repair,
            CanonicalName::new("img.png", ".png"),
            ByteKind::Binary,
            FIXED,
        )
        .await
        .unwrap();
    assert_eq!(link.id, link2.id);
    let r2 = catalog.resolve(&path).await.unwrap();
    assert!(r2.facts.is_legacy());
    assert!(r2.facts.download_only());
    assert_eq!(r2.facts.revision, None);
    assert_ne!(r2.cache_version, r1.cache_version);

    // Delete again and repair with a generation carrying new facts.
    let key2: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    tokio::fs::remove_file(root.path().join(key2))
        .await
        .unwrap();
    let new_repair = stage(&catalog).await;
    let new_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("webp".into()),
        revision: Some(2),
        media: Some(MediaFacts::Image {
            width: 10,
            height: 20,
        }),
    };
    catalog
        .save_staged_facts(&new_repair, &new_facts)
        .await
        .unwrap();
    let link3 = catalog
        .publish(
            new_repair,
            CanonicalName::new("img.png", ".png"),
            ByteKind::Binary,
            FIXED,
        )
        .await
        .unwrap();
    assert_eq!(link.id, link3.id);
    let r3 = catalog.resolve(&path).await.unwrap();
    assert_eq!(r3.facts, new_facts);
    assert_ne!(r3.cache_version, r2.cache_version);
}
