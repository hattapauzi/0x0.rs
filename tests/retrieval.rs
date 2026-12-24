mod support;

use std::{borrow::Cow, ops::Range};

use axum::{
    Router,
    http::{Method, StatusCode, Uri},
    routing::any,
};
use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use sqlx::{PgPool, migrate::Migrator};
use support::{WAIT, catalog, s3_endpoint, session};
use tokio::{sync::Notify, time::timeout};
use zero_host::{
    catalog::{
        ByteClass, ByteKind, CanonicalName, Catalog, Error, FileFacts, Limits, Link, MediaFacts,
    },
    retention::Retention,
    storage::StoreError,
};

static MIGRATOR: Migrator = sqlx::migrate!();

async fn submit(catalog: &Catalog, data: Bytes, name: &str, extension: &str) -> Link {
    let staged = catalog
        .stage(stream::iter([Ok(data)]).boxed())
        .await
        .unwrap();
    catalog
        .publish(
            staged,
            CanonicalName::new(name, extension),
            ByteKind::Binary,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap()
}

fn path(link: &Link) -> String {
    format!("{}{}", link.id, link.extension)
}

async fn assert_open_error(
    catalog: &Catalog,
    path: &str,
    span: Option<Range<u64>>,
    expected: Error,
) {
    assert_eq!(catalog.open(path, span).await.err(), Some(expected));
}

#[sqlx::test]
async fn exact_before_denial(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let link = submit(
        &catalog,
        Bytes::from_static(b"abc"),
        "data.Tar.GZ",
        ".Tar.GZ",
    )
    .await;
    let id = "a".repeat(64);
    sqlx::query(
        "UPDATE fhost.links SET id = $2, restricted = true, state = 'expired',
                 expires_at = clock_timestamp() - interval '1 day' WHERE id = $1",
    )
    .bind(&link.id)
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    let exact = format!("{id}.Tar.GZ");
    for wrong in [
        format!("{id}.tar.gz"),
        format!("{id}.Tar"),
        format!("{id}.GZ"),
        id.clone(),
        format!("{}.Tar.GZ", id.to_uppercase()),
        format!("/{exact}"),
        format!("{exact}/extra"),
        format!("{}é.Tar.GZ", "a".repeat(63)),
        "x".into(),
        format!("{id}\0.Tar.GZ"),
    ] {
        assert_open_error(&catalog, &wrong, None, Error::NotFound).await;
    }
    assert_open_error(&catalog, &exact, None, Error::Restricted).await;
}

#[sqlx::test]
async fn read_parity(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    const PART: u64 = 8 * 1024 * 1024;
    let mut data = vec![b'a'; PART as usize];
    data.extend_from_slice(b"bc");
    let data = Bytes::from(data);
    let link = submit(&catalog, data.clone(), "data.Tar.GZ", ".Tar.GZ").await;
    let path = path(&link);
    for (span, expected) in [
        (None, data.as_ref()),
        (Some(0..1), b"a"),
        (Some(PART + 1..PART + 2), b"c"),
        (Some(PART - 1..PART + 2), b"abc"),
    ] {
        let opened = catalog.open(&path, span).await.unwrap();
        assert_eq!(opened.size, PART + 2);
        assert_eq!(opened.link.id, link.id);
        assert_eq!(opened.link.extension, ".Tar.GZ");
        assert_eq!(opened.link.expires_ms, link.expires_ms);
        let actual = opened
            .stream
            .try_fold(Vec::new(), |mut bytes, chunk| async move {
                bytes.extend_from_slice(&chunk);
                Ok(bytes)
            })
            .await
            .unwrap();
        assert!(actual == expected);
    }
    for (start, end) in [(1, 1), (2, 1), (PART + 2, PART + 3), (0, PART + 3)] {
        assert_open_error(
            &catalog,
            &path,
            Some(start..end),
            Error::Unsatisfiable { size: PART + 2 },
        )
        .await;
    }
}

#[sqlx::test]
async fn revocation_before_range(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let data = Bytes::from_static(b"abc");
    let expired = submit(&catalog, data.clone(), "expired", "").await;
    let restricted = submit(&catalog, data.clone(), "restricted", "").await;
    let current = submit(&catalog, data, "current", "").await;
    let mut admin = session(&pool).await;
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 day' WHERE id = $1",
    )
    .bind(&expired.id)
    .execute(&mut admin)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&restricted.id)
        .execute(&mut admin)
        .await
        .unwrap();
    assert_open_error(&catalog, &path(&expired), Some(3..3), Error::NotFound).await;
    assert_open_error(&catalog, &path(&restricted), Some(3..3), Error::Restricted).await;
    assert_open_error(
        &catalog,
        &path(&current),
        Some(3..3),
        Error::Unsatisfiable { size: 3 },
    )
    .await;
    sqlx::query("UPDATE fhost.payloads SET blocked = true")
        .execute(&mut admin)
        .await
        .unwrap();
    assert_open_error(&catalog, &path(&current), Some(3..3), Error::Restricted).await;
    sqlx::query("UPDATE fhost.payloads SET blocked = false")
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query("UPDATE fhost.generations SET zone = 'quarantine' WHERE state = 'present'")
        .execute(&mut admin)
        .await
        .unwrap();
    assert_open_error(&catalog, &path(&current), Some(3..3), Error::NotFound).await;
    sqlx::query("UPDATE fhost.generations SET zone = 'ordinary', state = 'deleting' WHERE state = 'present'")
        .execute(&mut admin).await.unwrap();
    assert_open_error(&catalog, &path(&current), None, Error::NotFound).await;
}

#[sqlx::test]
async fn outage_is_not_absence(pool: PgPool) {
    use std::sync::Arc;

    let (root, local) = catalog(&pool, Limits::default());
    let data = Bytes::from_static(b"abc");
    let first = submit(&local, data.clone(), "first", "").await;
    let second = submit(&local, data, "second", "").await;
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    for hang in [false, true] {
        let received = Arc::new(Notify::new());
        let expected_path = format!("/test-bucket/{key}");
        let router = Router::new().fallback(any({
            let received = Arc::clone(&received);
            move |method: Method, uri: Uri| {
                let received = Arc::clone(&received);
                let expected_path = expected_path.clone();
                async move {
                    assert_eq!(method, Method::HEAD);
                    assert_eq!(uri.path(), expected_path);
                    received.notify_one();
                    if hang {
                        std::future::pending::<()>().await;
                    }
                    StatusCode::FORBIDDEN
                }
            }
        }));
        let (store, server) = s3_endpoint(router).await;
        let remote = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        // The hanging request ends only at the client's own 10 s timeout.
        timeout(2 * WAIT, async {
            assert_open_error(&remote, &path(&first), None, Error::Unavailable).await;
            received.notified().await;
        })
        .await
        .unwrap();
        server.abort();
        assert!(local.open(&path(&first), None).await.is_ok());
        assert!(local.open(&path(&second), None).await.is_ok());
    }
    let file = root.path().join(key);
    let parked = root.path().join("parked");
    std::fs::rename(&file, &parked).unwrap();
    for link in [&first, &second] {
        assert_open_error(&local, &path(link), None, Error::Absent).await;
    }
    std::fs::rename(&parked, file).unwrap();
    assert!(local.open(&path(&first), None).await.is_ok());
    assert!(local.open(&path(&second), None).await.is_ok());
}

#[sqlx::test]
async fn open_preserves_midstream_integrity_error(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let link = submit(&catalog, Bytes::from_static(b"abc"), "data", "").await;
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut opened = catalog.open(&path(&link), None).await.unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(root.path().join(key))
        .unwrap()
        .set_len(1)
        .unwrap();
    assert_eq!(
        opened.stream.next().await,
        Some(Ok(Bytes::from_static(b"a")))
    );
    assert_eq!(opened.stream.next().await, Some(Err(StoreError::Integrity)));
    assert_eq!(opened.stream.next().await, None);
    assert_open_error(&catalog, &path(&link), None, Error::Integrity).await;
}

#[sqlx::test]
async fn stale_resolution(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let data = Bytes::from_static(b"png-bytes");

    let staged = catalog
        .stage(stream::iter([Ok(data.clone())]).boxed())
        .await
        .unwrap();
    let expected_digest = staged.digest();
    let digest_hex: String = expected_digest.iter().map(|b| format!("{b:02x}")).collect();
    let png_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("png".into()),
        revision: Some(1),
        media: Some(MediaFacts::Image {
            width: 32,
            height: 24,
        }),
    };
    catalog
        .save_staged_facts(&staged, &png_facts)
        .await
        .unwrap();
    let link = catalog
        .publish(
            staged,
            CanonicalName::new("pic.png", ".png"),
            ByteKind::Binary,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    let gen1: uuid::Uuid =
        sqlx::query_scalar("SELECT generation FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();

    // Another link to the same payload/extension has a distinct opaque cache_version.
    let alias_link = submit(&catalog, data.clone(), "copy.png", ".png").await;
    assert_ne!(link.id, alias_link.id);

    // Restricting / resolving does not require fetching the file body.
    let resolved = catalog.resolve(&path(&link)).await.unwrap();
    let alias_resolved = catalog.resolve(&path(&alias_link)).await.unwrap();
    assert_eq!(resolved.link, link);
    assert_eq!(resolved.canonical_name, "pic.png");
    assert_eq!(resolved.size, data.len() as u64);
    assert_eq!(resolved.facts, png_facts);
    assert_ne!(resolved.cache_version, alias_resolved.cache_version);
    assert!(!resolved.cache_version.is_empty());
    assert!(!resolved.cache_version.contains(&gen1.to_string()));
    assert!(!resolved.cache_version.contains(&digest_hex));
    let debug_repr = format!("{resolved:?}");
    assert!(!debug_repr.contains(&gen1.to_string()));
    assert!(!debug_repr.contains(&digest_hex));

    // A healthy resolved handle streams cleanly.
    let opened = catalog.open_resolved(&resolved, Some(0..3)).await.unwrap();
    let bytes = opened
        .stream
        .try_fold(Vec::new(), |mut acc, chunk| async move {
            acc.extend_from_slice(&chunk);
            Ok(acc)
        })
        .await
        .unwrap();
    assert_eq!(bytes, b"png");

    // 1. Replace generation: old handle must NOT silently serve the replacement.
    let old_key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE generation = $1")
            .bind(gen1)
            .fetch_one(&pool)
            .await
            .unwrap();
    std::fs::remove_file(root.path().join(&old_key)).unwrap();
    let replacement = catalog
        .stage(stream::iter([Ok(data.clone())]).boxed())
        .await
        .unwrap();
    let v2_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("png".into()),
        revision: Some(2),
        media: Some(MediaFacts::Image {
            width: 32,
            height: 24,
        }),
    };
    catalog
        .save_staged_facts(&replacement, &v2_facts)
        .await
        .unwrap();
    let renewed = catalog
        .publish(
            replacement,
            CanonicalName::new("pic.png", ".png"),
            ByteKind::Binary,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    assert_eq!(renewed.id, link.id);
    assert_eq!(
        catalog.open_resolved(&resolved, None).await.err(),
        Some(Error::NotFound)
    );
    assert_eq!(
        catalog.verify_resolved(&resolved).await.err(),
        Some(Error::NotFound)
    );
    let fresh = catalog.resolve(&path(&link)).await.unwrap();
    assert_ne!(fresh.cache_version, resolved.cache_version);
    assert_eq!(fresh.facts, v2_facts);
    assert!(catalog.open_resolved(&fresh, None).await.is_ok());

    // 2. Expire: old handle cannot stream or verify.
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(&link.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        catalog.open_resolved(&fresh, None).await.err(),
        Some(Error::NotFound)
    );
    assert_eq!(
        catalog.verify_resolved(&fresh).await.err(),
        Some(Error::NotFound)
    );

    // 3. Restrict (even after expiry, and before range error): returns Restricted.
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        catalog.open_resolved(&fresh, Some(99..100)).await.err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        catalog.verify_resolved(&fresh).await.err(),
        Some(Error::Restricted)
    );

    // Payload-level block also denies the other active alias handle.
    sqlx::query("UPDATE fhost.payloads SET blocked = true")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .open_resolved(&alias_resolved, Some(99..100))
            .await
            .err(),
        Some(Error::Restricted)
    );
    assert_eq!(
        catalog.verify_resolved(&alias_resolved).await.err(),
        Some(Error::Restricted)
    );
}

#[sqlx::test]
async fn staged_is_private(pool: PgPool) {
    let (root, origin) = catalog(&pool, Limits::default());
    let (_other_root, other) = catalog(&pool, Limits::default());
    let payload = Bytes::from_static(b"secret staged payload");
    let staged = origin
        .stage(stream::iter([Ok(payload.clone())]).boxed())
        .await
        .unwrap();
    let facts = FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    };

    // Foreign catalog rejected.
    assert_eq!(other.staged_stream(&staged).await.err(), Some(Error::Stale));
    assert_eq!(
        other.save_staged_facts(&staged, &facts).await.err(),
        Some(Error::Stale)
    );

    // Valid owned stage streams exact bytes.
    let stream = origin.staged_stream(&staged).await.unwrap();
    let actual = stream
        .try_fold(Vec::new(), |mut acc, chunk| async move {
            acc.extend_from_slice(&chunk);
            Ok(acc)
        })
        .await
        .unwrap();
    assert_eq!(actual, payload);

    // Wrong owner fence rejected.
    let original_owner: uuid::Uuid =
        sqlx::query_scalar("SELECT owner_token FROM fhost.generations WHERE state = 'verified'")
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query("UPDATE fhost.generations SET owner_token = generation WHERE state = 'verified'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        origin.staged_stream(&staged).await.err(),
        Some(Error::Stale)
    );
    assert_eq!(
        origin.save_staged_facts(&staged, &facts).await.err(),
        Some(Error::Stale)
    );
    sqlx::query("UPDATE fhost.generations SET owner_token = $1 WHERE state = 'verified'")
        .bind(original_owner)
        .execute(&pool)
        .await
        .unwrap();

    // Elapsed verified lease rejected.
    sqlx::query(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE state = 'verified'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        origin.staged_stream(&staged).await.err(),
        Some(Error::Stale)
    );
    assert_eq!(
        origin.save_staged_facts(&staged, &facts).await.err(),
        Some(Error::Stale)
    );

    // Restore lease, then remove backing staged key -> Integrity.
    sqlx::query(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() + interval '5 minutes' WHERE state = 'verified'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'verified'")
            .fetch_one(&pool)
            .await
            .unwrap();
    std::fs::remove_file(root.path().join(key)).unwrap();
    assert_eq!(
        origin.staged_stream(&staged).await.err(),
        Some(Error::Integrity)
    );
}

#[sqlx::test]
async fn legacy_coarse_kind(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    for (data, name, ext, kind) in [
        (
            Bytes::from_static(b"hello text"),
            "note.txt",
            ".txt",
            ByteKind::Text,
        ),
        (
            Bytes::from_static(b"\x00\x01\x02"),
            "blob.bin",
            ".bin",
            ByteKind::Binary,
        ),
    ] {
        let staged = catalog
            .stage(stream::iter([Ok(data.clone())]).boxed())
            .await
            .unwrap();
        let link = catalog
            .publish(
                staged,
                CanonicalName::new(name, ext),
                kind,
                Retention::Fixed { days: 1 },
            )
            .await
            .unwrap();
        let resolved = catalog.resolve(&path(&link)).await.unwrap();
        assert_eq!(resolved.facts.kind, kind);
        assert_eq!(resolved.facts.class, ByteClass::Legacy(kind));
        assert_eq!(resolved.facts.revision, None);
        assert_eq!(resolved.facts.media, None);
        assert!(resolved.facts.is_legacy());
        assert!(resolved.facts.download_only());

        let opened = catalog.open_resolved(&resolved, None).await.unwrap();
        let actual = opened
            .stream
            .try_fold(Vec::new(), |mut acc, chunk| async move {
                acc.extend_from_slice(&chunk);
                Ok(acc)
            })
            .await
            .unwrap();
        assert_eq!(actual, data);
    }
}

#[sqlx::test]
async fn missing_before_conditional(pool: PgPool) {
    use std::sync::Arc;

    let (root, local) = catalog(&pool, Limits::default());
    let data = Bytes::from_static(b"conditional");
    let link = submit(&local, data.clone(), "cond.txt", ".txt").await;
    let resolved = local.resolve(&path(&link)).await.unwrap();
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();

    // Healthy backing object passes HEAD verification.
    assert!(local.verify_resolved(&resolved).await.is_ok());

    // Size mismatch rejected with Integrity.
    let file_path = root.path().join(&key);
    std::fs::write(&file_path, b"short").unwrap();
    assert_eq!(
        local.verify_resolved(&resolved).await.err(),
        Some(Error::Integrity)
    );
    std::fs::write(&file_path, b"conditional-extra").unwrap();
    assert_eq!(
        local.verify_resolved(&resolved).await.err(),
        Some(Error::Integrity)
    );

    // Missing bytes rejected with Absent before any 304.
    let parked = root.path().join("parked");
    std::fs::rename(&file_path, &parked).unwrap();
    assert_eq!(
        local.verify_resolved(&resolved).await.err(),
        Some(Error::Absent)
    );
    // resolve itself does not consume the file body.
    assert!(local.resolve(&path(&link)).await.is_ok());
    std::fs::rename(&parked, &file_path).unwrap();

    // Unavailable S3 backend remains distinct (Error::Unavailable), and only HEAD is sent.
    let data_len = data.len();
    for (status, versioned, expected) in [
        (StatusCode::FORBIDDEN, false, Error::Unavailable),
        (StatusCode::OK, true, Error::Integrity),
    ] {
        let received = Arc::new(Notify::new());
        let expected_path = format!("/test-bucket/{key}");
        let router = Router::new().fallback(any({
            let received = Arc::clone(&received);
            move |method: Method, uri: Uri| {
                let received = Arc::clone(&received);
                let expected_path = expected_path.clone();
                async move {
                    assert_eq!(method, Method::HEAD);
                    assert_eq!(uri.path(), expected_path);
                    received.notify_one();
                    if versioned {
                        axum::response::Response::builder()
                            .status(StatusCode::OK)
                            .header("content-length", data_len.to_string())
                            .header("x-amz-version-id", "v1")
                            .body(axum::body::Body::empty())
                            .unwrap()
                    } else {
                        axum::response::Response::builder()
                            .status(status)
                            .body(axum::body::Body::empty())
                            .unwrap()
                    }
                }
            }
        }));
        let (store, server) = s3_endpoint(router).await;
        let remote = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        let remote_resolved = remote.resolve(&path(&link)).await.unwrap();
        timeout(WAIT, async {
            assert_eq!(
                remote.verify_resolved(&remote_resolved).await.err(),
                Some(expected)
            );
            received.notified().await;
        })
        .await
        .unwrap();
        server.abort();
    }
}

#[sqlx::test(migrations = false)]
async fn upgrade_v02_migrations_and_ready(pool: PgPool) {
    let v02_migrator = Migrator {
        migrations: Cow::Borrowed(&MIGRATOR.migrations[..4]),
        ..Migrator::DEFAULT
    };
    let mut conn = session(&pool).await;
    sqlx::query("SET search_path TO public")
        .execute(&mut conn)
        .await
        .unwrap();
    v02_migrator.run(&mut conn).await.unwrap();
    let applied_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public._sqlx_migrations WHERE success")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(applied_before, 4);
    assert!(
        sqlx::query("SELECT 1 FROM fhost.generation_facts")
            .execute(&mut conn)
            .await
            .is_err()
    );

    // Seed a v0.2 record directly against the 0001-0004 schema.
    let (root, catalog) = catalog(&pool, Limits::default());
    let data = b"legacy v0.2 text";
    let gen_id = uuid::Uuid::new_v4();
    let owner = uuid::Uuid::new_v4();
    let digest = [7u8; 32];
    let link_id = "b".repeat(64);
    let private_dir = root.path().join("private");
    std::fs::create_dir_all(&private_dir).unwrap();
    std::fs::write(private_dir.join(gen_id.to_string()), data).unwrap();
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::uuid::text, 'ordinary', 'present', $2, clock_timestamp() + interval '1 hour', $3, $4)",
    )
    .bind(gen_id)
    .bind(owner)
    .bind(digest.as_slice())
    .bind(data.len() as i64)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.payloads (digest, size, kind, generation, blocked)
         VALUES ($1, $2, 'text', $3, false)",
    )
    .bind(digest.as_slice())
    .bind(data.len() as i64)
    .bind(gen_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.links (id, digest, canonical_name, extension, state, restricted, expires_at)
         VALUES ($1, $2, 'readme.txt', '.txt', 'active', false, NULL)",
    )
    .bind(&link_id)
    .bind(digest.as_slice())
    .execute(&pool)
    .await
    .unwrap();

    // Upgrade to 0005 and verify migration history and checksums match.
    MIGRATOR.run(&mut conn).await.unwrap();
    let applied_after: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(applied_after.len(), MIGRATOR.iter().count());
    for (migration, (version, success, checksum)) in MIGRATOR.iter().zip(applied_after.iter()) {
        assert!(*success);
        assert_eq!(*version, migration.version);
        assert_eq!(checksum.as_slice(), migration.checksum.as_ref());
    }
    drop(conn);

    let resolved = catalog.resolve(&format!("{link_id}.txt")).await.unwrap();
    assert_eq!(resolved.canonical_name, "readme.txt");
    assert_eq!(resolved.facts.kind, ByteKind::Text);
    assert_eq!(resolved.facts.class, ByteClass::Legacy(ByteKind::Text));
    assert_eq!(resolved.facts.revision, None);
    assert!(resolved.facts.download_only());

    let opened = catalog.open_resolved(&resolved, None).await.unwrap();
    let actual = opened
        .stream
        .try_fold(Vec::new(), |mut acc, chunk| async move {
            acc.extend_from_slice(&chunk);
            Ok(acc)
        })
        .await
        .unwrap();
    assert_eq!(actual, data);
}
