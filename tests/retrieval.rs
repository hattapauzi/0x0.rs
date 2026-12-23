mod support;

use std::ops::Range;

use axum::{
    Router,
    http::{Method, StatusCode, Uri},
    routing::any,
};
use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use sqlx::PgPool;
use support::{WAIT, catalog, s3_endpoint, session};
use tokio::{sync::Notify, time::timeout};
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Error, Limits, Link},
    retention::Retention,
    storage::StoreError,
};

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
        timeout(WAIT, async {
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
        assert_open_error(&local, &path(link), None, Error::Integrity).await;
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
