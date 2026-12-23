use super::*;
use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use uuid::Uuid;

#[tokio::test]
async fn private_round_trip() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::local(root.path()).unwrap();
    private_round_trip_contract(&store).await;

    // Corrupt an already-written part without changing its length. Hashing
    // only the original input instead of reading back storage would miss it.
    use std::io::Write;
    let root = tempfile::tempdir().unwrap();
    let store = Store::local(root.path()).unwrap();
    let id = Uuid::new_v4();
    let mut writer = store.begin(id).await.unwrap();
    let data = Bytes::from(vec![b'a'; 8 * 1024 * 1024]);
    let digest = Sha256::digest(&data).into();
    let size = data.len() as u64;
    writer.push(data).await.unwrap();
    assert!(!root.path().join(key(id)).exists());
    let staged: Vec<_> = root.path().join("private").read_dir().unwrap().collect();
    assert_eq!(staged.len(), 1);
    std::fs::OpenOptions::new()
        .write(true)
        .open(staged.into_iter().next().unwrap().unwrap().path())
        .unwrap()
        .write_all(b"b")
        .unwrap();
    assert_eq!(
        writer.finish(size, digest).await,
        Err(StoreError::Integrity)
    );
}

#[tokio::test]
#[ignore = "requires the private fixture from tests/storage-s3.sh"]
async fn private_s3_round_trip() {
    let required = |name| {
        std::env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .expect("missing private S3 fixture; run bash tests/storage-s3.sh")
    };
    let endpoint = required("STORAGE_S3_ENDPOINT");
    assert!(
        matches!(
            endpoint
                .strip_prefix("http://127.0.0.1:")
                .and_then(|port| port.parse::<u16>().ok()),
            Some(1..)
        ),
        "S3 fixture must use HTTP on a loopback port"
    );
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name("storage-contract")
            .with_region("us-east-1")
            .with_access_key_id(required("STORAGE_S3_ACCESS"))
            .with_secret_access_key(required("STORAGE_S3_SECRET"))
            .with_allow_http(true),
    )
    .unwrap();
    private_round_trip_contract(&store).await;
}

async fn private_round_trip_contract(store: &Store) {
    const BOUNDARY: u64 = 8 * 1024 * 1024;
    let id = Uuid::new_v4();
    assert_eq!(key(id), format!("private/{id}"));
    let mut data = vec![b'a'; BOUNDARY as usize];
    data.extend_from_slice(b"bc");
    let digest = Sha256::digest(&data).into();
    let mut writer = store.begin(id).await.unwrap();
    writer.push(Bytes::from(data)).await.unwrap();
    writer.finish(BOUNDARY + 2, digest).await.unwrap();

    assert_eq!(read(store, id, BOUNDARY - 1..BOUNDARY + 2).await, b"abc");
    assert_eq!(read(store, id, BOUNDARY + 1..BOUNDARY + 2).await, b"c");
    for (start, end) in [
        (1, 1),
        (2, 1),
        (BOUNDARY + 2, BOUNDARY + 3),
        (BOUNDARY + 3, BOUNDARY + 4),
    ] {
        assert!(matches!(
            store.range(id, start..end).await,
            Err(StoreError::InvalidRange)
        ));
    }
    store.delete(id).await.unwrap();
    store.delete(id).await.unwrap();
    assert!(matches!(
        store.range(id, 0..1).await,
        Err(StoreError::Absent)
    ));

    for (size, expected_bytes) in [(2, b"a"), (1, b"b")] {
        let id = Uuid::new_v4();
        let mut writer = store.begin(id).await.unwrap();
        writer.push(Bytes::from_static(b"a")).await.unwrap();
        assert_eq!(
            writer
                .finish(size, Sha256::digest(expected_bytes).into())
                .await,
            Err(StoreError::Integrity)
        );
        store.delete(id).await.unwrap();
    }

    let id = Uuid::new_v4();
    let mut writer = store.begin(id).await.unwrap();
    writer.push(Bytes::from_static(b"aborted")).await.unwrap();
    writer.abort().await.unwrap();
    assert!(matches!(
        store.range(id, 0..1).await,
        Err(StoreError::Absent)
    ));
}

async fn read(store: &Store, id: Uuid, span: std::ops::Range<u64>) -> Vec<u8> {
    store
        .range(id, span)
        .await
        .unwrap()
        .try_fold(Vec::new(), |mut out, chunk| async move {
            out.extend_from_slice(&chunk);
            Ok(out)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn scratch_is_bounded() {
    let root = tempfile::tempdir().unwrap();
    let chunk = || Ok(Bytes::from_static(b"ab"));
    let mut scratch =
        Scratch::materialize(root.path(), stream::iter([chunk(), chunk()]).boxed(), 4)
            .await
            .unwrap();
    assert_eq!(scratch.file_mut().read_u8().await.unwrap(), b'a');
    scratch.file_mut().seek(SeekFrom::Start(0)).await.unwrap();
    let mut data = Vec::new();
    scratch.file_mut().read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"abab");
    use std::os::unix::fs::PermissionsExt;
    let mut entries = root.path().read_dir().unwrap();
    let permissions = entries
        .next()
        .unwrap()
        .unwrap()
        .metadata()
        .unwrap()
        .permissions();
    assert_eq!(permissions.mode() & 0o077, 0);
    assert!(entries.next().is_none());
    drop(scratch);
    assert_eq!(root.path().read_dir().unwrap().count(), 0);

    let input = stream::iter([chunk(), chunk(), Ok(Bytes::from_static(b"!"))]);
    assert!(matches!(
        Scratch::materialize(root.path(), input.boxed(), 4).await,
        Err(StoreError::TooLarge)
    ));
    assert_eq!(root.path().read_dir().unwrap().count(), 0);

    let input = stream::iter([chunk(), Err(StoreError::Unavailable)]);
    assert!(matches!(
        Scratch::materialize(root.path(), input.boxed(), 4).await,
        Err(StoreError::Unavailable)
    ));
    assert_eq!(root.path().read_dir().unwrap().count(), 0);

    let input = stream::iter([chunk()]).chain(stream::pending());
    let mut pending = Box::pin(Scratch::materialize(root.path(), input.boxed(), 4));
    assert!(futures_util::poll!(&mut pending).is_pending());
    assert_eq!(root.path().read_dir().unwrap().count(), 1);
    drop(pending);
    assert_eq!(root.path().read_dir().unwrap().count(), 0);
}

#[tokio::test]
async fn storage_errors() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::local(root.path()).unwrap();
    let id = Uuid::new_v4();
    assert!(matches!(
        store.range(id, 0..1).await,
        Err(StoreError::Absent)
    ));
    store.delete(id).await.unwrap();
    store.delete(id).await.unwrap();

    use object_store::Error;
    use std::io::{Error as IoError, ErrorKind};
    let denied = Error::PermissionDenied {
        path: "private path".into(),
        source: IoError::from(ErrorKind::PermissionDenied).into(),
    };
    let timeout = Error::Generic {
        store: "remote service",
        source: IoError::from(ErrorKind::TimedOut).into(),
    };
    for error in [denied, timeout] {
        assert_eq!(StoreError::from(error), StoreError::Unavailable);
    }
}

#[tokio::test]
async fn failed_local_rename_removes_staging() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::local(root.path()).unwrap();
    let id = Uuid::new_v4();
    let mut writer = store.begin(id).await.unwrap();
    writer.push(Bytes::from_static(b"staged")).await.unwrap();
    let destination = root.path().join(key(id));
    std::fs::create_dir(&destination).unwrap();
    assert_eq!(
        writer.finish(6, Sha256::digest(b"staged").into()).await,
        Err(StoreError::Unavailable)
    );
    std::fs::remove_dir(destination).unwrap();
    assert_eq!(root.path().join("private").read_dir().unwrap().count(), 0);
}

#[tokio::test]
async fn local_range_fails_on_premature_eof() {
    let root = tempfile::tempdir().unwrap();
    let store = Store::local(root.path()).unwrap();
    let id = Uuid::new_v4();
    let mut writer = store.begin(id).await.unwrap();
    writer.push(Bytes::from_static(b"abc")).await.unwrap();
    writer
        .finish(3, Sha256::digest(b"abc").into())
        .await
        .unwrap();
    let mut stream = store.range(id, 0..3).await.unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(root.path().join(key(id)))
        .unwrap()
        .set_len(1)
        .unwrap();
    assert_eq!(stream.next().await, Some(Ok(Bytes::from_static(b"a"))));
    assert_eq!(stream.next().await, Some(Err(StoreError::Integrity)));
    assert_eq!(stream.next().await, None);
}

#[tokio::test]
async fn remote_stream_skips_empty_frames_but_checks_length() {
    for (size, tail) in [(3, None), (4, Some(Err(StoreError::Integrity)))] {
        let payload = stream::iter([Ok(Bytes::from_static(b"abc")), Ok(Bytes::new())]).boxed();
        let result = GetResult {
            payload: object_store::GetResultPayload::Stream(payload),
            meta: object_store::ObjectMeta {
                location: ObjectPath::from("private/test"),
                last_modified: Default::default(),
                size,
                e_tag: None,
                version: None,
            },
            range: 0..size,
            attributes: Default::default(),
            extensions: Default::default(),
        };
        let mut stream = checked_stream(result, size);
        assert_eq!(stream.next().await, Some(Ok(Bytes::from_static(b"abc"))));
        assert_eq!(stream.next().await, tail);
        assert_eq!(stream.next().await, None);
    }
}

#[sqlx::test]
async fn stage_awaits_abort_after_final_part_failure(pool: sqlx::PgPool) {
    stage_awaits_abort_after_remote_failure(pool, false).await;
}

#[sqlx::test]
async fn stage_preserves_ambiguity_after_completion_failure(pool: sqlx::PgPool) {
    stage_awaits_abort_after_remote_failure(pool, true).await;
}

async fn stage_awaits_abort_after_remote_failure(pool: sqlx::PgPool, completing: bool) {
    use crate::catalog::{Catalog, Error, Limits};
    use axum::{
        Router,
        http::{Method, StatusCode, Uri},
        response::IntoResponse,
        routing::any,
    };
    use std::time::Duration;
    use tokio::{net::TcpListener, sync::Notify, time::timeout};

    let abort_started = Arc::new(Notify::new());
    let abort_release = Arc::new(Notify::new());
    let router = Router::new().fallback(any({
        let abort_started = Arc::clone(&abort_started);
        let abort_release = Arc::clone(&abort_release);
        move |method: Method, uri: Uri, body: Bytes| async move {
            match (method, uri.query()) {
                (Method::POST, Some("uploads=")) => (
                    StatusCode::OK,
                    "<InitiateMultipartUploadResult><UploadId>upload-id</UploadId></InitiateMultipartUploadResult>",
                ),
                (Method::PUT, Some("partNumber=1&uploadId=upload-id")) => {
                    assert_eq!(body.as_ref(), b"last part");
                    if completing {
                        return (StatusCode::OK, [("etag", "\"fixture\"")]).into_response();
                    }
                    (StatusCode::FORBIDDEN, "")
                }
                (Method::POST, Some("uploadId=upload-id")) if completing => (StatusCode::FORBIDDEN, ""),
                (Method::DELETE, Some("uploadId=upload-id")) => {
                    abort_started.notify_one();
                    abort_release.notified().await;
                    (StatusCode::NO_CONTENT, "")
                }
                _ => panic!("unexpected multipart request"),
            }.into_response()
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name("test-bucket")
            .with_region("us-east-1")
            .with_allow_http(true)
            .with_skip_signature(true),
    )
    .unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let input = stream::iter([Ok(Bytes::from_static(b"last part"))]).boxed();
    let mut stage = Box::pin(catalog.stage(input));
    timeout(Duration::from_secs(10), async {
        tokio::select! {
            biased;
            result = &mut stage => panic!("stage returned before abort: {:?}", result.err()),
            () = abort_started.notified() => {}
        }
        assert!(futures_util::poll!(&mut stage).is_pending());
        abort_release.notify_one();
        assert!(matches!(stage.await, Err(Error::Unavailable)));
    })
    .await
    .unwrap();
    let (state, sweep_pending): (String, bool) =
        sqlx::query_as("SELECT state, sweep_pending FROM fhost.generations")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "pending");
    assert_eq!(sweep_pending, completing);
    server.abort();
}

#[tokio::test]
async fn s3_version_metadata_blocks_verification_and_key_delete() {
    use axum::{
        Router,
        http::{Method, StatusCode},
        routing::any,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let deletes = Arc::new(AtomicUsize::new(0));
    let router = Router::new().fallback(any({
        let deletes = deletes.clone();
        move |method: Method| async move {
            if method == Method::DELETE {
                deletes.fetch_add(1, Ordering::Relaxed);
            }
            (
                StatusCode::OK,
                [
                    ("x-amz-version-id", "null"),
                    ("etag", "\"fixture\""),
                    ("last-modified", "Wed, 23 Dec 2026 00:00:00 GMT"),
                ],
                "abc",
            )
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name("test-bucket")
            .with_region("us-east-1")
            .with_disable_bulk_delete(true)
            .with_allow_http(true)
            .with_skip_signature(true),
    )
    .unwrap();
    let id = Uuid::new_v4();
    let verified = store.verify(id, 3, Sha256::digest(b"abc").into()).await;
    let deleted = store.delete(id).await;
    server.abort();
    assert_eq!(verified, Err(StoreError::Integrity));
    assert_eq!(deleted, Err(StoreError::Integrity));
    assert_eq!(deletes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn s3_delete_distinguishes_missing_from_denied_head() {
    use axum::{
        Router,
        extract::Path,
        http::{Method, StatusCode},
        routing::any,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let missing = Uuid::new_v4();
    let denied = Uuid::new_v4();
    let heads = Arc::new(AtomicUsize::new(0));
    let deletes = Arc::new(AtomicUsize::new(0));
    let router = Router::new().route(
        "/test-bucket/private/{id}",
        any({
            let heads = heads.clone();
            let deletes = deletes.clone();
            move |method: Method, Path(id): Path<String>| async move {
                match method {
                    Method::HEAD => {
                        heads.fetch_add(1, Ordering::Relaxed);
                        match Uuid::parse_str(&id).ok() {
                            Some(id) if id == missing => StatusCode::NOT_FOUND,
                            Some(id) if id == denied => StatusCode::FORBIDDEN,
                            _ => StatusCode::BAD_REQUEST,
                        }
                    }
                    Method::DELETE => {
                        deletes.fetch_add(1, Ordering::Relaxed);
                        StatusCode::NO_CONTENT
                    }
                    _ => StatusCode::METHOD_NOT_ALLOWED,
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name("test-bucket")
            .with_region("us-east-1")
            .with_disable_bulk_delete(true)
            .with_allow_http(true)
            .with_skip_signature(true),
    )
    .unwrap();
    let absent = store.delete(missing).await;
    let forbidden = store.delete(denied).await;
    server.abort();
    assert_eq!(absent, Ok(()));
    assert_eq!(forbidden, Err(StoreError::Unavailable));
    assert_eq!(heads.load(Ordering::Relaxed), 2);
    assert_eq!(deletes.load(Ordering::Relaxed), 0);
}
