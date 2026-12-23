mod support;

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::ops::Range;
use support::{S3Fixture, WAIT};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, SeekFrom},
    sync::oneshot,
    time::timeout,
};
use uuid::Uuid;
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Error, Limits, Link, Staged},
    retention::Retention,
    storage::{ByteStream, Scratch, Store, StoreError},
};

const PART: u64 = 8 * 1024 * 1024;
const EXACT: u64 = PART + 2;

fn generated(size: u64) -> ByteStream {
    let chunk = Bytes::from(vec![b'a'; 256 * 1024]);
    stream::unfold((size, chunk), |(remaining, chunk)| async move {
        let count = remaining.min(chunk.len() as u64);
        (count > 0).then(|| {
            (
                Ok(chunk.slice(..count as usize)),
                (remaining - count, chunk),
            )
        })
    })
    .boxed()
}

fn fixture_bytes() -> ByteStream {
    generated(PART)
        .chain(stream::iter([Ok(Bytes::from_static(b"bc"))]))
        .boxed()
}

async fn publish(catalog: &Catalog, staged: Staged, name: &str) -> Link {
    catalog
        .publish(
            staged,
            CanonicalName::new(name, ".bin"),
            ByteKind::Binary,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap()
}

fn path(link: &Link) -> String {
    format!("{}{}", link.id, link.extension)
}

async fn current(pool: &PgPool) -> Uuid {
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

async fn bytes(catalog: &Catalog, link: &Link, range: Range<u64>) -> Vec<u8> {
    let opened = catalog.open(&path(link), Some(range)).await.unwrap();
    assert_eq!(opened.size, EXACT);
    opened
        .stream
        .try_fold(Vec::new(), |mut out, chunk| async move {
            out.extend_from_slice(&chunk);
            Ok(out)
        })
        .await
        .unwrap()
}

async fn absent(store: &Store, id: Uuid) {
    assert_eq!(store.range(id, 0..1).await.err(), Some(StoreError::Absent));
}

async fn multipart_recovery(
    pool: &PgPool,
    catalog: &Catalog,
    store: &Store,
    fixture: Option<&S3Fixture>,
) {
    assert_eq!(catalog.stage(generated(0)).await.err(), Some(Error::Empty));
    assert_eq!(
        catalog.stage(generated(EXACT + 1)).await.err(),
        Some(Error::TooLarge)
    );
    let mut seen: Vec<Uuid> = sqlx::query_scalar("SELECT generation FROM fhost.generations")
        .fetch_all(pool)
        .await
        .unwrap();
    // Both stages are paused after one real part was accepted, before they can complete.
    for canceled in [false, true] {
        let (arrived, part_sent) = oneshot::channel();
        let (signal_error, error) = oneshot::channel();
        let input = generated(PART).chain(stream::once(async move {
            arrived.send(()).unwrap();
            error.await.unwrap();
            Err(StoreError::Unavailable)
        }));
        let mut writing = Box::pin(catalog.stage(input.boxed()));
        timeout(WAIT, async {
            tokio::select! {
                result = &mut writing => panic!("stage stopped before the part: {:?}", result.err()),
                result = part_sent => result.unwrap(),
            }
        })
        .await
        .unwrap();
        let id = sqlx::query_scalar(
            "SELECT generation FROM fhost.generations WHERE state = 'pending' AND generation <> ALL($1)",
        )
        .bind(&seen)
        .fetch_one(pool)
        .await
        .unwrap();
        seen.push(id);
        if let Some(fixture) = fixture {
            assert!(fixture.has_upload(id));
        }
        if canceled {
            drop(writing);
        } else {
            signal_error.send(()).unwrap();
            assert_eq!(writing.await.err(), Some(Error::Input));
            if let Some(fixture) = fixture {
                assert!(
                    !fixture.has_upload(id),
                    "signaled failure left an incomplete upload"
                );
            }
        }
        absent(store, id).await;
    }
    // Cancellation after multipart completion must also leave a reclaimable key.
    drop(catalog.stage(fixture_bytes()).await.unwrap());
    let abandoned: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() RETURNING generation",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(abandoned.len(), 5);
    let verified = *abandoned.iter().find(|id| !seen.contains(id)).unwrap();
    assert!(store.range(verified, 0..1).await.is_ok());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM fhost.links")
            .fetch_one(pool)
            .await
            .unwrap(),
        0
    );
    for _ in &abandoned {
        assert!(catalog.reconcile_one().await.unwrap());
    }
    assert!(!catalog.reconcile_one().await.unwrap());
    for id in abandoned {
        absent(store, id).await;
    }
}

async fn backend_contract(pool: PgPool, store: Store, fixture: Option<&S3Fixture>) {
    let catalog = Catalog::new(
        pool.clone(),
        store.clone(),
        Limits {
            bytes: EXACT,
            ..Limits::default()
        },
    )
    .unwrap();
    multipart_recovery(&pool, &catalog, &store, fixture).await;

    let staged = catalog.stage(fixture_bytes()).await.unwrap();
    assert_eq!(staged.size(), EXACT);
    let first = publish(&catalog, staged, "first").await;
    let original = current(&pool).await;
    if let Some(fixture) = fixture {
        fixture.assert_private(original);
    }
    let alias = publish(
        &catalog,
        catalog.stage(fixture_bytes()).await.unwrap(),
        "alias",
    )
    .await;
    assert_ne!(first.id, alias.id);
    assert_eq!(current(&pool).await, original);
    let duplicate =
        sqlx::query_scalar("SELECT generation FROM fhost.generations WHERE state = 'deleting'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(catalog.reconcile_one().await.unwrap());
    absent(&store, duplicate).await;
    assert!(!catalog.reconcile_one().await.unwrap());

    let scratch_root = tempfile::tempdir().unwrap();
    let opened = catalog.open(&path(&first), None).await.unwrap();
    let mut scratch = Scratch::materialize(scratch_root.path(), opened.stream, EXACT)
        .await
        .unwrap();
    let file = scratch.file_mut();
    let mut buffer = [0; 32 * 1024];
    for _ in 0..PART / buffer.len() as u64 {
        file.read_exact(&mut buffer).await.unwrap();
        assert!(buffer.iter().all(|&byte| byte == b'a'));
    }
    assert_eq!(file.read_u8().await.unwrap(), b'b');
    assert_eq!(file.read_u8().await.unwrap(), b'c');
    assert_eq!(file.read(&mut buffer).await.unwrap(), 0);
    file.seek(SeekFrom::End(-3)).await.unwrap();
    file.read_exact(&mut buffer[..3]).await.unwrap();
    assert_eq!(&buffer[..3], b"abc");
    drop(scratch);
    let opened = catalog.open(&path(&first), None).await.unwrap();
    assert!(matches!(
        Scratch::materialize(scratch_root.path(), opened.stream, EXACT - 1).await,
        Err(StoreError::TooLarge)
    ));
    assert_eq!(scratch_root.path().read_dir().unwrap().count(), 0);
    assert_eq!(bytes(&catalog, &first, PART - 1..EXACT).await, b"abc");
    assert_eq!(
        catalog.open(&path(&first), Some(EXACT..EXACT)).await.err(),
        Some(Error::Unsatisfiable { size: EXACT })
    );

    expire(&pool, &first).await;
    assert_eq!(
        catalog.open(&path(&first), None).await.err(),
        Some(Error::NotFound)
    );
    assert!(!catalog.reconcile_one().await.unwrap());
    assert_eq!(bytes(&catalog, &alias, PART..EXACT).await, b"bc");
    expire(&pool, &alias).await;
    assert!(catalog.reconcile_one().await.unwrap());
    absent(&store, original).await;

    let replacement = publish(
        &catalog,
        catalog.stage(fixture_bytes()).await.unwrap(),
        "replacement",
    )
    .await;
    assert_ne!(current(&pool).await, original);
    // Emulate late completion on the retired key after the replacement exists.
    let mut stale = store.begin(original).await.unwrap();
    stale.push(Bytes::from_static(b"late")).await.unwrap();
    stale
        .finish(4, Sha256::digest(b"late").into())
        .await
        .unwrap();
    assert!(!catalog.reconcile_one().await.unwrap());
    sqlx::query(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE generation = $1",
    )
    .bind(original)
    .execute(&pool)
    .await
    .unwrap();
    assert!(catalog.reconcile_one().await.unwrap());
    absent(&store, original).await;
    assert_eq!(bytes(&catalog, &replacement, PART - 1..EXACT).await, b"abc");
    expire(&pool, &replacement).await;
    let newest = current(&pool).await;
    assert!(catalog.reconcile_one().await.unwrap());
    absent(&store, newest).await;
    assert!(!catalog.reconcile_one().await.unwrap());
}

#[sqlx::test]
async fn local_backend_contract(pool: PgPool) {
    let root = tempfile::tempdir().unwrap();
    backend_contract(pool, Store::local(root.path()).unwrap(), None).await;
    assert_eq!(root.path().join("private").read_dir().unwrap().count(), 0);
}

#[sqlx::test]
#[ignore = "requires the private fixture from tests/storage-s3.sh"]
async fn s3_backend_contract(pool: PgPool) {
    let fixture = S3Fixture::from_env();
    backend_contract(pool, fixture.store(), Some(&fixture)).await;
}

// The generator retains one 256 KiB allocation; Linux VmHWM samples the test process only.
async fn memory_contract(pool: PgPool, store: Store) {
    let mut limits = Limits::default();
    let size = if std::env::var_os("STORAGE_MEMORY_BASELINE").is_some() {
        limits.bytes = 16 * 1024 * 1024;
        limits.bytes
    } else {
        512 * 1024 * 1024
    };
    let catalog = Catalog::new(pool.clone(), store, limits).unwrap();
    assert_eq!(catalog.stage(generated(size)).await.unwrap().size(), size);
    assert_eq!(
        catalog.stage(generated(size + 1)).await.err(),
        Some(Error::TooLarge)
    );
    sqlx::query("UPDATE fhost.generations SET lease_until = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(catalog.reconcile_one().await.unwrap());
    assert!(!catalog.reconcile_one().await.unwrap());
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .unwrap();
    let kib: u64 = peak.split_whitespace().next().unwrap().parse().unwrap();
    println!(
        "stream bytes: {size}, overflow bytes: {}, process peak RSS: {kib} KiB",
        size + 1
    );
    assert!(kib < 128 * 1024, "peak RSS exceeded 128 MiB");
}

#[sqlx::test]
#[ignore = "Linux memory measurement; see CONTRIBUTING.md"]
async fn local_stream_memory(pool: PgPool) {
    let root = tempfile::tempdir().unwrap();
    memory_contract(pool, Store::local(root.path()).unwrap()).await;
}

#[sqlx::test]
#[ignore = "Linux memory measurement with private fixture; see CONTRIBUTING.md"]
async fn s3_stream_memory(pool: PgPool) {
    memory_contract(pool, S3Fixture::from_env().store()).await;
}
