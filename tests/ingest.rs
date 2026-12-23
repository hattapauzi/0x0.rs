mod support;

use std::{borrow::Cow, future, path::Path, time::Duration};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::{PgConnection, PgPool, migrate::Migrator};
use support::{WAIT, catalog, session};
use tokio::{sync::oneshot, time::timeout};
use zero_host::{
    catalog::{Error, Limits},
    storage::{ByteStream, StoreError},
};

static MIGRATOR: Migrator = sqlx::migrate!();

fn chunks(parts: &[&'static [u8]]) -> ByteStream {
    stream::iter(
        parts
            .iter()
            .copied()
            .map(|part| Ok(Bytes::from_static(part)))
            .collect::<Vec<_>>(),
    )
    .boxed()
}

#[sqlx::test]
async fn stream_limits(pool: PgPool) {
    let (root, catalog) = catalog(
        &pool,
        Limits {
            bytes: 3,
            ..Limits::default()
        },
    );
    assert_eq!(
        catalog
            .stage(chunks(&[b"a", b"", b"bc"]))
            .await
            .unwrap()
            .size(),
        3
    );
    assert!(matches!(
        catalog.stage(chunks(&[b""])).await,
        Err(Error::Empty)
    ));
    assert!(matches!(
        catalog.stage(chunks(&[b"abc", b"d"])).await,
        Err(Error::TooLarge)
    ));
    let oversize = chunks(&[b"abcd"])
        .chain(stream::poll_fn(|_| panic!("polled after overflow")))
        .boxed();
    assert!(matches!(
        catalog.stage(oversize).await,
        Err(Error::TooLarge)
    ));
    let objects = root.path().join("private");
    assert_eq!(objects.read_dir().unwrap().count(), 1);
    assert_recoverable(root.path(), &mut session(&pool).await).await;
}

#[sqlx::test]
async fn stage_is_private(pool: PgPool) {
    let (root, catalog) = catalog(
        &pool,
        Limits {
            total: WAIT,
            ..Limits::default()
        },
    );
    let mut observer = session(&pool).await;
    let (polled, seen) = oneshot::channel();
    let (send, receive) = oneshot::channel();
    let input = stream::once(async {
        polled.send(()).unwrap();
        receive.await.unwrap();
        Ok(Bytes::from_static(b"abc"))
    })
    .boxed();
    let (staged, pending_deadline) = timeout(WAIT, async {
        tokio::join!(catalog.stage(input), async {
            seen.await.unwrap();
            let (state, no_metadata, active, deadline) = sqlx::query_as::<_, (String, bool, bool, String)>(
                "SELECT state, digest IS NULL AND size IS NULL, lease_until > clock_timestamp(), lease_until::text FROM fhost.generations"
            ).fetch_one(&mut observer).await.unwrap();
            assert_eq!((state.as_str(), no_metadata, active), ("pending", true, true));
            send.send(()).unwrap();
            deadline
        })
    }).await.unwrap();
    let staged = staged.unwrap();
    assert_eq!(staged.size(), 3);
    assert_eq!(
        staged.digest(),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );
    let (state, key, digest, size, active) = sqlx::query_as::<_, (String, String, Vec<u8>, i64, bool)>(
        "SELECT state, storage_key, digest, size, lease_until > $1::text::timestamptz FROM fhost.generations"
    ).bind(pending_deadline).fetch_one(&mut observer).await.unwrap();
    assert_eq!(
        (state.as_str(), digest.as_slice(), size, active),
        ("verified", staged.digest().as_slice(), 3, true)
    );
    assert_eq!(std::fs::read(root.path().join(key)).unwrap(), b"abc");
    assert_recoverable(root.path(), &mut observer).await;
}

#[sqlx::test]
async fn interrupted_stage(pool: PgPool) {
    let (root, idle_catalog) = catalog(
        &pool,
        Limits {
            idle: Duration::from_millis(500),
            ..Limits::default()
        },
    );
    let mut observer = session(&pool).await;
    let input = chunks(&[b"abc"])
        .chain(stream::once(async { Err(StoreError::Unavailable) }))
        .boxed();
    assert!(matches!(idle_catalog.stage(input).await, Err(Error::Input)));
    assert!(matches!(
        timeout(WAIT, idle_catalog.stage(stream::pending().boxed()))
            .await
            .unwrap(),
        Err(Error::Timeout)
    ));

    assert_recoverable(root.path(), &mut observer).await;

    let (root, total_catalog) = catalog(
        &pool,
        Limits {
            total: Duration::from_millis(900),
            ..Limits::default()
        },
    );
    let polls = std::cell::Cell::new(0);
    let count = &polls;
    // Keep making progress faster than the idle deadline without ever sending EOF.
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let input = stream::poll_fn(move |cx| rx.poll_recv(cx)).boxed();
    let (result, ()) = timeout(WAIT, async {
        tokio::join!(total_catalog.stage(input), async {
            let mut ticker = tokio::time::interval(Duration::from_millis(25));
            loop {
                ticker.tick().await;
                if tx.send(Ok(Bytes::from_static(b"x"))).await.is_err() {
                    break;
                }
                count.set(count.get() + 1);
            }
        })
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(Error::Timeout)));
    assert!(polls.into_inner() > 2);

    assert_recoverable(root.path(), &mut observer).await;

    let (root, catalog) = catalog(&pool, Limits::default());
    let (polled, seen) = oneshot::channel();
    let input = stream::once(async { Ok(Bytes::from(vec![1; 9 * 1024 * 1024])) })
        .chain(stream::once(async {
            polled.send(()).unwrap();
            future::pending().await
        }))
        .boxed();
    let mut stage = Box::pin(catalog.stage(input));
    timeout(WAIT, async {
        tokio::select! {
            result = &mut stage => panic!("stalled stage returned: {:?}", result.err()),
            result = seen => result.unwrap(),
        }
    })
    .await
    .unwrap();
    drop(stage);
    assert_recoverable(root.path(), &mut observer).await;

    let (polled, seen) = oneshot::channel();
    let (send, receive) = oneshot::channel();
    let input = chunks(&[b"abc"])
        .chain(stream::once(async {
            polled.send(()).unwrap();
            receive.await.unwrap();
            Ok(Bytes::new())
        }))
        .boxed();
    let (staged, ()) = timeout(WAIT, async {
        tokio::join!(catalog.stage(input), async {
            seen.await.unwrap();
            assert!(sqlx::query("UPDATE fhost.generations SET lease_until = clock_timestamp() - interval '1 second' WHERE state = 'pending' AND lease_until > clock_timestamp()")
                .execute(&mut observer).await.unwrap().rows_affected() > 0);
            send.send(()).unwrap();
        })
    }).await.unwrap();
    assert!(matches!(staged, Err(Error::Stale)));
    assert_recoverable(root.path(), &mut observer).await;
}

async fn assert_recoverable(root: &Path, observer: &mut PgConnection) {
    let rows = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT state, storage_key, isfinite(lease_until) FROM fhost.generations",
    )
    .fetch_all(observer)
    .await
    .unwrap();
    assert!(
        rows.iter()
            .all(|(state, _, finite)| matches!(state.as_str(), "pending" | "verified") && *finite)
    );
    for entry in root.join("private").read_dir().unwrap() {
        let entry = entry.unwrap();
        assert!(
            rows.iter()
                .any(|(_, key, _)| root.join(key) == entry.path()),
            "untracked partial object"
        );
    }
}

#[sqlx::test(migrations = false)]
async fn upgrades_v01(pool: PgPool) {
    let mut conn = session(&pool).await;
    sqlx::query("SET search_path TO public")
        .execute(&mut conn)
        .await
        .unwrap();
    let v01 = Migrator {
        migrations: Cow::Borrowed(&MIGRATOR.migrations[..1]),
        ..Migrator::DEFAULT
    };
    v01.run(&mut conn).await.unwrap();
    assert!(
        sqlx::query("SELECT 1 FROM fhost.generations")
            .execute(&mut conn)
            .await
            .is_err()
    );
    MIGRATOR.run(&mut conn).await.unwrap();
    let (_root, catalog) = catalog(&pool, Limits::default());
    assert_eq!(catalog.stage(chunks(&[b"x"])).await.unwrap().size(), 1);
}

#[sqlx::test(migrations = false)]
async fn simultaneous_fresh_migration(pool: PgPool) {
    let mut a = session(&pool).await;
    let mut b = session(&pool).await;
    sqlx::query("SET search_path TO public")
        .execute(&mut a)
        .await
        .unwrap();
    sqlx::query("SET search_path TO public")
        .execute(&mut b)
        .await
        .unwrap();
    let (a, b) = timeout(WAIT, async {
        tokio::join!(MIGRATOR.run(&mut a), MIGRATOR.run(&mut b))
    })
    .await
    .unwrap();
    a.unwrap();
    b.unwrap();
    let count =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM public._sqlx_migrations WHERE success")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, MIGRATOR.iter().count() as i64);
    let (_root, catalog) = catalog(&pool, Limits::default());
    assert_eq!(catalog.stage(chunks(&[b"x"])).await.unwrap().size(), 1);
}

#[sqlx::test]
async fn confirmed_abort_needs_no_recurring_sweep(pool: PgPool) {
    let (_root, catalog) = catalog(
        &pool,
        Limits {
            bytes: 3,
            ..Limits::default()
        },
    );
    assert!(matches!(
        catalog.stage(chunks(&[])).await,
        Err(Error::Empty)
    ));
    assert!(matches!(
        catalog.stage(chunks(&[b"abcd"])).await,
        Err(Error::TooLarge)
    ));
    for _ in 0..2 {
        sqlx::query("UPDATE fhost.generations SET lease_until = clock_timestamp()")
            .execute(&pool)
            .await
            .unwrap();
        while catalog.reconcile_one().await.unwrap() {}
    }
    sqlx::query("UPDATE fhost.generations SET lease_until = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();
    assert!(!catalog.reconcile_one().await.unwrap());
    let retired: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.generations WHERE state = 'absent' AND NOT sweep_pending",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(retired, 2);
}
