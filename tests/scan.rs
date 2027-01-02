mod support;

use std::{
    future::Future,
    net::SocketAddr,
    os::fd::AsRawFd,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use sqlx::{
    Connection, PgConnection, PgPool,
    types::chrono::{DateTime, Utc},
};
use support::{
    WAIT,
    replica::{ORIGIN, Replica, Site, database_url},
    session, wait_for_blocker,
};
use uuid::Uuid;

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener, UnixStream},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use zero_host::{
    catalog::{Action, ByteKind, CanonicalName, Catalog, Error, Limits, Link, ScanGate},
    jobs::{JobError, JobKind, Maintenance, Ran, enqueue},
    limits::{LimitConfig, Limiter},
    retention::Retention,
    scan::{ScanError, Scanner, Verdict},
    staff::{AuditReason, Secret, Staff},
    storage::{ByteStream, StoreError},
};

const MAX: u64 = 512 * 1024 * 1024;

/// A daemon on a real socket that serves one connection.
fn fake<F, Fut, T>(serve: F) -> (TempDir, Scanner, JoinHandle<T>)
where
    F: FnOnce(UnixStream) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send,
    T: Send + 'static,
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("clamd.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move { serve(listener.accept().await.unwrap().0).await });
    (dir, Scanner::new(path, MAX), task)
}

/// Read one `zINSTREAM` request up to its terminator, or as far as the client got.
async fn instream(stream: &mut UnixStream) -> (Vec<u8>, bool) {
    let mut command = [0; 10];
    if stream.read_exact(&mut command).await.is_err() {
        return (Vec::new(), false);
    }
    assert_eq!(&command, b"zINSTREAM\0");
    chunks(stream).await
}

/// The chunks that follow the command.
async fn chunks(stream: &mut UnixStream) -> (Vec<u8>, bool) {
    let mut body = Vec::new();
    loop {
        let Ok(length) = stream.read_u32().await else {
            return (body, false);
        };
        if length == 0 {
            return (body, true);
        }
        let start = body.len();
        body.resize(start + length as usize, 0);
        if stream.read_exact(&mut body[start..]).await.is_err() {
            return (body, false);
        }
    }
}

fn answering(reply: &[u8]) -> (TempDir, Scanner, JoinHandle<(Vec<u8>, bool)>) {
    let reply = reply.to_vec();
    fake(|mut stream| async move {
        let got = instream(&mut stream).await;
        // The client may already have given up.
        let _ = stream.write_all(&reply).await;
        got
    })
}

fn source(chunks: &[&[u8]]) -> ByteStream {
    let chunks: Vec<_> = chunks
        .iter()
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    stream::iter(chunks).boxed()
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

async fn scan(scanner: &Scanner, bytes: &[u8]) -> Result<Verdict, ScanError> {
    scanner
        .scan(source(&[bytes]), bytes.len() as u64, sha(bytes))
        .await
}

async fn reply_to(reply: &[u8]) -> Result<Verdict, ScanError> {
    let (_dir, scanner, _daemon) = answering(reply);
    scan(&scanner, b"payload").await
}

#[tokio::test]
async fn clean() {
    let (_dir, scanner, daemon) = answering(b"stream: OK\0");
    let big = vec![7; 1 << 20];
    let whole = [b"ab".as_slice(), &big].concat();
    // An empty chunk must not reach the daemon as the terminator.
    let bytes = source(&[b"", b"ab", b"", &big, b""]);
    assert_eq!(
        scanner.scan(bytes, whole.len() as u64, sha(&whole)).await,
        Ok(Verdict::Clean)
    );
    assert_eq!(daemon.await.unwrap(), (whole, true));
}

#[tokio::test]
async fn infected() {
    assert_eq!(
        reply_to(b"stream: Eicar-Signature FOUND\0").await,
        Ok(Verdict::Infected("Eicar-Signature".into()))
    );
}

#[tokio::test]
async fn limit_replies_are_not_malware() {
    let replies: [&[u8]; 3] = [
        b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0",
        b"stream: Heuristics.Limits.Exceeded FOUND\0",
        b"INSTREAM size limit exceeded. ERROR\0",
    ];
    for reply in replies {
        assert_eq!(reply_to(reply).await, Err(ScanError::Limit));
    }

    // The daemon answers and closes while the client is still sending.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 1024]).await.unwrap();
        stream
            .write_all(b"INSTREAM size limit exceeded. ERROR\0")
            .await
            .unwrap();
    });
    assert_eq!(
        scan(&scanner, &vec![0; 4 << 20]).await,
        Err(ScanError::Limit)
    );

    // Too large for the configured cap: the daemon is not contacted.
    let scanner = Scanner::new(PathBuf::from("/nonexistent/clamd.sock"), 6);
    assert_eq!(scan(&scanner, b"payload").await, Err(ScanError::Limit));
}

#[tokio::test]
async fn early_answer_is_never_clean() {
    let cases: [(&[u8], Result<Verdict, ScanError>); 2] = [
        (b"stream: OK\0", Err(ScanError::Unavailable)),
        (b"stream: X FOUND\0", Ok(Verdict::Infected("X".into()))),
    ];
    for (reply, expected) in cases {
        // Answers first, then reads everything the client has to say.
        let (_dir, scanner, _daemon) = fake(move |mut stream| async move {
            stream.write_all(reply).await.unwrap();
            stream.shutdown().await.unwrap();
            instream(&mut stream).await;
        });
        assert_eq!(scan(&scanner, &vec![0; 4 << 20]).await, expected);

        // Closes early without reading the rest.
        let (_dir, scanner, _daemon) = fake(move |mut stream| async move {
            stream.read_exact(&mut [0; 1024]).await.unwrap();
            stream.write_all(reply).await.unwrap();
        });
        assert_eq!(scan(&scanner, &vec![0; 4 << 20]).await, expected);
    }
}

#[tokio::test]
async fn reset_after_ok_is_unavailable() {
    // Reads all but the terminator, waits for it, answers and drops it unread.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 10 + 4 + 7]).await.unwrap();
        let mut end = [0u8; 4];
        // SAFETY: the descriptor is open and the buffer holds four bytes.
        while unsafe {
            libc::recv(
                stream.as_raw_fd(),
                end.as_mut_ptr().cast(),
                4,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        } != 4
        {
            tokio::task::yield_now().await;
        }
        stream.write_all(b"stream: OK\0").await.unwrap();
    });
    assert_eq!(
        scan(&scanner, b"payload").await,
        Err(ScanError::Unavailable)
    );
}

#[tokio::test]
async fn cut_off_is_unavailable() {
    // No answer after part of the stream, or after all of it.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 1024]).await.unwrap();
    });
    assert_eq!(
        scan(&scanner, &vec![0; 4 << 20]).await,
        Err(ScanError::Unavailable)
    );
    assert_eq!(reply_to(b"").await, Err(ScanError::Unavailable));
    assert_eq!(reply_to(b"stream: OK").await, Err(ScanError::Unavailable));

    let scanner = Scanner::new(PathBuf::from("/nonexistent/clamd.sock"), MAX);
    assert_eq!(scan(&scanner, b"x").await, Err(ScanError::Unreachable));
    assert_eq!(scanner.engine().await.err(), Some(ScanError::Unavailable));
    assert_eq!(scan(&scanner, b"").await, Err(ScanError::Source));
}

#[tokio::test]
async fn unknown_and_extra_replies_are_unavailable() {
    let long = [b"stream: ".as_slice(), &[b'a'; 5000], b" FOUND\0"].concat();
    let replies: [&[u8]; 12] = [
        b"stream: OK\0\0",
        b"stream: OK\0x",
        b"stream: OK\0stream: X FOUND\0",
        b"stream: OK\n\0",
        b"stream: ok\0",
        b"OK\0",
        b"stream: OK \0",
        b"1: stream: OK\0",
        b"stream: Can't allocate memory ERROR\0",
        b"INSTREAM size limit exceeded. ERROR \0",
        b"stream: FOUND\0",
        &long,
    ];
    for reply in replies {
        assert_eq!(
            reply_to(reply).await,
            Err(ScanError::Unavailable),
            "{}",
            String::from_utf8_lossy(reply)
        );
    }
}

#[tokio::test]
async fn short_or_changed_source_is_never_clean() {
    let replies: [&[u8]; 3] = [
        b"stream: OK\0",
        b"stream: X FOUND\0",
        b"INSTREAM size limit exceeded. ERROR\0",
    ];
    let failing = || {
        stream::iter([
            Ok(Bytes::from_static(b"payload")),
            Err(StoreError::Unavailable),
        ])
        .boxed()
    };
    for reply in replies {
        for bytes in [
            source(&[b"payloa"]),
            source(&[b"payload", b"!"]),
            source(&[b"paylodd"]),
            source(&[]),
            failing(),
        ] {
            let (_dir, scanner, daemon) = answering(reply);
            assert_eq!(
                scanner.scan(bytes, 7, sha(b"payload")).await,
                Err(ScanError::Source)
            );
            // Nothing past the expected size is sent.
            assert!(daemon.await.unwrap().0.len() <= 7);
        }
    }

    // The daemon closes early, and the unsent rest turns out wrong.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 1024]).await.unwrap();
        stream.write_all(b"stream: X FOUND\0").await.unwrap();
    });
    let big = vec![0; 4 << 20];
    assert_eq!(
        scanner
            .scan(source(&[&big]), big.len() as u64, sha(b"other"))
            .await,
        Err(ScanError::Source)
    );
}

#[tokio::test(start_paused = true)]
async fn slow_daemon_times_out() {
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        instream(&mut stream).await;
        std::future::pending::<()>().await;
    });
    let start = tokio::time::Instant::now();
    assert_eq!(scan(&scanner, b"x").await, Err(ScanError::Unavailable));
    assert_eq!(start.elapsed().as_secs(), 280);

    let (_dir, scanner, _daemon) = fake(|stream| async move {
        // Named inside the block, so that the socket stays open.
        let _open = stream;
        std::future::pending::<()>().await;
    });
    let start = tokio::time::Instant::now();
    assert_eq!(scanner.engine().await.err(), Some(ScanError::Unavailable));
    assert_eq!(start.elapsed().as_secs(), 10);
}

#[tokio::test(start_paused = true)]
async fn daemon_that_stops_reading_times_out() {
    let (_dir, scanner, _daemon) = fake(|stream| async move {
        // Named inside the block, so that the socket stays open.
        let _open = stream;
        std::future::pending::<()>().await;
    });
    let start = tokio::time::Instant::now();
    assert_eq!(
        scan(&scanner, &vec![0; 4 << 20]).await,
        Err(ScanError::Unavailable)
    );
    assert_eq!(start.elapsed().as_secs(), 280);
}

#[tokio::test(start_paused = true)]
async fn trickled_reply_times_out() {
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        instream(&mut stream).await;
        for byte in b"stream: OK\0" {
            tokio::time::sleep(Duration::from_secs(100)).await;
            let _ = stream.write_all(&[*byte]).await;
        }
    });
    let start = tokio::time::Instant::now();
    assert_eq!(scan(&scanner, b"x").await, Err(ScanError::Unavailable));
    assert_eq!(start.elapsed().as_secs(), 280);
}

#[tokio::test]
async fn odd_detection_names_are_unnamed() {
    let max = "a".repeat(128);
    let named = format!("stream: {max} FOUND\0");
    assert_eq!(
        reply_to(named.as_bytes()).await,
        Ok(Verdict::Infected(max.clone()))
    );
    assert_eq!(
        reply_to(b"stream: Win.Test_1:a/b+c-d FOUND\0").await,
        Ok(Verdict::Infected("Win.Test_1:a/b+c-d".into()))
    );
    let long = format!("stream: {max}a FOUND\0");
    let replies: [&[u8]; 5] = [
        long.as_bytes(),
        b"stream:  FOUND\0",
        b"stream: two words FOUND\0",
        b"stream: \xff\xfe FOUND\0",
        b"stream: OK\nstream: <x> FOUND\0",
    ];
    for reply in replies {
        assert_eq!(
            reply_to(reply).await,
            Ok(Verdict::Infected("unnamed".into()))
        );
    }
}

async fn engine_from(reply: &'static [u8]) -> Result<(String, u32, String), ScanError> {
    let (_dir, scanner, _daemon) = fake(move |mut stream| async move {
        let mut command = [0; 9];
        stream.read_exact(&mut command).await.unwrap();
        assert_eq!(&command, b"zVERSION\0");
        stream.write_all(reply).await.unwrap();
    });
    let engine = scanner.engine().await?;
    Ok((
        engine.version,
        engine.signatures,
        engine.signed_at.to_rfc3339(),
    ))
}

#[tokio::test]
async fn version_must_parse() {
    assert_eq!(
        engine_from(b"ClamAV 1.5.5/28218/Mon Dec 21 06:25:47 2026\0").await,
        Ok(("1.5.5".into(), 28218, "2026-12-21T06:25:47+00:00".into()))
    );
    // ctime pads single-digit days with a space.
    assert_eq!(
        engine_from(b"ClamAV 1.5.5/28218/Tue Dec  1 06:25:47 2026\0").await,
        Ok(("1.5.5".into(), 28218, "2026-12-01T06:25:47+00:00".into()))
    );
    let bad: [&[u8]; 9] = [
        // No signature database loaded.
        b"ClamAV 1.5.5\0",
        b"ClamAV 1.5.5/28218/Mon Dec 21 06:25:47 2026",
        b"ClamAV 1.5.5/28218/Mon Dec 21 06:25:47 2026\0x",
        b"ClamAV 1.5.5/x/Mon Dec 21 06:25:47 2026\0",
        b"ClamAV 1.5.5/+1/Mon Dec 21 06:25:47 2026\0",
        b"ClamAV 1.5.5/28218/yesterday\0",
        b"ClamAV /28218/Mon Dec 21 06:25:47 2026\0",
        b"PONG\0",
        b"",
    ];
    for reply in bad {
        assert_eq!(engine_from(reply).await, Err(ScanError::Unavailable));
    }
}

// The tests below need the pinned daemon: run `bash tests/clamd.sh`.

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).expect("run tests/clamd.sh"))
}

fn real() -> Scanner {
    // Above the daemon's limits, so that the daemon is the one to refuse.
    Scanner::new(env_path("CLAMD_TEST_SOCKET"), 2 * MAX)
}

fn zeros(size: u64) -> (impl Fn() -> ByteStream, [u8; 32]) {
    let block = Bytes::from(vec![0; 1 << 20]);
    let make = move || {
        let block = block.clone();
        let chunks = (0..size.div_ceil(1 << 20))
            .map(move |i| Ok(block.slice(..(size - (i << 20)).min(1 << 20) as usize)));
        stream::iter(chunks).boxed()
    };
    let mut hasher = Sha256::new();
    for i in 0..size.div_ceil(1 << 20) {
        hasher.update(vec![0; (size - (i << 20)).min(1 << 20) as usize]);
    }
    (make, hasher.finalize().into())
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_reports_its_engine() {
    let engine = real().engine().await.unwrap();
    assert_eq!(engine.version, "1.5.5");
    assert!(engine.signatures > 20_000);
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_finds_eicar() {
    // Split so that virus scanners flag neither this file nor the test binary.
    let eicar = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR",
        "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat();
    let zipped = std::fs::read(env_path("CLAMD_TEST_FIXTURES").join("eicar.zip")).unwrap();
    for bytes in [eicar.as_bytes(), &zipped] {
        let verdict = scan(&real(), bytes).await.unwrap();
        assert!(
            matches!(&verdict, Verdict::Infected(name) if name.contains("Eicar")),
            "{verdict:?}"
        );
    }
    assert_eq!(scan(&real(), b"hello").await, Ok(Verdict::Clean));
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_accepts_a_mismatched_link() {
    // A saved email whose link shows a bank's domain and leads elsewhere.
    let mail = concat!(
        "From: PayPal <service@paypal.com>\r\n",
        "To: someone@example.org\r\n",
        "Subject: Your account\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/html; charset=us-ascii\r\n",
        "\r\n",
        "<html><body><a href=\"http://login.example.net/verify\">",
        "https://www.paypal.com/signin</a></body></html>\r\n",
    );
    assert_eq!(scan(&real(), mail.as_bytes()).await, Ok(Verdict::Clean));
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_limits() {
    let (bytes, digest) = zeros(MAX);
    assert_eq!(real().scan(bytes(), MAX, digest).await, Ok(Verdict::Clean));
    let (bytes, digest) = zeros(MAX + 1);
    assert_eq!(
        real().scan(bytes(), MAX + 1, digest).await,
        Err(ScanError::Limit)
    );
    let bomb = std::fs::read(env_path("CLAMD_TEST_FIXTURES").join("bomb.zip")).unwrap();
    assert_eq!(scan(&real(), &bomb).await, Err(ScanError::Limit));
}

// The policy, the scan table and the trigger that holds older servers to them.

/// `0x0` with nothing but the database and `settings`, its exit code and output.
async fn zero(
    pool: &PgPool,
    args: &[&str],
    settings: &[(&str, &str)],
) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(args)
        .current_dir(dir.path())
        .env_clear()
        .env("DATABASE_URL", database_url(pool).await)
        .envs(settings.iter().copied())
        .kill_on_drop(true)
        .output();
    let output = timeout(WAIT, output).await.unwrap().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        output.status.code(),
        text(output.stdout),
        text(output.stderr),
    )
}

/// `policy apply`, which must succeed; what it printed.
async fn apply(pool: &PgPool, settings: &[(&str, &str)]) -> String {
    let (code, stdout, stderr) = zero(pool, &["policy", "apply"], settings).await;
    assert_eq!(code, Some(0), "{stderr}");
    stdout
}

async fn status(pool: &PgPool) -> (Option<i32>, String) {
    let (code, stdout, _) = zero(pool, &["policy", "status"], &[]).await;
    (code, stdout)
}

const REQUIRED: [(&str, &str); 1] = [("SCAN_VIRUS", "required")];
const OFF: [(&str, &str); 1] = [("SCAN_VIRUS", "off")];

async fn revisions(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM fhost.scan_policies")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Waits until `count` sessions of this database are queued behind a lock.
async fn blocked(pool: &PgPool, count: i64) {
    timeout(WAIT, async {
        while sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
        )
        .fetch_one(pool)
        .await
        .unwrap()
            < count
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

// The statements of the v0.5 publish path (`publish_attempt`), which knows no policy.

async fn v05_lock_digest(connection: &mut PgConnection, name: &str) {
    sqlx::query(
        "INSERT INTO fhost.payloads (digest, subject_id) VALUES ($1, $2)
         ON CONFLICT (digest) DO NOTHING",
    )
    .bind(sha(name.as_bytes()).as_slice())
    .bind(Uuid::new_v4())
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads WHERE digest = $1 FOR UPDATE")
        .bind(sha(name.as_bytes()).as_slice())
        .fetch_one(&mut *connection)
        .await
        .unwrap();
}

async fn v05_insert(connection: &mut PgConnection, name: &str) -> Result<(), sqlx::Error> {
    v05_lock_digest(connection, name).await;
    sqlx::query(
        "INSERT INTO fhost.links (id, subject_id, digest, extension, canonical_name, state, expires_at)
                 VALUES ($1, $2, $3, $4, $5, 'active', $6)",
    )
    .bind(name)
    .bind(Uuid::new_v4())
    .bind(sha(name.as_bytes()).as_slice())
    .bind(".txt")
    .bind(name)
    .bind(Some(Utc::now() + Duration::from_secs(86_400)))
    .execute(connection)
    .await
    .map(drop)
}

async fn v05_publish(pool: &PgPool, name: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await.unwrap();
    v05_insert(&mut tx, name).await?;
    tx.commit().await
}

async fn v05_extend(
    pool: &PgPool,
    id: &str,
    expires: Option<DateTime<Utc>>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE fhost.links SET expires_at = $2 WHERE id = $1")
        .bind(id)
        .bind(expires)
        .execute(pool)
        .await
        .map(drop)
}

/// The trigger's own SQLSTATE, which the upload gate tells apart from an outage.
fn refused(result: Result<(), sqlx::Error>) -> bool {
    match result {
        Ok(()) => false,
        Err(error) => {
            let code = error.as_database_error().and_then(|e| e.code());
            assert_eq!(code.as_deref(), Some("ZS001"), "{error}");
            true
        }
    }
}

async fn links(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The scan row of the content `name`, whose columns other than `digest` are `values`.
async fn scanned(pool: &PgPool, name: &str, columns: &str, values: &str) {
    sqlx::query("INSERT INTO fhost.payloads (digest) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(sha(name.as_bytes()).as_slice())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(&format!(
        "INSERT INTO fhost.scans (digest, {columns}) VALUES ($1, {values})"
    ))
    .bind(sha(name.as_bytes()).as_slice())
    .execute(pool)
    .await
    .unwrap();
}

const CLEAN: &str = "clean_at, clean_revision, engine, signatures";

/// A clean result `age` old under the newest policy.
async fn scanned_clean(pool: &PgPool, name: &str, age: &str) {
    let values = format!(
        "clock_timestamp() - interval '{age}',
         (SELECT max(revision) FROM fhost.scan_policies), '1.5.5', 28218"
    );
    scanned(pool, name, CLEAN, &values).await;
}

/// A stored file with one active link, as published.
async fn file(pool: &PgPool, name: &str) {
    sqlx::query(
        "WITH stored AS (
             INSERT INTO fhost.generations
                 (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
             SELECT id, 'private/' || id::text, 'ordinary', 'present', gen_random_uuid(),
                 clock_timestamp(), $1, 1
             FROM (SELECT gen_random_uuid() AS id) new
             RETURNING generation, digest)
         INSERT INTO fhost.payloads (digest, size, kind, generation)
         SELECT digest, 1, 'text', generation FROM stored",
    )
    .bind(sha(name.as_bytes()).as_slice())
    .execute(pool)
    .await
    .unwrap();
    v05_publish(pool, name).await.unwrap();
}

#[sqlx::test]
async fn apply_is_idempotent(pool: PgPool) {
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    assert!(catalog.policy().await.unwrap().is_none());

    let first = apply(&pool, &REQUIRED).await;
    assert_eq!(first, "revision 1: virus required, rescan every 7 days\n");
    assert_eq!(apply(&pool, &REQUIRED).await, "unchanged\n");
    assert_eq!(
        apply(&pool, &[REQUIRED[0], ("SCAN_RESCAN_DAYS", "7")]).await,
        "unchanged\n"
    );
    let policy = catalog.policy().await.unwrap().unwrap();
    assert_eq!(
        (policy.revision, policy.virus, policy.rescan_days),
        (1, true, 7)
    );

    assert_eq!(
        apply(&pool, &[REQUIRED[0], ("SCAN_RESCAN_DAYS", "30")]).await,
        "revision 2: virus required, rescan every 30 days\n"
    );
    assert_eq!(
        apply(&pool, &OFF).await,
        "revision 3: virus off, rescan every 7 days\n"
    );
    assert_eq!(revisions(&pool).await, 3);
}

#[sqlx::test]
async fn two_applies_make_one_revision(pool: PgPool) {
    let mut holder = session(&pool).await;
    let mut tx = holder.begin().await.unwrap();
    // Holds back the first writer of a revision, with the policy lock in its hand.
    sqlx::query("LOCK TABLE fhost.scan_policies IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let release = async {
        blocked(&pool, 2).await;
        tx.commit().await.unwrap();
    };
    let (a, b, ()) = tokio::join!(apply(&pool, &REQUIRED), apply(&pool, &REQUIRED), release);
    let mut printed = [a, b];
    printed.sort();
    assert_eq!(
        printed,
        [
            "revision 1: virus required, rescan every 7 days\n",
            "unchanged\n"
        ]
    );
    assert_eq!(revisions(&pool).await, 1);
}

#[sqlx::test]
async fn apply_waits_for_a_link_being_published(pool: PgPool) {
    let mut server = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut server)
        .await
        .unwrap();
    let mut tx = server.begin().await.unwrap();
    v05_insert(&mut tx, "early").await.unwrap();
    let commit = async {
        wait_for_blocker(&pool, pid).await;
        assert_eq!(revisions(&pool).await, 0);
        tx.commit().await.unwrap();
    };
    tokio::join!(apply(&pool, &REQUIRED), commit);
    assert_eq!((revisions(&pool).await, links(&pool).await), (1, 1));
}

#[sqlx::test]
async fn a_link_waits_for_a_policy_being_applied(pool: PgPool) {
    apply(&pool, &OFF).await;
    let mut holder = session(&pool).await;
    let mut tx = holder.begin().await.unwrap();
    sqlx::query("LOCK TABLE fhost.scan_policies IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let publish = async {
        blocked(&pool, 1).await;
        v05_publish(&pool, "late").await
    };
    let release = async {
        blocked(&pool, 2).await;
        tx.commit().await.unwrap();
    };
    let (_, published, ()) = tokio::join!(apply(&pool, &REQUIRED), publish, release);
    assert!(refused(published));
    assert_eq!(links(&pool).await, 0);
}

#[sqlx::test]
async fn old_server_cannot_publish_unscanned(pool: PgPool) {
    apply(&pool, &REQUIRED).await;
    assert!(refused(v05_publish(&pool, "unscanned").await));

    scanned(
        &pool,
        "leased",
        "lease_token, lease_until",
        "gen_random_uuid(), clock_timestamp()",
    )
    .await;
    assert!(refused(v05_publish(&pool, "leased").await));
    scanned(
        &pool,
        "infected",
        "infected_at, detection",
        "clock_timestamp(), 'Eicar'",
    )
    .await;
    assert!(refused(v05_publish(&pool, "infected").await));
    let both = format!("{CLEAN}, infected_at");
    scanned(
        &pool,
        "turned",
        &both,
        "clock_timestamp() - interval '1 day', 1, '1', 1, clock_timestamp()",
    )
    .await;
    assert!(refused(v05_publish(&pool, "turned").await));
    assert_eq!(links(&pool).await, 0);

    scanned(
        &pool,
        "cleared",
        &both,
        "clock_timestamp(), 1, '1', 1, clock_timestamp() - interval '1 day'",
    )
    .await;
    v05_publish(&pool, "cleared").await.unwrap();
    scanned_clean(&pool, "clean", "0 seconds").await;
    v05_publish(&pool, "clean").await.unwrap();
    assert_eq!(links(&pool).await, 2);
}

#[sqlx::test]
async fn old_server_cannot_extend_unscanned(pool: PgPool) {
    v05_publish(&pool, "old").await.unwrap();
    v05_publish(&pool, "kept").await.unwrap();
    apply(&pool, &REQUIRED).await;
    let later = Some(Utc::now() + Duration::from_secs(2 * 86_400));
    assert!(refused(v05_extend(&pool, "old", later).await));
    assert!(refused(v05_extend(&pool, "old", None).await));

    // Everything that takes access away, or gives back what was there, needs no scan.
    let sooner = Some(Utc::now() + Duration::from_secs(60));
    v05_extend(&pool, "old", sooner).await.unwrap();
    for update in [
        "UPDATE fhost.links SET restricted = true",
        "UPDATE fhost.links SET restricted = false",
        "UPDATE fhost.links SET expires_at = expires_at",
        "UPDATE fhost.links SET state = 'expired' WHERE id = 'old'",
        // Not active, so a later deadline gives nothing.
        "UPDATE fhost.links SET expires_at = NULL WHERE id = 'old'",
        "UPDATE fhost.links SET state = 'expired', purged = true",
    ] {
        sqlx::query(update)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("{update}: {error}"));
    }
    // Coming back to life is a new link.
    let revive = sqlx::query("UPDATE fhost.links SET state = 'active' WHERE id = 'old'")
        .execute(&pool)
        .await;
    assert!(refused(revive.map(drop)));
    sqlx::query("DELETE FROM fhost.links")
        .execute(&pool)
        .await
        .unwrap();

    scanned_clean(&pool, "new", "0 seconds").await;
    v05_publish(&pool, "new").await.unwrap();
    let repoint = sqlx::query("UPDATE fhost.links SET digest = sha256('old') WHERE id = 'new'")
        .execute(&pool)
        .await;
    assert!(refused(repoint.map(drop)), "other bytes");
    v05_extend(&pool, "new", later).await.unwrap();
    v05_extend(&pool, "new", None).await.unwrap();
    // NULL is the latest, so a date after it is no extension.
    v05_extend(&pool, "new", later).await.unwrap();
}

#[sqlx::test]
async fn off_or_absent_policy_allows_publishing(pool: PgPool) {
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    let publish = async |name: &'static str| {
        let bytes = source(&[name.as_bytes()]);
        let staged = catalog.stage(bytes).await.unwrap();
        catalog
            .publish(
                staged,
                CanonicalName::new(name, ".txt"),
                ByteKind::Text,
                Retention::Fixed { days: 7 },
            )
            .await
    };
    publish("absent").await.unwrap();
    apply(&pool, &OFF).await;
    publish("off").await.unwrap();
    v05_publish(&pool, "old").await.unwrap();
    apply(&pool, &REQUIRED).await;
    // Nothing scanned it, so a required policy does not let it out.
    assert_eq!(publish("on").await.unwrap_err(), Error::Unscanned);
    assert_eq!(links(&pool).await, 3);
    apply(&pool, &OFF).await;
    publish("on").await.unwrap();
}

#[sqlx::test]
async fn scan_rows_refuse_nonsense(pool: PgPool) {
    for (columns, values) in [
        ("lease_token", "gen_random_uuid()"),
        ("lease_until", "clock_timestamp()"),
        ("lease_token, lease_until", "gen_random_uuid(), 'infinity'"),
        ("next_at", "'infinity'"),
        ("infected_at", "'-infinity'"),
        ("failures", "-1"),
        ("failure", "'other'"),
        ("detection", "'Eicar'"),
        ("infected_at, detection", "clock_timestamp(), 'two words'"),
        (
            "infected_at, detection",
            "clock_timestamp(), repeat('a', 129)",
        ),
        ("clean_at", "clock_timestamp()"),
        ("engine, signatures", "'1.5.5', 1"),
        (CLEAN, "'infinity', 1, '1.5.5', 1"),
        (CLEAN, "clock_timestamp(), 1, 'a b', 1"),
        (CLEAN, "clock_timestamp(), 1, '1.5.5', -1"),
    ] {
        let result = sqlx::query(&format!(
            "WITH content AS (
                 INSERT INTO fhost.payloads (digest) VALUES (sha256('x')) RETURNING digest)
             INSERT INTO fhost.scans (digest, {columns}) SELECT digest, {values} FROM content"
        ))
        .execute(&pool)
        .await;
        let error = result.expect_err(values);
        let code = error.as_database_error().unwrap().code().unwrap();
        assert_eq!(code, "23514", "{columns} = {values}");
    }
}

#[sqlx::test]
async fn status_counts(pool: PgPool) {
    let never_applied = (Some(1), "scanning was never configured\n".to_owned());
    assert_eq!(status(&pool).await, never_applied);
    for name in [
        "clean", "never", "leased", "overdue", "older", "limit", "outage", "storage", "infected",
        "banned", "both", "cleared", "gone", "lapsed", "absent",
    ] {
        file(&pool, name).await;
    }
    apply(&pool, &OFF).await;
    apply(&pool, &REQUIRED).await;
    let head = "revision 2: virus required, rescan every 7 days\n";
    let counts = |line: &str| format!("{head}{line}\nnsfw=off\n");
    assert_eq!(
        status(&pool).await,
        (
            Some(0),
            counts("clean=0 never_scanned=15 overdue=0 too_large=0 failing=0 infected=0")
        )
    );

    scanned_clean(&pool, "clean", "6 days").await;
    scanned_clean(&pool, "cleared", "1 hour").await;
    scanned_clean(&pool, "overdue", "7 days 1 hour").await;
    // Clean under the revision before: due since the new one was applied.
    scanned(&pool, "older", CLEAN, "clock_timestamp(), 1, '1.5.5', 1").await;
    scanned(
        &pool,
        "leased",
        "lease_token, lease_until",
        "gen_random_uuid(), clock_timestamp()",
    )
    .await;
    scanned(&pool, "limit", "failure", "'limit'").await;
    scanned(&pool, "infected", "infected_at", "clock_timestamp()").await;
    scanned(&pool, "both", "infected_at", "clock_timestamp()").await;
    scanned_clean(&pool, "banned", "8 days").await;
    for sql in [
        "UPDATE fhost.scans SET infected_at = clock_timestamp() - interval '1 day'
         WHERE digest = sha256('cleared')",
        "UPDATE fhost.payloads SET blocked = true WHERE digest IN (sha256('banned'), sha256('both'))",
        // Counted with or without a live link, but not without stored bytes.
        "UPDATE fhost.links SET state = 'expired' WHERE id = 'gone'",
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second'
         WHERE id = 'lapsed'",
        "UPDATE fhost.generations SET state = 'deleting' WHERE digest = sha256('absent')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    // Overdue by less than a day does not fail the command.
    // Never scanned: `never`, `leased`, `outage`, `storage`, `gone` and `lapsed`.
    assert_eq!(
        status(&pool).await,
        (
            Some(0),
            counts("clean=2 never_scanned=6 overdue=2 too_large=1 failing=0 infected=2")
        )
    );
    // Nothing is due while scanning is off.
    apply(&pool, &OFF).await;
    assert_eq!(
        status(&pool).await,
        (
            Some(0),
            "revision 3: virus off, rescan every 7 days\n\
             clean=4 never_scanned=6 overdue=0 too_large=1 failing=0 infected=2\nnsfw=off\n"
                .to_owned()
        )
    );
    // Failures from before do not fail the command while scanning is off; they still show.
    scanned(&pool, "outage", "failure", "'scanner'").await;
    scanned(&pool, "storage", "failure", "'storage'").await;
    let counted = "never_scanned=4 overdue=0 too_large=1 failing=2 infected=2\nnsfw=off\n";
    let (code, stdout) = status(&pool).await;
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.ends_with(counted), "{stdout}");
    apply(&pool, &REQUIRED).await;
    let (code, stdout) = status(&pool).await;
    assert_eq!(code, Some(1), "failing");
    assert!(stdout.contains(" failing=2 "), "{stdout}");

    // A closed stdout is not a panic.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let closed = std::process::Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(["policy", "status"])
        .env_clear()
        .env("DATABASE_URL", database_url(&pool).await)
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(closed.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&closed.stderr), "");
}

#[sqlx::test]
async fn settings_are_named_in_errors(pool: PgPool) {
    let cases: [(&[(&str, &str)], &str); 7] = [
        (&[], "SCAN_VIRUS"),
        (&[("SCAN_VIRUS", "")], "SCAN_VIRUS"),
        (&[("SCAN_VIRUS", "on")], "SCAN_VIRUS"),
        (
            &[REQUIRED[0], ("SCAN_RESCAN_DAYS", "0")],
            "SCAN_RESCAN_DAYS",
        ),
        (
            &[REQUIRED[0], ("SCAN_RESCAN_DAYS", "31")],
            "SCAN_RESCAN_DAYS",
        ),
        (&[REQUIRED[0], ("SCAN_RESCAN_DAYS", "")], "SCAN_RESCAN_DAYS"),
        (
            &[OFF[0], ("SCAN_RESCAN_DAYS", "weekly")],
            "SCAN_RESCAN_DAYS",
        ),
    ];
    for (settings, name) in cases {
        let (code, stdout, stderr) = zero(&pool, &["policy", "apply"], settings).await;
        assert_eq!((code, stdout.as_str()), (Some(2), ""), "{settings:?}");
        assert!(stderr.contains(name), "{settings:?}: {stderr}");
    }
    assert_eq!(revisions(&pool).await, 0);

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "[scan]\nvirus = \"required\"\nrescan_days = 1\n").unwrap();
    let args = ["--config", config.to_str().unwrap(), "policy", "apply"];
    let (_, stdout, _) = zero(&pool, &args, &[]).await;
    assert_eq!(stdout, "revision 1: virus required, rescan every 1 days\n");
}

/// Moves the newest policy's activation `age` into the past.
async fn activated(pool: &PgPool, age: &str) {
    sqlx::query(
        "UPDATE fhost.scan_policies SET activated_at = clock_timestamp() - $1::interval
         WHERE revision = (SELECT max(revision) FROM fhost.scan_policies)",
    )
    .bind(age)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test]
async fn status_fails_on_a_stuck_backfill(pool: PgPool) {
    file(&pool, "waiting").await;
    apply(&pool, &REQUIRED).await;
    activated(&pool, "23 hours 59 minutes").await;
    assert_eq!(status(&pool).await.0, Some(0));
    activated(&pool, "24 hours 1 minute").await;
    let (code, stdout) = status(&pool).await;
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("never_scanned=1 "), "{stdout}");
    // Nothing is waiting while scanning is off.
    apply(&pool, &OFF).await;
    activated(&pool, "3 days").await;
    assert_eq!(status(&pool).await.0, Some(0));
}

const EIGHT_DAYS: [(&str, &str); 2] = [REQUIRED[0], ("SCAN_RESCAN_DAYS", "8")];

/// Scanning required for a month under one rule, and one file.
async fn required_for_a_month(pool: &PgPool, rescan_days: &str) {
    file(pool, "old").await;
    apply(pool, &[REQUIRED[0], ("SCAN_RESCAN_DAYS", rescan_days)]).await;
    activated(pool, "30 days").await;
}

/// `status` of the one file, which must be overdue.
async fn overdue(pool: &PgPool) -> Option<i32> {
    let (code, stdout) = status(pool).await;
    assert!(stdout.contains("overdue=1 "), "{stdout}");
    code
}

#[sqlx::test]
async fn status_fails_after_a_day_overdue(pool: PgPool) {
    required_for_a_month(&pool, "7").await;
    scanned_clean(&pool, "old", "7 days 23 hours").await;
    assert_eq!(overdue(&pool).await, Some(0));
    sqlx::query("UPDATE fhost.scans SET clean_at = clean_at - interval '1 hour 1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(overdue(&pool).await, Some(1));
}

#[sqlx::test]
async fn a_new_revision_does_not_restart_the_wait_for_a_first_scan(pool: PgPool) {
    file(&pool, "waiting").await;
    apply(&pool, &REQUIRED).await;
    activated(&pool, "25 hours").await;
    apply(&pool, &EIGHT_DAYS).await;
    let (code, stdout) = status(&pool).await;
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("never_scanned=1 "), "{stdout}");
}

#[sqlx::test]
async fn requiring_scans_again_gives_a_day(pool: PgPool) {
    file(&pool, "waiting").await;
    required_for_a_month(&pool, "7").await;
    scanned_clean(&pool, "old", "20 days").await;
    apply(&pool, &OFF).await;
    apply(&pool, &REQUIRED).await;
    let (code, stdout) = status(&pool).await;
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("never_scanned=1 overdue=1 "), "{stdout}");
    activated(&pool, "25 hours").await;
    assert_eq!(status(&pool).await.0, Some(1));
}

#[sqlx::test]
async fn a_new_revision_does_not_reset_the_overdue_clock(pool: PgPool) {
    required_for_a_month(&pool, "7").await;
    scanned_clean(&pool, "old", "10 days").await;
    apply(&pool, &EIGHT_DAYS).await;
    assert_eq!(overdue(&pool).await, Some(1));
}

/// The result was good for 30 days, so it is owed only from the change.
#[sqlx::test]
async fn a_shorter_interval_is_not_late_at_once(pool: PgPool) {
    required_for_a_month(&pool, "30").await;
    scanned_clean(&pool, "old", "10 days").await;
    apply(&pool, &REQUIRED).await;
    assert_eq!(overdue(&pool).await, Some(0));
}

#[sqlx::test]
async fn further_revisions_do_not_restart_the_clock_of_a_clean_result(pool: PgPool) {
    required_for_a_month(&pool, "7").await;
    scanned_clean(&pool, "old", "1 day").await;
    apply(&pool, &EIGHT_DAYS).await;
    // Superseded, and so due, since the second revision was applied.
    activated(&pool, "25 hours").await;
    assert_eq!(overdue(&pool).await, Some(1));
    apply(&pool, &REQUIRED).await;
    assert_eq!(overdue(&pool).await, Some(1));
}

#[sqlx::test]
async fn publish_locks_the_policy_before_the_digest(pool: PgPool) {
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    let staged = catalog.stage(source(&[b"ordered"])).await.unwrap();
    let digest = sha(b"ordered");
    sqlx::query("INSERT INTO fhost.payloads (digest) VALUES ($1)")
        .bind(digest.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    // `policy apply` holds the policy lock while this session holds it back.
    let mut holder = session(&pool).await;
    let mut tx = holder.begin().await.unwrap();
    sqlx::query("LOCK TABLE fhost.scan_policies IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let publish = async {
        blocked(&pool, 1).await;
        catalog
            .publish(
                staged,
                CanonicalName::new("ordered", ".txt"),
                ByteKind::Text,
                Retention::Fixed { days: 7 },
            )
            .await
    };
    let check = async {
        blocked(&pool, 2).await;
        sqlx::query("SELECT digest FROM fhost.payloads WHERE digest = $1 FOR UPDATE NOWAIT")
            .bind(digest.as_slice())
            .fetch_one(&pool)
            .await
            .expect("the publisher holds the digest while it waits for the policy");
        tx.commit().await.unwrap();
    };
    let (_, published, ()) = tokio::join!(apply(&pool, &OFF), publish, check);
    published.unwrap();
}

// Scan before publishing: real servers in front of a fake daemon.

/// A daemon that serves every connection, and shows the test each file it is given.
struct Daemon {
    _dir: TempDir,
    socket: PathBuf,
    rules: Arc<Mutex<Rules>>,
    contacts: Arc<AtomicUsize>,
    scans: mpsc::UnboundedReceiver<Held>,
    accept: JoinHandle<()>,
}

struct Rules {
    version: &'static str,
    /// How many of the next engine questions go unanswered.
    mute: usize,
    signatures: u32,
    signed: DateTime<Utc>,
    /// The answer to every file; `None` leaves each one to the test.
    verdict: Option<&'static [u8]>,
    /// Removed when the engine is next asked for.
    loses: Option<PathBuf>,
}

/// A file the daemon has read in full.
struct Held {
    body: Vec<u8>,
    reply: oneshot::Sender<&'static [u8]>,
}

const OK: &[u8] = b"stream: OK\0";
const EICAR: &[u8] = b"stream: Eicar-Signature FOUND\0";

impl Daemon {
    fn new(verdict: Option<&'static [u8]>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let rules = Arc::new(Mutex::new(Rules {
            version: "1.5.5",
            mute: 0,
            signatures: 28218,
            signed: Utc::now(),
            verdict,
            loses: None,
        }));
        let contacts = Arc::new(AtomicUsize::new(0));
        let (held, scans) = mpsc::unbounded_channel();
        let accept = tokio::spawn({
            let (rules, contacts) = (rules.clone(), contacts.clone());
            async move {
                loop {
                    let stream = listener.accept().await.unwrap().0;
                    contacts.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(converse(stream, rules.clone(), held.clone()));
                }
            }
        });
        Self {
            _dir: dir,
            socket,
            rules,
            contacts,
            scans,
            accept,
        }
    }

    fn rules(&self) -> std::sync::MutexGuard<'_, Rules> {
        self.rules.lock().unwrap()
    }

    /// The next file, waiting for one.
    async fn next(&mut self) -> Held {
        timeout(SLOW, self.scans.recv()).await.unwrap().unwrap()
    }

    /// How many files arrived since the last look.
    fn scanned(&mut self) -> usize {
        std::iter::from_fn(|| self.scans.try_recv().ok()).count()
    }

    fn stop(&self) {
        self.accept.abort();
        std::fs::remove_file(&self.socket).unwrap();
    }
}

async fn converse(
    mut stream: UnixStream,
    rules: Arc<Mutex<Rules>>,
    held: mpsc::UnboundedSender<Held>,
) {
    let mut command = [0; 9];
    if stream.read_exact(&mut command).await.is_err() {
        return;
    }
    if &command == b"zVERSION\0" {
        let reply = {
            let mut rules = rules.lock().unwrap();
            if rules.mute > 0 {
                rules.mute -= 1;
                return;
            }
            if let Some(path) = rules.loses.take() {
                std::fs::remove_file(path).unwrap();
            }
            format!(
                "ClamAV {}/{}/{}\0",
                rules.version,
                rules.signatures,
                rules.signed.format("%a %b %e %H:%M:%S %Y")
            )
        };
        let _ = stream.write_all(reply.as_bytes()).await;
        return;
    }
    assert_eq!(&command, b"zINSTREAM");
    assert_eq!(stream.read_u8().await.unwrap(), 0);
    let (body, true) = chunks(&mut stream).await else {
        return;
    };
    let verdict = rules.lock().unwrap().verdict;
    let (reply, answer) = oneshot::channel();
    let _ = held.send(Held { body, reply });
    let verdict = match verdict {
        Some(verdict) => verdict,
        None => match answer.await {
            Ok(verdict) => verdict,
            Err(_) => return,
        },
    };
    let _ = stream.write_all(verdict).await;
}

/// For what has to happen on a loaded machine.
const SLOW: Duration = Duration::from_secs(60);

/// A site whose policy requires scanning, unless told otherwise.
async fn site(pool: &PgPool) -> Site {
    apply(pool, &REQUIRED).await;
    Site::new(pool).await
}

async fn server(site: &Site, daemon: &Daemon) -> Replica {
    let socket = daemon.socket.to_str().unwrap();
    site.replica_with(
        &site.dir.path().join("scratch"),
        ORIGIN,
        &[("SCAN_CLAMD_SOCKET", socket)],
    )
    .await
}

fn form(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut body = format!(
        "--edge\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(b"\r\n--edge--\r\n");
    body
}

/// Sends the headers of an upload and as much of `body` as is given.
async fn send(addr: SocketAddr, length: usize, body: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST / HTTP/1.1\r\nHost: public\r\nConnection: close\r\n\
         Content-Type: multipart/form-data; boundary=edge\r\nContent-Length: {length}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream
}

/// The status and the whole response.
async fn answer(mut stream: TcpStream) -> (u16, String) {
    let mut response = Vec::new();
    timeout(SLOW, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    (
        text.split_whitespace().nth(1).unwrap().parse().unwrap(),
        text,
    )
}

async fn upload(addr: SocketAddr, name: &str, bytes: &[u8]) -> (u16, String) {
    let body = form(name, bytes);
    answer(send(addr, body.len(), &body).await).await
}

/// An upload that runs on its own.
fn uploading(replica: &Replica, bytes: &'static [u8]) -> JoinHandle<(u16, String)> {
    let addr = replica.public;
    tokio::spawn(async move { upload(addr, "file.txt", bytes).await })
}

/// Refused for now, saying when to come back.
fn retry_later((status, response): (u16, String)) {
    assert_eq!(status, 503, "{response}");
    assert!(response.contains("retry-after: 30\r\n"), "{response}");
}

async fn until(pool: &PgPool, condition: &str) {
    timeout(SLOW, async {
        while !sqlx::query_scalar::<_, bool>(&format!("SELECT {condition}"))
            .fetch_one(pool)
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never true: {condition}"));
}

/// Waits until this many uploads have their bytes stored and await a link.
async fn staged(pool: &PgPool, count: i64) {
    until(
        pool,
        &format!("(SELECT count(*) FROM fhost.generations WHERE state = 'verified') >= {count}"),
    )
    .await;
}

async fn sql(pool: &PgPool, statement: &str) {
    sqlx::query(statement).execute(pool).await.unwrap();
}

async fn truth(pool: &PgPool, condition: &str) -> bool {
    sqlx::query_scalar(&format!("SELECT {condition}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn identical_uploads_scan_once(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let replicas = [
        server(&site, &daemon).await,
        server(&site, &daemon).await,
        server(&site, &daemon).await,
    ];
    let uploads: Vec<_> = replicas.iter().map(|r| uploading(r, b"same")).collect();
    let scan = daemon.next().await;
    assert_eq!(scan.body, b"same");
    staged(&pool, 3).await;
    scan.reply.send(OK).unwrap();
    for upload in uploads {
        let (status, response) = upload.await.unwrap();
        assert_eq!(status, 200, "{response}");
    }
    assert_eq!(daemon.scanned(), 0);
    assert_eq!(links(&pool).await, 1);
}

#[sqlx::test]
async fn leader_disconnect_does_not_cancel(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let replica = server(&site, &daemon).await;
    let body = form("file.txt", b"left behind");
    let leader = send(replica.public, body.len(), &body).await;
    let scan = daemon.next().await;
    let followers = [
        uploading(&replica, b"left behind"),
        uploading(&replica, b"left behind"),
    ];
    staged(&pool, 3).await;
    let leases: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.rate_leases")
        .fetch_one(&pool)
        .await
        .unwrap();
    drop(leader);
    // The server gives the leader's upload slot back once it has noticed.
    until(
        &pool,
        &format!("(SELECT count(*) FROM fhost.rate_leases) < {leases}"),
    )
    .await;
    scan.reply.send(OK).unwrap();
    for follower in followers {
        assert_eq!(follower.await.unwrap().0, 200);
    }
    assert_eq!(daemon.scanned(), 0);
}

#[sqlx::test]
async fn leader_crash_is_taken_over(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let (one, two) = (server(&site, &daemon).await, server(&site, &daemon).await);
    let first = uploading(&one, b"taken over");
    let stalled = daemon.next().await;
    let second = uploading(&two, b"taken over");
    staged(&pool, 2).await;
    sql(
        &pool,
        "UPDATE fhost.scans SET lease_until = clock_timestamp()",
    )
    .await;
    daemon.next().await.reply.send(OK).unwrap();
    assert_eq!(second.await.unwrap().0, 200);

    // The old holder's answer changes nothing, though its own upload heeds it.
    stalled.reply.send(EICAR).unwrap();
    assert_eq!(first.await.unwrap().0, 451);
    assert!(
        truth(
            &pool,
            "infected_at IS NULL AND clean_at IS NOT NULL FROM fhost.scans"
        )
        .await
    );
}

#[sqlx::test]
async fn failed_leader_is_taken_over(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let replica = server(&site, &daemon).await;
    let first = uploading(&replica, b"second try");
    let broken = daemon.next().await;
    let second = uploading(&replica, b"second try");
    staged(&pool, 2).await;
    broken.reply.send(b"stream: what ERROR\0").unwrap();
    retry_later(first.await.unwrap());
    daemon.next().await.reply.send(OK).unwrap();
    assert_eq!(second.await.unwrap().0, 200);
    assert!(
        truth(
            &pool,
            "failure IS NULL AND lease_token IS NULL FROM fhost.scans"
        )
        .await
    );
}

#[sqlx::test]
async fn outage_is_503_and_downloads_work(pool: PgPool) {
    let site = site(&pool).await;
    let daemon = Daemon::new(Some(OK));
    let healthy = server(&site, &daemon).await;
    let (status, response) = upload(healthy.public, "file.txt", b"kept").await;
    assert_eq!(status, 200, "{response}");
    let short = response.rsplit_once("\r\n\r\n").unwrap().1;
    let path = support::replica::long_path(healthy.public, short).await;

    daemon.stop();
    // Neither server has an answer to remember.
    let down = server(&site, &daemon).await;
    let unset = site.replica().await;
    for replica in [&down, &unset] {
        // Refused before a byte of the body, known content or not.
        retry_later(answer(send(replica.public, 1000, b"").await).await);
        let (status, body) =
            support::replica::raw(replica.public, "GET", &format!("/download{path}"), &[], "")
                .await;
        assert_eq!((status, body.as_str()), (200, "kept"));
    }
}

#[sqlx::test]
async fn stale_signatures_refuse(pool: PgPool) {
    let site = site(&pool).await;
    let hour = Duration::from_secs(3600);
    for signed in [Utc::now() - hour * 49, Utc::now() + hour] {
        let mut daemon = Daemon::new(Some(OK));
        daemon.rules().signed = signed;
        let replica = server(&site, &daemon).await;
        retry_later(answer(send(replica.public, 1000, b"").await).await);
        assert_eq!(daemon.scanned(), 0);
    }
}

#[sqlx::test]
async fn limit_is_422(pool: PgPool) {
    let site = site(&pool).await;
    let daemon = Daemon::new(Some(
        b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0",
    ));
    let replica = server(&site, &daemon).await;
    let (status, response) = upload(replica.public, "file.txt", b"too deep").await;
    assert_eq!(status, 422, "{response}");
    assert!(
        truth(
            &pool,
            "failure = 'limit' AND infected_at IS NULL FROM fhost.scans"
        )
        .await
    );
    assert_eq!(links(&pool).await, 0);
}

#[sqlx::test]
async fn infected_is_451(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(EICAR));
    let replica = server(&site, &daemon).await;
    for _ in 0..2 {
        let (status, response) = upload(replica.public, "file.txt", b"bad").await;
        assert_eq!(status, 451, "{response}");
        assert!(!response.contains("Eicar"), "{response}");
    }
    assert_eq!(daemon.scanned(), 1);
    assert!(
        truth(
            &pool,
            "detection = 'Eicar-Signature' AND clean_at IS NULL FROM fhost.scans"
        )
        .await
    );
    assert_eq!(links(&pool).await, 0);
}

#[sqlx::test]
async fn policy_change_before_commit_rejects(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let replica = server(&site, &daemon).await;
    let upload = uploading(&replica, b"overtaken");
    let scan = daemon.next().await;
    apply(&pool, &[REQUIRED[0], ("SCAN_RESCAN_DAYS", "8")]).await;
    scan.reply.send(OK).unwrap();
    retry_later(upload.await.unwrap());
    assert_eq!(links(&pool).await, 0);

    // Whatever else publishes is held to the same check.
    let staged = site.catalog.stage(source(&[b"never asked"])).await.unwrap();
    let published = site
        .catalog
        .publish(
            staged,
            CanonicalName::new("file", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 7 },
        )
        .await;
    assert_eq!(published.unwrap_err(), Error::Unscanned);
    assert_eq!(links(&pool).await, 0);
}

#[sqlx::test]
async fn reuse_needs_a_usable_result(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let again = async |replica: &Replica| {
        let (status, response) = upload(replica.public, "file.txt", b"again").await;
        assert_eq!(status, 200, "{response}");
    };
    again(&replica).await;
    again(&replica).await;
    assert_eq!(daemon.scanned(), 1);

    for spoil in [
        "clean_at = clock_timestamp() - interval '8 days'",
        "clean_revision = 0",
        "failure = 'scanner'",
    ] {
        sql(&pool, &format!("UPDATE fhost.scans SET {spoil}")).await;
        // The link exists and needs no extension, yet is not handed out unchecked.
        let staged = site.catalog.stage(source(&[b"again"])).await.unwrap();
        let published = site
            .catalog
            .publish(
                staged,
                CanonicalName::new("file", ".txt"),
                ByteKind::Text,
                Retention::Fixed { days: 1 },
            )
            .await;
        assert_eq!(published.unwrap_err(), Error::Unscanned, "{spoil}");
        again(&replica).await;
        assert_eq!(daemon.scanned(), 1, "{spoil}");
    }

    daemon.rules().signatures += 1;
    // A new server has no remembered answer about the signatures.
    again(&server(&site, &daemon).await).await;
    assert_eq!(daemon.scanned(), 1);
}

#[sqlx::test]
async fn scan_runs_before_media_validation(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let replica = server(&site, &daemon).await;
    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbImage::new(4, 4)
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let png = png.into_inner();
    let addr = replica.public;
    let upload = tokio::spawn(async move { upload(addr, "pic.png", &png).await });
    let scan = daemon.next().await;
    let decoded = "EXISTS (SELECT 1 FROM fhost.generation_facts WHERE media_kind IS NOT NULL)";
    assert!(!truth(&pool, decoded).await);
    scan.reply.send(OK).unwrap();
    assert_eq!(upload.await.unwrap().0, 200);
    assert!(truth(&pool, decoded).await);
}

#[sqlx::test]
async fn disabled_policy_never_contacts_clamd(pool: PgPool) {
    let site = Site::new(&pool).await;
    let daemon = Daemon::new(Some(EICAR));
    let replica = server(&site, &daemon).await;
    assert_eq!(
        upload(replica.public, "a.txt", b"never configured").await.0,
        200
    );
    apply(&pool, &OFF).await;
    assert_eq!(upload(replica.public, "b.txt", b"off").await.0, 200);
    assert_eq!(daemon.contacts.load(Ordering::SeqCst), 0);
    assert!(truth(&pool, "count(*) = 0 FROM fhost.scans").await);
}

#[sqlx::test]
async fn busy_scanner_is_503(pool: PgPool) {
    apply(&pool, &REQUIRED).await;
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    let mut daemon = Daemon::new(None);
    let scanner = Scanner::new(daemon.socket.clone(), MAX);

    let mut running = Vec::new();
    let mut held = Vec::new();
    for bytes in [b"one", b"two", b"3rd", b"4th"] {
        let (catalog, scanner) = (catalog.clone(), scanner.clone());
        let staged = catalog.stage(source(&[bytes])).await.unwrap();
        running.push(tokio::spawn(async move {
            catalog.ensure_scanned(&scanner, &staged, SLOW).await
        }));
        held.push(daemon.next().await);
    }
    // A fifth digest, and a second upload of the first, give up when their time is over.
    for bytes in [b"5th", b"one"] {
        let staged = catalog.stage(source(&[bytes])).await.unwrap();
        let waited = catalog
            .ensure_scanned(&scanner, &staged, Duration::from_secs(2))
            .await;
        assert_eq!(waited, Err(ScanGate::Unavailable));
    }
    assert_eq!(daemon.scanned(), 0);
    // A queued upload holds no digest.
    assert!(truth(&pool, "count(*) = 4 FROM fhost.scans").await);
    for scan in held {
        scan.reply.send(OK).unwrap();
    }
    for upload in running {
        assert_eq!(upload.await.unwrap(), Ok(()));
    }
}

// The gate by itself, with a scanner of its own for each server.

fn scanner(daemon: &Daemon) -> Scanner {
    Scanner::new(daemon.socket.clone(), MAX)
}

/// An upload's wait for its result, running on its own.
async fn gate(
    catalog: &Catalog,
    scanner: Scanner,
    bytes: &'static [u8],
) -> JoinHandle<Result<(), ScanGate>> {
    let catalog = catalog.clone();
    let staged = catalog.stage(source(&[bytes])).await.unwrap();
    tokio::spawn(async move { catalog.ensure_scanned(&scanner, &staged, SLOW).await })
}

async fn publish(catalog: &Catalog, bytes: &'static [u8]) -> Result<(), Error> {
    let staged = catalog.stage(source(&[bytes])).await.unwrap();
    catalog
        .publish(
            staged,
            CanonicalName::new("file", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 7 },
        )
        .await
        .map(drop)
}

/// A required policy and a catalog on a store of its own.
async fn gated(pool: &PgPool) -> (TempDir, Catalog) {
    apply(pool, &REQUIRED).await;
    support::catalog(pool, Limits::default())
}

async fn asked(daemon: &Daemon, times: usize) {
    timeout(SLOW, async {
        while daemon.contacts.load(Ordering::SeqCst) < times {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[sqlx::test]
async fn a_newer_result_counts_for_an_older_daemon(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut newer = Daemon::new(Some(OK));
    let mut older = Daemon::new(Some(OK));
    older.rules().signatures -= 1;

    let first = gate(&catalog, scanner(&newer), b"shared").await;
    assert_eq!(first.await.unwrap(), Ok(()));
    let reused = gate(&catalog, scanner(&older), b"shared").await;
    assert_eq!(reused.await.unwrap(), Ok(()));
    assert_eq!((newer.scanned(), older.scanned()), (1, 0));

    // The other way round, and across versions, the result does not count.
    let first = gate(&catalog, scanner(&older), b"behind").await;
    assert_eq!(first.await.unwrap(), Ok(()));
    let again = gate(&catalog, scanner(&newer), b"behind").await;
    assert_eq!(again.await.unwrap(), Ok(()));
    assert_eq!((older.scanned(), newer.scanned()), (1, 1));
    newer.rules().version = "1.5.6";
    let other = gate(&catalog, scanner(&newer), b"behind").await;
    assert_eq!(other.await.unwrap(), Ok(()));
    assert_eq!(newer.scanned(), 1);
}

#[sqlx::test]
async fn older_signatures_do_not_replace_a_newer_result(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(None);
    let failed = (
        b"stream: what ERROR\0".as_slice(),
        Err(ScanGate::Unavailable),
    );
    for (verdict, expected) in [(OK, Ok(())), failed] {
        sql(&pool, "DELETE FROM fhost.scans").await;
        let upload = gate(&catalog, scanner(&daemon), b"outrun").await;
        let scan = daemon.next().await;
        // Another writer records a result from newer signatures meanwhile.
        sql(
            &pool,
            "UPDATE fhost.scans SET clean_at = clock_timestamp(), clean_revision = 1,
                 engine = '1.5.6', signatures = 28219",
        )
        .await;
        scan.reply.send(verdict).unwrap();
        assert_eq!(upload.await.unwrap(), expected);
        assert!(
            truth(
                &pool,
                "signatures = 28219 AND failure IS NULL AND lease_token IS NULL FROM fhost.scans"
            )
            .await
        );
    }
}

#[sqlx::test]
async fn a_detection_outlasts_a_clock_that_stepped_back(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(Some(EICAR));
    // Recorded clean by a clock an hour ahead, and no longer to be relied on.
    scanned(
        &pool,
        "stepped",
        "clean_at, clean_revision, engine, signatures, failure",
        "clock_timestamp() + interval '1 hour', 1, '1.5.5', 28218, 'scanner'",
    )
    .await;
    for _ in 0..2 {
        let upload = gate(&catalog, scanner(&daemon), b"stepped").await;
        assert_eq!(upload.await.unwrap(), Err(ScanGate::Infected));
    }
    assert_eq!(daemon.scanned(), 1);
    assert_eq!(publish(&catalog, b"stepped").await, Err(Error::Restricted));
}

#[sqlx::test]
async fn a_later_clean_result_outlasts_a_detection_from_ahead(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(None);
    let upload = gate(&catalog, scanner(&daemon), b"restored").await;
    let scan = daemon.next().await;
    // A detection dated by a clock an hour ahead of the one that records this result.
    sql(
        &pool,
        "UPDATE fhost.scans SET infected_at = clock_timestamp() + interval '1 hour'",
    )
    .await;
    scan.reply.send(OK).unwrap();
    assert_eq!(upload.await.unwrap(), Ok(()));
    assert_eq!(publish(&catalog, b"restored").await, Ok(()));
}

#[sqlx::test]
async fn a_failed_record_is_tried_again(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(None);
    let upload = gate(&catalog, scanner(&daemon), b"blip").await;
    let scan = daemon.next().await;
    // The next write to the row fails, and only that one: a sequence does not roll back.
    for statement in [
        "CREATE SEQUENCE public.blip",
        "CREATE FUNCTION public.blip() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF nextval('public.blip') = 1 THEN RAISE EXCEPTION 'blip'; END IF;
             RETURN NEW;
         END $$",
        "CREATE TRIGGER blip BEFORE UPDATE ON fhost.scans
         FOR EACH ROW EXECUTE FUNCTION public.blip()",
    ] {
        sql(&pool, statement).await;
    }
    scan.reply.send(OK).unwrap();
    assert_eq!(upload.await.unwrap(), Ok(()));
    assert!(
        truth(
            &pool,
            "clean_at IS NOT NULL AND lease_token IS NULL FROM fhost.scans"
        )
        .await
    );
}

#[sqlx::test]
async fn a_failed_health_check_does_not_end_a_wait_on_a_live_scan(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(None);
    let leader = gate(&catalog, scanner(&daemon), b"flaky").await;
    let scan = daemon.next().await;
    let before = daemon.contacts.load(Ordering::SeqCst);
    daemon.rules().mute = 1;
    let follower = gate(&catalog, scanner(&daemon), b"flaky").await;
    asked(&daemon, before + 1).await;
    scan.reply.send(OK).unwrap();
    assert_eq!(leader.await.unwrap(), Ok(()));
    assert_eq!(follower.await.unwrap(), Ok(()));
    assert_eq!(daemon.scanned(), 0);
}

#[tokio::test]
async fn a_hanging_daemon_is_asked_once_for_everyone_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("clamd.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let contacts = Arc::new(AtomicUsize::new(0));
    let (hang_up, held) = tokio::sync::watch::channel(false);
    tokio::spawn({
        let contacts = contacts.clone();
        async move {
            loop {
                let stream = listener.accept().await.unwrap().0;
                contacts.fetch_add(1, Ordering::SeqCst);
                let mut held = held.clone();
                tokio::spawn(async move {
                    let _open = stream;
                    let _ = held.wait_for(|hang_up| *hang_up).await;
                });
            }
        }
    });
    let scanner = Scanner::new(path, MAX);
    let waiting: Vec<_> = (0..5)
        .map(|_| {
            let scanner = scanner.clone();
            tokio::spawn(async move { scanner.recent_engine().await })
        })
        .collect();
    // All five are polled, and one has reached the daemon.
    while contacts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    hang_up.send(true).unwrap();
    for answer in waiting {
        assert_eq!(answer.await.unwrap(), Err(ScanError::Unavailable));
    }
    assert_eq!(contacts.load(Ordering::SeqCst), 1);
    // A failure is not remembered.
    assert!(scanner.recent_engine().await.is_err());
    assert_eq!(contacts.load(Ordering::SeqCst), 2);
}

#[sqlx::test]
async fn followers_of_a_file_too_large_are_told_so(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(None);
    let leader = gate(&catalog, scanner(&daemon), b"deep").await;
    let scan = daemon.next().await;
    let before = daemon.contacts.load(Ordering::SeqCst);
    // The row is read before the daemon is asked, so the follower has seen no failure.
    let follower = gate(&catalog, scanner(&daemon), b"deep").await;
    asked(&daemon, before + 1).await;
    // A follower that scanned for itself would get this.
    daemon.rules().verdict = Some(OK);
    scan.reply
        .send(b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0")
        .unwrap();
    assert_eq!(leader.await.unwrap(), Err(ScanGate::TooLarge));
    assert_eq!(follower.await.unwrap(), Err(ScanGate::TooLarge));
}

#[sqlx::test]
async fn a_detection_after_the_gate_stops_the_link(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let daemon = Daemon::new(Some(OK));
    let upload = gate(&catalog, scanner(&daemon), b"late news").await;
    assert_eq!(upload.await.unwrap(), Ok(()));
    sql(
        &pool,
        "UPDATE fhost.scans SET infected_at = clock_timestamp()",
    )
    .await;
    assert_eq!(
        publish(&catalog, b"late news").await,
        Err(Error::Restricted)
    );
    assert_eq!(links(&pool).await, 0);
}

#[sqlx::test]
async fn a_late_clean_result_changes_nothing(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(None);
    let upload = gate(&catalog, scanner(&daemon), b"too late").await;
    let scan = daemon.next().await;
    sql(
        &pool,
        "UPDATE fhost.scans SET lease_until = clock_timestamp()",
    )
    .await;
    scan.reply.send(OK).unwrap();
    assert_eq!(upload.await.unwrap(), Err(ScanGate::Unavailable));
    assert!(truth(&pool, "clean_at IS NULL FROM fhost.scans").await);
    assert_eq!(publish(&catalog, b"too late").await, Err(Error::Unscanned));
}

#[sqlx::test]
async fn lost_bytes_are_replaced_only_with_a_result(pool: PgPool) {
    let (root, catalog) = gated(&pool).await;
    let daemon = Daemon::new(Some(OK));
    let upload = gate(&catalog, scanner(&daemon), b"lost").await;
    assert_eq!(upload.await.unwrap(), Ok(()));
    publish(&catalog, b"lost").await.unwrap();
    let key: String = sqlx::query_scalar(
        "SELECT storage_key FROM fhost.payloads JOIN fhost.generations USING (digest, generation)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    std::fs::remove_file(root.path().join(&key)).unwrap();
    let current = "(SELECT generation::text FROM fhost.payloads)";
    let lost: String = sqlx::query_scalar(&format!("SELECT {current}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    let same = format!("{current} = '{lost}'");

    sql(&pool, "UPDATE fhost.scans SET failure = 'scanner'").await;
    assert_eq!(publish(&catalog, b"lost").await, Err(Error::Unscanned));
    assert!(truth(&pool, &same).await);
    sql(&pool, "UPDATE fhost.scans SET failure = NULL").await;
    publish(&catalog, b"lost").await.unwrap();
    assert!(!truth(&pool, &same).await);
}

// A detection blocks the content, holds what was online and lets an admin release it.

const MALWARE: &str =
    "FROM fhost.restrictions WHERE source = 'scanner' AND kind = 'malware' AND lifted_at IS NULL";

async fn count(pool: &PgPool, from: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) {from}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn blocks(pool: &PgPool) -> i64 {
    count(
        pool,
        "FROM fhost.staff_audit WHERE action = 'malware_block' AND actor_kind = 'system'
             AND reason = 'malware'",
    )
    .await
}

/// A link published before anything was scanned.
async fn online(catalog: &Catalog, bytes: &'static [u8], name: &str) -> Link {
    let staged = catalog.stage(source(&[bytes])).await.unwrap();
    catalog
        .publish(
            staged,
            CanonicalName::new(name, ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap()
}

/// The same bytes uploaded again, now that scans are required, and found infected.
async fn detect(pool: &PgPool, catalog: &Catalog, bytes: &'static [u8]) {
    apply(pool, &REQUIRED).await;
    let daemon = Daemon::new(Some(EICAR));
    let upload = gate(catalog, scanner(&daemon), bytes).await;
    assert_eq!(upload.await.unwrap(), Err(ScanGate::Infected));
}

async fn resolved(catalog: &Catalog, link: &Link) -> Result<(), Error> {
    catalog
        .resolve(&format!("{}{}", link.id, link.extension))
        .await
        .map(drop)
}

/// The held copy of blocked content.
const COPY: &str = "fhost.generations g JOIN fhost.payloads p USING (digest, generation)";

/// Moves every hold to a moment already past, as time would.
async fn lapse(pool: &PgPool) {
    sql(
        pool,
        "UPDATE fhost.generations SET hold_until = clock_timestamp() WHERE hold_until IS NOT NULL",
    )
    .await;
}

fn maintenance(pool: &PgPool, catalog: &Catalog) -> Maintenance {
    Maintenance {
        catalog: catalog.clone(),
        pool: pool.clone(),
        attribution_days: 7,
        expired_link_days: 30,
        stop: watch::channel(false).1,
    }
}

async fn reclaim_job(pool: &PgPool, catalog: &Catalog) {
    catalog.ensure_storage_marker().await.unwrap();
    // A change of the rule has queued a scans job, which is not the one to run here.
    sql(pool, "DELETE FROM fhost.jobs WHERE kind = 'scans'").await;
    enqueue(pool, JobKind::Reclaim).await.unwrap();
    let ran = timeout(SLOW, maintenance(pool, catalog).run_one()).await;
    assert_eq!(ran.unwrap().unwrap(), Ran::Done(JobKind::Reclaim));
}

#[sqlx::test]
async fn infection_blocks_every_alias_at_once(pool: PgPool) {
    let site = Site::new(&pool).await;
    apply(&pool, &OFF).await;
    let daemon = Daemon::new(Some(EICAR));
    let (one, two) = (server(&site, &daemon).await, server(&site, &daemon).await);
    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbImage::new(4, 4)
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let files: [(&str, Vec<u8>); 3] = [
        ("first.csv", b"a,b\n1,2\n".to_vec()),
        ("second.csv", b"a,b\n1,2\n".to_vec()),
        ("pic.png", png.into_inner()),
    ];
    let mut paths = Vec::new();
    for (name, bytes) in &files {
        let (status, response) = upload(one.public, name, bytes).await;
        assert_eq!(status, 200, "{response}");
        let short = response.rsplit_once("\r\n\r\n").unwrap().1;
        paths.push(support::replica::long_path(one.public, short).await);
    }
    let get = async |replica: &Replica, path: String| {
        support::replica::raw(replica.public, "GET", &path, &[], "")
            .await
            .0
    };
    // Page, download, CSV tile and raw media, warm in the second server's caches.
    let mut served = Vec::new();
    for path in &paths {
        served.push(path.clone());
        served.push(format!("/download{path}"));
    }
    served.extend(
        paths[..2]
            .iter()
            .map(|path| format!("/csv{path}?rb=0&cb=0")),
    );
    served.push(format!("/raw{}", paths[2]));
    for path in &served {
        assert_eq!(get(&two, path.clone()).await, 200, "{path}");
    }
    served.push(format!("/thumb{}/poster.jpg", paths[2]));

    apply(&pool, &REQUIRED).await;
    for (name, bytes) in &files[1..] {
        assert_eq!(upload(one.public, name, bytes).await.0, 451);
    }
    for path in served {
        assert_eq!(get(&two, path.clone()).await, 451, "{path}");
    }
    assert_eq!(count(&pool, MALWARE).await, 2);
}

#[sqlx::test]
async fn never_published_bytes_are_deleted(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let replica = server(&site, &daemon).await;
    // A leader and two followers of the same bytes.
    let uploads: Vec<_> = (0..3).map(|_| uploading(&replica, b"never out")).collect();
    let scan = daemon.next().await;
    staged(&pool, 3).await;
    scan.reply.send(EICAR).unwrap();
    for upload in uploads {
        assert_eq!(upload.await.unwrap().0, 451);
    }
    until(
        &pool,
        "NOT EXISTS (SELECT 1 FROM fhost.generations WHERE state <> 'absent')",
    )
    .await;
    assert_eq!(count(&pool, MALWARE).await, 1);
    assert_eq!(blocks(&pool).await, 1);
    assert!(truth(&pool, "blocked FROM fhost.payloads").await);
    assert!(truth(&pool, "detection = 'Eicar-Signature' FROM fhost.scans").await);
    assert_eq!(
        count(&pool, "FROM fhost.generations WHERE hold_until IS NOT NULL").await,
        0
    );
    // The only object left is the storage marker.
    let objects = std::fs::read_dir(site.dir.path().join("data/private")).unwrap();
    assert_eq!(objects.count(), 1);
}

#[sqlx::test]
async fn an_abandoned_upload_is_discarded_at_once(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(None);
    let replica = server(&site, &daemon).await;
    let body = form("file.txt", b"walked away");
    let client = send(replica.public, body.len(), &body).await;
    let scan = daemon.next().await;
    drop(client);
    until(&pool, "NOT EXISTS (SELECT 1 FROM fhost.rate_leases)").await;
    scan.reply.send(EICAR).unwrap();
    until(
        &pool,
        "EXISTS (SELECT 1 FROM fhost.generations WHERE state = 'absent')",
    )
    .await;
}

#[sqlx::test]
async fn a_blocked_digest_is_refused_without_a_scan(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    sql(
        &pool,
        "INSERT INTO fhost.payloads (digest, blocked) VALUES (sha256('banned'), true)",
    )
    .await;
    assert_eq!(upload(replica.public, "a.txt", b"banned").await.0, 451);
    assert_eq!(daemon.scanned(), 0);
    assert!(truth(&pool, "count(*) = 0 FROM fhost.scans").await);
    assert!(truth(&pool, "state = 'absent' FROM fhost.generations").await);
}

#[sqlx::test]
async fn published_bytes_are_held_30_days(pool: PgPool) {
    apply(&pool, &OFF).await;
    let (root, catalog) = support::catalog(&pool, Limits::default());
    let live = online(&catalog, b"was live", "live").await;
    online(&catalog, b"was once", "once").await;
    sql(
        &pool,
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 day'
         WHERE canonical_name = 'once'",
    )
    .await;
    detect(&pool, &catalog, b"was live").await;
    detect(&pool, &catalog, b"was once").await;
    assert_eq!(resolved(&catalog, &live).await, Err(Error::Restricted));
    let held = format!(
        "FROM {COPY} JOIN fhost.restrictions r USING (digest)
         WHERE g.state = 'present' AND g.hold_until = r.created_at + interval '30 days'"
    );
    assert_eq!(count(&pool, &held).await, 2);
    // Only the refused new copies went.
    assert_eq!(
        count(&pool, "FROM fhost.generations WHERE state = 'absent'").await,
        2
    );
    assert_eq!(
        std::fs::read_dir(root.path().join("private"))
            .unwrap()
            .count(),
        2
    );
    assert_eq!(blocks(&pool).await, 2);
}

#[sqlx::test]
async fn duplicates_do_not_extend_the_deadline(pool: PgPool) {
    apply(&pool, &OFF).await;
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    online(&catalog, b"again and again", "file").await;
    apply(&pool, &REQUIRED).await;
    let mut daemon = Daemon::new(None);
    let upload = gate(&catalog, scanner(&daemon), b"again and again").await;
    let scan = daemon.next().await;
    // Another writer has blocked it meanwhile, with a day left on the clock.
    for statement in [
        "INSERT INTO fhost.restrictions
             (id, scope, source, kind, digest, reason, created_by_kind)
         SELECT gen_random_uuid(), 'digest', 'scanner', 'malware', digest, 'malware', 'system'
         FROM fhost.payloads",
        "UPDATE fhost.generations g SET hold_until = r.created_at + interval '1 day'
         FROM fhost.restrictions r WHERE r.digest = g.digest AND g.state = 'present'",
    ] {
        sql(&pool, statement).await;
    }
    scan.reply.send(EICAR).unwrap();
    assert_eq!(upload.await.unwrap(), Err(ScanGate::Infected));
    let unchanged = format!(
        "g.hold_until = r.created_at + interval '1 day'
         FROM {COPY} JOIN fhost.restrictions r USING (digest)"
    );
    assert!(truth(&pool, &unchanged).await);
    assert_eq!((count(&pool, MALWARE).await, blocks(&pool).await), (1, 0));

    let again = gate(&catalog, scanner(&daemon), b"again and again").await;
    assert_eq!(again.await.unwrap(), Err(ScanGate::Infected));
    assert_eq!(daemon.scanned(), 0);
    assert!(truth(&pool, &unchanged).await);
}

#[sqlx::test]
async fn a_longer_hold_wins(pool: PgPool) {
    apply(&pool, &OFF).await;
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    for (bytes, name, hold) in [
        (b"longer".as_slice(), "longer", "60 days"),
        (b"shorter".as_slice(), "shorter", "1 day"),
    ] {
        online(&catalog, bytes, name).await;
        sqlx::query(
            "UPDATE fhost.generations SET hold_until = clock_timestamp() + $1::interval
             WHERE digest = $2 AND state = 'present'",
        )
        .bind(hold)
        .bind(sha(bytes).as_slice())
        .execute(&pool)
        .await
        .unwrap();
        apply(&pool, &OFF).await;
    }
    detect(&pool, &catalog, b"longer").await;
    detect(&pool, &catalog, b"shorter").await;
    let days = |name: &str, days: &str| {
        format!(
            "g.hold_until BETWEEN clock_timestamp() + interval '{days} days' - interval '1 hour'
                 AND clock_timestamp() + interval '{days} days'
             FROM {COPY} WHERE g.digest = sha256('{name}')"
        )
    };
    assert!(truth(&pool, &days("longer", "60")).await);
    assert!(truth(&pool, &days("shorter", "30")).await);
}

#[sqlx::test]
async fn reclaim_deletes_after_the_deadline(pool: PgPool) {
    apply(&pool, &OFF).await;
    let (root, catalog) = support::catalog(&pool, Limits::default());
    let infected = online(&catalog, b"infected", "infected").await;
    let quarantined = online(&catalog, b"quarantined", "quarantined").await;
    // Both links are permanent.
    sql(&pool, "UPDATE fhost.links SET expires_at = NULL").await;
    for statement in [
        "INSERT INTO fhost.restrictions
             (id, scope, source, kind, digest, reason, created_by_kind)
         SELECT gen_random_uuid(), 'digest', 'manual', 'quarantine', sha256('quarantined'),
             'abuse', 'system'",
        "UPDATE fhost.payloads SET blocked = true WHERE digest = sha256('quarantined')",
    ] {
        sql(&pool, statement).await;
    }
    detect(&pool, &catalog, b"infected").await;
    let present = "FROM fhost.generations WHERE state = 'present'";

    reclaim_job(&pool, &catalog).await;
    assert_eq!(count(&pool, present).await, 2);

    lapse(&pool).await;
    reclaim_job(&pool, &catalog).await;
    // The quarantined file keeps its bytes for as long as it has a link.
    assert_eq!(count(&pool, present).await, 1);
    assert!(truth(&pool, &format!("digest = sha256('quarantined') {present}")).await);
    // The marker and the quarantined file.
    assert_eq!(
        std::fs::read_dir(root.path().join("private"))
            .unwrap()
            .count(),
        2
    );
    assert_eq!(resolved(&catalog, &infected).await, Err(Error::Restricted));
    assert_eq!(
        resolved(&catalog, &quarantined).await,
        Err(Error::Restricted)
    );
    assert_eq!((count(&pool, MALWARE).await, blocks(&pool).await), (1, 1));
    assert!(
        truth(
            &pool,
            "count(*) = 1 FROM fhost.scans WHERE infected_at IS NOT NULL"
        )
        .await
    );
    // The same bytes bring nothing back.
    let daemon = Daemon::new(Some(OK));
    let again = gate(&catalog, scanner(&daemon), b"infected").await;
    assert_eq!(again.await.unwrap(), Err(ScanGate::Infected));
    assert_eq!(count(&pool, present).await, 1);
}

#[sqlx::test]
async fn hold_added_during_reclaim_wins(pool: PgPool) {
    apply(&pool, &OFF).await;
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    online(&catalog, b"contested", "file").await;
    detect(&pool, &catalog, b"contested").await;
    lapse(&pool).await;
    let generation: Uuid = sqlx::query_scalar(&format!("SELECT g.generation FROM {COPY}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    // A staff hold, and then a release of the block, land while reclaim waits.
    for change in [
        "UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 day'
         WHERE state = 'present'",
        "UPDATE fhost.restrictions SET lifted_at = clock_timestamp(), lifted_by_kind = 'system',
             lift_reason = 'false_positive'",
    ] {
        assert!(
            catalog
                .reclaimable(None, 10)
                .await
                .unwrap()
                .0
                .contains(&generation)
        );
        let mut holder = session(&pool).await;
        let mut tx = holder.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM fhost.payloads FOR UPDATE")
            .execute(&mut *tx)
            .await
            .unwrap();
        let meanwhile = async {
            blocked(&pool, 1).await;
            sqlx::query(change).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
        };
        let (reclaimed, ()) = tokio::join!(catalog.reclaim(generation), meanwhile);
        assert_eq!(reclaimed, Ok(false), "{change}");
        lapse(&pool).await;
    }
    assert!(truth(&pool, &format!("g.state = 'present' FROM {COPY}")).await);
}

#[sqlx::test]
async fn a_race_between_publish_and_detection_never_leaves_a_live_link(pool: PgPool) {
    apply(&pool, &REQUIRED).await;
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    for (bytes, detection_first) in [(b"first".as_slice(), true), (b"other".as_slice(), false)] {
        // Clean by a daemon of another version: good to publish, yet the gate scans again.
        let name = if detection_first { "first" } else { "other" };
        apply(&pool, &REQUIRED).await;
        scanned_clean(&pool, name, "0 seconds").await;
        sql(&pool, "UPDATE fhost.scans SET engine = '0.1'").await;
        let mut daemon = Daemon::new(None);
        let scanning = gate(&catalog, scanner(&daemon), bytes).await;
        let scan = daemon.next().await;
        let staged = catalog.stage(source(&[bytes])).await.unwrap();

        // Holds back whoever writes first, digest lock in hand.
        let mut holder = session(&pool).await;
        let mut tx = holder.begin().await.unwrap();
        let table = if detection_first {
            "LOCK TABLE fhost.restrictions IN EXCLUSIVE MODE"
        } else {
            "LOCK TABLE fhost.links IN SHARE MODE"
        };
        sqlx::query(table).execute(&mut *tx).await.unwrap();
        let publishing = catalog.publish(
            staged,
            CanonicalName::new(name, ".txt"),
            ByteKind::Text,
            Retention::Permanent,
        );
        let published = if detection_first {
            let detection = async {
                scan.reply.send(EICAR).unwrap();
                blocked(&pool, 1).await;
            };
            detection.await;
            let release = async {
                blocked(&pool, 2).await;
                tx.commit().await.unwrap();
            };
            tokio::join!(publishing, release).0
        } else {
            let detection = async {
                blocked(&pool, 1).await;
                scan.reply.send(EICAR).unwrap();
                blocked(&pool, 2).await;
                tx.commit().await.unwrap();
            };
            tokio::join!(publishing, detection).0
        };
        assert_eq!(scanning.await.unwrap(), Err(ScanGate::Infected));
        match published {
            Ok(link) => {
                assert!(!detection_first);
                assert_eq!(resolved(&catalog, &link).await, Err(Error::Restricted));
            }
            Err(error) => {
                assert!(detection_first);
                assert_eq!(error, Error::Restricted);
            }
        }
        sql(&pool, "DELETE FROM fhost.scans").await;
    }
    assert_eq!(links(&pool).await, 1);
}

/// An admin of the site, the content's subject and its malware restriction.
struct Release {
    admin: support::replica::Session,
    action: serde_json::Value,
    subject: String,
}

/// A published file that a re-upload then found infected.
async fn found_online(
    site: &Site,
    daemon: &Daemon,
    replica: &Replica,
    bytes: &'static [u8],
) -> (Link, Release) {
    apply(&site.pool, &OFF).await;
    let link = online(&site.catalog, bytes, "file").await;
    apply(&site.pool, &REQUIRED).await;
    daemon.rules().verdict = Some(EICAR);
    assert_eq!(upload(replica.public, "file.txt", bytes).await.0, 451);
    let restriction: Uuid = sqlx::query_scalar(&format!("SELECT id {MALWARE}"))
        .fetch_one(&site.pool)
        .await
        .unwrap();
    let release = Release {
        admin: support::replica::login(replica.admin, "admin").await,
        action: json!({ "type": "restore", "restriction_ids": [restriction.to_string()] }),
        subject: site.content_subject(&link).await,
    };
    (link, release)
}

impl Release {
    /// Previews and applies the release; the status and the error or result.
    async fn attempt(&self, replica: &Replica) -> (u16, serde_json::Value) {
        let (status, impact) =
            support::replica::preview(replica.admin, &self.admin, &self.action, "false_positive")
                .await;
        assert_eq!(status, 200, "{impact}");
        support::replica::apply(
            replica.admin,
            &self.admin,
            &self.action,
            "false_positive",
            &impact,
            false,
        )
        .await
    }

    async fn detail(&self, replica: &Replica) -> serde_json::Value {
        let path = format!("/api/v1/files/{}", self.subject);
        let (status, file) = support::replica::get(replica.admin, &self.admin, &path).await;
        assert_eq!(status, 200, "{file}");
        file
    }
}

/// The attempt is refused saying `why`, and nothing has changed.
async fn refuses(pool: &PgPool, release: &Release, replica: &Replica, why: &str) {
    let state = "SELECT concat_ws('|',
         (SELECT count(*) FROM fhost.restrictions WHERE lifted_at IS NULL),
         (SELECT count(*) FROM fhost.staff_audit WHERE action = 'restriction_restore'),
         (SELECT concat_ws(',', clean_at, infected_at, lease_token, failure) FROM fhost.scans))";
    let before: String = sqlx::query_scalar(state).fetch_one(pool).await.unwrap();
    let (status, body) = release.attempt(replica).await;
    assert_eq!((status, body["error"].as_str()), (409, Some(why)), "{body}");
    let after: String = sqlx::query_scalar(state).fetch_one(pool).await.unwrap();
    assert_eq!(after, before, "{why}");
}

#[sqlx::test]
async fn restore_needs_an_admin_and_a_clean_scan(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (link, release) = found_online(&site, &daemon, &replica, b"false alarm").await;

    let file = release.detail(&replica).await;
    assert_eq!(file["malware"]["detection"], "Eicar-Signature", "{file}");
    assert_eq!(file["malware"]["deletes_at"], file["hold_until"], "{file}");
    assert!(file["malware"]["detected_at"].is_string(), "{file}");

    support::replica::create_moderator(replica.admin, &release.admin, "mod").await;
    let moderator = support::replica::login(replica.admin, "mod").await;
    let (status, body) =
        support::replica::preview(replica.admin, &moderator, &release.action, "false_positive")
            .await;
    assert_eq!((status, body["error"].as_str()), (403, Some("forbidden")));

    daemon.scanned();
    refuses(&pool, &release, &replica, "still detected as malware").await;
    assert_eq!(daemon.scanned(), 1);

    daemon.rules().verdict = Some(OK);
    let held = release.detail(&replica).await["hold_until"].clone();
    let (status, body) = release.attempt(&replica).await;
    assert_eq!(status, 200, "{body}");
    // A fresh scan, not the one that was just answered for these bytes.
    assert_eq!(daemon.scanned(), 1);
    assert_eq!(resolved(&site.catalog, &link).await, Ok(()));
    let file = release.detail(&replica).await;
    assert_eq!(file["malware"], serde_json::Value::Null, "{file}");
    assert_eq!(file["hold_until"], held);
    assert!(
        truth(
            &pool,
            "clean_at > infected_at AND lease_token IS NULL FROM fhost.scans"
        )
        .await
    );
    assert_eq!(
        count(
            &pool,
            "FROM fhost.staff_audit WHERE action = 'restriction_restore'"
        )
        .await,
        1
    );
    assert_eq!(
        upload(replica.public, "file.txt", b"false alarm").await.0,
        200
    );
}

/// A detection recorded while the release scan runs wins.
#[sqlx::test]
async fn a_release_overtaken_by_another_writer_changes_nothing(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (link, release) = found_online(&site, &daemon, &replica, b"overtaken").await;
    daemon.scanned();
    daemon.rules().verdict = None;
    let attempt = release.attempt(&replica);
    let overtake = async {
        let scan = daemon.next().await;
        sql(
            &pool,
            "UPDATE fhost.scans SET lease_token = NULL, lease_until = NULL,
                 infected_at = clock_timestamp()",
        )
        .await;
        scan.reply.send(OK).unwrap();
    };
    let ((status, body), ()) = tokio::join!(attempt, overtake);
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("state conflict")),
        "{body}"
    );
    assert_eq!(resolved(&site.catalog, &link).await, Err(Error::Restricted));
}

#[sqlx::test]
async fn restore_refuses_when_bytes_are_gone_or_the_scanner_is_down(pool: PgPool) {
    let site = site(&pool).await;
    let daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (_link, release) = found_online(&site, &daemon, &replica, b"kept back").await;

    daemon.rules().verdict = Some(b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0");
    refuses(
        &pool,
        &release,
        &replica,
        "file exceeds the malware scan limits",
    )
    .await;
    daemon.rules().verdict = Some(b"stream: what ERROR\0");
    refuses(&pool, &release, &replica, "scanner unavailable").await;

    // A server of its own each time, so that none has a remembered answer.
    let stale = Daemon::new(Some(OK));
    stale.rules().signed = Utc::now() - Duration::from_secs(49 * 3600);
    let behind = server(&site, &stale).await;
    refuses(
        &pool,
        &release,
        &behind,
        "scanner signatures are out of date",
    )
    .await;
    let unset = site.replica().await;
    refuses(&pool, &release, &unset, "no scanner is configured").await;
    let down = server(&site, &daemon).await;
    daemon.stop();
    refuses(&pool, &release, &down, "scanner unavailable").await;

    let daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let key: String = sqlx::query_scalar(&format!("SELECT g.storage_key FROM {COPY}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    std::fs::remove_file(site.dir.path().join("data").join(key)).unwrap();
    // Cleanup deletes nothing on storage that holds none of the known files.
    apply(&pool, &OFF).await;
    online(&site.catalog, b"bystander", "bystander").await;
    apply(&pool, &REQUIRED).await;
    refuses(&pool, &release, &replica, "stored bytes are gone").await;
    lapse(&pool).await;
    reclaim_job(&pool, &site.catalog).await;
    refuses(&pool, &release, &replica, "stored bytes are gone").await;
    let file = release.detail(&replica).await;
    assert_eq!(
        file["malware"]["deletes_at"],
        serde_json::Value::Null,
        "{file}"
    );
}

#[sqlx::test]
async fn restore_does_not_revive_expired_links(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (link, release) = found_online(&site, &daemon, &replica, b"expired").await;
    sql(
        &pool,
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second'",
    )
    .await;
    daemon.scanned();
    daemon.rules().verdict = Some(OK);
    let (status, body) = release.attempt(&replica).await;
    assert_eq!(status, 200, "{body}");
    // Scanned although no link could become visible.
    assert_eq!(daemon.scanned(), 1);
    assert_eq!(body["results"][0]["visible_links_remaining"], false);
    assert_eq!(resolved(&site.catalog, &link).await, Err(Error::NotFound));
    assert!(truth(&pool, "state = 'expired' FROM fhost.links").await);
}

#[sqlx::test]
async fn an_older_infection_beats_a_newer_clean_result(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    let mut daemon = Daemon::new(None);
    let upload = gate(&catalog, scanner(&daemon), b"missed").await;
    let scan = daemon.next().await;
    sql(
        &pool,
        "UPDATE fhost.scans SET clean_at = clock_timestamp(), clean_revision = 1,
             engine = '1.5.5', signatures = 28219",
    )
    .await;
    scan.reply.send(EICAR).unwrap();
    assert_eq!(upload.await.unwrap(), Err(ScanGate::Infected));
    assert!(truth(&pool, "infected_at > clean_at FROM fhost.scans").await);
    assert_eq!(count(&pool, MALWARE).await, 1);
}

thread_local! {
    /// What this test's thread logged; `sqlx::test` runs each test on its own.
    static LOGGED: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct Log;

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGGED.with_borrow_mut(|logged| logged.extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[sqlx::test]
async fn a_waiting_upload_logs_an_outage_once(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    scanned(
        &pool,
        "waited",
        "lease_token, lease_until",
        "gen_random_uuid(), clock_timestamp() + interval '1 hour'",
    )
    .await;
    // Global, as in maintenance.rs; only this thread's lines are counted.
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(|| Log)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let staged = catalog.stage(source(&[b"waited"])).await.unwrap();
    let scanner = Scanner::new(PathBuf::from("/nonexistent/clamd.sock"), MAX);
    let waited = catalog
        .ensure_scanned(&scanner, &staged, Duration::from_secs(3))
        .await;
    assert_eq!(waited, Err(ScanGate::Unavailable));
    let logged = String::from_utf8(LOGGED.take()).unwrap();
    assert_eq!(logged.matches("scanner unavailable").count(), 1, "{logged}");
}

/// Longer than the ten tries that any other result is given.
#[sqlx::test]
async fn a_detection_survives_a_database_outage(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    for statement in [
        "CREATE SEQUENCE outage",
        "CREATE FUNCTION break_for_a_while() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF nextval('outage') <= 12 THEN RAISE EXCEPTION 'outage'; END IF;
             RETURN NEW;
         END $$",
        "CREATE TRIGGER outage BEFORE INSERT ON fhost.restrictions
         FOR EACH ROW EXECUTE FUNCTION break_for_a_while()",
    ] {
        sql(&pool, statement).await;
    }
    let daemon = Daemon::new(Some(EICAR));
    let upload = gate(&catalog, scanner(&daemon), b"outage").await;
    assert_eq!(upload.await.unwrap(), Err(ScanGate::Infected));
    assert_eq!((count(&pool, MALWARE).await, blocks(&pool).await), (1, 1));
}

#[sqlx::test]
async fn detection_leaves_a_pending_purge_alone(pool: PgPool) {
    apply(&pool, &OFF).await;
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let link = online(&site.catalog, b"purged meanwhile", "file").await;
    apply(&pool, &REQUIRED).await;
    let mut daemon = Daemon::new(None);
    let upload = gate(&site.catalog, scanner(&daemon), b"purged meanwhile").await;
    let scan = daemon.next().await;

    // Committed, with the deletion still to come.
    let admin = support::replica::login(replica.admin, "admin").await;
    let subject = site.content_subject(&link).await;
    sql(
        &pool,
        "UPDATE fhost.payloads SET purge_pending = true, generation = NULL, blocked = true",
    )
    .await;
    sql(
        &pool,
        "UPDATE fhost.generations SET state = 'deleting', lease_until = clock_timestamp()
         WHERE state = 'present'",
    )
    .await;
    sql(
        &pool,
        "INSERT INTO fhost.purges (id, digest, initiated_at)
         SELECT gen_random_uuid(), digest, clock_timestamp() FROM fhost.payloads",
    )
    .await;
    scan.reply.send(EICAR).unwrap();
    assert_eq!(upload.await.unwrap(), Err(ScanGate::Infected));

    assert_eq!((count(&pool, MALWARE).await, blocks(&pool).await), (1, 1));
    assert_eq!(
        count(&pool, "FROM fhost.generations WHERE hold_until IS NOT NULL").await,
        0
    );
    assert!(truth(&pool, "purge_pending FROM fhost.payloads").await);
    assert!(truth(&pool, "completed_at IS NULL FROM fhost.purges").await);
    // The purge can still finish.
    let path = format!("/api/v1/purges/{subject}/retry");
    let (status, body) =
        support::replica::send(replica.admin, &admin, "POST", &path, &json!({})).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        truth(
            &pool,
            "count(*) = 0 FROM fhost.generations WHERE state <> 'absent'"
        )
        .await
    );
}

#[sqlx::test]
async fn purge_of_held_malware_needs_release_hold(pool: PgPool) {
    let site = site(&pool).await;
    let daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (link, release) = found_online(&site, &daemon, &replica, b"held evidence").await;
    apply(&pool, &OFF).await;
    let other = online(&site.catalog, b"unrelated", "other").await;
    let other = site.content_subject(&other).await;
    let held = "a hold or protected operation prevents purge; release the hold first";
    for subjects in [vec![&release.subject], vec![&release.subject, &other]] {
        let purge = json!({ "type": "purge", "subjects": subjects });
        let (status, body) =
            support::replica::preview(replica.admin, &release.admin, &purge, "abuse").await;
        assert_eq!((status, body["error"].as_str()), (409, Some(held)));
    }
    assert_eq!(count(&pool, "FROM fhost.purges").await, 0);

    for kind in ["release_hold", "purge"] {
        let action = json!({ "type": kind, "subjects": [release.subject] });
        let impact = support::replica::previewed(replica.admin, &release.admin, &action).await;
        let (status, body) = support::replica::apply(
            replica.admin,
            &release.admin,
            &action,
            "abuse",
            &impact,
            false,
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }
    let gone = format!(
        "count(*) = 0 FROM fhost.generations g JOIN fhost.links l USING (digest)
         WHERE l.id = '{}' AND g.state <> 'absent'",
        link.id
    );
    assert!(truth(&pool, &gone).await);
}

#[sqlx::test]
async fn bulk_release_with_one_refusal_changes_nothing(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (_, mut release) = found_online(&site, &daemon, &replica, b"really clean").await;
    apply(&pool, &OFF).await;
    online(&site.catalog, b"really bad", "bad").await;
    apply(&pool, &REQUIRED).await;
    daemon.rules().verdict = Some(EICAR);
    assert_eq!(
        upload(replica.public, "bad.txt", b"really bad").await.0,
        451
    );
    let ids: Vec<String> = sqlx::query_scalar(&format!("SELECT id::text {MALWARE}"))
        .fetch_all(&pool)
        .await
        .unwrap();
    release.action = json!({ "type": "restore", "restriction_ids": ids });
    daemon.scanned();
    daemon.rules().verdict = None;

    let (status, impact) = support::replica::preview(
        replica.admin,
        &release.admin,
        &release.action,
        "false_positive",
    )
    .await;
    assert_eq!(status, 200, "{impact}");
    let applying = support::replica::apply(
        replica.admin,
        &release.admin,
        &release.action,
        "false_positive",
        &impact,
        true,
    );
    // The clean file first or second, the other one refuses the whole batch.
    let answering = async {
        loop {
            let scan = daemon.next().await;
            let bad = scan.body == b"really bad";
            scan.reply.send(if bad { EICAR } else { OK }).unwrap();
            if bad {
                break;
            }
        }
    };
    let ((status, body), ()) = tokio::join!(applying, answering);
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("still detected as malware")),
        "{body}"
    );
    assert_eq!(count(&pool, MALWARE).await, 2);
    assert_eq!(
        count(&pool, "FROM fhost.scans WHERE clean_at IS NOT NULL").await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "FROM fhost.staff_audit WHERE action = 'restriction_restore'"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "FROM fhost.action_confirmations WHERE consumed_at IS NOT NULL"
        )
        .await,
        0
    );
    assert_eq!(count(&pool, "FROM fhost.payloads WHERE blocked").await, 2);
}

#[sqlx::test]
async fn release_with_malware_and_quarantine_keeps_the_quarantine(pool: PgPool) {
    let site = site(&pool).await;
    let daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (link, release) = found_online(&site, &daemon, &replica, b"twice blocked").await;
    let quarantine = json!({ "type": "quarantine", "subjects": [release.subject] });
    let impact = support::replica::previewed(replica.admin, &release.admin, &quarantine).await;
    let (status, body) = support::replica::apply(
        replica.admin,
        &release.admin,
        &quarantine,
        "abuse",
        &impact,
        false,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    daemon.rules().verdict = Some(OK);
    let (status, body) = release.attempt(&replica).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["digest_blocked"], true);
    assert_eq!(body["results"][0]["visible_links_remaining"], false);
    assert_eq!(count(&pool, MALWARE).await, 0);
    assert!(
        truth(
            &pool,
            "count(*) = 1 FROM fhost.restrictions WHERE lifted_at IS NULL AND kind = 'quarantine'"
        )
        .await
    );
    assert_eq!(resolved(&site.catalog, &link).await, Err(Error::Restricted));
    assert_eq!(
        upload(replica.public, "file.txt", b"twice blocked").await.0,
        451
    );
}

/// A release whose scan is held, and `meanwhile` done before the daemon answers.
async fn release_during(
    release: &Release,
    replica: &Replica,
    daemon: &mut Daemon,
    meanwhile: &str,
    pool: &PgPool,
) -> (u16, serde_json::Value) {
    daemon.scanned();
    daemon.rules().verdict = None;
    let overtake = async {
        let scan = daemon.next().await;
        sql(pool, meanwhile).await;
        scan.reply.send(OK).unwrap();
    };
    tokio::join!(release.attempt(replica), overtake).0
}

#[sqlx::test]
async fn a_release_after_its_lease_expired_is_refused(pool: PgPool) {
    let site = site(&pool).await;
    let mut daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (link, release) = found_online(&site, &daemon, &replica, b"too slow").await;
    let expire = "UPDATE fhost.scans SET lease_until = clock_timestamp()";
    let (status, body) = release_during(&release, &replica, &mut daemon, expire, &pool).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("state conflict")),
        "{body}"
    );
    assert_eq!(count(&pool, MALWARE).await, 1);
    assert!(truth(&pool, "clean_at IS NULL FROM fhost.scans").await);
    assert_eq!(resolved(&site.catalog, &link).await, Err(Error::Restricted));
}

/// The bytes passed their verification moments before, so this is storage failing.
#[sqlx::test]
async fn a_release_that_loses_storage_is_unavailable(pool: PgPool) {
    let site = site(&pool).await;
    let daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    let (_, release) = found_online(&site, &daemon, &replica, b"flaky").await;
    let key: String = sqlx::query_scalar(&format!("SELECT g.storage_key FROM {COPY}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    // A fresh server asks for the engine between verifying the bytes and scanning them.
    let daemon = Daemon::new(Some(OK));
    let replica = server(&site, &daemon).await;
    daemon.rules().loses = Some(site.dir.path().join("data").join(key));
    let (status, body) = release.attempt(&replica).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(count(&pool, MALWARE).await, 1);
    assert!(
        truth(
            &pool,
            "clean_at IS NULL AND lease_token IS NULL FROM fhost.scans"
        )
        .await
    );
}

// Scan what is already there, and again every week.

const BROKEN: &[u8] = b"stream: broken ERROR\0";

/// Files published while no scan was required, then the rule that requires one, and a
/// worker whose daemon answers every file with `verdict`.
async fn library(
    pool: &PgPool,
    files: &[&'static [u8]],
    verdict: Option<&'static [u8]>,
) -> (TempDir, Catalog, Daemon, Vec<Link>) {
    apply(pool, &OFF).await;
    let (root, catalog) = support::catalog(pool, Limits::default());
    catalog.ensure_storage_marker().await.unwrap();
    let mut links = Vec::new();
    for (n, bytes) in files.iter().enumerate() {
        links.push(online(&catalog, bytes, &format!("f{n}")).await);
    }
    apply(pool, &REQUIRED).await;
    let daemon = Daemon::new(verdict);
    let catalog = catalog.with_scanner(scanner(&daemon));
    (root, catalog, daemon, links)
}

/// Queues the scans job, if nothing has yet, and runs it.
async fn pass(pool: &PgPool, catalog: &Catalog) -> Ran {
    due_scans_job(pool).await;
    let ran = timeout(SLOW, maintenance(pool, catalog).run_one()).await;
    ran.unwrap().unwrap()
}

/// [`pass`] on its own, for a test that holds the daemon.
fn passing(pool: &PgPool, maintenance: Maintenance) -> JoinHandle<Result<Ran, JobError>> {
    let pool = pool.clone();
    tokio::spawn(async move {
        due_scans_job(&pool).await;
        maintenance.run_one().await
    })
}

/// A scans job that is due now: a new one, or the one that waits to be tried again.
async fn due_scans_job(pool: &PgPool) {
    // `policy retry` queues the nsfw job too, which `run_one` could take first.
    sql(pool, "DELETE FROM fhost.jobs WHERE kind = 'nsfw'").await;
    enqueue(pool, JobKind::Scans).await.unwrap();
    sql(
        pool,
        "UPDATE fhost.jobs SET run_after = clock_timestamp()
         WHERE kind = 'scans' AND state = 'pending'",
    )
    .await;
}

const DONE: Ran = Ran::Done(JobKind::Scans);
const FAILED: Ran = Ran::Failed(JobKind::Scans);

/// State, attempts and failure of the newest scans job.
async fn scans_job(pool: &PgPool) -> (String, i32, Option<String>) {
    sqlx::query_as(
        "SELECT state, attempts, failure FROM fhost.jobs
         WHERE kind = 'scans' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The scan row of `bytes` satisfies `condition`.
async fn row(pool: &PgPool, bytes: &[u8], condition: &str) -> bool {
    sqlx::query_scalar(&format!(
        "SELECT coalesce((SELECT {condition} FROM fhost.scans WHERE digest = $1), false)"
    ))
    .bind(sha(bytes).as_slice())
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every retry that is waiting comes due, as time would.
async fn waited(pool: &PgPool) {
    sql(
        pool,
        "UPDATE fhost.scans SET next_at = clock_timestamp() WHERE next_at IS NOT NULL",
    )
    .await;
}

async fn retry(pool: &PgPool) -> String {
    let (code, stdout, stderr) = zero(pool, &["policy", "retry"], &[]).await;
    assert_eq!(code, Some(0), "{stderr}");
    stdout
}

#[sqlx::test]
async fn backfill_scans_every_present_file(pool: PgPool) {
    let files: [&[u8]; 3] = [b"one", b"two", b"three"];
    let (_root, catalog, mut daemon, _) = library(&pool, &files, Some(OK)).await;
    // Changing the rule has queued the job already, and repeating it queues nothing.
    assert_eq!(scans_job(&pool).await.0, "pending");
    // An expired link does not excuse the bytes that are still stored.
    sql(
        &pool,
        "UPDATE fhost.links SET state = 'expired' WHERE canonical_name = 'f0'",
    )
    .await;
    assert!(status(&pool).await.1.contains("never_scanned=3 "));
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 3);
    let (code, stdout) = status(&pool).await;
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("clean=3 never_scanned=0 "), "{stdout}");
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 0);
    apply(&pool, &REQUIRED).await;
    assert_eq!(scans_job(&pool).await.0, "succeeded");
}

#[sqlx::test]
async fn backfill_blocks_what_it_finds(pool: PgPool) {
    let (_root, catalog, _daemon, links) = library(&pool, &[b"bad"], Some(EICAR)).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(resolved(&catalog, &links[0]).await, Err(Error::Restricted));
    assert_eq!((count(&pool, MALWARE).await, blocks(&pool).await), (1, 1));
}

#[sqlx::test]
async fn due_after_rescan_days_only(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"one", b"two"], Some(OK)).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 2);
    // Newer signatures alone make nothing due, nor does six days and a bit.
    daemon.rules().signatures += 1;
    sql(
        &pool,
        "UPDATE fhost.scans SET clean_at = clock_timestamp() - interval '6 days 23 hours'",
    )
    .await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 0);
    sqlx::query(
        "UPDATE fhost.scans SET clean_at = clock_timestamp() - interval '7 days 1 minute'
         WHERE digest = $1",
    )
    .bind(sha(b"two").as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.next().await.body, b"two");
    assert_eq!(daemon.scanned(), 0);
}

#[sqlx::test]
async fn new_revision_makes_everything_due(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"one", b"two"], Some(OK)).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 2);
    apply(
        &pool,
        &[("SCAN_VIRUS", "required"), ("SCAN_RESCAN_DAYS", "30")],
    )
    .await;
    assert_eq!(scans_job(&pool).await.0, "pending");
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 2);
}

#[sqlx::test]
async fn outage_keeps_links_and_fails_visibly(pool: PgPool) {
    let (_root, catalog, daemon, links) = library(&pool, &[b"one"], Some(OK)).await;
    let untouched = "NOT EXISTS (SELECT 1 FROM fhost.scans)";
    daemon.rules().signed = Utc::now() - Duration::from_secs(3 * 86_400);
    assert_eq!(pass(&pool, &catalog).await, FAILED);
    daemon.stop();
    // Asked afresh, as the answer about the engine stands for a few seconds.
    let catalog = catalog.with_scanner(scanner(&daemon));
    assert_eq!(pass(&pool, &catalog).await, FAILED);
    assert_eq!(
        scans_job(&pool).await,
        ("pending".into(), 2, Some("scanner".into()))
    );
    for _ in 2..5 {
        assert_eq!(pass(&pool, &catalog).await, FAILED);
    }
    assert_eq!(
        scans_job(&pool).await,
        ("failed".into(), 5, Some("scanner".into()))
    );
    assert!(truth(&pool, untouched).await);
    assert_eq!(resolved(&catalog, &links[0]).await, Ok(()));
    let (code, stdout, _) = zero(&pool, &["maintenance", "status"], &[]).await;
    assert_eq!(code, Some(1));
    assert!(
        stdout.contains(
            "scans state=failed last_success=never attempts=5 failure=scanner health=failed\n"
        ),
        "{stdout}"
    );

    // A worker with no socket says the same, as long as scans are required.
    let (_other, unset) = support::catalog(&pool, Limits::default());
    assert_eq!(pass(&pool, &unset).await, FAILED);
    assert_eq!(scans_job(&pool).await.2.as_deref(), Some("scanner"));
    apply(&pool, &OFF).await;
    assert_eq!(pass(&pool, &unset).await, DONE);
}

#[sqlx::test]
async fn a_daemon_that_dies_mid_file_fails_that_file_only(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"one", b"two"], None).await;
    let running = passing(&pool, maintenance(&pool, &catalog));
    let held = daemon.next().await;
    let bytes = held.body.clone();
    daemon.stop();
    drop(held);
    assert_eq!(running.await.unwrap(), Ok(FAILED));
    assert_eq!(scans_job(&pool).await.2.as_deref(), Some("scanner"));
    assert!(
        row(
            &pool,
            &bytes,
            "failure = 'scanner' AND failures = 1 AND lease_token IS NULL
             AND next_at <= clock_timestamp() + interval '5 minutes'"
        )
        .await
    );
    assert_eq!(count(&pool, "FROM fhost.scans").await, 1);
}

#[sqlx::test]
async fn a_crashing_file_is_counted_and_does_not_block_the_next_pass(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"one", b"two"], None).await;
    let running = passing(&pool, maintenance(&pool, &catalog));
    let held = daemon.next().await;
    let crasher = held.body.clone();
    daemon.stop();
    drop(held);
    assert_eq!(running.await.unwrap(), Ok(FAILED));

    // The daemon is back, and the file's retry has come due: the other one still goes first.
    waited(&pool).await;
    let mut daemon = Daemon::new(None);
    let catalog = catalog.with_scanner(scanner(&daemon));
    let running = passing(&pool, maintenance(&pool, &catalog));
    let held = daemon.next().await;
    assert_ne!(held.body, crasher);
    held.reply.send(OK).unwrap();
    let held = daemon.next().await;
    assert_eq!(held.body, crasher);
    daemon.stop();
    drop(held);
    assert_eq!(running.await.unwrap(), Ok(FAILED));
    assert!(row(&pool, &crasher, "failure = 'scanner' AND failures = 2").await);
    assert!(status(&pool).await.1.contains("failing=1 "));
    assert_eq!(
        count(&pool, "FROM fhost.scans WHERE clean_at IS NOT NULL").await,
        1
    );
}

#[sqlx::test]
async fn new_files_go_before_retries(pool: PgPool) {
    let files: [&[u8]; 3] = [b"new", b"stale", b"retry"];
    let (_root, catalog, mut daemon, _) = library(&pool, &files, Some(OK)).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 3);
    for (bytes, change) in [
        (b"new".as_slice(), "DELETE FROM fhost.scans"),
        (
            b"stale",
            "UPDATE fhost.scans SET clean_at = clock_timestamp() - interval '8 days'",
        ),
        (
            b"retry",
            "UPDATE fhost.scans SET failure = 'scanner', failures = 1, next_at = NULL",
        ),
    ] {
        sqlx::query(&format!("{change} WHERE digest = $1"))
            .bind(sha(bytes).as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    assert_eq!(pass(&pool, &catalog).await, DONE);
    for expected in files {
        assert_eq!(daemon.next().await.body, expected);
    }
}

/// The daemon dies between two files, while its last answer about itself still stands.
#[sqlx::test]
async fn a_file_that_never_reached_the_daemon_is_not_blamed(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"one", b"two"], None).await;
    let catalog = catalog.with_scanner(scanner(&daemon).with_engine_cache(SLOW * 60));
    let running = passing(&pool, maintenance(&pool, &catalog));
    let held = daemon.next().await;
    daemon.stop();
    held.reply.send(OK).unwrap();
    assert_eq!(running.await.unwrap(), Ok(FAILED));
    assert_eq!(scans_job(&pool).await.2.as_deref(), Some("scanner"));
    assert!(
        truth(
            &pool,
            "NOT EXISTS (SELECT 1 FROM fhost.scans
                         WHERE failure IS NOT NULL OR lease_token IS NOT NULL)"
        )
        .await
    );
    assert_eq!(
        count(&pool, "FROM fhost.scans WHERE clean_at IS NOT NULL").await,
        1
    );
    // The other file was leased, so it was the connection that failed, not the question.
    assert_eq!(count(&pool, "FROM fhost.scans").await, 2);
}

/// The same between a health answer and an upload of content that is stored already.
#[sqlx::test]
async fn an_upload_that_never_reached_the_daemon_blames_no_file(pool: PgPool) {
    let (_root, catalog, daemon, _) = library(&pool, &[b"stored"], None).await;
    let scanner = scanner(&daemon).with_engine_cache(SLOW * 60);
    catalog.scan_health(&scanner).await.unwrap();
    daemon.stop();
    let upload = gate(&catalog, scanner, b"stored").await;
    assert_eq!(upload.await.unwrap(), Err(ScanGate::Unavailable));
    assert!(
        row(
            &pool,
            b"stored",
            "failure IS NULL AND failures = 0 AND lease_token IS NULL"
        )
        .await
    );
}

/// A quarantined file is skipped by the job, so a restore has to ask for its scan.
#[sqlx::test]
async fn restoring_a_quarantine_queues_a_scan(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let http = site.publish(b"by http", "http").await;
    let direct = site.publish(b"by call", "call").await;
    let vouched = site.publish(b"vouched", "vouched").await;
    let admin = support::replica::login(replica.admin, "admin").await;
    let apply_http = async |action: serde_json::Value, reason: &str| {
        let (status, impact) =
            support::replica::preview(replica.admin, &admin, &action, reason).await;
        assert_eq!(status, 200, "{impact}");
        let (status, body) =
            support::replica::apply(replica.admin, &admin, &action, reason, &impact, false).await;
        assert_eq!(status, 200, "{body}");
    };
    for link in [&http, &direct, &vouched] {
        let subject = site.content_subject(link).await;
        apply_http(
            json!({ "type": "quarantine", "subjects": [subject] }),
            "abuse",
        )
        .await;
    }
    apply(&pool, &REQUIRED).await;
    scanned_clean(&pool, "vouched", "1 hour").await;
    // Long enough for a file never scanned to count as late.
    activated(&pool, "25 hours").await;
    sql(&pool, "DELETE FROM fhost.jobs").await;
    let restriction = async |bytes: &[u8]| -> Uuid {
        sqlx::query_scalar("SELECT id FROM fhost.restrictions WHERE digest = $1")
            .bind(sha(bytes).as_slice())
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let restore = async |bytes: &[u8]| {
        let id = restriction(bytes).await.to_string();
        apply_http(
            json!({ "type": "restore", "restriction_ids": [id] }),
            "false_positive",
        )
        .await;
    };
    let queued = async || count(&pool, "FROM fhost.jobs WHERE kind = 'scans'").await;

    restore(b"vouched").await;
    assert_eq!(queued().await, 0);
    restore(b"by http").await;
    assert_eq!(queued().await, 1);
    let (code, stdout) = status(&pool).await;
    assert_eq!(code, Some(0), "{stdout}");

    sql(&pool, "DELETE FROM fhost.jobs").await;
    let staff = Staff::new(pool.clone());
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    let principal = staff
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "admin",
            Secret::new(support::replica::PASSWORD.into()),
        )
        .await
        .unwrap()
        .principal;
    let action = Action::Restore {
        restriction_id: restriction(b"by call").await,
        reason: AuditReason::FalsePositive,
    };
    site.catalog.apply_action(&principal, action).await.unwrap();
    assert_eq!(queued().await, 1);
}

/// Staff can tell why a file has no result.
#[sqlx::test]
async fn inspect_shows_why_a_file_has_no_result(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let link = site.publish(b"huge", "huge").await;
    let admin = support::replica::login(replica.admin, "admin").await;
    let path = format!("/api/v1/files/{}", site.content_subject(&link).await);
    let inspect = async || {
        let (status, file) = support::replica::get(replica.admin, &admin, &path).await;
        assert_eq!(status, 200, "{file}");
        file["scan_failure"].clone()
    };
    assert_eq!(inspect().await, json!(null));
    scanned(&pool, "huge", "failure", "'limit'").await;
    assert_eq!(
        inspect().await,
        json!({ "failure": "limit", "retry_at": null })
    );
    sql(
        &pool,
        "UPDATE fhost.scans SET failure = 'storage', next_at = '2027-01-02 03:04:05+00'",
    )
    .await;
    assert_eq!(
        inspect().await,
        json!({ "failure": "storage", "retry_at": "2027-01-02T03:04:05+00:00" })
    );
}

/// A bulk restore locks scan rows in digest order, so `policy retry` must too.
#[sqlx::test]
async fn policy_retry_locks_in_digest_order(pool: PgPool) {
    let mut names = ["one", "two"];
    names.sort_by_key(|name| sha(name.as_bytes()));
    let [low, high] = names.map(|name| sha(name.as_bytes()).to_vec());
    // The higher row first, where an update in table order would start.
    for name in [names[1], names[0]] {
        file(&pool, name).await;
        scanned(&pool, name, "failure", "'scanner'").await;
    }
    let lock = "SELECT 1 FROM fhost.scans WHERE digest = $1 FOR UPDATE NOWAIT";
    let mut holder = session(&pool).await;
    let mut tx = holder.begin().await.unwrap();
    sqlx::query(lock).bind(low).execute(&mut *tx).await.unwrap();
    let retry = retry(&pool);
    let check = async {
        blocked(&pool, 1).await;
        sqlx::query(lock)
            .bind(high)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    let (printed, ()) = tokio::join!(retry, check);
    assert_eq!(printed, "retry=2\n");
}

/// The line of `scans` in `maintenance status`.
async fn scans_line(pool: &PgPool) -> String {
    let (_, stdout, _) = zero(pool, &["maintenance", "status"], &[]).await;
    let line = stdout.lines().find(|line| line.starts_with("scans "));
    line.unwrap().to_owned()
}

/// A daemon that answers for itself and fails every file: the pass goes on and on.
#[sqlx::test]
async fn a_pass_that_only_fails_stops_being_healthy(pool: PgPool) {
    let files: [&[u8]; 4] = [b"one", b"two", b"three", b"four"];
    let (_root, catalog, daemon, _) = library(&pool, &files, Some(BROKEN)).await;
    let worker = maintenance(&pool, &catalog);
    // One run of one file, which leaves the job queued for more.
    let run = async || {
        sql(
            &pool,
            "UPDATE fhost.jobs SET run_after = clock_timestamp() WHERE kind = 'scans'",
        )
        .await;
        let drain = worker.work_within(true, Duration::ZERO, Duration::ZERO);
        assert!(timeout(SLOW, drain).await.unwrap());
        assert_eq!(scans_job(&pool).await.0, "pending");
        scans_line(&pool).await
    };
    let later = async || {
        sql(
            &pool,
            "UPDATE fhost.jobs SET progress_at = progress_at - interval '121 minutes'
             WHERE kind = 'scans'",
        )
        .await;
    };
    assert!(run().await.ends_with(" health=working"));
    later().await;
    let line = run().await;
    assert!(line.ends_with(" health=never-succeeded"), "{line}");
    daemon.rules().verdict = Some(OK);
    assert!(run().await.ends_with(" health=working"));
}

#[sqlx::test]
async fn too_large_goes_to_staff_without_retry_loops(pool: PgPool) {
    let (_root, catalog, mut daemon, links) =
        library(&pool, &[b"tiny", b"too large"], Some(OK)).await;
    let catalog = catalog.with_scanner(Scanner::new(daemon.socket.clone(), 4));
    let tries = async |n: i32| {
        row(
            &pool,
            b"too large",
            &format!("failure = 'limit' AND failures = {n}"),
        )
        .await
    };
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 1);
    assert!(tries(1).await);
    assert!(status(&pool).await.1.contains("too_large=1 failing=0 "));
    assert_eq!(resolved(&catalog, &links[1]).await, Ok(()));
    waited(&pool).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(tries(1).await);
    // Staff ask, or the rule changes.
    assert_eq!(retry(&pool).await, "retry=1\n");
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(tries(2).await);
    apply(
        &pool,
        &[("SCAN_VIRUS", "required"), ("SCAN_RESCAN_DAYS", "30")],
    )
    .await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(tries(3).await);
}

#[sqlx::test]
async fn transient_failures_back_off(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"flaky"], Some(BROKEN)).await;
    let failed = async |n: i32, after: &str, before: &str| {
        row(
            &pool,
            b"flaky",
            &format!(
                "failure = 'scanner' AND failures = {n} AND clean_at IS NULL
                 AND next_at > clock_timestamp() + interval '{after}'
                 AND next_at <= clock_timestamp() + interval '{before}'"
            ),
        )
        .await
    };
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(failed(1, "4 minutes", "5 minutes").await);
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 1);
    waited(&pool).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(failed(2, "9 minutes", "10 minutes").await);
    sql(&pool, "UPDATE fhost.scans SET failures = 30").await;
    waited(&pool).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(failed(31, "23 hours", "24 hours").await);
    daemon.rules().verdict = Some(OK);
    waited(&pool).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(
        row(
            &pool,
            b"flaky",
            "failure IS NULL AND failures = 0 AND clean_at IS NOT NULL"
        )
        .await
    );
}

#[sqlx::test]
async fn a_missing_object_is_a_storage_failure(pool: PgPool) {
    let (root, catalog, _daemon, _) = library(&pool, &[b"lost", b"kept"], Some(OK)).await;
    let generation: Uuid =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE digest = $1")
            .bind(sha(b"lost").as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    std::fs::remove_file(root.path().join(format!("private/{generation}"))).unwrap();
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert!(
        row(
            &pool,
            b"lost",
            "failure = 'storage' AND clean_at IS NULL AND infected_at IS NULL"
        )
        .await
    );
    assert!(row(&pool, b"kept", "clean_at IS NOT NULL").await);
}

#[sqlx::test]
async fn a_daemon_that_fails_every_file_ends_the_pass(pool: PgPool) {
    let files: Vec<&'static [u8]> = (0..25)
        .map(|n| &*format!("file {n}").into_bytes().leak())
        .collect();
    let (_root, catalog, mut daemon, _) = library(&pool, &files, Some(BROKEN)).await;
    assert_eq!(pass(&pool, &catalog).await, FAILED);
    assert_eq!(daemon.scanned(), 20);
    // The files that keep failing do not count against the ones not tried yet.
    waited(&pool).await;
    daemon.rules().verdict = None;
    let running = passing(&pool, maintenance(&pool, &catalog));
    // The 5 never tried come first, then the 20 to try again.
    for n in 0..25 {
        let held = daemon.next().await;
        held.reply.send(if n < 5 { OK } else { BROKEN }).unwrap();
    }
    assert_eq!(running.await.unwrap(), Ok(DONE));
    assert_eq!(
        count(&pool, "FROM fhost.scans WHERE clean_at IS NOT NULL").await,
        5
    );
}

#[sqlx::test]
async fn a_long_scan_keeps_its_job_lease(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"slow"], None).await;
    let running = passing(&pool, maintenance(&pool, &catalog));
    let held = daemon.next().await;
    sql(
        &pool,
        "UPDATE fhost.jobs SET lease_until = clock_timestamp() + interval '60 seconds'
         WHERE state = 'running'",
    )
    .await;
    until(
        &pool,
        "(SELECT lease_until > clock_timestamp() + interval '100 seconds'
          FROM fhost.jobs WHERE state = 'running')",
    )
    .await;
    held.reply.send(OK).unwrap();
    assert_eq!(running.await.unwrap(), Ok(DONE));
    assert!(row(&pool, b"slow", "clean_at IS NOT NULL").await);
}

#[sqlx::test]
async fn a_stale_worker_records_nothing(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"taken"], None).await;
    // The job lease goes to another worker.
    let running = passing(&pool, maintenance(&pool, &catalog));
    let held = daemon.next().await;
    sql(
        &pool,
        "UPDATE fhost.jobs SET lease_token = gen_random_uuid() WHERE state = 'running'",
    )
    .await;
    held.reply.send(EICAR).unwrap();
    assert_eq!(running.await.unwrap(), Err(JobError::Stale));
    assert!(
        row(
            &pool,
            b"taken",
            "infected_at IS NULL AND clean_at IS NULL AND lease_token IS NULL"
        )
        .await
    );
    assert_eq!(count(&pool, MALWARE).await, 0);

    // The lease on the file goes to another scan.
    sql(
        &pool,
        "UPDATE fhost.jobs SET lease_until = clock_timestamp() WHERE state = 'running'",
    )
    .await;
    let running = passing(&pool, maintenance(&pool, &catalog));
    let held = daemon.next().await;
    let other = Uuid::new_v4();
    sqlx::query("UPDATE fhost.scans SET lease_token = $1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    held.reply.send(EICAR).unwrap();
    assert_eq!(running.await.unwrap(), Ok(DONE));
    assert!(
        row(
            &pool,
            b"taken",
            &format!("infected_at IS NULL AND lease_token = '{other}'")
        )
        .await
    );
    assert_eq!(count(&pool, MALWARE).await, 0);
}

#[sqlx::test]
async fn stopping_gives_the_file_back(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"slow"], None).await;
    let (stop, stopped) = watch::channel(false);
    let running = passing(
        &pool,
        Maintenance {
            stop: stopped,
            ..maintenance(&pool, &catalog)
        },
    );
    let _held = daemon.next().await;
    stop.send_replace(true);
    assert_eq!(
        timeout(SLOW, running).await.unwrap().unwrap(),
        Ok(Ran::Released(JobKind::Scans))
    );
    assert_eq!(scans_job(&pool).await, ("pending".into(), 0, None));
    assert!(
        row(
            &pool,
            b"slow",
            "lease_token IS NULL AND failure IS NULL AND clean_at IS NULL AND next_at IS NULL"
        )
        .await
    );
}

/// The job row is locked, so the renewal hangs as it would on a dead connection.
#[sqlx::test]
async fn a_hanging_renewal_does_not_hold_up_a_stop(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"slow"], None).await;
    let (stop, stopped) = watch::channel(false);
    let running = passing(
        &pool,
        Maintenance {
            stop: stopped,
            ..maintenance(&pool, &catalog)
        },
    );
    let _held = daemon.next().await;
    let mut blocker = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut blocker)
        .await
        .unwrap();
    let mut lock = blocker.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM fhost.jobs WHERE state = 'running' FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    wait_for_blocker(&pool, pid).await;
    stop.send_replace(true);
    until(&pool, "(SELECT lease_token IS NULL FROM fhost.scans)").await;
    lock.rollback().await.unwrap();
    assert_eq!(
        timeout(SLOW, running).await.unwrap().unwrap(),
        Ok(Ran::Released(JobKind::Scans))
    );
}

#[sqlx::test]
async fn blocked_and_purging_content_is_skipped(pool: PgPool) {
    let (_root, catalog, mut daemon, _) =
        library(&pool, &[b"blocked", b"purging", b"plain"], Some(OK)).await;
    for (bytes, column) in [
        (b"blocked".as_slice(), "blocked"),
        (b"purging", "purge_pending"),
    ] {
        sqlx::query(&format!(
            "UPDATE fhost.payloads SET {column} = true WHERE digest = $1"
        ))
        .bind(sha(bytes).as_slice())
        .execute(&pool)
        .await
        .unwrap();
    }
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.next().await.body, b"plain");
    assert_eq!(daemon.scanned(), 0);
}

#[sqlx::test]
async fn uploads_go_first(pool: PgPool) {
    apply(&pool, &OFF).await;
    let site = Site::new(&pool).await;
    site.publish(b"same", "old").await;
    site.publish(b"other", "other").await;
    apply(&pool, &REQUIRED).await;
    let mut front = Daemon::new(None);
    let mut back = Daemon::new(None);
    let replica = server(&site, &front).await;
    let worker = site.catalog.clone().with_scanner(scanner(&back));

    // An upload is scanning these bytes: the job leaves them to it and does not wait.
    let upload = uploading(&replica, b"same");
    let held = front.next().await;
    let running = passing(&pool, maintenance(&pool, &worker));
    let other = back.next().await;
    assert_eq!(other.body, b"other");
    other.reply.send(OK).unwrap();
    assert_eq!(timeout(SLOW, running).await.unwrap().unwrap(), Ok(DONE));
    assert_eq!(back.scanned(), 0);
    held.reply.send(OK).unwrap();
    assert_eq!(upload.await.unwrap().0, 200);

    // The job is scanning them: an upload of exactly these bytes waits for its result.
    sql(
        &pool,
        "UPDATE fhost.scans SET clean_at = clock_timestamp() - interval '8 days'",
    )
    .await;
    sqlx::query("UPDATE fhost.scans SET clean_at = clock_timestamp() WHERE digest = $1")
        .bind(sha(b"other").as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let running = passing(&pool, maintenance(&pool, &worker));
    let held = back.next().await;
    assert_eq!(held.body, b"same");
    let upload = uploading(&replica, b"same");
    staged(&pool, 1).await;
    // A file that is not being scanned is not held up.
    let unrelated = uploading(&replica, b"unrelated");
    front.next().await.reply.send(OK).unwrap();
    assert_eq!(unrelated.await.unwrap().0, 200);
    // It has looked at the daemon again since, and is still waiting.
    let asked_so_far = front.contacts.load(Ordering::SeqCst);
    asked(&front, asked_so_far + 1).await;
    assert!(!upload.is_finished());
    held.reply.send(OK).unwrap();
    assert_eq!(upload.await.unwrap().0, 200);
    assert_eq!(running.await.unwrap(), Ok(DONE));
    assert_eq!(front.scanned(), 0);
}

#[sqlx::test]
async fn policy_retry_makes_failures_due(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[b"one", b"two"], Some(BROKEN)).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 2);
    daemon.rules().verdict = Some(OK);
    assert_eq!(retry(&pool).await, "retry=2\n");
    assert_eq!(scans_job(&pool).await.0, "pending");
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 2);
    assert_eq!(retry(&pool).await, "retry=0\n");
}

#[sqlx::test]
async fn an_empty_library_succeeds(pool: PgPool) {
    let (_root, catalog, mut daemon, _) = library(&pool, &[], Some(OK)).await;
    assert_eq!(pass(&pool, &catalog).await, DONE);
    assert_eq!(daemon.scanned(), 0);
}

/// The systemd unit runs `worker --drain`, and nothing else is queued while it runs.
#[sqlx::test]
async fn a_drain_leaves_a_long_backfill_for_the_next_run(pool: PgPool) {
    let files: [&[u8]; 4] = [b"one", b"two", b"three", b"four"];
    let (_root, catalog, mut daemon, _) = library(&pool, &files, Some(OK)).await;
    let worker = maintenance(&pool, &catalog);
    // Every run ends after one file, and the drain's time for scans is over at once.
    let drain = worker.work_within(true, Duration::ZERO, Duration::ZERO);
    assert!(timeout(SLOW, drain).await.unwrap());
    assert_eq!(daemon.scanned(), 1);
    assert_eq!(scans_job(&pool).await, ("pending".into(), 0, None));
    assert!(
        truth(
            &pool,
            "due_after > clock_timestamp() FROM fhost.jobs WHERE kind = 'scans'"
        )
        .await
    );
    // Until then it takes the job up again and again.
    sql(
        &pool,
        "UPDATE fhost.jobs SET run_after = clock_timestamp() WHERE kind = 'scans'",
    )
    .await;
    let drain = worker.work_within(true, Duration::ZERO, Duration::MAX);
    assert!(timeout(SLOW, drain).await.unwrap());
    assert_eq!(daemon.scanned(), 3);
}

/// Four detections that cannot be recorded yet must not stop other uploads being scanned.
#[sqlx::test]
async fn a_detection_being_recorded_holds_no_slot(pool: PgPool) {
    let (_root, catalog) = gated(&pool).await;
    for statement in [
        "CREATE TABLE public.outage ()",
        "CREATE FUNCTION public.outage() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF to_regclass('public.outage') IS NOT NULL THEN RAISE EXCEPTION 'outage'; END IF;
             RETURN NEW;
         END $$",
        "CREATE TRIGGER outage BEFORE INSERT ON fhost.restrictions
         FOR EACH ROW EXECUTE FUNCTION public.outage()",
    ] {
        sql(&pool, statement).await;
    }
    let mut daemon = Daemon::new(None);
    let mut infected = Vec::new();
    for bytes in [b"bad 1".as_slice(), b"bad 2", b"bad 3", b"bad 4"] {
        infected.push(gate(&catalog, scanner(&daemon), bytes).await);
        daemon.next().await.reply.send(EICAR).unwrap();
    }
    let clean = gate(&catalog, scanner(&daemon), b"fine").await;
    daemon.next().await.reply.send(OK).unwrap();
    assert_eq!(clean.await.unwrap(), Ok(()));
    sql(&pool, "DROP TABLE public.outage").await;
    for upload in infected {
        assert_eq!(upload.await.unwrap(), Err(ScanGate::Infected));
    }
}
