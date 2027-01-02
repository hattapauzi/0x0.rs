mod support;

use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::json;
use sqlx::{PgPool, types::chrono::Utc};
use support::{
    WAIT,
    replica::{HOST, ORIGIN, Replica, Site, apply, login, previewed, raw, send},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener},
    sync::Notify,
    time::{Instant, sleep, timeout},
};
use zero_host::catalog::scan;

async fn post_multipart_raw(
    addr: SocketAddr,
    filename: &str,
    payload: &[u8],
    extra_headers: &[(&str, &str)],
) -> (u16, String, String) {
    let boundary = "----replica-test-boundary";
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(payload);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let mut req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    read_http_response(&mut stream).await
}

async fn read_http_response(stream: &mut TcpStream) -> (u16, String, String) {
    let mut response = Vec::new();
    timeout(Duration::from_secs(45), stream.read_to_end(&mut response))
        .await
        .expect("http response timed out")
        .unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http separator");
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head.to_owned(), body.to_owned())
}

/// The download address of an upload, by way of the long link that it leads `curl` to.
async fn link_path(addr: SocketAddr, link_body: &str) -> String {
    format!(
        "/download{}",
        support::replica::long_path(addr, link_body).await
    )
}

async fn start_slow_upload(addr: SocketAddr, filename: &str, payload: &[u8]) -> TcpStream {
    let boundary = "----slow-upload-boundary";
    let head = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\r\n"
    );
    let tail = format!("\r\n--{boundary}--\r\n");
    let total_len = head.len() + payload.len() + tail.len();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n{head}"
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    stream
}

async fn finish_slow_upload(mut stream: TcpStream) -> (u16, String, String) {
    let tail = b"\r\n------slow-upload-boundary--\r\n";
    stream.write_all(tail).await.unwrap();
    stream.flush().await.unwrap();
    read_http_response(&mut stream).await
}

struct MockClamd {
    _dir: TempDir,
    socket: std::path::PathBuf,
    scan_calls: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockClamd {
    fn start(scan_delay: Duration, hold_release: Option<Arc<Notify>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let scan_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&scan_calls);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let calls = Arc::clone(&calls);
                let hold = hold_release.clone();
                tokio::spawn(async move {
                    let mut prefix = [0u8; 9];
                    if stream.read_exact(&mut prefix).await.is_err() {
                        return;
                    }
                    if &prefix == b"zVERSION\0" {
                        let signed = Utc::now().format("%a %b %e %H:%M:%S %Y");
                        let reply = format!("ClamAV 1.5.5/28218/{signed}\0");
                        let _ = stream.write_all(reply.as_bytes()).await;
                        return;
                    }
                    if &prefix == b"zINSTREAM" {
                        let mut nul = [0u8; 1];
                        if stream.read_exact(&mut nul).await.is_err() || nul[0] != 0 {
                            return;
                        }
                        loop {
                            let Ok(len) = stream.read_u32().await else {
                                return;
                            };
                            if len == 0 {
                                break;
                            }
                            let mut buf = vec![0u8; len as usize];
                            if stream.read_exact(&mut buf).await.is_err() {
                                return;
                            }
                        }
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !scan_delay.is_zero() {
                            sleep(scan_delay).await;
                        }
                        if let Some(notify) = hold {
                            notify.notified().await;
                        }
                        let _ = stream.write_all(b"stream: OK\0").await;
                    }
                });
            }
        });
        Self {
            _dir: dir,
            socket,
            scan_calls,
            _task: task,
        }
    }
}

async fn wait_for_upload_leases(pool: &PgPool, expected: i64) {
    timeout(WAIT, async {
        loop {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM fhost.rate_leases WHERE scope = 1 AND expires_at > clock_timestamp()",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if count >= expected {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("upload lease was not recorded");
}

async fn replica_with_settings(site: &Site, scratch: &Path, settings: &[(&str, &str)]) -> Replica {
    site.replica_with(scratch, ORIGIN, settings).await
}

#[sqlx::test]
async fn two_replicas_share_starts_bytes_and_concurrent_limits(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let settings = [
        ("ACCESS_UPLOAD_STARTS_PER_HOUR", "3"),
        ("ACCESS_UPLOAD_BYTES_PER_HOUR", "2097152"),
        ("ACCESS_UPLOADS_PER_CLIENT", "2"),
        ("ACCESS_UPLOADS_GLOBAL", "2"),
        ("PUBLIC_MAX_BYTES", "1500000"),
    ];
    let a = replica_with_settings(&site, &scratch, &settings).await;
    let b = replica_with_settings(&site, &scratch, &settings).await;

    // Concurrent global/client slots (2) across A and B.
    let mut slow_a = start_slow_upload(a.public, "s1.txt", b"first").await;
    let mut slow_b = start_slow_upload(b.public, "s2.txt", b"second").await;
    let leases = timeout(WAIT, async {
        loop {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM fhost.rate_leases WHERE scope = 1 AND expires_at > clock_timestamp()",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if count >= 2 {
                return count;
            }
            let mut buf = [0u8; 512];
            if let Ok(Ok(n)) = timeout(Duration::from_millis(20), slow_a.read(&mut buf)).await && n > 0 {
                panic!("slow_a returned early: {}", String::from_utf8_lossy(&buf[..n]));
            }
            if let Ok(Ok(n)) = timeout(Duration::from_millis(20), slow_b.read(&mut buf)).await && n > 0 {
                panic!("slow_b returned early: {}", String::from_utf8_lossy(&buf[..n]));
            }
        }
    })
    .await
    .expect("upload lease was not recorded");
    assert_eq!(leases, 2);

    let (st_third, _, _) = post_multipart_raw(b.public, "s3.txt", b"third", &[]).await;
    assert_eq!(st_third, 429, "third concurrent upload must hit shared cap");

    let (st1, _, _) = finish_slow_upload(slow_a).await;
    let (st2, _, _) = finish_slow_upload(slow_b).await;
    assert_eq!((st1, st2), (200, 200));

    // Remaining starts-per-hour = 1 across both replicas.
    let (st_ok, _, _) = post_multipart_raw(a.public, "s4.txt", &[b'x'; 200], &[]).await;
    assert_eq!(st_ok, 200);
    let (st_denied, _, _) = post_multipart_raw(b.public, "s5.txt", b"denied", &[]).await;
    assert_eq!(st_denied, 429);

    // Clear windows to verify shared hourly byte budget across replicas.
    sqlx::query("TRUNCATE fhost.rate_windows")
        .execute(&pool)
        .await
        .unwrap();
    let big_a = vec![b'a'; 1_200_000];
    let big_b = vec![b'b'; 1_000_000];
    let (st_b1, _, _) = post_multipart_raw(a.public, "b1.txt", &big_a, &[]).await;
    assert_eq!(st_b1, 200);
    let (st_b2, _, _) = post_multipart_raw(b.public, "b2.txt", &big_b, &[]).await;
    assert_eq!(
        st_b2, 429,
        "second upload pushes shared hourly bytes over 2 MiB"
    );
}

#[sqlx::test]
async fn same_file_through_two_replicas_stores_and_scans_once(pool: PgPool) {
    let site = Site::new(&pool).await;
    scan::apply(&pool, true, 7, None).await.unwrap();
    let clamd = MockClamd::start(Duration::from_millis(250), None);
    let sock = clamd.socket.to_str().unwrap();
    let scratch = site.dir.path().join("scratch");
    let settings = [("SCAN_CLAMD_SOCKET", sock)];
    let a = replica_with_settings(&site, &scratch, &settings).await;
    let b = replica_with_settings(&site, &scratch, &settings).await;

    let payload = b"same-content-across-two-replicas\n";
    let ((st_a, _, body_a), (st_b, _, body_b)) = tokio::join!(
        post_multipart_raw(a.public, "dup.txt", payload, &[]),
        post_multipart_raw(b.public, "dup.txt", payload, &[]),
    );
    assert_eq!(st_a, 200, "{body_a}");
    assert_eq!(st_b, 200, "{body_b}");
    assert_eq!(body_a, body_b, "deduplicated uploads must return same link");
    assert_eq!(
        clamd.scan_calls.load(Ordering::SeqCst),
        1,
        "identical bytes uploaded concurrently must only be scanned once"
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 1);
}

#[sqlx::test]
async fn sigterm_drains_uploads_cuts_slow_downloads_and_updates_staff_port(pool: PgPool) {
    let site = Site::new(&pool).await;
    // Larger than loopback TCP buffers so the download stays open across SIGTERM.
    let payload: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|i| b'a' + (i % 26) as u8)
        .collect();
    let leaked = Box::leak(payload.into_boxed_slice());
    let link = site.publish(leaked, "large").await;
    let dl_path = format!("/download/{}{}", link.id, link.extension);

    let scratch = site.dir.path().join("scratch");
    let mut a = replica_with_settings(&site, &scratch, &[("SERVER_DRAIN_SECONDS", "30")]).await;
    let b = replica_with_settings(&site, &scratch, &[]).await;

    // 1. Slow download that reads only the first 64 bytes and pauses.
    let mut dl_stream = TcpStream::connect(a.public).await.unwrap();
    let dl_req = format!(
        "GET {dl_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        a.public
    );
    dl_stream.write_all(dl_req.as_bytes()).await.unwrap();
    let mut chunk = [0u8; 64];
    let n = timeout(WAIT, dl_stream.read(&mut chunk))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0);

    // 2. Running upload on replica A.
    let slow_up = start_slow_upload(a.public, "drain.txt", b"during-drain").await;
    wait_for_upload_leases(&pool, 1).await;

    // Send SIGTERM (twice to verify second signal changes nothing).
    a.signal(libc::SIGTERM);
    sleep(Duration::from_millis(100)).await;
    a.signal(libc::SIGTERM);

    // Public port stops accepting connections at once.
    assert!(
        TcpStream::connect(a.public).await.is_err(),
        "public listener must stop accepting on SIGTERM"
    );

    // Staff /healthz = 200, /readyz = 503, new staff API & dashboard requests = 503 with Retry-After.
    let (health_st, _) = raw(a.admin, "GET", "/healthz", &[], "").await;
    let (ready_st, _) = raw(a.admin, "GET", "/readyz", &[], "").await;
    assert_eq!(health_st, 200);
    assert_eq!(ready_st, 503);

    for path in ["/api/v1/status", "/"] {
        let mut s = TcpStream::connect(a.admin).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let (st, head, body) = read_http_response(&mut s).await;
        assert_eq!(st, 503, "{path}: {body}");
        assert!(
            head.to_ascii_lowercase().contains("retry-after:"),
            "{path}: {head}"
        );
    }

    // Wait past the 10s ordinary drain window; replica A must STILL be running for the upload.
    sleep(Duration::from_secs(11)).await;
    assert!(
        a.try_wait().is_none(),
        "replica must stay up past 10s while an upload is still running"
    );

    // Finish the upload -> gets 200 and replica A exits cleanly with 0 despite slow download!
    let (up_st, _, up_body) = finish_slow_upload(slow_up).await;
    assert_eq!(up_st, 200, "{up_body}");
    let status = timeout(Duration::from_secs(10), async {
        loop {
            if let Some(st) = a.try_wait() {
                return st;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("replica did not exit after upload finished");
    assert!(status.success(), "expected exit 0, got {status}");

    // The uploaded file downloads cleanly from replica B.
    let path = link_path(b.public, &up_body).await;
    let (get_st, get_body) = raw(b.public, "GET", &path, &[], "").await;
    assert_eq!(get_st, 200);
    assert_eq!(get_body, "during-drain");
}

#[sqlx::test]
async fn slow_download_alone_does_not_hold_shutdown_past_ordinary_drain(pool: PgPool) {
    let site = Site::new(&pool).await;
    // Larger than loopback TCP buffers so the connection stays open through the 10s window.
    let payload: &'static [u8] = Box::leak(vec![b'd'; 8 * 1024 * 1024].into_boxed_slice());
    let link = site.publish(payload, "dl").await;
    let scratch = site.dir.path().join("scratch");
    let mut a = replica_with_settings(&site, &scratch, &[("SERVER_DRAIN_SECONDS", "60")]).await;

    let mut dl_stream = TcpStream::connect(a.public).await.unwrap();
    let req = format!(
        "GET /download/{}{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        link.id, link.extension, a.public
    );
    dl_stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 32];
    let _ = dl_stream.read(&mut buf).await.unwrap();

    let started = Instant::now();
    a.signal(libc::SIGTERM);
    let status = timeout(Duration::from_secs(18), async {
        loop {
            if let Some(st) = a.try_wait() {
                return st;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("slow download held shutdown past ordinary drain");
    assert!(status.success(), "expected exit 0, got {status}");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(16),
        "shutdown took {elapsed:?}, expected ~10s ordinary drain"
    );
    // Download was cut off when the process exited, well short of 8 MiB.
    let mut rest = Vec::new();
    let _ = dl_stream.read_to_end(&mut rest).await;
    assert!(rest.len() < payload.len());
}

#[sqlx::test]
async fn sigterm_cutoff_releases_scan_lease_for_sibling_and_exits_nonzero(pool: PgPool) {
    let site = Site::new(&pool).await;
    scan::apply(&pool, true, 7, None).await.unwrap();
    let clamd = MockClamd::start(Duration::from_secs(60), None);
    let sock = clamd.socket.to_str().unwrap();
    let scratch = site.dir.path().join("scratch");
    let settings = [
        ("SCAN_CLAMD_SOCKET", sock),
        ("SERVER_DRAIN_SECONDS", "10"),
        ("SCAN_WAIT_SECONDS", "60"),
    ];
    let mut a = replica_with_settings(&site, &scratch, &settings).await;

    let payload = b"cut-off-scan-payload";
    let up_addr = a.public;
    let up_task =
        tokio::spawn(async move { post_multipart_raw(up_addr, "cut.txt", payload, &[]).await });

    // Wait until clamd receives the scan stream.
    timeout(WAIT, async {
        while clamd.scan_calls.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    a.signal(libc::SIGTERM);
    let status = timeout(Duration::from_secs(18), async {
        loop {
            if let Some(st) = a.try_wait() {
                return st;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("cut-off replica did not exit");
    assert!(!status.success(), "cut-off upload must exit non-zero");
    let _ = up_task.await;

    // Lease was released immediately, so replica B with a fast scanner scans the same bytes at once!
    let fast_clamd = MockClamd::start(Duration::ZERO, None);
    let b = replica_with_settings(
        &site,
        &scratch,
        &[("SCAN_CLAMD_SOCKET", fast_clamd.socket.to_str().unwrap())],
    )
    .await;
    let (st, _, body) = post_multipart_raw(b.public, "cut.txt", payload, &[]).await;
    assert_eq!(st, 200, "{body}");
}

#[sqlx::test]
async fn sigkill_during_upload_leaves_returned_links_intact_and_clears_expired_leases(
    pool: PgPool,
) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let b = replica_with_settings(&site, &scratch, &[]).await;

    // Moment 1: kill mid-body before any link is returned.
    let mut a1 = replica_with_settings(&site, &scratch, &[]).await;
    let _mid_body = start_slow_upload(a1.public, "mid.txt", b"partial").await;
    wait_for_upload_leases(&pool, 1).await;
    a1.kill_now();

    // Moment 2: upload finishes and returns a link, then replica is immediately SIGKILLed.
    let mut a2 = replica_with_settings(&site, &scratch, &[]).await;
    let expected = b"survives-sigkill-immediately";
    let (st, _, body) = post_multipart_raw(a2.public, "ok.txt", expected, &[]).await;
    assert_eq!(st, 200, "{body}");
    a2.kill_now();

    let (dl_st, dl_body) = raw(b.public, "GET", &link_path(b.public, &body).await, &[], "").await;
    assert_eq!(dl_st, 200);
    assert_eq!(dl_body.as_bytes(), expected);

    // Expire the orphaned lease from a1 and verify nothing stays stuck.
    sqlx::query(
        "UPDATE fhost.rate_leases SET expires_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (after_st, _, _) = post_multipart_raw(b.public, "fresh.txt", b"fresh", &[]).await;
    assert_eq!(after_st, 200);

    // Moment 3: kill mid-scan, then once scan & rate leases expire nothing is stuck.
    scan::apply(&pool, true, 7, None).await.unwrap();
    let hold_scan = Arc::new(Notify::new());
    let slow_clamd = MockClamd::start(Duration::ZERO, Some(Arc::clone(&hold_scan)));
    let mut a3 = replica_with_settings(
        &site,
        &scratch,
        &[("SCAN_CLAMD_SOCKET", slow_clamd.socket.to_str().unwrap())],
    )
    .await;
    let mid_scan_payload = b"killed-mid-scan";
    let a3_addr = a3.public;
    let _req = tokio::spawn(async move {
        let _ = post_multipart_raw(a3_addr, "midscan.txt", mid_scan_payload, &[]).await;
    });
    timeout(WAIT, async {
        while slow_clamd.scan_calls.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    a3.kill_now();
    hold_scan.notify_waiters();

    sqlx::query(
        "UPDATE fhost.rate_leases SET expires_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.scans SET lease_until = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();

    let fast_clamd = MockClamd::start(Duration::ZERO, None);
    let b_scan = replica_with_settings(
        &site,
        &scratch,
        &[("SCAN_CLAMD_SOCKET", fast_clamd.socket.to_str().unwrap())],
    )
    .await;
    let (rescan_st, _, rescan_body) =
        post_multipart_raw(b_scan.public, "midscan.txt", mid_scan_payload, &[]).await;
    assert_eq!(rescan_st, 200, "{rescan_body}");
}

#[sqlx::test]
async fn busy_scan_slots_wait_and_return_503_without_publishing(pool: PgPool) {
    let site = Site::new(&pool).await;
    scan::apply(&pool, true, 7, None).await.unwrap();
    let release_scan = Arc::new(Notify::new());
    let clamd = MockClamd::start(Duration::ZERO, Some(Arc::clone(&release_scan)));
    let sock = clamd.socket.to_str().unwrap();
    let scratch = site.dir.path().join("scratch");
    let a = replica_with_settings(
        &site,
        &scratch,
        &[
            ("SCAN_CLAMD_SOCKET", sock),
            ("SCAN_UPLOADS", "1"),
            ("SCAN_WAIT_SECONDS", "30"),
        ],
    )
    .await;

    let addr = a.public;
    let first =
        tokio::spawn(
            async move { post_multipart_raw(addr, "one.txt", b"scan-slot-holder", &[]).await },
        );
    timeout(WAIT, async {
        while clamd.scan_calls.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Second upload waits for the single scan slot and eventually gets 503 with Retry-After.
    let (st2, head2, body2) = post_multipart_raw(addr, "two.txt", b"waiting-for-slot", &[]).await;
    assert_eq!(st2, 503, "{body2}");
    assert!(
        head2.to_ascii_lowercase().contains("retry-after:"),
        "{head2}"
    );

    let published_any: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        published_any, 0,
        "unscanned uploads must never be published"
    );

    release_scan.notify_waiters();
    let (st1, _, _) = first.await.unwrap();
    assert_eq!(st1, 503, "first upload also timed out at 30s while held");

    // And when the slot frees before SCAN_WAIT_SECONDS, a waiting upload succeeds.
    let quick_clamd = MockClamd::start(Duration::from_millis(500), None);
    let b = replica_with_settings(
        &site,
        &scratch,
        &[
            ("SCAN_CLAMD_SOCKET", quick_clamd.socket.to_str().unwrap()),
            ("SCAN_UPLOADS", "1"),
            ("SCAN_WAIT_SECONDS", "30"),
        ],
    )
    .await;
    let ((q1, _, _), (q2, _, _)) = tokio::join!(
        post_multipart_raw(b.public, "q1.txt", b"queued-one", &[]),
        post_multipart_raw(b.public, "q2.txt", b"queued-two", &[]),
    );
    assert_eq!((q1, q2), (200, 200));
}

#[sqlx::test]
async fn revocation_and_blocks_propagate_across_replicas(pool: PgPool) {
    let site = Site::new(&pool).await;
    let link = site.publish(b"propagated-block", "prop").await;
    let content_subject = site.content_subject(&link).await;
    let scratch = site.dir.path().join("scratch");
    let a = replica_with_settings(&site, &scratch, &[]).await;
    let b = replica_with_settings(&site, &scratch, &[]).await;

    let admin = login(a.admin, "admin").await;

    // 1. Issue then revoke a fetch token via A; verify B's Staff::verify_fetch refuses it.
    let (st, tok) = send(
        a.admin,
        &admin,
        "POST",
        "/api/v1/tokens",
        &json!({ "name": "ci" }),
    )
    .await;
    assert_eq!(st, 201, "{tok}");
    let token_id = tok["id"].as_str().unwrap();
    let token_secret = tok["token"].as_str().unwrap();
    let (rev_st, rev_body) = raw(
        a.admin,
        "DELETE",
        &format!("/api/v1/tokens/{token_id}"),
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin.cookie),
            ("x-csrf-token", &admin.csrf),
        ],
        "",
    )
    .await;
    assert_eq!(rev_st, 200, "{rev_body}");
    let staff = zero_host::staff::Staff::new(pool.clone());
    assert!(staff.verify_fetch(token_secret).await.is_err());

    // 2. Block content via A; verify B returns 451 on its next GET.
    let action = json!({ "type": "ban", "subjects": [content_subject] });
    let impact = previewed(a.admin, &admin, &action).await;
    let (ban_st, _) = apply(a.admin, &admin, &action, "abuse", &impact, false).await;
    assert_eq!(ban_st, 200);
    let (dl_st, _) = raw(
        b.public,
        "GET",
        &format!("/download/{}{}", link.id, link.extension),
        &[],
        "",
    )
    .await;
    assert_eq!(dl_st, 451);

    // 3. Block a client network via A; verify B with trusted proxy refuses that client IP.
    let b_proxy = replica_with_settings(
        &site,
        &scratch,
        &[("ACCESS_TRUSTED_PROXIES", "127.0.0.0/8")],
    )
    .await;
    let (net_st, _) = send(
        a.admin,
        &admin,
        "POST",
        "/api/v1/networks",
        &json!({ "network": "198.51.100.77/32", "reason": "spam" }),
    )
    .await;
    assert_eq!(net_st, 201);
    let (up_st, _, _) = post_multipart_raw(
        b_proxy.public,
        "net.txt",
        b"blocked-ip",
        &[("X-Forwarded-For", "198.51.100.77")],
    )
    .await;
    assert_eq!(up_st, 451);
}
