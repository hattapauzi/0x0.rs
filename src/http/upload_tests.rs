use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::{
    PgPool,
    types::chrono::{DateTime, Utc},
};
use tokio::{
    sync::oneshot,
    time::{sleep, timeout},
};
use tower::ServiceExt;
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Limits},
    retention::Retention,
    storage::Store,
};

use super::{
    PublicState,
    multipart::{self, MultipartLimits},
    public_for_test,
    upload::UploadError,
};

const B: &str = "bound123";

fn test_state(
    pool: &PgPool,
    max_bytes: u64,
    retention: Retention,
) -> (PublicState, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let settings = crate::config::PublicSettings {
        origin: "https://upload.example.test".into(),
        ui: true,
        max_bytes,
        retention,
        storage: crate::config::StorageSettings::Local {
            root: data,
            scratch: dir.path().join("scratch"),
        },
    };
    let catalog = settings.catalog(pool.clone()).unwrap();
    (PublicState::for_test(catalog, Arc::new(settings)), dir)
}

fn ct_header(value: &str) -> HeaderMap {
    let mut map = HeaderMap::new();
    map.insert(header::CONTENT_TYPE, HeaderValue::from_str(value).unwrap());
    map
}

fn form(filename: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("--{B}\r\n").as_bytes());
    out.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\r\n")
            .as_bytes(),
    );
    out.extend_from_slice(payload);
    out.extend_from_slice(format!("\r\n--{B}--\r\n").as_bytes());
    out
}

fn body_from_chunks(chunks: Vec<Result<Bytes, io::Error>>) -> Body {
    Body::from_stream(stream::iter(chunks))
}

#[test]
fn parse_boundary_strictness() {
    assert_eq!(
        multipart::parse_boundary(&ct_header("multipart/form-data; boundary=abc-123")).unwrap(),
        "abc-123"
    );
    assert_eq!(
        multipart::parse_boundary(&ct_header(r#"Multipart/Form-Data; Boundary="a b""#)).unwrap(),
        "a b"
    );
    let max70 = "a".repeat(70);
    assert_eq!(
        multipart::parse_boundary(&ct_header(&format!(
            "multipart/form-data; boundary={max70}"
        )))
        .unwrap(),
        max70
    );

    let over70 = "a".repeat(71);
    for bad in [
        "",
        "text/plain",
        "multipart/form-data",
        "multipart/form-data;",
        "multipart/form-data; boundary=",
        "multipart/form-data; boundary=\"\"",
        "multipart/form-data; boundary=\"trailing \"",
        "multipart/form-data; boundary=a; boundary=b",
        "multipart/form-data; boundary=a; charset=utf-8",
        "multipart/form-data; boundary=\"unclosed",
        "multipart/form-data; boundary=bad@char",
        "multipart/mixed; boundary=abc",
        &format!("multipart/form-data; boundary={over70}"),
    ] {
        assert_eq!(
            multipart::parse_boundary(&ct_header(bad)),
            Err(UploadError::BadRequest),
            "expected BadRequest for {bad:?}"
        );
    }

    let mut dup = HeaderMap::new();
    dup.append(
        header::CONTENT_TYPE,
        HeaderValue::from_static("multipart/form-data; boundary=a"),
    );
    dup.append(
        header::CONTENT_TYPE,
        HeaderValue::from_static("multipart/form-data; boundary=b"),
    );
    assert_eq!(
        multipart::parse_boundary(&dup),
        Err(UploadError::BadRequest)
    );
}

#[sqlx::test]
async fn exact_counter_boundaries_and_overflow_short_circuit(pool: PgPool) {
    let (state, _dir) = test_state(&pool, 3, Retention::default());

    let raw = form("a.txt", b"abc");
    let framing_len = raw.len() as u64 - 3;
    let header_len =
        b"Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\n".len();

    let exact = MultipartLimits {
        max_payload: 3,
        max_framing: framing_len,
        max_headers: header_len,
        idle: Duration::from_secs(5),
        total: Duration::from_secs(10),
    };
    let (staged, filename) =
        multipart::receive_with_limits(Body::from(raw.clone()), B, &state.catalog, exact)
            .await
            .unwrap();
    assert_eq!(staged.size(), 3);
    assert_eq!(filename.as_deref(), Some(b"a.txt".as_slice()));

    // Framing cap off by 1.
    let tight_framing = MultipartLimits {
        max_framing: framing_len - 1,
        ..exact
    };
    assert_eq!(
        multipart::receive_with_limits(Body::from(raw.clone()), B, &state.catalog, tight_framing)
            .await
            .err(),
        Some(UploadError::TooLarge)
    );

    // Header cap off by 1.
    let tight_headers = MultipartLimits {
        max_headers: header_len - 1,
        ..exact
    };
    assert_eq!(
        multipart::receive_with_limits(Body::from(raw.clone()), B, &state.catalog, tight_headers)
            .await
            .err(),
        Some(UploadError::TooLarge)
    );

    // Overlong header without terminator fails before buffering beyond cap.
    let mut no_term = format!("--{B}\r\nX-Pad: ").into_bytes();
    no_term.extend(std::iter::repeat_n(b'x', 200));
    let tiny_hdr = MultipartLimits {
        max_headers: 64,
        max_framing: 1024,
        ..exact
    };
    assert_eq!(
        multipart::receive_with_limits(Body::from(no_term), B, &state.catalog, tiny_hdr)
            .await
            .err(),
        Some(UploadError::TooLarge)
    );

    // Exact header length with EOF and no terminator -> BadRequest (400), not TooLarge.
    let exact_no_term = format!("--{B}\r\nX-Pad: {}", "x".repeat(57)).into_bytes();
    assert_eq!(exact_no_term.len(), format!("--{B}\r\n").len() + 64);
    assert_eq!(
        multipart::receive_with_limits(Body::from(exact_no_term), B, &state.catalog, tiny_hdr)
            .await
            .err(),
        Some(UploadError::BadRequest)
    );

    // One-byte overflow aborts WITHOUT polling another chunk.
    let polls = Arc::new(AtomicUsize::new(0));
    let polls_clone = Arc::clone(&polls);
    let prefix = format!(
        "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\n"
    );
    let overflow_stream = stream::unfold(0u8, move |step| {
        let polls = Arc::clone(&polls_clone);
        let prefix = prefix.clone();
        async move {
            let n = polls.fetch_add(1, Ordering::SeqCst);
            match step {
                0 => Some((Ok::<_, io::Error>(Bytes::from(prefix)), 1)),
                1 => Some((Ok(Bytes::from_static(b"abc")), 2)),
                2 => Some((Ok(Bytes::from_static(b"d")), 3)),
                _ => panic!("polled body after one-byte overflow (poll #{n})"),
            }
        }
    });
    assert_eq!(
        multipart::receive_with_limits(
            Body::from_stream(overflow_stream),
            B,
            &state.catalog,
            MultipartLimits {
                max_payload: 3,
                max_framing: 1024,
                max_headers: 1024,
                idle: Duration::from_secs(5),
                total: Duration::from_secs(10),
            },
        )
        .await
        .err(),
        Some(UploadError::TooLarge)
    );
    assert_eq!(polls.load(Ordering::SeqCst), 3);

    // One-byte overflow triggered when a partial delimiter prefix fails to match.
    let polls2 = Arc::new(AtomicUsize::new(0));
    let polls2_clone = Arc::clone(&polls2);
    let prefix2 = format!(
        "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\n"
    );
    let prefix_overflow = stream::unfold(0u8, move |step| {
        let polls = Arc::clone(&polls2_clone);
        let prefix = prefix2.clone();
        async move {
            let n = polls.fetch_add(1, Ordering::SeqCst);
            match step {
                0 => Some((Ok::<_, io::Error>(Bytes::from(prefix)), 1)),
                1 => Some((Ok(Bytes::from_static(b"abc\r\n--")), 2)),
                2 => Some((Ok(Bytes::from_static(b"x")), 3)),
                _ => panic!("polled body after partial-boundary overflow (poll #{n})"),
            }
        }
    });
    assert_eq!(
        multipart::receive_with_limits(
            Body::from_stream(prefix_overflow),
            B,
            &state.catalog,
            MultipartLimits {
                max_payload: 3,
                max_framing: 1024,
                max_headers: 1024,
                idle: Duration::from_secs(5),
                total: Duration::from_secs(10),
            },
        )
        .await
        .err(),
        Some(UploadError::TooLarge)
    );
    assert_eq!(polls2.load(Ordering::SeqCst), 3);
}

#[sqlx::test]
async fn filename_bytes_and_rfc5987_and_header_rejections(pool: PgPool) {
    let (state, _dir) = test_state(&pool, 1024, Retention::default());
    let limits = MultipartLimits {
        max_payload: 1024,
        max_framing: 16 * 1024,
        max_headers: 4 * 1024,
        idle: Duration::from_secs(5),
        total: Duration::from_secs(10),
    };

    // Non-UTF-8 raw filename bytes are preserved verbatim (never corrupted to U+FFFD).
    let mut non_utf8 =
        format!("--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"").into_bytes();
    non_utf8.extend_from_slice(&[0xff, 0xfe, b'.', b't', b'x', b't']);
    non_utf8.extend_from_slice(format!("\"\r\n\r\nhello\r\n--{B}--\r\n").as_bytes());
    let (_staged, raw_name) =
        multipart::receive_with_limits(Body::from(non_utf8.clone()), B, &state.catalog, limits)
            .await
            .unwrap();
    assert_eq!(
        raw_name.as_deref(),
        Some(&[0xff, 0xfe, b'.', b't', b'x', b't'][..])
    );

    // End-to-end POST / rejects non-UTF-8 filename with 400 and leaks no raw bytes.
    let resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(non_utf8))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");

    // RFC 5987 filename* decoded properly.
    let ext = format!(
        "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename*=UTF-8''hello%20world.txt\r\n\r\nhi\r\n--{B}--\r\n"
    );
    let (_staged, raw_name) =
        multipart::receive_with_limits(Body::from(ext), B, &state.catalog, limits)
            .await
            .unwrap();
    assert_eq!(raw_name.as_deref(), Some(b"hello world.txt".as_slice()));

    // Matching filename and filename* accepted.
    let same = format!(
        "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"; filename*=UTF-8''a.txt\r\n\r\nhi\r\n--{B}--\r\n"
    );
    let (_staged, raw_name) =
        multipart::receive_with_limits(Body::from(same), B, &state.catalog, limits)
            .await
            .unwrap();
    assert_eq!(raw_name.as_deref(), Some(b"a.txt".as_slice()));

    // Syntax / conflict rejections.
    let bad_forms = [
        // Zero parts
        format!("--{B}--\r\n"),
        // Conflicting filename and filename*
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"; filename*=UTF-8''b.txt\r\n\r\nhi\r\n--{B}--\r\n"
        ),
        // Duplicate Content-Disposition header
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nhi\r\n--{B}--\r\n"
        ),
        // Duplicate name param
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"; name=\"file\"\r\n\r\nhi\r\n--{B}--\r\n"
        ),
        // Unknown disposition param
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"; foo=\"bar\"\r\n\r\nhi\r\n--{B}--\r\n"
        ),
        // Content-Transfer-Encoding rejected
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n--{B}--\r\n"
        ),
        // obs-fold rejected
        format!(
            "--{B}\r\nContent-Disposition: form-data;\r\n name=\"file\"\r\n\r\nhi\r\n--{B}--\r\n"
        ),
        // Bare LF in headers rejected
        format!("--{B}\r\nContent-Disposition: form-data; name=\"file\"\n\nhi\r\n--{B}--\r\n"),
        // Missing CRLF before garbage after closing boundary
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nhi\r\n--{B}--garbage"
        ),
        // Wrong RFC 5987 charset
        format!(
            "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename*=ISO-8859-1''a.txt\r\n\r\nhi\r\n--{B}--\r\n"
        ),
    ];
    for (i, case) in bad_forms.iter().enumerate() {
        assert_eq!(
            multipart::receive_with_limits(Body::from(case.clone()), B, &state.catalog, limits)
                .await
                .err(),
            Some(UploadError::BadRequest),
            "case {i} failed: {case:?}"
        );
    }

    // Valid preamble, transport padding, and epilogue consumed to EOF.
    let padded = format!(
        "ignored preamble\r\n--{B} \t\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nhi\r\n--{B}--\t \r\nepilogue bytes"
    );
    let (staged, raw_name) =
        multipart::receive_with_limits(Body::from(padded), B, &state.catalog, limits)
            .await
            .unwrap();
    assert_eq!(staged.size(), 2);
    assert!(raw_name.is_none());

    // Valid empty file with valid epilogue -> Empty (422).
    let empty_ok = format!(
        "--{B}\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n\r\n--{B}--\r\nepilogue"
    );
    assert_eq!(
        multipart::receive_with_limits(Body::from(empty_ok), B, &state.catalog, limits)
            .await
            .err(),
        Some(UploadError::Empty)
    );
}

#[sqlx::test]
async fn stalled_tail_uses_single_deadline_and_disconnect_never_publishes(pool: PgPool) {
    let (state, dir) = test_state(&pool, 1024, Retention::default());
    let store = Store::local(&dir.path().join("data")).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let seeded = catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"hello"))]).boxed())
        .await
        .unwrap();
    let link = catalog
        .publish(
            seeded,
            CanonicalName::new("a.txt", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 10 },
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 day' WHERE id = $1",
    )
    .bind(&link.id)
    .execute(&pool)
    .await
    .unwrap();
    let initial_deadline: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap();

    let head = format!(
        "--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhello\r\n--{B}--\r\n"
    );

    // Trickle 1 epilogue byte every 60ms with idle=150ms, total=180ms:
    // idle never fires, so ONLY a single total deadline causes Timeout.
    let trickling = stream::unfold((0u8, head.clone()), |(step, head)| async move {
        if step == 0 {
            Some((Ok::<_, io::Error>(Bytes::from(head)), (1, String::new())))
        } else {
            sleep(Duration::from_millis(60)).await;
            Some((Ok(Bytes::from_static(b"e")), (step + 1, head)))
        }
    });
    let res = timeout(
        Duration::from_secs(2),
        multipart::receive_with_limits(
            Body::from_stream(trickling),
            B,
            &state.catalog,
            MultipartLimits {
                max_payload: 1024,
                max_framing: 16 * 1024,
                max_headers: 4 * 1024,
                idle: Duration::from_millis(150),
                total: Duration::from_millis(180),
            },
        ),
    )
    .await
    .expect("must time out under single deadline");
    assert_eq!(res.err(), Some(UploadError::Timeout));

    // Premature disconnect (stream error) inside epilogue returns BadRequest, not 503.
    let err_tail = body_from_chunks(vec![
        Ok(Bytes::from(head)),
        Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
    ]);
    assert_eq!(
        multipart::receive_with_limits(
            err_tail,
            B,
            &state.catalog,
            MultipartLimits {
                max_payload: 1024,
                max_framing: 16 * 1024,
                max_headers: 4 * 1024,
                idle: Duration::from_secs(5),
                total: Duration::from_secs(10),
            },
        )
        .await
        .err(),
        Some(UploadError::BadRequest)
    );

    let links: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(links, 1);
    let after_deadline: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(after_deadline, initial_deadline);
}

#[sqlx::test]
async fn partial_boundary_prefixes_and_one_byte_chunks(pool: PgPool) {
    let (state, _dir) = test_state(&pool, 1024, Retention::default());
    let payload = format!("pre\r\n--{}\r\n--{}x\r\r\n--", &B[..4], &B[..6]);
    let mut raw = format!(
        "pre\r\n--{}\r\n--{}x\r\n--{B}\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n",
        &B[..4],
        &B[..6]
    )
    .into_bytes();
    raw.extend_from_slice(payload.as_bytes());
    raw.extend_from_slice(format!("\r\n--{B}--\r\n").as_bytes());

    let one_byte_chunks: Vec<Result<Bytes, io::Error>> =
        raw.into_iter().map(|b| Ok(Bytes::from(vec![b]))).collect();
    let (staged, _) = multipart::receive_with_limits(
        body_from_chunks(one_byte_chunks),
        B,
        &state.catalog,
        MultipartLimits {
            max_payload: 1024,
            max_framing: 16 * 1024,
            max_headers: 4 * 1024,
            idle: Duration::from_secs(5),
            total: Duration::from_secs(10),
        },
    )
    .await
    .unwrap();
    assert_eq!(staged.size(), payload.len() as u64);
}

#[sqlx::test]
async fn cancel_while_db_lock_held_does_not_publish(pool: PgPool) {
    let (state, dir) = test_state(&pool, 1024, Retention::default());
    let data = dir.path().join("data");
    let store = Store::local(&data).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    // Seed an existing payload + alias with a known deadline.
    let seeded = catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"locked-body"))]).boxed())
        .await
        .unwrap();
    let digest = seeded.digest();
    let link = catalog
        .publish(
            seeded,
            CanonicalName::new("seed.txt", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 10 },
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 day' WHERE id = $1",
    )
    .bind(&link.id)
    .execute(&pool)
    .await
    .unwrap();
    let initial_deadline: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap();

    // Hold FOR UPDATE lock on the payload row.
    let mut locker = pool.begin().await.unwrap();
    sqlx::query("SELECT digest FROM fhost.payloads WHERE digest = $1 FOR UPDATE")
        .bind(digest.as_slice())
        .fetch_one(&mut *locker)
        .await
        .unwrap();

    let body = form("new.txt", b"locked-body");
    let req = Request::builder()
        .method("POST")
        .uri("/")
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={B}"),
        )
        .body(Body::from(body))
        .unwrap();

    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let app = public_for_test(state);
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_clone = Arc::clone(&cancelled);

    let upload_task = tokio::spawn(async move {
        tokio::select! {
            _ = cancel_rx => {
                cancelled_clone.store(true, Ordering::SeqCst);
                None
            }
            resp = app.oneshot(req) => Some(resp.unwrap()),
        }
    });

    // Wait until a backend query is blocked on our lock (deterministic instead of blind sleep).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting > 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "upload never blocked on DB lock"
        );
        sleep(Duration::from_millis(10)).await;
    }

    // Cancel client while DB lock is held, then release the lock.
    cancel_tx.send(()).unwrap();
    assert!(upload_task.await.unwrap().is_none());
    assert!(cancelled.load(Ordering::SeqCst));
    locker.rollback().await.unwrap();
    sleep(Duration::from_millis(50)).await;

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "cancelled upload must not create a new alias");
    let after_deadline: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        after_deadline, initial_deadline,
        "deadline must remain unchanged"
    );
}

#[sqlx::test]
async fn prohibited_extension_and_public_route_isolation(pool: PgPool) {
    let (state, _dir) = test_state(&pool, 1024, Retention::default());

    let resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("secret-name.exe", b"not-a-pe")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(resp.into_body(), 1024).await.unwrap();
    assert!(!String::from_utf8_lossy(&body).contains("secret-name"));

    // Public router still exposes none of the internal routes.
    for path in ["/healthz", "/readyz", "/metrics", "/admin"] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[sqlx::test]
async fn prohibited_extension_and_mismatch_skip_media_validation(pool: PgPool) {
    let (mut state, _dir) = test_state(&pool, 4096, Retention::default());
    std::fs::create_dir_all(state.settings.scratch_dir()).unwrap();
    // Point media sandbox at a nonexistent socket so any accidental video probe fails loudly.
    state.media_config = Arc::new(zero_host::media::sandbox::SandboxConfig::with_socket(
        Some(std::path::PathBuf::from("/nonexistent-0x0-media.sock")),
        state.settings.max_bytes,
    ));

    // Real valid 1x1 PNG bytes generated via `image`.
    let mut png_buf = std::io::Cursor::new(Vec::new());
    image::RgbImage::new(1, 1)
        .write_to(&mut png_buf, image::ImageFormat::Png)
        .unwrap();
    let png_bytes = png_buf.into_inner();
    let png_bytes: &[u8] = &png_bytes;
    // Minimal MP4 ftyp header (recognized by inspection as ByteClass::Format("mp4")).
    let mp4_bytes: &[u8] = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41";

    for (filename, payload) in [
        ("payload.exe", png_bytes),
        ("payload.jar", png_bytes),
        ("payload.class", mp4_bytes),
        ("payload.exe", mp4_bytes),
    ] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header(
                        header::CONTENT_TYPE,
                        format!("multipart/form-data; boundary={B}"),
                    )
                    .body(Body::from(form(filename, payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{filename}"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    }

    // No links or validated media facts should have been published for rejected extensions.
    let link_count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(link_count, 0);
    let media_facts_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.generation_facts WHERE media_kind IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(media_facts_count, 0);

    // Mismatched extension: valid PNG bytes named payload.txt must upload as attachment
    // WITHOUT decoding/persisting MediaFacts.
    let resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("payload.txt", png_bytes)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let media_facts_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.generation_facts WHERE media_kind IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        media_facts_count, 0,
        "mismatched extension (.txt for PNG bytes) must skip media validation"
    );
}

#[sqlx::test]
async fn rate_limit_429_vs_global_503_and_db_loss(pool: PgPool) {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use zero_host::limits::{Class, LimitConfig, Limiter, RateKey};

    let (mut state, _dir) = test_state(&pool, 1024, Retention::default());
    state.limiter = Limiter::new(
        pool.clone(),
        LimitConfig {
            uploads_per_client: 1,
            uploads_global: 2,
            upload_starts_per_hour: 10,
            upload_bytes_per_hour: 2048,
            ..LimitConfig::default()
        },
    );

    // 1. Hold 1 upload permit for TEST_PEER -> next upload from TEST_PEER gets 429 + Retry-After.
    let held_client = state
        .limiter
        .reserve(RateKey::client(super::TEST_PEER.ip()), Class::Upload)
        .await
        .unwrap();
    let resp_429 = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("a.txt", b"hello")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp_429.headers()[header::CACHE_CONTROL], "no-store");
    assert!(resp_429.headers().contains_key(header::RETRY_AFTER));

    // Oversized Content-Length still takes 413 precedence even while rate-limited!
    let resp_413 = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .header(header::CONTENT_LENGTH, (1024 + 1024 * 1024 + 1).to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Hold second global slot from another IP -> TEST_PEER was already held (1) + other (1) = 2 global.
    //    A third distinct IP hits global saturation -> 503 + Retry-After.
    let held_other = state
        .limiter
        .reserve(
            RateKey::client(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))),
            Class::Upload,
        )
        .await
        .unwrap();
    let third_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88)), 50000);
    let resp_503 = super::public(state.clone())
        .layer(MockConnectInfo(third_peer))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("b.txt", b"hello")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp_503.headers()[header::CACHE_CONTROL], "no-store");
    assert!(resp_503.headers().contains_key(header::RETRY_AFTER));

    held_other.release().await.unwrap();
    held_client.release().await.unwrap();

    // 3. Normal upload succeeds once slots are released, and DB loss returns 503.
    let ok = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("ok.txt", b"hello")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    pool.close().await;
    let db_lost = public_for_test(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("lost.txt", b"hello")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(db_lost.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(db_lost.headers().contains_key(header::RETRY_AFTER));
}

#[sqlx::test]
async fn cached_csv_skips_admission_while_miss_gates_expensive_work(pool: PgPool) {
    use zero_host::limits::{Class, LimitConfig, Limiter, RateKey};

    let (mut state, _dir) = test_state(&pool, 4096, Retention::default());
    state.limiter = Limiter::new(
        pool.clone(),
        LimitConfig {
            costly_jobs_per_client: 1,
            costly_jobs_global: 2,
            ..LimitConfig::default()
        },
    );

    // Upload a tiny valid CSV file.
    let upload_resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("data.csv", b"a,b\n1,2\n")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let url = String::from_utf8(
        to_bytes(upload_resp.into_body(), 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let (_, code) = url.trim().rsplit_once("/csv/").unwrap();
    let csv_name = state.catalog.resolve_short("csv", code).await.unwrap().link;
    let csv_name = format!("{}{}", csv_name.id, csv_name.extension);

    // First tile request warms CsvCache (cache miss -> uses ExpensiveWork, releases).
    let app = public_for_test(state.clone());
    let warm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/csv/{csv_name}?rb=0&cb=0"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(warm.status(), StatusCode::OK);

    // Hold the sole ExpensiveWork slot for TEST_PEER.
    let held = state
        .limiter
        .reserve(RateKey::client(super::TEST_PEER.ip()), Class::ExpensiveWork)
        .await
        .unwrap();

    // Cached CSV tile GET MUST succeed without touching ExpensiveWork or writing rate rows!
    let cached_hit = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/csv/{csv_name}?rb=0&cb=0"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached_hit.status(), StatusCode::OK);

    // Fresh router with empty CsvCache triggers a cache miss -> 429 + Retry-After!
    let mut fresh = state.clone();
    fresh.csv_cache = std::sync::Arc::new(zero_host::csv::CsvCache::new(
        state.settings.scratch_dir().to_path_buf(),
    ));
    let fresh_app = public_for_test(fresh);
    let cache_miss = fresh_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/csv/{csv_name}?rb=0&cb=0"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cache_miss.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(cache_miss.headers().contains_key(header::RETRY_AFTER));

    held.release().await.unwrap();
}

/// A wait longer than the 60 s permit lease keeps the upload's concurrency slot.
#[sqlx::test]
async fn a_waiting_upload_keeps_its_slot(pool: PgPool) {
    let (state, dir) = test_state(&pool, 1024, Retention::Fixed { days: 7 });
    let socket = dir.path().join("clamd.sock");
    let daemon = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let signed = sqlx::types::chrono::Utc::now().format("%a %b %e %H:%M:%S %Y");
        loop {
            let mut stream = daemon.accept().await.unwrap().0;
            stream.read_exact(&mut [0; 9]).await.unwrap();
            let reply = format!("ClamAV 1.5.5/28218/{signed}\0");
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let scanner = zero_host::scan::Scanner::new(socket, 1024);
    zero_host::catalog::scan::apply(&pool, true, 7, None)
        .await
        .unwrap();
    let staged = state
        .catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"patient"))]).boxed())
        .await
        .unwrap();
    // Somebody else is scanning these bytes, for longer than the test runs.
    for statement in [
        "INSERT INTO fhost.payloads (digest) VALUES ($1)",
        "INSERT INTO fhost.scans (digest, lease_token, lease_until)
         VALUES ($1, gen_random_uuid(), clock_timestamp() + interval '1 hour')",
    ] {
        sqlx::query(statement)
            .bind(staged.digest().as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    let mut permit = state
        .limiter
        .reserve(
            zero_host::limits::RateKey::client("203.0.113.9".parse().unwrap()),
            zero_host::limits::Class::Upload,
        )
        .await
        .unwrap();
    let waiting = super::upload::await_scan(
        &state,
        &scanner,
        &staged,
        Duration::from_secs(600),
        &mut permit,
    );
    let observe = async {
        // As if most of the lease had passed.
        sqlx::query(
            "UPDATE fhost.rate_leases SET expires_at = clock_timestamp() + interval '20 seconds'",
        )
        .execute(&pool)
        .await
        .unwrap();
        sleep(Duration::from_millis(100)).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(25)).await;
        tokio::time::resume();
        timeout(Duration::from_secs(20), async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT bool_and(expires_at > clock_timestamp() + interval '40 seconds')
                 FROM fhost.rate_leases",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
            {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the slot was not renewed");
    };
    tokio::select! {
        result = waiting => panic!("stopped waiting: {result:?}"),
        () = observe => {}
    }
}

fn form_part(name: &str, filename: Option<&str>, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("--{B}\r\n").as_bytes());
    match filename {
        Some(f) => out.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\n\r\n")
                .as_bytes(),
        ),
        None => out.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        ),
    }
    out.extend_from_slice(payload);
    out.extend_from_slice(format!("\r\n--{B}--\r\n").as_bytes());
    out
}

async fn issue_fetch_token(
    pool: &PgPool,
    limiter: &zero_host::limits::Limiter,
) -> (uuid::Uuid, String) {
    use zero_host::staff::{Secret, Staff, TokenScope};
    let staff = Staff::new(pool.clone());
    let _ = staff
        .bootstrap("admin", Secret::new("test-password-123".into()))
        .await;
    let login = staff
        .login(
            limiter,
            "203.0.113.10".parse().unwrap(),
            "admin",
            Secret::new("test-password-123".into()),
        )
        .await
        .unwrap();
    let issued = staff
        .issue_token(&login.principal, "ci-fetch", TokenScope::Fetch)
        .await
        .unwrap();
    (issued.summary.id, issued.token.expose().to_owned())
}

fn enable_fetch(state: &mut PublicState) {
    let mut fetch = (*state.fetch).clone();
    fetch.enabled = true;
    state.fetch = Arc::new(fetch);
}

#[sqlx::test]
async fn url_upload_disabled_ignores_auth_and_rejects_url_field(pool: PgPool) {
    let (state, _dir) = test_state(&pool, 4096, Retention::default());
    assert!(!state.fetch.enabled);

    // 1. url field refused with 400 when FETCH_ENABLED=false.
    let resp = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(header::AUTHORIZATION, "Bearer 0x0_deadbeef")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form_part(
                    "url",
                    None,
                    b"https://example.org/a.txt",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. Authorization header ignored for file uploads when FETCH_ENABLED=false.
    let ok = public_for_test(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(header::AUTHORIZATION, "Bearer 0x0_deadbeef")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("note.txt", b"hello")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[sqlx::test]
async fn url_upload_auth_form_validation_and_destination_refusals(pool: PgPool) {
    let (mut state, _dir) = test_state(&pool, 4096, Retention::default());
    enable_fetch(&mut state);
    let (_token_id, token) = issue_fetch_token(&pool, &state.limiter).await;

    // 1. Non-0x0_ Authorization header (e.g. proxy Basic auth) is ignored for file upload.
    let proxy_ok = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form("proxy.txt", b"via-proxy")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proxy_ok.status(), StatusCode::OK);

    // 2. url field without 0x0_ token -> 401.
    let no_tok = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form_part(
                    "url",
                    None,
                    b"https://example.org/a.txt",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_tok.status(), StatusCode::UNAUTHORIZED);

    // 3. Wrong 0x0_ token -> 401 BEFORE reading body.
    let bad_tok = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(header::AUTHORIZATION, "Bearer 0x0_wrong")
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // 4. Form & URL validation errors -> 400.
    let over_4096 = vec![b'a'; 4097];
    for (ct, body) in [
        (
            format!("multipart/form-data; boundary={B}"),
            form("file.txt", b"abc"),
        ),
        (
            format!("multipart/form-data; boundary={B}"),
            form_part("url", Some("a.txt"), b"https://example.org/a.txt"),
        ),
        (
            format!("multipart/form-data; boundary={B}"),
            form_part("url", None, &over_4096),
        ),
        (
            format!("multipart/form-data; boundary={B}"),
            form_part("url", None, b"not-a-url"),
        ),
    ] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, ct)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 5. Refused destinations -> 422 "URL not allowed" without leaking reason.
    for refused in [
        "http://127.0.0.1/a.txt",
        "http://169.254.169.254/latest/meta-data/",
        "ftp://8.8.8.8/a.txt",
        "https://upload.example.test/a.txt",
    ] {
        let resp = public_for_test(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(
                        header::CONTENT_TYPE,
                        format!("multipart/form-data; boundary={B}"),
                    )
                    .body(Body::from(form_part("url", None, refused.as_bytes())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        let body =
            String::from_utf8(to_bytes(resp.into_body(), 1024).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("URL not allowed"), "{refused}: {body}");
    }
}

#[sqlx::test]
async fn url_upload_enforces_same_gates_and_token_revocation(pool: PgPool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zero_host::{
        catalog::{Limits, nsfw, scan},
        fetch::{FetchError, original_url_filename},
        media::Sampling,
    };

    let (mut state, dir) = test_state(&pool, 64 * 1024, Retention::Fixed { days: 7 });
    enable_fetch(&mut state);

    // Mock clamd returning INFECTED for bytes containing "EICAR-TEST".
    let clamd_sock = dir.path().join("clamd.sock");
    let clamd_listener = tokio::net::UnixListener::bind(&clamd_sock).unwrap();
    tokio::spawn(async move {
        let signed = sqlx::types::chrono::Utc::now()
            .format("%a %b %e %H:%M:%S %Y")
            .to_string();
        while let Ok((mut stream, _)) = clamd_listener.accept().await {
            let signed = signed.clone();
            tokio::spawn(async move {
                let mut cmd = [0u8; 9];
                if stream.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                if &cmd == b"zVERSION\0" {
                    let reply = format!("ClamAV 1.5.5/28218/{signed}\0");
                    let _ = stream.write_all(reply.as_bytes()).await;
                } else if &cmd == b"zINSTREAM" {
                    let mut nul = [0u8; 1];
                    let _ = stream.read_exact(&mut nul).await;
                    let mut payload = Vec::new();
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
                        payload.extend_from_slice(&buf);
                    }
                    if payload.windows(10).any(|w| w == b"EICAR-TEST") {
                        let _ = stream.write_all(b"stream: Eicar-Signature FOUND\0").await;
                    } else {
                        let _ = stream.write_all(b"stream: OK\0").await;
                    }
                }
            });
        }
    });

    // Fake NSFW scorer returning 0.95 (over threshold 0.8) for PNG images.
    let scorer_sock = dir.path().join("scorer.sock");
    let scorer_listener = tokio::net::UnixListener::bind(&scorer_sock).unwrap();
    tokio::spawn(zero_host::nsfw::scorer::serve(
        scorer_listener,
        [1; 32],
        |_| Some(0.95),
        std::future::pending(),
    ));

    let scanner = zero_host::scan::Scanner::new(clamd_sock, 64 * 1024);
    let scorer = zero_host::nsfw::Scorer::new(scorer_sock, Duration::from_secs(5));
    let decoder = dir.path().join("fake-raster-decoder.sh");
    // Outputs "2x2\n" for decode-raster size validation, or one frame record
    // (8-byte ms + FRAME_BYTES) when invoked with --frame-seconds for NSFW scoring.
    std::fs::write(
        &decoder,
        format!(
            "#!/bin/sh\ncase \"$*\" in\n  *--frame-seconds*) exec /usr/bin/head -c {} /dev/zero ;;\n  *) printf '2x2\\n' ;;\nesac\n",
            8 + zero_host::nsfw::FRAME_BYTES
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&decoder, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let scratch_dir = dir.path().join("scratch");
    std::fs::create_dir_all(&scratch_dir).unwrap();
    let mut frames = zero_host::media::sandbox::SandboxConfig::with_socket_and_scratch(
        None,
        64 * 1024,
        scratch_dir,
    );
    frames.decode_bin = Some(decoder);
    state.media_config = Arc::new(frames.clone());
    state.scanner = Some(scanner.clone());
    state.catalog = state
        .catalog
        .clone()
        .with_scanner(scanner)
        .with_scorer(scorer, frames);

    scan::apply(
        &pool,
        true,
        7,
        Some(&nsfw::Policy {
            revision: 0,
            mode: nsfw::Mode::Reject,
            threshold: 0.8,
            sampling: Sampling {
                seconds: 5,
                max_frames: 4,
            },
            max_bytes: 64 * 1024,
        }),
    )
    .await
    .unwrap();

    // Pre-block a payload digest so fetching it via URL is refused (451).
    let blocked_bytes = b"previously-banned-content";
    let blocked_staged = state
        .catalog
        .stage(stream::iter([Ok(Bytes::from_static(blocked_bytes))]).boxed())
        .await
        .unwrap();
    state
        .catalog
        .ensure_scanned(
            state.scanner.as_ref().unwrap(),
            &blocked_staged,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let blocked_link = state
        .catalog
        .publish(
            blocked_staged,
            CanonicalName::new("banned", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap();
    let content_subj: uuid::Uuid = sqlx::query_scalar(
        "SELECT p.subject_id FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = $1",
    )
    .bind(&blocked_link.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET blocked = true WHERE subject_id = $1")
        .bind(content_subj)
        .execute(&pool)
        .await
        .unwrap();

    // 1x1 PNG bytes for NSFW reject gate.
    let mut png_buf = Vec::new();
    image::DynamicImage::new_rgba8(2, 2)
        .write_to(
            &mut std::io::Cursor::new(&mut png_buf),
            image::ImageFormat::Png,
        )
        .unwrap();

    // Local HTTP server serving test payloads for each gate.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let png_arc = Arc::new(png_buf);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let png = Arc::clone(&png_arc);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let payload: &[u8] = if req.contains("/eicar.txt") {
                    b"EICAR-TEST-FILE"
                } else if req.contains("/blocked.txt") {
                    blocked_bytes
                } else if req.contains("/nsfw.png") {
                    png.as_slice()
                } else if req.contains("/bad.exe") {
                    b"plain-text-with-bad-ext"
                } else {
                    b"clean-fetched-file"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(payload).await;
            });
        }
    });

    let (token_id, token) = issue_fetch_token(&pool, &state.limiter).await;
    let revoke_on_url = Arc::new(AtomicBool::new(false));
    let revoke_flag = Arc::clone(&revoke_on_url);
    let pool_for_hook = pool.clone();
    state.test_fetcher = Some(Arc::new(move |raw_url, catalog, mut permit| {
        let revoke = Arc::clone(&revoke_flag);
        let pool = pool_for_hook.clone();
        Box::pin(async move {
            let parsed = reqwest::Url::parse(&raw_url).unwrap();
            let target = format!("http://{}{}", srv_addr, parsed.path());
            let resp = reqwest::get(&target).await.unwrap();
            let bytes = resp.bytes().await.unwrap();
            permit.charge(bytes.len() as u64).await.unwrap();
            if revoke.load(Ordering::SeqCst) {
                sqlx::query(
                    "UPDATE fhost.api_tokens SET revoked_at = clock_timestamp() WHERE id = $1",
                )
                .bind(token_id)
                .execute(&pool)
                .await
                .unwrap();
            }
            let staged = catalog
                .stage_with(
                    stream::iter([Ok(bytes)]).boxed(),
                    Limits::default(),
                    900_000,
                )
                .await
                .map_err(|_| FetchError::Unavailable);
            let name = original_url_filename(&parsed);
            (permit, staged.map(|s| (s, name)))
        })
    }));

    let post_url = |url: &str| {
        public_for_test(state.clone()).oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form_part("url", None, url.as_bytes())))
                .unwrap(),
        )
    };

    // Clean URL upload succeeds and uses original URL segment name.
    let ok = post_url("https://public.example.test/hello.txt")
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(ok.headers().contains_key("x-expires"));
    let ok_body =
        String::from_utf8(to_bytes(ok.into_body(), 1024).await.unwrap().to_vec()).unwrap();
    assert!(
        ok_body.starts_with("https://") && ok_body.contains("/txt/"),
        "{ok_body}"
    );

    // Same gates: EICAR (451), blocked digest (451), NSFW reject (451), prohibited .exe (415).
    assert_eq!(
        post_url("https://public.example.test/eicar.txt")
            .await
            .unwrap()
            .status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    assert_eq!(
        post_url("https://public.example.test/blocked.txt")
            .await
            .unwrap()
            .status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    assert_eq!(
        post_url("https://public.example.test/nsfw.png")
            .await
            .unwrap()
            .status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    assert_eq!(
        post_url("https://public.example.test/bad.exe")
            .await
            .unwrap()
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // Revoking token mid-fetch refuses before publishing (401).
    revoke_on_url.store(true, Ordering::SeqCst);
    assert_eq!(
        post_url("https://public.example.test/revoked.txt")
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test]
async fn url_upload_rate_limit_and_client_disconnect(pool: PgPool) {
    use zero_host::{
        catalog::Limits,
        fetch::{FetchError, original_url_filename},
        limits::{LimitConfig, Limiter},
    };

    let (mut state, _dir) = test_state(&pool, 4096, Retention::default());
    enable_fetch(&mut state);
    state.limiter = Limiter::new(
        pool.clone(),
        LimitConfig {
            fetch_starts_per_hour: 1,
            ..LimitConfig::default()
        },
    );
    let (_token_id, token) = issue_fetch_token(&pool, &state.limiter).await;

    let started = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let started_hook = Arc::clone(&started);
    let dropped_hook = Arc::clone(&dropped);
    let block_first = Arc::new(AtomicBool::new(false));
    let block_hook = Arc::clone(&block_first);
    state.test_fetcher = Some(Arc::new(move |raw_url, catalog, mut permit| {
        let started = Arc::clone(&started_hook);
        let dropped = Arc::clone(&dropped_hook);
        let should_block = block_hook.load(Ordering::SeqCst);
        Box::pin(async move {
            struct DropFlag(Arc<AtomicBool>);
            impl Drop for DropFlag {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            if should_block {
                let _guard = DropFlag(dropped);
                started.notify_one();
                std::future::pending::<()>().await;
                unreachable!()
            }
            let parsed = reqwest::Url::parse(&raw_url).unwrap();
            let data = Bytes::from_static(b"fetched-once");
            permit.charge(data.len() as u64).await.unwrap();
            let staged = catalog
                .stage_with(stream::iter([Ok(data)]).boxed(), Limits::default(), 900_000)
                .await
                .map_err(|_| FetchError::Unavailable);
            (permit, staged.map(|s| (s, original_url_filename(&parsed))))
        })
    }));

    // 1. First URL upload succeeds; second exceeds fetch_starts_per_hour=1 -> 429.
    let first = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form_part(
                    "url",
                    None,
                    b"https://public.example.test/one.txt",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let limited = public_for_test(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={B}"),
                )
                .body(Body::from(form_part(
                    "url",
                    None,
                    b"https://public.example.test/two.txt",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Dropping the request future mid-fetch (client disconnect) cancels the in-flight fetch.
    state.limiter = Limiter::new(pool.clone(), LimitConfig::default());
    block_first.store(true, Ordering::SeqCst);
    let router = public_for_test(state);
    let handle = tokio::spawn(async move {
        let _ = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(
                        header::CONTENT_TYPE,
                        format!("multipart/form-data; boundary={B}"),
                    )
                    .body(Body::from(form_part(
                        "url",
                        None,
                        b"https://public.example.test/hang.txt",
                    )))
                    .unwrap(),
            )
            .await;
    });
    started.notified().await;
    handle.abort();
    let _ = handle.await;
    assert!(dropped.load(Ordering::SeqCst));
}
