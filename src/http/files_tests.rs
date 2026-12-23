use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Method, Request, StatusCode, header},
    response::Response,
    routing::any,
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use object_store::{ClientOptions, RetryConfig, aws::AmazonS3Builder};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Limits},
    retention::Retention,
    storage::Store,
};

use crate::{
    config::{PublicSettings, StorageSettings},
    http::{
        PublicState,
        errors::{PublicError, Surface},
        headers::{self, RangeError},
        public,
    },
};

#[test]
fn single_range_edge_cases() {
    assert_eq!(headers::single_range(b"bytes=0-0", 10), Ok(Some(0..1)));
    assert_eq!(headers::single_range(b"bytes=2-5", 10), Ok(Some(2..6)));
    assert_eq!(headers::single_range(b"bytes=8-999", 10), Ok(Some(8..10)));
    assert_eq!(headers::single_range(b"bytes=7-", 10), Ok(Some(7..10)));
    assert_eq!(headers::single_range(b"bytes=-3", 10), Ok(Some(7..10)));
    assert_eq!(headers::single_range(b"bytes=-50", 10), Ok(Some(0..10)));
    assert_eq!(headers::single_range(b"BYTES=1-2", 10), Ok(Some(1..3)));
    assert_eq!(headers::single_range(b"bytes= 1-2 ", 10), Ok(Some(1..3)));

    // Multiple ranges, non-bytes unit, and invalid UTF-8 are ignored (serve full 200).
    assert_eq!(headers::single_range(b"bytes=0-1, 3-4", 10), Ok(None));
    assert_eq!(headers::single_range(b"items=0-1", 10), Ok(None));
    assert_eq!(headers::single_range(b"not-a-range", 10), Ok(None));
    assert_eq!(headers::single_range(&[0xff, 0xfe], 10), Ok(None));

    // Unsatisfiable, empty size, -0, inverted, and overflow.
    for bad in [
        "bytes=10-12",
        "bytes=10-",
        "bytes=5-3",
        "bytes=-0",
        "bytes=-",
        "bytes=abc-def",
        "bytes=1-2-3",
        "bytes=1",
        "bytes=18446744073709551616-",
        "bytes=0-18446744073709551616",
        "bytes=-18446744073709551616",
    ] {
        assert_eq!(
            headers::single_range(bad.as_bytes(), 10),
            Err(RangeError::Unsatisfiable),
            "{bad}"
        );
    }
    assert_eq!(
        headers::single_range(b"bytes=0-0", 0),
        Err(RangeError::Unsatisfiable)
    );
    assert_eq!(
        headers::single_range(b"bytes=-1", 0),
        Err(RangeError::Unsatisfiable)
    );
}

#[test]
fn safe_content_disposition_and_validators() {
    let cd = headers::content_disposition("café \"100%\"\\\r\nX-Evil: 1;a'b.txt");
    let s = cd.to_str().unwrap();
    assert!(s.starts_with("attachment; filename=\"caf_ _100_____X-Evil_ 1_a_b.txt\"; "));
    assert!(
        s.contains("filename*=UTF-8''caf%C3%A9%20%22100%25%22%5C%0D%0AX-Evil%3A%201%3Ba%27b.txt")
    );
    assert!(!s.contains('\r') && !s.contains('\n') && !s.contains('\0'));

    // Empty / all-dot / all-unsafe falls back to "file".
    let fallback = headers::content_disposition("...");
    assert!(
        fallback
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"file\"; ")
    );

    // ETags are strong, quoted, opaque, and separated by surface and variant.
    let e_canon = headers::etag("ver-1", Surface::Canonical, "attachment");
    let e_dl = headers::etag("ver-1", Surface::Download, "attachment");
    let e_ver2 = headers::etag("ver-2", Surface::Download, "attachment");
    let e_var2 = headers::etag("ver-1", Surface::Download, "other");
    assert_ne!(e_canon, e_dl);
    assert_ne!(e_dl, e_ver2);
    assert_ne!(e_dl, e_var2);
    assert!(!e_dl.to_str().unwrap().contains("ver-1"));

    // If-None-Match: weak comparison, list with comma inside quotes, and wildcard.
    let weak = HeaderValue::from_str(&format!("W/{}", e_dl.to_str().unwrap())).unwrap();
    let list = HeaderValue::from_str(&format!("\"a,b\", {}", weak.to_str().unwrap())).unwrap();
    let miss = HeaderValue::from_static("\"a,b\", \"other\"");
    let star = HeaderValue::from_static("*");
    assert!(headers::if_none_match(Some(&e_dl), &e_dl));
    assert!(headers::if_none_match(Some(&weak), &e_dl));
    assert!(headers::if_none_match(Some(&list), &e_dl));
    assert!(headers::if_none_match(Some(&star), &e_dl));
    assert!(!headers::if_none_match(Some(&miss), &e_dl));
    assert!(!headers::if_none_match(None, &e_dl));

    // If-Range: absent allows range; strong match allows; weak/mismatch/date fails.
    assert!(headers::if_range_matches(None, &e_dl));
    assert!(headers::if_range_matches(Some(&e_dl), &e_dl));
    assert!(!headers::if_range_matches(Some(&weak), &e_dl));
    assert!(!headers::if_range_matches(Some(&e_canon), &e_dl));
    assert!(!headers::if_range_matches(
        Some(&HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT")),
        &e_dl
    ));
}

#[tokio::test]
async fn error_negotiation_and_html_escaping() {
    let cases = [
        (None, "text/plain; charset=utf-8"),
        (Some("*/*"), "text/plain; charset=utf-8"),
        (Some("text/*"), "text/plain; charset=utf-8"),
        (
            Some("text/html;q=0.8, text/plain;q=0.8"),
            "text/plain; charset=utf-8",
        ),
        (
            Some("text/html;q=0.5, text/plain;q=0.9"),
            "text/plain; charset=utf-8",
        ),
        (
            Some("text/html;q=0.5, */*;q=0.8"),
            "text/plain; charset=utf-8",
        ),
        (
            Some("text/html;q=0, */*;q=0.5"),
            "text/plain; charset=utf-8",
        ),
        (Some("text/html;q=invalid"), "text/plain; charset=utf-8"),
        (Some("text/html"), "text/html; charset=utf-8"),
        (
            Some("text/html;q=0.9, text/plain;q=0.5"),
            "text/html; charset=utf-8",
        ),
        (
            Some("text/html;q=0.9, */*;q=0.1"),
            "text/html; charset=utf-8",
        ),
    ];
    for (accept, expected_ct) in cases {
        let hv = accept.map(|v| HeaderValue::from_str(v).unwrap());
        let resp = PublicError::NotFound.response(hv.as_ref(), Surface::Download);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            expected_ct,
            "{accept:?}"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(resp.headers()[header::VARY], "Accept");
        if expected_ct.starts_with("text/html") {
            assert_eq!(
                resp.headers()[header::CONTENT_SECURITY_POLICY],
                "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            );
        }
    }

    // HTML escaping via Askama template.
    let accept_html = HeaderValue::from_static("text/html");
    let escaped = PublicError::BadRequest("<script>alert(\"x\")</script>")
        .response(Some(&accept_html), Surface::Canonical);
    let body = to_bytes(escaped.into_body(), usize::MAX).await.unwrap();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(
        !html.contains("<script>"),
        "unescaped script tag in HTML: {html}"
    );
    assert!(
        html.contains("&lt;script&gt;") || html.contains("&#60;script&#62;"),
        "expected escaped script tag in HTML: {html}"
    );

    // CSV surface always returns JSON with no Vary: Accept.
    let csv_err = PublicError::Unavailable("backend \"down\"\nnow", 15)
        .response(Some(&accept_html), Surface::Csv);
    assert_eq!(csv_err.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(csv_err.headers()[header::RETRY_AFTER], "15");
    assert_eq!(csv_err.headers()[header::CONTENT_TYPE], "application/json");
    assert!(csv_err.headers().get(header::VARY).is_none());
    let csv_body = to_bytes(csv_err.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        std::str::from_utf8(&csv_body).unwrap(),
        "{\"status\":503,\"error\":\"backend \\\"down\\\"\\nnow\"}\n"
    );

    // 416 carries Content-Range: bytes */<size>; 405 carries Allow; Integrity is 500 no-store.
    let r416 = PublicError::RangeNotSatisfiable { size: 42 }.response(None, Surface::Download);
    assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(r416.headers()[header::CONTENT_RANGE], "bytes */42");

    let r405 =
        PublicError::MethodNotAllowed("GET, HEAD, OPTIONS").response(None, Surface::Download);
    assert_eq!(r405.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(r405.headers()[header::ALLOW], "GET, HEAD, OPTIONS");

    let r500 = PublicError::Integrity.response(None, Surface::Download);
    assert_eq!(r500.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(r500.headers()[header::CACHE_CONTROL], "no-store");
}

#[sqlx::test]
async fn stream_failure_after_headers_terminates_without_error_body(pool: PgPool) {
    let payload = b"0123456789abcdef";
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = calls.clone();

    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
    let s3_server = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |req: Request<Body>| {
            let calls = calls_clone.clone();
            async move {
                if req.method() == Method::HEAD {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, payload.len().to_string())
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::empty())
                        .unwrap();
                }
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let content_range = format!("bytes 0-{}/{}", payload.len() - 1, payload.len());
                if n == 0 {
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_LENGTH, payload.len().to_string())
                        .header(header::CONTENT_RANGE, content_range)
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(payload.to_vec()))
                        .unwrap()
                } else {
                    // Send headers and partial bytes first, then fail mid-stream so the connection aborts.
                    let broken = stream::unfold(0u8, move |step| async move {
                        match step {
                            0 => Some((
                                Ok::<Bytes, std::io::Error>(Bytes::from_static(&payload[..4])),
                                1,
                            )),
                            1 => {
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                Some((Err(std::io::Error::other("injected mid-stream failure")), 2))
                            }
                            _ => None,
                        }
                    });
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_LENGTH, payload.len().to_string())
                        .header(header::CONTENT_RANGE, content_range)
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from_stream(broken))
                        .unwrap()
                }
            }
        }));
        axum::serve(s3_listener, app).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(&endpoint)
            .with_bucket_name("test-bucket")
            .with_disable_bulk_delete(true)
            .with_region("us-east-1")
            .with_client_options(
                ClientOptions::new().with_timeout(std::time::Duration::from_secs(2)),
            )
            .with_allow_http(true)
            .with_skip_signature(true)
            .with_retry(RetryConfig {
                max_retries: 0,
                ..RetryConfig::default()
            }),
    )
    .unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    // Seed an active link referencing an existing object in the mock S3 backend.
    let generation = uuid::Uuid::new_v4();
    let digest = [7u8; 32];
    let id = "c".repeat(64);
    sqlx::query("INSERT INTO fhost.payloads (digest, size, kind) VALUES ($1, $2, 'binary')")
        .bind(digest.as_slice())
        .bind(payload.len() as i64)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
    )
    .bind(generation)
    .bind(digest.as_slice())
    .bind(payload.len() as i64)
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
        .bind(generation)
        .bind(digest.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.links (id, extension, digest, canonical_name, state)
         VALUES ($1, '.bin', $2, 'test.bin', 'active')",
    )
    .bind(&id)
    .bind(digest.as_slice())
    .execute(&pool)
    .await
    .unwrap();

    let settings = PublicSettings {
        origin: "http://127.0.0.1:8080".into(),
        ui: true,
        max_bytes: 536_870_912,
        retention: Retention::default(),
        storage: StorageSettings::Local {
            root: dir.path().to_path_buf(),
            scratch: dir.path().join("scratch"),
        },
    };
    let state = PublicState {
        catalog,
        settings: Arc::new(settings),
    };
    let app = public(state);

    // First call succeeds cleanly.
    let ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/download/{id}.bin"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(ok.into_body(), usize::MAX).await.unwrap(),
        &payload[..]
    );

    // Second call fails mid-stream after headers: body stream MUST yield Err without appending error text.
    let broken = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/download/{id}.bin"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(broken.status(), StatusCode::OK);
    let mut body_stream = broken.into_body().into_data_stream();
    let mut received = Vec::new();
    let mut saw_err = false;
    while let Some(chunk) = body_stream.next().await {
        match chunk {
            Ok(bytes) => received.extend_from_slice(&bytes),
            Err(_) => {
                saw_err = true;
                break;
            }
        }
    }
    assert!(saw_err, "expected stream error after headers");
    assert!(
        payload.starts_with(&received),
        "unexpected non-payload bytes appended: {received:?}"
    );
    assert!(received.len() < payload.len());
    s3_server.abort();
}

#[sqlx::test]
async fn canonical_ignores_range_and_health_paths_stay_404_all_methods(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"abcdefgh"))]).boxed())
        .await
        .unwrap();
    let link = catalog
        .publish(
            staged,
            CanonicalName::new("file.txt", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();

    let settings = PublicSettings {
        origin: "http://127.0.0.1:8080".into(),
        ui: true,
        max_bytes: 536_870_912,
        retention: Retention::default(),
        storage: StorageSettings::Local {
            root,
            scratch: dir.path().join("scratch"),
        },
    };
    let app = public(PublicState {
        catalog,
        settings: Arc::new(settings),
    });

    // Canonical surface emits Accept-Ranges: none and serves full 200.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/{}{}", link.id, link.extension))
                .header(header::RANGE, "bytes=0-2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::ACCEPT_RANGES], "none");
    assert_eq!(
        to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
        &b"abcdefgh"[..]
    );

    // Internal paths return 404 across GET, HEAD, OPTIONS, POST.
    for path in ["/healthz", "/readyz", "/metrics", "/admin"] {
        for method in [Method::GET, Method::HEAD, Method::OPTIONS, Method::POST] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
}
