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
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use zero_host::{
    catalog::{BlockedLink, ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, Limits},
    retention::Retention,
    storage::Store,
};

use crate::{
    config::{PublicSettings, StorageSettings},
    http::{
        PublicState,
        errors::{PublicError, Surface},
        headers::{self, RangeError},
        public_for_test,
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
    let state = PublicState::for_test(catalog, Arc::new(settings));
    let app = public_for_test(state);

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
    let app = public_for_test(PublicState::for_test(catalog, Arc::new(settings)));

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

#[sqlx::test]
async fn denial_matrix(pool: PgPool) {
    Box::pin(denial_matrix_impl(pool)).await;
}

async fn denial_matrix_impl(pool: PgPool) {
    use std::{collections::HashMap, process::Command, sync::Mutex, time::Duration};

    use axum::{extract::State, http::HeaderMap, routing::get};
    use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
    use sqlx::postgres::PgPoolOptions;
    use tokio::sync::Notify;
    use zero_host::{
        catalog::{Action, ByteClass, FileFacts, Link, MediaFacts},
        limits::{LimitConfig, Limiter},
        media::{self, sandbox::SandboxConfig},
        staff::{AuditReason, Role, Secret, Staff},
    };

    #[derive(Default)]
    struct Barrier {
        armed: std::sync::atomic::AtomicBool,
        entered: Notify,
        release: Notify,
    }

    impl Barrier {
        fn arm(&self) {
            self.armed.store(true, Ordering::SeqCst);
        }

        async fn wait_and_pause(&self) {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
        }
    }

    #[derive(Clone, Default)]
    struct MockBarrierS3 {
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        head_barrier: Arc<Barrier>,
        get_barrier: Arc<Barrier>,
    }

    async fn handle_obj(
        State(mock): State<MockBarrierS3>,
        method: Method,
        headers: HeaderMap,
        axum::extract::Path(key): axum::extract::Path<String>,
        body: Bytes,
    ) -> Response {
        match method {
            Method::HEAD => {
                mock.head_barrier.wait_and_pause().await;
                match mock.objects.lock().unwrap().get(&key) {
                    Some(d) => Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, d.len().to_string())
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::empty())
                        .unwrap(),
                    None => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap(),
                }
            }
            Method::GET => {
                mock.get_barrier.wait_and_pause().await;
                let objs = mock.objects.lock().unwrap();
                let Some(d) = objs.get(&key) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                if let Some(spec) = headers
                    .get(header::RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("bytes="))
                {
                    let (a, b) = spec.split_once('-').unwrap();
                    let start: usize = a.parse().unwrap();
                    let end: usize = if b.is_empty() {
                        d.len() - 1
                    } else {
                        b.parse::<usize>().unwrap().min(d.len() - 1)
                    };
                    let slice = d[start..=end].to_vec();
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {start}-{end}/{}", d.len()),
                        )
                        .header(header::CONTENT_LENGTH, slice.len().to_string())
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(slice))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, d.len().to_string())
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(d.clone()))
                        .unwrap()
                }
            }
            Method::PUT => {
                mock.objects.lock().unwrap().insert(key, body.to_vec());
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, "\"mock-etag\"")
                    .body(Body::empty())
                    .unwrap()
            }
            Method::DELETE => {
                mock.objects.lock().unwrap().remove(&key);
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Body::empty())
                    .unwrap()
            }
            _ => Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Body::empty())
                .unwrap(),
        }
    }

    async fn handle_mp(
        State(mock): State<MockBarrierS3>,
        method: Method,
        axum::extract::Path(key): axum::extract::Path<String>,
        axum::extract::RawQuery(query): axum::extract::RawQuery,
        body: Bytes,
    ) -> Response {
        let q = query.unwrap_or_default();
        if method == Method::POST && q.contains("uploads") {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(format!(
                    "<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>{key}</Key><UploadId>u</UploadId></InitiateMultipartUploadResult>"
                )))
                .unwrap();
        }
        if method == Method::POST && q.contains("uploadId=") {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(format!(
                    "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>{key}</Key><ETag>\"mock-etag\"</ETag></CompleteMultipartUploadResult>"
                )))
                .unwrap();
        }
        if method == Method::PUT && q.contains("partNumber=") {
            mock.objects
                .lock()
                .unwrap()
                .entry(key)
                .or_default()
                .extend_from_slice(&body);
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, "\"mock-etag\"")
                .body(Body::empty())
                .unwrap();
        }
        handle_obj(
            State(mock),
            method,
            HeaderMap::new(),
            axum::extract::Path(key),
            body,
        )
        .await
    }

    fn build_store(endpoint: &str) -> Store {
        Store::s3(
            AmazonS3Builder::new()
                .with_endpoint(endpoint)
                .with_bucket_name("b")
                .with_disable_bulk_delete(true)
                .with_region("us-east-1")
                .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(5)))
                .with_allow_http(true)
                .with_skip_signature(true)
                .with_retry(RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                }),
        )
        .unwrap()
    }

    async fn publish_facts(
        catalog: &Catalog,
        bytes: Vec<u8>,
        filename: &str,
        ext: &str,
        facts: FileFacts,
    ) -> Link {
        let staged = catalog
            .stage(stream::iter([Ok(Bytes::from(bytes))]).boxed())
            .await
            .unwrap();
        catalog.save_staged_facts(&staged, &facts).await.unwrap();
        catalog
            .publish_inspected(
                staged,
                CanonicalName::new(filename, ext),
                facts,
                Retention::Fixed { days: 7 },
            )
            .await
            .unwrap()
    }

    async fn assert_451(
        resp: Response,
        is_head: bool,
        file_size: Option<usize>,
        markers: &[&str],
        label: &str,
    ) {
        assert_eq!(
            resp.status(),
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            "expected 451 for {label}, got {}",
            resp.status()
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store", "{label}");
        assert!(resp.headers().get(header::ETAG).is_none(), "{label}");
        assert!(
            resp.headers().get(header::CONTENT_RANGE).is_none(),
            "{label}"
        );
        assert!(
            resp.headers().get(header::CONTENT_DISPOSITION).is_none(),
            "{label}"
        );
        if let Some(sz) = file_size {
            assert_ne!(
                resp.headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok()),
                Some(sz.to_string().as_str()),
                "leaked file size in Content-Length for {label}"
            );
        }
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        if is_head {
            assert!(body.is_empty(), "HEAD 451 must have empty body for {label}");
        } else {
            let text = String::from_utf8_lossy(&body);
            for marker in markers {
                assert!(
                    !text.contains(marker),
                    "leaked marker {marker:?} in 451 body for {label}: {text}"
                );
            }
            if let Some(sz) = file_size {
                assert!(
                    !text.contains(&sz.to_string()),
                    "leaked file size {sz} in 451 body for {label}: {text}"
                );
            }
        }
    }

    async fn assert_404(resp: Response, is_head: bool, label: &str) {
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{label}");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store", "{label}");
        assert!(resp.headers().get(header::ETAG).is_none(), "{label}");
        assert!(
            resp.headers().get(header::CONTENT_RANGE).is_none(),
            "{label}"
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        if is_head {
            assert!(body.is_empty(), "{label}");
        }
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        extra_headers: &[(&str, &str)],
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        app.clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    let mock = MockBarrierS3::default();
    let s3_router = Router::new()
        .route(
            "/{*key}",
            get(handle_obj)
                .head(handle_obj)
                .delete(handle_obj)
                .put(handle_mp)
                .post(handle_mp),
        )
        .fallback(any(|| async { StatusCode::NOT_FOUND }))
        .with_state(mock.clone());
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
    let s3_task = tokio::spawn(async move { axum::serve(s3_listener, s3_router).await.unwrap() });

    let other_pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let replica_b_pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let scratch_a = dir_a.path().join("scratch");
    let scratch_b = dir_b.path().join("scratch");
    std::fs::create_dir_all(&scratch_a).unwrap();
    std::fs::create_dir_all(&scratch_b).unwrap();

    let catalog_a = Catalog::new(pool.clone(), build_store(&endpoint), Limits::default()).unwrap();
    let catalog_b = Catalog::new(
        replica_b_pool.clone(),
        build_store(&endpoint),
        Limits::default(),
    )
    .unwrap();
    let mod_catalog = Catalog::new(
        other_pool.clone(),
        build_store(&endpoint),
        Limits::default(),
    )
    .unwrap();

    let settings_a = Arc::new(PublicSettings {
        origin: "http://replica-a.test".into(),
        ui: true,
        max_bytes: 536_870_912,
        retention: Retention::default(),
        storage: StorageSettings::Local {
            root: dir_a.path().join("data"),
            scratch: scratch_a.clone(),
        },
    });
    let settings_b = Arc::new(PublicSettings {
        origin: "http://replica-b.test".into(),
        ui: true,
        max_bytes: 536_870_912,
        retention: Retention::default(),
        storage: StorageSettings::Local {
            root: dir_b.path().join("data"),
            scratch: scratch_b.clone(),
        },
    });
    std::fs::create_dir_all(dir_a.path().join("data")).unwrap();
    std::fs::create_dir_all(dir_b.path().join("data")).unwrap();

    let app_a = public_for_test(PublicState::for_test(catalog_a.clone(), settings_a));
    let app_b = public_for_test(PublicState::for_test(catalog_b.clone(), settings_b));

    // Bootstrap staff moderator on other_pool.
    let staff = Staff::new(other_pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let limiter = Limiter::new(other_pool.clone(), LimitConfig::default());
    let admin_login = staff
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "admin",
            Secret::new("admin-secret-123".into()),
        )
        .await
        .unwrap();
    staff
        .create_account(
            &admin_login.principal,
            "mod1",
            Role::Moderator,
            Secret::new("mod-secret-123".into()),
        )
        .await
        .unwrap();
    let mod_login = staff
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "mod1",
            Secret::new("mod-secret-123".into()),
        )
        .await
        .unwrap();
    let moderator = mod_login.principal;

    let text_facts = FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    };

    // Publish all representations (every payload >= 256 bytes so error lengths never collide).
    let txt_bytes = format!("SECRET_TXT_MARKER_{}\n", "x".repeat(260)).into_bytes();
    let txt_len = txt_bytes.len();
    let txt_link = publish_facts(
        &catalog_a,
        txt_bytes,
        "secret_note.txt",
        ".txt",
        text_facts.clone(),
    )
    .await;

    let md_bytes = format!("# SECRET_MD_MARKER\n\n{}\n", "m".repeat(260)).into_bytes();
    let md_len = md_bytes.len();
    let md_link = publish_facts(
        &catalog_a,
        md_bytes,
        "secret_doc.md",
        ".md",
        text_facts.clone(),
    )
    .await;

    let mmd_bytes = format!(
        "flowchart TD\nSECRET_MMD_NODE-->DONE\n%% {}\n",
        "d".repeat(260)
    )
    .into_bytes();
    let mmd_len = mmd_bytes.len();
    let mmd_link = publish_facts(
        &catalog_a,
        mmd_bytes,
        "secret_diag.mmd",
        ".mmd",
        text_facts.clone(),
    )
    .await;

    let bin_bytes = format!("SECRET_BIN_MARKER_{}", "b".repeat(280)).into_bytes();
    let bin_len = bin_bytes.len();
    let bin_link = publish_facts(
        &catalog_a,
        bin_bytes.clone(),
        "secret_archive.bin",
        ".bin",
        FileFacts {
            kind: ByteKind::Binary,
            class: ByteClass::Binary,
            revision: Some(1),
            media: None,
        },
    )
    .await;
    let bin_alias = publish_facts(
        &catalog_a,
        bin_bytes,
        "other_alias_name.bin",
        ".bin",
        FileFacts {
            kind: ByteKind::Binary,
            class: ByteClass::Binary,
            revision: Some(1),
            media: None,
        },
    )
    .await;

    let png_bytes = {
        let img = RgbaImage::from_fn(48, 48, |x, y| Rgba([x as u8, y as u8, 200, 255]));
        let mut cursor = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut cursor, ImageFormat::Png)
            .unwrap();
        cursor.into_inner()
    };
    let png_len = png_bytes.len();
    assert!(png_len > 256);
    let png_link = publish_facts(
        &catalog_a,
        png_bytes,
        "secret_pic.png",
        ".png",
        FileFacts {
            kind: ByteKind::Binary,
            class: ByteClass::Format("png".into()),
            revision: Some(1),
            media: Some(MediaFacts::Image {
                width: 48,
                height: 48,
            }),
        },
    )
    .await;

    let mp4_bytes = {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("sample.mp4");
        let status = Command::new("/usr/bin/ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc=duration=1:size=64x48:rate=10",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
            ])
            .arg(&out)
            .status()
            .expect("host ffmpeg required");
        assert!(status.success());
        std::fs::read(&out).unwrap()
    };
    let mp4_len = mp4_bytes.len();
    assert!(mp4_len > 256);
    let mp4_staged = catalog_a
        .stage(stream::iter([Ok(Bytes::from(mp4_bytes.clone()))]).boxed())
        .await
        .unwrap();
    let mut mp4_scratch = zero_host::storage::Scratch::materialize(
        &scratch_a,
        stream::iter([Ok(Bytes::from(mp4_bytes))]).boxed(),
        64 * 1024 * 1024,
    )
    .await
    .unwrap();
    let mp4_media = media::validate_with(
        &mut mp4_scratch,
        &FileFacts {
            kind: ByteKind::Binary,
            class: ByteClass::Format("mp4".into()),
            revision: Some(1),
            media: None,
        },
        &SandboxConfig::default(),
    )
    .await
    .unwrap();
    let mp4_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("mp4".into()),
        revision: Some(1),
        media: Some(mp4_media),
    };
    catalog_a
        .save_staged_facts(&mp4_staged, &mp4_facts)
        .await
        .unwrap();
    let mp4_link = catalog_a
        .publish_inspected(
            mp4_staged,
            CanonicalName::new("secret_clip.mp4", ".mp4"),
            mp4_facts,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap();

    let csv_bytes = format!("colA,colB\nSECRET_CSV_CELL,{}\n", "c".repeat(260)).into_bytes();
    let csv_len = csv_bytes.len();
    let csv_link =
        publish_facts(&catalog_a, csv_bytes, "secret_grid.csv", ".csv", text_facts).await;

    // Helper to prime both replicas and return captured ETags.
    struct Primed {
        bin_dl_etag: String,
        bin_canon_etag: String,
        raw_png_etag: String,
        raw_mp4_etag: String,
        poster_bare_etag: String,
        poster_jpg_etag: String,
        poster_len: usize,
        csv_tile_etag: String,
        csv_cell_etag: String,
    }

    struct TestLinks<'a> {
        txt: &'a Link,
        md: &'a Link,
        mmd: &'a Link,
        bin: &'a Link,
        png: &'a Link,
        mp4: &'a Link,
        csv: &'a Link,
    }

    async fn prime_all(app_a: &Router, app_b: &Router, links: &TestLinks<'_>) -> Primed {
        let mut etags = HashMap::new();
        let mut poster_len = 0;
        for (idx, app) in [app_a, app_b].iter().enumerate() {
            for path in [
                format!("/{}{}", links.txt.id, links.txt.extension),
                format!("/{}{}", links.md.id, links.md.extension),
                format!("/{}{}", links.mmd.id, links.mmd.extension),
                format!("/{}{}", links.png.id, links.png.extension),
                format!("/{}{}", links.mp4.id, links.mp4.extension),
                format!("/{}{}", links.csv.id, links.csv.extension),
            ] {
                let r = send(app, Method::GET, &path, &[("Accept", "text/html")]).await;
                assert_eq!(r.status(), StatusCode::OK, "replica {idx} prime {path}");
            }
            for (k, path) in [
                (
                    "bin_dl",
                    format!("/download/{}{}", links.bin.id, links.bin.extension),
                ),
                (
                    "bin_canon",
                    format!("/{}{}", links.bin.id, links.bin.extension),
                ),
                (
                    "raw_png",
                    format!("/raw/{}{}", links.png.id, links.png.extension),
                ),
                (
                    "raw_mp4",
                    format!("/raw/{}{}", links.mp4.id, links.mp4.extension),
                ),
                (
                    "poster_bare",
                    format!("/thumb/{}{}", links.mp4.id, links.mp4.extension),
                ),
                (
                    "poster_jpg",
                    format!("/thumb/{}{}/poster.jpg", links.mp4.id, links.mp4.extension),
                ),
                (
                    "csv_tile",
                    format!("/csv/{}{}?rb=0&cb=0", links.csv.id, links.csv.extension),
                ),
                (
                    "csv_cell",
                    format!("/csv/{}{}?r=0&c=0", links.csv.id, links.csv.extension),
                ),
            ] {
                let r = send(app, Method::GET, &path, &[]).await;
                assert_eq!(r.status(), StatusCode::OK, "replica {idx} prime {path}");
                let etag = r.headers()[header::ETAG].to_str().unwrap().to_owned();
                let body = to_bytes(r.into_body(), usize::MAX).await.unwrap();
                if k == "poster_jpg" {
                    poster_len = body.len();
                }
                etags.insert(k, etag);
            }
        }
        Primed {
            bin_dl_etag: etags["bin_dl"].clone(),
            bin_canon_etag: etags["bin_canon"].clone(),
            raw_png_etag: etags["raw_png"].clone(),
            raw_mp4_etag: etags["raw_mp4"].clone(),
            poster_bare_etag: etags["poster_bare"].clone(),
            poster_jpg_etag: etags["poster_jpg"].clone(),
            poster_len,
            csv_tile_etag: etags["csv_tile"].clone(),
            csv_cell_etag: etags["csv_cell"].clone(),
        }
    }

    let links = TestLinks {
        txt: &txt_link,
        md: &md_link,
        mmd: &mmd_link,
        bin: &bin_link,
        png: &png_link,
        mp4: &mp4_link,
        csv: &csv_link,
    };
    let primed = prime_all(&app_a, &app_b, &links).await;

    type BarrierCase<'a> = (
        &'a str,
        &'a Link,
        Method,
        String,
        Vec<(&'a str, &'a str)>,
        Option<usize>,
        &'a [&'a str],
    );

    async fn link_subject(pool: &PgPool, link: &Link) -> uuid::Uuid {
        sqlx::query_scalar("SELECT subject_id FROM fhost.links WHERE id = $1 AND extension = $2")
            .bind(&link.id)
            .bind(&link.extension)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    // Phase 2: Deterministic barriers between initial resolve and response via other_pool!
    Box::pin(async {
        // 2a) HEAD barrier inside verify_resolved across HEAD, 304, 416, media/csv shells, warm poster, warm CSV 304.
        let head_barrier_cases: Vec<BarrierCase<'_>> = vec![
            (
                "bin_head_barrier",
                &bin_link,
                Method::HEAD,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![],
                Some(bin_len),
                &["SECRET_BIN_MARKER", "secret_archive.bin"],
            ),
            (
                "bin_304_barrier",
                &bin_link,
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("If-None-Match", primed.bin_dl_etag.as_str())],
                Some(bin_len),
                &["SECRET_BIN_MARKER", "secret_archive.bin"],
            ),
            (
                "bin_416_barrier",
                &bin_link,
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("Range", "bytes=999999-")],
                Some(bin_len),
                &["SECRET_BIN_MARKER", "secret_archive.bin"],
            ),
            (
                "raw_head_barrier",
                &png_link,
                Method::HEAD,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "raw_304_barrier",
                &png_link,
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![("If-None-Match", primed.raw_png_etag.as_str())],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "raw_416_barrier",
                &png_link,
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![("Range", "bytes=999999-")],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "canon_png_shell_barrier",
                &png_link,
                Method::GET,
                format!("/{}{}", png_link.id, png_link.extension),
                vec![("Accept", "text/html")],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "canon_csv_shell_barrier",
                &csv_link,
                Method::GET,
                format!("/{}{}", csv_link.id, csv_link.extension),
                vec![("Accept", "text/html")],
                Some(csv_len),
                &["secret_grid.csv"],
            ),
            (
                "poster_bare_warm_get_barrier",
                &mp4_link,
                Method::GET,
                format!("/thumb/{}{}", mp4_link.id, mp4_link.extension),
                vec![],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "poster_jpg_warm_304_barrier",
                &mp4_link,
                Method::GET,
                format!("/thumb/{}{}/poster.jpg", mp4_link.id, mp4_link.extension),
                vec![("If-None-Match", primed.poster_jpg_etag.as_str())],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "csv_tile_warm_304_barrier",
                &csv_link,
                Method::GET,
                format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension),
                vec![("If-None-Match", primed.csv_tile_etag.as_str())],
                Some(csv_len),
                &["SECRET_CSV_CELL"],
            ),
            (
                "csv_cell_warm_304_barrier",
                &csv_link,
                Method::GET,
                format!("/csv/{}{}?r=0&c=0", csv_link.id, csv_link.extension),
                vec![("If-None-Match", primed.csv_cell_etag.as_str())],
                Some(csv_len),
                &["SECRET_CSV_CELL"],
            ),
        ];

        for (label, link, method, uri, hdrs, size, markers) in head_barrier_cases {
            let is_head = method == Method::HEAD;
            let sub = link_subject(&other_pool, link).await;
            mock.head_barrier.arm();
            let app_clone = app_a.clone();
            let uri_clone = uri.clone();
            let hdrs_owned: Vec<(String, String)> = hdrs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            let req_task = tokio::spawn(async move {
                let refs: Vec<(&str, &str)> = hdrs_owned
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                send(&app_clone, method, &uri_clone, &refs).await
            });

            tokio::time::timeout(Duration::from_secs(5), mock.head_barrier.entered.notified())
                .await
                .unwrap_or_else(|_| panic!("head_barrier never triggered for {label}"));

            let out = mod_catalog
                .apply_action(
                    &moderator,
                    Action::RemoveLink {
                        subject_id: sub,
                        reason: AuditReason::Abuse,
                    },
                )
                .await
                .unwrap();
            mock.head_barrier.release.notify_one();
            let resp = req_task.await.unwrap();
            assert_451(resp, is_head, size, markers, label).await;

            mod_catalog
                .apply_action(
                    &moderator,
                    Action::Restore {
                        restriction_id: out.restriction_id.unwrap(),
                        reason: AuditReason::FalsePositive,
                    },
                )
                .await
                .unwrap();
        }
    })
    .await;

    // Re-prime poster & csv caches after eviction from the barrier tests above.
    let _ = prime_all(&app_a, &app_b, &links).await;

    // 2b) GET barrier inside open_resolved for attachment, raw, and range requests.
    Box::pin(async {
        let get_barrier_cases: Vec<BarrierCase<'_>> = vec![
            (
                "bin_get_open_barrier",
                &bin_link,
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![],
                Some(bin_len),
                &["SECRET_BIN_MARKER"],
            ),
            (
                "bin_range_open_barrier",
                &bin_link,
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![
                    ("Range", "bytes=0-15"),
                    ("If-Range", primed.bin_dl_etag.as_str()),
                ],
                Some(bin_len),
                &["SECRET_BIN_MARKER"],
            ),
            (
                "raw_get_open_barrier",
                &png_link,
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![],
                Some(png_len),
                &["PNG", "IHDR"],
            ),
            (
                "raw_range_open_barrier",
                &png_link,
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![
                    ("Range", "bytes=0-7"),
                    ("If-Range", primed.raw_png_etag.as_str()),
                ],
                Some(png_len),
                &["PNG", "IHDR"],
            ),
        ];

        for (label, link, method, uri, hdrs, size, markers) in get_barrier_cases {
            let sub = link_subject(&other_pool, link).await;
            mock.get_barrier.arm();
            let app_clone = app_a.clone();
            let hdrs_owned: Vec<(String, String)> = hdrs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            let req_task = tokio::spawn(async move {
                let refs: Vec<(&str, &str)> = hdrs_owned
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                send(&app_clone, method, &uri, &refs).await
            });

            tokio::time::timeout(Duration::from_secs(5), mock.get_barrier.entered.notified())
                .await
                .unwrap_or_else(|_| panic!("get_barrier never triggered for {label}"));

            let out = mod_catalog
                .apply_action(
                    &moderator,
                    Action::RemoveLink {
                        subject_id: sub,
                        reason: AuditReason::Abuse,
                    },
                )
                .await
                .unwrap();
            mock.get_barrier.release.notify_one();
            let resp = req_task.await.unwrap();
            assert_451(resp, false, size, markers, label).await;

            mod_catalog
                .apply_action(
                    &moderator,
                    Action::Restore {
                        restriction_id: out.restriction_id.unwrap(),
                        reason: AuditReason::FalsePositive,
                    },
                )
                .await
                .unwrap();
        }
    })
    .await;

    // Phase 3: Warm two-replica denial matrix (link-removed + digest-banned + wrong suffix).
    let primed = prime_all(&app_a, &app_b, &links).await;

    let mut restrictions = Vec::new();
    for link in [
        &txt_link, &md_link, &mmd_link, &png_link, &mp4_link, &csv_link,
    ] {
        let sub = link_subject(&other_pool, link).await;
        let out = mod_catalog
            .apply_action(
                &moderator,
                Action::RemoveLink {
                    subject_id: sub,
                    reason: AuditReason::Abuse,
                },
            )
            .await
            .unwrap();
        restrictions.push(out.restriction_id.unwrap());
    }
    // Digest-ban bin_link so BOTH bin_link and bin_alias are blocked.
    let bin_sub = link_subject(&other_pool, &bin_link).await;
    let bin_ban = mod_catalog
        .apply_action(
            &moderator,
            Action::Ban {
                subject_id: bin_sub,
                reason: AuditReason::PolicyViolation,
            },
        )
        .await
        .unwrap();
    restrictions.push(bin_ban.restriction_id.unwrap());

    for (r_name, app) in [("replica_a", &app_a), ("replica_b", &app_b)] {
        for (label, method, uri, hdrs, size, markers) in [
            (
                "canon_txt_get",
                Method::GET,
                format!("/{}{}", txt_link.id, txt_link.extension),
                vec![("Accept", "text/html")],
                Some(txt_len),
                &["SECRET_TXT_MARKER", "secret_note.txt"][..],
            ),
            (
                "canon_txt_head",
                Method::HEAD,
                format!("/{}{}", txt_link.id, txt_link.extension),
                vec![("Accept", "text/html")],
                Some(txt_len),
                &["SECRET_TXT_MARKER"],
            ),
            (
                "canon_md_get",
                Method::GET,
                format!("/{}{}", md_link.id, md_link.extension),
                vec![("Accept", "text/html")],
                Some(md_len),
                &["SECRET_MD_MARKER"],
            ),
            (
                "canon_mmd_get",
                Method::GET,
                format!("/{}{}", mmd_link.id, mmd_link.extension),
                vec![("Accept", "text/html")],
                Some(mmd_len),
                &["SECRET_MMD_NODE"],
            ),
            (
                "canon_bin_get",
                Method::GET,
                format!("/{}{}", bin_link.id, bin_link.extension),
                vec![],
                Some(bin_len),
                &["SECRET_BIN_MARKER", &bin_alias.id],
            ),
            (
                "canon_bin_inm",
                Method::GET,
                format!("/{}{}", bin_link.id, bin_link.extension),
                vec![("If-None-Match", primed.bin_canon_etag.as_str())],
                Some(bin_len),
                &["SECRET_BIN_MARKER"],
            ),
            (
                "dl_bin_get",
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![],
                Some(bin_len),
                &["SECRET_BIN_MARKER", &bin_alias.id],
            ),
            (
                "dl_bin_head",
                Method::HEAD,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![],
                Some(bin_len),
                &["SECRET_BIN_MARKER"],
            ),
            (
                "dl_bin_range",
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![
                    ("Range", "bytes=0-3"),
                    ("If-Range", primed.bin_dl_etag.as_str()),
                ],
                Some(bin_len),
                &["SECRET_BIN_MARKER"],
            ),
            (
                "dl_bin_416",
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("Range", "bytes=999999-")],
                Some(bin_len),
                &["SECRET_BIN_MARKER"],
            ),
            (
                "dl_bin_inm",
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("If-None-Match", primed.bin_dl_etag.as_str())],
                Some(bin_len),
                &["SECRET_BIN_MARKER"],
            ),
            (
                "dl_alias_blocked",
                Method::GET,
                format!("/download/{}{}", bin_alias.id, bin_alias.extension),
                vec![],
                Some(bin_len),
                &["SECRET_BIN_MARKER", &bin_link.id],
            ),
            (
                "raw_png_get",
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "raw_png_head",
                Method::HEAD,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "raw_png_range",
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![
                    ("Range", "bytes=0-7"),
                    ("If-Range", primed.raw_png_etag.as_str()),
                ],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "raw_png_416",
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![("Range", "bytes=999999-")],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "raw_png_inm",
                Method::GET,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![("If-None-Match", primed.raw_png_etag.as_str())],
                Some(png_len),
                &["secret_pic.png"],
            ),
            (
                "raw_mp4_inm",
                Method::GET,
                format!("/raw/{}{}", mp4_link.id, mp4_link.extension),
                vec![("If-None-Match", primed.raw_mp4_etag.as_str())],
                Some(mp4_len),
                &["secret_clip.mp4"],
            ),
            (
                "poster_bare_get",
                Method::GET,
                format!("/thumb/{}{}", mp4_link.id, mp4_link.extension),
                vec![],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "poster_bare_head",
                Method::HEAD,
                format!("/thumb/{}{}", mp4_link.id, mp4_link.extension),
                vec![],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "poster_bare_inm",
                Method::GET,
                format!("/thumb/{}{}", mp4_link.id, mp4_link.extension),
                vec![("If-None-Match", primed.poster_bare_etag.as_str())],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "poster_jpg_get",
                Method::GET,
                format!("/thumb/{}{}/poster.jpg", mp4_link.id, mp4_link.extension),
                vec![],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "poster_jpg_head",
                Method::HEAD,
                format!("/thumb/{}{}/poster.jpg", mp4_link.id, mp4_link.extension),
                vec![],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "poster_jpg_inm",
                Method::GET,
                format!("/thumb/{}{}/poster.jpg", mp4_link.id, mp4_link.extension),
                vec![("If-None-Match", primed.poster_jpg_etag.as_str())],
                Some(primed.poster_len),
                &["secret_clip.mp4"],
            ),
            (
                "csv_shell_get",
                Method::GET,
                format!("/{}{}", csv_link.id, csv_link.extension),
                vec![("Accept", "text/html")],
                Some(csv_len),
                &["secret_grid.csv"],
            ),
            (
                "csv_tile_get",
                Method::GET,
                format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension),
                vec![],
                Some(csv_len),
                &["SECRET_CSV_CELL"],
            ),
            (
                "csv_tile_head",
                Method::HEAD,
                format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension),
                vec![],
                Some(csv_len),
                &["SECRET_CSV_CELL"],
            ),
            (
                "csv_tile_inm",
                Method::GET,
                format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension),
                vec![("If-None-Match", primed.csv_tile_etag.as_str())],
                Some(csv_len),
                &["SECRET_CSV_CELL"],
            ),
            (
                "csv_cell_get",
                Method::GET,
                format!("/csv/{}{}?r=0&c=0", csv_link.id, csv_link.extension),
                vec![],
                Some(csv_len),
                &["SECRET_CSV_CELL"],
            ),
            (
                "csv_cell_inm",
                Method::GET,
                format!("/csv/{}{}?r=0&c=0", csv_link.id, csv_link.extension),
                vec![("If-None-Match", primed.csv_cell_etag.as_str())],
                Some(csv_len),
                &["SECRET_CSV_CELL"],
            ),
        ] {
            let is_head = method == Method::HEAD;
            let resp = send(app, method, &uri, &hdrs).await;
            assert_451(resp, is_head, size, markers, &format!("{r_name}:{label}")).await;
        }

        // Wrong suffix remains 404 even when restricted.
        for wrong in [
            format!("/{}.TXT", txt_link.id),
            format!("/download/{}.BIN", bin_link.id),
            format!("/raw/{}.PNG", png_link.id),
            format!("/thumb/{}.MP4", mp4_link.id),
            format!("/thumb/{}.MP4/poster.jpg", mp4_link.id),
            format!("/csv/{}.CSV?rb=0&cb=0", csv_link.id),
        ] {
            let resp = send(app, Method::GET, &wrong, &[]).await;
            assert_404(resp, false, &format!("{r_name}:wrong:{wrong}")).await;
        }
    }

    // Phase 4: Restored case -> both replicas serve 200 / 304 again.
    for rid in restrictions {
        mod_catalog
            .apply_action(
                &moderator,
                Action::Restore {
                    restriction_id: rid,
                    reason: AuditReason::FalsePositive,
                },
            )
            .await
            .unwrap();
    }
    let primed = prime_all(&app_a, &app_b, &links).await;
    for (r_name, app) in [("replica_a", &app_a), ("replica_b", &app_b)] {
        let dl_304 = send(
            app,
            Method::GET,
            &format!("/download/{}{}", bin_link.id, bin_link.extension),
            &[("If-None-Match", &primed.bin_dl_etag)],
        )
        .await;
        assert_eq!(
            dl_304.status(),
            StatusCode::NOT_MODIFIED,
            "{r_name}:restore_304"
        );
        let csv_ok = send(
            app,
            Method::GET,
            &format!("/csv/{}{}?r=0&c=0", csv_link.id, csv_link.extension),
            &[],
        )
        .await;
        assert_eq!(csv_ok.status(), StatusCode::OK, "{r_name}:restore_csv");
    }

    // Phase 5: Expired case -> warm caches + matching validators return 404 (no-store) on both replicas.
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = ANY($1)",
    )
    .bind(&[
        txt_link.id.clone(),
        bin_link.id.clone(),
        png_link.id.clone(),
        mp4_link.id.clone(),
        csv_link.id.clone(),
    ])
    .execute(&other_pool)
    .await
    .unwrap();

    for (r_name, app) in [("replica_a", &app_a), ("replica_b", &app_b)] {
        for (method, uri, hdrs) in [
            (
                Method::GET,
                format!("/{}{}", txt_link.id, txt_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("If-None-Match", primed.bin_dl_etag.as_str())],
            ),
            (
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("Range", "bytes=999999-")],
            ),
            (
                Method::HEAD,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/thumb/{}{}", mp4_link.id, mp4_link.extension),
                vec![("If-None-Match", primed.poster_bare_etag.as_str())],
            ),
            (
                Method::GET,
                format!("/thumb/{}{}/poster.jpg", mp4_link.id, mp4_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension),
                vec![("If-None-Match", primed.csv_tile_etag.as_str())],
            ),
            (
                Method::GET,
                format!("/csv/{}{}?r=0&c=0", csv_link.id, csv_link.extension),
                vec![],
            ),
        ] {
            let is_head = method == Method::HEAD;
            let resp = send(app, method, &uri, &hdrs).await;
            assert_404(resp, is_head, &format!("{r_name}:expired:{uri}")).await;
        }
    }

    // Phase 6: Missing backing object case on active links -> warm caches + validators return 404 (no-store).
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 day' WHERE id = ANY($1)",
    )
    .bind(&[
        txt_link.id.clone(),
        bin_link.id.clone(),
        png_link.id.clone(),
        mp4_link.id.clone(),
        csv_link.id.clone(),
    ])
    .execute(&other_pool)
    .await
    .unwrap();
    let primed = prime_all(&app_a, &app_b, &links).await;

    mock.objects.lock().unwrap().clear();

    for (r_name, app) in [("replica_a", &app_a), ("replica_b", &app_b)] {
        for (method, uri, hdrs) in [
            (
                Method::GET,
                format!("/{}{}", txt_link.id, txt_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/{}{}", png_link.id, png_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/{}{}", csv_link.id, csv_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("If-None-Match", primed.bin_dl_etag.as_str())],
            ),
            (
                Method::GET,
                format!("/download/{}{}", bin_link.id, bin_link.extension),
                vec![("Range", "bytes=999999-")],
            ),
            (
                Method::HEAD,
                format!("/raw/{}{}", png_link.id, png_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/thumb/{}{}", mp4_link.id, mp4_link.extension),
                vec![("If-None-Match", primed.poster_bare_etag.as_str())],
            ),
            (
                Method::GET,
                format!("/thumb/{}{}/poster.jpg", mp4_link.id, mp4_link.extension),
                vec![],
            ),
            (
                Method::GET,
                format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension),
                vec![("If-None-Match", primed.csv_tile_etag.as_str())],
            ),
            (
                Method::GET,
                format!("/csv/{}{}?r=0&c=0", csv_link.id, csv_link.extension),
                vec![],
            ),
        ] {
            let is_head = method == Method::HEAD;
            let resp = send(app, method, &uri, &hdrs).await;
            assert_404(resp, is_head, &format!("{r_name}:missing:{uri}")).await;
        }
    }

    s3_task.abort();
}

#[sqlx::test]
async fn slow_poster_asks_to_retry(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"video"))]).boxed())
        .await
        .unwrap();
    let link = catalog
        .publish(
            staged,
            CanonicalName::new("clip.mp4", ".mp4"),
            ByteKind::Binary,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generation_facts
             (generation, revision, byte_kind, byte_class, media_kind, media_width, media_height,
              media_duration_ms)
         SELECT generation, 1, 'binary', 'mp4', 'video', 640, 360, 1000 FROM fhost.payloads",
    )
    .execute(&pool)
    .await
    .unwrap();
    let settings = PublicSettings {
        origin: "http://127.0.0.1:8080".into(),
        ui: true,
        max_bytes: 1024,
        retention: Retention::default(),
        storage: StorageSettings::Local {
            root,
            scratch: dir.path().to_path_buf(),
        },
    };
    // A sidecar that takes the job and never answers, so the job's time limit passes.
    let socket = dir.path().join("sidecar.sock");
    let _sidecar = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let mut state = PublicState::for_test(catalog, Arc::new(settings));
    let media = Arc::make_mut(&mut state.media_config);
    media.socket = Some(socket);
    media.timeout = std::time::Duration::from_millis(50);
    let app = public_for_test(state);

    for method in [Method::GET, Method::HEAD] {
        let request = Request::builder()
            .method(method.clone())
            .uri(format!("/thumb/{}.mp4/poster.jpg", link.id))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method}"
        );
        assert_eq!(response.headers()[header::RETRY_AFTER], "30", "{method}");
    }
}

/// Publishes `bytes` as `name` with facts of `class`, as an upload would.
async fn publish_class(catalog: &Catalog, bytes: &'static [u8], name: &str, class: &str) -> String {
    let facts = FileFacts {
        kind: ByteKind::Binary,
        class: match class {
            "binary" => ByteClass::Binary,
            token => ByteClass::Format(token.into()),
        },
        revision: Some(1),
        media: None,
    };
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
        .await
        .unwrap();
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    let extension = &name[name.find('.').unwrap()..];
    let link = catalog
        .publish_inspected(
            staged,
            CanonicalName::new(name, extension),
            facts,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    format!("{}{}", link.id, link.extension)
}

#[sqlx::test]
async fn reject_keeps_other_sites_from_embedding_what_needs_no_score(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    let other = publish_class(&catalog, b"\0other", "other.bin", "binary").await;
    let by_class = publish_class(&catalog, b"\0class", "class.bin", "ftyp").await;
    let by_name = publish_class(&catalog, b"\0name", "name.tar.JPG", "binary").await;
    let by_score = publish_class(&catalog, b"\0score", "score.bin", "binary").await;
    sqlx::query(
        "INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score,
             frames, flagged_ms, scored_at)
         VALUES ($1, repeat('a', 64), 5, 120, 0, 1, '{}', clock_timestamp())",
    )
    .bind(Sha256::digest(b"\0score").as_slice())
    .execute(&pool)
    .await
    .unwrap();
    // The stored copy says `binary`; only a later upload of the same bytes knows better.
    let by_copy = publish_class(&catalog, b"\0copy", "copy.bin", "binary").await;
    publish_class(&catalog, b"\0copy", "copy.dat", "bmp").await;

    let unchecked = publish_class(&catalog, b"\0unchecked", "clip.mkv", "ebml").await;
    sqlx::query("INSERT INTO fhost.media_scores (digest, failure) VALUES ($1, 'unsupported')")
        .bind(Sha256::digest(b"\0unchecked").as_slice())
        .execute(&pool)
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
    let app = public_for_test(PublicState::for_test(catalog, Arc::new(settings)));

    for mode in [None, Some("detect"), Some("reject"), Some("off")] {
        if let Some(mode) = mode {
            sqlx::query(
                "INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames,
                     max_bytes) VALUES ($1, 0.8, 5, 120, 1)",
            )
            .bind(mode)
            .execute(&pool)
            .await
            .unwrap();
        }
        for (file, isolated) in [
            (&other, mode == Some("reject")),
            (&unchecked, mode == Some("reject")),
            (&by_class, false),
            (&by_name, false),
            (&by_score, false),
            (&by_copy, false),
        ] {
            for uri in [format!("/{file}"), format!("/download/{file}")] {
                let download = uri.starts_with("/download/");
                let first = send(&app, Method::GET, &uri, &[]).await;
                let etag = first.headers()[header::ETAG].to_str().unwrap().to_owned();
                let mut answers = vec![
                    (first, StatusCode::OK),
                    (send(&app, Method::HEAD, &uri, &[]).await, StatusCode::OK),
                    (
                        send(&app, Method::GET, &uri, &[("if-none-match", &etag)]).await,
                        StatusCode::NOT_MODIFIED,
                    ),
                ];
                if download {
                    for (range, status) in [
                        ("bytes=1-2", StatusCode::PARTIAL_CONTENT),
                        ("bytes=99-", StatusCode::RANGE_NOT_SATISFIABLE),
                    ] {
                        let answer = send(&app, Method::GET, &uri, &[("range", range)]).await;
                        answers.push((answer, status));
                    }
                }
                for (answer, status) in answers {
                    assert_eq!(answer.status(), status, "{mode:?} {uri}");
                    assert_eq!(
                        answer
                            .headers()
                            .get("cross-origin-resource-policy")
                            .map(|value| value.to_str().unwrap()),
                        isolated.then_some("same-origin"),
                        "{mode:?} {status} {uri}"
                    );
                    assert!(!answer.headers().contains_key("access-control-allow-origin"));
                }
            }
        }
    }
}

async fn send(app: &Router, method: Method, uri: &str, headers: &[(&str, &str)]) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    for &(name, value) in headers {
        builder = builder.header(name, value);
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[sqlx::test]
async fn imported_addresses_redirect(pool: PgPool) {
    const ALIAS: &str = "AbC_-1234567";
    const PREFIXES: [(&str, &str); 6] = [
        ("/", ""),
        ("/raw/", ""),
        ("/download/", ""),
        ("/csv/", ""),
        ("/thumb/", ""),
        ("/thumb/", "/poster.jpg"),
    ];
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let settings = PublicSettings {
        origin: "http://127.0.0.1:8080".into(),
        ui: true,
        max_bytes: 1024,
        retention: Retention::default(),
        storage: StorageSettings::Local {
            root,
            scratch: dir.path().join("scratch"),
        },
    };
    let app = public_for_test(PublicState::for_test(catalog.clone(), Arc::new(settings)));
    let aliases = |names: &[&str]| {
        names
            .iter()
            .map(|&name| name.to_owned())
            .collect::<Vec<_>>()
    };
    let full_length = "c".repeat(64);

    let mut links = Vec::new();
    for (bytes, name, class) in [
        (&b"text"[..], "note.txt", "binary"),
        (b"\0video", "clip.mp4", "mp4"),
        (b"a,b\n1,2\n", "table.csv", "binary"),
    ] {
        let link = publish_class(&catalog, bytes, name, class).await;
        let (id, extension) = link.split_at(64);
        catalog
            .add_aliases(id, extension, &aliases(&[ALIAS, &full_length]))
            .await
            .unwrap();
        links.push((id.to_owned(), extension.to_owned()));
    }

    let redirected = async |method: Method, uri: String, location: String| {
        let response = send(&app, method, &uri, &[("host", "evil.example")]).await;
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY, "{uri}");
        let headers = response.headers();
        assert_eq!(headers[header::LOCATION], location.as_str(), "{uri}");
        assert!(location.starts_with('/') && !location.starts_with("//"));
        for (name, value) in [
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("x-robots-tag", "noindex"),
        ] {
            assert_eq!(headers[name], value, "{uri}");
        }
        assert!(
            to_bytes(response.into_body(), 1024)
                .await
                .unwrap()
                .is_empty()
        );
    };
    for (id, extension) in &links {
        for (prefix, rest) in PREFIXES {
            for method in [Method::GET, Method::HEAD] {
                redirected(
                    method,
                    format!("{prefix}{ALIAS}{extension}{rest}?row=0&x=//evil.example"),
                    format!("{prefix}{id}{extension}{rest}?row=0&x=//evil.example"),
                )
                .await;
            }
        }
        redirected(
            Method::GET,
            format!("/{full_length}{extension}"),
            format!("/{id}{extension}"),
        )
        .await;
    }

    let answer = async |method: Method, uri: &str| {
        let response = send(&app, method, uri, &[]).await;
        let status = response.status();
        let headers = format!("{:?}", response.headers());
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, headers, body)
    };
    for uri in [
        "/AbC_-1234568.txt",
        "/AbC_-1234567.mp3",
        "/abc_-1234567.txt",
        "/AbC%5F-1234567.txt",
        "/AbC_-1234567",
        "/AbC_-1234567.txt/poster.jpg",
        "//AbC_-1234567.txt",
        "/raw//AbC_-1234567.txt",
        "/thumb/AbC_-1234567.txt/poster.jpg/poster.jpg",
    ] {
        assert_eq!(
            answer(Method::GET, uri).await.0,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    assert_eq!(
        answer(Method::POST, "/AbC_-1234567.txt").await.0,
        StatusCode::METHOD_NOT_ALLOWED
    );

    // A query that no header can carry.
    assert_eq!(
        answer(Method::GET, "/AbC_-1234567.txt?x=é").await.0,
        StatusCode::NOT_FOUND
    );

    // A blocked link, an expired one, and an expired one whose own name is also an alias row.
    let blocked = "d".repeat(64);
    let imported = catalog
        .import_block(&BlockedLink {
            id: blocked.clone(),
            digest: Sha256::digest(b"blocked").into(),
            name: CanonicalName::new("blocked.txt", ".txt"),
            aliases: aliases(&["Blk"]),
        })
        .await
        .unwrap();
    assert!(imported);
    let gone = publish_class(&catalog, b"gone", "gone.txt", "binary").await;
    let (gone, _) = gone.split_at(64);
    catalog
        .add_aliases(gone, ".txt", &aliases(&["Old"]))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 day' WHERE id = $1",
    )
    .bind(gone)
    .execute(&pool)
    .await
    .unwrap();
    catalog
        .add_aliases(&links[0].0, ".txt", &aliases(&[gone]))
        .await
        .unwrap();
    for (prefix, rest) in PREFIXES {
        for (name, id, status) in [
            (
                "Blk",
                blocked.as_str(),
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            ),
            ("Old", gone, StatusCode::NOT_FOUND),
            (gone, links[0].0.as_str(), StatusCode::NOT_FOUND),
        ] {
            let uri = format!("{prefix}{name}.txt{rest}");
            let (got, headers, body) = answer(Method::GET, &uri).await;
            assert_eq!(got, status, "{uri}");
            assert!(
                !headers.contains(id) && !headers.contains("location"),
                "{uri}"
            );
            assert!(!String::from_utf8_lossy(&body).contains(id), "{uri}");
        }
    }

    pool.close().await;
    for (prefix, rest) in PREFIXES {
        let uri = format!("{prefix}{ALIAS}.txt{rest}");
        assert_eq!(
            answer(Method::GET, &uri).await.0,
            StatusCode::SERVICE_UNAVAILABLE,
            "{uri}"
        );
    }
}
