use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::Response,
    routing::{any, get},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use object_store::{ClientOptions, RetryConfig, aws::AmazonS3Builder};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use zero_host::{
    catalog::{ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, Limits, Link},
    csv::{CsvCache, MAX_CELL_BYTES},
    retention::Retention,
    storage::Store,
};

use crate::{
    config::{PublicSettings, StorageSettings},
    http::{PublicState, files::csv, public_for_test},
};

fn test_settings(root: std::path::PathBuf, scratch: std::path::PathBuf) -> Arc<PublicSettings> {
    Arc::new(PublicSettings {
        origin: "http://127.0.0.1:8080".into(),
        ui: true,
        max_bytes: 536_870_912,
        retention: Retention::default(),
        storage: StorageSettings::Local { root, scratch },
    })
}

async fn setup(pool: &PgPool) -> (tempfile::TempDir, Catalog, Arc<PublicSettings>) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&scratch).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let settings = test_settings(root, scratch);
    (dir, catalog, settings)
}

fn verified_text_facts() -> FileFacts {
    FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    }
}

async fn publish_with_facts(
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
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap()
}

fn extract_csp_nonce(csp: &str) -> String {
    let marker = "'nonce-";
    let start = csp
        .find(marker)
        .unwrap_or_else(|| panic!("missing nonce in CSP: {csp}"))
        + marker.len();
    let end = csp[start..]
        .find('\'')
        .unwrap_or_else(|| panic!("unterminated nonce in CSP: {csp}"));
    csp[start..start + end].to_owned()
}

#[sqlx::test]
async fn csv_http_grid_csp_and_isolation_from_text_markdown(pool: PgPool) {
    let (_dir, catalog, settings) = setup(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));

    let csv_link = publish_with_facts(
        &catalog,
        b"name,value\nalpha,1\n".to_vec(),
        "data.csv",
        ".csv",
        verified_text_facts(),
    )
    .await;
    let txt_link = publish_with_facts(
        &catalog,
        b"hello text\n".to_vec(),
        "note.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let md_link = publish_with_facts(
        &catalog,
        b"# hello\n".to_vec(),
        "readme.md",
        ".md",
        verified_text_facts(),
    )
    .await;

    // CSV canonical page emits nonce CSP with connect-src 'self' and NO ETag.
    let csv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", csv_link.id, csv_link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csv_resp.status(), StatusCode::OK);
    assert!(
        csv_resp.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(csv_resp.headers().get(header::ETAG).is_none());
    let csp = csv_resp.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    let nonce = extract_csp_nonce(&csp);
    assert!(csp.contains(&format!("script-src 'self' 'nonce-{nonce}'")));
    assert!(csp.contains(&format!("style-src 'self' 'nonce-{nonce}'")));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("img-src 'none'"));
    assert!(csp.contains("object-src 'none'"));
    assert!(csp.contains("base-uri 'none'"));
    assert!(csp.contains("form-action 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"));

    let body = String::from_utf8(
        to_bytes(csv_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("/assets/grid.js"));
    assert!(body.contains(&format!(
        "data-csv-url=\"/csv/{}{}\"",
        csv_link.id, csv_link.extension
    )));

    // Plain text and Markdown previews MUST keep connect-src 'none'.
    for link in [txt_link, md_link] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/{}{}", link.id, link.extension))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let other_csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(
            other_csp.contains("connect-src 'none'"),
            "non-CSV preview must keep connect-src 'none': {other_csp}"
        );
    }

    // /assets/grid.js is served with nosniff and JS content-type.
    let js_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/assets/grid.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert!(
        js_resp.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    assert_eq!(js_resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
}

#[sqlx::test]
async fn csv_http_errors_etag_head_and_auth_before_cache_or_semaphore(pool: PgPool) {
    let (_dir, catalog, settings) = setup(&pool).await;
    let state = PublicState::for_test(catalog.clone(), settings.clone());
    let app = public_for_test(state.clone());

    let csv_link = publish_with_facts(
        &catalog,
        b"h1,h2\nv1,v2\n".to_vec(),
        "ok.csv",
        ".csv",
        verified_text_facts(),
    )
    .await;
    let txt_link = publish_with_facts(
        &catalog,
        b"not csv\n".to_vec(),
        "note.txt",
        ".txt",
        verified_text_facts(),
    )
    .await;
    let disguised_link = publish_with_facts(
        &catalog,
        b"<?xml version='1.0'?><x/>".to_vec(),
        "fake.csv",
        ".csv",
        FileFacts {
            kind: ByteKind::Text,
            class: ByteClass::Format("xml".into()),
            revision: Some(1),
            media: None,
        },
    )
    .await;
    let legacy_staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"a,b\n1,2\n"))]).boxed())
        .await
        .unwrap();
    let legacy_link = catalog
        .publish(
            legacy_staged,
            CanonicalName::new("legacy.csv", ".csv"),
            ByteKind::Text,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    let unrenderable_link = publish_with_facts(
        &catalog,
        vec![b'a'; MAX_CELL_BYTES + 1],
        "hugecell.csv",
        ".csv",
        verified_text_facts(),
    )
    .await;

    // Non-CSV, disguised XML, and legacy .csv return 404 JSON.
    for link in [&txt_link, &disguised_link, &legacy_link] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/csv/{}{}?rb=0&cb=0", link.id, link.extension))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
    }

    // Bad queries return 400 JSON.
    for bad_q in [
        "",
        "?rb=0",
        "?rb=-1&cb=0",
        "?rb=0&cb=0&r=0",
        "?rb=0&rb=1&cb=0",
        "?rb=92233720368547759&cb=0",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/csv/{}{}{bad_q}", csv_link.id, csv_link.extension))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "query={bad_q}");
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
    }

    // Unrenderable CSV returns 422 JSON.
    let u_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/csv/{}{}?rb=0&cb=0",
                    unrenderable_link.id, unrenderable_link.extension
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(u_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(u_resp.headers()[header::CONTENT_TYPE], "application/json");

    // Valid tile returns 200 JSON + opaque ETag; HEAD matches Content-Length with empty body.
    let tile_uri = format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension);
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&tile_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert!(
        ok_resp.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(ok_resp.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(ok_resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(ok_resp.headers()["referrer-policy"], "no-referrer");
    assert_eq!(ok_resp.headers()["x-robots-tag"], "noindex");
    let etag = ok_resp.headers()[header::ETAG].clone();
    let ok_len = ok_resp.headers()[header::CONTENT_LENGTH].clone();
    let ok_body = to_bytes(ok_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(ok_body.len().to_string(), ok_len.to_str().unwrap());
    assert!(std::str::from_utf8(&ok_body).unwrap().contains("\"v1\""));

    let head_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(&tile_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(head_resp.headers()[header::CONTENT_LENGTH], ok_len);
    assert_eq!(head_resp.headers()[header::ETAG], etag);
    assert!(
        to_bytes(head_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .is_empty()
    );

    // If-None-Match returns 304 when authorized.
    let nm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&tile_uri)
                .header(header::IF_NONE_MATCH, etag.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nm_resp.status(), StatusCode::NOT_MODIFIED);

    // Revocation on warm cache MUST return 451 JSON even with matching If-None-Match!
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1 AND extension = $2")
        .bind(&csv_link.id)
        .bind(&csv_link.extension)
        .execute(&pool)
        .await
        .unwrap();
    let rev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&tile_uri)
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    assert_eq!(rev_resp.headers()[header::CONTENT_TYPE], "application/json");

    // Busy semaphore (both permits held): uncached eligible CSV gets 503 + Retry-After: 1,
    // while restricted link STILL gets 451 (auth runs BEFORE semaphore!).
    let busy_cache = CsvCache::new(settings.scratch_dir().to_path_buf());
    let _p1 = busy_cache.try_acquire_indexer().unwrap();
    let _p2 = busy_cache.try_acquire_indexer().unwrap();

    let fresh_csv = publish_with_facts(
        &catalog,
        b"x,y\n1,2\n".to_vec(),
        "busy.csv",
        ".csv",
        verified_text_facts(),
    )
    .await;
    let busy_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/csv/{}{}?rb=0&cb=0",
            fresh_csv.id, fresh_csv.extension
        ))
        .body(Body::empty())
        .unwrap();
    let (mut busy_parts, _) = busy_req.into_parts();
    busy_parts
        .extensions
        .insert(crate::http::client::ClientIp(crate::http::TEST_PEER.ip()));
    let busy_resp = csv::serve(
        &state,
        &busy_cache,
        &format!("{}{}", fresh_csv.id, fresh_csv.extension),
        busy_parts,
    )
    .await;
    assert_eq!(busy_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        busy_resp.headers()[header::CONTENT_TYPE],
        "application/json"
    );
    assert_eq!(busy_resp.headers()[header::RETRY_AFTER], "1");

    let rev_busy_req = Request::builder()
        .method(Method::GET)
        .uri(&tile_uri)
        .body(Body::empty())
        .unwrap();
    let (mut rev_busy_parts, _) = rev_busy_req.into_parts();
    rev_busy_parts
        .extensions
        .insert(crate::http::client::ClientIp(crate::http::TEST_PEER.ip()));
    let rev_busy_resp = csv::serve(
        &state,
        &busy_cache,
        &format!("{}{}", csv_link.id, csv_link.extension),
        rev_busy_parts,
    )
    .await;
    assert_eq!(
        rev_busy_resp.status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
}

#[sqlx::test]
async fn csv_http_cache_replacement_on_generation_change_and_mock_s3(pool: PgPool) {
    #[derive(Clone, Default)]
    struct MockS3 {
        objects: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
        ranges: Arc<Mutex<Vec<Option<String>>>>,
    }

    async fn handle_obj(
        State(mock): State<MockS3>,
        method: Method,
        headers: HeaderMap,
        axum::extract::Path(key): axum::extract::Path<String>,
        body: Bytes,
    ) -> Response {
        match method {
            Method::HEAD => match mock.objects.lock().unwrap().get(&key) {
                Some(d) => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, d.len().to_string())
                    .header(header::ETAG, "\"e\"")
                    .body(Body::empty())
                    .unwrap(),
                None => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::empty())
                    .unwrap(),
            },
            Method::GET => {
                let r = headers
                    .get(header::RANGE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                mock.ranges.lock().unwrap().push(r.clone());
                let objs = mock.objects.lock().unwrap();
                let Some(d) = objs.get(&key) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                if let Some(spec) = r.as_deref().and_then(|s| s.strip_prefix("bytes=")) {
                    let (a, b) = spec.split_once('-').unwrap();
                    let start: usize = a.parse().unwrap();
                    let end: usize = b.parse::<usize>().unwrap().min(d.len() - 1);
                    let slice = d[start..=end].to_vec();
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {start}-{end}/{}", d.len()),
                        )
                        .header(header::CONTENT_LENGTH, slice.len().to_string())
                        .header(header::ETAG, "\"e\"")
                        .body(Body::from(slice))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, d.len().to_string())
                        .header(header::ETAG, "\"e\"")
                        .body(Body::from(d.clone()))
                        .unwrap()
                }
            }
            Method::PUT => {
                mock.objects.lock().unwrap().insert(key, body.to_vec());
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, "\"e\"")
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
        State(mock): State<MockS3>,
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
                    "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>{key}</Key><ETag>\"e\"</ETag></CompleteMultipartUploadResult>"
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
                .header(header::ETAG, "\"e\"")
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

    let mock = MockS3::default();
    let router = Router::new()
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let _srv = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name("b")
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
    let dir = tempfile::tempdir().unwrap();
    let settings = test_settings(dir.path().join("data"), dir.path().join("scratch"));
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));

    // Publish initial generation and warm cache.
    let mut csv_v1 = Vec::new();
    for i in 0..210 {
        csv_v1.extend_from_slice(format!("gen1-r{i},val{i}\n").as_bytes());
    }
    let link = publish_with_facts(&catalog, csv_v1, "gen.csv", ".csv", verified_text_facts()).await;
    let uri = format!("/csv/{}{}?rb=1&cb=0", link.id, link.extension);

    let r1 = app
        .clone()
        .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let b1 =
        String::from_utf8(to_bytes(r1.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
    assert!(b1.contains("gen1-r200"));

    // Second hit uses cached index and MUST send a byte Range starting > 0.
    mock.ranges.lock().unwrap().clear();
    let r2 = app
        .clone()
        .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let ranges = mock.ranges.lock().unwrap().clone();
    assert_eq!(ranges.len(), 1);
    let range_str = ranges[0].as_deref().expect("expected Range header");
    let start: u64 = range_str
        .strip_prefix("bytes=")
        .unwrap()
        .split_once('-')
        .unwrap()
        .0
        .parse()
        .unwrap();
    assert!(start > 0, "expected seek past byte 0, got {range_str}");

    // Replace payload's generation via a second inspection revision (simulated by updating
    // revision in generation_facts so cache_version changes) and verify old cache entry is bypassed.
    sqlx::query("UPDATE fhost.generation_facts SET revision = 2 WHERE generation IN (SELECT generation FROM fhost.payloads)")
        .execute(&pool)
        .await
        .unwrap();
    mock.ranges.lock().unwrap().clear();
    let r3 = app
        .clone()
        .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    // Cache miss caused Store::range(0..size) to rebuild the index under the new key,
    // followed by a ranged seek to the target tile (bytes=<row200_offset>-<eof>).
    let r3_ranges = mock.ranges.lock().unwrap().clone();
    assert_eq!(
        r3_ranges.len(),
        2,
        "expected rebuild + seek, got {r3_ranges:?}"
    );
    assert!(
        r3_ranges[0]
            .as_deref()
            .is_some_and(|s| s.starts_with("bytes=0-")),
        "expected full rebuild range starting at 0, got {r3_ranges:?}"
    );
    assert_eq!(
        r3_ranges[1].as_deref(),
        Some(range_str),
        "expected seek to target tile after rebuild, got {r3_ranges:?}"
    );
}

#[sqlx::test]
async fn csv_html_shell_verifies_backing_object(pool: PgPool) {
    let (dir, catalog, settings) = setup(&pool).await;
    let app = public_for_test(PublicState::for_test(catalog.clone(), settings));

    let link = publish_with_facts(
        &catalog,
        b"a,b\n1,2\n".to_vec(),
        "shell.csv",
        ".csv",
        verified_text_facts(),
    )
    .await;
    let key: String =
        sqlx::query_scalar("SELECT storage_key FROM fhost.generations WHERE state = 'present'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let obj_path = dir.path().join("data").join(&key);

    // Healthy backing object returns 200 HTML shell.
    let ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link.id, link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(
        ok.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );

    // Size mismatch returns 500 Internal Server Error.
    std::fs::write(&obj_path, b"x").unwrap();
    let mismatch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link.id, link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Confirmed absent backing object returns 404 Not Found.
    std::fs::remove_file(&obj_path).unwrap();
    let absent = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{}{}", link.id, link.extension))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(absent.status(), StatusCode::NOT_FOUND);
    assert_eq!(absent.headers()[header::CACHE_CONTROL], "no-store");
}

#[sqlx::test]
async fn csv_read_rechecks_auth_and_generation_after_streaming(pool: PgPool) {
    use std::time::Duration;
    use tokio::sync::Notify;

    for (query, mutation, expected_status) in [
        (
            "rb=0&cb=0",
            "restrict",
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        ),
        ("rb=0&cb=0", "expire", StatusCode::NOT_FOUND),
        ("rb=0&cb=0", "replace", StatusCode::NOT_FOUND),
        (
            "r=0&c=0",
            "restrict",
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        ),
        ("r=0&c=0", "expire", StatusCode::NOT_FOUND),
        ("r=0&c=0", "replace", StatusCode::NOT_FOUND),
    ] {
        let payload = b"colA,colB\nsecretval,2\n";
        let mid_stream = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let pause_enabled = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let mid_srv = Arc::clone(&mid_stream);
        let res_srv = Arc::clone(&resume);
        let pause_srv = Arc::clone(&pause_enabled);

        let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
        let s3_server = tokio::spawn(async move {
            let app = Router::new().fallback(any(move |req: Request<Body>| {
                let mid = Arc::clone(&mid_srv);
                let res = Arc::clone(&res_srv);
                let pause = Arc::clone(&pause_srv);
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
                    let range_hdr = req
                        .headers()
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("bytes=0-");
                    let (start, end) = if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                        let (a, b) = spec.split_once('-').unwrap();
                        let s: usize = a.parse().unwrap();
                        let e: usize = if b.is_empty() {
                            payload.len() - 1
                        } else {
                            b.parse::<usize>().unwrap().min(payload.len() - 1)
                        };
                        (s, e)
                    } else {
                        (0, payload.len() - 1)
                    };
                    let slice = payload[start..=end].to_vec();
                    let content_range = format!("bytes {start}-{end}/{}", payload.len());
                    if !pause.load(std::sync::atomic::Ordering::SeqCst) {
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(header::CONTENT_LENGTH, slice.len().to_string())
                            .header(header::CONTENT_RANGE, content_range)
                            .header(header::ETAG, "\"mock-etag\"")
                            .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                            .body(Body::from(slice))
                            .unwrap();
                    }
                    let split = slice.len() / 2;
                    let first = Bytes::copy_from_slice(&slice[..split]);
                    let second = Bytes::copy_from_slice(&slice[split..]);
                    let body = stream::unfold(
                        (0u8, Some(first), Some(second)),
                        move |(step, mut f, mut s)| {
                            let mid = Arc::clone(&mid);
                            let res = Arc::clone(&res);
                            async move {
                                match step {
                                    0 => Some((
                                        Ok::<Bytes, std::io::Error>(f.take().unwrap()),
                                        (1, None, s),
                                    )),
                                    1 => {
                                        mid.notify_one();
                                        res.notified().await;
                                        Some((
                                            Ok::<Bytes, std::io::Error>(s.take().unwrap()),
                                            (2, None, None),
                                        ))
                                    }
                                    _ => None,
                                }
                            }
                        },
                    );
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_LENGTH, slice.len().to_string())
                        .header(header::CONTENT_RANGE, content_range)
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from_stream(body))
                        .unwrap()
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
                .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(5)))
                .with_allow_http(true)
                .with_skip_signature(true)
                .with_retry(RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                }),
        )
        .unwrap();
        let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        let settings = test_settings(dir.path().join("data"), dir.path().join("scratch"));
        let app = public_for_test(PublicState::for_test(catalog, settings));

        let generation = uuid::Uuid::new_v4();
        let mut id = uuid::Uuid::new_v4().simple().to_string();
        id.push_str(&uuid::Uuid::new_v4().simple().to_string());
        let mut digest32 = [0u8; 32];
        digest32[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        digest32[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        sqlx::query("INSERT INTO fhost.payloads (digest, size, kind) VALUES ($1, $2, 'text')")
            .bind(digest32.as_slice())
            .bind(payload.len() as i64)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
             VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
        )
        .bind(generation)
        .bind(digest32.as_slice())
        .bind(payload.len() as i64)
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
            .bind(generation)
            .bind(digest32.as_slice())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
             VALUES ($1, 1, 'text', 'text')",
        )
        .bind(generation)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO fhost.links (id, extension, digest, canonical_name, state)
             VALUES ($1, '.csv', $2, 'data.csv', 'active')",
        )
        .bind(&id)
        .bind(digest32.as_slice())
        .execute(&pool)
        .await
        .unwrap();

        let uri = format!("/csv/{id}.csv?{query}");
        // Warm cache first without pausing so the second request hits `read_tile`/`read_cell` directly.
        let warm = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(warm.status(), StatusCode::OK);

        // Now arm mid-stream pause during `read_tile` / `read_cell`.
        pause_enabled.store(true, std::sync::atomic::Ordering::SeqCst);
        let uri_req = uri.clone();
        let req_task = tokio::spawn(async move {
            app.oneshot(Request::builder().uri(uri_req).body(Body::empty()).unwrap())
                .await
                .unwrap()
        });

        tokio::time::timeout(Duration::from_secs(5), mid_stream.notified())
            .await
            .expect("csv stream never paused mid-body");

        match mutation {
            "restrict" => {
                sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
                    .bind(&id)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "expire" => {
                sqlx::query(
                    "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
                )
                .bind(&id)
                .execute(&pool)
                .await
                .unwrap();
            }
            "replace" => {
                let new_gen = uuid::Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
                     VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
                )
                .bind(new_gen)
                .bind(digest32.as_slice())
                .bind(payload.len() as i64)
                .bind(uuid::Uuid::new_v4())
                .execute(&pool)
                .await
                .unwrap();
                sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
                    .bind(new_gen)
                    .bind(digest32.as_slice())
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }

        resume.notify_one();
        let resp = req_task.await.unwrap();
        assert_eq!(
            resp.status(),
            expected_status,
            "query={query} mutation={mutation}"
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body_str = String::from_utf8_lossy(&body);
        assert!(
            !body_str.contains("secretval") && !body_str.contains("colA"),
            "leaked CSV data for query={query} mutation={mutation}: {body_str}"
        );
        s3_server.abort();
    }
}

#[sqlx::test]
async fn denial_matrix_csv_cache_reauth_and_304_eviction(pool: PgPool) {
    use sqlx::postgres::PgPoolOptions;
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };
    use tokio::sync::Notify;

    let payload = b"colA,colB\nsecret_csv_val,2\n";
    let mid_stream = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let pause_get = Arc::new(AtomicBool::new(false));
    let head_entered = Arc::new(Notify::new());
    let head_resume = Arc::new(Notify::new());
    let pause_head = Arc::new(AtomicBool::new(false));

    let mid_srv = Arc::clone(&mid_stream);
    let res_srv = Arc::clone(&resume);
    let pget_srv = Arc::clone(&pause_get);
    let hent_srv = Arc::clone(&head_entered);
    let hres_srv = Arc::clone(&head_resume);
    let phead_srv = Arc::clone(&pause_head);

    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
    let s3_server = tokio::spawn(async move {
        let app = Router::new().fallback(any(move |req: Request<Body>| {
            let mid = Arc::clone(&mid_srv);
            let res = Arc::clone(&res_srv);
            let pget = Arc::clone(&pget_srv);
            let hent = Arc::clone(&hent_srv);
            let hres = Arc::clone(&hres_srv);
            let phead = Arc::clone(&phead_srv);
            async move {
                if req.method() == Method::HEAD {
                    if phead.swap(false, Ordering::SeqCst) {
                        hent.notify_one();
                        hres.notified().await;
                    }
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, payload.len().to_string())
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::empty())
                        .unwrap();
                }
                let content_range = format!("bytes 0-{}/{}", payload.len() - 1, payload.len());
                if !pget.swap(false, Ordering::SeqCst) {
                    return Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_LENGTH, payload.len().to_string())
                        .header(header::CONTENT_RANGE, content_range)
                        .header(header::ETAG, "\"mock-etag\"")
                        .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(payload.to_vec()))
                        .unwrap();
                }
                let split = payload.len() / 2;
                let body = stream::unfold(0u8, move |step| {
                    let mid = Arc::clone(&mid);
                    let res = Arc::clone(&res);
                    async move {
                        match step {
                            0 => Some((
                                Ok::<Bytes, std::io::Error>(Bytes::from_static(&payload[..split])),
                                1,
                            )),
                            1 => {
                                mid.notify_one();
                                res.notified().await;
                                Some((
                                    Ok::<Bytes, std::io::Error>(Bytes::from_static(
                                        &payload[split..],
                                    )),
                                    2,
                                ))
                            }
                            _ => None,
                        }
                    }
                });
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_LENGTH, payload.len().to_string())
                    .header(header::CONTENT_RANGE, content_range)
                    .header(header::ETAG, "\"mock-etag\"")
                    .header(header::LAST_MODIFIED, "Wed, 21 Oct 2015 07:28:00 GMT")
                    .body(Body::from_stream(body))
                    .unwrap()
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
            .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(5)))
            .with_allow_http(true)
            .with_skip_signature(true)
            .with_retry(RetryConfig {
                max_retries: 0,
                ..RetryConfig::default()
            }),
    )
    .unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let settings = test_settings(dir.path().join("data"), dir.path().join("scratch"));
    let state = PublicState::for_test(catalog, settings.clone());
    let other_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();

    let generation = uuid::Uuid::new_v4();
    let mut id = uuid::Uuid::new_v4().simple().to_string();
    id.push_str(&uuid::Uuid::new_v4().simple().to_string());
    let mut digest32 = [0u8; 32];
    digest32[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    digest32[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    sqlx::query("INSERT INTO fhost.payloads (digest, size, kind) VALUES ($1, $2, 'text')")
        .bind(digest32.as_slice())
        .bind(payload.len() as i64)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $4, clock_timestamp() + interval '1 hour', $2, $3)",
    )
    .bind(generation)
    .bind(digest32.as_slice())
    .bind(payload.len() as i64)
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
        .bind(generation)
        .bind(digest32.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
         VALUES ($1, 1, 'text', 'text')",
    )
    .bind(generation)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.links (id, extension, digest, canonical_name, state)
         VALUES ($1, '.csv', $2, 'data.csv', 'active')",
    )
    .bind(&id)
    .bind(digest32.as_slice())
    .execute(&pool)
    .await
    .unwrap();

    let cache = CsvCache::new(settings.scratch_dir().to_path_buf());
    let path = format!("{id}.csv");

    // 1. Cold cache miss restricted mid-build must return 451 AND NOT insert into CsvCache!
    pause_get.store(true, Ordering::SeqCst);
    let state_clone = state.clone();
    let cache_ref = Arc::new(cache);
    let cache_task = Arc::clone(&cache_ref);
    let path_task = path.clone();
    let miss_task = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/csv/{path_task}?rb=0&cb=0"))
            .body(Body::empty())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        parts
            .extensions
            .insert(crate::http::client::ClientIp(crate::http::TEST_PEER.ip()));
        csv::serve(&state_clone, &cache_task, &path_task, parts).await
    });

    tokio::time::timeout(Duration::from_secs(5), mid_stream.notified())
        .await
        .expect("csv build stream never paused");
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&id)
        .execute(&other_pool)
        .await
        .unwrap();
    resume.notify_one();

    let miss_resp = miss_task.await.unwrap();
    assert_eq!(
        miss_resp.status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    assert_eq!(
        cache_ref.entry_count(),
        0,
        "restricted link must NOT be inserted into CsvCache"
    );

    // Restore link and warm cache, capturing ETag.
    sqlx::query("UPDATE fhost.links SET restricted = false WHERE id = $1")
        .bind(&id)
        .execute(&other_pool)
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/csv/{path}?rb=0&cb=0"))
        .body(Body::empty())
        .unwrap();
    let (mut parts, _) = req.into_parts();
    parts
        .extensions
        .insert(crate::http::client::ClientIp(crate::http::TEST_PEER.ip()));
    let warm_resp = csv::serve(&state, &cache_ref, &path, parts).await;
    assert_eq!(warm_resp.status(), StatusCode::OK);
    assert_eq!(cache_ref.entry_count(), 1);
    let etag = warm_resp.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();

    // 2. Warm cache hit with If-None-Match restricted during HEAD verify_resolved
    // MUST return 451 AND evict the cached CsvIndex!
    pause_head.store(true, Ordering::SeqCst);
    let state_clone2 = state.clone();
    let cache_task2 = Arc::clone(&cache_ref);
    let path_task2 = path.clone();
    let etag_task = etag.clone();
    let inm_task = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/csv/{path_task2}?rb=0&cb=0"))
            .header(header::IF_NONE_MATCH, etag_task)
            .body(Body::empty())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        parts
            .extensions
            .insert(crate::http::client::ClientIp(crate::http::TEST_PEER.ip()));
        csv::serve(&state_clone2, &cache_task2, &path_task2, parts).await
    });

    tokio::time::timeout(Duration::from_secs(5), head_entered.notified())
        .await
        .expect("csv 304 HEAD never paused");
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&id)
        .execute(&other_pool)
        .await
        .unwrap();
    head_resume.notify_one();

    let inm_resp = inm_task.await.unwrap();
    assert_eq!(inm_resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    assert!(inm_resp.headers().get(header::ETAG).is_none());
    assert_eq!(
        cache_ref.entry_count(),
        0,
        "stale CsvIndex must be evicted when verification fails on 304"
    );

    s3_server.abort();
}
