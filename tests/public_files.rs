use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use axum::{Router, http::StatusCode, routing::any};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::sleep,
};
use uuid::Uuid;
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Limits, Link},
    retention::Retention,
    storage::Store,
};

struct RawResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn assert_no_cors(&self) {
        for name in self.headers.keys() {
            assert!(
                !name.starts_with("access-control-"),
                "unexpected CORS header: {name}"
            );
        }
    }
}

struct ServerGuard {
    child: Child,
    addr: SocketAddr,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

fn db_url_for_pool(base_url: &str, db_name: &str) -> String {
    let (prefix, query) = match base_url.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base_url, None),
    };
    let (authority, _) = prefix
        .rsplit_once('/')
        .expect("DATABASE_URL must contain database path");
    match query {
        Some(q) => format!("{authority}/{db_name}?{q}"),
        None => format!("{authority}/{db_name}"),
    }
}

async fn spawn_server(
    pool: &PgPool,
    extra_args: &[(&str, &str)],
    extra_env: &[(&str, &str)],
) -> ServerGuard {
    let public_addr = free_addr().await;
    let admin_addr = free_addr().await;
    let db_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    let base_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let db_url = db_url_for_pool(&base_url, &db_name);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_0x0"));
    cmd.arg("serve")
        .arg("--public-bind")
        .arg(public_addr.to_string())
        .arg("--admin-bind")
        .arg(admin_addr.to_string())
        .arg("--public-origin")
        .arg(format!("http://{public_addr}"))
        .env_clear()
        .env("DATABASE_URL", db_url)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in extra_args {
        cmd.arg(k).arg(v);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn 0x0 serve");

    for _ in 0..100 {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("0x0 serve exited early with status {status}");
        }
        if TcpStream::connect(public_addr).await.is_ok() {
            return ServerGuard {
                child,
                addr: public_addr,
            };
        }
        sleep(Duration::from_millis(25)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("timed out waiting for 0x0 serve to bind");
}

async fn spawn_local_server(pool: &PgPool, root: &Path, scratch: &Path) -> ServerGuard {
    fs::create_dir_all(root).unwrap();
    fs::create_dir_all(scratch).unwrap();
    spawn_server(
        pool,
        &[
            ("--storage-backend", "local"),
            ("--storage-root", root.to_str().unwrap()),
            ("--storage-scratch", scratch.to_str().unwrap()),
        ],
        &[],
    )
    .await
}

async fn raw_request(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();

    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = std::str::from_utf8(&buf[..split]).expect("HTTP headers must be UTF-8");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("missing status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("missing status code")
        .parse()
        .expect("invalid status code");
    let mut map = BTreeMap::new();
    for line in lines {
        let (k, v) = line.split_once(':').expect("invalid header line");
        map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }
    let body = buf[split + 4..].to_vec();
    RawResponse {
        status,
        headers: map,
        body,
    }
}

async fn publish_file(
    catalog: &Catalog,
    data: &'static [u8],
    name: &str,
    ext: &str,
) -> (Link, [u8; 32]) {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(data))]).boxed())
        .await
        .unwrap();
    let digest = staged.digest();
    let link = catalog
        .publish(
            staged,
            CanonicalName::new(name, ext),
            ByteKind::Binary,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    (link, digest)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn assert_no_sensitive_disclosure(resp: &RawResponse, digest_hex: &str, generation: Uuid) {
    let gen_str = generation.to_string();
    let gen_simple = generation.simple().to_string();
    let body = String::from_utf8_lossy(&resp.body);
    assert!(!body.contains(digest_hex), "digest leaked in body");
    assert!(!body.contains(&gen_str), "generation leaked in body");
    assert!(!body.contains(&gen_simple), "generation leaked in body");
    for (k, v) in &resp.headers {
        let lower = v.to_ascii_lowercase();
        assert!(!lower.contains(digest_hex), "digest leaked in header {k}");
        assert!(!lower.contains(&gen_str), "generation leaked in header {k}");
        assert!(
            !lower.contains(&gen_simple),
            "generation leaked in header {k}"
        );
    }
}

fn assert_error_headers(resp: &RawResponse) {
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    assert_eq!(resp.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(resp.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(resp.header("x-robots-tag"), Some("noindex"));
    resp.assert_no_cors();
}

#[sqlx::test]
async fn exact_path_first(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    // Active file served as attachment on canonical and /download/, 404 on reserved surfaces.
    let (active, active_digest) =
        publish_file(&catalog, b"hello attachment", "report.Tar.GZ", ".Tar.GZ").await;
    let active_gen: Uuid =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE digest = $1")
            .bind(active_digest.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    let server = spawn_local_server(&pool, &root, &scratch).await;

    for target in [
        format!("/{}{}", active.id, active.extension),
        format!("/download/{}{}", active.id, active.extension),
    ] {
        let resp = raw_request(server.addr, "GET", &target, &[]).await;
        assert_eq!(resp.status, 200, "{target}");
        assert_eq!(resp.body, b"hello attachment");
        assert_eq!(
            resp.header("content-type"),
            Some("application/octet-stream")
        );
        assert!(
            resp.header("content-disposition")
                .is_some_and(|v| v.starts_with("attachment;")),
            "expected attachment disposition on {target}"
        );
        resp.assert_no_cors();
        assert_no_sensitive_disclosure(&resp, &hex(&active_digest), active_gen);
    }

    // Reserved surfaces return 404 in Task 5 (JSON on /csv/).
    for target in [
        format!("/raw/{}{}", active.id, active.extension),
        format!("/thumb/{}{}", active.id, active.extension),
    ] {
        let resp = raw_request(server.addr, "GET", &target, &[]).await;
        assert_eq!(resp.status, 404, "{target}");
        assert_error_headers(&resp);
    }
    let csv_resp = raw_request(
        server.addr,
        "GET",
        &format!("/csv/{}{}", active.id, active.extension),
        &[],
    )
    .await;
    assert_eq!(csv_resp.status, 404);
    assert_eq!(csv_resp.header("content-type"), Some("application/json"));
    assert_error_headers(&csv_resp);

    // Public health/admin paths remain 404.
    for path in ["/healthz", "/readyz", "/metrics", "/admin"] {
        let resp = raw_request(server.addr, "GET", path, &[]).await;
        assert_eq!(resp.status, 404, "{path}");
        assert_error_headers(&resp);
    }
    // Root serves negotiated plain-text instructions by default.
    let root_get = raw_request(server.addr, "GET", "/", &[]).await;
    assert_eq!(root_get.status, 200);
    assert_eq!(
        root_get.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(root_get.header("vary"), Some("Accept"));

    // Restricted expired tombstone: wrong spellings MUST return 404 before 451!
    let (tomb, _) = publish_file(&catalog, b"secret-blocked", "doc.Tar.GZ", ".Tar.GZ").await;
    let id = "a".repeat(64);
    sqlx::query(
        "UPDATE fhost.links
         SET id = $2, restricted = true, state = 'expired',
             expires_at = clock_timestamp() - interval '1 day'
         WHERE id = $1",
    )
    .bind(&tomb.id)
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();

    let exact = format!("{id}.Tar.GZ");
    for wrong in [
        format!("/{id}.tar.gz"),
        format!("/{id}.Tar"),
        format!("/{id}.GZ"),
        format!("/{id}"),
        format!("/{}.Tar.GZ", id.to_uppercase()),
        format!("/{id}%2F.Tar.GZ"),
        format!("/{id}%2f.Tar.GZ"),
        format!("/%61{}.Tar.GZ", "a".repeat(63)),
        format!("/{id}.%54ar.GZ"),
        format!("/{exact}/extra"),
        format!("//{exact}"),
        format!("/download/{exact}/extra"),
        format!("/download/%61{}.Tar.GZ", "a".repeat(63)),
        format!("/download/{id}.tar.gz"),
        "/short.txt".to_string(),
        format!("/{}", "b".repeat(64)),
    ] {
        let resp = raw_request(server.addr, "GET", &wrong, &[]).await;
        assert_eq!(resp.status, 404, "expected 404 for {wrong}");
        assert_error_headers(&resp);
    }

    // Exact restricted expired tombstone returns 451 across all file surfaces.
    for target in [
        format!("/{exact}"),
        format!("/download/{exact}"),
        format!("/raw/{exact}"),
        format!("/thumb/{exact}"),
        format!("/csv/{exact}"),
    ] {
        let resp = raw_request(server.addr, "GET", &target, &[]).await;
        assert_eq!(resp.status, 451, "expected 451 for {target}");
        assert_error_headers(&resp);
        assert!(!String::from_utf8_lossy(&resp.body).contains("secret-blocked"));
    }

    // Non-restricted expired file returns 404.
    let (exp, _) = publish_file(&catalog, b"expired-bytes", "old.txt", ".txt").await;
    sqlx::query(
        "UPDATE fhost.links
         SET state = 'expired', expires_at = clock_timestamp() - interval '1 day'
         WHERE id = $1",
    )
    .bind(&exp.id)
    .execute(&pool)
    .await
    .unwrap();
    let resp = raw_request(
        server.addr,
        "GET",
        &format!("/{}{}", exp.id, exp.extension),
        &[],
    )
    .await;
    assert_eq!(resp.status, 404);

    // OPTIONS and 405 include accurate Allow and no CORS headers.
    let dl_path = format!("/download/{}{}", active.id, active.extension);
    let opts = raw_request(server.addr, "OPTIONS", &dl_path, &[]).await;
    assert!(
        matches!(opts.status, 200 | 204),
        "OPTIONS status {}",
        opts.status
    );
    assert_eq!(opts.header("allow"), Some("GET, HEAD, OPTIONS"));
    opts.assert_no_cors();

    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let resp = raw_request(server.addr, method, &dl_path, &[]).await;
        assert_eq!(resp.status, 405, "{method}");
        assert_eq!(resp.header("allow"), Some("GET, HEAD, OPTIONS"));
        assert_error_headers(&resp);
    }

    // URI length limit: 4096 allowed (404), 4097 rejected (414).
    let path_4096 = format!("/{}", "x".repeat(4095));
    assert_eq!(path_4096.len(), 4096);
    assert_eq!(
        raw_request(server.addr, "GET", &path_4096, &[])
            .await
            .status,
        404
    );

    let path_4097 = format!("/{}", "x".repeat(4096));
    assert_eq!(path_4097.len(), 4097);
    let r414 = raw_request(server.addr, "GET", &path_4097, &[]).await;
    assert_eq!(r414.status, 414);
    assert_error_headers(&r414);

    let pq_4096 = format!("/{}?{}", "x".repeat(4090), "q".repeat(4));
    assert_eq!(pq_4096.len(), 4096);
    assert_eq!(
        raw_request(server.addr, "GET", &pq_4096, &[]).await.status,
        404
    );

    let pq_4097 = format!("/{}?{}", "x".repeat(4090), "q".repeat(5));
    assert_eq!(pq_4097.len(), 4097);
    assert_eq!(
        raw_request(server.addr, "GET", &pq_4097, &[]).await.status,
        414
    );

    drop(server);

    // Denied backend (S3 returning 403) MUST return 503 with Retry-After, NOT 404!
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    let s3_task = tokio::spawn(async move {
        let app = Router::new().fallback(any(|| async { StatusCode::FORBIDDEN }));
        axum::serve(s3_listener, app).await.unwrap();
    });
    let s3_endpoint = format!("http://{s3_addr}");
    let denied_server = spawn_server(
        &pool,
        &[
            ("--storage-backend", "s3"),
            ("--storage-bucket", "test-bucket"),
            ("--storage-endpoint", &s3_endpoint),
            ("--storage-region", "us-east-1"),
            ("--storage-scratch", scratch.to_str().unwrap()),
        ],
        &[
            ("STORAGE_ACCESS_KEY", "test-access"),
            ("STORAGE_SECRET_KEY", "test-secret"),
        ],
    )
    .await;
    let resp = raw_request(
        denied_server.addr,
        "GET",
        &format!("/download/{}{}", active.id, active.extension),
        &[],
    )
    .await;
    assert_eq!(resp.status, 503);
    assert!(resp.header("retry-after").is_some());
    assert_error_headers(&resp);
    drop(denied_server);
    s3_task.abort();
}

#[sqlx::test]
async fn conditional_ranges(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    let (link, digest) = publish_file(&catalog, b"0123456789", "digits.txt", ".txt").await;
    let dl = format!("/download/{}{}", link.id, link.extension);
    let server = spawn_local_server(&pool, &root, &scratch).await;

    let full = raw_request(server.addr, "GET", &dl, &[]).await;
    assert_eq!(full.status, 200);
    assert_eq!(full.body, b"0123456789");
    assert_eq!(full.header("accept-ranges"), Some("bytes"));
    assert_eq!(full.header("content-length"), Some("10"));
    let etag = full.header("etag").expect("ETag required").to_owned();
    assert!(etag.starts_with('"') && etag.ends_with('"'));

    // Single closed, suffix, open, and clamped ranges.
    for (range, expected_cr, expected_body) in [
        ("bytes=2-5", "bytes 2-5/10", b"2345".as_slice()),
        ("bytes=7-", "bytes 7-9/10", b"789".as_slice()),
        ("bytes=-3", "bytes 7-9/10", b"789".as_slice()),
        ("bytes=-50", "bytes 0-9/10", b"0123456789".as_slice()),
        ("bytes=8-999", "bytes 8-9/10", b"89".as_slice()),
    ] {
        let resp = raw_request(server.addr, "GET", &dl, &[("Range", range)]).await;
        assert_eq!(resp.status, 206, "{range}");
        assert_eq!(resp.header("content-range"), Some(expected_cr), "{range}");
        assert_eq!(
            resp.header("content-length"),
            Some(expected_body.len().to_string().as_str()),
            "{range}"
        );
        assert_eq!(resp.body, expected_body, "{range}");
    }

    // Unsatisfiable and overflow ranges -> 416 with Content-Range: bytes */10.
    for bad in [
        "bytes=10-12",
        "bytes=10-",
        "bytes=5-3",
        "bytes=-0",
        "bytes=999999999999999999999999999999999-",
        "bytes=0-999999999999999999999999999999999",
        "bytes=-999999999999999999999999999999999",
    ] {
        let resp = raw_request(server.addr, "GET", &dl, &[("Range", bad)]).await;
        assert_eq!(resp.status, 416, "{bad}");
        assert_eq!(resp.header("content-range"), Some("bytes */10"), "{bad}");
        assert_error_headers(&resp);
    }

    // Multiple ranges -> complete 200 response.
    let multi = raw_request(server.addr, "GET", &dl, &[("Range", "bytes=0-1, 4-5")]).await;
    assert_eq!(multi.status, 200);
    assert_eq!(multi.body, b"0123456789");

    // HEAD mirrors GET status and headers with empty body.
    let head_ok = raw_request(server.addr, "HEAD", &dl, &[]).await;
    assert_eq!(head_ok.status, 200);
    assert_eq!(head_ok.header("content-length"), Some("10"));
    assert_eq!(head_ok.header("etag"), Some(etag.as_str()));
    assert!(head_ok.body.is_empty());

    let head_range = raw_request(server.addr, "HEAD", &dl, &[("Range", "bytes=2-5")]).await;
    assert_eq!(head_range.status, 206);
    assert_eq!(head_range.header("content-range"), Some("bytes 2-5/10"));
    assert_eq!(head_range.header("content-length"), Some("4"));
    assert!(head_range.body.is_empty());

    // If-None-Match -> 304 (strong, weak, list, wildcard); mismatch -> 200.
    let weak_etag = format!("W/{etag}");
    for inm in [
        etag.as_str(),
        weak_etag.as_str(),
        "*",
        "\"nope\", W/\"other\"",
    ] {
        let resp = raw_request(server.addr, "GET", &dl, &[("If-None-Match", inm)]).await;
        if inm.contains("nope") {
            assert_eq!(resp.status, 200);
        } else {
            assert_eq!(resp.status, 304, "{inm}");
            assert_eq!(resp.header("etag"), Some(etag.as_str()));
            assert!(resp.body.is_empty());
        }
    }

    // If-Range: exact strong ETag -> 206; weak / mismatch / date -> 200 full.
    let ir_ok = raw_request(
        server.addr,
        "GET",
        &dl,
        &[("Range", "bytes=0-2"), ("If-Range", &etag)],
    )
    .await;
    assert_eq!(ir_ok.status, 206);
    assert_eq!(ir_ok.body, b"012");

    for ir_bad in [
        weak_etag.as_str(),
        "\"stale\"",
        "Wed, 21 Oct 2015 07:28:00 GMT",
    ] {
        let resp = raw_request(
            server.addr,
            "GET",
            &dl,
            &[("Range", "bytes=0-2"), ("If-Range", ir_bad)],
        )
        .await;
        assert_eq!(resp.status, 200, "{ir_bad}");
        assert_eq!(resp.body, b"0123456789");
    }

    // Changed generation -> old ETag must NOT produce 304 or 206.
    let old_gen: Uuid =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE digest = $1")
            .bind(digest.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    let new_gen = Uuid::new_v4();
    fs::copy(
        root.join(format!("private/{old_gen}")),
        root.join(format!("private/{new_gen}")),
    )
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $3, clock_timestamp() + interval '1 hour', $2, 10)",
    )
    .bind(new_gen)
    .bind(digest.as_slice())
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET generation = $1 WHERE digest = $2")
        .bind(new_gen)
        .bind(digest.as_slice())
        .execute(&pool)
        .await
        .unwrap();

    let after_gen_inm = raw_request(server.addr, "GET", &dl, &[("If-None-Match", &etag)]).await;
    assert_eq!(after_gen_inm.status, 200);
    let new_etag = after_gen_inm.header("etag").unwrap().to_owned();
    assert_ne!(new_etag, etag);

    let after_gen_ir = raw_request(
        server.addr,
        "GET",
        &dl,
        &[("Range", "bytes=0-2"), ("If-Range", &etag)],
    )
    .await;
    assert_eq!(after_gen_ir.status, 200);
    assert_eq!(after_gen_ir.body, b"0123456789");

    // Missing object before 304 / HEAD MUST return 404 (never 304 or HEAD 200!).
    fs::remove_file(root.join(format!("private/{new_gen}"))).unwrap();
    let missing_inm = raw_request(server.addr, "GET", &dl, &[("If-None-Match", &new_etag)]).await;
    assert_eq!(missing_inm.status, 404);
    assert_error_headers(&missing_inm);

    let missing_head = raw_request(server.addr, "HEAD", &dl, &[]).await;
    assert_eq!(missing_head.status, 404);
    assert_error_headers(&missing_head);

    // Denial after cached success -> 451 even with matching If-None-Match!
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();
    let revoked_inm = raw_request(server.addr, "GET", &dl, &[("If-None-Match", &new_etag)]).await;
    assert_eq!(revoked_inm.status, 451);
    assert_error_headers(&revoked_inm);

    let revoked_range = raw_request(server.addr, "GET", &dl, &[("Range", "bytes=0-2")]).await;
    assert_eq!(revoked_range.status, 451);
    assert_error_headers(&revoked_range);
}

#[sqlx::test]
async fn safe_headers(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&root).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    let (link, digest) = publish_file(&catalog, b"payload", "placeholder.txt", ".txt").await;
    let hostile = "café \"100%\"\\\r\nX-Injected: bad.txt";
    sqlx::query("UPDATE fhost.links SET canonical_name = $2 WHERE id = $1")
        .bind(&link.id)
        .bind(hostile)
        .execute(&pool)
        .await
        .unwrap();

    let generation: Uuid =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE digest = $1")
            .bind(digest.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();

    let server = spawn_local_server(&pool, &root, &scratch).await;
    let target = format!("/download/{}{}", link.id, link.extension);
    let resp = raw_request(server.addr, "GET", &target, &[]).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("cache-control"), Some("no-cache"));
    assert_eq!(
        resp.header("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(resp.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(
        resp.header("content-security-policy"),
        Some("sandbox; default-src 'none'")
    );
    assert_eq!(resp.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(resp.header("x-robots-tag"), Some("noindex"));
    assert_eq!(resp.header("accept-ranges"), Some("bytes"));
    assert!(
        resp.header("x-injected").is_none(),
        "CRLF injection succeeded!"
    );

    let cd = resp
        .header("content-disposition")
        .expect("Content-Disposition required");
    assert!(cd.starts_with("attachment; filename=\""));
    assert!(cd.contains("filename*=UTF-8''"));
    assert!(cd.contains("%C3%A9"));
    assert!(cd.contains("%22"));
    assert!(cd.contains("%25"));
    assert!(cd.contains("%0D%0A"));
    assert!(!cd.contains('\r') && !cd.contains('\n'));
    resp.assert_no_cors();
    assert_no_sensitive_disclosure(&resp, &hex(&digest), generation);

    // Content negotiation on errors: default plain text, HTML when preferred, Vary: Accept.
    let plain = raw_request(server.addr, "GET", "/missing", &[]).await;
    assert_eq!(plain.status, 404);
    assert_eq!(plain.header("vary"), Some("Accept"));
    assert_eq!(
        plain.header("content-type"),
        Some("text/plain; charset=utf-8")
    );

    let tie = raw_request(
        server.addr,
        "GET",
        "/missing",
        &[("Accept", "text/html;q=0.8, text/plain;q=0.8")],
    )
    .await;
    assert_eq!(
        tie.header("content-type"),
        Some("text/plain; charset=utf-8")
    );

    let html = raw_request(
        server.addr,
        "GET",
        "/missing",
        &[("Accept", "text/html;q=0.9, text/plain;q=0.5")],
    )
    .await;
    assert_eq!(html.status, 404);
    assert_eq!(html.header("vary"), Some("Accept"));
    assert_eq!(
        html.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        html.header("content-security-policy"),
        Some("default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
    );
}

#[sqlx::test]
async fn stream_failure_truncates_after_headers(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&scratch).unwrap();
    let store = Store::local(&root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();

    const PAYLOAD: &[u8] = &[b'x'; 100];
    let (link, _digest) = publish_file(&catalog, PAYLOAD, "trunc.bin", ".bin").await;

    // Mock S3 listener: HEAD succeeds with full Content-Length (100),
    // while GET sends HTTP 200 headers + only 10 bytes and abruptly closes the socket.
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    let s3_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = s3_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 2048];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
                    }
                }
                if req_buf.starts_with(b"HEAD ") {
                    let resp = "HTTP/1.1 200 OK\r\n\
Content-Length: 100\r\n\
ETag: \"mock-etag\"\r\n\
Content-Type: application/octet-stream\r\n\
Connection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\n\
Content-Length: 100\r\n\
ETag: \"mock-etag\"\r\n\
Content-Type: application/octet-stream\r\n\
Connection: close\r\n\r\n\
xxxxxxxxxx";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let s3_endpoint = format!("http://{s3_addr}");
    let server = spawn_server(
        &pool,
        &[
            ("--storage-backend", "s3"),
            ("--storage-bucket", "test-bucket"),
            ("--storage-endpoint", &s3_endpoint),
            ("--storage-region", "us-east-1"),
            ("--storage-scratch", scratch.to_str().unwrap()),
        ],
        &[
            ("STORAGE_ACCESS_KEY", "test-access"),
            ("STORAGE_SECRET_KEY", "test-secret"),
        ],
    )
    .await;

    let target = format!("/download/{}{}", link.id, link.extension);
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        server.addr
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            // Reset/abort after headers is the expected fail-closed truncation behavior.
            Err(_) => break,
        }
    }

    drop(server);
    s3_task.abort();

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("expected HTTP response headers");
    let head = std::str::from_utf8(&raw[..split]).expect("UTF-8 headers");
    let status_line = head.lines().next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = &raw[split + 4..];

    if status == 200 {
        assert!(
            head.lines()
                .any(|l| l.eq_ignore_ascii_case("content-length: 100")),
            "expected Content-Length: 100 in headers:\n{head}"
        );
        assert!(
            body.len() < 100,
            "truncated upstream stream must not deliver full 100 bytes (got {})",
            body.len()
        );
        assert!(
            body.iter().all(|&b| b == b'x'),
            "truncated stream must not append error text: {:?}",
            String::from_utf8_lossy(body)
        );
    } else {
        // If object_store failed before headers flushed, server must fail cleanly (503/500), never 200-with-error-body.
        assert!(
            matches!(status, 500 | 502 | 503),
            "unexpected status {status} with headers:\n{head}"
        );
    }
}

#[sqlx::test]
async fn denial_matrix_two_replicas(pool: PgPool) {
    use axum::{
        body::Body,
        extract::State,
        http::{HeaderMap, Method},
        response::Response,
        routing::get,
    };
    use object_store::{ClientOptions, RetryConfig, aws::AmazonS3Builder};
    use sqlx::postgres::PgPoolOptions;
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };
    use tokio::sync::Notify;
    use zero_host::catalog::{Action, ByteClass, FileFacts};
    use zero_host::limits::{LimitConfig, Limiter};
    use zero_host::staff::{AuditReason, Role, Secret, Staff};

    #[derive(Default)]
    struct Barrier {
        armed: AtomicBool,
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
    struct MockS3 {
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        head_barrier: Arc<Barrier>,
    }

    async fn handle_obj(
        State(mock): State<MockS3>,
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
                        .header("content-length", d.len().to_string())
                        .header("etag", "\"mock-etag\"")
                        .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::empty())
                        .unwrap(),
                    None => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap(),
                }
            }
            Method::GET => {
                let objs = mock.objects.lock().unwrap();
                let Some(d) = objs.get(&key) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                if let Some(spec) = headers
                    .get("range")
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
                        .header("content-range", format!("bytes {start}-{end}/{}", d.len()))
                        .header("content-length", slice.len().to_string())
                        .header("etag", "\"mock-etag\"")
                        .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(slice))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-length", d.len().to_string())
                        .header("etag", "\"mock-etag\"")
                        .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(d.clone()))
                        .unwrap()
                }
            }
            Method::PUT => {
                mock.objects.lock().unwrap().insert(key, body.to_vec());
                Response::builder()
                    .status(StatusCode::OK)
                    .header("etag", "\"mock-etag\"")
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
                .header("etag", "\"mock-etag\"")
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
    let s3_router = Router::new()
        .route(
            "/{*key}",
            get(handle_obj)
                .head(handle_obj)
                .put(handle_mp)
                .post(handle_mp),
        )
        .fallback(any(|| async { StatusCode::NOT_FOUND }))
        .with_state(mock.clone());
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_endpoint = format!("http://{}", s3_listener.local_addr().unwrap());
    let s3_task = tokio::spawn(async move { axum::serve(s3_listener, s3_router).await.unwrap() });

    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(&s3_endpoint)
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

    let mod_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let scratch_a = dir_a.path().join("scratch");
    let scratch_b = dir_b.path().join("scratch");
    fs::create_dir_all(&scratch_a).unwrap();
    fs::create_dir_all(&scratch_b).unwrap();

    let replica_a = spawn_server(
        &pool,
        &[
            ("--storage-backend", "s3"),
            ("--storage-bucket", "test-bucket"),
            ("--storage-endpoint", &s3_endpoint),
            ("--storage-region", "us-east-1"),
            ("--storage-scratch", scratch_a.to_str().unwrap()),
        ],
        &[
            ("STORAGE_ACCESS_KEY", "test-access"),
            ("STORAGE_SECRET_KEY", "test-secret"),
        ],
    )
    .await;
    let replica_b = spawn_server(
        &pool,
        &[
            ("--storage-backend", "s3"),
            ("--storage-bucket", "test-bucket"),
            ("--storage-endpoint", &s3_endpoint),
            ("--storage-region", "us-east-1"),
            ("--storage-scratch", scratch_b.to_str().unwrap()),
        ],
        &[
            ("STORAGE_ACCESS_KEY", "test-access"),
            ("STORAGE_SECRET_KEY", "test-secret"),
        ],
    )
    .await;

    let staff = Staff::new(mod_pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let limiter = Limiter::new(mod_pool.clone(), LimitConfig::default());
    let admin = staff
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
            &admin.principal,
            "mod1",
            Role::Moderator,
            Secret::new("mod-secret-123".into()),
        )
        .await
        .unwrap();
    let moderator = staff
        .login(
            &limiter,
            "127.0.0.1".parse().unwrap(),
            "mod1",
            Secret::new("mod-secret-123".into()),
        )
        .await
        .unwrap()
        .principal;

    let bin_bytes = format!("REPLICA_BIN_SECRET_{}", "b".repeat(260)).into_bytes();
    let (bin_link, _) = publish_file(
        &catalog,
        Box::leak(bin_bytes.into_boxed_slice()),
        "rep.bin",
        ".bin",
    )
    .await;

    let csv_bytes = format!("h1,h2\nREPLICA_CSV_SECRET,{}\n", "c".repeat(260)).into_bytes();
    let csv_staged = catalog
        .stage(stream::iter([Ok(Bytes::from(csv_bytes))]).boxed())
        .await
        .unwrap();
    let csv_facts = FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    };
    catalog
        .save_staged_facts(&csv_staged, &csv_facts)
        .await
        .unwrap();
    let csv_link = catalog
        .publish_inspected(
            csv_staged,
            CanonicalName::new("rep.csv", ".csv"),
            csv_facts,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap();

    // Prime both independent replica processes and capture ETags.
    let dl_path = format!("/download/{}{}", bin_link.id, bin_link.extension);
    let csv_tile = format!("/csv/{}{}?rb=0&cb=0", csv_link.id, csv_link.extension);
    let csv_cell = format!("/csv/{}{}?r=0&c=0", csv_link.id, csv_link.extension);

    let mut dl_etag = String::new();
    let mut csv_etag = String::new();
    for addr in [replica_a.addr, replica_b.addr] {
        let r_dl = raw_request(addr, "GET", &dl_path, &[]).await;
        assert_eq!(r_dl.status, 200);
        dl_etag = r_dl.header("etag").unwrap().to_owned();

        let r_csv = raw_request(addr, "GET", &csv_tile, &[]).await;
        assert_eq!(r_csv.status, 200);
        csv_etag = r_csv.header("etag").unwrap().to_owned();

        let r_cell = raw_request(addr, "GET", &csv_cell, &[]).await;
        assert_eq!(r_cell.status, 200);
    }

    // Deterministic HEAD barrier on Replica A while moderating via mod_pool.
    let bin_sub: Uuid = sqlx::query_scalar("SELECT subject_id FROM fhost.links WHERE id = $1")
        .bind(&bin_link.id)
        .fetch_one(&mod_pool)
        .await
        .unwrap();

    mock.head_barrier.arm();
    let addr_a = replica_a.addr;
    let dl_path_c = dl_path.clone();
    let dl_etag_c = dl_etag.clone();
    let req_task = tokio::spawn(async move {
        raw_request(addr_a, "GET", &dl_path_c, &[("If-None-Match", &dl_etag_c)]).await
    });
    tokio::time::timeout(Duration::from_secs(5), mock.head_barrier.entered.notified())
        .await
        .expect("head_barrier never fired");

    let ban_out = catalog
        .apply_action(
            &moderator,
            Action::RemoveLink {
                subject_id: bin_sub,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap();
    mock.head_barrier.release.notify_one();
    let blocked_a = req_task.await.unwrap();
    assert_eq!(blocked_a.status, 451);
    assert_error_headers(&blocked_a);
    assert!(blocked_a.header("etag").is_none());

    // Restrict CSV as well and check BOTH replicas immediately enforce 451.
    let csv_sub: Uuid = sqlx::query_scalar("SELECT subject_id FROM fhost.links WHERE id = $1")
        .bind(&csv_link.id)
        .fetch_one(&mod_pool)
        .await
        .unwrap();
    let csv_ban = catalog
        .apply_action(
            &moderator,
            Action::RemoveLink {
                subject_id: csv_sub,
                reason: AuditReason::Abuse,
            },
        )
        .await
        .unwrap();

    for addr in [replica_a.addr, replica_b.addr] {
        for (method, path, hdrs) in [
            ("GET", dl_path.as_str(), vec![]),
            ("HEAD", dl_path.as_str(), vec![]),
            (
                "GET",
                dl_path.as_str(),
                vec![("If-None-Match", dl_etag.as_str())],
            ),
            ("GET", dl_path.as_str(), vec![("Range", "bytes=999999-")]),
            ("GET", csv_tile.as_str(), vec![]),
            (
                "GET",
                csv_tile.as_str(),
                vec![("If-None-Match", csv_etag.as_str())],
            ),
            ("GET", csv_cell.as_str(), vec![]),
        ] {
            let r = raw_request(addr, method, path, &hdrs).await;
            assert_eq!(r.status, 451, "{method} {path}");
            assert_error_headers(&r);
            assert!(r.header("etag").is_none());
            assert!(r.header("content-range").is_none());
            let body_str = String::from_utf8_lossy(&r.body);
            assert!(!body_str.contains("REPLICA_BIN_SECRET"));
            assert!(!body_str.contains("REPLICA_CSV_SECRET"));
        }
    }

    // Restore both and confirm both replicas return 200 / 304 again.
    for rid in [
        ban_out.restriction_id.unwrap(),
        csv_ban.restriction_id.unwrap(),
    ] {
        catalog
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
    for addr in [replica_a.addr, replica_b.addr] {
        assert_eq!(
            raw_request(addr, "GET", &dl_path, &[("If-None-Match", &dl_etag)])
                .await
                .status,
            304
        );
        assert_eq!(raw_request(addr, "GET", &csv_tile, &[]).await.status, 200);
    }

    drop(replica_a);
    drop(replica_b);
    s3_task.abort();
}
