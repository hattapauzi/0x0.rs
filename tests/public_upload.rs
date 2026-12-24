use std::{
    fs,
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::{
    PgPool,
    types::chrono::{DateTime, Utc},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Limits},
    retention::Retention,
    storage::Store,
};

const BOUNDARY: &str = "------------------------testboundary1234";
const WAIT: Duration = Duration::from_secs(10);

struct Server {
    child: Child,
    public_addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn database_url_for(db_name: &str) -> String {
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let (prefix, rest) = base.split_once("://").expect("valid DATABASE_URL scheme");
    let (authority, tail) = rest.split_once('/').expect("DATABASE_URL must include db");
    let query = tail.split_once('?').map(|(_, q)| q);
    match query {
        Some(q) => format!("{prefix}://{authority}/{db_name}?{q}"),
        None => format!("{prefix}://{authority}/{db_name}"),
    }
}

async fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

async fn spawn_server_with_env(
    pool: &PgPool,
    origin: &str,
    max_bytes: u64,
    retention: &str,
    extra_env: &[(&str, &str)],
) -> (Server, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    let db_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    let db_url = database_url_for(&db_name);

    let public_addr = free_addr().await;
    let admin_addr = free_addr().await;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_0x0"));
    cmd.args([
        "serve",
        "--public-bind",
        &public_addr.to_string(),
        "--admin-bind",
        &admin_addr.to_string(),
        "--public-origin",
        origin,
        "--public-max-bytes",
        &max_bytes.to_string(),
        "--public-retention",
        retention,
        "--storage-backend",
        "local",
        "--storage-root",
        root.to_str().unwrap(),
        "--storage-scratch",
        scratch.to_str().unwrap(),
    ])
    .env_clear()
    .env("DATABASE_URL", db_url)
    .envs(extra_env.iter().copied())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    let child = cmd.spawn().expect("spawn 0x0 serve");
    wait_ready(admin_addr).await;
    (
        Server {
            child,
            public_addr,
            _dir: dir,
        },
        root,
    )
}

async fn spawn_server(
    pool: &PgPool,
    origin: &str,
    max_bytes: u64,
    retention: &str,
) -> (Server, std::path::PathBuf) {
    spawn_server_with_env(pool, origin, max_bytes, retention, &[]).await
}

async fn wait_ready(admin_addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Ok(mut stream) = TcpStream::connect(admin_addr).await {
            let _ = stream
                .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            if stream.read_to_end(&mut buf).await.is_ok() && buf.starts_with(b"HTTP/1.1 200") {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "server did not become ready on {admin_addr}"
        );
        sleep(Duration::from_millis(25)).await;
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_http_response(raw: &[u8]) -> HttpResponse {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response header terminator");
    let head = std::str::from_utf8(&raw[..split]).expect("utf-8 response headers");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let headers = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    HttpResponse {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

async fn send_raw_request(addr: SocketAddr, bytes: &[u8]) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    let mut raw = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut raw))
        .await
        .expect("response timeout")
        .unwrap();
    parse_http_response(&raw)
}

fn chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

fn build_chunked_post(host: &str, content_type: &str, chunks: &[&[u8]]) -> Vec<u8> {
    let mut req = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    for c in chunks {
        if !c.is_empty() {
            req.extend_from_slice(&chunk(c));
        }
    }
    req.extend_from_slice(b"0\r\n\r\n");
    req
}

fn build_fixed_post(host: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut req = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    req
}

fn multipart_file(filename: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    out.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\r\n")
            .as_bytes(),
    );
    out.extend_from_slice(payload);
    out.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    out
}

async fn seed_existing(
    pool: &PgPool,
    root: &Path,
    payload: &'static [u8],
) -> (String, Option<i64>) {
    let store = Store::local(root).unwrap();
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(payload))]).boxed())
        .await
        .unwrap();
    let link = catalog
        .publish(
            staged,
            CanonicalName::new("seed.txt", ".txt"),
            ByteKind::Text,
            Retention::Fixed { days: 10 },
        )
        .await
        .unwrap();
    // Move deadline back so a re-publish would extend it noticeably.
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 day' WHERE id = $1",
    )
    .bind(&link.id)
    .execute(pool)
    .await
    .unwrap();
    let expires: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(pool)
            .await
            .unwrap();
    (link.id, expires.map(|t| t.timestamp_millis()))
}

async fn link_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn link_expires_ms(pool: &PgPool, id: &str) -> Option<i64> {
    let expires: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
    expires.map(|t| t.timestamp_millis())
}

#[sqlx::test]
async fn wire_upload(pool: PgPool) {
    let origin = "https://files.example.test";
    let (server, _root) = spawn_server(&pool, origin, 536_870_912, "dynamic").await;
    let ct = format!("multipart/form-data; boundary={BOUNDARY}");

    // 1. Real HTTP/1.1 chunked upload with no Content-Length and spoofed Host header.
    let body = multipart_file("note.txt", b"hello chunked");
    let req = build_chunked_post(
        "evil.invalid",
        &ct,
        &[&body[..10], &body[10..40], &body[40..]],
    );
    let resp = send_raw_request(server.public_addr, &req).await;
    assert_eq!(
        resp.status,
        200,
        "body={}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        resp.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert!(resp.header("x-expires").unwrap().parse::<i64>().is_ok());
    let text = std::str::from_utf8(&resp.body).unwrap();
    assert!(text.starts_with(&format!("{origin}/")), "got {text:?}");
    assert!(text.ends_with(".txt\n"), "got {text:?}");
    assert!(!text.contains('#'), "must not include fragment: {text:?}");
    assert!(!text.contains("evil.invalid"), "must ignore Host: {text:?}");
    assert_eq!(
        text.matches('\n').count(),
        1,
        "exactly one trailing newline"
    );

    // 2. Real `printf abc | curl -F 'file=@-'` over HTTP/1.1 (no Content-Length).
    let output = Command::new("curl")
        .args([
            "-sS",
            "--http1.1",
            "-i",
            "-w",
            "\n%{http_version}",
            "-F",
            "file=@-",
            &format!("http://{}/", server.public_addr),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"abc").unwrap();
            drop(child.stdin.take());
            child.wait_with_output()
        })
        .unwrap();
    assert!(
        output.status.success(),
        "curl h1 failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.ends_with("\n1.1"), "expected HTTP/1.1: {stdout:?}");
    assert!(stdout.starts_with("HTTP/1.1 200"), "stdout={stdout:?}");
    assert!(stdout.contains(&format!("{origin}/")), "stdout={stdout:?}");
    assert!(stdout.contains(".txt\n"), "stdout={stdout:?}");

    // 3. Real `printf abc | curl --http2-prior-knowledge -F 'file=@-'` over HTTP/2 DATA (no Content-Length).
    let output = Command::new("curl")
        .args([
            "-sS",
            "--http2-prior-knowledge",
            "-i",
            "-w",
            "\n%{http_version}",
            "-F",
            "file=@-",
            &format!("http://{}/", server.public_addr),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"xyz").unwrap();
            drop(child.stdin.take());
            child.wait_with_output()
        })
        .unwrap();
    assert!(
        output.status.success(),
        "curl h2 failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.ends_with("\n2"), "expected HTTP/2: {stdout:?}");
    assert!(stdout.starts_with("HTTP/2 200"), "stdout={stdout:?}");
    assert!(stdout.contains(&format!("{origin}/")), "stdout={stdout:?}");
    assert!(stdout.contains(".txt\n"), "stdout={stdout:?}");
    assert!(stdout.to_ascii_lowercase().contains("x-expires:"));

    // 4. Permanent retention omits X-Expires.
    let (perm_server, _perm_root) = spawn_server(&pool, origin, 536_870_912, "permanent").await;
    let body = multipart_file("perm.txt", b"permanent payload");
    let req = build_chunked_post("ignored.host", &ct, &[&body]);
    let resp = send_raw_request(perm_server.public_addr, &req).await;
    assert_eq!(resp.status, 200);
    assert!(
        resp.header("x-expires").is_none(),
        "permanent link must omit X-Expires"
    );
}

#[sqlx::test]
async fn whole_form_before_publish(pool: PgPool) {
    let origin = "https://files.example.test";
    let (server, root) = spawn_server(&pool, origin, 536_870_912, "dynamic").await;
    let (seed_id, seed_deadline) = seed_existing(&pool, &root, b"seed-content").await;
    let ct = format!("multipart/form-data; boundary={BOUNDARY}");

    let second_file = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"seed.txt\"\r\n\r\nseed-content\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"two.txt\"\r\n\r\nother\r\n--{BOUNDARY}--\r\n"
    );
    let extra_secret = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"seed.txt\"\r\n\r\nseed-content\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"secret\"\r\n\r\n1\r\n--{BOUNDARY}--\r\n"
    );
    let extra_expires = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"seed.txt\"\r\n\r\nseed-content\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"expires\"\r\n\r\n24\r\n--{BOUNDARY}--\r\n"
    );
    let extra_url = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"seed.txt\"\r\n\r\nseed-content\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\nhttps://example.invalid\r\n--{BOUNDARY}--\r\n"
    );
    let missing_file = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nvalue\r\n--{BOUNDARY}--\r\n"
    );
    let truncated_closing = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"seed.txt\"\r\n\r\nseed-content\r\n--{BOUNDARY}-"
    );
    let malformed_disposition = format!(
        "--{BOUNDARY}\r\nContent-Disposition: attachment; name=\"file\"; filename=\"seed.txt\"\r\n\r\nseed-content\r\n--{BOUNDARY}--\r\n"
    );

    for (name, body) in [
        ("second_file", second_file.as_bytes()),
        ("secret", extra_secret.as_bytes()),
        ("expires", extra_expires.as_bytes()),
        ("url", extra_url.as_bytes()),
        ("missing_file", missing_file.as_bytes()),
        ("truncated_closing", truncated_closing.as_bytes()),
        ("malformed_disposition", malformed_disposition.as_bytes()),
    ] {
        let req = build_fixed_post("127.0.0.1", &ct, body);
        let resp = send_raw_request(server.public_addr, &req).await;
        assert_eq!(
            resp.status,
            400,
            "{name}: expected 400, got {} body={}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(link_count(&pool).await, 1, "{name}: new alias created");
        assert_eq!(
            link_expires_ms(&pool, &seed_id).await,
            seed_deadline,
            "{name}: existing alias deadline changed"
        );
    }

    // Premature disconnect before closing boundary.
    {
        let partial = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"seed.txt\"\r\n\r\nseed-content\r\n"
        );
        let mut stream = TcpStream::connect(server.public_addr).await.unwrap();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: {ct}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(&chunk(partial.as_bytes())).await.unwrap();
        // Drop without sending closing boundary or terminating chunk.
        drop(stream);
        sleep(Duration::from_millis(150)).await;
        assert_eq!(link_count(&pool).await, 1, "disconnect: new alias created");
        assert_eq!(
            link_expires_ms(&pool, &seed_id).await,
            seed_deadline,
            "disconnect: existing alias deadline changed"
        );
    }
}

#[sqlx::test]
async fn bounded_form(pool: PgPool) {
    let origin = "https://files.example.test";
    let (server, _root) = spawn_server(&pool, origin, 3, "dynamic").await;
    let ct = format!("multipart/form-data; boundary={BOUNDARY}");

    // 0 bytes -> 422
    let empty = multipart_file("empty.txt", b"");
    let resp = send_raw_request(
        server.public_addr,
        &build_fixed_post("evil.host", &ct, &empty),
    )
    .await;
    assert_eq!(resp.status, 422);

    // Exactly 3 bytes -> 200
    let ok = multipart_file("ok.txt", b"abc");
    let resp = send_raw_request(server.public_addr, &build_fixed_post("evil.host", &ct, &ok)).await;
    assert_eq!(resp.status, 200);
    let text = std::str::from_utf8(&resp.body).unwrap();
    assert!(text.starts_with(&format!("{origin}/")));
    assert!(!text.contains("evil.host"));

    // 4 bytes (1-byte overflow) -> 413
    let over = multipart_file("over.txt", b"abcd");
    let resp = send_raw_request(
        server.public_addr,
        &build_fixed_post("evil.host", &ct, &over),
    )
    .await;
    assert_eq!(resp.status, 413);

    // Tiny file with excess framing (> 1 MiB preamble) -> 413
    let mut excess_framing = vec![b'P'; 1_048_577];
    excess_framing.extend_from_slice(b"\r\n");
    excess_framing.extend_from_slice(&multipart_file("tiny.txt", b"a"));
    let resp = send_raw_request(
        server.public_addr,
        &build_fixed_post("evil.host", &ct, &excess_framing),
    )
    .await;
    assert_eq!(resp.status, 413);

    // Overlong part header without terminator (> 16 KiB) -> 413
    let mut overlong_hdr = format!("--{BOUNDARY}\r\nX-Pad: ").into_bytes();
    overlong_hdr.extend(std::iter::repeat_n(b'a', 16_385));
    let resp = send_raw_request(
        server.public_addr,
        &build_fixed_post("evil.host", &ct, &overlong_hdr),
    )
    .await;
    assert_eq!(resp.status, 413);

    // One-byte chunks with partial boundary prefix inside file bytes -> 200 (exact 3 bytes? use a server with larger max_bytes)
    let (big_server, _big_root) = spawn_server(&pool, origin, 64, "dynamic").await;
    let payload = format!("a\r\n--{}\rX", &BOUNDARY[..8]);
    let body = multipart_file("tricky.txt", payload.as_bytes());
    let slices: Vec<&[u8]> = body.chunks(1).collect();
    let resp = send_raw_request(
        big_server.public_addr,
        &build_chunked_post("evil.host", &ct, &slices),
    )
    .await;
    assert_eq!(resp.status, 200);
    // Health routes must remain 404 on the public listener.
    let mut stream = TcpStream::connect(server.public_addr).await.unwrap();
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    assert_eq!(parse_http_response(&raw).status, 404);
}

#[sqlx::test]
async fn unknown_length(pool: PgPool) {
    let origin = "https://files.example.test";
    let (server, _root) = spawn_server_with_env(
        &pool,
        origin,
        64,
        "dynamic",
        &[("ACCESS_UPLOAD_BYTES_PER_HOUR", "64")],
    )
    .await;
    let ct = format!("multipart/form-data; boundary={BOUNDARY}");

    // 1. Upload 40 bytes cleanly (24 bytes of hourly quota remain).
    let first_body = multipart_file("first.txt", &[b'a'; 40]);
    let first_req = build_chunked_post("files.example.test", &ct, &[&first_body]);
    let first_resp = send_raw_request(server.public_addr, &first_req).await;
    assert_eq!(first_resp.status, 200);
    let url = std::str::from_utf8(&first_resp.body).unwrap().trim();
    let path = url.strip_prefix(origin).expect("url starts with origin");

    // 2. Normal cached/ordinary GET writes no rate row (note bytes_before == bytes_after).
    let before_windows: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(starts + bytes), 0)::bigint FROM fhost.rate_windows",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let get_req =
        format!("GET {path} HTTP/1.1\r\nHost: files.example.test\r\nConnection: close\r\n\r\n");
    let get_resp = send_raw_request(server.public_addr, get_req.as_bytes()).await;
    assert_eq!(get_resp.status, 200);
    let after_windows: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(starts + bytes), 0)::bigint FROM fhost.rate_windows",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        before_windows, after_windows,
        "normal GET must write no rate row"
    );

    // 3. Unknown-length chunked upload of 40 bytes exceeds the 64-byte quota -> 429 + Retry-After,
    //    and MUST NOT publish a second link.
    let second_body = multipart_file("second.txt", &[b'b'; 40]);
    let chunks: Vec<&[u8]> = second_body.chunks(8).collect();
    let second_req = build_chunked_post("files.example.test", &ct, &chunks);
    let second_resp = send_raw_request(server.public_addr, &second_req).await;
    assert_eq!(
        second_resp.status,
        429,
        "expected 429, got {} body={}",
        second_resp.status,
        String::from_utf8_lossy(&second_resp.body)
    );
    let retry_after: u32 = second_resp
        .header("retry-after")
        .expect("429 must include Retry-After")
        .parse()
        .expect("numeric Retry-After");
    assert!(retry_after >= 1);
    assert_eq!(second_resp.header("cache-control"), Some("no-store"));
    assert_eq!(
        link_count(&pool).await,
        1,
        "rejected upload must not publish"
    );

    // 4. Oversized file still returns 413 (not 429), even when remaining quota is tiny.
    let huge_body = multipart_file("huge.txt", &[b'c'; 65]);
    let huge_req = build_fixed_post("files.example.test", &ct, &huge_body);
    let huge_resp = send_raw_request(server.public_addr, &huge_req).await;
    assert_eq!(
        huge_resp.status, 413,
        "oversized payload must preserve 413 precedence"
    );
    assert_eq!(link_count(&pool).await, 1);

    // Declared huge Content-Length also returns 413 even after quota is exhausted.
    let mut big_cl_req = format!(
        "POST / HTTP/1.1\r\nHost: files.example.test\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        64 + 1024 * 1024 + 1
    )
    .into_bytes();
    big_cl_req.extend_from_slice(b"ignored");
    let big_cl_resp = send_raw_request(server.public_addr, &big_cl_req).await;
    assert_eq!(
        big_cl_resp.status, 413,
        "oversized declared Content-Length must return 413"
    );
}

#[sqlx::test]
async fn wire_attribution_and_network_ban(pool: PgPool) {
    let origin = "https://files.example.test";
    let (server, _root) = spawn_server_with_env(
        &pool,
        origin,
        1024,
        "dynamic",
        &[("ACCESS_TRUSTED_PROXIES", "127.0.0.1/32")],
    )
    .await;
    let ct = format!("multipart/form-data; boundary={BOUNDARY}");

    // Trusted proxy XFF resolves client IP and records original creator attribution.
    let body = multipart_file("attr.txt", b"attributed-wire-payload");
    let mut req = format!(
        "POST / HTTP/1.1\r\nHost: files.example.test\r\nX-Forwarded-For: 198.51.100.33\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let resp = send_raw_request(server.public_addr, &req).await;
    assert_eq!(resp.status, 200);
    let url = std::str::from_utf8(&resp.body).unwrap().trim();
    let path = url.strip_prefix(origin).unwrap().trim_start_matches('/');
    let link_id = path.strip_suffix(".txt").unwrap();

    let attr_ip: String =
        sqlx::query_scalar("SELECT host(client_ip) FROM fhost.link_attribution WHERE link_id = $1")
            .bind(link_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(attr_ip, "198.51.100.33");

    // Disabled attribution (ACCESS_ATTRIBUTION_DAYS=0) writes no attribution row.
    let (zero_server, _zroot) = spawn_server_with_env(
        &pool,
        origin,
        1024,
        "dynamic",
        &[
            ("ACCESS_TRUSTED_PROXIES", "127.0.0.1/32"),
            ("ACCESS_ATTRIBUTION_DAYS", "0"),
        ],
    )
    .await;
    let zbody = multipart_file("noattr.txt", b"zero-attr-wire-payload");
    let mut zreq = format!(
        "POST / HTTP/1.1\r\nHost: files.example.test\r\nX-Forwarded-For: 198.51.100.33\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        zbody.len()
    )
    .into_bytes();
    zreq.extend_from_slice(&zbody);
    let zresp = send_raw_request(zero_server.public_addr, &zreq).await;
    assert_eq!(zresp.status, 200);
    let zurl = std::str::from_utf8(&zresp.body).unwrap().trim();
    let zlink_id = zurl
        .strip_prefix(origin)
        .unwrap()
        .trim_start_matches('/')
        .strip_suffix(".txt")
        .unwrap();
    let zcount: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.link_attribution WHERE link_id = $1")
            .bind(zlink_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(zcount, 0);

    // Banning the client's CIDR rejects subsequent uploads with 451 before staging bytes.
    let staff = zero_host::staff::Staff::new(pool.clone());
    let admin_id = staff
        .bootstrap(
            "admin",
            zero_host::staff::Secret::new("admin-secret-123".into()),
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.network_bans (id, network, reason, created_by)
         VALUES ($1, '198.51.100.0/24'::cidr, 'abuse', $2)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(admin_id)
    .execute(&pool)
    .await
    .unwrap();

    let gens_before: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.generations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let blocked_body = multipart_file("blocked.txt", b"new-unseen-payload");
    let mut breq = format!(
        "POST / HTTP/1.1\r\nHost: files.example.test\r\nX-Forwarded-For: 198.51.100.44\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        blocked_body.len()
    )
    .into_bytes();
    breq.extend_from_slice(&blocked_body);
    let bresp = send_raw_request(server.public_addr, &breq).await;
    assert_eq!(bresp.status, 451);
    let gens_after: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.generations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(gens_before, gens_after);
}
