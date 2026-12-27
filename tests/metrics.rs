//! Real-process integration tests for Prometheus `/metrics`: access rules, strict text
//! exposition parsing, privacy guarantees, and slow/stale snapshot timeout handling.

#[allow(dead_code)]
#[path = "support/replica.rs"]
mod support;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    net::SocketAddr,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use sqlx::PgPool;
use support::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener},
    time::sleep,
};
use zero_host::staff::{Staff, TokenScope};

const METRICS_TOKEN: &str = "metrics-secret-token-0123456789abcdef";

struct MetricsReplica {
    child: Child,
    public: SocketAddr,
    admin: SocketAddr,
}

impl MetricsReplica {
    fn kill_now(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for MetricsReplica {
    fn drop(&mut self) {
        self.kill_now();
    }
}

async fn spawn_server(site: &Site, envs: &[(&str, &str)], capture_stderr: bool) -> MetricsReplica {
    let (public, admin) = server_addrs();
    let stderr = if capture_stderr {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_0x0"));
    cmd.args([
        "serve",
        "--public-bind",
        &public.to_string(),
        "--admin-bind",
        &admin.to_string(),
        "--public-origin",
        "http://127.0.0.1:8080",
        "--storage-backend",
        "local",
        "--storage-root",
        site.dir.path().join("data").to_str().unwrap(),
        "--storage-scratch",
        site.dir.path().join("scratch").to_str().unwrap(),
    ])
    .env_clear()
    .envs(envs.iter().copied())
    .env("DATABASE_URL", database_url(&site.pool).await)
    .stdout(Stdio::null())
    .stderr(stderr);
    let mut child = cmd.spawn().expect("spawn 0x0 serve");
    wait_ready(&mut child, admin).await;
    MetricsReplica {
        child,
        public,
        admin,
    }
}

async fn http_get(addr: SocketAddr, path: &str, bearer: Option<&str>) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8(buf).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, head.to_owned(), body.to_owned())
}

async fn http_post_upload(
    addr: SocketAddr,
    headers: &[(&str, &str)],
    field_name: &str,
    filename: Option<&str>,
    payload: &[u8],
) -> u16 {
    let boundary = "----metrics-bound";
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    match filename {
        Some(f) => body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{field_name}\"; filename=\"{f}\"\r\n\r\n"
            )
            .as_bytes(),
        ),
        None => body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{field_name}\"\r\n\r\n").as_bytes(),
        ),
    }
    body.extend_from_slice(payload);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let mut req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf);
    let head = raw.split("\r\n\r\n").next().unwrap();
    head.lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap()
}

/// Minimal strict Prometheus 0.0.4 text exposition validator.
fn assert_valid_prometheus(body: &str) {
    let mut help_seen = HashSet::new();
    let mut types = HashMap::new();
    let mut hist_buckets: BTreeMap<(String, String), Vec<(f64, u64)>> = BTreeMap::new();
    let mut hist_counts: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut hist_sums: BTreeMap<(String, String), f64> = BTreeMap::new();
    let mut sample_count = 0usize;

    for (idx, line) in body.lines().enumerate() {
        let lineno = idx + 1;
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# ") {
            if let Some(help) = rest.strip_prefix("HELP ") {
                let (name, doc) = help.split_once(' ').expect("HELP must have description");
                assert!(
                    valid_metric_name(name),
                    "line {lineno}: invalid HELP name {name}"
                );
                assert!(!doc.is_empty(), "line {lineno}: empty HELP doc");
                assert!(
                    help_seen.insert(name.to_owned()),
                    "line {lineno}: duplicate HELP {name}"
                );
                continue;
            }
            if let Some(ty) = rest.strip_prefix("TYPE ") {
                let (name, kind) = ty.split_once(' ').expect("TYPE must have type");
                assert!(
                    valid_metric_name(name),
                    "line {lineno}: invalid TYPE name {name}"
                );
                assert!(
                    matches!(
                        kind,
                        "counter" | "gauge" | "histogram" | "summary" | "untyped"
                    ),
                    "line {lineno}: invalid TYPE {kind}"
                );
                assert!(
                    types.insert(name.to_owned(), kind.to_owned()).is_none(),
                    "duplicate TYPE {name}"
                );
                continue;
            }
            panic!("line {lineno}: unexpected comment {line}");
        }

        sample_count += 1;
        let (metric_part, val_str) = line
            .rsplit_once(' ')
            .expect("sample must have space + value");
        let val: f64 = val_str
            .parse()
            .unwrap_or_else(|_| panic!("line {lineno}: bad value {val_str}"));
        assert!(val.is_finite(), "line {lineno}: non-finite value {val_str}");

        let (name, labels) = match metric_part.split_once('{') {
            Some((n, rest)) => {
                let inner = rest.strip_suffix('}').expect("closing brace on labels");
                (n, parse_labels(inner, lineno))
            }
            None => (metric_part, Vec::new()),
        };
        assert!(
            valid_metric_name(name),
            "line {lineno}: invalid metric name {name}"
        );
        assert!(
            name.starts_with("zero_host_"),
            "line {lineno}: missing zero_host_ prefix: {name}"
        );

        let base = if let Some(b) = name.strip_suffix("_bucket") {
            assert_eq!(
                types.get(b).map(String::as_str),
                Some("histogram"),
                "line {lineno}"
            );
            let source = labels
                .iter()
                .find(|(k, _)| k == "source")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let le_str = &labels
                .iter()
                .find(|(k, _)| k == "le")
                .expect("bucket must have le")
                .1;
            let le = if le_str == "+Inf" {
                f64::INFINITY
            } else {
                le_str.parse::<f64>().expect("valid le float")
            };
            hist_buckets
                .entry((b.to_owned(), source))
                .or_default()
                .push((le, val as u64));
            continue;
        } else if let Some(b) = name.strip_suffix("_count") {
            assert_eq!(
                types.get(b).map(String::as_str),
                Some("histogram"),
                "line {lineno}"
            );
            let source = labels
                .iter()
                .find(|(k, _)| k == "source")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            hist_counts.insert((b.to_owned(), source), val as u64);
            continue;
        } else if let Some(b) = name.strip_suffix("_sum") {
            assert_eq!(
                types.get(b).map(String::as_str),
                Some("histogram"),
                "line {lineno}"
            );
            let source = labels
                .iter()
                .find(|(k, _)| k == "source")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            hist_sums.insert((b.to_owned(), source), val);
            continue;
        } else {
            name
        };
        assert!(
            types.contains_key(base),
            "line {lineno}: missing TYPE for {base}"
        );
    }

    assert!(sample_count > 10, "expected metrics samples");
    for (key, buckets) in &hist_buckets {
        assert!(!buckets.is_empty());
        assert_eq!(
            buckets.last().unwrap().0,
            f64::INFINITY,
            "missing +Inf bucket for {key:?}"
        );
        for w in buckets.windows(2) {
            assert!(w[0].0 < w[1].0, "buckets not ordered for {key:?}");
            assert!(w[0].1 <= w[1].1, "cumulative counts decreased for {key:?}");
        }
        assert_eq!(
            Some(&buckets.last().unwrap().1),
            hist_counts.get(key),
            "count mismatch for {key:?}"
        );
        assert!(hist_sums.contains_key(key), "missing _sum for {key:?}");
    }
}

fn valid_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == ':')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn parse_labels(inner: &str, lineno: usize) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let eq = inner[i..]
            .find('=')
            .unwrap_or_else(|| panic!("line {lineno}: expected '=' in {inner}"));
        let key = inner[i..i + eq].trim();
        assert!(
            !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "line {lineno}: bad label key {key}"
        );
        i += eq + 1;
        assert_eq!(
            bytes[i], b'"',
            "line {lineno}: label value must start with quote"
        );
        i += 1;
        let mut val = String::new();
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 1;
                assert!(i < bytes.len(), "line {lineno}: trailing escape");
                val.push(bytes[i] as char);
                i += 1;
            } else if bytes[i] == b'"' {
                i += 1;
                break;
            } else {
                val.push(bytes[i] as char);
                i += 1;
            }
        }
        out.push((key.to_owned(), val));
        if i < bytes.len() {
            assert_eq!(
                bytes[i], b',',
                "line {lineno}: expected comma between labels"
            );
            i += 1;
        }
    }
    out
}

#[sqlx::test]
async fn metrics_access_control_format_and_drain_state(pool: PgPool) {
    let site = Site::new(&pool).await;

    // 1. Without METRICS_TOKEN: 404 on admin and public ports.
    let no_tok = spawn_server(&site, &[], false).await;
    let (st_adm, _, _) = http_get(no_tok.admin, "/metrics", Some(METRICS_TOKEN)).await;
    let (st_pub, _, _) = http_get(no_tok.public, "/metrics", Some(METRICS_TOKEN)).await;
    assert_eq!(st_adm, 404);
    assert_eq!(st_pub, 404);
    drop(no_tok);

    // 2. With METRICS_TOKEN and NO ACCESS_STAFF_ORIGIN: works only on admin port with Bearer token.
    let replica = spawn_server(&site, &[("METRICS_TOKEN", METRICS_TOKEN)], false).await;
    let (st_pub, _, _) = http_get(replica.public, "/metrics", Some(METRICS_TOKEN)).await;
    assert_eq!(st_pub, 404);

    let (st_missing, _, _) = http_get(replica.admin, "/metrics", None).await;
    let (st_wrong, _, _) = http_get(
        replica.admin,
        "/metrics",
        Some("wrong-token-value-123456789012"),
    )
    .await;
    assert_eq!(st_missing, 401);
    assert_eq!(st_wrong, 401);

    let (st_ok, head, body) = http_get(replica.admin, "/metrics", Some(METRICS_TOKEN)).await;
    assert_eq!(st_ok, 200, "{head}\n{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
        "{head}"
    );
    assert_valid_prometheus(&body);
    assert!(body.contains("zero_host_stopping 0\n"), "{body}");
    assert!(body.contains("zero_host_shared_up 1\n"), "{body}");
    assert!(body.contains("zero_host_shared_stored_files "), "{body}");
    assert!(
        body.contains("zero_host_shared_component_up{component=\"database\"} 1\n"),
        "{body}"
    );

    // 3. During shutdown drain, `/metrics` keeps answering 200 with zero_host_stopping 1.
    // Open a slow download connection on public port so shutdown stays in drain momentarily,
    // or signal SIGTERM after pausing with an active upload? Even simpler: check stopping during
    // active drain by holding a tiny chunked upload? No upload needed: send SIGTERM? Wait without
    // active requests public stops quickly; test against replica after seeding a slow upload!
    let boundary = "----drain-metrics";
    let mut upload_conn = TcpStream::connect(replica.public).await.unwrap();
    let hdr = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: 256\r\n\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"slow.txt\"\r\n\r\nhello"
    );
    upload_conn.write_all(hdr.as_bytes()).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    // Verify in-flight gauge incremented while upload is open.
    let (_, _, during_upload) = http_get(replica.admin, "/metrics", Some(METRICS_TOKEN)).await;
    assert!(
        during_upload.contains("zero_host_uploads_in_flight{source=\"file\"} 1\n"),
        "{during_upload}"
    );

    // SAFETY: sending SIGTERM to our own child process.
    unsafe { libc::kill(replica.child.id() as libc::pid_t, libc::SIGTERM) };
    sleep(Duration::from_millis(200)).await;
    let (st_draining, _, draining_body) =
        http_get(replica.admin, "/metrics", Some(METRICS_TOKEN)).await;
    assert_eq!(st_draining, 200);
    assert!(
        draining_body.contains("zero_host_stopping 1\n"),
        "{draining_body}"
    );
    drop(upload_conn);
}

#[sqlx::test]
async fn metrics_and_logs_never_leak_filenames_urls_tokens_or_ips(pool: PgPool) {
    let site = Site::new(&pool).await;
    let staff = Staff::new(pool.clone());
    let limiter =
        zero_host::limits::Limiter::new(pool.clone(), zero_host::limits::LimitConfig::default());
    let login = staff
        .login(
            &limiter,
            "203.0.113.10".parse().unwrap(),
            "admin",
            zero_host::staff::Secret::new(PASSWORD.into()),
        )
        .await
        .unwrap();
    let fetch_tok = staff
        .issue_token(&login.principal, "privacy-test", TokenScope::Fetch)
        .await
        .unwrap()
        .token
        .expose()
        .to_owned();

    let mut replica = spawn_server(
        &site,
        &[
            ("METRICS_TOKEN", METRICS_TOKEN),
            ("FETCH_ENABLED", "true"),
            ("ACCESS_TRUSTED_PROXIES", "127.0.0.1/32"),
        ],
        true,
    )
    .await;

    let odd_filename = "secret-odd-filename-987654.txt";
    let odd_url = "https://127.0.0.1/private-path-secret-url-777";
    let odd_ip = "198.51.100.77";

    let file_status = http_post_upload(
        replica.public,
        &[("X-Forwarded-For", odd_ip)],
        "file",
        Some(odd_filename),
        b"privacy check bytes",
    )
    .await;
    assert_eq!(file_status, 200);

    let url_status = http_post_upload(
        replica.public,
        &[
            ("X-Forwarded-For", odd_ip),
            ("Authorization", &format!("Bearer {fetch_tok}")),
        ],
        "url",
        None,
        odd_url.as_bytes(),
    )
    .await;
    assert_eq!(url_status, 422);

    let (st, _, metrics_body) = http_get(replica.admin, "/metrics", Some(METRICS_TOKEN)).await;
    assert_eq!(st, 200);
    assert_valid_prometheus(&metrics_body);
    assert!(metrics_body.contains("zero_host_uploads_total{source=\"file\",outcome=\"ok\"} 1\n"));
    assert!(
        metrics_body
            .contains("zero_host_uploads_total{source=\"url\",outcome=\"url_not_allowed\"} 1\n"),
        "{metrics_body}"
    );
    assert!(metrics_body.contains("zero_host_upload_bytes_total{source=\"file\"} 19\n"));

    let mut stderr = replica.child.stderr.take().unwrap();
    replica.kill_now();
    let mut logs = String::new();
    stderr.read_to_string(&mut logs).unwrap();

    for secret in [
        odd_filename,
        "private-path-secret-url-777",
        &fetch_tok,
        METRICS_TOKEN,
        odd_ip,
    ] {
        assert!(
            !metrics_body.contains(secret),
            "leaked in /metrics: {secret}"
        );
        assert!(!logs.contains(secret), "leaked in logs: {secret}\n{logs}");
    }
}

#[sqlx::test]
async fn slow_component_times_out_within_three_seconds_with_shared_up_zero(pool: PgPool) {
    let site = Site::new(&pool).await;
    let clamd_sock = site.dir.path().join("hanging-clamd.sock");
    let listener = UnixListener::bind(&clamd_sock).unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf).await;
                std::future::pending::<()>().await;
            });
        }
    });

    let replica = spawn_server(
        &site,
        &[
            ("METRICS_TOKEN", METRICS_TOKEN),
            ("SCAN_CLAMD_SOCKET", clamd_sock.to_str().unwrap()),
        ],
        false,
    )
    .await;

    let started = Instant::now();
    let (st, _, body) = http_get(replica.admin, "/metrics", Some(METRICS_TOKEN)).await;
    let elapsed = started.elapsed();

    assert_eq!(st, 200);
    assert!(
        elapsed >= Duration::from_millis(2800) && elapsed <= Duration::from_millis(4500),
        "expected ~3s timeout cap, took {elapsed:?}"
    );
    assert_valid_prometheus(&body);
    assert!(body.contains("zero_host_info{version="));
    assert!(body.contains("zero_host_shared_up 0\n"), "{body}");
    assert!(!body.contains("zero_host_shared_stored_files"), "{body}");
    assert!(!body.contains("zero_host_shared_component_up"), "{body}");
}
