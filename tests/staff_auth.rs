mod support;

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Barrier,
    time::{sleep, timeout},
};
use uuid::Uuid;
use zero_host::{
    limits::{LimitConfig, Limiter},
    staff::{AuditAction, Credential, Permission, Role, Secret, Staff, StaffError, TokenScope},
};

const WAIT: Duration = Duration::from_secs(15);
const STAFF_ORIGIN: &str = "https://staff.example.test";
const STAFF_HOST: &str = "staff.example.test";

struct Replica {
    child: Child,
    public_addr: SocketAddr,
    admin_addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Drop for Replica {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "invalid json ({e}) for status {}: {:?}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn assert_security_headers(&self) {
        assert_eq!(self.header("cache-control"), Some("no-store"));
        assert_eq!(self.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(self.header("referrer-policy"), Some("no-referrer"));
        for (name, _) in &self.headers {
            assert!(
                !name.to_ascii_lowercase().starts_with("access-control-"),
                "unexpected CORS header {name}"
            );
        }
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

async fn spawn_replica(
    pool: &PgPool,
    staff_origin: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Replica {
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

    let (public_addr, admin_addr) = support::replica::server_addrs();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_0x0"));
    cmd.args([
        "serve",
        "--public-bind",
        &public_addr.to_string(),
        "--admin-bind",
        &admin_addr.to_string(),
        "--public-origin",
        "http://127.0.0.1:8080",
        "--storage-backend",
        "local",
        "--storage-root",
        root.to_str().unwrap(),
        "--storage-scratch",
        scratch.to_str().unwrap(),
    ]);
    if let Some(origin) = staff_origin {
        cmd.args(["--access-staff-origin", origin]);
    }
    cmd.env_clear()
        .env("DATABASE_URL", db_url)
        .envs(extra_env.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let child = cmd.spawn().expect("spawn 0x0 serve");
    let mut replica = Replica {
        child,
        public_addr,
        admin_addr,
        _dir: dir,
    };
    support::replica::wait_ready(&mut replica.child, admin_addr).await;
    replica
}

async fn send_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawResponse {
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    let mut has_connection = false;
    let mut has_content_length = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if !has_content_length
        && (!body.is_empty() || matches!(method, "POST" | "PATCH" | "PUT" | "DELETE"))
    {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if !has_connection {
        req.push_str("Connection: close\r\n");
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }

    let mut raw = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut raw))
        .await
        .expect("http read timed out")
        .unwrap();

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = std::str::from_utf8(&raw[..header_end]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let mut parsed_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body = raw[header_end + 4..].to_vec();
    RawResponse {
        status,
        headers: parsed_headers,
        body,
    }
}

fn extract_session_cookie(resp: &RawResponse) -> String {
    let cookies = resp.header_all("set-cookie");
    let set_cookie = cookies
        .iter()
        .find(|c| c.starts_with("__Host-0x0="))
        .expect("missing __Host-0x0 Set-Cookie");
    let mut parts = set_cookie.split(';').map(str::trim);
    let pair = parts.next().unwrap();
    let attrs: Vec<&str> = parts.collect();
    assert!(
        attrs.iter().any(|a| a.eq_ignore_ascii_case("Secure")),
        "missing Secure: {set_cookie}"
    );
    assert!(
        attrs.iter().any(|a| a.eq_ignore_ascii_case("HttpOnly")),
        "missing HttpOnly: {set_cookie}"
    );
    assert!(
        attrs.iter().any(|a| a.eq_ignore_ascii_case("Path=/")),
        "missing Path=/: {set_cookie}"
    );
    assert!(
        attrs
            .iter()
            .any(|a| a.eq_ignore_ascii_case("SameSite=Strict")),
        "missing SameSite=Strict: {set_cookie}"
    );
    assert!(
        !attrs
            .iter()
            .any(|a| a.to_ascii_lowercase().starts_with("domain=")),
        "__Host- cookie must not set Domain: {set_cookie}"
    );
    pair.strip_prefix("__Host-0x0=").unwrap().to_string()
}

async fn login(
    addr: SocketAddr,
    name: &str,
    password: &str,
) -> (String, String, serde_json::Value) {
    let payload = serde_json::json!({ "name": name, "password": password }).to_string();
    let resp = send_raw(
        addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
        ],
        payload.as_bytes(),
    )
    .await;
    assert_eq!(resp.status, 201, "login failed: {}", resp.body_str());
    resp.assert_security_headers();
    let cookie = extract_session_cookie(&resp);
    let body = resp.json();
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    (cookie, csrf, body)
}

#[sqlx::test]
async fn private_only(pool: PgPool) {
    Staff::new(pool.clone())
        .bootstrap("admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();

    // When staff_origin is not configured, private staff routes remain disabled (404),
    // while /healthz and /readyz stay 200.
    let disabled_replica = spawn_replica(&pool, None, &[]).await;
    for (method, path) in [
        ("POST", "/api/v1/sessions"),
        ("GET", "/api/v1/me"),
        ("GET", "/api/v1/accounts"),
        ("GET", "/api/v1/tokens"),
    ] {
        let pub_resp = send_raw(
            disabled_replica.public_addr,
            method,
            path,
            &[("Host", "127.0.0.1:8080")],
            b"",
        )
        .await;
        assert_eq!(pub_resp.status, 404, "public {method} {path}");
        let int_resp = send_raw(
            disabled_replica.admin_addr,
            method,
            path,
            &[("Host", "127.0.0.1:8082")],
            b"",
        )
        .await;
        assert_eq!(int_resp.status, 404, "disabled internal {method} {path}");
    }
    assert_eq!(
        send_raw(disabled_replica.admin_addr, "GET", "/healthz", &[], b"")
            .await
            .status,
        200
    );
    assert_eq!(
        send_raw(disabled_replica.admin_addr, "GET", "/readyz", &[], b"")
            .await
            .status,
        200
    );
    drop(disabled_replica);

    // When staff_origin is configured, public listener STILL returns 404 for all staff routes
    // and methods (never 405 or 200), while internal listener serves /api/v1/*.
    let replica = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;
    for (method, path) in [
        ("POST", "/api/v1/sessions"),
        ("GET", "/api/v1/me"),
        ("DELETE", "/api/v1/sessions/current"),
        ("GET", "/api/v1/accounts"),
        ("POST", "/api/v1/accounts"),
        (
            "PATCH",
            "/api/v1/accounts/00000000-0000-0000-0000-000000000000",
        ),
        ("POST", "/api/v1/tokens"),
        ("GET", "/api/v1/tokens"),
        (
            "DELETE",
            "/api/v1/tokens/00000000-0000-0000-0000-000000000000",
        ),
    ] {
        let pub_resp = send_raw(
            replica.public_addr,
            method,
            path,
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
            ],
            b"{}",
        )
        .await;
        assert_eq!(
            pub_resp.status, 404,
            "public listener exposed {method} {path} with status {}",
            pub_resp.status
        );
    }

    // Internal /api/v1/sessions works, and /healthz + /readyz ignore Host/XFF/auth.
    let (cookie, csrf, _) = login(replica.admin_addr, "admin", "admin-secret-pw").await;
    assert!(!cookie.is_empty());
    assert!(!csrf.is_empty());

    for probe in ["/healthz", "/readyz"] {
        let resp = send_raw(
            replica.admin_addr,
            "GET",
            probe,
            &[("X-Forwarded-For", "malformed-not-an-ip")],
            b"",
        )
        .await;
        assert_eq!(resp.status, 200, "{probe} failed");
    }
}

#[sqlx::test]
async fn origin_and_csrf(pool: PgPool) {
    Staff::new(pool.clone())
        .bootstrap("admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();

    let replica = spawn_replica(&pool, Some("https://staff.example.test:8443"), &[]).await;
    let host = "staff.example.test:8443";
    let origin = "https://staff.example.test:8443";

    let login_body = serde_json::json!({
        "name": "admin",
        "password": "admin-secret-pw",
    })
    .to_string();

    // Missing or wrong Origin on login.
    for bad_origin in [
        None,
        Some("https://evil.example"),
        Some("https://staff.example.test"),
        Some("https://staff.example.test:9443"),
        Some("http://staff.example.test:8443"),
        Some("https://STAFF.example.test:8443"),
        Some("https://staff.example.test:8443/"),
        Some("null"),
    ] {
        let mut hdrs = vec![("Host", host), ("Content-Type", "application/json")];
        if let Some(o) = bad_origin {
            hdrs.push(("Origin", o));
        }
        let resp = send_raw(
            replica.admin_addr,
            "POST",
            "/api/v1/sessions",
            &hdrs,
            login_body.as_bytes(),
        )
        .await;
        assert_eq!(
            resp.status, 403,
            "expected 403 for Origin={bad_origin:?}, got {}",
            resp.status
        );
        resp.assert_security_headers();
    }

    // Malicious / wrong / missing / duplicate Host.
    for bad_host in [
        Some("evil.example:8443"),
        Some("staff.example.test"),
        Some("staff.example.test:9443"),
        Some("user@staff.example.test:8443"),
    ] {
        let resp = send_raw(
            replica.admin_addr,
            "POST",
            "/api/v1/sessions",
            &[
                ("Host", bad_host.unwrap()),
                ("Origin", origin),
                ("Content-Type", "application/json"),
            ],
            login_body.as_bytes(),
        )
        .await;
        assert!(
            matches!(resp.status, 400 | 403),
            "expected 400/403 for Host={bad_host:?}, got {}",
            resp.status
        );
    }
    let no_host = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[("Origin", origin), ("Content-Type", "application/json")],
        login_body.as_bytes(),
    )
    .await;
    assert_eq!(no_host.status, 400);

    let dup_host = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", host),
            ("Host", host),
            ("Origin", origin),
            ("Content-Type", "application/json"),
        ],
        login_body.as_bytes(),
    )
    .await;
    assert_eq!(dup_host.status, 400);

    // Wrong or missing Content-Type on mutations.
    for ct in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
    ] {
        let mut hdrs = vec![("Host", host), ("Origin", origin)];
        if let Some(ct) = ct {
            hdrs.push(("Content-Type", ct));
        }
        let resp = send_raw(
            replica.admin_addr,
            "POST",
            "/api/v1/sessions",
            &hdrs,
            login_body.as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 415, "ct={ct:?}");
    }

    // Unknown fields / actor overrides rejected.
    let unknown_field = serde_json::json!({
        "name": "admin",
        "password": "admin-secret-pw",
        "actor_id": Uuid::new_v4().to_string(),
    })
    .to_string();
    let resp = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", host),
            ("Origin", origin),
            ("Content-Type", "application/json"),
        ],
        unknown_field.as_bytes(),
    )
    .await;
    assert_eq!(resp.status, 400);

    // Oversized body (> 16 KiB) rejected with 413 no-store.
    let huge_body = format!(
        r#"{{"name":"admin","password":"{}"}}"#,
        "a".repeat(20 * 1024)
    );
    let huge_resp = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", host),
            ("Origin", origin),
            ("Content-Type", "application/json"),
        ],
        huge_body.as_bytes(),
    )
    .await;
    assert_eq!(huge_resp.status, 413);
    huge_resp.assert_security_headers();

    // OPTIONS preflight exposes no CORS headers.
    let options_resp = send_raw(
        replica.admin_addr,
        "OPTIONS",
        "/api/v1/sessions",
        &[("Host", host), ("Origin", origin)],
        b"",
    )
    .await;
    assert_eq!(options_resp.status, 405);
    options_resp.assert_security_headers();

    // Valid login returns CSRF token, also returned on GET /me.
    let login_resp = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", host),
            ("Origin", origin),
            ("Content-Type", "application/json"),
        ],
        login_body.as_bytes(),
    )
    .await;
    assert_eq!(login_resp.status, 201);
    let cookie = extract_session_cookie(&login_resp);
    let csrf = login_resp.json()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(csrf.len() >= 32);

    let cookie_hdr = format!("__Host-0x0={cookie}");
    let me_resp = send_raw(
        replica.admin_addr,
        "GET",
        "/api/v1/me",
        &[("Host", host), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(me_resp.status, 200);
    me_resp.assert_security_headers();
    assert_eq!(me_resp.json()["csrf_token"].as_str(), Some(csrf.as_str()));

    // Second login creates a distinct session with a different CSRF token.
    let login_resp2 = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", host),
            ("Origin", origin),
            ("Content-Type", "application/json"),
        ],
        login_body.as_bytes(),
    )
    .await;
    assert_eq!(login_resp2.status, 201);
    let csrf2 = login_resp2.json()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(csrf, csrf2);

    // Missing, wrong, or cross-session CSRF token on authenticated mutations -> 403.
    let create_token_body = serde_json::json!({ "name": "ci", "scope": "fetch" }).to_string();
    for bad_csrf in [None, Some("wrong-csrf"), Some(csrf2.as_str())] {
        let mut hdrs = vec![
            ("Host", host),
            ("Origin", origin),
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_hdr),
        ];
        if let Some(c) = bad_csrf {
            hdrs.push(("X-CSRF-Token", c));
        }
        let resp = send_raw(
            replica.admin_addr,
            "POST",
            "/api/v1/tokens",
            &hdrs,
            create_token_body.as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 403, "bad_csrf={bad_csrf:?}");
    }

    // Wrong Origin on authenticated mutation even with valid CSRF -> 403.
    let bad_origin_mut = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/tokens",
        &[
            ("Host", host),
            ("Origin", "https://staff.example.test:9443"),
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        create_token_body.as_bytes(),
    )
    .await;
    assert_eq!(bad_origin_mut.status, 403);

    // Missing Content-Type on DELETE /sessions/current -> 415.
    let del_no_ct = send_raw(
        replica.admin_addr,
        "DELETE",
        "/api/v1/sessions/current",
        &[
            ("Host", host),
            ("Origin", origin),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        b"",
    )
    .await;
    assert_eq!(del_no_ct.status, 415);

    // Valid logout succeeds.
    let del_ok = send_raw(
        replica.admin_addr,
        "DELETE",
        "/api/v1/sessions/current",
        &[
            ("Host", host),
            ("Origin", origin),
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        b"",
    )
    .await;
    assert_eq!(del_ok.status, 200);
}

#[sqlx::test]
async fn role_matrix(pool: PgPool) {
    Staff::new(pool.clone())
        .bootstrap("root", Secret::new("root-secret-pw".into()))
        .await
        .unwrap();

    let replica = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;
    let (admin_cookie, admin_csrf, _) = login(replica.admin_addr, "root", "root-secret-pw").await;
    let admin_cookie_hdr = format!("__Host-0x0={admin_cookie}");

    // Unauthenticated access returns 401.
    assert_eq!(
        send_raw(
            replica.admin_addr,
            "GET",
            "/api/v1/me",
            &[("Host", STAFF_HOST)],
            b"",
        )
        .await
        .status,
        401
    );
    assert_eq!(
        send_raw(
            replica.admin_addr,
            "GET",
            "/api/v1/accounts",
            &[("Host", STAFF_HOST)],
            b"",
        )
        .await
        .status,
        401
    );

    // Admin creates a moderator and another admin.
    let mod_payload = serde_json::json!({
        "name": "Mod_01",
        "role": "moderator",
        "password": "mod-password-123",
    })
    .to_string();
    let create_mod = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/accounts",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin_cookie_hdr),
            ("X-CSRF-Token", &admin_csrf),
        ],
        mod_payload.as_bytes(),
    )
    .await;
    assert_eq!(create_mod.status, 201);
    let mod_json = create_mod.json();
    assert_eq!(mod_json["name"].as_str(), Some("mod_01"));
    assert_eq!(mod_json["role"].as_str(), Some("moderator"));
    assert_eq!(mod_json["enabled"].as_bool(), Some(true));
    let mod_id = Uuid::parse_str(mod_json["id"].as_str().unwrap()).unwrap();

    // Bounded GET /accounts returns UUID, name, role, enabled and NO verifiers.
    let list_page_1 = send_raw(
        replica.admin_addr,
        "GET",
        "/api/v1/accounts?limit=1",
        &[("Host", STAFF_HOST), ("Cookie", &admin_cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(list_page_1.status, 200);
    let p1 = list_page_1.json();
    let accounts_p1 = p1["accounts"].as_array().unwrap();
    assert_eq!(accounts_p1.len(), 1);
    let page_1_str = list_page_1.body_str();
    assert!(!page_1_str.contains("password_hash"));
    assert!(!page_1_str.contains("$argon2"));
    let next_after = p1["next_after"].as_str().unwrap();

    let list_page_2 = send_raw(
        replica.admin_addr,
        "GET",
        &format!("/api/v1/accounts?limit=1&after={next_after}"),
        &[("Host", STAFF_HOST), ("Cookie", &admin_cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(list_page_2.status, 200);
    let p2 = list_page_2.json();
    assert_eq!(p2["accounts"].as_array().unwrap().len(), 1);
    assert_ne!(p1["accounts"][0]["id"], p2["accounts"][0]["id"]);

    // Over-limit pagination rejected.
    assert_eq!(
        send_raw(
            replica.admin_addr,
            "GET",
            "/api/v1/accounts?limit=101",
            &[("Host", STAFF_HOST), ("Cookie", &admin_cookie_hdr)],
            b"",
        )
        .await
        .status,
        400
    );

    // Moderator logs in and can access /me and /sessions/current,
    // but gets 403 on all account and token management endpoints.
    let (mod_cookie, mod_csrf, mod_login) =
        login(replica.admin_addr, "MOD_01", "mod-password-123").await;
    assert_eq!(mod_login["role"].as_str(), Some("moderator"));
    let mod_cookie_hdr = format!("__Host-0x0={mod_cookie}");

    assert_eq!(
        send_raw(
            replica.admin_addr,
            "GET",
            "/api/v1/me",
            &[("Host", STAFF_HOST), ("Cookie", &mod_cookie_hdr)],
            b"",
        )
        .await
        .status,
        200
    );

    for (method, path, body) in [
        ("GET", "/api/v1/accounts", ""),
        (
            "POST",
            "/api/v1/accounts",
            r#"{"name":"other","role":"moderator","password":"password-123"}"#,
        ),
        (
            "PATCH",
            &format!("/api/v1/accounts/{mod_id}"),
            r#"{"role":"admin"}"#,
        ),
        ("GET", "/api/v1/tokens", ""),
        ("POST", "/api/v1/tokens", r#"{"name":"ci","scope":"fetch"}"#),
        (
            "DELETE",
            "/api/v1/tokens/00000000-0000-0000-0000-000000000000",
            "",
        ),
    ] {
        let mut hdrs = vec![("Host", STAFF_HOST), ("Cookie", mod_cookie_hdr.as_str())];
        if method != "GET" {
            hdrs.push(("Origin", STAFF_ORIGIN));
            hdrs.push(("Content-Type", "application/json"));
            hdrs.push(("X-CSRF-Token", mod_csrf.as_str()));
        }
        let resp = send_raw(replica.admin_addr, method, path, &hdrs, body.as_bytes()).await;
        assert_eq!(
            resp.status,
            403,
            "moderator was not denied on {method} {path}: {}",
            resp.body_str()
        );
    }

    // Moderator can log out.
    let mod_logout = send_raw(
        replica.admin_addr,
        "DELETE",
        "/api/v1/sessions/current",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &mod_cookie_hdr),
            ("X-CSRF-Token", &mod_csrf),
        ],
        b"",
    )
    .await;
    assert_eq!(mod_logout.status, 200);
}

#[sqlx::test]
async fn expiry_and_revocation(pool: PgPool) {
    Staff::new(pool.clone())
        .bootstrap("admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();

    let replica_a = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;
    let replica_b = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;

    let (admin_cookie, admin_csrf, _) =
        login(replica_a.admin_addr, "admin", "admin-secret-pw").await;
    let admin_cookie_hdr = format!("__Host-0x0={admin_cookie}");

    // Create a second admin ("alice") on replica_a.
    let create_alice = send_raw(
        replica_a.admin_addr,
        "POST",
        "/api/v1/accounts",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin_cookie_hdr),
            ("X-CSRF-Token", &admin_csrf),
        ],
        br#"{"name":"alice","role":"admin","password":"alice-password-1"}"#,
    )
    .await;
    assert_eq!(create_alice.status, 201);
    let alice_id = Uuid::parse_str(create_alice.json()["id"].as_str().unwrap()).unwrap();

    // Alice logs in on replica_a and keeps a copied session cookie + CSRF.
    let (alice_cookie, alice_csrf, _) =
        login(replica_a.admin_addr, "alice", "alice-password-1").await;
    let alice_cookie_hdr = format!("__Host-0x0={alice_cookie}");

    // Copied session works on replica_b before revocation.
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "GET",
            "/api/v1/me",
            &[("Host", STAFF_HOST), ("Cookie", &alice_cookie_hdr)],
            b"",
        )
        .await
        .status,
        200
    );

    // 1. Logout on replica_a -> copied session fails on replica_b for both GET and mutation.
    assert_eq!(
        send_raw(
            replica_a.admin_addr,
            "DELETE",
            "/api/v1/sessions/current",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &alice_cookie_hdr),
                ("X-CSRF-Token", &alice_csrf),
            ],
            b"",
        )
        .await
        .status,
        200
    );
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "GET",
            "/api/v1/me",
            &[("Host", STAFF_HOST), ("Cookie", &alice_cookie_hdr)],
            b"",
        )
        .await
        .status,
        401
    );
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "POST",
            "/api/v1/tokens",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &alice_cookie_hdr),
                ("X-CSRF-Token", &alice_csrf),
            ],
            br#"{"name":"stale-after-logout","scope":"fetch"}"#,
        )
        .await
        .status,
        401
    );

    // 2. Expiry in DB -> fails on replica_b.
    let (exp_cookie, exp_csrf, _) = login(replica_a.admin_addr, "alice", "alice-password-1").await;
    let exp_cookie_hdr = format!("__Host-0x0={exp_cookie}");
    sqlx::query(
        "UPDATE fhost.staff_sessions SET expires_at = clock_timestamp() - interval '1 second' WHERE account_id = $1",
    )
    .bind(alice_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "POST",
            "/api/v1/tokens",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &exp_cookie_hdr),
                ("X-CSRF-Token", &exp_csrf),
            ],
            br#"{"name":"expired","scope":"fetch"}"#,
        )
        .await
        .status,
        401
    );

    // 3. Disable alice on replica_a -> copied session immediately fails on replica_b.
    let (dis_cookie, dis_csrf, _) = login(replica_a.admin_addr, "alice", "alice-password-1").await;
    let dis_cookie_hdr = format!("__Host-0x0={dis_cookie}");
    assert_eq!(
        send_raw(
            replica_a.admin_addr,
            "PATCH",
            &format!("/api/v1/accounts/{alice_id}"),
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &admin_cookie_hdr),
                ("X-CSRF-Token", &admin_csrf),
            ],
            br#"{"enabled":false}"#,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "POST",
            "/api/v1/tokens",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &dis_cookie_hdr),
                ("X-CSRF-Token", &dis_csrf),
            ],
            br#"{"name":"disabled","scope":"fetch"}"#,
        )
        .await
        .status,
        401
    );

    // Re-enable alice, log in as admin, then demote to moderator -> copied admin session fails on replica_b.
    assert_eq!(
        send_raw(
            replica_a.admin_addr,
            "PATCH",
            &format!("/api/v1/accounts/{alice_id}"),
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &admin_cookie_hdr),
                ("X-CSRF-Token", &admin_csrf),
            ],
            br#"{"enabled":true}"#,
        )
        .await
        .status,
        200
    );
    let (dem_cookie, dem_csrf, _) = login(replica_a.admin_addr, "alice", "alice-password-1").await;
    let dem_cookie_hdr = format!("__Host-0x0={dem_cookie}");
    assert_eq!(
        send_raw(
            replica_a.admin_addr,
            "PATCH",
            &format!("/api/v1/accounts/{alice_id}"),
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &admin_cookie_hdr),
                ("X-CSRF-Token", &admin_csrf),
            ],
            br#"{"role":"moderator"}"#,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "POST",
            "/api/v1/tokens",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &dem_cookie_hdr),
                ("X-CSRF-Token", &dem_csrf),
            ],
            br#"{"name":"demoted","scope":"fetch"}"#,
        )
        .await
        .status,
        401
    );

    // 4. Password change revokes sessions on replica_b and invalidates old password.
    let (pw_cookie, pw_csrf, _) = login(replica_a.admin_addr, "alice", "alice-password-1").await;
    let pw_cookie_hdr = format!("__Host-0x0={pw_cookie}");
    assert_eq!(
        send_raw(
            replica_a.admin_addr,
            "PATCH",
            &format!("/api/v1/accounts/{alice_id}"),
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &admin_cookie_hdr),
                ("X-CSRF-Token", &admin_csrf),
            ],
            br#"{"password":"alice-password-2"}"#,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "DELETE",
            "/api/v1/sessions/current",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("Cookie", &pw_cookie_hdr),
                ("X-CSRF-Token", &pw_csrf),
            ],
            b"",
        )
        .await
        .status,
        401
    );

    let old_login = send_raw(
        replica_b.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
        ],
        br#"{"name":"alice","password":"alice-password-1"}"#,
    )
    .await;
    assert_eq!(old_login.status, 401);

    let (_, _, new_login_json) = login(replica_b.admin_addr, "alice", "alice-password-2").await;
    assert_eq!(new_login_json["role"].as_str(), Some("moderator"));
}

#[sqlx::test]
async fn login_revision_race(pool: PgPool) {
    let staff = Staff::new(pool.clone());
    let admin_id = staff
        .bootstrap("admin", Secret::new("initial-password".into()))
        .await
        .unwrap();

    // Test brute-force throttling on IP and canonical normalized account name.
    let replica = spawn_replica(
        &pool,
        Some(STAFF_ORIGIN),
        &[
            ("ACCESS_TRUSTED_PROXIES", "127.0.0.0/8"),
            ("ACCESS_LOGIN_ATTEMPTS", "3"),
            ("ACCESS_ACCOUNT_LOGIN_ATTEMPTS", "4"),
            ("ACCESS_LOGIN_WINDOW_MINUTES", "5"),
        ],
    )
    .await;

    // 3 bad attempts from one IP -> 4th returns 429 with Retry-After.
    for i in 0..3 {
        let resp = send_raw(
            replica.admin_addr,
            "POST",
            "/api/v1/sessions",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("X-Forwarded-For", "198.51.100.10"),
            ],
            format!(r#"{{"name":"nobody{i}","password":"wrong-password"}}"#).as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 401, "attempt {i}");
    }
    let ip_limited = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("X-Forwarded-For", "198.51.100.10"),
        ],
        br#"{"name":"admin","password":"initial-password"}"#,
    )
    .await;
    assert_eq!(ip_limited.status, 429);
    assert!(ip_limited.header("retry-after").is_some());

    // 4 attempts against "Admin" / "ADMIN" / "admin" across distinct IPs -> 5th returns 429!
    for (idx, variant) in ["Admin", "ADMIN", "aDmIn", "admin"].iter().enumerate() {
        let xff = format!("198.51.100.{}", 20 + idx);
        let resp = send_raw(
            replica.admin_addr,
            "POST",
            "/api/v1/sessions",
            &[
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
                ("X-Forwarded-For", &xff),
            ],
            format!(r#"{{"name":"{variant}","password":"wrong-password"}}"#).as_bytes(),
        )
        .await;
        assert_eq!(resp.status, 401, "variant {variant}");
    }
    let acct_limited = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("X-Forwarded-For", "198.51.100.99"),
        ],
        br#"{"name":"Admin","password":"initial-password"}"#,
    )
    .await;
    assert_eq!(acct_limited.status, 429);
    assert!(acct_limited.header("retry-after").is_some());
    drop(replica);

    // Concurrent password change while login is hashing: reset rate tables and run a tight race.
    sqlx::query("TRUNCATE fhost.rate_windows, fhost.rate_leases")
        .execute(&pool)
        .await
        .unwrap();

    let replica_a = spawn_replica(
        &pool,
        Some(STAFF_ORIGIN),
        &[
            ("ACCESS_ACCOUNT_LOGIN_ATTEMPTS", "100"),
            ("ACCESS_LOGIN_ATTEMPTS", "100"),
        ],
    )
    .await;
    let replica_b = spawn_replica(
        &pool,
        Some(STAFF_ORIGIN),
        &[
            ("ACCESS_ACCOUNT_LOGIN_ATTEMPTS", "100"),
            ("ACCESS_LOGIN_ATTEMPTS", "100"),
        ],
    )
    .await;

    let (admin_cookie, admin_csrf, _) =
        login(replica_a.admin_addr, "admin", "initial-password").await;
    let admin_cookie_hdr = format!("__Host-0x0={admin_cookie}");

    // Hold a second admin account so admin's own session stays valid if needed, or admin changes own password.
    let mut cookies_from_old_pw = Vec::new();
    for round in 0..5 {
        let old_pw = if round == 0 {
            "initial-password".to_string()
        } else {
            format!("rotated-pw-{round}")
        };
        let new_pw = format!("rotated-pw-{}", round + 1);

        let barrier = Arc::new(Barrier::new(2));
        let b1 = barrier.clone();
        let b2 = barrier.clone();

        let addr_a = replica_a.admin_addr;
        let addr_b = replica_b.admin_addr;
        let cookie_hdr = admin_cookie_hdr.clone();
        let csrf = admin_csrf.clone();

        // Refresh admin session if previous round rotated admin's password.
        let (round_cookie_hdr, round_csrf) = if round == 0 {
            (cookie_hdr, csrf)
        } else {
            let (c, cf, _) = login(addr_a, "admin", &old_pw).await;
            (format!("__Host-0x0={c}"), cf)
        };

        let patch_fut = async move {
            b1.wait().await;
            send_raw(
                addr_a,
                "PATCH",
                &format!("/api/v1/accounts/{admin_id}"),
                &[
                    ("Host", STAFF_HOST),
                    ("Origin", STAFF_ORIGIN),
                    ("Content-Type", "application/json"),
                    ("Cookie", &round_cookie_hdr),
                    ("X-CSRF-Token", &round_csrf),
                ],
                format!(r#"{{"password":"{new_pw}"}}"#).as_bytes(),
            )
            .await
        };

        let login_fut = async move {
            b2.wait().await;
            send_raw(
                addr_b,
                "POST",
                "/api/v1/sessions",
                &[
                    ("Host", STAFF_HOST),
                    ("Origin", STAFF_ORIGIN),
                    ("Content-Type", "application/json"),
                ],
                format!(r#"{{"name":"admin","password":"{old_pw}"}}"#).as_bytes(),
            )
            .await
        };

        let (patch_resp, login_resp) = tokio::join!(patch_fut, login_fut);
        assert_eq!(patch_resp.status, 200);
        if login_resp.status == 201 {
            cookies_from_old_pw.push(extract_session_cookie(&login_resp));
        } else {
            assert_eq!(login_resp.status, 401);
        }
    }

    // Every session issued before or during the password change MUST be unusable afterward!
    for stale_cookie in cookies_from_old_pw {
        let hdr = format!("__Host-0x0={stale_cookie}");
        let me = send_raw(
            replica_b.admin_addr,
            "GET",
            "/api/v1/me",
            &[("Host", STAFF_HOST), ("Cookie", &hdr)],
            b"",
        )
        .await;
        assert_eq!(me.status, 401, "stale session from old password worked!");
    }

    // Deterministic FOR UPDATE revision race:
    // Lock the account row FOR UPDATE before login starts, let login read snapshot rev
    // and complete Argon2id hashing, then bump auth_revision and commit.
    sqlx::query("TRUNCATE fhost.rate_windows, fhost.rate_leases")
        .execute(&pool)
        .await
        .unwrap();

    let sessions_before: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.staff_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();

    let mut blocker = pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM fhost.staff_accounts WHERE id = $1 FOR UPDATE")
        .bind(admin_id)
        .fetch_one(&mut *blocker)
        .await
        .unwrap();

    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    let login_task = tokio::spawn({
        let staff = Staff::new(pool.clone());
        let limiter = limiter.clone();
        async move {
            staff
                .login(
                    &limiter,
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
                    "admin",
                    Secret::new("rotated-pw-5".into()),
                )
                .await
        }
    });

    // Wait until login_task has completed Argon2id and is blocked on blocker_pid's FOR UPDATE lock.
    timeout(WAIT, async {
        loop {
            assert!(
                !login_task.is_finished(),
                "login_task exited before reaching FOR UPDATE"
            );
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM pg_stat_activity
                    WHERE datname = current_database()
                      AND $1 = ANY(pg_blocking_pids(pid))
                )",
            )
            .bind(blocker_pid)
            .fetch_one(&pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    sqlx::query("UPDATE fhost.staff_accounts SET auth_revision = auth_revision + 1 WHERE id = $1")
        .bind(admin_id)
        .execute(&mut *blocker)
        .await
        .unwrap();
    blocker.commit().await.unwrap();

    let race_result = login_task.await.unwrap();
    assert!(matches!(race_result, Err(StaffError::Unauthenticated)));
    let sessions_after: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.staff_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions_before, sessions_after);
}

#[sqlx::test]
async fn two_admins(pool: PgPool) {
    let staff = Staff::new(pool.clone());
    let admin_a_id = staff
        .bootstrap("admin_a", Secret::new("password-a-123".into()))
        .await
        .unwrap();

    let replica_a = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;
    let replica_b = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;

    let (a_cookie, a_csrf, _) = login(replica_a.admin_addr, "admin_a", "password-a-123").await;
    let a_cookie_hdr = format!("__Host-0x0={a_cookie}");

    // Cannot disable or demote the sole remaining admin.
    let solo_disable = send_raw(
        replica_a.admin_addr,
        "PATCH",
        &format!("/api/v1/accounts/{admin_a_id}"),
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &a_cookie_hdr),
            ("X-CSRF-Token", &a_csrf),
        ],
        br#"{"enabled":false}"#,
    )
    .await;
    assert_eq!(solo_disable.status, 409);

    let solo_demote = send_raw(
        replica_a.admin_addr,
        "PATCH",
        &format!("/api/v1/accounts/{admin_a_id}"),
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &a_cookie_hdr),
            ("X-CSRF-Token", &a_csrf),
        ],
        br#"{"role":"moderator"}"#,
    )
    .await;
    assert_eq!(solo_demote.status, 409);

    // Provision admin_b.
    let create_b = send_raw(
        replica_a.admin_addr,
        "POST",
        "/api/v1/accounts",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &a_cookie_hdr),
            ("X-CSRF-Token", &a_csrf),
        ],
        br#"{"name":"admin_b","role":"admin","password":"password-b-123"}"#,
    )
    .await;
    assert_eq!(create_b.status, 201);
    let admin_b_id = Uuid::parse_str(create_b.json()["id"].as_str().unwrap()).unwrap();
    let (b_cookie, b_csrf, _) = login(replica_b.admin_addr, "admin_b", "password-b-123").await;
    let b_cookie_hdr = format!("__Host-0x0={b_cookie}");

    // Admin A tries to disable B on replica_a while Admin B tries to demote A on replica_b simultaneously.
    let barrier = Arc::new(Barrier::new(2));
    let bar_a = barrier.clone();
    let bar_b = barrier.clone();

    let (resp_a, resp_b) = tokio::join!(
        async {
            bar_a.wait().await;
            send_raw(
                replica_a.admin_addr,
                "PATCH",
                &format!("/api/v1/accounts/{admin_b_id}"),
                &[
                    ("Host", STAFF_HOST),
                    ("Origin", STAFF_ORIGIN),
                    ("Content-Type", "application/json"),
                    ("Cookie", &a_cookie_hdr),
                    ("X-CSRF-Token", &a_csrf),
                ],
                br#"{"enabled":false}"#,
            )
            .await
        },
        async {
            bar_b.wait().await;
            send_raw(
                replica_b.admin_addr,
                "PATCH",
                &format!("/api/v1/accounts/{admin_a_id}"),
                &[
                    ("Host", STAFF_HOST),
                    ("Origin", STAFF_ORIGIN),
                    ("Content-Type", "application/json"),
                    ("Cookie", &b_cookie_hdr),
                    ("X-CSRF-Token", &b_csrf),
                ],
                br#"{"role":"moderator"}"#,
            )
            .await
        }
    );

    match (resp_a.status, resp_b.status) {
        (200, 401 | 403 | 409) | (401 | 403 | 409, 200) => {}
        other => panic!("unexpected concurrent two_admins outcome: {other:?}"),
    }

    let enabled_admins: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_accounts WHERE role = 'admin' AND enabled = true",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(enabled_admins, 1, "exactly one enabled admin must remain");
}

#[sqlx::test]
async fn token_once(pool: PgPool) {
    let staff = Staff::new(pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();

    let replica_a = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;
    let replica_b = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;

    let (admin_cookie, admin_csrf, _) =
        login(replica_a.admin_addr, "admin", "admin-secret-pw").await;
    let admin_cookie_hdr = format!("__Host-0x0={admin_cookie}");

    let issued = send_raw(
        replica_a.admin_addr,
        "POST",
        "/api/v1/tokens",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin_cookie_hdr),
            ("X-CSRF-Token", &admin_csrf),
        ],
        br#"{"name":"ci-fetcher","scope":"fetch"}"#,
    )
    .await;
    assert_eq!(issued.status, 201);
    issued.assert_security_headers();
    let issued_json = issued.json();
    let token_id = Uuid::parse_str(issued_json["id"].as_str().unwrap()).unwrap();
    let token_secret = issued_json["token"].as_str().unwrap().to_string();
    assert!(token_secret.starts_with("0x0_"));
    assert_eq!(issued_json["scope"].as_str(), Some("fetch"));
    assert_eq!(issued_json["name"].as_str(), Some("ci-fetcher"));
    assert!(issued_json["revoked_at"].is_null());

    // Stored verifier in DB must not match the plaintext secret.
    let stored_hash: Vec<u8> =
        sqlx::query_scalar("SELECT verifier_hash FROM fhost.api_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_hash.len(), 32);
    assert_ne!(stored_hash.as_slice(), token_secret.as_bytes());

    // GET /tokens must never return the token secret or verifier_hash.
    let list = send_raw(
        replica_b.admin_addr,
        "GET",
        "/api/v1/tokens",
        &[("Host", STAFF_HOST), ("Cookie", &admin_cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(list.status, 200);
    let list_body = list.body_str();
    assert!(!list_body.contains(&token_secret));
    assert!(!list_body.contains("0x0_"));
    assert!(!list_body.contains("verifier_hash"));

    // Cross-use: fetch token cannot establish or authorize a staff session (Authorization or Cookie).
    let bearer_hdr = format!("Authorization: Bearer {token_secret}");
    let (_, bearer_val) = bearer_hdr.split_once(": ").unwrap();
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "GET",
            "/api/v1/me",
            &[("Host", STAFF_HOST), ("Authorization", bearer_val)],
            b"",
        )
        .await
        .status,
        401
    );
    let fake_cookie = format!("__Host-0x0={token_secret}");
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "GET",
            "/api/v1/me",
            &[("Host", STAFF_HOST), ("Cookie", &fake_cookie)],
            b"",
        )
        .await
        .status,
        401
    );

    // Query-string credentials are always rejected (401).
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "GET",
            &format!("/api/v1/me?token={token_secret}"),
            &[("Host", STAFF_HOST), ("Cookie", &admin_cookie_hdr)],
            b"",
        )
        .await
        .status,
        401
    );
    assert_eq!(
        send_raw(
            replica_b.admin_addr,
            "GET",
            &format!("/api/v1/accounts?token={token_secret}"),
            &[("Host", STAFF_HOST), ("Cookie", &admin_cookie_hdr)],
            b"",
        )
        .await
        .status,
        401
    );

    // Revoke token on replica_b, then check DB audit and revoked state.
    let revoke = send_raw(
        replica_b.admin_addr,
        "DELETE",
        &format!("/api/v1/tokens/{token_id}"),
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin_cookie_hdr),
            ("X-CSRF-Token", &admin_csrf),
        ],
        b"",
    )
    .await;
    assert_eq!(revoke.status, 200);

    let revoked_at: Option<sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM fhost.api_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(revoked_at.is_some());

    let audit_actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM fhost.staff_audit WHERE subject_id = $1 ORDER BY seq",
    )
    .bind(token_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit_actions,
        vec![
            AuditAction::TokenIssue.as_str(),
            AuditAction::TokenRevoke.as_str()
        ]
    );
}

#[sqlx::test]
async fn domain_interfaces_and_auth(pool: PgPool) {
    let staff = Staff::new(pool.clone());
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));

    staff
        .bootstrap("admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();

    let admin_login = staff
        .login(&limiter, ip, "Admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();
    let admin = admin_login.principal;

    for perm in [
        Permission::ReadSelf,
        Permission::ManageAccounts,
        Permission::ManageTokens,
        Permission::Moderate,
        Permission::Purge,
        Permission::ReleaseMalware,
        Permission::ReleaseHold,
    ] {
        assert_eq!(admin.require(perm), Ok(()));
    }

    let authed = staff
        .authenticate(Credential::Session(Secret::new(
            admin_login.session_secret.expose().to_owned(),
        )))
        .await
        .unwrap();
    assert_eq!(authed.account_id(), admin.account_id());
    assert_eq!(authed.role(), Role::Admin);

    let mod_acct = staff
        .create_account(
            &admin,
            "mod_user",
            Role::Moderator,
            Secret::new("mod-secret-pw".into()),
        )
        .await
        .unwrap();
    let mod_login = staff
        .login(
            &limiter,
            ip,
            "mod_user",
            Secret::new("mod-secret-pw".into()),
        )
        .await
        .unwrap();
    assert_eq!(mod_login.principal.account_id(), mod_acct.id);
    assert_eq!(mod_login.principal.require(Permission::ReadSelf), Ok(()));
    assert_eq!(mod_login.principal.require(Permission::Moderate), Ok(()));
    for forbidden in [
        Permission::ManageAccounts,
        Permission::ManageTokens,
        Permission::Purge,
        Permission::ReleaseMalware,
        Permission::ReleaseHold,
    ] {
        assert_eq!(
            mod_login.principal.require(forbidden),
            Err(StaffError::Forbidden)
        );
    }

    // Scoped fetch token: issue, verify_fetch, reject cross-use in authenticate, revoke, reject verify_fetch.
    let issued = staff
        .issue_token(&admin, "worker-fetch", TokenScope::Fetch)
        .await
        .unwrap();
    let bearer = issued.token.expose().to_owned();
    assert_eq!(staff.verify_fetch(&bearer).await, Ok(issued.summary.id));
    assert_eq!(
        staff
            .authenticate(Credential::Bearer(Secret::new(bearer.clone())))
            .await,
        Err(StaffError::Unauthenticated)
    );
    assert_eq!(
        staff
            .authenticate(Credential::Session(Secret::new(bearer.clone())))
            .await,
        Err(StaffError::Unauthenticated)
    );
    assert_eq!(
        staff
            .verify_fetch(admin_login.session_secret.expose())
            .await,
        Err(StaffError::Unauthenticated)
    );
    assert_eq!(
        staff.verify_fetch(&format!("Bearer {bearer}")).await,
        Err(StaffError::Unauthenticated)
    );

    staff.revoke_token(&admin, issued.summary.id).await.unwrap();
    assert_eq!(
        staff.verify_fetch(&bearer).await,
        Err(StaffError::Unauthenticated)
    );

    // Absent user and present user both respect the bounded Argon2id semaphore.
    let bounded = Staff::with_hash_concurrency(pool, 1);
    let _permit = bounded.acquire_hash_permit_for_test().await;
    assert_eq!(
        bounded
            .login(&limiter, ip, "admin", Secret::new("admin-secret-pw".into()))
            .await
            .unwrap_err(),
        StaffError::Busy
    );
    assert_eq!(
        bounded
            .login(&limiter, ip, "absent", Secret::new("some-secret-pw".into()))
            .await
            .unwrap_err(),
        StaffError::Busy
    );
}

#[sqlx::test]
async fn sql_and_error_redaction(pool: PgPool) {
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<String>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(buf));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let logs = Capture::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let pw_sentinel = "pw-sentinel-redaction-999";
    let ip_sentinel = "198.51.100.222";
    let ip: IpAddr = ip_sentinel.parse().unwrap();

    let staff = Staff::new(pool.clone());
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    staff
        .bootstrap("redact_admin", Secret::new(pw_sentinel.into()))
        .await
        .unwrap();

    let login = staff
        .login(
            &limiter,
            ip,
            "redact_admin",
            Secret::new(pw_sentinel.into()),
        )
        .await
        .unwrap();
    let session_sentinel = login.session_secret.expose().to_owned();
    let csrf_sentinel = login.principal.csrf_token().to_owned();
    let issued = staff
        .issue_token(&login.principal, "redact-tok", TokenScope::Fetch)
        .await
        .unwrap();
    let token_sentinel = issued.token.expose().to_owned();

    // Force a database failure during token revocation / authentication by closing a clone pool.
    let closed_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    closed_pool.close().await;
    let failing_staff = Staff::new(closed_pool);
    let fail_err = failing_staff
        .authenticate(Credential::Session(Secret::new(session_sentinel.clone())))
        .await
        .unwrap_err();
    let fail_err_text = format!("{fail_err} {fail_err:?}");
    assert!(!fail_err_text.contains(&session_sentinel));
    assert!(!fail_err_text.contains("SELECT"));
    assert!(!fail_err_text.contains("fhost"));

    let login_dbg = format!("{login:?}");
    assert!(!login_dbg.contains(&session_sentinel));
    assert!(!login_dbg.contains(&csrf_sentinel));
    assert!(!login_dbg.contains(pw_sentinel));

    let issued_dbg = format!("{issued:?}");
    assert!(!issued_dbg.contains(&token_sentinel));

    let captured = logs.0.lock().unwrap().clone();
    for sentinel in [
        pw_sentinel,
        &session_sentinel,
        &csrf_sentinel,
        &token_sentinel,
        ip_sentinel,
    ] {
        assert!(
            !captured.contains(sentinel),
            "tracing output leaked sentinel {sentinel}"
        );
    }
}

async fn attempt(addr: SocketAddr, ip: &str, name: &str, password: &str) -> RawResponse {
    send_raw(
        addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("X-Forwarded-For", ip),
        ],
        format!(r#"{{"name":"{name}","password":"{password}"}}"#).as_bytes(),
    )
    .await
}

/// Two replicas sharing one database, with the given client and account limits.
async fn limited_pair(pool: &PgPool, client: &str, account: &str) -> [Replica; 2] {
    let env = [
        ("ACCESS_TRUSTED_PROXIES", "127.0.0.0/8"),
        ("ACCESS_LOGIN_ATTEMPTS", client),
        ("ACCESS_ACCOUNT_LOGIN_ATTEMPTS", account),
    ];
    [
        spawn_replica(pool, Some(STAFF_ORIGIN), &env).await,
        spawn_replica(pool, Some(STAFF_ORIGIN), &env).await,
    ]
}

async fn bootstrapped(pool: &PgPool) -> Staff {
    let staff = Staff::new(pool.clone());
    staff
        .bootstrap("admin", Secret::new("initial-password".into()))
        .await
        .unwrap();
    staff
}

async fn charged_starts(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COALESCE(sum(starts), 0)::bigint FROM fhost.rate_windows")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn successful_logins_do_not_count(pool: PgPool) {
    bootstrapped(&pool).await;
    let replicas = limited_pair(&pool, "10", "10").await;
    for i in 0..25 {
        let response = attempt(
            replicas[i % 2].admin_addr,
            "198.51.100.1",
            "admin",
            "initial-password",
        )
        .await;
        assert_eq!(response.status, 201, "login {i}");
    }
    assert_eq!(charged_starts(&pool).await, 0);
}

#[sqlx::test]
async fn only_failures_throttle_and_successes_do_not_reset(pool: PgPool) {
    bootstrapped(&pool).await;
    // First the client bucket, then the account bucket, is the tight one.
    for (client, account) in [("3", "100"), ("100", "3")] {
        sqlx::query("TRUNCATE fhost.rate_windows")
            .execute(&pool)
            .await
            .unwrap();
        let replicas = limited_pair(&pool, client, account).await;
        // The client bucket holds the address still; the account bucket sees new ones.
        let address = |i: usize| match client {
            "3" => "198.51.100.2".to_owned(),
            _ => format!("198.51.100.{}", 10 + i),
        };
        for i in 0..3 {
            let failed = replicas[i % 2].admin_addr;
            let response = attempt(failed, &address(2 * i), "admin", "wrong-password").await;
            assert_eq!(response.status, 401, "{client}/{account} failure {i}");
            if i < 2 {
                let other = replicas[(i + 1) % 2].admin_addr;
                let response =
                    attempt(other, &address(2 * i + 1), "admin", "initial-password").await;
                assert_eq!(response.status, 201, "{client}/{account} success {i}");
            }
        }
        // Over the limit, the right password is refused too.
        for replica in &replicas {
            let response =
                attempt(replica.admin_addr, &address(9), "admin", "initial-password").await;
            assert_eq!(response.status, 429, "{client}/{account}");
            assert!(response.header("retry-after").is_some());
        }
    }
}

#[sqlx::test]
async fn concurrent_wrong_guesses_cannot_exceed_the_limit(pool: PgPool) {
    bootstrapped(&pool).await;
    let replicas = limited_pair(&pool, "4", "100").await;
    let guesses = (0..16).map(|i| {
        let addr = replicas[i % 2].admin_addr;
        tokio::spawn(async move {
            attempt(addr, "198.51.100.3", "admin", "wrong-password")
                .await
                .status
        })
    });
    let mut statuses = Vec::new();
    for guess in guesses.collect::<Vec<_>>() {
        statuses.push(guess.await.unwrap());
    }
    assert_eq!(statuses.iter().filter(|s| **s == 401).count(), 4);
    assert_eq!(statuses.iter().filter(|s| **s == 429).count(), 12);
}

#[sqlx::test]
async fn refused_logins_stay_charged_and_a_failed_refund_is_harmless(pool: PgPool) {
    let staff = bootstrapped(&pool).await;
    let limiter = Limiter::new(pool.clone(), LimitConfig::default());
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
    let login = async |name: &str, password: &str| {
        staff
            .login(&limiter, ip, name, Secret::new(password.into()))
            .await
    };

    login("admin", "initial-password").await.unwrap();
    assert_eq!(charged_starts(&pool).await, 0);

    // Client and account charges stay for a wrong password, an unknown and a disabled account.
    for (round, name, password) in [
        (1, "admin", "wrong-password"),
        (2, "absent", "initial-password"),
        (3, "admin", "initial-password"),
    ] {
        if round == 3 {
            sqlx::query("UPDATE fhost.staff_accounts SET enabled = false")
                .execute(&pool)
                .await
                .unwrap();
        }
        assert!(matches!(
            login(name, password).await,
            Err(StaffError::Unauthenticated)
        ));
        assert_eq!(charged_starts(&pool).await, 2 * round);
    }
    // A name no account can have is charged to the client only.
    assert!(login("not a name!", "initial-password").await.is_err());
    assert_eq!(charged_starts(&pool).await, 7);

    sqlx::query("UPDATE fhost.staff_accounts SET enabled = true")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION fhost.refuse_refund() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER refuse_refund BEFORE UPDATE ON fhost.rate_windows FOR EACH ROW
             WHEN (NEW.starts < OLD.starts) EXECUTE FUNCTION fhost.refuse_refund();",
    )
    .execute(&pool)
    .await
    .unwrap();
    login("admin", "initial-password").await.unwrap();
    assert_eq!(charged_starts(&pool).await, 9);
}

const NIL: &str = "00000000-0000-0000-0000-000000000000";

async fn read(addr: SocketAddr, path: &str, cookie: &str, tokens: &[&str]) -> RawResponse {
    let cookie = format!("__Host-0x0={cookie}");
    let mut headers = vec![("Host", STAFF_HOST), ("Cookie", cookie.as_str())];
    headers.extend(tokens.iter().map(|token| ("x-csrf-token", *token)));
    send_raw(addr, "GET", path, &headers, b"").await
}

#[sqlx::test]
async fn reads_check_a_presented_csrf_token(pool: PgPool) {
    Staff::new(pool.clone())
        .bootstrap("admin", Secret::new("admin-secret-pw".into()))
        .await
        .unwrap();
    let replica = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;
    let addr = replica.admin_addr;
    let (cookie, csrf, signed_in) = login(addr, "admin", "admin-secret-pw").await;
    let (_, other, _) = login(addr, "admin", "admin-secret-pw").await;

    let me = read(addr, "/api/v1/me", &cookie, &[]).await.json();
    assert_eq!(me["expires_at"], signed_in["expires_at"]);

    for path in [
        "/api/v1/me".to_owned(),
        "/api/v1/accounts".to_owned(),
        "/api/v1/tokens".to_owned(),
        "/api/v1/networks".to_owned(),
        format!("/api/v1/networks/{NIL}/links"),
        "/api/v1/files".to_owned(),
        "/api/v1/files?link=nope".to_owned(),
        format!("/api/v1/files/{NIL}"),
        format!("/api/v1/files/{NIL}/audit"),
        "/api/v1/audit".to_owned(),
        format!("/api/v1/purges/{NIL}"),
        "/api/v1/status".to_owned(),
    ] {
        let bare = read(addr, &path, &cookie, &[]).await.status;
        assert_ne!(bare, 401, "{path}");
        let right = read(addr, &path, &cookie, &[&csrf]).await.status;
        assert_eq!(right, bare, "{path}");
        for tokens in [&["wrong"][..], &[&csrf, &csrf], &[&other], &[""]] {
            let refused = read(addr, &path, &cookie, tokens).await;
            assert_eq!(refused.status, 401, "{path} with {} tokens", tokens.len());
            refused.assert_security_headers();
        }
    }

    let session = format!("__Host-0x0={cookie}");
    let mutation = send_raw(
        addr,
        "DELETE",
        "/api/v1/sessions/current",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &session),
            ("x-csrf-token", &other),
        ],
        b"",
    )
    .await;
    assert_eq!(mutation.status, 403);
}

#[sqlx::test]
async fn unknown_api_paths_answer_like_the_api(pool: PgPool) {
    let replica = spawn_replica(&pool, Some(STAFF_ORIGIN), &[]).await;
    let paths = [
        "/api",
        "/api/",
        "/api/foo",
        "/api/v2/me",
        "/api/v1",
        "/api/v1/",
        "/api/v1/nope",
    ];
    for path in paths {
        for method in ["GET", "POST"] {
            let headers = [
                ("Host", STAFF_HOST),
                ("Origin", STAFF_ORIGIN),
                ("Content-Type", "application/json"),
            ];
            let resp = send_raw(replica.admin_addr, method, path, &headers, b"{}").await;
            assert_eq!(resp.status, 404, "{method} {path}");
            assert_eq!(resp.json()["error"], "not found", "{method} {path}");
            resp.assert_security_headers();
            assert!(resp.header("content-security-policy").is_some(), "{path}");
        }
        let wrong = send_raw(
            replica.admin_addr,
            "GET",
            path,
            &[("Host", "evil.example")],
            b"",
        )
        .await;
        assert_eq!(wrong.status, 403, "wrong host on {path}");
        wrong.assert_security_headers();
    }
    drop(replica);

    let disabled = spawn_replica(&pool, None, &[]).await;
    for path in paths {
        let resp = send_raw(disabled.admin_addr, "GET", path, &[], b"").await;
        assert_eq!(resp.status, 404, "{path}");
        assert!(resp.body.is_empty(), "{path}");
    }
}
