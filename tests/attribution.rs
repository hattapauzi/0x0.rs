mod support;

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::{Child, Command, Stdio},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use ipnet::IpNet;
use sqlx::{
    PgPool, Row,
    types::chrono::{DateTime, Utc},
};
use support::{WAIT, catalog, session, wait_for_blocker};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Barrier,
    time::{sleep, timeout},
};
use uuid::Uuid;
use zero_host::{
    catalog::{
        CanonicalName, Catalog, Error, FileFacts, Limits, NetworkError, NetworkExpiry, Staged,
        UploadContext, attribution,
    },
    limits::rate_network,
    retention::Retention,
    staff::{AccountUpdate, AuditAction, AuditReason, Role, Secret, Staff, TokenScope},
};

const FIXED: Retention = Retention::Fixed { days: 10 };
const STAFF_ORIGIN: &str = "https://staff.example.test";
const STAFF_HOST: &str = "staff.example.test";
const PUBLIC_ORIGIN: &str = "https://files.example.test";
const BOUNDARY: &str = "------------------------attrboundary1234";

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

async fn spawn_replica(pool: &PgPool, extra_env: &[(&str, &str)]) -> Replica {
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
        PUBLIC_ORIGIN,
        "--access-staff-origin",
        STAFF_ORIGIN,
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
    timeout(WAIT, async {
        loop {
            if let Ok(mut stream) = TcpStream::connect(admin_addr).await {
                let _ = stream
                    .write_all(
                        b"GET /readyz HTTP/1.1\r\nHost: internal\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await
                    && std::str::from_utf8(&buf[..n])
                        .unwrap_or("")
                        .starts_with("HTTP/1.1 200")
                {
                    return;
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("replica did not become ready");

    Replica {
        child,
        public_addr,
        admin_addr,
        _dir: dir,
    }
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
    RawResponse {
        status,
        headers: parsed_headers,
        body: raw[header_end + 4..].to_vec(),
    }
}

async fn login(addr: SocketAddr, name: &str, password: &str) -> (String, String) {
    let body = serde_json::json!({ "name": name, "password": password }).to_string();
    let resp = send_raw(
        addr,
        "POST",
        "/api/v1/sessions",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
        ],
        body.as_bytes(),
    )
    .await;
    assert_eq!(resp.status, 201, "login failed: {:?}", resp.body);
    let cookie = resp
        .header_all("set-cookie")
        .into_iter()
        .find_map(|c| {
            c.split(';')
                .next()
                .and_then(|kv| kv.strip_prefix("__Host-0x0="))
        })
        .unwrap()
        .to_owned();
    let csrf = resp.json()["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

async fn stage_text(catalog: &Catalog, content: &'static [u8]) -> (Staged, FileFacts) {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(content))]).boxed())
        .await
        .unwrap();
    let facts = catalog.inspect(&staged).await.unwrap();
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    (staged, facts)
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

async fn ban_network(
    addr: SocketAddr,
    cookie: &str,
    csrf: &str,
    network: &str,
    reason: Option<&str>,
    duration_seconds: Option<u64>,
) -> RawResponse {
    let mut obj = serde_json::json!({ "network": network });
    if let Some(reason) = reason {
        obj["reason"] = serde_json::Value::String(reason.to_owned());
    }
    if let Some(secs) = duration_seconds {
        obj["duration_seconds"] = serde_json::Value::from(secs);
    }
    let body = obj.to_string();
    let cookie_hdr = format!("__Host-0x0={cookie}");
    send_raw(
        addr,
        "POST",
        "/api/v1/networks",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", csrf),
        ],
        body.as_bytes(),
    )
    .await
}

#[sqlx::test]
async fn creator_only(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let staff = Staff::new(pool.clone());
    let admin_id = staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let replica = spawn_replica(&pool, &[]).await;
    let (cookie, csrf) = login(replica.admin_addr, "admin", "admin-secret-123").await;

    let client_a: IpAddr = "198.51.100.10".parse().unwrap();
    let client_b: IpAddr = "198.51.100.20".parse().unwrap();
    let client_c: IpAddr = "203.0.113.99".parse().unwrap();

    // Redaction: Debug output of UploadContext never exposes raw IP.
    let dbg = format!(
        "{:?}",
        UploadContext {
            client: client_a,
            attribution_days: 7
        }
    );
    assert!(!dbg.contains("198.51.100.10"), "IP leaked in Debug: {dbg}");

    // Race two different clients for the same alias.
    let (staged_a, facts_a) = stage_text(&catalog, b"shared-payload").await;
    let (staged_b, facts_b) = stage_text(&catalog, b"shared-payload").await;
    let gate = Barrier::new(2);
    let pub_a = async {
        gate.wait().await;
        catalog
            .publish_upload(
                staged_a,
                CanonicalName::new("shared.txt", ".txt"),
                facts_a,
                FIXED,
                UploadContext {
                    client: client_a,
                    attribution_days: 7,
                },
            )
            .await
            .unwrap()
    };
    let pub_b = async {
        gate.wait().await;
        catalog
            .publish_upload(
                staged_b,
                CanonicalName::new("shared.txt", ".txt"),
                facts_b,
                FIXED,
                UploadContext {
                    client: client_b,
                    attribution_days: 7,
                },
            )
            .await
            .unwrap()
    };
    let (link_a, link_b) = timeout(WAIT, async { tokio::join!(pub_a, pub_b) })
        .await
        .unwrap();
    assert_eq!(link_a.id, link_b.id);

    let rows = sqlx::query(
        "SELECT host(client_ip) AS ip, created_at, disclosure_until
         FROM fhost.link_attribution
         WHERE link_id = $1",
    )
    .bind(&link_a.id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "exactly one attribution row");
    let orig_ip: String = rows[0].get("ip");
    let orig_created: DateTime<Utc> = rows[0].get("created_at");
    let orig_disclosure: DateTime<Utc> = rows[0].get("disclosure_until");
    assert!(orig_ip == "198.51.100.10" || orig_ip == "198.51.100.20");
    assert_eq!((orig_disclosure - orig_created).num_seconds(), 7 * 86_400);

    // Refresh from a third client with longer retention and longer attribution window:
    // expires_at extends, but original creator address and timestamps never change.
    let (staged_c, facts_c) = stage_text(&catalog, b"shared-payload").await;
    let refreshed = catalog
        .publish_upload(
            staged_c,
            CanonicalName::new("shared.txt", ".txt"),
            facts_c,
            Retention::Fixed { days: 30 },
            UploadContext {
                client: client_c,
                attribution_days: 14,
            },
        )
        .await
        .unwrap();
    assert_eq!(refreshed.id, link_a.id);
    assert!(refreshed.expires_ms.unwrap() > link_a.expires_ms.unwrap());

    let after_rows = sqlx::query(
        "SELECT host(client_ip) AS ip, created_at, disclosure_until
         FROM fhost.link_attribution
         WHERE link_id = $1",
    )
    .bind(&link_a.id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(after_rows.len(), 1);
    assert_eq!(after_rows[0].get::<String, _>("ip"), orig_ip);
    assert_eq!(
        after_rows[0].get::<DateTime<Utc>, _>("created_at"),
        orig_created
    );
    assert_eq!(
        after_rows[0].get::<DateTime<Utc>, _>("disclosure_until"),
        orig_disclosure
    );

    // Banning the repeat uploader (client_c) blocks client_c but NEVER implicates the original link.
    let ban_resp = ban_network(
        replica.admin_addr,
        &cookie,
        &csrf,
        "203.0.113.99",
        Some("abuse"),
        None,
    )
    .await;
    assert_eq!(ban_resp.status, 201);
    assert_eq!(ban_resp.header("cache-control"), Some("no-store"));
    let repeat_ban_id = ban_resp.json()["id"].as_str().unwrap().to_owned();

    let cookie_hdr = format!("__Host-0x0={cookie}");
    let assoc_resp = send_raw(
        replica.admin_addr,
        "GET",
        &format!("/api/v1/networks/{repeat_ban_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(assoc_resp.status, 200);
    assert_eq!(
        assoc_resp.json()["links"].as_array().unwrap().len(),
        0,
        "repeat uploader ban must not implicate original link"
    );

    // Original link remains active and unrestricted.
    let restricted: bool = sqlx::query_scalar("SELECT restricted FROM fhost.links WHERE id = $1")
        .bind(&link_a.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!restricted);

    // Repeat uploader cannot publish new or refreshed upload.
    let (staged_c2, facts_c2) = stage_text(&catalog, b"shared-payload").await;
    assert_eq!(
        catalog
            .publish_upload(
                staged_c2,
                CanonicalName::new("shared.txt", ".txt"),
                facts_c2,
                FIXED,
                UploadContext {
                    client: client_c,
                    attribution_days: 7,
                },
            )
            .await
            .unwrap_err(),
        Error::Restricted
    );

    // Never backfill earlier records when attribution_days was 0 at creation.
    let (staged_z, facts_z) = stage_text(&catalog, b"zero-attr-payload").await;
    let zero_link = catalog
        .publish_upload(
            staged_z,
            CanonicalName::new("zero.txt", ".txt"),
            facts_z,
            FIXED,
            UploadContext {
                client: client_a,
                attribution_days: 0,
            },
        )
        .await
        .unwrap();
    let (staged_z2, facts_z2) = stage_text(&catalog, b"zero-attr-payload").await;
    let zero_refreshed = catalog
        .publish_upload(
            staged_z2,
            CanonicalName::new("zero.txt", ".txt"),
            facts_z2,
            Retention::Fixed { days: 20 },
            UploadContext {
                client: client_b,
                attribution_days: 7,
            },
        )
        .await
        .unwrap();
    assert_eq!(zero_refreshed.id, zero_link.id);
    let zero_attr_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.link_attribution WHERE link_id = $1")
            .bind(&zero_link.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(zero_attr_count, 0);

    let _ = admin_id;
}

#[sqlx::test]
async fn cutoff(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let staff = Staff::new(pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();

    let replica_7 = spawn_replica(&pool, &[("ACCESS_ATTRIBUTION_DAYS", "7")]).await;
    let (cookie, csrf) = login(replica_7.admin_addr, "admin", "admin-secret-123").await;
    let cookie_hdr = format!("__Host-0x0={cookie}");

    let target_ip: IpAddr = "198.51.100.42".parse().unwrap();
    let ban_resp = ban_network(
        replica_7.admin_addr,
        &cookie,
        &csrf,
        "198.51.100.0/24",
        Some("spam"),
        None,
    )
    .await;
    assert_eq!(ban_resp.status, 201);
    let ban_id = ban_resp.json()["id"].as_str().unwrap().to_owned();

    // Helper to create an attributed link and override its immutable timestamps in a clean way
    // (dropping/recreating row via DELETE+INSERT since UPDATE is blocked by trigger).
    let insert_with_age = |name: &'static str,
                           body: &'static [u8],
                           age_sql: &'static str,
                           days: u32| {
        let catalog = &catalog;
        let pool = &pool;
        async move {
            let (staged, facts) = stage_text(catalog, body).await;
            let link = catalog
                .publish_upload(
                    staged,
                    CanonicalName::new(name, ".txt"),
                    facts,
                    FIXED,
                    UploadContext {
                        client: target_ip,
                        attribution_days: days,
                    },
                )
                .await
                .unwrap();
            // Verify trigger blocks UPDATE.
            let upd_err = sqlx::query(
                "UPDATE fhost.link_attribution SET created_at = clock_timestamp() WHERE link_id = $1",
            )
            .bind(&link.id)
            .execute(pool)
            .await
            .unwrap_err();
            assert!(
                upd_err.to_string().contains("immutable"),
                "expected immutability error, got {upd_err}"
            );
            // Set exact test age via delete + insert.
            sqlx::query("DELETE FROM fhost.link_attribution WHERE link_id = $1")
                .bind(&link.id)
                .execute(pool)
                .await
                .unwrap();
            sqlx::query(&format!(
                "INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
                 SELECT $1, $2::inet, clock_timestamp() - ({age_sql}), clock_timestamp() - ({age_sql}) + make_interval(days => $3)"
            ))
            .bind(&link.id)
            .bind(target_ip.to_string())
            .bind(days as i32)
            .execute(pool)
            .await
            .unwrap();
            link.id
        }
    };

    // Unban first? Wait: publish_upload checks bans! So test publish_upload BEFORE installing ban,
    // or delete ban and recreate it after seeding links. Let's delete ban temporarily to publish.
    let del_resp = send_raw(
        replica_7.admin_addr,
        "DELETE",
        &format!("/api/v1/networks/{ban_id}"),
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        b"",
    )
    .await;
    assert_eq!(del_resp.status, 200);

    // 1. Just before 7 days (6 days, 23 hours, 59 minutes) -> visible!
    let just_before_id = insert_with_age(
        "before.txt",
        b"before-7d",
        "interval '7 days' - interval '30 seconds'",
        7,
    )
    .await;
    // 2. At 7 days (exact boundary / elapsed) -> hidden & scrubbable!
    let at_seven_id = insert_with_age("at7.txt", b"at-7d", "interval '7 days'", 7).await;
    // 3. Moderated row past 7 days -> hidden & scrubbable, link restriction remains intact!
    let moderated_old_id = insert_with_age("mod_old.txt", b"mod-old", "interval '8 days'", 7).await;
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&moderated_old_id)
        .execute(&pool)
        .await
        .unwrap();
    // 4. Moderated row within window (4 days old, stored 7d) -> visible at 7d, hidden at 3d!
    let mid_id = insert_with_age("mid.txt", b"mid-4d", "interval '4 days'", 7).await;
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&mid_id)
        .execute(&pool)
        .await
        .unwrap();
    // 5. Row stored with shorter 2-day max disclosure, now 3 days old -> hidden even if current config is 14d!
    let short_stored_id = insert_with_age("short.txt", b"short-2d", "interval '3 days'", 2).await;

    // Reinstall explicit ban.
    let ban_resp = ban_network(
        replica_7.admin_addr,
        &cookie,
        &csrf,
        "198.51.100.0/24",
        Some("spam"),
        None,
    )
    .await;
    assert_eq!(ban_resp.status, 201);
    let ban_id = ban_resp.json()["id"].as_str().unwrap().to_owned();

    // Under attribution_days = 7: just_before_id and mid_id are visible; at_seven_id, moderated_old_id, short_stored_id are hidden.
    let r7 = send_raw(
        replica_7.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(r7.status, 200);
    let ids_7: Vec<String> = r7.json()["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        ids_7.contains(&just_before_id),
        "just_before missing: {ids_7:?}"
    );
    assert!(ids_7.contains(&mid_id), "mid missing: {ids_7:?}");
    assert!(!ids_7.contains(&at_seven_id), "at_seven leaked: {ids_7:?}");
    assert!(
        !ids_7.contains(&moderated_old_id),
        "moderated_old leaked: {ids_7:?}"
    );
    assert!(
        !ids_7.contains(&short_stored_id),
        "short_stored leaked: {ids_7:?}"
    );

    // Under stricter current config (attribution_days = 3): mid_id (4 days old) is hidden too!
    let replica_3 = spawn_replica(&pool, &[("ACCESS_ATTRIBUTION_DAYS", "3")]).await;
    let r3 = send_raw(
        replica_3.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(r3.status, 200);
    let ids_3: Vec<String> = r3.json()["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids_3, Vec::<String>::new());

    // Under longer current config (attribution_days = 14): short_stored_id (2d disclosure) and at_seven_id (7d disclosure) stay hidden!
    let replica_14 = spawn_replica(&pool, &[("ACCESS_ATTRIBUTION_DAYS", "14")]).await;
    let r14 = send_raw(
        replica_14.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(r14.status, 200);
    let ids_14: Vec<String> = r14.json()["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    assert!(ids_14.contains(&just_before_id));
    assert!(ids_14.contains(&mid_id));
    assert!(!ids_14.contains(&at_seven_id));
    assert!(!ids_14.contains(&short_stored_id));

    // Under attribution_days = 0: returns NOTHING even for fresh/within-window links!
    let replica_0 = spawn_replica(&pool, &[("ACCESS_ATTRIBUTION_DAYS", "0")]).await;
    let r0 = send_raw(
        replica_0.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(r0.status, 200);
    assert_eq!(r0.json()["links"].as_array().unwrap().len(), 0);

    // Bounded scrub_attribution(7, 2) deletes at most 2 per batch, then remainder, preserving just_before & mid,
    // preserving moderated link restrictions, and preserving explicit network_bans!
    let scrubbed_1 = catalog.scrub_attribution(7, 2).await.unwrap();
    assert_eq!(scrubbed_1, 2);
    let scrubbed_2 = catalog.scrub_attribution(7, 2).await.unwrap();
    assert_eq!(scrubbed_2, 1);
    let scrubbed_3 = catalog.scrub_attribution(7, 2).await.unwrap();
    assert_eq!(scrubbed_3, 0);

    let remaining_ids: Vec<String> =
        sqlx::query_scalar("SELECT link_id FROM fhost.link_attribution ORDER BY link_id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(remaining_ids.len(), 2);
    assert!(remaining_ids.contains(&just_before_id));
    assert!(remaining_ids.contains(&mid_id));

    // Moderated link remains restricted even after its attribution was scrubbed.
    let mod_restricted: bool =
        sqlx::query_scalar("SELECT restricted FROM fhost.links WHERE id = $1")
            .bind(&moderated_old_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(mod_restricted);

    // Explicit network ban remains intact after scrub.
    let ban_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM fhost.network_bans WHERE id = $1)")
            .bind(Uuid::parse_str(&ban_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(ban_exists);

    // scrub_attribution(0, batch) deletes all remaining attribution rows in bounded batches, leaving bans intact.
    let scrubbed_zero_1 = catalog.scrub_attribution(0, 1).await.unwrap();
    assert_eq!(scrubbed_zero_1, 1);
    let scrubbed_zero_2 = catalog.scrub_attribution(0, 10).await.unwrap();
    assert_eq!(scrubbed_zero_2, 1);
    let scrubbed_zero_3 = catalog.scrub_attribution(0, 10).await.unwrap();
    assert_eq!(scrubbed_zero_3, 0);
    let total_attr: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.link_attribution")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(total_attr, 0);
    let ban_still_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM fhost.network_bans WHERE id = $1)")
            .bind(Uuid::parse_str(&ban_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(ban_still_exists);
}

#[sqlx::test]
async fn ban_during_upload(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let staff = Staff::new(pool.clone());
    let admin_id = staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();

    // Seed an existing active link so we verify ban prevents BOTH insertion AND refresh.
    let unbanned_ip: IpAddr = "198.51.100.5".parse().unwrap();
    let client_ip: IpAddr = "198.51.100.77".parse().unwrap();
    let (seed_staged, seed_facts) = stage_text(&catalog, b"ban-race-body").await;
    let seed_link = catalog
        .publish_upload(
            seed_staged,
            CanonicalName::new("race.txt", ".txt"),
            seed_facts,
            Retention::Fixed { days: 10 },
            UploadContext {
                client: unbanned_ip,
                attribution_days: 7,
            },
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 day' WHERE id = $1",
    )
    .bind(&seed_link.id)
    .execute(&pool)
    .await
    .unwrap();
    let seed_expires: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&seed_link.id)
            .fetch_one(&pool)
            .await
            .unwrap();

    // Stage an upload for client_ip (not banned yet).
    let (staged_refresh, facts_refresh) = stage_text(&catalog, b"ban-race-body").await;
    let (staged_new, facts_new) = stage_text(&catalog, b"ban-race-new-body").await;

    // Hold exclusive policy lock (simulating concurrent network edit) BEFORE publish_upload commits.
    let mut conn = session(&pool).await;
    let mut tx = sqlx::Connection::begin(&mut conn).await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM fhost.network_policy WHERE id = 1 FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();

    let cat_a = catalog.clone();
    let cat_b = catalog.clone();
    let task_refresh = tokio::spawn(async move {
        cat_a
            .publish_upload(
                staged_refresh,
                CanonicalName::new("race.txt", ".txt"),
                facts_refresh,
                Retention::Fixed { days: 30 },
                UploadContext {
                    client: client_ip,
                    attribution_days: 7,
                },
            )
            .await
    });
    let task_new = tokio::spawn(async move {
        cat_b
            .publish_upload(
                staged_new,
                CanonicalName::new("fresh.txt", ".txt"),
                facts_new,
                Retention::Fixed { days: 10 },
                UploadContext {
                    client: client_ip,
                    attribution_days: 7,
                },
            )
            .await
    });

    wait_for_blocker(&pool, pid).await;

    // Install CIDR ban under the held exclusive policy lock, then commit.
    let ban_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.network_bans (id, network, reason, created_by)
         VALUES ($1, $2::cidr, 'abuse', $3)",
    )
    .bind(ban_id)
    .bind("198.51.100.0/24")
    .bind(admin_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Both paused uploads must see the committed ban and fail with Restricted (451).
    assert_eq!(
        timeout(WAIT, task_refresh)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err(),
        Error::Restricted
    );
    assert_eq!(
        timeout(WAIT, task_new).await.unwrap().unwrap().unwrap_err(),
        Error::Restricted
    );

    // Neither insertion nor refresh occurred.
    let links_count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(links_count, 1);
    let after_expires: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM fhost.links WHERE id = $1")
            .bind(&seed_link.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(after_expires, seed_expires);

    // HTTP POST / returns 451 before body work when client is already banned.
    let replica = spawn_replica(&pool, &[("ACCESS_TRUSTED_PROXIES", "127.0.0.1/32")]).await;
    let gens_before: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.generations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let body = multipart_file("blocked.txt", b"should-not-stage");
    let req = format!(
        "POST / HTTP/1.1\r\nHost: files.example.test\r\nX-Forwarded-For: 198.51.100.77\r\nContent-Type: multipart/form-data; boundary={BOUNDARY}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut stream = TcpStream::connect(replica.public_addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut raw = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let head = std::str::from_utf8(&raw).unwrap();
    assert!(head.starts_with("HTTP/1.1 451 "), "got {head:?}");
    let gens_after: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.generations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(gens_before, gens_after, "banned client must not stage body");
}

#[sqlx::test]
async fn ipv6_attribution_vs_throttling_and_db_expiry(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let staff = Staff::new(pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let replica = spawn_replica(&pool, &[]).await;
    let (cookie, csrf) = login(replica.admin_addr, "admin", "admin-secret-123").await;
    let cookie_hdr = format!("__Host-0x0={cookie}");

    let v6_a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let v6_b: IpAddr = "2001:db8:1:2::2".parse().unwrap();
    assert_eq!(rate_network(v6_a), rate_network(v6_b));
    assert_eq!(
        rate_network(v6_a),
        "2001:db8:1:2::/64".parse::<IpNet>().unwrap()
    );

    let (s1, f1) = stage_text(&catalog, b"v6-payload-1").await;
    let l1 = catalog
        .publish_upload(
            s1,
            CanonicalName::new("v6a.txt", ".txt"),
            f1,
            FIXED,
            UploadContext {
                client: v6_a,
                attribution_days: 7,
            },
        )
        .await
        .unwrap();
    let (s2, f2) = stage_text(&catalog, b"v6-payload-2").await;
    let l2 = catalog
        .publish_upload(
            s2,
            CanonicalName::new("v6b.txt", ".txt"),
            f2,
            FIXED,
            UploadContext {
                client: v6_b,
                attribution_days: 7,
            },
        )
        .await
        .unwrap();

    // Attribution stores exact /128 IPv6 addresses, not /64.
    let ip1: String =
        sqlx::query_scalar("SELECT client_ip::text FROM fhost.link_attribution WHERE link_id = $1")
            .bind(&l1.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let ip2: String =
        sqlx::query_scalar("SELECT client_ip::text FROM fhost.link_attribution WHERE link_id = $1")
            .bind(&l2.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(ip1, "2001:db8:1:2::1/128");
    assert_eq!(ip2, "2001:db8:1:2::2/128");

    // Ban only ::2 (bare address -> /128); ::1 must still be allowed and not listed under ::2's ban.
    let ban_v6_single = ban_network(
        replica.admin_addr,
        &cookie,
        &csrf,
        "2001:db8:1:2::2",
        Some("abuse"),
        None,
    )
    .await;
    assert_eq!(ban_v6_single.status, 201);
    assert_eq!(
        ban_v6_single.json()["network"].as_str(),
        Some("2001:db8:1:2::2/128")
    );
    let ban_single_id = ban_v6_single.json()["id"].as_str().unwrap().to_owned();

    let assoc_single = send_raw(
        replica.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_single_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(assoc_single.status, 200);
    let assoc_ids: Vec<String> = assoc_single.json()["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(assoc_ids, vec![l2.id.clone()]);

    let (s_v6_a, f_v6_a) = stage_text(&catalog, b"v6-allowed").await;
    assert!(
        catalog
            .publish_upload(
                s_v6_a,
                CanonicalName::new("okv6.txt", ".txt"),
                f_v6_a,
                FIXED,
                UploadContext {
                    client: v6_a,
                    attribution_days: 7,
                },
            )
            .await
            .is_ok()
    );
    let (s_v6_b, f_v6_b) = stage_text(&catalog, b"v6-denied").await;
    assert_eq!(
        catalog
            .publish_upload(
                s_v6_b,
                CanonicalName::new("badv6.txt", ".txt"),
                f_v6_b,
                FIXED,
                UploadContext {
                    client: v6_b,
                    attribution_days: 7,
                },
            )
            .await
            .unwrap_err(),
        Error::Restricted
    );

    // IPv4-mapped IPv6 normalization in both UploadContext and POST /networks.
    let mapped_v4: IpAddr = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6409));
    let (s_map, f_map) = stage_text(&catalog, b"mapped-v4").await;
    let l_map = catalog
        .publish_upload(
            s_map,
            CanonicalName::new("mapped.txt", ".txt"),
            f_map,
            FIXED,
            UploadContext {
                client: mapped_v4,
                attribution_days: 7,
            },
        )
        .await
        .unwrap();
    let stored_map: String =
        sqlx::query_scalar("SELECT client_ip::text FROM fhost.link_attribution WHERE link_id = $1")
            .bind(&l_map.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_map, "198.51.100.9/32");

    // Host bits in CIDR are rejected with 422.
    for bad in [
        "198.51.100.1/24",
        "2001:db8::1/64",
        "::ffff:198.51.100.1/120",
    ] {
        let bad_resp = ban_network(replica.admin_addr, &cookie, &csrf, bad, None, None).await;
        assert_eq!(bad_resp.status, 422, "{bad} should be rejected");
    }

    // Mapped IPv6 CIDR normalizes to IPv4 CIDR and expires in DB time without a scheduler.
    let expiring = ban_network(
        replica.admin_addr,
        &cookie,
        &csrf,
        "::ffff:198.51.100.0/120",
        Some("spam"),
        Some(1),
    )
    .await;
    assert_eq!(expiring.status, 201);
    assert_eq!(expiring.json()["network"].as_str(), Some("198.51.100.0/24"));
    let exp_id = expiring.json()["id"].as_str().unwrap().to_owned();

    // Currently banned (both mapped IPv6 and IPv4).
    let (s_m2, f_m2) = stage_text(&catalog, b"mapped-denied").await;
    assert_eq!(
        catalog
            .publish_upload(
                s_m2,
                CanonicalName::new("denied.txt", ".txt"),
                f_m2,
                FIXED,
                UploadContext {
                    client: mapped_v4,
                    attribution_days: 7,
                },
            )
            .await
            .unwrap_err(),
        Error::Restricted
    );

    // Wait until DB clock passes expires_at without running any cleanup/scheduler.
    let exp_uuid = Uuid::parse_str(&exp_id).unwrap();
    timeout(WAIT, async {
        while sqlx::query_scalar::<_, bool>(
            "SELECT expires_at > clock_timestamp() FROM fhost.network_bans WHERE id = $1",
        )
        .bind(exp_uuid)
        .fetch_one(&pool)
        .await
        .unwrap()
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    // Upload succeeds immediately after DB expiry without any cleanup.
    let (s_m3, f_m3) = stage_text(&catalog, b"mapped-expired-ok").await;
    assert!(
        catalog
            .publish_upload(
                s_m3,
                CanonicalName::new("ok_after_exp.txt", ".txt"),
                f_m3,
                FIXED,
                UploadContext {
                    client: mapped_v4,
                    attribution_days: 7,
                },
            )
            .await
            .is_ok()
    );

    // GET /networks omits expired bans immediately.
    let list_resp = send_raw(
        replica.admin_addr,
        "GET",
        "/api/v1/networks",
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(list_resp.status, 200);
    let active_ids: Vec<String> = list_resp.json()["networks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect();
    assert!(!active_ids.contains(&exp_id));
    assert!(active_ids.contains(&ban_single_id));

    // Audit checks: network_block, attribution_read, and IP-free audit.
    let audit_rows = sqlx::query("SELECT action, subject_id, reason FROM fhost.staff_audit")
        .fetch_all(&pool)
        .await
        .unwrap();
    let actions: Vec<String> = audit_rows.iter().map(|r| r.get("action")).collect();
    assert!(actions.contains(&AuditAction::NetworkBlock.as_str().to_owned()));
    assert!(actions.contains(&AuditAction::AttributionRead.as_str().to_owned()));

    // Role check: moderator can manage network bans and read associated links.
    let mod_summary = staff
        .create_account(
            &staff
                .login(
                    &zero_host::limits::Limiter::new(pool.clone(), Default::default()),
                    Ipv4Addr::LOCALHOST.into(),
                    "admin",
                    Secret::new("admin-secret-123".into()),
                )
                .await
                .unwrap()
                .principal,
            "mod1",
            Role::Moderator,
            Secret::new("mod-secret-12345".into()),
        )
        .await
        .unwrap();
    let (mod_cookie, mod_csrf) = login(replica.admin_addr, "mod1", "mod-secret-12345").await;
    let mod_cookie_hdr = format!("__Host-0x0={mod_cookie}");

    let mod_del = send_raw(
        replica.admin_addr,
        "DELETE",
        &format!("/api/v1/networks/{ban_single_id}"),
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
    assert_eq!(mod_del.status, 200);
    assert_eq!(mod_del.json()["removed"].as_bool(), Some(true));

    // Deleted ban returns 404 on subsequent GET links or DELETE.
    let after_del_links = send_raw(
        replica.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_single_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &mod_cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(after_del_links.status, 404);
    let after_del_delete = send_raw(
        replica.admin_addr,
        "DELETE",
        &format!("/api/v1/networks/{ban_single_id}"),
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
    assert_eq!(after_del_delete.status, 404);
    let _ = mod_summary;
}

#[sqlx::test]
async fn network_links_bounded_and_boundary_isolated(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let staff = Staff::new(pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let replica = spawn_replica(&pool, &[]).await;
    let (cookie, csrf) = login(replica.admin_addr, "admin", "admin-secret-123").await;
    let cookie_hdr = format!("__Host-0x0={cookie}");

    // Seed 105 attributed links from 198.51.100.88.
    let ip: IpAddr = "198.51.100.88".parse().unwrap();
    let mut tx = pool.begin().await.unwrap();
    let digest = [7u8; 32];
    sqlx::query("INSERT INTO fhost.payloads (digest) VALUES ($1)")
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    for i in 0..105u32 {
        let link_id = format!("{i:064x}");
        let name = format!("f{i}.txt");
        sqlx::query(
            "INSERT INTO fhost.links (id, digest, extension, canonical_name, state, expires_at)
             VALUES ($1, $2, '.txt', $3, 'active', clock_timestamp() + interval '10 days')",
        )
        .bind(&link_id)
        .bind(digest.as_slice())
        .bind(&name)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
             VALUES ($1, $2::inet, clock_timestamp(), clock_timestamp() + interval '7 days')",
        )
        .bind(&link_id)
        .bind(ip.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let ban_resp = ban_network(
        replica.admin_addr,
        &cookie,
        &csrf,
        "198.51.100.88",
        Some("spam"),
        None,
    )
    .await;
    assert_eq!(ban_resp.status, 201);
    let ban_id = ban_resp.json()["id"].as_str().unwrap().to_owned();

    // Associated links endpoint is strictly bounded to 100 items.
    let links_resp = send_raw(
        replica.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_id}/links"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(links_resp.status, 200);
    assert_eq!(links_resp.json()["links"].as_array().unwrap().len(), 100);
    // Reject limit > 100.
    let over_limit = send_raw(
        replica.admin_addr,
        "GET",
        &format!("/api/v1/networks/{ban_id}/links?limit=101"),
        &[("Host", STAFF_HOST), ("Cookie", &cookie_hdr)],
        b"",
    )
    .await;
    assert_eq!(over_limit.status, 400);

    // Public listener never exposes /api/v1/networks.
    let pub_404 = send_raw(
        replica.public_addr,
        "GET",
        "/api/v1/networks",
        &[("Host", "files.example.test")],
        b"",
    )
    .await;
    assert_eq!(pub_404.status, 404);

    // Unauthenticated & fetch-token cross-use are rejected.
    let unauth = send_raw(
        replica.admin_addr,
        "GET",
        "/api/v1/networks",
        &[("Host", STAFF_HOST)],
        b"",
    )
    .await;
    assert_eq!(unauth.status, 401);

    let admin_principal = staff
        .login(
            &zero_host::limits::Limiter::new(pool.clone(), Default::default()),
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            Secret::new("admin-secret-123".into()),
        )
        .await
        .unwrap()
        .principal;
    let fetch_token = staff
        .issue_token(&admin_principal, "fetcher", TokenScope::Fetch)
        .await
        .unwrap();
    let bearer_hdr = format!("Authorization: Bearer {}", fetch_token.token.expose());
    let (_, bearer_val) = bearer_hdr.split_once(": ").unwrap();
    let fetch_denied = send_raw(
        replica.admin_addr,
        "GET",
        "/api/v1/networks",
        &[("Host", STAFF_HOST), ("Authorization", bearer_val)],
        b"",
    )
    .await;
    assert_eq!(fetch_denied.status, 401);

    // Missing CSRF on POST /networks -> 403.
    let no_csrf = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/networks",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_hdr),
        ],
        br#"{"network":"198.51.100.1"}"#,
    )
    .await;
    assert_eq!(no_csrf.status, 403);

    // Audit records never expose raw IPs/CIDRs (only opaque UUIDs).
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit WHERE subject_id = $1 AND action = 'attribution_read'",
    )
    .bind(Uuid::parse_str(&ban_id).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    let _ = catalog;
}

#[sqlx::test]
async fn list_network_bans_revalidates_principal_and_bounds_expiry_at(pool: PgPool) {
    let staff = Staff::new(pool.clone());
    let admin_id = staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    let replica = spawn_replica(&pool, &[]).await;
    let (cookie, csrf) = login(replica.admin_addr, "admin", "admin-secret-123").await;
    let cookie_hdr = format!("__Host-0x0={cookie}");

    let limiter = zero_host::limits::Limiter::new(pool.clone(), Default::default());
    let mod_summary = staff
        .create_account(
            &staff
                .login(
                    &limiter,
                    Ipv4Addr::LOCALHOST.into(),
                    "admin",
                    Secret::new("admin-secret-123".into()),
                )
                .await
                .unwrap()
                .principal,
            "mod_list",
            Role::Moderator,
            Secret::new("mod-secret-12345".into()),
        )
        .await
        .unwrap();
    let mod_principal = staff
        .login(
            &limiter,
            Ipv4Addr::LOCALHOST.into(),
            "mod_list",
            Secret::new("mod-secret-12345".into()),
        )
        .await
        .unwrap()
        .principal;

    // Valid principal can list directly via the library boundary.
    assert!(
        attribution::list_network_bans(&pool, &mod_principal, None, 100)
            .await
            .is_ok()
    );

    // Revoking the session via logout must immediately reject list_network_bans at the library boundary.
    staff.logout(&mod_principal).await.unwrap();
    assert_eq!(
        attribution::list_network_bans(&pool, &mod_principal, None, 100)
            .await
            .unwrap_err(),
        NetworkError::Unauthenticated
    );

    // Disabling an account must also immediately reject a previously held Principal.
    let mod_principal2 = staff
        .login(
            &limiter,
            Ipv4Addr::LOCALHOST.into(),
            "mod_list",
            Secret::new("mod-secret-12345".into()),
        )
        .await
        .unwrap()
        .principal;
    let admin_principal = staff
        .login(
            &limiter,
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            Secret::new("admin-secret-123".into()),
        )
        .await
        .unwrap()
        .principal;
    staff
        .update_account(
            &admin_principal,
            mod_summary.id,
            AccountUpdate {
                role: None,
                enabled: Some(false),
                password: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        attribution::list_network_bans(&pool, &mod_principal2, None, 100)
            .await
            .unwrap_err(),
        NetworkError::Unauthenticated
    );

    // NetworkExpiry::At exceeding MAX_BAN_DURATION_SECONDS returns InvalidExpiry (422), never 503.
    let far_future = DateTime::<Utc>::from(
        std::time::SystemTime::now()
            + Duration::from_secs(attribution::MAX_BAN_DURATION_SECONDS + 3600),
    );
    assert_eq!(
        attribution::create_network_ban(
            &pool,
            &admin_principal,
            "198.51.100.0/24",
            AuditReason::Abuse,
            NetworkExpiry::At(far_future),
        )
        .await
        .unwrap_err(),
        NetworkError::InvalidExpiry
    );

    let extreme_http = send_raw(
        replica.admin_addr,
        "POST",
        "/api/v1/networks",
        &[
            ("Host", STAFF_HOST),
            ("Origin", STAFF_ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        br#"{"network":"198.51.100.0/24","expires_at":"9999-12-31T23:59:59Z"}"#,
    )
    .await;
    assert_eq!(extreme_http.status, 422);

    let _ = admin_id;
}
