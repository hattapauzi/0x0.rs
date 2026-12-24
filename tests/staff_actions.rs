mod support;

use std::{
    net::SocketAddr,
    process::{Child, Command, Stdio},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use sqlx::{Connection, PgPool};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use uuid::Uuid;
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Limits, Link},
    retention::Retention,
    staff::{Role, Secret, Staff},
    storage::Store,
};

const WAIT: Duration = Duration::from_secs(15);
const ORIGIN: &str = "https://staff.example.test";
const HOST: &str = "staff.example.test";
const PASSWORD: &str = "staff-secret-password";

struct Replica {
    child: Child,
    public: SocketAddr,
    admin: SocketAddr,
}

impl Drop for Replica {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Shared storage and catalog so test-published bytes are visible to every replica.
struct Site {
    dir: tempfile::TempDir,
    catalog: Catalog,
    pool: PgPool,
}

impl Site {
    async fn new(pool: &PgPool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        std::fs::create_dir_all(dir.path().join("scratch")).unwrap();
        let store = Store::local(&dir.path().join("data")).unwrap();
        let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        let staff = Staff::new(pool.clone());
        staff
            .bootstrap("admin", Secret::new(PASSWORD.into()))
            .await
            .unwrap();
        Self {
            dir,
            catalog,
            pool: pool.clone(),
        }
    }

    async fn replica(&self) -> Replica {
        let db: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&self.pool)
            .await
            .unwrap();
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let (prefix, rest) = base.split_once("://").unwrap();
        let (authority, tail) = rest.split_once('/').unwrap();
        let query = tail
            .split_once('?')
            .map(|(_, q)| format!("?{q}"))
            .unwrap_or_default();
        let public = free_addr().await;
        let admin = free_addr().await;
        let child = Command::new(env!("CARGO_BIN_EXE_0x0"))
            .args([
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
                self.dir.path().join("data").to_str().unwrap(),
                "--storage-scratch",
                self.dir.path().join("scratch").to_str().unwrap(),
                "--access-staff-origin",
                ORIGIN,
            ])
            .env_clear()
            .env(
                "DATABASE_URL",
                format!("{prefix}://{authority}/{db}{query}"),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn 0x0 serve");
        let replica = Replica {
            child,
            public,
            admin,
        };
        timeout(WAIT, async {
            loop {
                if TcpStream::connect(admin).await.is_ok() {
                    let (status, _) = raw(admin, "GET", "/readyz", &[], "").await;
                    if status == 200 {
                        return;
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("replica did not become ready");
        replica
    }

    async fn publish(&self, bytes: &'static [u8], name: &str) -> Link {
        let staged = self
            .catalog
            .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
            .await
            .unwrap();
        self.catalog
            .publish(
                staged,
                CanonicalName::new(name, ".txt"),
                ByteKind::Text,
                Retention::Fixed { days: 7 },
            )
            .await
            .unwrap()
    }

    async fn link_subject(&self, link: &Link) -> String {
        sqlx::query_scalar("SELECT subject_id::text FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn content_subject(&self, link: &Link) -> String {
        sqlx::query_scalar(
            "SELECT p.subject_id::text FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = $1",
        )
        .bind(&link.id)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Replaces a link's attribution; `age_days` places creation in the past (7 day window).
    async fn attribute(&self, link_id: &str, age_days: i32) {
        sqlx::query("DELETE FROM fhost.link_attribution WHERE link_id = $1")
            .bind(link_id)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
             VALUES ($1, '198.51.100.7'::inet,
                     clock_timestamp() - make_interval(days => $2),
                     clock_timestamp() - make_interval(days => $2) + interval '7 days')",
        )
        .bind(link_id)
        .bind(age_days)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn restricted_links(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM fhost.links WHERE restricted")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn blocked_payloads(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM fhost.payloads WHERE blocked")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

async fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

async fn raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !headers.iter().any(|(k, _)| *k == "Host") {
        request.push_str("Host: internal\r\n");
    }
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .expect("http read timed out")
        .unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text.split_once("\r\n\r\n").unwrap().1.to_owned();
    (status, body)
}

#[derive(Clone)]
struct Session {
    cookie: String,
    csrf: String,
}

async fn login(addr: SocketAddr, name: &str) -> Session {
    let body = json!({ "name": name, "password": PASSWORD }).to_string();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST /api/v1/sessions HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    timeout(WAIT, stream.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    let cookie = response
        .split_once("__Host-0x0=")
        .expect("session cookie")
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let json: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    Session {
        cookie: format!("__Host-0x0={cookie}"),
        csrf: json["csrf_token"].as_str().unwrap().to_owned(),
    }
}

async fn get(addr: SocketAddr, session: &Session, path: &str) -> (u16, Value) {
    let (status, body) = raw(
        addr,
        "GET",
        path,
        &[("Host", HOST), ("Cookie", &session.cookie)],
        "",
    )
    .await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

async fn send(
    addr: SocketAddr,
    session: &Session,
    method: &str,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    let (status, body) = raw(
        addr,
        method,
        path,
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &session.cookie),
            ("x-csrf-token", &session.csrf),
        ],
        &body.to_string(),
    )
    .await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

async fn preview(
    addr: SocketAddr,
    session: &Session,
    action: &Value,
    reason: &str,
) -> (u16, Value) {
    let body = json!({ "action": action, "reason": reason });
    send(addr, session, "POST", "/api/v1/actions/preview", &body).await
}

async fn previewed(addr: SocketAddr, session: &Session, action: &Value) -> Value {
    let (status, impact) = preview(addr, session, action, "abuse").await;
    assert_eq!(status, 200, "preview failed: {impact}");
    impact
}

async fn apply(
    addr: SocketAddr,
    session: &Session,
    action: &Value,
    reason: &str,
    impact: &Value,
    consent: bool,
) -> (u16, Value) {
    let mut body = json!({
        "action": action,
        "reason": reason,
        "confirmation": impact["confirmation"],
    });
    if consent {
        body["confirm_bulk"] = json!(true);
    }
    send(addr, session, "POST", "/api/v1/actions/apply", &body).await
}

async fn create_moderator(addr: SocketAddr, admin: &Session, name: &str) -> String {
    let (status, account) = send(
        addr,
        admin,
        "POST",
        "/api/v1/accounts",
        &json!({ "name": name, "role": Role::Moderator.as_str(), "password": PASSWORD }),
    )
    .await;
    assert_eq!(status, 201, "{account}");
    account["id"].as_str().unwrap().to_owned()
}

async fn ban_network(addr: SocketAddr, session: &Session) -> String {
    let (status, ban) = send(
        addr,
        session,
        "POST",
        "/api/v1/networks",
        &json!({ "network": "198.51.100.0/24" }),
    )
    .await;
    assert_eq!(status, 201, "{ban}");
    ban["id"].as_str().unwrap().to_owned()
}

#[sqlx::test]
async fn impact_changes(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    let mod_id = create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    // A new alias widens a digest action.
    let first = site.publish(b"impact-alias", "a.txt").await;
    let action = json!({ "type": "ban", "subjects": [site.content_subject(&first).await] });
    let impact = previewed(addr, &moderator, &action).await;
    assert_eq!(impact["affected"]["alias_count"], 1);
    site.publish(b"impact-alias", "b.txt").await;
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.blocked_payloads().await, 0);
    let fresh = previewed(addr, &moderator, &action).await;
    assert_eq!(fresh["affected"]["alias_count"], 2);
    assert_eq!(fresh["scope"], "digest");
    assert_eq!(fresh["future_uploads"], "identical_bytes_blocked");

    // A restriction added after preview changes the impact.
    let quarantine =
        json!({ "type": "quarantine", "subjects": [site.content_subject(&first).await] });
    let pending = previewed(addr, &moderator, &quarantine).await;
    let (status, body) = apply(addr, &moderator, &action, "abuse", &fresh, false).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = apply(addr, &moderator, &quarantine, "abuse", &pending, false).await;
    assert_eq!(status, 409, "{body}");

    // A link that expires after preview changes the impact.
    let expiring = site.publish(b"impact-expiry", "e.txt").await;
    let remove = json!({ "type": "remove_link", "subjects": [site.link_subject(&expiring).await] });
    let impact = previewed(addr, &moderator, &remove).await;
    assert_eq!(impact["rename_bypass"], true);
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(&expiring.id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(addr, &moderator, &remove, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.restricted_links().await, 0);

    // Attribution that expires, or arrives, changes a network selection: never widen or shrink.
    let one = site.publish(b"impact-net-one", "one.txt").await;
    let two = site.publish(b"impact-net-two", "two.txt").await;
    let three = site.publish(b"impact-net-three", "three.txt").await;
    site.attribute(&one.id, 0).await;
    site.attribute(&two.id, 0).await;
    let network = ban_network(addr, &moderator).await;
    let bulk = json!({ "type": "remove_link", "network_id": network });

    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["alias_count"], 2);
    assert_eq!(impact["requires_bulk_consent"], true);
    site.attribute(&two.id, 8).await;
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 409, "{body}");

    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["alias_count"], 1);
    site.attribute(&three.id, 0).await;
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.restricted_links().await, 0);

    // A disabled actor cannot apply what it previewed.
    let impact = previewed(addr, &moderator, &bulk).await;
    let (status, body) = send(
        addr,
        &admin,
        "PATCH",
        &format!("/api/v1/accounts/{mod_id}"),
        &json!({ "enabled": false }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(site.restricted_links().await, 0);
}

#[sqlx::test]
async fn confirmation_scope(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;
    let other_session = login(addr, "mod1").await;

    let first = site.publish(b"scope-one", "one.txt").await;
    let second = site.publish(b"scope-two", "two.txt").await;
    let third = site.publish(b"scope-three", "three.txt").await;
    let one = site.link_subject(&first).await;
    let two = site.link_subject(&second).await;
    let action = json!({ "type": "remove_link", "subjects": [one] });
    let impact = previewed(addr, &moderator, &action).await;
    assert_eq!(impact["requires_bulk_consent"], false);
    assert_eq!(impact["permanent"], true);
    assert_eq!(impact["reversible"], true);

    // Another account, another session of the same account, a changed reason and a changed
    // target are all rejected without consuming the confirmation.
    for (session, sent, reason) in [
        (&admin, action.clone(), "abuse"),
        (&other_session, action.clone(), "abuse"),
        (&moderator, action.clone(), "spam"),
        (
            &moderator,
            json!({ "type": "remove_link", "subjects": [two] }),
            "abuse",
        ),
        (
            &moderator,
            json!({ "type": "ban", "subjects": [one] }),
            "abuse",
        ),
    ] {
        let (status, body) = apply(addr, session, &sent, reason, &impact, false).await;
        assert_eq!(status, 409, "{sent} {reason}: {body}");
    }
    assert_eq!(site.restricted_links().await, 0);
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["link_restricted"], true);
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 409, "replay: {body}");

    // Multi-target selections need explicit consent.
    let bulk = json!({ "type": "ban", "subjects": [two, site.link_subject(&third).await] });
    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["requires_bulk_consent"], true);
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, false).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(site.blocked_payloads().await, 0);
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"].as_array().unwrap().len(), 2);
    assert_eq!(site.blocked_payloads().await, 2);

    // Expired confirmations are rejected.
    let action = json!({ "type": "remove_link", "subjects": [two] });
    let impact = previewed(addr, &moderator, &action).await;
    sqlx::query(
        "UPDATE fhost.action_confirmations
         SET created_at = created_at - interval '301 seconds',
             expires_at = expires_at - interval '301 seconds'
         WHERE consumed_at IS NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");

    // Malformed, unknown and oversized requests.
    let many: Vec<String> = (0..101).map(|_| Uuid::new_v4().to_string()).collect();
    for (action, expected) in [
        (json!({ "type": "ban", "subjects": many }), 422),
        (json!({ "type": "ban", "subjects": [] }), 422),
        (
            json!({ "type": "ban", "subjects": [Uuid::new_v4().to_string()] }),
            404,
        ),
        (json!({ "type": "purge", "subjects": [two] }), 400),
        (
            json!({ "type": "ban", "subjects": [two], "extra": true }),
            400,
        ),
        (json!({ "type": "ban" }), 422),
        (
            json!({ "type": "ban", "subjects": [two], "hold_seconds": 60 }),
            422,
        ),
        (json!({ "type": "set_hold", "subjects": [two] }), 422),
        (
            json!({ "type": "set_hold", "network_id": Uuid::new_v4().to_string(), "hold_seconds": 60 }),
            422,
        ),
    ] {
        let (status, body) = preview(addr, &moderator, &action, "abuse").await;
        assert_eq!(status, expected, "{action}: {body}");
    }
    let (status, body) = preview(addr, &moderator, &action, "free text").await;
    assert_eq!(status, 422, "{body}");
    let body = json!({ "action": action, "reason": "abuse" }).to_string();
    let (status, _) = raw(
        addr,
        "POST",
        "/api/v1/actions/preview",
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &moderator.cookie),
        ],
        &body,
    )
    .await;
    assert_eq!(status, 403, "missing CSRF");

    // A network selection larger than one batch is bounded and says so.
    sqlx::query(
        "WITH p AS (
             INSERT INTO fhost.payloads (digest)
             SELECT sha256(convert_to('bulk' || i, 'UTF8')) FROM generate_series(1, 101) i
             RETURNING digest
         ), l AS (
             INSERT INTO fhost.links (id, digest, canonical_name, extension, state)
             SELECT 'bulk-' || row_number() OVER (), digest, 'bulk', '.txt', 'active' FROM p
             RETURNING id
         )
         INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
         SELECT id, '198.51.100.9'::inet, clock_timestamp(), clock_timestamp() + interval '7 days'
         FROM l",
    )
    .execute(&pool)
    .await
    .unwrap();
    let network = ban_network(addr, &moderator).await;
    let bulk = json!({ "type": "remove_link", "network_id": network });
    let before = site.restricted_links().await;
    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["targets"].as_array().unwrap().len(), 100);
    assert_eq!(impact["affected"]["more"], true);
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(site.restricted_links().await, before + 100);
    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["targets"].as_array().unwrap().len(), 1);
    assert_eq!(impact["affected"]["more"], false);

    let stored: Vec<String> =
        sqlx::query_scalar("SELECT operation || reason FROM fhost.action_confirmations")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(!stored.is_empty());
    assert!(stored.iter().all(|s| !s.contains("198.51.100")));
}

#[sqlx::test]
async fn expiry_is_decided_after_locks(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    let link = site.publish(b"slow-lock", "slow.txt").await;
    let action = json!({ "type": "ban", "subjects": [site.content_subject(&link).await] });
    let impact = previewed(addr, &admin, &action).await;

    let mut blocker = support::session(&pool).await;
    let mut held = blocker.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM fhost.payloads FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE fhost.action_confirmations
         SET expires_at = clock_timestamp() + interval '3 seconds'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let expired = "SELECT expires_at <= clock_timestamp() FROM fhost.action_confirmations";

    let release = async {
        support::wait_for_blocker(&pool, pid).await;
        let early: bool = sqlx::query_scalar(expired).fetch_one(&pool).await.unwrap();
        assert!(!early, "apply must start waiting before the deadline");
        while !sqlx::query_scalar::<_, bool>(expired)
            .fetch_one(&pool)
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(50)).await;
        }
        held.rollback().await.unwrap();
    };
    let ((status, body), ()) = tokio::join!(
        apply(addr, &admin, &action, "abuse", &impact, false),
        release
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.blocked_payloads().await, 0);
    let consumed: bool =
        sqlx::query_scalar("SELECT consumed_at IS NOT NULL FROM fhost.action_confirmations")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!consumed);
}

#[sqlx::test]
async fn inspection_privacy(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    let fresh = site.publish(b"inspect-secret", "fresh.txt").await;
    let stale = site.publish(b"inspect-secret", "stale.txt").await;
    site.publish(b"inspect-other", "other.txt").await;
    site.attribute(&fresh.id, 0).await;
    site.attribute(&stale.id, 8).await;
    let content = site.content_subject(&fresh).await;
    let (digest, key, generation): (String, String, String) = sqlx::query_as(
        "SELECT encode(g.digest, 'hex'), g.storage_key, g.generation::text
         FROM fhost.payloads p JOIN fhost.generations g USING (digest, generation)
         WHERE p.subject_id = $1::uuid",
    )
    .bind(&content)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut seen = String::new();

    // Bounded keyset pagination.
    let (status, page) = get(addr, &moderator, "/api/v1/files?limit=1").await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["files"].as_array().unwrap().len(), 1);
    let next = page["next_after"].as_str().unwrap().to_owned();
    let (status, rest) = get(addr, &moderator, &format!("/api/v1/files?after={next}")).await;
    assert_eq!(status, 200);
    assert_eq!(rest["files"].as_array().unwrap().len(), 1);
    assert!(rest["next_after"].is_null());
    seen.push_str(&page.to_string());
    seen.push_str(&rest.to_string());

    // Expired attribution is masked, and disclosing the rest is audited.
    let (status, detail) = get(addr, &moderator, &format!("/api/v1/files/{content}")).await;
    assert_eq!(status, 200, "{detail}");
    let links = detail["links"].as_array().unwrap();
    assert_eq!(links.len(), 2);
    for link in links {
        if link["id"] == fresh.id.as_str() {
            assert_eq!(link["attribution"]["client_ip"], "198.51.100.7");
        } else {
            assert!(link["attribution"].is_null(), "{link}");
        }
    }
    seen.push_str(&detail.to_string());
    let reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit
         WHERE action = 'attribution_read' AND subject_id = $1::uuid",
    )
    .bind(&content)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reads, 1);
    // A link subject resolves to the same content, and links are paginated.
    let subject = site.link_subject(&stale).await;
    let (status, paged) = get(
        addr,
        &moderator,
        &format!("/api/v1/files/{subject}?limit=1"),
    )
    .await;
    assert_eq!(status, 200, "{paged}");
    assert_eq!(paged["subject"], content.as_str());
    assert_eq!(paged["links"].as_array().unwrap().len(), 1);
    assert!(paged["next_after"].is_string());

    // Audit is filtered by role.
    let (status, mine) = get(addr, &moderator, "/api/v1/audit").await;
    assert_eq!(status, 200, "{mine}");
    let actions: Vec<&str> = mine["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"attribution_read"));
    assert!(!actions.contains(&"account_create"), "{actions:?}");
    assert!(!actions.contains(&"staff_bootstrap"), "{actions:?}");
    let (status, all) = get(addr, &admin, "/api/v1/audit").await;
    assert_eq!(status, 200);
    assert!(all.to_string().contains("account_create"));
    let (status, one) = get(addr, &admin, "/api/v1/audit?limit=1").await;
    assert_eq!(status, 200);
    assert_eq!(one["events"].as_array().unwrap().len(), 1);
    let before = one["next_before"].as_i64().unwrap();
    let (status, older) = get(
        addr,
        &admin,
        &format!("/api/v1/audit?limit=1&before={before}"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(older["events"][0]["seq"].as_i64().unwrap() < before);
    let (status, only) = get(addr, &admin, &format!("/api/v1/audit?subject={content}")).await;
    assert_eq!(status, 200);
    assert!(!only["events"].as_array().unwrap().is_empty());
    assert!(
        only["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["subject_id"] == content.as_str())
    );
    seen.push_str(&all.to_string());

    for secret in [&digest, &key, &generation] {
        assert!(
            !seen.contains(secret.as_str()),
            "leaked internal identifier"
        );
    }
    assert!(!seen.contains("password"));

    for path in [
        "/api/v1/files?limit=101",
        "/api/v1/files?digest=00",
        "/api/v1/audit?limit=0",
        "/api/v1/audit?action=account_create",
    ] {
        let (status, _) = get(addr, &admin, path).await;
        assert_eq!(status, 400, "{path}");
    }
    let (status, _) = get(addr, &admin, &format!("/api/v1/files/{}", Uuid::new_v4())).await;
    assert_eq!(status, 404);
    for path in ["/api/v1/files", "/api/v1/audit"] {
        let (status, _) = raw(addr, "GET", path, &[("Host", HOST)], "").await;
        assert_eq!(status, 401, "{path}");
        let (status, _) = raw(replica.public, "GET", path, &[("Host", HOST)], "").await;
        assert_eq!(status, 404, "public {path}");
    }
}

#[sqlx::test]
async fn replicas_and_atomic_batches(pool: PgPool) {
    let site = Site::new(&pool).await;
    let a = site.replica().await;
    let b = site.replica().await;
    let admin = login(a.admin, "admin").await;

    let first = site.publish(b"atomic-one", "one.txt").await;
    let second = site.publish(b"atomic-two", "two.txt").await;
    let subjects = [
        site.content_subject(&first).await,
        site.content_subject(&second).await,
    ];
    let action = json!({ "type": "quarantine", "subjects": subjects, "hold_seconds": 3600 });
    let impact = previewed(a.admin, &admin, &action).await;
    let hold = impact["deadlines"]["hold_until"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        impact["irreversible"]
            .to_string()
            .contains("hold_cannot_be_shortened")
    );

    // Fail the audit insert of whichever target the batch processes second.
    let last: Uuid =
        sqlx::query_scalar("SELECT subject_id FROM fhost.payloads ORDER BY digest DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.fail_audit() RETURNS trigger AS $$
         BEGIN
             IF NEW.subject_id = '{last}' THEN RAISE EXCEPTION 'injected'; END IF;
             RETURN NEW;
         END $$ LANGUAGE plpgsql;
         CREATE TRIGGER fail_audit BEFORE INSERT ON fhost.staff_audit
             FOR EACH ROW EXECUTE FUNCTION public.fail_audit();"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(b.admin, &admin, &action, "abuse", &impact, true).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(site.blocked_payloads().await, 0, "partial batch committed");
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.generations WHERE hold_until IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(held, 0);
    sqlx::raw_sql("DROP TRIGGER fail_audit ON fhost.staff_audit")
        .execute(&pool)
        .await
        .unwrap();

    // The confirmation survived the rollback and works on the other replica.
    let (status, body) = apply(b.admin, &admin, &action, "abuse", &impact, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(site.blocked_payloads().await, 2);
    for result in body["results"].as_array().unwrap() {
        assert_eq!(result["hold_until"].as_str().unwrap(), hold);
    }
    let (status, _) = apply(a.admin, &admin, &action, "abuse", &impact, true).await;
    assert_eq!(status, 409, "replay on another replica");

    // Restoring a batch verifies every generation outside SQL locks, then lifts atomically.
    let restrictions: Vec<String> =
        sqlx::query_scalar("SELECT id::text FROM fhost.restrictions WHERE lifted_at IS NULL")
            .fetch_all(&pool)
            .await
            .unwrap();
    let restore = json!({ "type": "restore", "restriction_ids": restrictions });
    let impact = previewed(b.admin, &admin, &restore).await;
    assert_eq!(impact["scope"], "restriction");
    assert_eq!(impact["affected"]["alias_count"], 2);
    // Concurrent applies on two replicas consume the confirmation exactly once.
    let (one, two) = tokio::join!(
        apply(a.admin, &admin, &restore, "abuse", &impact, true),
        apply(b.admin, &admin, &restore, "abuse", &impact, true),
    );
    let mut statuses = [one.0, two.0];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409], "{} {}", one.1, two.1);
    let body = if one.0 == 200 { one.1 } else { two.1 };
    assert_eq!(site.blocked_payloads().await, 0);
    assert!(
        body["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["visible_links_remaining"] == true)
    );
    let (status, body) = preview(a.admin, &admin, &restore, "abuse").await;
    assert_eq!(status, 409, "already lifted: {body}");
}
