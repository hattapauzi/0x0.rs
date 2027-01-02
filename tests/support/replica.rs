//! Spawned `0x0 serve` replicas and a raw-HTTP staff client shared by staff API tests.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Limits, Link},
    retention::Retention,
    staff::{Role, Secret, Staff},
    storage::Store,
};

pub const WAIT: Duration = Duration::from_secs(15);
pub const ORIGIN: &str = "https://staff.example.test";
pub const HOST: &str = "staff.example.test";
pub const PASSWORD: &str = "staff-secret-password";

pub struct Replica {
    child: Child,
    pub public: SocketAddr,
    pub admin: SocketAddr,
}

impl Replica {
    pub fn signal(&self, sig: i32) {
        // SAFETY: sending a signal to our own spawned child process while it has not been reaped.
        let rc = unsafe { libc::kill(self.child.id() as libc::pid_t, sig) };
        assert_eq!(rc, 0, "kill failed: {}", std::io::Error::last_os_error());
    }

    pub fn wait_exit(&mut self) -> std::process::ExitStatus {
        self.child.wait().expect("wait for replica")
    }

    pub fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().expect("poll replica")
    }

    pub fn kill_now(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Shared storage and catalog so test-published bytes are visible to every replica.
pub struct Site {
    pub dir: tempfile::TempDir,
    pub catalog: Catalog,
    pub pool: PgPool,
}

impl Site {
    pub async fn new(pool: &PgPool) -> Self {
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

    pub async fn replica(&self) -> Replica {
        self.replica_with_scratch(&self.dir.path().join("scratch"))
            .await
    }

    pub async fn replica_with_scratch(&self, scratch: &Path) -> Replica {
        self.replica_with(scratch, ORIGIN, &[]).await
    }

    /// A replica whose private staff API expects `staff_origin`, with extra settings.
    pub async fn replica_with(
        &self,
        scratch: &Path,
        staff_origin: &str,
        settings: &[(&str, &str)],
    ) -> Replica {
        let (public, admin) = server_addrs();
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
                scratch.to_str().unwrap(),
                "--access-staff-origin",
                staff_origin,
            ])
            .env_clear()
            .envs(settings.iter().copied())
            .env("DATABASE_URL", database_url(&self.pool).await)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn 0x0 serve");
        let mut replica = Replica {
            child,
            public,
            admin,
        };
        wait_ready(&mut replica.child, admin).await;
        // Tests count stored objects: let the server finish marking the storage first.
        timeout(WAIT, async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM fhost.storage_marker)",
            )
            .fetch_one(&self.pool)
            .await
            .unwrap()
            {
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("server did not mark its storage");
        replica
    }

    pub async fn publish(&self, bytes: &'static [u8], name: &str) -> Link {
        self.publish_ext(bytes, name, ".txt").await
    }

    pub async fn publish_ext(&self, bytes: &'static [u8], name: &str, extension: &str) -> Link {
        let staged = self
            .catalog
            .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
            .await
            .unwrap();
        self.catalog
            .publish(
                staged,
                CanonicalName::new(name, extension),
                ByteKind::Text,
                Retention::Fixed { days: 7 },
            )
            .await
            .unwrap()
    }

    pub async fn link_subject(&self, link: &Link) -> String {
        sqlx::query_scalar("SELECT subject_id::text FROM fhost.links WHERE id = $1")
            .bind(&link.id)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn content_subject(&self, link: &Link) -> String {
        sqlx::query_scalar(
            "SELECT p.subject_id::text FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = $1",
        )
        .bind(&link.id)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Replaces a link's attribution; `age_days` places creation in the past (7 day window).
    pub async fn attribute(&self, link_id: &str, age_days: i32) {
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

    pub async fn restricted_links(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM fhost.links WHERE restricted")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn blocked_payloads(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM fhost.payloads WHERE blocked")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

/// `DATABASE_URL` for `pool`'s test database, for spawned binaries.
pub async fn database_url(pool: &PgPool) -> String {
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let (prefix, query) = base.split_once('?').unwrap_or((&base, ""));
    format!("{}/{db}?{query}", prefix.rsplit_once('/').unwrap().0)
}

/// Public and admin addresses for one spawned server, on a loopback address of
/// its own (Linux routes all of 127/8). Nothing else can take them: no port is
/// picked and released, and both ports are below the ephemeral range.
pub fn server_addrs() -> (SocketAddr, SocketAddr) {
    static NEXT: AtomicU32 = AtomicU32::new(2);
    let host = NEXT.fetch_add(1, Ordering::Relaxed);
    assert!(
        host <= 254,
        "out of loopback addresses for this test process"
    );
    let [.., a, b] = std::process::id().to_be_bytes();
    let ip = Ipv4Addr::new(127, a, b, host as u8);
    ((ip, 18080).into(), (ip, 18082).into())
}

/// Waits until `/readyz` answers 200, failing at once if the server has exited.
pub async fn wait_ready(child: &mut Child, admin: SocketAddr) {
    timeout(Duration::from_secs(15), async {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("0x0 serve exited early with {status}");
            }
            if let Ok(mut stream) = TcpStream::connect(admin).await {
                let _ = stream
                    .write_all(
                        b"GET /readyz HTTP/1.1\r\nHost: internal\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let mut head = Vec::new();
                if stream.read_to_end(&mut head).await.is_ok() && head.starts_with(b"HTTP/1.1 200")
                {
                    return;
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("server did not become ready");
}

pub async fn raw(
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

/// The `/<id><ext>` that the short link answering an upload leads `curl` to.
pub async fn long_path(addr: SocketAddr, short: &str) -> String {
    let (_, rest) = short.trim().split_once("://").unwrap();
    let path = &rest[rest.find('/').unwrap()..];
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: internal\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n"
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    timeout(WAIT, stream.read_to_string(&mut response))
        .await
        .expect("http read timed out")
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 302"), "{path}: {response}");
    let (_, location) = response.split_once("location: ").unwrap();
    location.lines().next().unwrap().to_owned()
}

#[derive(Clone)]
pub struct Session {
    pub cookie: String,
    pub csrf: String,
}

pub async fn login(addr: SocketAddr, name: &str) -> Session {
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

pub async fn get(addr: SocketAddr, session: &Session, path: &str) -> (u16, Value) {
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

pub async fn send(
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

pub async fn preview(
    addr: SocketAddr,
    session: &Session,
    action: &Value,
    reason: &str,
) -> (u16, Value) {
    let body = json!({ "action": action, "reason": reason });
    send(addr, session, "POST", "/api/v1/actions/preview", &body).await
}

pub async fn previewed(addr: SocketAddr, session: &Session, action: &Value) -> Value {
    let (status, impact) = preview(addr, session, action, "abuse").await;
    assert_eq!(status, 200, "preview failed: {impact}");
    impact
}

pub async fn apply(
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

pub async fn create_moderator(addr: SocketAddr, admin: &Session, name: &str) -> String {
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
