//! `0x0 staff` as an HTTPS client of real replicas, plus the DB-only maintenance entry point.

#[allow(dead_code)]
#[path = "support/replica.rs"]
mod support;

use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use serde_json::Value;
use sqlx::PgPool;
use support::{PASSWORD, Replica, Site};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

/// A throwaway CA and `localhost` leaf, made with the system `openssl`.
struct Tls {
    dir: tempfile::TempDir,
}

impl Tls {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let openssl = |args: &[&str]| {
            let status = Command::new("openssl")
                .args(args)
                .current_dir(dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("openssl is required");
            assert!(status.success(), "openssl failed");
        };
        let key = [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "2",
        ];
        openssl(
            &[
                &key[..],
                &[
                    "-subj",
                    "/CN=test-ca",
                    "-keyout",
                    "ca.key",
                    "-out",
                    "ca.pem",
                ],
            ]
            .concat(),
        );
        openssl(
            &[
                &key[..],
                &[
                    "-subj",
                    "/CN=localhost",
                    "-CA",
                    "ca.pem",
                    "-CAkey",
                    "ca.key",
                ],
                &["-addext", "subjectAltName=DNS:localhost"],
                &["-addext", "basicConstraints=critical,CA:FALSE"],
                &["-keyout", "leaf.key", "-out", "leaf.pem"],
            ]
            .concat(),
        );
        Self { dir }
    }

    fn ca(&self) -> PathBuf {
        self.dir.path().join("ca.pem")
    }

    fn acceptor(&self) -> TlsAcceptor {
        let chain = CertificateDer::pem_file_iter(self.dir.path().join("leaf.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(self.dir.path().join("leaf.key")).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, format!("https://localhost:{port}"))
}

fn terminate(tls: &Tls, listener: TcpListener, upstream: SocketAddr) {
    let acceptor = tls.acceptor();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut client) = acceptor.accept(stream).await else {
                    return;
                };
                let mut server = TcpStream::connect(upstream).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
}

/// Answers every TLS request with one canned response and counts the requests.
fn canned(tls: &Tls, listener: TcpListener, response: String) -> Arc<AtomicUsize> {
    let acceptor = tls.acceptor();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(mut client) = acceptor.accept(stream).await else {
                continue;
            };
            let mut buffer = [0u8; 4096];
            let _ = client.read(&mut buffer).await;
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = client.write_all(response.as_bytes()).await;
            let _ = client.shutdown().await;
        }
    });
    count
}

/// One replica behind TLS, configured for the terminator's origin.
struct Stack {
    site: Site,
    tls: Tls,
    origin: String,
    cwd: tempfile::TempDir,
    replica: Replica,
}

impl Stack {
    async fn new(pool: &PgPool) -> Self {
        let site = Site::new(pool).await;
        let tls = Tls::new();
        let (listener, origin) = listener().await;
        let replica = site
            // Every command signs in again, so lift the default login budget.
            .replica_with(
                &site.dir.path().join("scratch"),
                &origin,
                &[
                    ("ACCESS_LOGIN_ATTEMPTS", "200"),
                    ("ACCESS_ACCOUNT_LOGIN_ATTEMPTS", "200"),
                ],
            )
            .await;
        terminate(&tls, listener, replica.admin);
        let cwd = tempfile::tempdir().unwrap();
        // A remote command must not even read the server's configuration file.
        std::fs::write(cwd.path().join("config.toml"), "not toml [").unwrap();
        Self {
            site,
            tls,
            origin,
            cwd,
            replica,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        staff(self.cwd.path(), &self.origin, &self.tls.ca(), "admin", args)
    }

    async fn cli(&self, args: &[&str], stdin: &[&str]) -> Output {
        run(self.command(args), stdin).await
    }

    async fn ok(&self, args: &[&str]) -> Value {
        let output = self.cli(args, &[PASSWORD]).await;
        assert!(output.status.success(), "{args:?}: {}", text(&output));
        self.no_live_sessions().await;
        serde_json::from_slice(&output.stdout).expect("JSON output")
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql)
            .fetch_one(&self.site.pool)
            .await
            .unwrap()
    }

    async fn no_live_sessions(&self) {
        let live = self
            .count("SELECT count(*) FROM fhost.staff_sessions WHERE revoked_at IS NULL")
            .await;
        assert_eq!(live, 0, "the CLI left a live session");
    }
}

fn staff(cwd: &Path, origin: &str, ca: &Path, login: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_0x0"));
    command
        .args(["staff", "--endpoint", origin, "--login", login])
        .arg("--ca-cert")
        .arg(ca)
        .arg("--password-stdin")
        .args(args)
        .current_dir(cwd)
        .env_clear()
        // A proxy from the environment must be ignored.
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1");
    command
}

async fn run(mut command: Command, stdin: &[&str]) -> Output {
    let input: String = stdin.iter().map(|line| format!("{line}\n")).collect();
    tokio::task::spawn_blocking(move || {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The CLI may refuse before reading anything.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn dangerous(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[sqlx::test]
async fn remote_without_db(pool: PgPool) {
    let stack = Stack::new(&pool).await;
    let link = stack.site.publish(b"remote bytes", "remote").await;
    let subject = stack.site.link_subject(&link).await;

    let account = stack
        .cli(
            &["account", "create", "mod", "--role", "moderator"],
            &[PASSWORD, PASSWORD],
        )
        .await;
    assert!(account.status.success(), "{}", text(&account));
    stack.no_live_sessions().await;
    let accounts = stack.ok(&["account", "list"]).await;
    assert_eq!(accounts["accounts"].as_array().unwrap().len(), 2);
    let id = serde_json::from_slice::<Value>(&account.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let updated = stack
        .ok(&["account", "update", &id, "--enabled", "false"])
        .await;
    assert_eq!(updated["enabled"], false);

    stack.ok(&["file", "list", "--limit", "10"]).await;
    let detail = stack.ok(&["file", "inspect", &subject]).await;
    assert_eq!(detail["links"][0]["canonical_name"], "remote");

    let ban = stack
        .ok(&[
            "network",
            "block",
            "203.0.113.0/24",
            "--duration-seconds",
            "60",
        ])
        .await;
    let ban = ban["id"].as_str().unwrap().to_owned();
    assert_eq!(
        stack.ok(&["network", "list"]).await["networks"][0]["id"],
        ban.as_str()
    );
    stack.ok(&["network", "links", &ban]).await;
    assert_eq!(
        stack.ok(&["network", "unblock", &ban]).await["removed"],
        true
    );
    stack.ok(&["audit", "--limit", "5"]).await;

    // An API error still ends the session.
    let missing = stack
        .cli(
            &["file", "inspect", "00000000-0000-4000-8000-000000000000"],
            &[PASSWORD],
        )
        .await;
    assert_eq!(missing.status.code(), Some(1), "{}", text(&missing));
    assert!(text(&missing).contains("404"), "{}", text(&missing));
    stack.no_live_sessions().await;

    let action = [
        "action",
        "apply",
        "remove_link",
        "--reason",
        "abuse",
        "--subject",
        &subject,
    ];
    let preview = stack
        .ok(&[
            "action",
            "preview",
            "remove_link",
            "--reason",
            "abuse",
            "--subject",
            &subject,
        ])
        .await;
    assert_eq!(preview["scope"], "link");
    assert!(preview.get("confirmation").is_none());

    // No confirmation, or the wrong one, changes nothing.
    for answer in [&[PASSWORD][..], &[PASSWORD, "yes"]] {
        let declined = stack.cli(&action, answer).await;
        assert_eq!(declined.status.code(), Some(1), "{}", text(&declined));
        assert!(text(&declined).contains("\"scope\""), "impact not shown");
        stack.no_live_sessions().await;
        assert_eq!(stack.site.restricted_links().await, 0);
    }
    let applied = stack.cli(&action, &[PASSWORD, "apply"]).await;
    assert!(applied.status.success(), "{}", text(&applied));
    stack.no_live_sessions().await;
    assert_eq!(stack.site.restricted_links().await, 1);

    // Bulk actions need the previewed count typed back; "apply" alone is not consent.
    let mut bulk = vec!["action", "apply", "quarantine", "--reason", "abuse"];
    let mut subjects = Vec::new();
    for name in ["one", "two"] {
        let link = stack.site.publish(b"bulk bytes", name).await;
        subjects.push(stack.site.link_subject(&link).await);
    }
    for subject in &subjects {
        bulk.extend(["--subject", subject]);
    }
    let refused = stack.cli(&bulk, &[PASSWORD, "apply"]).await;
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused));
    assert!(
        text(&refused).contains("apply bulk 2"),
        "{}",
        text(&refused)
    );
    stack.no_live_sessions().await;
    let consented = stack.cli(&bulk, &[PASSWORD, "apply bulk 2"]).await;
    assert!(consented.status.success(), "{}", text(&consented));

    // Ctrl-C while waiting for confirmation still ends the session.
    let other = stack.site.publish(b"interrupt bytes", "interrupt").await;
    let other = stack.site.link_subject(&other).await;
    let mut command = stack.command(&[
        "action",
        "apply",
        "remove_link",
        "--reason",
        "abuse",
        "--subject",
        &other,
    ]);
    let status = tokio::task::spawn_blocking(move || {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{PASSWORD}").unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("Type ") {
            line.clear();
            assert_ne!(stderr.read_line(&mut line).unwrap(), 0, "no prompt");
        }
        // SAFETY: signals only the child spawned above, which has not been reaped.
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
        let status = child.wait().unwrap();
        drop(stdin);
        status
    })
    .await
    .unwrap();
    assert_eq!(status.code(), Some(130));
    stack.no_live_sessions().await;

    // The maintenance entry point needs the database only.
    stack.site.attribute(&link.id, 8).await;
    let base = std::env::var("DATABASE_URL").unwrap();
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&stack.site.pool)
        .await
        .unwrap();
    let (prefix, query) = base.split_once('?').unwrap_or((&base, ""));
    let url = format!("{}/{db}?{query}", prefix.rsplit_once('/').unwrap().0);
    let empty = tempfile::tempdir().unwrap();
    let mut scrub = Command::new(env!("CARGO_BIN_EXE_0x0"));
    scrub
        .args(["maintenance", "scrub-attribution"])
        .current_dir(empty.path())
        .env_clear()
        .env("DATABASE_URL", url)
        .env("STORAGE_BACKEND", "nonsense");
    let scrubbed = run(scrub, &[]).await;
    assert!(scrubbed.status.success(), "{}", text(&scrubbed));
    assert_eq!(String::from_utf8_lossy(&scrubbed.stdout), "scrubbed 1\n");
}

#[sqlx::test]
async fn terminal_safe(pool: PgPool) {
    const HOSTILE: &str = "a\u{1b}]0;owned\u{7}\u{1b}[31m\u{9b}2J\u{202e}\u{2066}\u{2028}\u{2029}\u{200f}\r\nb\u{7f}\t";
    let stack = Stack::new(&pool).await;
    let link = stack.site.publish(b"hostile bytes", "hostile").await;
    let subject = stack.site.link_subject(&link).await;
    sqlx::query("UPDATE fhost.links SET canonical_name = $1 WHERE id = $2")
        .bind(HOSTILE)
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();

    for args in [
        &["file", "inspect", &subject][..],
        &[
            "action",
            "preview",
            "ban",
            "--reason",
            "abuse",
            "--subject",
            &subject,
        ],
    ] {
        let output = stack.cli(args, &[PASSWORD]).await;
        assert!(output.status.success(), "{}", text(&output));
        let shown = String::from_utf8(output.stdout).unwrap();
        assert!(!shown.chars().any(dangerous), "{shown:?}");
        // Escaped, not dropped: the operator can still see the real name.
        let parsed: Value = serde_json::from_str(&shown).unwrap();
        assert!(shown.contains("\\u202e"), "{shown}");
        let aliases = parsed
            .get("links")
            .unwrap_or(&parsed["affected"]["aliases"]);
        assert_eq!(aliases[0]["canonical_name"], HOSTILE);
    }

    // A hostile error message is escaped too.
    let (hostile, origin) = listener().await;
    let body = serde_json::json!({ "error": HOSTILE }).to_string();
    canned(
        &stack.tls,
        hostile,
        format!(
            "HTTP/1.1 418 Teapot\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    let command = staff(
        stack.cwd.path(),
        &origin,
        &stack.tls.ca(),
        "admin",
        &["audit"],
    );
    let output = run(command, &[PASSWORD]).await;
    assert_eq!(output.status.code(), Some(1));
    let shown = String::from_utf8(output.stderr).unwrap();
    assert!(shown.contains("418"), "{shown}");
    assert!(!shown.chars().any(dangerous), "{shown:?}");
}

#[sqlx::test]
async fn credential_boundary(pool: PgPool) {
    let stack = Stack::new(&pool).await;
    let sessions = "SELECT count(*) FROM fhost.staff_sessions";
    let tokens = "SELECT count(*) FROM fhost.api_tokens";
    let ca = stack.tls.ca();
    let cwd = stack.cwd.path();
    let refused = |output: &Output| {
        assert!(!output.status.success());
        assert!(!text(output).contains(PASSWORD), "password disclosed");
    };

    // No password option exists, and plain HTTP or a non-origin URL is refused before use.
    refused(&stack.cli(&["--password", "x", "audit"], &[PASSWORD]).await);
    for bad in [
        "http://localhost:1",
        "https://user:pw@localhost:1",
        "https://localhost:1/api",
        "https://localhost:1?x=1",
    ] {
        let output = run(staff(cwd, bad, &ca, "admin", &["audit"]), &[PASSWORD]).await;
        refused(&output);
        assert_eq!(output.status.code(), Some(2), "{bad}: {}", text(&output));
    }

    // An untrusted certificate never sees the password.
    let other = Tls::new();
    let output = run(
        staff(cwd, &stack.origin, &other.ca(), "admin", &["audit"]),
        &[PASSWORD],
    )
    .await;
    refused(&output);

    // The server rejects a different origin even when it reaches the same listener.
    let (second, origin) = listener().await;
    terminate(&stack.tls, second, stack.replica.admin);
    let output = run(staff(cwd, &origin, &ca, "admin", &["audit"]), &[PASSWORD]).await;
    refused(&output);
    assert!(text(&output).contains("403"), "{}", text(&output));
    assert_eq!(stack.count(sessions).await, 0);

    // Redirects are not followed.
    let (target, target_origin) = listener().await;
    let followed = canned(&stack.tls, target, "HTTP/1.1 200 OK\r\n\r\n".into());
    let (redirect, origin) = listener().await;
    let asked = canned(
        &stack.tls,
        redirect,
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target_origin}/x\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    refused(&run(staff(cwd, &origin, &ca, "admin", &["audit"]), &[PASSWORD]).await);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(followed.load(Ordering::SeqCst), 0);

    // A token goes to a protected destination or is never issued.
    let piped = stack.cli(&["token", "issue", "ci"], &[PASSWORD]).await;
    refused(&piped);
    let out = cwd.join("token");
    let out_str = out.to_str().unwrap();
    std::fs::write(cwd.join("taken"), "keep").unwrap();
    symlink(cwd.join("elsewhere"), cwd.join("link")).unwrap();
    for bad in ["taken", "link"] {
        let output = stack
            .cli(&["token", "issue", "ci", "--output-file", bad], &[PASSWORD])
            .await;
        refused(&output);
    }
    assert_eq!(std::fs::read_to_string(cwd.join("taken")).unwrap(), "keep");
    assert!(!cwd.join("elsewhere").exists());
    assert_eq!(stack.count(tokens).await, 0);
    // A failed issue leaves no file behind.
    let invalid = stack
        .cli(
            &["token", "issue", "", "--output-file", out_str],
            &[PASSWORD],
        )
        .await;
    refused(&invalid);
    assert!(!out.exists());

    let issued = stack
        .cli(
            &["token", "issue", "ci", "--output-file", out_str],
            &[PASSWORD],
        )
        .await;
    assert!(issued.status.success(), "{}", text(&issued));
    let secret = std::fs::read_to_string(&out).unwrap();
    let secret = secret.strip_suffix('\n').unwrap();
    assert!(secret.len() > 20);
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!text(&issued).contains(secret), "token printed");
    let listed = stack.cli(&["token", "list"], &[PASSWORD]).await;
    assert!(listed.status.success());
    assert!(!text(&listed).contains(secret));
    let id = serde_json::from_slice::<Value>(&issued.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(stack.ok(&["token", "revoke", &id]).await["revoked"], true);
    stack.no_live_sessions().await;
}
