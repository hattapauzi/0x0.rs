//! `0x0 staff` as an HTTPS client of real replicas, plus the DB-only maintenance entry point.

#[allow(dead_code)]
#[path = "support/replica.rs"]
mod support;

use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    os::unix::{
        fs::{PermissionsExt, symlink},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::Value;
use sqlx::PgPool;
use support::{PASSWORD, Replica, Site};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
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

/// Pauses a request whose request line starts with `prefix`, so a test can act mid-flight:
/// before the server sees it, or after the server has acted and before the CLI hears back.
struct Hold {
    prefix: &'static str,
    after_server: bool,
    seen: Notify,
    release: Notify,
}

impl Hold {
    fn new(prefix: &'static str, after_server: bool) -> Arc<Self> {
        Arc::new(Self {
            prefix,
            after_server,
            seen: Notify::new(),
            release: Notify::new(),
        })
    }

    async fn pause(&self) {
        self.seen.notify_one();
        self.release.notified().await;
    }
}

#[derive(Default)]
struct Gate {
    holds: Vec<Arc<Hold>>,
    /// Requests starting with this are answered 503 without reaching the server.
    deny: Option<&'static str>,
    /// Requests starting with this reach the server, but the CLI gets these bytes instead of its
    /// reply; none at all closes the connection.
    garble: Option<(&'static str, Vec<u8>)>,
    /// Every byte the server sent, so a test can learn secrets the CLI must not print.
    replies: Mutex<Vec<u8>>,
}

/// One `Content-Length` framed HTTP/1.1 message.
async fn message(stream: &mut (impl AsyncReadExt + Unpin)) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.ok()?);
    }
    let length = String::from_utf8_lossy(&bytes)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let head = bytes.len();
    bytes.resize(head + length, 0);
    stream.read_exact(&mut bytes[head..]).await.ok()?;
    Some(bytes)
}

/// Like `terminate`, but request by request through `gate`.
fn relay(tls: &Tls, listener: TcpListener, upstream: SocketAddr, gate: Arc<Gate>) {
    let acceptor = tls.acceptor();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, gate) = (acceptor.clone(), gate.clone());
            tokio::spawn(async move {
                let Ok(mut client) = acceptor.accept(stream).await else {
                    return;
                };
                let mut server = TcpStream::connect(upstream).await.unwrap();
                while let Some(request) = message(&mut client).await {
                    let starts = |prefix: &str| request.starts_with(prefix.as_bytes());
                    let hold = gate.holds.iter().find(|hold| starts(hold.prefix));
                    if let Some(hold) = hold.filter(|hold| !hold.after_server) {
                        hold.pause().await;
                    }
                    let reply = if gate.deny.is_some_and(starts) {
                        b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec()
                    } else {
                        server.write_all(&request).await.unwrap();
                        message(&mut server).await.unwrap()
                    };
                    gate.replies.lock().unwrap().extend_from_slice(&reply);
                    let reply = match &gate.garble {
                        Some((prefix, instead)) if starts(prefix) => instead.clone(),
                        _ => reply,
                    };
                    if reply.is_empty() {
                        return;
                    }
                    if let Some(hold) = hold.filter(|hold| hold.after_server) {
                        hold.pause().await;
                    }
                    if client.write_all(&reply).await.is_err() {
                        return;
                    }
                    let _ = client.flush().await;
                }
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
        Self::gated(pool, Arc::default()).await
    }

    async fn gated(pool: &PgPool, gate: Arc<Gate>) -> Self {
        let site = Site::new(pool).await;
        let tls = Tls::new();
        let (listener, origin) = listener().await;
        let replica = site
            .replica_with(&site.dir.path().join("scratch"), &origin, &[])
            .await;
        relay(&tls, listener, replica.admin, gate);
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

/// Runs `token issue` into `out`, signalling the CLI while each of `holds` is paused. With
/// `undeliverable` the output file can be created but not written.
async fn issue_interrupted(
    stack: &Stack,
    out: &Path,
    holds: &[Arc<Hold>],
    signal: i32,
    undeliverable: bool,
) -> Output {
    let mut command = stack.command(&["token", "issue", "ci", "--output-file"]);
    command
        .arg(out)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if undeliverable {
        // SAFETY: only async-signal-safe calls run between fork and exec.
        unsafe {
            command.pre_exec(|| {
                let none = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                match libc::setrlimit(libc::RLIMIT_FSIZE, &none) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            });
        }
    }
    let mut child = command.spawn().unwrap();
    writeln!(child.stdin.take().unwrap(), "{PASSWORD}").unwrap();
    for hold in holds {
        tokio::time::timeout(support::WAIT, hold.seen.notified())
            .await
            .expect("request never sent");
        // SAFETY: signals only the child spawned above, which has not been reaped.
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        tokio::time::sleep(Duration::from_millis(300)).await;
        hold.release.notify_one();
    }
    tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap()
}

async fn tokens(stack: &Stack) -> Vec<(String, bool)> {
    sqlx::query_as("SELECT id::text, revoked_at IS NULL FROM fhost.api_tokens")
        .fetch_all(&stack.site.pool)
        .await
        .unwrap()
}

/// The token the server handed out, which must appear nowhere in the CLI's output.
fn secret_of(gate: &Gate) -> String {
    let replies = String::from_utf8_lossy(&gate.replies.lock().unwrap()).into_owned();
    let (_, rest) = replies
        .split_once("\"token\":\"")
        .expect("a token was issued");
    rest.split_once('"').unwrap().0.to_owned()
}

#[sqlx::test]
async fn signal_during_issue_keeps_a_delivered_token(pool: PgPool) {
    let hold = Hold::new("POST /api/v1/tokens ", true);
    let gate = Arc::new(Gate {
        holds: vec![hold.clone()],
        ..Gate::default()
    });
    let stack = Stack::gated(&pool, gate.clone()).await;
    let out = stack.cwd.path().join("token");
    let output = issue_interrupted(&stack, &out, &[hold], libc::SIGINT, false).await;

    let secret = secret_of(&gate);
    assert_eq!(output.status.code(), Some(130), "{}", text(&output));
    assert_eq!(std::fs::read_to_string(&out).unwrap().trim_end(), secret);
    let tokens = tokens(&stack).await;
    let [(id, true)] = &tokens[..] else {
        panic!("the delivered token must stay live: {tokens:?}");
    };
    let shown = text(&output);
    assert!(shown.contains("delivered and kept"), "{shown}");
    assert!(shown.contains(id.as_str()), "{shown}");
    assert!(!shown.contains(&secret) && !shown.contains(PASSWORD));
    stack.no_live_sessions().await;
}

#[sqlx::test]
async fn signals_cannot_cancel_the_revoke_of_an_undelivered_token(pool: PgPool) {
    let issue = Hold::new("POST /api/v1/tokens ", true);
    let revoke = Hold::new("DELETE /api/v1/tokens/", false);
    let gate = Arc::new(Gate {
        holds: vec![issue.clone(), revoke.clone()],
        ..Gate::default()
    });
    let stack = Stack::gated(&pool, gate.clone()).await;
    let out = stack.cwd.path().join("token");
    let output = issue_interrupted(&stack, &out, &[issue, revoke], libc::SIGHUP, true).await;

    let secret = secret_of(&gate);
    assert_eq!(output.status.code(), Some(129), "{}", text(&output));
    assert!(!out.exists());
    let tokens = tokens(&stack).await;
    assert!(matches!(&tokens[..], [(_, false)]), "{tokens:?}");
    let shown = text(&output);
    assert!(shown.contains("it was revoked"), "{shown}");
    assert!(!shown.contains(&secret) && !shown.contains(PASSWORD));
    stack.no_live_sessions().await;
}

#[sqlx::test]
async fn a_signal_during_the_revoke_lets_it_finish(pool: PgPool) {
    let revoke = Hold::new("DELETE /api/v1/tokens/", false);
    let gate = Arc::new(Gate {
        holds: vec![revoke.clone()],
        ..Gate::default()
    });
    let stack = Stack::gated(&pool, gate.clone()).await;
    let out = stack.cwd.path().join("token");
    let output = issue_interrupted(&stack, &out, &[revoke], libc::SIGTERM, true).await;

    assert_eq!(output.status.code(), Some(143), "{}", text(&output));
    assert!(!out.exists());
    let tokens = tokens(&stack).await;
    assert!(matches!(&tokens[..], [(_, false)]), "{tokens:?}");
    assert!(
        text(&output).contains("it was revoked"),
        "{}",
        text(&output)
    );
    assert!(!text(&output).contains(&secret_of(&gate)));
    stack.no_live_sessions().await;
}

#[sqlx::test]
async fn failed_revoke_names_the_token(pool: PgPool) {
    let gate = Arc::new(Gate {
        deny: Some("DELETE /api/v1/tokens/"),
        ..Gate::default()
    });
    let stack = Stack::gated(&pool, gate.clone()).await;
    let out = stack.cwd.path().join("token");
    let output = issue_interrupted(&stack, &out, &[], libc::SIGINT, true).await;

    let secret = secret_of(&gate);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(!out.exists());
    let tokens = tokens(&stack).await;
    let [(id, true)] = &tokens[..] else {
        panic!("the refused revoke leaves the token: {tokens:?}");
    };
    let shown = text(&output);
    assert!(shown.contains(&format!("token revoke {id}")), "{shown}");
    assert!(!shown.contains(&secret) && !shown.contains(PASSWORD));
    stack.no_live_sessions().await;
}

#[sqlx::test]
async fn an_unusable_issue_reply_warns_that_a_token_may_exist(pool: PgPool) {
    let site_replies = [
        ("lost", Vec::new()),
        (
            "oversized",
            [
                &b"HTTP/1.1 201 Created\r\nContent-Length: 5000000\r\n\r\n"[..],
                &vec![b' '; 5_000_000],
            ]
            .concat(),
        ),
        (
            "invalid",
            b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\nnope".to_vec(),
        ),
        (
            "no id",
            b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        ),
        (
            "gateway",
            b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ),
    ];
    let site = Site::new(&pool).await;
    let tls = Tls::new();
    let cwd = tempfile::tempdir().unwrap();
    for (index, (case, instead)) in site_replies.into_iter().enumerate() {
        let gate = Arc::new(Gate {
            garble: Some(("POST /api/v1/tokens ", instead)),
            ..Gate::default()
        });
        let (listener, origin) = listener().await;
        let replica = site
            .replica_with(&site.dir.path().join("scratch"), &origin, &[])
            .await;
        relay(&tls, listener, replica.admin, gate);
        let out = cwd.path().join(format!("token{index}"));
        let name = format!("ci{index}");
        let mut command = staff(
            cwd.path(),
            &origin,
            &tls.ca(),
            "admin",
            &["token", "issue", &name, "--output-file"],
        );
        command.arg(&out);
        let output = run(command, &[PASSWORD]).await;
        let shown = text(&output);
        assert_eq!(output.status.code(), Some(1), "{case}: {shown}");
        assert!(shown.contains("a token may exist"), "{case}: {shown}");
        assert!(shown.contains("token list"), "{case}: {shown}");
        assert!(!out.exists(), "{case}");
        let issued: i64 =
            sqlx::query_scalar("SELECT count(*) FROM fhost.api_tokens WHERE name = $1")
                .bind(&name)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(issued, 1, "{case}: the warning must be true");
    }
}

#[sqlx::test]
async fn file_find_resolves_links_locally(pool: PgPool) {
    let stack = Stack::new(&pool).await;
    let link = stack.site.publish(b"find me", "found.txt").await;
    let subject = stack.site.link_subject(&link).await;
    let name = format!("{}.txt", link.id);
    // The public host does not exist: the CLI must parse the URL, never fetch it.
    for given in [name.clone(), format!("https://public.invalid/{name}")] {
        let found = stack.ok(&["file", "find", &given]).await;
        assert_eq!(found["subject"], subject.as_str());
    }
    // An imported link may keep an extension that no new upload gets.
    let odd = stack
        .site
        .publish_ext(b"find me too", "odd._abcdefg", "._abcdefg")
        .await;
    let found = stack
        .ok(&[
            "file",
            "find",
            &format!("https://public.invalid/{}._abcdefg", odd.id),
        ])
        .await;
    assert_eq!(
        found["subject"],
        stack.site.link_subject(&odd).await.as_str()
    );
    let sessions = stack
        .count("SELECT count(*) FROM fhost.staff_sessions")
        .await;
    for bad in [
        "not-a-link".to_owned(),
        format!("https://public.invalid/x/{name}"),
        format!("https://public.invalid/{name}?x=1"),
        format!("https://public.invalid/{name}#x"),
        format!("ftp://public.invalid/{name}"),
        format!("{name}&limit=1"),
    ] {
        let output = stack.cli(&["file", "find", &bad], &[PASSWORD]).await;
        let shown = text(&output);
        assert_eq!(output.status.code(), Some(2), "{bad}: {shown}");
        assert!(shown.contains("public URL"), "{shown}");
        assert!(!shown.contains(&link.id), "{shown}");
    }
    assert_eq!(
        stack
            .count("SELECT count(*) FROM fhost.staff_sessions")
            .await,
        sessions,
        "a refused link must not sign in"
    );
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
    for filter in [
        "--newest",
        "--flagged",
        "--unchecked",
        "--blocked",
        "--recheck",
    ] {
        stack.ok(&["file", "list", filter]).await;
        stack.ok(&["file", "list", filter, "--limit", "10"]).await;
    }
    for pair in [
        ["--newest", "--flagged"],
        ["--newest", "--unchecked"],
        ["--unchecked", "--blocked"],
        ["--blocked", "--recheck"],
    ] {
        let output = stack
            .cli(&["file", "list", pair[0], pair[1]], &[PASSWORD])
            .await;
        assert_eq!(output.status.code(), Some(2), "{pair:?}: {}", text(&output));
    }
    let detail = stack.ok(&["file", "inspect", &subject]).await;
    let allowed = ["action", "preview", "allow", "--reason", "false_positive"];
    let allowed = [&allowed[..], &["--subject", &subject]].concat();
    assert_eq!(stack.ok(&allowed).await["scope"], "digest");
    assert_eq!(detail["links"][0]["canonical_name"], "remote");

    // `action preview|apply review` CLI arguments.
    let review_fail = stack
        .cli(
            &[
                "action",
                "preview",
                "review",
                "--reason",
                "investigation",
                "--subject",
                &subject,
            ],
            &[PASSWORD],
        )
        .await;
    assert_eq!(review_fail.status.code(), Some(1), "{}", text(&review_fail));
    assert!(text(&review_fail).contains("409"), "{}", text(&review_fail));
    sqlx::query("INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES (true, 7)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.scans (digest, failure, failures)
         SELECT digest, 'scanner', 1 FROM fhost.links WHERE id = $1",
    )
    .bind(&link.id)
    .execute(&pool)
    .await
    .unwrap();
    let review_prev = stack
        .ok(&[
            "action",
            "preview",
            "review",
            "--reason",
            "investigation",
            "--subject",
            &subject,
        ])
        .await;
    assert_eq!(review_prev["reversible"], true);
    assert_eq!(review_prev["permanent"], false);
    let review_app = stack
        .cli(
            &[
                "action",
                "apply",
                "review",
                "--reason",
                "investigation",
                "--subject",
                &subject,
            ],
            &[PASSWORD, "apply"],
        )
        .await;
    assert!(review_app.status.success(), "{}", text(&review_app));
    stack.no_live_sessions().await;
    sqlx::query("DELETE FROM fhost.reviews")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM fhost.scans")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM fhost.scan_policies")
        .execute(&pool)
        .await
        .unwrap();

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
    let history = stack
        .ok(&["file", "history", &subject, "--limit", "5"])
        .await;
    assert!(history["events"].is_array());

    let status = stack.ok(&["status"]).await;
    assert_eq!(status["version"], env!("CARGO_PKG_VERSION"));
    assert!(status["components"].is_array());
    assert!(status["jobs"].is_array());
    let bad_status = stack.cli(&["status", "--extra"], &[PASSWORD]).await;
    assert_eq!(bad_status.status.code(), Some(2), "{}", text(&bad_status));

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

    // A mistyped hold is released through the same preview and confirmation.
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 hour'
         FROM fhost.links l WHERE l.id = $1 AND l.digest = fhost.generations.digest",
    )
    .bind(&link.id)
    .execute(&stack.site.pool)
    .await
    .unwrap();
    let release = [
        "action",
        "apply",
        "release_hold",
        "--reason",
        "operator_request",
        "--subject",
        &subject,
    ];
    let released = stack.cli(&release, &[PASSWORD, "apply"]).await;
    assert!(released.status.success(), "{}", text(&released));
    stack.no_live_sessions().await;
    assert_eq!(
        stack
            .count("SELECT count(*) FROM fhost.generations WHERE hold_until IS NOT NULL")
            .await,
        0
    );
    let again = stack.cli(&release, &[PASSWORD, "apply"]).await;
    assert_eq!(again.status.code(), Some(1), "{}", text(&again));
    assert!(text(&again).contains("409"), "{}", text(&again));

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

#[tokio::test]
async fn staff_tui_refuses_password_stdin_and_missing_terminal_with_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd_stdin = Command::new(env!("CARGO_BIN_EXE_0x0"));
    cmd_stdin
        .current_dir(dir.path())
        .args([
            "staff",
            "--endpoint",
            "https://staff.example",
            "--login",
            "admin",
            "--password-stdin",
            "tui",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out_stdin = cmd_stdin.output().unwrap();
    assert_eq!(out_stdin.status.code(), Some(2));
    assert!(
        text(&out_stdin).contains("--password-stdin"),
        "{}",
        text(&out_stdin)
    );

    let mut cmd_notty = Command::new(env!("CARGO_BIN_EXE_0x0"));
    cmd_notty
        .current_dir(dir.path())
        .args([
            "staff",
            "--endpoint",
            "https://staff.example",
            "--login",
            "admin",
            "tui",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out_notty = cmd_notty.output().unwrap();
    assert_eq!(out_notty.status.code(), Some(2));
    assert!(
        text(&out_notty).contains("terminal"),
        "{}",
        text(&out_notty)
    );
}
