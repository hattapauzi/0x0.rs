mod support;

use std::{
    fs,
    path::Path,
    process::{Command, Output, Stdio},
    time::Duration,
};

use sha2::{Digest, Sha256};
use support::clamd::{Answer, Clamd};
use tokio::time::{sleep, timeout};
use zero_host::catalog::{import_lock, scan};

fn check(dir: &Path, vars: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_0x0"))
        .arg("check")
        .current_dir(dir)
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn database_uri_rejects_invalid_percent_escapes_without_disclosure() {
    let dir = tempfile::tempdir().unwrap();
    for (case, suffix, code) in [
        ("nonhex", "%ZZ@127.0.0.1:1/db", 2),
        ("one digit", "@127.0.0.1:1/db%A", 2),
        ("no digits", "@127.0.0.1:1/db%", 2),
        ("valid escapes", "%4a%25@127.0.0.1:1/db", 0),
    ] {
        let uri = format!("postgres://user:sentinel-secret{suffix}");
        let output = check(dir.path(), &[("DATABASE_URL", &uri)]);
        assert_eq!(output.status.code(), Some(code), "{case}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("sentinel-secret"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("sentinel-secret"));
    }
}

#[test]
fn database_inputs_are_exclusive_and_redacted() {
    const URI: &str = "postgres://user:sentinel-secret@127.0.0.1:1/db";
    let dir = tempfile::tempdir().unwrap();
    let run = |vars: &[(&str, &str)]| check(dir.path(), vars);
    let direct = run(&[("DATABASE_URL", URI)]);
    let absent = run(&[]);
    let unreadable = run(&[("DATABASE_URL_FILE", "secret")]);
    fs::write(dir.path().join("secret"), format!("{URI}\n")).unwrap();
    let from_file = run(&[("DATABASE_URL_FILE", "secret")]);
    let conflict = run(&[("DATABASE_URL", URI), ("DATABASE_URL_FILE", "secret")]);
    let secret = |contents: &[u8]| {
        fs::write(dir.path().join("secret"), contents).unwrap();
        run(&[("DATABASE_URL_FILE", "secret")])
    };
    let crlf = secret(format!("{URI}\r\n").as_bytes());
    let empty = secret(b"");
    let blank = secret(b" \t\r\n");
    let multiline = secret(format!("{URI}\n{URI}\n").as_bytes());
    let non_utf8 = secret(b"\xff");
    let at_limit_uri = format!("{URI}{}", "x".repeat(8192 - URI.len()));
    let at_limit = secret(at_limit_uri.as_bytes());
    let over_limit = secret(format!("{at_limit_uri}\n").as_bytes());
    let direct_at_limit = run(&[("DATABASE_URL", &at_limit_uri)]);
    let longer_uri = format!("{at_limit_uri}x");
    let direct_long_uri = run(&[("DATABASE_URL", &longer_uri)]);
    let bad_uri = run(&[(
        "DATABASE_URL",
        "postgres://user:sentinel-secret@127.0.0.1:bad/db",
    )]);
    let wrong_scheme = run(&[(
        "DATABASE_URL",
        "https://user:sentinel-secret@127.0.0.1:1/db",
    )]);
    let config = dir.path().join("config.toml");
    fs::write(&config, format!("[database]\nurl = \"{URI}\"\n")).unwrap();
    let from_toml = run(&[]);
    let empty_winner = run(&[("DATABASE_URL", "")]);
    fs::write(&config, format!("[database]\nurl = \"{longer_uri}\"\n")).unwrap();
    let toml_long_uri = run(&[]);
    fs::write(&config, "[database]\nurl = \"invalid\"\n").unwrap();
    let env_over_toml = run(&[("DATABASE_URL", URI)]);
    fs::write(&config, "[database]\nurl = \"sentinel-secret\n").unwrap();
    let bad_toml = run(&[]);

    for (case, output) in [
        ("direct", direct),
        ("secret file", from_file),
        ("CRLF secret file", crlf),
        ("TOML", from_toml),
        ("file at limit", at_limit),
        ("direct longer than file limit", direct_long_uri),
        ("TOML longer than file limit", toml_long_uri),
        ("direct at limit", direct_at_limit),
        ("environment overrides TOML", env_over_toml),
    ] {
        assert!(output.status.success(), "{case}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("sentinel-secret"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("sentinel-secret"));
    }
    for (case, output) in [
        ("conflict", conflict),
        ("unreadable", unreadable),
        ("empty", empty),
        ("blank", blank),
        ("multiline", multiline),
        ("non-UTF-8", non_utf8),
        ("over limit", over_limit),
        ("absent", absent),
        ("bad URI", bad_uri),
        ("wrong scheme", wrong_scheme),
        ("empty environment winner", empty_winner),
        ("bad TOML", bad_toml),
    ] {
        assert_eq!(output.status.code(), Some(2), "{case}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("sentinel-secret"),
            "{case}"
        );
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("sentinel-secret"),
            "{case}"
        );
    }
}

fn run_0x0(dir: &Path, args: &[&str], vars: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(args)
        .current_dir(dir)
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn public_config_precedence() {
    const DB: &str = "postgres://user:fixture@127.0.0.1:1/db";
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");

    // TOML alone succeeds.
    fs::write(
        &config,
        "[public]\norigin = \"https://toml.example\"\nui = false\nmax_bytes = 1024\nretention = \"fixed\"\nfixed_days = 7\n",
    )
    .unwrap();
    let toml_only = run_0x0(dir.path(), &["check"], &[("DATABASE_URL", DB)]);
    assert!(
        toml_only.status.success(),
        "TOML public config should pass: {}",
        String::from_utf8_lossy(&toml_only.stderr)
    );

    // Env overrides invalid TOML.
    fs::write(&config, "[public]\norigin = \"ftp://invalid\"\n").unwrap();
    let env_over_toml = run_0x0(
        dir.path(),
        &["check"],
        &[
            ("DATABASE_URL", DB),
            ("PUBLIC_ORIGIN", "https://env.example:8443/"),
            ("PUBLIC_UI", "false"),
            ("PUBLIC_MAX_BYTES", "2048"),
            ("PUBLIC_RETENTION", "permanent"),
        ],
    );
    assert!(
        env_over_toml.status.success(),
        "env should override TOML: {}",
        String::from_utf8_lossy(&env_over_toml.stderr)
    );

    // CLI overrides invalid env and TOML (including storage S3 fields).
    let ak_file = dir.path().join("ak");
    let sk_file = dir.path().join("sk");
    fs::write(&ak_file, "ak-fixture\n").unwrap();
    fs::write(&sk_file, "sk-fixture\n").unwrap();
    let cli_over_env = run_0x0(
        dir.path(),
        &[
            "--public-origin",
            "http://[::1]:8080",
            "--public-ui",
            "true",
            "--public-max-bytes",
            "4096",
            "--public-retention",
            "dynamic",
            "--public-min-days",
            "10",
            "--public-max-days",
            "20",
            "--storage-backend",
            "s3",
            "--storage-bucket",
            "cli-bucket",
            "--storage-endpoint",
            "https://s3.cli.example",
            "--storage-region",
            "us-west-2",
            "check",
        ],
        &[
            ("DATABASE_URL", DB),
            ("PUBLIC_ORIGIN", "ftp://invalid"),
            ("PUBLIC_UI", "not-a-bool"),
            ("PUBLIC_MAX_BYTES", "0"),
            ("PUBLIC_RETENTION", "bogus"),
            ("STORAGE_BACKEND", "bogus"),
            ("STORAGE_BUCKET", "env-bucket"),
            ("STORAGE_ENDPOINT", "http://insecure.example"),
            ("STORAGE_REGION", "eu-west-1"),
            ("STORAGE_ACCESS_KEY_FILE", ak_file.to_str().unwrap()),
            ("STORAGE_SECRET_KEY_FILE", sk_file.to_str().unwrap()),
        ],
    );
    assert!(
        cli_over_env.status.success(),
        "CLI should override env and TOML: {}",
        String::from_utf8_lossy(&cli_over_env.stderr)
    );
}

#[test]
fn public_config_reject_unsafe_origin() {
    const DB: &str = "postgres://user:fixture@127.0.0.1:1/db";
    let dir = tempfile::tempdir().unwrap();
    for bad in [
        "ftp://files.example",
        "javascript:alert(1)",
        "http://user:pass@files.example",
        "http://@files.example",
        "https://files.example?x=1",
        "https://files.example?",
        "https://files.example#frag",
        "https://files.example#",
        "https://files.example/sub",
        "https://files.example//",
        "https://files.example/\n",
        "https://files.example\r",
        " https://files.example",
        "https://files.example:0",
        "https://files.example:99999",
        "https://files.example:",
        "https://files.example\\foo",
        "https://999.999.999.999",
        "",
    ] {
        let output = run_0x0(
            dir.path(),
            &["check"],
            &[("DATABASE_URL", DB), ("PUBLIC_ORIGIN", bad)],
        );
        assert_eq!(output.status.code(), Some(2), "should reject {bad:?}");
    }
    for good in [
        "http://127.0.0.1:8080",
        "http://127.0.0.1:8080/",
        "https://files.example:8443",
        "http://[::1]:8080",
        "https://[2001:db8::1]:8443/",
        "https://files.example",
    ] {
        let output = run_0x0(
            dir.path(),
            &["check"],
            &[("DATABASE_URL", DB), ("PUBLIC_ORIGIN", good)],
        );
        assert!(
            output.status.success(),
            "should accept {good:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn public_config_store_secrets_redacted() {
    const DB: &str = "postgres://user:fixture@127.0.0.1:1/db";
    const SENTINEL_AK: &str = "ak-sentinel-do-not-leak";
    const SENTINEL_SK: &str = "sk-sentinel-do-not-leak";
    let dir = tempfile::tempdir().unwrap();
    let ak_file = dir.path().join("ak");
    let sk_file = dir.path().join("sk");
    fs::write(&ak_file, format!("{SENTINEL_AK}\n")).unwrap();
    fs::write(&sk_file, format!("{SENTINEL_SK}\n")).unwrap();

    // Conflicting env + _FILE must fail without leaking sentinel values.
    let conflict = run_0x0(
        dir.path(),
        &["check"],
        &[
            ("DATABASE_URL", DB),
            ("STORAGE_BACKEND", "s3"),
            ("STORAGE_BUCKET", "private-bucket"),
            ("STORAGE_ENDPOINT", "https://s3.example"),
            ("STORAGE_REGION", "us-east-1"),
            ("STORAGE_ACCESS_KEY", SENTINEL_AK),
            ("STORAGE_ACCESS_KEY_FILE", ak_file.to_str().unwrap()),
            ("STORAGE_SECRET_KEY_FILE", sk_file.to_str().unwrap()),
        ],
    );
    assert_eq!(conflict.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&conflict.stdout),
        String::from_utf8_lossy(&conflict.stderr)
    );
    assert!(!combined.contains(SENTINEL_AK));
    assert!(!combined.contains(SENTINEL_SK));

    let sk_conflict = run_0x0(
        dir.path(),
        &["check"],
        &[
            ("DATABASE_URL", DB),
            ("STORAGE_BACKEND", "s3"),
            ("STORAGE_BUCKET", "private-bucket"),
            ("STORAGE_ENDPOINT", "https://s3.example"),
            ("STORAGE_REGION", "us-east-1"),
            ("STORAGE_ACCESS_KEY_FILE", ak_file.to_str().unwrap()),
            ("STORAGE_SECRET_KEY", SENTINEL_SK),
            ("STORAGE_SECRET_KEY_FILE", sk_file.to_str().unwrap()),
        ],
    );
    assert_eq!(sk_conflict.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&sk_conflict.stdout),
        String::from_utf8_lossy(&sk_conflict.stderr)
    );
    assert!(!combined.contains(SENTINEL_AK));
    assert!(!combined.contains(SENTINEL_SK));

    // TOML must reject S3 secret keys without echoing sentinel values.
    let config = dir.path().join("config.toml");
    for (key, sentinel) in [("access_key", SENTINEL_AK), ("secret_key", SENTINEL_SK)] {
        fs::write(
            &config,
            format!(
                "[storage]\nbackend = \"s3\"\nbucket = \"private-bucket\"\nendpoint = \"https://s3.example\"\nregion = \"us-east-1\"\n{key} = \"{sentinel}\"\n"
            ),
        )
        .unwrap();
        let output = run_0x0(dir.path(), &["check"], &[("DATABASE_URL", DB)]);
        assert_eq!(output.status.code(), Some(2), "TOML {key} must be rejected");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!combined.contains(sentinel));
    }
    fs::remove_file(&config).unwrap();

    // Secret CLI flags must not exist.
    for flag in ["--storage-access-key", "--storage-secret-key"] {
        let output = run_0x0(
            dir.path(),
            &[flag, SENTINEL_AK, "check"],
            &[("DATABASE_URL", DB)],
        );
        assert_eq!(output.status.code(), Some(2), "{flag} should be rejected");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!combined.contains(SENTINEL_AK));
    }

    // Non-loopback plaintext HTTP S3 endpoint must be rejected.
    let insecure_s3 = run_0x0(
        dir.path(),
        &["check"],
        &[
            ("DATABASE_URL", DB),
            ("STORAGE_BACKEND", "s3"),
            ("STORAGE_BUCKET", "private-bucket"),
            ("STORAGE_ENDPOINT", "http://s3.example"),
            ("STORAGE_REGION", "us-east-1"),
            ("STORAGE_ACCESS_KEY_FILE", ak_file.to_str().unwrap()),
            ("STORAGE_SECRET_KEY_FILE", sk_file.to_str().unwrap()),
        ],
    );
    assert_eq!(insecure_s3.status.code(), Some(2));
}

#[test]
fn public_config_invalid_fails_before_bind() {
    use std::net::TcpListener;

    let public_guard = TcpListener::bind("127.0.0.1:0").unwrap();
    let public_addr = public_guard.local_addr().unwrap();
    drop(public_guard);
    let dir = tempfile::tempdir().unwrap();
    let output = run_0x0(
        dir.path(),
        &[
            "serve",
            "--public-bind",
            &public_addr.to_string(),
            "--public-origin",
            "ftp://invalid",
        ],
        &[("DATABASE_URL", "postgres://user:fixture@127.0.0.1:1/db")],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("public: origin"),
        "expected validation error, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(TcpListener::bind(public_addr).is_ok());

    let missing_data = dir.path().join("does-not-exist-data");
    let missing_scratch = dir.path().join("does-not-exist-scratch");
    let offline = run_0x0(
        dir.path(),
        &[
            "check",
            "--storage-root",
            missing_data.to_str().unwrap(),
            "--storage-scratch",
            missing_scratch.to_str().unwrap(),
        ],
        &[("DATABASE_URL", "postgres://user:fixture@127.0.0.1:1/db")],
    );
    assert!(offline.status.success());
    assert!(!missing_data.exists());
    assert!(!missing_scratch.exists());
}

#[test]
fn staff_origin_is_validated_without_disclosure() {
    const DB: (&str, &str) = ("DATABASE_URL", "postgres://user:fixture@127.0.0.1:1/db");
    let dir = tempfile::tempdir().unwrap();
    let run = |public: &str, staff: &str, development: &str| {
        let mut vars = vec![DB, ("ACCESS_STAFF_ORIGIN", staff)];
        if !public.is_empty() {
            vars.push(("PUBLIC_ORIGIN", public));
        }
        if !development.is_empty() {
            vars.push(("ACCESS_DEVELOPMENT", development));
        }
        check(dir.path(), &vars)
    };
    for (case, public, staff, development, code) in [
        ("remote https", "", "https://staff.example", "", 0),
        (
            "same host other port",
            "https://example.test",
            "https://example.test:8443",
            "",
            2,
        ),
        (
            "credentials",
            "",
            "https://user:sentinel-secret@staff.example",
            "",
            2,
        ),
        ("path", "", "https://staff.example/admin", "", 2),
        ("remote http", "", "http://staff.example", "", 2),
        (
            "remote http in development",
            "",
            "http://staff.example",
            "true",
            2,
        ),
        (
            "loopback http without development",
            "",
            "http://localhost:8082",
            "",
            2,
        ),
        (
            "loopback http in development",
            "",
            "http://localhost:8082",
            "true",
            0,
        ),
        (
            "same loopback host",
            "http://localhost:8080",
            "http://localhost:8082",
            "true",
            2,
        ),
        (
            "same loopback address",
            "",
            "http://127.0.0.1:8082",
            "true",
            2,
        ),
    ] {
        let output = run(public, staff, development);
        assert_eq!(output.status.code(), Some(code), "{case}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("sentinel-secret"), "{case}");
        if code == 2 {
            assert!(stderr.contains("access:"), "{case}: {stderr}");
        }
    }

    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        "[access]\nstaff_origin = \"https://toml.staff.example\"\n",
    )
    .unwrap();
    assert_eq!(check(dir.path(), &[DB]).status.code(), Some(0));
    let env_wins = check(
        dir.path(),
        &[DB, ("ACCESS_STAFF_ORIGIN", "http://staff.example")],
    );
    assert_eq!(env_wins.status.code(), Some(2));
    let host_bits = check(dir.path(), &[DB, ("ACCESS_TRUSTED_PROXIES", "10.0.0.1/8")]);
    assert_eq!(host_bits.status.code(), Some(2));
    fs::write(&config, "[bogus]\n").unwrap();
    let unknown = check(dir.path(), &[DB]);
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("[access]"));
}

#[test]
fn bootstrap_cli_requires_db_only_and_redacts_secrets() {
    use std::io::Write;
    use std::process::Stdio;

    const PASSWORD_SENTINEL: &str = "bootstrap-stdin-password-sentinel";
    const DB_PASSWORD_SENTINEL: &str = "db-password-sentinel";
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");

    // DB-only commands must not require [storage] settings or S3 secrets even if config.toml
    // specifies an S3 backend without credentials.
    fs::write(
        &config,
        "[storage]\nbackend = \"s3\"\nbucket = \"unused\"\nendpoint = \"https://s3.example\"\nregion = \"us-east-1\"\n",
    )
    .unwrap();

    let run_with_stdin = |args: &[&str], vars: &[(&str, &str)], stdin_bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_0x0"))
            .args(args)
            .current_dir(dir.path())
            .env_clear()
            .envs(vars.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .unwrap();
        child.wait_with_output().unwrap()
    };

    // Missing --password-stdin must fail without reading/echoing secrets.
    let missing_flag = run_with_stdin(
        &["staff", "bootstrap", "--name", "Admin"],
        &[(
            "DATABASE_URL",
            &format!("postgres://user:{DB_PASSWORD_SENTINEL}@127.0.0.1:1/db"),
        )],
        PASSWORD_SENTINEL.as_bytes(),
    );
    assert_eq!(missing_flag.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&missing_flag.stdout),
        String::from_utf8_lossy(&missing_flag.stderr)
    );
    assert!(!combined.contains(PASSWORD_SENTINEL));
    assert!(!combined.contains(DB_PASSWORD_SENTINEL));

    // Passing --password on argv must be rejected without echoing secrets.
    let argv_pw = run_with_stdin(
        &[
            "staff",
            "bootstrap",
            "--name",
            "Admin",
            "--password",
            PASSWORD_SENTINEL,
        ],
        &[(
            "DATABASE_URL",
            &format!("postgres://user:{DB_PASSWORD_SENTINEL}@127.0.0.1:1/db"),
        )],
        b"",
    );
    assert_eq!(argv_pw.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&argv_pw.stdout),
        String::from_utf8_lossy(&argv_pw.stderr)
    );
    assert!(!combined.contains(PASSWORD_SENTINEL));
    assert!(!combined.contains(DB_PASSWORD_SENTINEL));

    // Invalid name with valid stdin must fail without echoing stdin password, name, or DB credentials.
    let bad_name = run_with_stdin(
        &[
            "staff",
            "bootstrap",
            "--name",
            "bad name!",
            "--password-stdin",
        ],
        &[(
            "DATABASE_URL",
            &format!("postgres://user:{DB_PASSWORD_SENTINEL}@127.0.0.1:1/db"),
        )],
        format!("{PASSWORD_SENTINEL}\n").as_bytes(),
    );
    assert_eq!(bad_name.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_name.stdout),
        String::from_utf8_lossy(&bad_name.stderr)
    );
    assert!(!combined.contains(PASSWORD_SENTINEL));
    assert!(!combined.contains("bad name!"));
    assert!(!combined.contains(DB_PASSWORD_SENTINEL));

    // Unreachable DB with S3 config missing S3 secrets should attempt DB connect (not fail on storage)
    // and must never echo stdin password or DB credentials.
    let db_fail = run_with_stdin(
        &["staff", "bootstrap", "--name", "Admin", "--password-stdin"],
        &[(
            "DATABASE_URL",
            &format!("postgres://user:{DB_PASSWORD_SENTINEL}@127.0.0.1:1/db"),
        )],
        format!("{PASSWORD_SENTINEL}\n").as_bytes(),
    );
    assert_eq!(db_fail.status.code(), Some(1));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&db_fail.stdout),
        String::from_utf8_lossy(&db_fail.stderr)
    );
    assert!(
        combined.contains("database:"),
        "expected DB failure (not storage failure), got: {combined}"
    );
    assert!(!combined.contains(PASSWORD_SENTINEL));
    assert!(!combined.contains(DB_PASSWORD_SENTINEL));

    // `migrate` with S3 config missing S3 secrets must also not fail on storage validation.
    let migrate_db_fail = run_0x0(
        dir.path(),
        &["migrate"],
        &[(
            "DATABASE_URL",
            &format!("postgres://user:{DB_PASSWORD_SENTINEL}@127.0.0.1:1/db"),
        )],
    );
    assert_eq!(migrate_db_fail.status.code(), Some(1));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&migrate_db_fail.stdout),
        String::from_utf8_lossy(&migrate_db_fail.stderr)
    );
    assert!(
        combined.contains("database:"),
        "expected DB failure (not storage failure), got: {combined}"
    );
    assert!(!combined.contains(DB_PASSWORD_SENTINEL));
}

#[test]
fn staff_and_maintenance_need_no_server_settings() {
    let dir = tempfile::tempdir().unwrap();
    // Unreadable as server configuration: a remote command must not load it.
    fs::write(dir.path().join("config.toml"), "not toml [").unwrap();
    let stderr = |output: &Output| String::from_utf8_lossy(&output.stderr).into_owned();

    let missing = run_0x0(dir.path(), &["staff", "audit"], &[]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(stderr(&missing).contains("STAFF_ENDPOINT"));
    let from_env = run_0x0(
        dir.path(),
        &["staff", "audit"],
        &[
            ("STAFF_ENDPOINT", "http://staff.example.test"),
            ("STAFF_LOGIN", "admin"),
        ],
    );
    assert_eq!(from_env.status.code(), Some(2));
    assert!(stderr(&from_env).contains("https://"));

    fs::remove_file(dir.path().join("config.toml")).unwrap();
    let scrub = ["maintenance", "scrub-attribution"];
    let no_database = run_0x0(dir.path(), &scrub, &[]);
    assert_eq!(no_database.status.code(), Some(2));
    assert!(stderr(&no_database).contains("DATABASE_URL"));
    let bad_window = run_0x0(
        dir.path(),
        &scrub,
        &[
            (
                "DATABASE_URL",
                "postgres://user:sentinel-secret@127.0.0.1:1/db",
            ),
            ("ACCESS_ATTRIBUTION_DAYS", "3651"),
        ],
    );
    assert_eq!(bad_window.status.code(), Some(2));
    assert!(stderr(&bad_window).contains("attribution_days"));
    assert!(!stderr(&bad_window).contains("sentinel-secret"));
}

/// Settings a command that needs only the database must never read.
const NO_SERVER: [(&str, &str); 3] = [
    ("STORAGE_BACKEND", "nonsense"),
    ("PUBLIC_ORIGIN", "nonsense"),
    ("ACCESS_STAFF_ORIGIN", "nonsense"),
];

#[sqlx::test]
async fn scheduler_needs_no_storage(pool: sqlx::PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let url = support::replica::database_url(&pool).await;
    let mut vars = NO_SERVER.to_vec();
    vars.push(("DATABASE_URL", &url));
    let run = |args: &[&str]| {
        let output = run_0x0(dir.path(), args, &vars);
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };

    assert_eq!(run(&["scheduler", "--once"]).0, Some(0));
    assert_eq!(
        run(&["prune", "--job", "bans"]),
        (Some(0), "bans already queued\n".into())
    );
    sqlx::query("DELETE FROM fhost.jobs")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        run(&["prune", "--job", "bans"]),
        (Some(0), "bans created\n".into())
    );
    assert_eq!(
        run(&["prune"]),
        (
            Some(0),
            "reclaim created\nattribution created\nbans already queued\n\
             purges created\nhousekeeping created\nscans created\nnsfw created\n"
                .into()
        )
    );
    // Nothing has succeeded yet, but the command itself ran.
    let (code, stdout) = run(&["maintenance", "status"]);
    assert_eq!(code, Some(1));
    assert_eq!(stdout.lines().count(), 7, "{stdout}");
    assert_eq!(run(&["prune", "--job", "bogus"]).0, Some(2));

    // Nothing listens on port 1: each command fails at startup, on the database.
    let down = "postgres://user:sentinel-secret@127.0.0.1:1/db";
    for args in [
        &["scheduler", "--once"][..],
        &["scheduler"],
        &["prune"],
        &["maintenance", "status"],
    ] {
        let output = run_0x0(dir.path(), args, &[("DATABASE_URL", down)]);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr, "database: failed to connect to PostgreSQL\n");
    }
    for args in [&["worker"][..], &["worker", "--drain"]] {
        let output = run_0x0(dir.path(), args, &[("DATABASE_URL", down)]);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr, "database: failed to connect to PostgreSQL\n");
    }
}

#[test]
fn expired_link_days_setting() {
    const DB: (&str, &str) = ("DATABASE_URL", "postgres://user:fixture@127.0.0.1:1/db");
    const NAME: &str = "MAINTENANCE_EXPIRED_LINK_DAYS";
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let toml = |value: &str| {
        fs::write(
            &config,
            format!("[maintenance]\nexpired_link_days = {value}\n"),
        )
        .unwrap()
    };
    let run = |flag: Option<&str>, env: Option<&str>| {
        // Joined, so that `-1` is read as a value.
        let flag = flag.map(|value| format!("--maintenance-expired-link-days={value}"));
        let mut args = vec!["check"];
        args.extend(flag.as_deref());
        let mut vars = vec![DB];
        vars.extend(env.map(|value| (NAME, value)));
        let output = run_0x0(dir.path(), &args, &vars);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if output.status.code() != Some(0) {
            assert_eq!(output.status.code(), Some(2), "{stderr}");
            assert!(
                stderr.contains("expired_link_days") || stderr.contains("expired-link-days"),
                "the setting is not named: {stderr}"
            );
        }
        output.status.success()
    };

    assert!(run(None, None), "default");
    for good in ["1", "30", "3650"] {
        assert!(run(None, Some(good)), "{good}");
        assert!(run(Some(good), None), "{good}");
    }
    for bad in ["0", "3651", "", "thirty", "-1", "4294967296"] {
        assert!(!run(None, Some(bad)), "environment {bad:?}");
        assert!(!run(Some(bad), None), "flag {bad:?}");
    }
    for bad in ["0", "3651"] {
        toml(bad);
        // `run` checks that the failure names the setting.
        assert!(!run(None, None), "TOML {bad}");
    }
    toml("\"30\"");
    let text = run_0x0(dir.path(), &["check"], &[DB]);
    assert_eq!(text.status.code(), Some(2), "TOML text");
    // The winner is judged; what it overrides is not.
    toml("0");
    assert!(run(None, Some("7")), "environment over TOML");
    assert!(run(Some("7"), Some("0")), "flag over environment");
    toml("7");
    assert!(run(None, None), "TOML");
    assert!(!run(None, Some("0")), "environment over TOML");
    assert!(!run(Some("0"), Some("7")), "flag over environment");
}

#[sqlx::test]
async fn prune_queues_every_kind_when_stdout_is_closed(pool: sqlx::PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = Command::new(env!("CARGO_BIN_EXE_0x0"))
        .arg("prune")
        .current_dir(dir.path())
        .env_clear()
        .env("DATABASE_URL", support::replica::database_url(&pool).await)
        .stdout(writer)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.jobs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(queued, 7);
}

// `0x0 import`. Synthetic files only.

/// A server's storage and scratch space, and an export beside them.
struct Import {
    dir: tempfile::TempDir,
    url: String,
    rows: String,
    ids: i64,
}

impl Import {
    async fn new(pool: &sqlx::PgPool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for part in ["up", "data", "scratch"] {
            fs::create_dir(dir.path().join(part)).unwrap();
        }
        Self {
            dir,
            url: support::replica::database_url(pool).await,
            rows: "id,sha256,token,link,ext,removed,original_name,revision\n".into(),
            ids: 0,
        }
    }

    fn row(&mut self, tag: char, digest: &str, removed: char) {
        self.ids += 1;
        let (id, link) = (self.ids, tag.to_string().repeat(64));
        self.rows += &format!("{id},{digest},\\N,{link},.txt,{removed},{tag}.txt,b2c3d4e5f6a7\n");
        fs::write(self.dir.path().join("rows.csv"), &self.rows).unwrap();
    }

    fn file(&mut self, tag: char, bytes: &[u8]) {
        let digest: String = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        fs::write(self.dir.path().join("up").join(&digest), bytes).unwrap();
        self.row(tag, &digest, 'f');
    }

    fn command(&self, extra: &[&str], vars: &[(&str, &str)]) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_0x0"));
        command
            .args(["import", "--rows", "rows.csv", "--files", "up"])
            .args(["--source-max-mib", "8192"])
            .args(extra)
            .current_dir(self.dir.path())
            .env_clear()
            .env("DATABASE_URL", &self.url)
            .env("STORAGE_ROOT", "data")
            .env("STORAGE_SCRATCH", "scratch")
            .envs(vars.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    /// The exit code, the report and the messages.
    async fn run(&self, extra: &[&str], vars: &[(&str, &str)]) -> (i32, String, String) {
        finished(self.command(extra, vars).spawn().unwrap(), 60).await
    }
}

async fn finished(child: tokio::process::Child, seconds: u64) -> (i32, String, String) {
    let output = timeout(Duration::from_secs(seconds), child.wait_with_output())
        .await
        .expect("it did not end")
        .unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (
        output.status.code().expect("ended by a signal"),
        text(output.stdout),
        text(output.stderr),
    )
}

fn terminate(child: &tokio::process::Child) {
    // SAFETY: our own child, not yet reaped.
    let sent = unsafe { libc::kill(child.id().unwrap() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(sent, 0);
}

async fn links(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM fhost.links")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn require_scans(pool: &sqlx::PgPool) {
    scan::apply(pool, true, 7, None).await.unwrap();
}

#[test]
fn import_needs_the_old_limit() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_0x0(
        dir.path(),
        &["import", "--rows", "rows.csv", "--files", "up"],
        &[],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--source-max-mib"));
}

#[sqlx::test(migrations = false)]
async fn import_needs_a_ready_schema(pool: sqlx::PgPool) {
    let mut export = Import::new(&pool).await;
    export.file('a', b"one");
    let (code, stdout, stderr) = export.run(&[], &[]).await;
    assert_eq!((code, stdout.as_str()), (1, ""));
    assert_eq!(stderr, "database: schema is not ready\n");
}

#[sqlx::test]
async fn import_exit_codes(pool: sqlx::PgPool) {
    let mut export = Import::new(&pool).await;
    export.file('a', b"one");

    let (code, report, _) = export.run(&[], &[]).await;
    assert_eq!(code, 0, "{report}");
    assert!(report.contains("to import: 1\n"), "{report}");
    assert!(report.contains("Nothing was written."), "{report}");
    assert_eq!(links(&pool).await, 0);

    let lock = import_lock(&pool).await.unwrap().expect("free");
    let (code, report, stderr) = export.run(&["--apply"], &[]).await;
    assert_eq!((code, report.as_str()), (1, ""), "{stderr}");
    assert!(stderr.contains("another import is running"), "{stderr}");
    assert_eq!(links(&pool).await, 0);
    // a dry run needs no lock
    assert_eq!(export.run(&[], &[]).await.0, 0);
    drop(lock);

    let (code, report, _) = export.run(&["--apply"], &[]).await;
    assert_eq!(code, 0, "{report}");
    assert!(report.contains("\nimported: 1\n"), "{report}");
    assert!(!report.contains("Nothing was written."), "{report}");
    assert_eq!(links(&pool).await, 1);

    let (code, _, stderr) = export.run(&["--exclude", "nothing.txt"], &[]).await;
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("nothing.txt"), "{stderr}");

    export.row('b', &"b".repeat(64), 'f');
    export.row('c', &"c".repeat(64), 't');
    for args in [&[][..], &["--apply"]] {
        let (code, report, stderr) = export.run(args, &[]).await;
        assert_eq!(code, 1, "{report}{stderr}");
        assert!(report.contains(".txt: file missing\n"), "{report}");
        assert_eq!(links(&pool).await, 1, "a block was written");
    }

    fs::write(export.dir.path().join("rows.csv"), "id,sha256\n").unwrap();
    let (code, _, stderr) = export.run(&[], &[]).await;
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("header"), "{stderr}");
}

/// A ZIP archive of one stored entry `a` of `size` bytes.
fn zip(size: u32) -> Vec<u8> {
    // version, then flags, method, time, date and CRC
    let mut start = 20u16.to_le_bytes().to_vec();
    start.extend_from_slice(&[0; 12]);
    for field in [size, size] {
        start.extend_from_slice(&field.to_le_bytes());
    }
    // the name's length, the extra's
    start.extend_from_slice(&[1, 0, 0, 0]);
    let mut zip = [b"PK\x03\x04".as_slice(), &start, b"a"].concat();
    zip.resize(zip.len() + size as usize, b'z');
    let directory = zip.len() as u32;
    // as above, then no comment, disk or attributes, and the entry's offset
    zip.extend_from_slice(b"PK\x01\x02\x14\x00");
    zip.extend_from_slice(&start);
    zip.extend_from_slice(&[0; 14]);
    zip.push(b'a');
    let length = zip.len() as u32 - directory;
    zip.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    zip.extend_from_slice(&length.to_le_bytes());
    zip.extend_from_slice(&directory.to_le_bytes());
    zip.extend_from_slice(&[0; 2]);
    zip
}

#[sqlx::test]
async fn import_takes_the_scan_limit_when_scans_are_required(pool: sqlx::PgPool) {
    let mut export = Import::new(&pool).await;
    // too long to inspect from its head, so inspection makes a copy under the catalog's limit
    export.file('a', &zip(100_000));
    let daemon = Clamd::clean();
    let vars = [
        ("PUBLIC_MAX_BYTES", "100"),
        ("SCAN_MAX_BYTES", "1048576"),
        ("SCAN_CLAMD_SOCKET", daemon.socket.to_str().unwrap()),
    ];

    // nothing requires a scan: what an upload may be
    let (code, report, _) = export.run(&["--apply"], &vars).await;
    assert_eq!(code, 1, "{report}");
    assert!(report.contains("file over the size limit"), "{report}");

    require_scans(&pool).await;
    let (code, _, stderr) = export.run(&["--apply"], &vars[..2]).await;
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("SCAN_CLAMD_SOCKET"), "{stderr}");
    assert_eq!(links(&pool).await, 0);

    let (code, report, stderr) = export.run(&["--apply"], &vars).await;
    assert_eq!(code, 0, "{report}{stderr}");
    assert!(report.contains("\nimported: 1\n"), "{report}");
    assert_eq!(daemon.scans(), 1);
}

#[sqlx::test]
async fn an_unchecked_file_fails_the_command(pool: sqlx::PgPool) {
    require_scans(&pool).await;
    let mut export = Import::new(&pool).await;
    export.file('a', b"one");
    let daemon = Clamd::new(|_| Answer::Close);
    let socket = daemon.socket.to_str().unwrap();
    let (code, report, _) = export
        .run(&["--apply"], &[("SCAN_CLAMD_SOCKET", socket)])
        .await;
    assert_eq!(code, 1, "{report}");
    assert!(report.contains("could not be checked: 1\n"), "{report}");
}

#[sqlx::test]
async fn a_signal_during_a_scan_ends_the_import_and_its_lease(pool: sqlx::PgPool) {
    require_scans(&pool).await;
    let mut export = Import::new(&pool).await;
    export.file('a', b"one");
    let daemon = Clamd::new(|_| Answer::Hold);
    let socket = daemon.socket.to_str().unwrap();
    let child = export
        .command(&["--apply"], &[("SCAN_CLAMD_SOCKET", socket)])
        .spawn()
        .unwrap();
    let _held = daemon.next().await;
    terminate(&child);
    let (code, report, stderr) = finished(child, 5).await;

    assert_eq!(code, 1, "{report}{stderr}");
    let stopped = format!("stopped: interrupted at {}.txt\n", "a".repeat(64));
    assert!(report.contains(&stopped), "{report}");
    let leases: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.scans WHERE lease_until IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leases, 0);
}

#[sqlx::test]
async fn a_signal_while_a_large_file_is_hashed_ends_the_import(pool: sqlx::PgPool) {
    let mut export = Import::new(&pool).await;
    // sparse: it takes a debug build minutes to hash, and no space
    let digest = "d".repeat(64);
    let path = export.dir.path().join("up").join(&digest);
    let file = fs::File::create(&path).unwrap();
    file.set_len(4 << 30).unwrap();
    export.row('a', &digest, 'f');
    let large = "8589934592";
    let vars = [
        ("PUBLIC_MAX_BYTES", large),
        ("ACCESS_UPLOAD_BYTES_PER_HOUR", large),
    ];
    let child = export.command(&["--apply"], &vars).spawn().unwrap();
    let open = format!("/proc/{}/fd", child.id().unwrap());
    let path = path.canonicalize().unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            let reading = fs::read_dir(&open)
                .unwrap()
                .any(|fd| fd.is_ok_and(|fd| fs::read_link(fd.path()).is_ok_and(|to| to == path)));
            if reading {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the file was not opened");
    terminate(&child);
    let (code, report, stderr) = finished(child, 5).await;

    assert_eq!((code, report.as_str()), (1, ""), "{stderr}");
    assert!(stderr.contains("import: interrupted"), "{stderr}");
    assert_eq!(links(&pool).await, 0);
}
