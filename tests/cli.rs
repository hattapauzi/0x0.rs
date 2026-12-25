mod support;

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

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
