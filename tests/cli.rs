use std::{fs, process::Command};

#[test]
fn database_inputs_are_exclusive_and_redacted() {
    const URI: &str = "postgres://user:sentinel-secret@127.0.0.1:1/db";
    let dir = tempfile::tempdir().unwrap();
    let run = |vars: &[(&str, &str)]| {
        Command::new(env!("CARGO_BIN_EXE_0x0"))
            .arg("check")
            .current_dir(dir.path())
            .env_clear()
            .envs(vars.iter().copied())
            .output()
            .unwrap()
    };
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
    let direct_over_limit = run(&[("DATABASE_URL", &format!("{at_limit_uri}x"))]);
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
        ("direct over limit", direct_over_limit),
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
