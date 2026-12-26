//! The NSFW policy, the score table, and the trigger that holds older servers to them.

mod support;

use std::time::Duration;

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection, PgPool};
use support::{WAIT, replica::database_url, session, wait_for_blocker};
use tokio::time::{sleep, timeout};
use uuid::Uuid;
use zero_host::{
    catalog::{ByteClass, ByteKind, CanonicalName, Limits, nsfw, scan},
    media::Sampling,
    retention::Retention,
};

/// `0x0` with nothing but the database and `settings`, its exit code and output.
async fn zero(
    pool: &PgPool,
    args: &[&str],
    settings: &[(&str, &str)],
) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(args)
        .current_dir(dir.path())
        .env_clear()
        .env("DATABASE_URL", database_url(pool).await)
        .envs(settings.iter().copied())
        .kill_on_drop(true)
        .output();
    let output = timeout(WAIT, output).await.unwrap().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        output.status.code(),
        text(output.stdout),
        text(output.stderr),
    )
}

/// `policy apply` with virus scans off unless `settings` say otherwise; what it printed.
async fn apply(pool: &PgPool, settings: &[(&str, &str)]) -> String {
    let settings = [&[("SCAN_VIRUS", "off")], settings].concat();
    let (code, stdout, stderr) = zero(pool, &["policy", "apply"], &settings).await;
    assert_eq!(code, Some(0), "{stderr}");
    stdout
}

async fn status(pool: &PgPool) -> (Option<i32>, String) {
    let (code, stdout, stderr) = zero(pool, &["policy", "status"], &[]).await;
    let line = stdout.lines().last().unwrap_or_default().to_owned();
    assert!(line.starts_with("nsfw="), "{stdout}{stderr}");
    (code, line)
}

const REJECT: [(&str, &str); 1] = [("SCAN_NSFW", "reject")];
const DETECT: [(&str, &str); 1] = [("SCAN_NSFW", "detect")];
const OFF: [(&str, &str); 1] = [("SCAN_NSFW", "off")];
/// The model of every score in these tests.
const MODEL: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn sha(name: &str) -> Vec<u8> {
    Sha256::digest(name.as_bytes()).to_vec()
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM fhost.{table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// What inspection leaves behind before a v0.6 server publishes: the staged bytes and,
/// unless `class` is none, what was detected in them.
async fn staged(pool: &PgPool, name: &str, class: Option<&str>) -> Uuid {
    let generation = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.generations
             (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, 'private/' || $1::text, 'ordinary', 'verified', gen_random_uuid(),
             clock_timestamp(), $2, 1)",
    )
    .bind(generation)
    .bind(sha(name))
    .execute(pool)
    .await
    .unwrap();
    if let Some(class) = class {
        sqlx::query(
            "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
             VALUES ($1, 1, CASE WHEN $2 = 'text' THEN 'text' ELSE 'binary' END, $2)",
        )
        .bind(generation)
        .bind(class)
        .execute(pool)
        .await
        .unwrap();
    }
    generation
}

/// The statements of the v0.6 publish path (`publish_attempt`), which knows no NSFW
/// policy. The link's ID is the content's `name`.
async fn v06_insert(
    connection: &mut PgConnection,
    name: &str,
    extension: &str,
    generation: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(7_418_293_105_912_350_i64)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "INSERT INTO fhost.payloads (digest, subject_id) VALUES ($1, gen_random_uuid())
         ON CONFLICT (digest) DO NOTHING",
    )
    .bind(sha(name))
    .execute(&mut *connection)
    .await?;
    sqlx::query("SELECT digest FROM fhost.payloads WHERE digest = $1 FOR UPDATE")
        .bind(sha(name))
        .fetch_one(&mut *connection)
        .await?;
    sqlx::query("UPDATE fhost.generations SET state = 'present' WHERE generation = $1")
        .bind(generation)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "UPDATE fhost.payloads SET generation = $2, size = 1, kind = COALESCE(kind, 'binary')
         WHERE digest = $1",
    )
    .bind(sha(name))
    .bind(generation)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO fhost.links (id, subject_id, digest, extension, canonical_name, state, expires_at)
         VALUES ($1, gen_random_uuid(), $2, $3, $1, 'active', clock_timestamp() + interval '1 day')",
    )
    .bind(name)
    .bind(sha(name))
    .bind(extension)
    .execute(&mut *connection)
    .await
    .map(drop)
}

/// The trigger's own SQLSTATE, or `code`, which tells the refusal apart from an outage.
fn refused_as(result: Result<(), sqlx::Error>, code: &str) -> bool {
    match result {
        Ok(()) => false,
        Err(error) => {
            let found = error.as_database_error().and_then(|e| e.code());
            assert_eq!(found.as_deref(), Some(code), "{error}");
            true
        }
    }
}

fn refused(result: Result<(), sqlx::Error>) -> bool {
    refused_as(result, "ZS002")
}

async fn publish(
    pool: &PgPool,
    name: &str,
    extension: &str,
    class: Option<&str>,
) -> Result<(), sqlx::Error> {
    let generation = staged(pool, name, class).await;
    let mut tx = pool.begin().await?;
    v06_insert(&mut tx, name, extension, generation).await?;
    tx.commit().await
}

/// Sets `columns` of the score row of the content `name`, creating it.
async fn row(pool: &PgPool, name: &str, columns: &str, values: &str) {
    sqlx::query("INSERT INTO fhost.payloads (digest) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(sha(name))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(&format!(
        "INSERT INTO fhost.media_scores (digest, {columns}) VALUES ($1, {values})"
    ))
    .bind(sha(name))
    .execute(pool)
    .await
    .unwrap();
}

const SCORE: &str = "model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at";

/// A score of `score` taken every `seconds`.
async fn scored(pool: &PgPool, name: &str, score: &str, seconds: u32) {
    let values = format!("'{MODEL}', {seconds}, 120, {score}, 1, '{{}}', clock_timestamp()");
    row(pool, name, SCORE, &values).await;
}

#[sqlx::test]
async fn apply_writes_a_policy_only_when_it_changes(pool: PgPool) {
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    // Off without a row is what no row means: nothing is stored.
    assert_eq!(
        apply(&pool, &[]).await,
        "revision 1: virus off, rescan every 7 days\n"
    );
    assert_eq!(apply(&pool, &OFF).await, "unchanged\n");
    assert_eq!(catalog.nsfw_policy().await.unwrap(), None);

    assert_eq!(
        apply(&pool, &DETECT).await,
        "nsfw revision 1: detect, threshold 0.8, a frame every 5 seconds, at most 120 frames, \
         files up to 100663296 bytes\n"
    );
    assert_eq!(apply(&pool, &DETECT).await, "unchanged\n");
    assert_eq!(count(&pool, "scan_policies").await, 1);
    assert_eq!(
        catalog.nsfw_policy().await.unwrap(),
        Some(nsfw::Policy {
            revision: 1,
            mode: nsfw::Mode::Detect,
            threshold: 0.8,
            sampling: Sampling {
                seconds: 5,
                max_frames: 120
            },
            max_bytes: 96 << 20,
        })
    );

    // Only the malware policy changes.
    let required = [("SCAN_VIRUS", "required"), DETECT[0]];
    assert_eq!(
        apply(&pool, &required).await,
        "revision 2: virus required, rescan every 7 days\n"
    );
    assert_eq!(count(&pool, "nsfw_policies").await, 1);

    // Both at once, then each setting on its own.
    let all = [
        ("SCAN_NSFW", "reject"),
        ("SCAN_NSFW_THRESHOLD", "0.01"),
        ("SCAN_NSFW_FRAME_SECONDS", "600"),
        ("SCAN_NSFW_MAX_FRAMES", "600"),
        ("SCAN_NSFW_MAX_BYTES", "1"),
    ];
    assert_eq!(
        apply(&pool, &all).await,
        "revision 3: virus off, rescan every 7 days\n\
         nsfw revision 2: reject, threshold 0.01, a frame every 600 seconds, at most 600 frames, \
         files up to 1 bytes\n"
    );
    for (index, value) in [(1, "1"), (2, "1"), (3, "4"), (4, "2")] {
        let mut changed = all;
        changed[index].1 = value;
        assert!(
            apply(&pool, &changed).await.starts_with("nsfw revision "),
            "{}",
            changed[index].0
        );
    }
    assert_eq!(count(&pool, "scan_policies").await, 3);
    assert_eq!(count(&pool, "nsfw_policies").await, 6);
    // Turning it off again is a change like any other.
    assert!(apply(&pool, &OFF).await.contains("nsfw revision 7: off, "));
}

#[sqlx::test]
async fn settings_are_named_in_errors(pool: PgPool) {
    let cases = [
        ("SCAN_NSFW", "on"),
        ("SCAN_NSFW", ""),
        ("SCAN_NSFW_THRESHOLD", "0.009"),
        ("SCAN_NSFW_THRESHOLD", "1.01"),
        ("SCAN_NSFW_THRESHOLD", "nan"),
        ("SCAN_NSFW_THRESHOLD", "high"),
        ("SCAN_NSFW_FRAME_SECONDS", "0"),
        ("SCAN_NSFW_FRAME_SECONDS", "601"),
        ("SCAN_NSFW_MAX_FRAMES", "3"),
        ("SCAN_NSFW_MAX_FRAMES", "601"),
        ("SCAN_NSFW_MAX_BYTES", "0"),
        ("SCAN_NSFW_MAX_BYTES", "9223372036854775808"),
    ];
    for (name, value) in cases {
        let settings = [("SCAN_VIRUS", "off"), (name, value)];
        let (code, stdout, stderr) = zero(&pool, &["policy", "apply"], &settings).await;
        assert_eq!((code, stdout.as_str()), (Some(2), ""), "{settings:?}");
        assert!(
            stderr.contains(&format!("{name} ")),
            "{settings:?}: {stderr}"
        );
    }
    assert_eq!(count(&pool, "scan_policies").await, 0);
    assert_eq!(count(&pool, "nsfw_policies").await, 0);

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        "[scan]\nvirus = \"off\"\nnsfw = \"reject\"\nnsfw_threshold = 1\n\
         nsfw_frame_seconds = 2\nnsfw_max_frames = 4\nnsfw_max_bytes = 4\n",
    )
    .unwrap();
    let args = ["--config", config.to_str().unwrap(), "policy", "apply"];
    let (_, stdout, stderr) = zero(&pool, &args, &[]).await;
    assert!(
        stdout.ends_with(
            "nsfw revision 1: reject, threshold 1, a frame every 2 seconds, at most 4 frames, \
             files up to 4 bytes\n"
        ),
        "{stdout}{stderr}"
    );
}

#[sqlx::test]
async fn sql_and_rust_agree_on_what_is_media(pool: PgPool) {
    let listed: Vec<String> = sqlx::query_scalar("SELECT unnest(fhost.media_extensions())")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(listed, nsfw::MEDIA_EXTENSIONS);
    let others = [
        "", ".txt", ".bin", ".svg", ".pdf", ".zip", ".mp3", ".m4a", ".ts", ".jpg.txt", ".tar.gz",
    ];
    let odd = [".JPG", ".Mp4", ".tar.png"];
    // Every class inspection can detect.
    let classes = [
        "jpeg", "png", "gif", "webp", "mp4", "webm", "ftyp", "ebml", "bmp", "ico", "tiff", "jxl",
        "pdf", "zip", "svg", "xml", "html", "text", "binary",
    ];
    for extension in nsfw::MEDIA_EXTENSIONS.iter().chain(&others).chain(&odd) {
        for class in classes {
            let parsed = match class {
                "text" => ByteClass::Text,
                "binary" => ByteClass::Binary,
                token => ByteClass::Format(token.to_owned()),
            };
            let sql: bool = sqlx::query_scalar("SELECT fhost.is_media($1, $2)")
                .bind(class)
                .bind(extension)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(
                sql,
                nsfw::is_media(&parsed, extension),
                "{class} {extension}"
            );
        }
    }
    for (extension, expected) in [(".JPG", true), (".tar.png", true), (".jpg.txt", false)] {
        assert_eq!(nsfw::is_media(&ByteClass::Text, extension), expected);
    }
    // Pictures and videos inspection names but nothing serves inline.
    for class in ["ftyp", "ebml", "bmp", "ico", "tiff", "jxl"] {
        assert!(
            nsfw::is_media(&ByteClass::Format(class.into()), ".txt"),
            "{class}"
        );
    }
}

#[sqlx::test]
async fn off_and_detect_refuse_nothing(pool: PgPool) {
    publish(&pool, "never", ".jpg", Some("jpeg")).await.unwrap();
    for settings in [OFF, DETECT] {
        apply(&pool, &settings).await;
        let name = settings[0].1;
        publish(&pool, name, ".jpg", Some("jpeg")).await.unwrap();
        let over = format!("over-{name}");
        scored(&pool, &over, "1", 5).await;
        publish(&pool, &over, ".jpg", Some("jpeg")).await.unwrap();
    }
}

#[sqlx::test]
async fn reject_holds_an_older_server_to_the_score(pool: PgPool) {
    apply(&pool, &REJECT).await;
    // The class says media, whatever the name; the name says so, whatever is known.
    assert!(refused(publish(&pool, "a", ".txt", Some("jpeg")).await));
    assert!(refused(publish(&pool, "b", ".txt", Some("mp4")).await));
    assert!(refused(publish(&pool, "c", ".jpg", Some("text")).await));
    assert!(refused(publish(&pool, "d", ".HEIC", Some("binary")).await));
    assert!(refused(publish(&pool, "e", ".webm", None).await));
    // Not media by either.
    publish(&pool, "f", ".txt", Some("text")).await.unwrap();
    publish(&pool, "g", ".svg", Some("svg")).await.unwrap();
    publish(&pool, "h", ".pdf", Some("pdf")).await.unwrap();
    publish(&pool, "i", ".bin", None).await.unwrap();

    for (name, score, seconds, passes) in [
        ("below", "0.1", 5, true),
        ("at", "0.8", 5, true),
        ("over", "0.81", 5, false),
        ("stale", "0.1", 6, false),
    ] {
        scored(&pool, name, score, seconds).await;
        let result = publish(&pool, name, ".jpg", Some("jpeg")).await;
        assert_eq!(!refused(result), passes, "{name}");
    }
    let values = format!("'{MODEL}', 5, 121, 0, 1, '{{}}', clock_timestamp()");
    row(&pool, "frames", SCORE, &values).await;
    assert!(refused(
        publish(&pool, "frames", ".jpg", Some("jpeg")).await
    ));
    for failure in ["scorer", "decoder", "unsupported", "limit", "storage"] {
        row(&pool, failure, "failure", &format!("'{failure}'")).await;
        assert!(refused(publish(&pool, failure, ".jpg", Some("jpeg")).await));
    }
    // A failure of the file itself, found under the policy in force, lets it through.
    const FOUND: &str = "(SELECT max(revision) FROM fhost.nsfw_policies)";
    for (failure, passes) in [
        ("scorer", false),
        ("storage", false),
        ("decoder", true),
        ("unsupported", true),
        ("limit", true),
    ] {
        let name = format!("{failure}-now");
        let values = format!("'{failure}', {FOUND}");
        row(&pool, &name, "failure, failed_revision", &values).await;
        let result = publish(&pool, &name, ".jpg", Some("jpeg")).await;
        assert_eq!(!refused(result), passes, "{failure}");
        // Not over an older model's score.
        let name = format!("{failure}-over");
        let columns = format!("{SCORE}, failure, failed_revision");
        let values =
            format!("'{MODEL}', 5, 120, 1, 1, '{{}}', clock_timestamp(), '{failure}', {FOUND}");
        row(&pool, &name, &columns, &values).await;
        assert!(refused(publish(&pool, &name, ".jpg", Some("jpeg")).await));
    }
    // Content that was taken for media stays media under a harmless name.
    scored(&pool, "renamed", "0.9", 5).await;
    assert!(refused(publish(&pool, "renamed", ".txt", None).await));
    // A failure does not: anyone can cause one by uploading another's text as `.jpg`.
    row(&pool, "unreadable", "failure", "'unsupported'").await;
    assert!(refused(publish(&pool, "unreadable", ".jpg", None).await));
    publish(&pool, "unreadable", ".txt", Some("text"))
        .await
        .unwrap();
    // A failure to score again does not take a usable score away.
    scored(&pool, "kept", "0.1", 5).await;
    sqlx::query("UPDATE fhost.media_scores SET failure = 'scorer' WHERE digest = $1")
        .bind(sha("kept"))
        .execute(&pool)
        .await
        .unwrap();
    publish(&pool, "kept", ".jpg", Some("jpeg")).await.unwrap();

    // Staff allowed it, so neither a score nor a failure matters.
    let allowed = format!("{SCORE}, allowed_at");
    let values = format!("'{MODEL}', 9, 9, 1, 1, '{{}}', clock_timestamp(), clock_timestamp()");
    row(&pool, "allowed", &allowed, &values).await;
    publish(&pool, "allowed", ".jpg", Some("jpeg"))
        .await
        .unwrap();
    row(&pool, "waved", "allowed_at", "clock_timestamp()").await;
    publish(&pool, "waved", ".jpg", Some("jpeg")).await.unwrap();

    // The size limit is for scoring: a score, once taken, stands.
    apply(&pool, &[REJECT[0], ("SCAN_NSFW_MAX_BYTES", "1")]).await;
    sqlx::query("UPDATE fhost.links SET expires_at = NULL WHERE id = 'below'")
        .execute(&pool)
        .await
        .unwrap();
    // A lower threshold holds at once.
    apply(&pool, &[REJECT[0], ("SCAN_NSFW_THRESHOLD", "0.05")]).await;
    assert!(refused(
        sqlx::query("UPDATE fhost.links SET expires_at = NULL WHERE id = 'at'")
            .execute(&pool)
            .await
            .map(drop)
    ));
}

/// The v0.6 statements for bytes that are stored already: the stored copy stays, and the
/// upload's own, with the facts it was inspected with, is marked for removal.
async fn publish_duplicate(
    pool: &PgPool,
    name: &str,
    extension: &str,
    class: &str,
) -> Result<(), sqlx::Error> {
    let generation = staged(pool, name, Some(class)).await;
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(7_418_293_105_912_350_i64)
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT digest FROM fhost.payloads WHERE digest = $1 FOR UPDATE")
        .bind(sha(name))
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query("UPDATE fhost.generations SET state = 'deleting' WHERE generation = $1")
        .bind(generation)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO fhost.links (id, subject_id, digest, extension, canonical_name, state)
         VALUES ($1 || $3, gen_random_uuid(), $2, $3, $1, 'active')",
    )
    .bind(name)
    .bind(sha(name))
    .bind(extension)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// A v0.2 file has no facts and stays the stored copy when its bytes are uploaded again.
#[sqlx::test]
async fn facts_of_any_copy_make_stored_bytes_media(pool: PgPool) {
    for name in ["old-jpeg", "old-bitmap", "old-text"] {
        publish(&pool, name, ".bin", None).await.unwrap();
    }
    publish_duplicate(&pool, "old-jpeg", ".dat", "jpeg")
        .await
        .unwrap();
    publish_duplicate(&pool, "old-text", ".dat", "text")
        .await
        .unwrap();
    apply(&pool, &DETECT).await;
    assert_eq!(
        status(&pool).await.1,
        "nsfw=detect scored=0 flagged=0 allowed=0 never_scored=1 not_checkable=0 failing=0 blocked=0"
    );

    apply(&pool, &REJECT).await;
    assert!(refused(
        publish_duplicate(&pool, "old-jpeg", ".txt", "jpeg").await
    ));
    assert!(refused(
        publish_duplicate(&pool, "old-bitmap", ".txt", "bmp").await
    ));
    publish_duplicate(&pool, "old-text", ".txt", "text")
        .await
        .unwrap();
    // Nor may the stored link take another extension.
    assert!(refused(
        sqlx::query("UPDATE fhost.links SET extension = '.txt' WHERE id = 'old-jpeg'")
            .execute(&pool)
            .await
            .map(drop)
    ));
}

/// The same through this server's own publish path.
#[sqlx::test]
async fn an_upload_cannot_rename_a_stored_picture_without_facts(pool: PgPool) {
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    for (bytes, passes) in [(&b"\xff\xd8\xff\xe0 picture"[..], false), (b"words", true)] {
        let stage = async || {
            let chunk = Ok(Bytes::from_static(bytes));
            catalog.stage(stream::iter([chunk]).boxed()).await.unwrap()
        };
        apply(&pool, &OFF).await;
        catalog
            .publish(
                stage().await,
                CanonicalName::new("old", ".bin"),
                ByteKind::Binary,
                Retention::Permanent,
            )
            .await
            .unwrap();
        apply(&pool, &REJECT).await;
        let staged = stage().await;
        let facts = catalog.inspect(&staged).await.unwrap();
        let name = CanonicalName::new("note", ".txt");
        let published = catalog
            .publish_inspected(staged, name, facts, Retention::Permanent)
            .await;
        assert_eq!(published.is_ok(), passes, "{published:?}");
    }
    assert_eq!(count(&pool, "links").await, 3);
}

/// Another server starts `policy apply` before this one's commit, or the statement comes
/// while it runs. Only the NSFW trigger fires for another extension.
#[sqlx::test]
async fn a_lowered_threshold_binds_links_being_published(pool: PgPool) {
    const LOW: [(&str, &str); 2] = [("SCAN_NSFW", "reject"), ("SCAN_NSFW_THRESHOLD", "0.05")];
    apply(&pool, &REJECT).await;
    scored(&pool, "x", "0.5", 5).await;
    publish(&pool, "x", ".jpg", Some("jpeg")).await.unwrap();

    let mut server = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut server)
        .await
        .unwrap();
    let mut tx = server.begin().await.unwrap();
    sqlx::query("UPDATE fhost.links SET extension = '.png'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let commit = async {
        wait_for_blocker(&pool, pid).await;
        assert_eq!(count(&pool, "nsfw_policies").await, 1);
        tx.commit().await.unwrap();
    };
    tokio::join!(apply(&pool, &LOW), commit);

    apply(&pool, &REJECT).await;
    let mut holder = session(&pool).await;
    let mut tx = holder.begin().await.unwrap();
    sqlx::query("LOCK TABLE fhost.nsfw_policies IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let late = async {
        blocked(&pool, 1).await;
        let change = "UPDATE fhost.links SET extension = '.gif'";
        sqlx::query(change).execute(&pool).await.map(drop)
    };
    let release = async {
        blocked(&pool, 2).await;
        tx.commit().await.unwrap();
    };
    let (_, changed, ()) = tokio::join!(apply(&pool, &LOW), late, release);
    assert!(refused(changed));
}

/// A bulk restore locks a digest's scan row and then its score row; `retry` must hold
/// the scan rows no longer once it goes for the score rows.
#[sqlx::test]
async fn retry_lets_go_of_the_scans_before_it_takes_the_scores(pool: PgPool) {
    publish(&pool, "x", ".jpg", Some("jpeg")).await.unwrap();
    row(&pool, "x", "failure", "'scorer'").await;
    sqlx::query("INSERT INTO fhost.scans (digest, failure) VALUES ($1, 'scanner')")
        .bind(sha("x"))
        .execute(&pool)
        .await
        .unwrap();
    let mut restore = session(&pool).await;
    let mut tx = restore.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM fhost.media_scores FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let restored = async {
        blocked(&pool, 1).await;
        sqlx::query("SET LOCAL lock_timeout = '500ms'")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM fhost.scans FOR UPDATE")
            .execute(&mut *tx)
            .await
            .expect("retry still holds the scan row");
        tx.commit().await.unwrap();
    };
    let (due, ()) = tokio::join!(scan::retry(&pool), restored);
    assert_eq!(due.unwrap(), 2);
}

#[sqlx::test]
async fn an_allowance_overrides_no_malware_rule(pool: PgPool) {
    apply(&pool, &[REJECT[0], ("SCAN_VIRUS", "required")]).await;
    row(&pool, "unscanned", "allowed_at", "clock_timestamp()").await;
    let result = publish(&pool, "unscanned", ".jpg", Some("jpeg")).await;
    assert!(refused_as(result, "ZS001"));
    row(&pool, "infected", "allowed_at", "clock_timestamp()").await;
    sqlx::query("INSERT INTO fhost.scans (digest, infected_at) VALUES ($1, clock_timestamp())")
        .bind(sha("infected"))
        .execute(&pool)
        .await
        .unwrap();
    let result = publish(&pool, "infected", ".jpg", Some("jpeg")).await;
    assert!(refused_as(result, "ZS001"));
}

#[sqlx::test]
async fn reject_guards_revived_extended_and_changed_links(pool: PgPool) {
    publish(&pool, "old", ".jpg", Some("jpeg")).await.unwrap();
    publish(&pool, "text", ".txt", Some("text")).await.unwrap();
    apply(&pool, &REJECT).await;
    // Everything that takes access away, or gives back what was there, needs no score.
    for change in [
        "UPDATE fhost.links SET restricted = true",
        "UPDATE fhost.links SET restricted = false",
        "UPDATE fhost.links SET expires_at = expires_at",
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 hour'",
        "UPDATE fhost.links SET state = 'expired' WHERE id = 'old'",
    ] {
        sqlx::query(change).execute(&pool).await.unwrap();
    }
    for change in [
        "UPDATE fhost.links SET state = 'active' WHERE id = 'old'",
        "UPDATE fhost.links SET digest = (SELECT digest FROM fhost.links WHERE id = 'old')
         WHERE id = 'text'",
        "UPDATE fhost.links SET extension = '.png' WHERE id = 'text'",
    ] {
        let result = sqlx::query(change).execute(&pool).await.map(drop);
        assert!(refused(result), "{change}");
    }
    sqlx::query("UPDATE fhost.links SET expires_at = NULL WHERE id = 'text'")
        .execute(&pool)
        .await
        .unwrap();
}

#[sqlx::test]
async fn apply_to_reject_waits_for_a_link_being_published(pool: PgPool) {
    apply(&pool, &DETECT).await;
    let generation = staged(&pool, "early", Some("jpeg")).await;
    let mut server = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut server)
        .await
        .unwrap();
    let mut tx = server.begin().await.unwrap();
    v06_insert(&mut tx, "early", ".jpg", generation)
        .await
        .unwrap();
    let commit = async {
        wait_for_blocker(&pool, pid).await;
        assert_eq!(count(&pool, "nsfw_policies").await, 1);
        tx.commit().await.unwrap();
    };
    tokio::join!(apply(&pool, &REJECT), commit);
    assert_eq!(count(&pool, "links").await, 1);
    assert_eq!(count(&pool, "nsfw_policies").await, 2);
}

/// Waits until `count` sessions of this database are queued behind a lock.
async fn blocked(pool: &PgPool, count: i64) {
    timeout(WAIT, async {
        while sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
        )
        .fetch_one(pool)
        .await
        .unwrap()
            < count
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[sqlx::test]
async fn a_link_waits_for_reject_being_applied(pool: PgPool) {
    apply(&pool, &DETECT).await;
    // `policy apply` holds the policy lock while this session holds it back.
    let mut holder = session(&pool).await;
    let mut tx = holder.begin().await.unwrap();
    sqlx::query("LOCK TABLE fhost.nsfw_policies IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let late = async {
        blocked(&pool, 1).await;
        publish(&pool, "late", ".jpg", Some("jpeg")).await
    };
    let release = async {
        blocked(&pool, 2).await;
        tx.commit().await.unwrap();
    };
    let (_, published, ()) = tokio::join!(apply(&pool, &REJECT), late, release);
    assert!(refused(published));
    assert_eq!(count(&pool, "links").await, 0);
}

/// The malware trigger takes the policy lock too, but not for another extension: there the
/// NSFW trigger's own has to hold, as servers older than v0.6 take none.
#[sqlx::test]
async fn the_trigger_locks_the_policy_itself(pool: PgPool) {
    publish(&pool, "old", ".jpg", Some("jpeg")).await.unwrap();
    apply(&pool, &DETECT).await;
    // The statement first: `apply` waits for its commit.
    let mut server = session(&pool).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut server)
        .await
        .unwrap();
    let mut tx = server.begin().await.unwrap();
    sqlx::query("UPDATE fhost.links SET extension = '.png'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let commit = async {
        wait_for_blocker(&pool, pid).await;
        assert_eq!(count(&pool, "nsfw_policies").await, 1);
        tx.commit().await.unwrap();
    };
    tokio::join!(apply(&pool, &REJECT), commit);
    // `policy apply` first: the statement waits and is judged by the new policy.
    apply(&pool, &DETECT).await;
    let mut holder = session(&pool).await;
    let mut tx = holder.begin().await.unwrap();
    sqlx::query("LOCK TABLE fhost.nsfw_policies IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let late = async {
        blocked(&pool, 1).await;
        let change = "UPDATE fhost.links SET extension = '.gif'";
        sqlx::query(change).execute(&pool).await.map(drop)
    };
    let release = async {
        blocked(&pool, 2).await;
        tx.commit().await.unwrap();
    };
    let (_, changed, ()) = tokio::join!(apply(&pool, &REJECT), late, release);
    assert!(refused(changed));
}

#[sqlx::test]
async fn score_rows_refuse_nonsense(pool: PgPool) {
    let whole = format!("'{MODEL}', 5, 120, 0.5, 2, '{{0,5000}}', clock_timestamp()");
    scored(&pool, "fine", "0.5", 5).await;
    row(&pool, "flagged", SCORE, &whole).await;
    let part = |index: usize, value: &str| {
        let mut values = [
            format!("'{MODEL}'"),
            "5".into(),
            "120".into(),
            "0.5".into(),
            "1".into(),
            "'{}'".into(),
            "clock_timestamp()".into(),
        ];
        values[index] = value.into();
        values.join(", ")
    };
    let mut cases: Vec<(&str, String)> = vec![
        ("lease_token", "gen_random_uuid()".into()),
        ("lease_until", "clock_timestamp()".into()),
        (
            "lease_token, lease_until",
            "gen_random_uuid(), 'infinity'".into(),
        ),
        ("next_at", "'infinity'".into()),
        ("allowed_at", "'-infinity'".into()),
        ("failures", "-1".into()),
        ("failure", "'other'".into()),
        ("score", "0.5".into()),
        ("model", format!("'{MODEL}'")),
    ];
    for (index, value) in [
        (0, "'short'"),
        (1, "0"),
        (1, "601"),
        (2, "3"),
        (2, "601"),
        (3, "-0.1"),
        (3, "1.1"),
        (3, "'NaN'"),
        (3, "NULL"),
        (4, "0"),
        (4, "601"),
        (5, "'{-1}'"),
        (5, "'{NULL}'"),
        (5, "'{{1},{2}}'"),
        (5, "array_fill(1, ARRAY[601])::bigint[]"),
        (6, "'infinity'"),
    ] {
        cases.push((SCORE, part(index, value)));
    }
    for (columns, values) in cases {
        let result = sqlx::query(&format!(
            "WITH content AS (
                 INSERT INTO fhost.payloads (digest) VALUES (sha256('x')) RETURNING digest)
             INSERT INTO fhost.media_scores (digest, {columns})
             SELECT digest, {values} FROM content"
        ))
        .execute(&pool)
        .await;
        let error = result.expect_err(&values);
        let code = error.as_database_error().unwrap().code().unwrap();
        assert_eq!(code, "23514", "{columns} = {values}: {error}");
    }
    for bad in [
        "mode, threshold, frame_seconds, max_frames, max_bytes) VALUES ('on', 0.5, 1, 4, 1",
        "mode, threshold, frame_seconds, max_frames, max_bytes) VALUES ('off', 0, 1, 4, 1",
        "mode, threshold, frame_seconds, max_frames, max_bytes) VALUES ('off', 0.5, 0, 4, 1",
        "mode, threshold, frame_seconds, max_frames, max_bytes) VALUES ('off', 0.5, 1, 601, 1",
        "mode, threshold, frame_seconds, max_frames, max_bytes) VALUES ('off', 0.5, 1, 3, 1",
        "mode, threshold, frame_seconds, max_frames, max_bytes) VALUES ('off', 0.5, 1, 4, 0",
    ] {
        let result = sqlx::query(&format!("INSERT INTO fhost.nsfw_policies ({bad})"))
            .execute(&pool)
            .await;
        let error = result.expect_err(bad);
        let code = error.as_database_error().unwrap().code().unwrap();
        assert_eq!(code, "23514", "{bad}");
    }
}

/// Moves the newest NSFW policy's activation `age` into the past.
async fn activated(pool: &PgPool, age: &str) {
    sqlx::query(
        "UPDATE fhost.nsfw_policies SET activated_at = clock_timestamp() - $1::interval
         WHERE revision = (SELECT max(revision) FROM fhost.nsfw_policies)",
    )
    .bind(age)
    .execute(pool)
    .await
    .unwrap();
}

/// Makes the stored bytes of `name` look `age` old.
async fn aged(pool: &PgPool, name: &str, age: &str) {
    sqlx::query(
        "UPDATE fhost.generations SET lease_until = clock_timestamp() - $2::interval
         WHERE digest = $1",
    )
    .bind(sha(name))
    .bind(age)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test]
async fn status_counts_each_stored_media_file_once(pool: PgPool) {
    for name in [
        "scored",
        "over",
        "allowed",
        "never",
        "stale",
        "limit",
        "unsupported",
        "blocked",
        "gone",
    ] {
        publish(&pool, name, ".jpg", Some("jpeg")).await.unwrap();
    }
    publish(&pool, "by-class", ".txt", Some("png"))
        .await
        .unwrap();
    publish(&pool, "by-name", ".mov", None).await.unwrap();
    publish(&pool, "text", ".txt", Some("text")).await.unwrap();
    // Off says so in one line and never fails; nor does a policy never stored.
    let off = (Some(0), "nsfw=off".to_owned());
    apply(&pool, &[]).await;
    assert_eq!(status(&pool).await, off);

    apply(&pool, &DETECT).await;
    let counts = |line: &str| format!("nsfw=detect {line}");
    assert_eq!(
        status(&pool).await,
        (
            Some(0),
            counts(
                "scored=0 flagged=0 allowed=0 never_scored=11 not_checkable=0 failing=0 blocked=0"
            )
        )
    );

    scored(&pool, "scored", "0.2", 5).await;
    scored(&pool, "over", "0.9", 5).await;
    scored(&pool, "stale", "0.9", 6).await;
    row(&pool, "allowed", "allowed_at", "clock_timestamp()").await;
    row(&pool, "limit", "failure", "'limit'").await;
    row(&pool, "unsupported", "failure", "'unsupported'").await;
    // Nor does `status` take a failure for media.
    row(&pool, "text", "failure", "'unsupported'").await;
    scored(&pool, "blocked", "0.9", 5).await;
    for sql in [
        "UPDATE fhost.payloads SET blocked = true WHERE digest = sha256('blocked')",
        "UPDATE fhost.generations SET state = 'deleting' WHERE digest = sha256('gone')",
        // Stored bytes count with or without a live link, but a name alone only while its
        // link is live, as for the job: `by-name` waits for nothing.
        "UPDATE fhost.links SET state = 'expired' WHERE id IN ('never', 'by-name')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let line = "scored=1 flagged=1 allowed=1 never_scored=3 not_checkable=2 failing=0 blocked=1";
    assert_eq!(status(&pool).await, (Some(0), counts(line)));

    // Waiting for more than a day fails the command; not checkable does not.
    activated(&pool, "25 hours").await;
    for name in [
        "never",
        "stale",
        "by-class",
        "by-name",
        "limit",
        "unsupported",
    ] {
        aged(&pool, name, "30 days").await;
    }
    assert_eq!(status(&pool).await, (Some(1), counts(line)));
    for name in ["never", "stale", "by-class", "by-name"] {
        scored_again(&pool, name).await;
    }
    let line = "scored=5 flagged=1 allowed=1 never_scored=0 not_checkable=2 failing=0 blocked=1";
    assert_eq!(status(&pool).await, (Some(0), counts(line)));

    // Nor in `reject`, which publishes such files.
    apply(&pool, &REJECT).await;
    let line = format!("nsfw=reject {line}");
    assert_eq!(status(&pool).await, (Some(0), line));
    for name in ["limit", "unsupported"] {
        sqlx::query(
            "UPDATE fhost.media_scores SET allowed_at = clock_timestamp() WHERE digest = $1",
        )
        .bind(sha(name))
        .execute(&pool)
        .await
        .unwrap();
    }
    assert_eq!(status(&pool).await.0, Some(0));

    // Only a failure of this host needs attention: anyone can upload a damaged file.
    sqlx::query("DELETE FROM fhost.media_scores WHERE digest = sha256('never')")
        .execute(&pool)
        .await
        .unwrap();
    row(&pool, "never", "failure", "'decoder'").await;
    for (failure, wanted) in [("decoder", 0), ("scorer", 1), ("storage", 1)] {
        sqlx::query("UPDATE fhost.media_scores SET failure = $2 WHERE digest = $1")
            .bind(sha("never"))
            .bind(failure)
            .execute(&pool)
            .await
            .unwrap();
        for mode in [&REJECT, &DETECT] {
            apply(&pool, mode).await;
            let (code, line) = status(&pool).await;
            assert_eq!(code, Some(wanted), "{failure}: {line}");
            assert!(line.contains(" failing=1 "), "{line}");
        }
    }
    apply(&pool, &OFF).await;
    assert_eq!(status(&pool).await, off);
}

async fn scored_again(pool: &PgPool, name: &str) {
    sqlx::query("DELETE FROM fhost.media_scores WHERE digest = $1")
        .bind(sha(name))
        .execute(pool)
        .await
        .unwrap();
    scored(pool, name, "0.2", 5).await;
}

#[sqlx::test]
async fn the_wait_starts_when_it_should(pool: PgPool) {
    publish(&pool, "file", ".jpg", Some("jpeg")).await.unwrap();
    apply(&pool, &DETECT).await;
    // A new upload in a long-standing policy is not late at once.
    activated(&pool, "30 days").await;
    aged(&pool, "file", "1 hour").await;
    assert_eq!(status(&pool).await.0, Some(0));
    aged(&pool, "file", "30 days").await;
    assert_eq!(status(&pool).await.0, Some(1));
    // Another revision does not restart the wait.
    apply(&pool, &REJECT).await;
    assert_eq!(status(&pool).await.0, Some(1));
    // A new sampling makes old scores due, with a day of grace.
    scored(&pool, "file", "0.1", 5).await;
    apply(&pool, &[REJECT[0], ("SCAN_NSFW_FRAME_SECONDS", "6")]).await;
    assert_eq!(status(&pool).await.0, Some(0));
    activated(&pool, "25 hours").await;
    assert_eq!(status(&pool).await.0, Some(1));
    // Required again after being off: a day of grace.
    apply(&pool, &OFF).await;
    apply(&pool, &DETECT).await;
    assert_eq!(status(&pool).await.0, Some(0));
}

#[sqlx::test]
async fn retry_covers_scans_and_scores(pool: PgPool) {
    publish(&pool, "file", ".jpg", Some("jpeg")).await.unwrap();
    publish(&pool, "large", ".jpg", Some("jpeg")).await.unwrap();
    apply(&pool, &DETECT).await;
    sqlx::query("INSERT INTO fhost.scans (digest, failure) VALUES ($1, 'scanner')")
        .bind(sha("file"))
        .execute(&pool)
        .await
        .unwrap();
    let failed = "failure, failures, next_at, failed_revision";
    row(
        &pool,
        "file",
        failed,
        "'scorer', 3, clock_timestamp() + interval '1 day', 1",
    )
    .await;
    row(&pool, "large", "failure, failed_revision", "'limit', 1").await;
    // A refused upload left no stored copy, and is tried again too.
    row(&pool, "absent", "failure, failed_revision", "'storage', 1").await;
    let (code, stdout, _) = zero(&pool, &["policy", "retry"], &[]).await;
    assert_eq!((code, stdout.as_str()), (Some(0), "retry=4\n"));
    let waiting: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.media_scores
         WHERE next_at IS NOT NULL OR failed_revision IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(waiting, 0);
}
