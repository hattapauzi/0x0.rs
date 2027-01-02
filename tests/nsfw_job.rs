//! The `nsfw` job, against a fake scorer that reads the colour of harmless pictures: red is
//! the score, green 1 makes it hang up, and blue 1 makes it wait to be let go.

mod support;

use std::{
    io::Cursor,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use image::{ImageFormat, Rgb, RgbImage, Rgba, RgbaImage};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use support::replica::{Site, database_url};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener, UnixStream},
    sync::watch,
    time::{sleep, timeout},
};
use zero_host::{
    catalog::{ByteClass, ByteKind, CanonicalName, Catalog, Limits, Link, nsfw, scan},
    jobs::{self, JobKind, Maintenance, Ran},
    media::{self, MediaError, PosterCache, Sampling, sandbox::SandboxConfig},
    nsfw::{Scorer, scorer::serve},
    retention::Retention,
};

const SLOW: Duration = Duration::from_secs(60);
const DONE: Ran = Ran::Done(JobKind::Nsfw);
const FAILED: Ran = Ran::Failed(JobKind::Nsfw);
const MODEL: &str = "0101010101010101010101010101010101010101010101010101010101010101";

/// What the fake scorer was shown, and the gate of a picture that waits.
#[derive(Clone)]
struct Fake {
    dir: Arc<TempDir>,
    socket: PathBuf,
    /// The red of every frame, in the order it came.
    seen: Arc<Mutex<Vec<u8>>>,
    go: mpsc::Sender<()>,
}

impl Fake {
    /// With `dies`, the first picture it is shown takes the socket away with it.
    fn new(dies: bool) -> Self {
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let socket = dir.path().join("scorer.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (go, gate) = mpsc::channel::<()>();
        let (log, gone) = (seen.clone(), socket.clone());
        let infer = move |rgb: &[u8]| {
            log.lock().unwrap().push(rgb[0]);
            if dies {
                std::fs::remove_file(&gone).unwrap();
                return None;
            }
            if rgb[2] == 1 {
                // A test that has ended lets go of everything.
                let _ = gate.recv_timeout(SLOW);
            }
            (rgb[1] != 1).then(|| f32::from(rgb[0]) / 255.0)
        };
        tokio::spawn(serve(listener, [1; 32], infer, std::future::pending()));
        Self {
            dir,
            socket,
            seen,
            go,
        }
    }

    fn seen(&self) -> Vec<u8> {
        self.seen.lock().unwrap().clone()
    }

    async fn shown(&self, frames: usize) {
        timeout(SLOW, async {
            while self.seen().len() < frames {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the scorer was not shown enough");
    }
}

/// Where the fake sidecars and the raster worker of one test are.
fn sandbox(dir: &Path, frames: Option<PathBuf>) -> SandboxConfig {
    SandboxConfig {
        socket: Some(frames.unwrap_or_else(|| dir.join("no-frames.sock"))),
        scratch_dir: dir.to_path_buf(),
        decode_bin: Some(env!("CARGO_BIN_EXE_0x0").into()),
        frames_timeout: Duration::from_secs(30),
        // One process-wide limit, taken from whoever comes first.
        frame_decoders: 64,
        ..SandboxConfig::default()
    }
}

struct Library {
    root: TempDir,
    catalog: Catalog,
    fake: Fake,
    pool: PgPool,
}

async fn library(pool: &PgPool) -> Library {
    let (root, catalog) = support::catalog(pool, Limits::default());
    catalog.ensure_storage_marker().await.unwrap();
    let fake = Fake::new(false);
    let scorer = Scorer::new(fake.socket.clone(), Duration::from_secs(1));
    let catalog = catalog.with_scorer(scorer, sandbox(fake.dir.path(), None));
    Library {
        root,
        catalog,
        fake,
        pool: pool.clone(),
    }
}

/// A picture of one colour.
fn picture(red: u8, green: u8, blue: u8) -> Vec<u8> {
    sized(8, red, green, blue)
}

fn sized(side: u32, red: u8, green: u8, blue: u8) -> Vec<u8> {
    let mut png = Cursor::new(Vec::new());
    RgbImage::from_pixel(side, side, Rgb([red, green, blue]))
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    png.into_inner()
}

/// Enough of an MP4 to be taken for one; only a fake sidecar ever sees it.
fn video(n: u8) -> Vec<u8> {
    [b"\0\0\0\x18ftypisom\0\0\x02\0isomiso2".as_slice(), &[n; 16]].concat()
}

fn sha(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

async fn publish(catalog: &Catalog, bytes: &[u8], extension: &str) -> Link {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::copy_from_slice(bytes))]).boxed())
        .await
        .unwrap();
    let name = hex(&sha(bytes));
    catalog
        .publish(
            staged,
            CanonicalName::new(&name[..16], extension),
            ByteKind::Binary,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn rule(mode: nsfw::Mode, threshold: f32) -> nsfw::Policy {
    nsfw::Policy {
        revision: 0,
        mode,
        threshold,
        sampling: Sampling {
            seconds: 5,
            max_frames: 120,
        },
        max_bytes: 4000,
    }
}

async fn policy(pool: &PgPool, rule: nsfw::Policy) {
    scan::apply(pool, false, 7, Some(&rule))
        .await
        .unwrap_or_else(|e| panic!("{e:?} {rule:?}"));
}

async fn detect(pool: &PgPool) {
    policy(pool, rule(nsfw::Mode::Detect, 0.8)).await;
}

async fn reject(pool: &PgPool) {
    policy(pool, rule(nsfw::Mode::Reject, 0.8)).await;
}

fn maintenance(library: &Library) -> Maintenance {
    Maintenance {
        catalog: library.catalog.clone(),
        pool: library.pool.clone(),
        attribution_days: 7,
        expired_link_days: 30,
        stop: watch::channel(false).1,
    }
}

/// A nsfw job that is due now, and no other.
async fn due_job(pool: &PgPool) {
    sql(pool, "DELETE FROM fhost.jobs").await;
    jobs::enqueue(pool, JobKind::Nsfw).await.unwrap();
}

async fn pass(library: &Library) -> Ran {
    due_job(&library.pool).await;
    let ran = timeout(SLOW, maintenance(library).run_one()).await;
    ran.unwrap().unwrap()
}

/// A pass on its own, for a test that holds the scorer.
fn passing(maintenance: Maintenance) -> tokio::task::JoinHandle<Ran> {
    tokio::spawn(async move {
        due_job(&maintenance.pool.clone()).await;
        maintenance.run_one().await.unwrap()
    })
}

async fn finished(running: tokio::task::JoinHandle<Ran>) -> Ran {
    timeout(SLOW, running).await.unwrap().unwrap()
}

async fn sql(pool: &PgPool, statement: &str) {
    sqlx::query(statement).execute(pool).await.unwrap();
}

async fn truth(pool: &PgPool, condition: &str) -> bool {
    sqlx::query_scalar(&format!("SELECT coalesce((SELECT {condition}), false)"))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Whether the score row of `bytes` holds.
async fn row(pool: &PgPool, bytes: &[u8], condition: &str) -> bool {
    truth(
        pool,
        &format!(
            "{condition} FROM fhost.media_scores WHERE digest = '\\x{}'",
            hex(&sha(bytes))
        ),
    )
    .await
}

async fn rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM fhost.media_scores")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn nsfw_blocked(pool: &PgPool, bytes: &[u8]) -> bool {
    truth(
        pool,
        &format!(
            "p.blocked AND EXISTS (SELECT 1 FROM fhost.restrictions r WHERE r.digest = p.digest
                 AND r.scope = 'digest' AND r.source = 'scanner' AND r.kind = 'nsfw'
                 AND r.reason = 'nsfw' AND r.lifted_at IS NULL)
             FROM fhost.payloads p WHERE p.digest = '\\x{}'",
            hex(&sha(bytes))
        ),
    )
    .await
}

async fn blocks(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM fhost.restrictions WHERE kind = 'nsfw'")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn job_failure(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar("SELECT failure FROM fhost.jobs WHERE kind = 'nsfw'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn scores_what_is_due_newest_first(pool: PgPool) {
    let library = library(&pool).await;
    let catalog = &library.catalog;
    let (old, banned, new) = (picture(10, 0, 0), picture(20, 0, 0), picture(30, 0, 0));
    publish(catalog, &old, ".png").await;
    publish(catalog, &banned, ".png").await;
    publish(catalog, b"just some text", ".txt").await;
    publish(catalog, &new, ".png").await;
    sqlx::query("UPDATE fhost.payloads SET blocked = true WHERE digest = $1")
        .bind(sha(&banned))
        .execute(&pool)
        .await
        .unwrap();
    detect(&pool).await;

    assert_eq!(pass(&library).await, DONE);
    assert_eq!(library.fake.seen(), [30, 10]);
    assert_eq!(rows(&pool).await, 2);
    assert!(
        row(
            &pool,
            &new,
            &format!(
                "model = '{MODEL}' AND score = (30 / 255.0)::real AND frames = 1
                 AND frame_seconds = 5 AND max_frames = 120 AND lease_token IS NULL"
            )
        )
        .await
    );
    assert_eq!(pass(&library).await, DONE);
    assert_eq!(library.fake.seen().len(), 2);
}

#[sqlx::test]
async fn only_what_passed_the_malware_rule_is_decoded(pool: PgPool) {
    let library = library(&pool).await;
    let (clean, unscanned, infected) = (picture(10, 0, 0), picture(20, 0, 0), picture(30, 0, 0));
    for bytes in [&clean, &unscanned, &infected] {
        publish(&library.catalog, bytes, ".png").await;
    }
    scan::apply(&pool, true, 7, Some(&rule(nsfw::Mode::Detect, 0.8)))
        .await
        .unwrap();
    for (bytes, infected) in [(&clean, "NULL"), (&infected, "clock_timestamp()")] {
        sqlx::query(&format!(
            "INSERT INTO fhost.scans
                 (digest, clean_at, clean_revision, engine, signatures, infected_at)
             SELECT $1, clock_timestamp() - interval '1 hour', max(revision), 'x', 1, {infected}
             FROM fhost.scan_policies"
        ))
        .bind(sha(bytes))
        .execute(&pool)
        .await
        .unwrap();
    }

    assert_eq!(pass(&library).await, DONE);
    assert_eq!(library.fake.seen(), [10]);
    assert_eq!(rows(&pool).await, 1);
}

#[sqlx::test]
async fn each_failure_is_the_files_own_and_waits(pool: PgPool) {
    let library = library(&pool).await;
    let catalog = &library.catalog;
    let good = picture(10, 0, 0);
    let text = b"not a picture at all".to_vec();
    let broken = [&picture(20, 0, 0)[..30], b"cut off"].concat();
    let large = [picture(30, 0, 0), vec![0; 5000]].concat();
    let swapped = picture(40, 0, 0);
    let hung_up = picture(50, 1, 0);
    publish(catalog, &good, ".png").await;
    publish(catalog, &text, ".jpg").await;
    publish(catalog, &broken, ".png").await;
    publish(catalog, &large, ".png").await;
    publish(catalog, &swapped, ".png").await;
    publish(catalog, &hung_up, ".png").await;
    let key: String =
        sqlx::query_scalar("SELECT g.storage_key FROM fhost.generations g WHERE g.digest = $1")
            .bind(sha(&swapped))
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut other = swapped.clone();
    *other.last_mut().unwrap() ^= 1;
    std::fs::write(library.root.path().join(key), other).unwrap();
    detect(&pool).await;

    assert_eq!(pass(&library).await, DONE);
    let expected = [
        (&text, "unsupported", "next_at IS NULL"),
        (&broken, "decoder", "next_at > clock_timestamp()"),
        (&large, "limit", "next_at IS NULL"),
        (&swapped, "storage", "next_at > clock_timestamp()"),
        (&hung_up, "scorer", "next_at > clock_timestamp()"),
    ];
    for (bytes, failure, next) in expected {
        let holds = format!(
            "failure = '{failure}' AND failures = 1 AND failed_revision = 1 AND score IS NULL
             AND lease_token IS NULL AND {next}"
        );
        assert!(row(&pool, bytes, &holds).await, "{failure}");
    }
    assert!(row(&pool, &good, "score IS NOT NULL AND failure IS NULL").await);
    assert_eq!(library.fake.seen(), [50, 10]);

    // Nothing is due again until its time, or for two of them a new revision.
    assert_eq!(pass(&library).await, DONE);
    assert_eq!(library.fake.seen().len(), 2);
    sql(
        &pool,
        "UPDATE fhost.media_scores SET next_at = clock_timestamp() WHERE next_at IS NOT NULL",
    )
    .await;
    assert_eq!(pass(&library).await, DONE);
    for (bytes, failures) in [
        (&broken, 2),
        (&swapped, 2),
        (&hung_up, 2),
        (&text, 1),
        (&large, 1),
    ] {
        assert!(row(&pool, bytes, &format!("failures = {failures}")).await);
    }
    policy(&pool, rule(nsfw::Mode::Detect, 0.7)).await;
    assert_eq!(pass(&library).await, DONE);
    for bytes in [&text, &large] {
        assert!(row(&pool, bytes, "failures = 2 AND failed_revision = 2").await);
    }
}

#[sqlx::test]
async fn an_outage_is_held_against_no_file(pool: PgPool) {
    let library = library(&pool).await;
    for red in 0..30 {
        publish(&library.catalog, &picture(red, 0, 0), ".png").await;
    }
    detect(&pool).await;

    std::fs::remove_file(&library.fake.socket).unwrap();
    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(job_failure(&pool).await.as_deref(), Some("scorer"));
    assert_eq!(rows(&pool).await, 0);

    // No scorer socket at all: the same.
    let (_root, bare) = support::catalog(&pool, Limits::default());
    let bare = Library {
        catalog: bare,
        root: tempfile::tempdir().unwrap(),
        fake: library.fake.clone(),
        pool: pool.clone(),
    };
    assert_eq!(pass(&bare).await, FAILED);
    assert_eq!(job_failure(&pool).await.as_deref(), Some("scorer"));
    assert_eq!(rows(&pool).await, 0);

    // Off: nothing to do, and nothing missing.
    policy(&pool, rule(nsfw::Mode::Off, 0.8)).await;
    assert_eq!(pass(&bare).await, DONE);
    assert_eq!(rows(&pool).await, 0);
}

#[sqlx::test]
async fn a_scorer_that_dies_ends_the_run(pool: PgPool) {
    let mut library = library(&pool).await;
    for red in [10, 20, 30] {
        publish(&library.catalog, &picture(red, 0, 0), ".png").await;
    }
    detect(&pool).await;
    library.fake = Fake::new(true);
    let scorer = Scorer::new(library.fake.socket.clone(), Duration::from_secs(1));
    library.catalog = library
        .catalog
        .with_scorer(scorer, sandbox(library.fake.dir.path(), None));

    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(job_failure(&pool).await.as_deref(), Some("scorer"));
    // The one it died on has that failure; the others have none.
    assert_eq!(rows(&pool).await, 1);
    assert!(
        row(
            &pool,
            &picture(30, 0, 0),
            "failure = 'scorer' AND next_at > clock_timestamp()"
        )
        .await
    );
}

#[sqlx::test]
async fn reject_blocks_a_stored_file_as_it_records_its_score(pool: PgPool) {
    let library = library(&pool).await;
    let (high, low) = (picture(240, 0, 0), picture(10, 0, 0));
    // It waits in the scorer while staff allow it.
    let allowed = picture(230, 0, 1);
    let link = publish(&library.catalog, &high, ".png").await;
    publish(&library.catalog, &low, ".png").await;
    publish(&library.catalog, &allowed, ".png").await;
    reject(&pool).await;

    let running = passing(maintenance(&library));
    library.fake.shown(1).await;
    sql(
        &pool,
        "UPDATE fhost.media_scores SET allowed_at = clock_timestamp()",
    )
    .await;
    library.fake.go.send(()).unwrap();
    assert_eq!(finished(running).await, DONE);

    assert!(nsfw_blocked(&pool, &high).await);
    assert!(row(&pool, &high, "flagged_ms = '{0}'").await);
    assert!(!nsfw_blocked(&pool, &low).await);
    assert!(row(&pool, &allowed, "score > 0.8::real").await);
    assert_eq!(blocks(&pool).await, 1);
    assert!(
        truth(
            &pool,
            "count(*) = 1 FROM fhost.staff_audit a JOIN fhost.payloads p
                 ON p.subject_id = a.subject_id
             WHERE p.blocked AND a.action = 'nsfw_block' AND a.reason = 'nsfw'
                 AND a.actor_kind = 'system'"
        )
        .await
    );
    // Ordinary retention: no hold on the bytes.
    assert!(truth(&pool, "bool_and(hold_until IS NULL) FROM fhost.generations").await);
    assert!(
        library
            .catalog
            .resolve(&format!("{}{}", link.id, link.extension))
            .await
            .is_err()
    );
}

/// Scored on white and on black, one time in the file.
#[sqlx::test]
async fn a_flagged_time_is_listed_once(pool: PgPool) {
    let library = library(&pool).await;
    let mut png = Cursor::new(Vec::new());
    RgbaImage::from_fn(8, 8, |x, _| Rgba([240, 0, 0, if x < 4 { 0 } else { 255 }]))
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    let mut rule = rule(nsfw::Mode::Detect, 0.3);
    rule.sampling.max_frames = 4;
    publish(&library.catalog, png.get_ref(), ".png").await;
    policy(&pool, rule).await;
    assert_eq!(pass(&library).await, DONE);
    assert!(row(&pool, png.get_ref(), "frames = 2 AND flagged_ms = '{0}'").await);
}

#[sqlx::test]
async fn stored_scores_are_enough_to_block(pool: PgPool) {
    let library = library(&pool).await;
    let (high, middle, low) = (picture(240, 0, 0), picture(150, 0, 0), picture(40, 0, 0));
    let (banned, allowed, stale) = (picture(250, 0, 0), picture(251, 0, 0), picture(252, 0, 0));
    for bytes in [&high, &middle, &low, &banned, &allowed, &stale] {
        publish(&library.catalog, bytes, ".png").await;
    }
    detect(&pool).await;
    assert_eq!(pass(&library).await, DONE);
    // Detect never blocks.
    assert_eq!(blocks(&pool).await, 0);
    for (bytes, change) in [
        (&allowed, "allowed_at = clock_timestamp()"),
        (&stale, "frame_seconds = 6"),
    ] {
        sqlx::query(&format!(
            "UPDATE fhost.media_scores SET {change} WHERE digest = $1"
        ))
        .bind(sha(bytes))
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO fhost.restrictions
             (id, scope, source, kind, digest, reason, created_by_kind)
         VALUES (gen_random_uuid(), 'digest', 'manual', 'quarantine', $1, 'abuse', 'system')",
    )
    .bind(sha(&banned))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET blocked = true WHERE digest = $1")
        .bind(sha(&banned))
        .execute(&pool)
        .await
        .unwrap();

    // No scorer is needed for what is already scored.
    std::fs::remove_file(&library.fake.socket).unwrap();
    reject(&pool).await;
    assert_eq!(pass(&library).await, FAILED);
    for bytes in [&high, &banned] {
        assert!(nsfw_blocked(&pool, bytes).await);
    }
    assert_eq!(blocks(&pool).await, 2);

    policy(&pool, rule(nsfw::Mode::Reject, 0.5)).await;
    assert_eq!(pass(&library).await, FAILED);
    assert!(nsfw_blocked(&pool, &middle).await);
    assert_eq!(blocks(&pool).await, 3);

    // Raising it or switching back lifts nothing.
    policy(&pool, rule(nsfw::Mode::Reject, 1.0)).await;
    assert_eq!(pass(&library).await, FAILED);
    detect(&pool).await;
    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(blocks(&pool).await, 3);
    for bytes in [&low, &allowed, &stale] {
        assert!(!nsfw_blocked(&pool, bytes).await);
    }
}

/// Ties in the score, over more than one page.
#[sqlx::test]
async fn every_page_of_stored_scores_is_read(pool: PgPool) {
    let library = library(&pool).await;
    reject(&pool).await;
    for statement in [
        "CREATE TABLE public.seed AS
         SELECT sha256(n::text::bytea) AS digest, gen_random_uuid() AS generation
         FROM generate_series(1, 1500) n",
        "INSERT INTO fhost.generations
             (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         SELECT generation, 'private/' || generation, 'ordinary', 'present', generation,
             clock_timestamp(), digest, 1 FROM seed",
        "INSERT INTO fhost.payloads (digest, subject_id, size, kind, generation)
         SELECT digest, gen_random_uuid(), 1, 'binary', generation FROM seed",
        "INSERT INTO fhost.media_scores
             (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
         SELECT digest, repeat('0', 64), 5, 120, 0.9, 1, '{}', clock_timestamp() FROM seed",
    ] {
        sql(&pool, statement).await;
    }
    std::fs::remove_file(&library.fake.socket).unwrap();
    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(blocks(&pool).await, 1500);
}

/// A thousand files that are not due stand between the start of a list and the one that is.
#[sqlx::test]
async fn every_page_of_the_other_lists_is_read(pool: PgPool) {
    let library = library(&pool).await;
    let (fresh, failed) = (picture(10, 0, 0), picture(20, 0, 0));
    publish(&library.catalog, &fresh, ".png").await;
    publish(&library.catalog, &failed, ".png").await;
    detect(&pool).await;
    for statement in [
        "CREATE TABLE public.seed AS
         SELECT sha256(n::text::bytea) AS digest, gen_random_uuid() AS generation
         FROM generate_series(1, 1500) n",
        "INSERT INTO fhost.generations
             (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         SELECT generation, 'private/' || generation, 'ordinary', 'present', generation,
             clock_timestamp() + interval '1 hour', digest, 1 FROM seed",
        "INSERT INTO fhost.payloads (digest, subject_id, size, kind, generation)
         SELECT digest, gen_random_uuid(), 1, 'binary', generation FROM seed",
        // Refused under this revision: listed, and not due.
        "INSERT INTO fhost.media_scores (digest, failure, failures, failed_revision)
         SELECT digest, 'limit', 1, 1 FROM seed",
    ] {
        sql(&pool, statement).await;
    }
    // The storage check samples stored files.
    let keys: Vec<String> = sqlx::query_scalar("SELECT 'private/' || generation FROM public.seed")
        .fetch_all(&pool)
        .await
        .unwrap();
    for key in keys {
        std::fs::write(library.root.path().join(key), b"x").unwrap();
    }
    sqlx::query(
        "INSERT INTO fhost.media_scores (digest, failure, failures, failed_revision, next_at)
         VALUES ($1, 'decoder', 1, 1, clock_timestamp())",
    )
    .bind(sha(&failed))
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(pass(&library).await, DONE);
    assert_eq!(library.fake.seen(), [10, 20]);
}

#[sqlx::test]
async fn a_policy_change_during_inference_is_judged_as_it_is_now(pool: PgPool) {
    let library = library(&pool).await;
    let resampled = nsfw::Policy {
        sampling: Sampling {
            seconds: 6,
            max_frames: 120,
        },
        ..rule(nsfw::Mode::Reject, 0.8)
    };
    // Every score is about 0.91.
    let cases = [
        (230, nsfw::Mode::Detect, rule(nsfw::Mode::Reject, 0.8), true),
        (
            231,
            nsfw::Mode::Reject,
            rule(nsfw::Mode::Reject, 0.95),
            false,
        ),
        (232, nsfw::Mode::Reject, rule(nsfw::Mode::Off, 0.8), false),
        (
            233,
            nsfw::Mode::Reject,
            rule(nsfw::Mode::Detect, 0.5),
            false,
        ),
        (234, nsfw::Mode::Reject, resampled, false),
    ];
    for (red, before, after, blocked) in cases {
        let bytes = picture(red, 0, 1);
        // Publishing under `reject` would want a score first.
        detect(&pool).await;
        publish(&library.catalog, &bytes, ".png").await;
        sql(
            &pool,
            "UPDATE fhost.media_scores SET allowed_at = clock_timestamp()",
        )
        .await;
        policy(&pool, rule(before, 0.8)).await;
        let shown = library.fake.seen().len();
        let running = passing(maintenance(&library));
        library.fake.shown(shown + 1).await;
        policy(&pool, after).await;
        library.fake.go.send(()).unwrap();
        assert_eq!(finished(running).await, Ran::Again(JobKind::Nsfw), "{red}");
        assert!(row(&pool, &bytes, "score IS NOT NULL").await, "{red}");
        assert_eq!(nsfw_blocked(&pool, &bytes).await, blocked, "{red}");
    }
    // The last score has the old sampling: the next run takes it again, and then blocks.
    let bytes = picture(234, 0, 1);
    sql(
        &pool,
        "UPDATE fhost.media_scores SET allowed_at = clock_timestamp()",
    )
    .await;
    sqlx::query("UPDATE fhost.media_scores SET allowed_at = NULL WHERE digest = $1")
        .bind(sha(&bytes))
        .execute(&pool)
        .await
        .unwrap();
    policy(&pool, resampled).await;
    library.fake.go.send(()).unwrap();
    assert_eq!(pass(&library).await, DONE);
    assert!(nsfw_blocked(&pool, &bytes).await);
}

#[sqlx::test]
async fn purge_and_quarantine_during_inference(pool: PgPool) {
    let library = library(&pool).await;
    let (purged, gone, banned) = (picture(240, 0, 1), picture(241, 0, 1), picture(242, 0, 1));
    let changes = [
        (
            &purged,
            "UPDATE fhost.payloads SET purge_pending = true WHERE digest = $1",
            false,
        ),
        (
            &gone,
            "UPDATE fhost.payloads SET generation = NULL WHERE digest = $1",
            false,
        ),
        (
            &banned,
            "UPDATE fhost.payloads SET blocked = true WHERE digest = $1",
            true,
        ),
    ];
    for (bytes, change, blocked) in changes {
        publish(&library.catalog, bytes, ".png").await;
        reject(&pool).await;
        let shown = library.fake.seen().len();
        let running = passing(maintenance(&library));
        library.fake.shown(shown + 1).await;
        sqlx::query(change)
            .bind(sha(bytes))
            .execute(&pool)
            .await
            .unwrap();
        library.fake.go.send(()).unwrap();
        assert_eq!(finished(running).await, DONE);
        assert!(row(&pool, bytes, "score IS NOT NULL").await);
        assert_eq!(nsfw_blocked(&pool, bytes).await, blocked);
        detect(&pool).await;
    }
    assert_eq!(blocks(&pool).await, 1);
}

#[sqlx::test]
async fn a_crash_holds_the_file_only_until_its_lease_runs_out(pool: PgPool) {
    let library = library(&pool).await;
    let bytes = picture(10, 0, 1);
    publish(&library.catalog, &bytes, ".png").await;
    detect(&pool).await;

    let running = passing(maintenance(&library));
    library.fake.shown(1).await;
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    library.fake.go.send(()).unwrap();
    assert!(
        row(
            &pool,
            &bytes,
            "lease_token IS NOT NULL AND score IS NULL
             AND lease_until <= clock_timestamp() + interval '60 seconds'"
        )
        .await
    );
    assert_eq!(pass(&library).await, DONE);
    assert_eq!(library.fake.seen().len(), 1);

    sql(
        &pool,
        "UPDATE fhost.media_scores SET lease_until = clock_timestamp()",
    )
    .await;
    library.fake.go.send(()).unwrap();
    assert_eq!(pass(&library).await, DONE);
    assert!(row(&pool, &bytes, "score IS NOT NULL AND lease_token IS NULL").await);
}

#[sqlx::test]
async fn a_long_scoring_keeps_its_lease_and_a_stop_gives_it_back(pool: PgPool) {
    let library = library(&pool).await;
    let bytes = picture(10, 0, 1);
    publish(&library.catalog, &bytes, ".png").await;
    detect(&pool).await;

    let (stop, stopped) = watch::channel(false);
    let running = passing(Maintenance {
        stop: stopped,
        ..maintenance(&library)
    });
    library.fake.shown(1).await;
    let first: String = sqlx::query_scalar("SELECT lease_until::text FROM fhost.media_scores")
        .fetch_one(&pool)
        .await
        .unwrap();
    timeout(SLOW, async {
        while !row(&pool, &bytes, &format!("lease_until > '{first}'")).await {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the lease was not renewed");

    stop.send_replace(true);
    assert_eq!(finished(running).await, Ran::Released(JobKind::Nsfw));
    assert!(
        row(
            &pool,
            &bytes,
            "lease_token IS NULL AND failure IS NULL AND score IS NULL AND next_at IS NULL"
        )
        .await
    );
    assert!(truth(&pool, "state = 'pending' AND attempts = 0 FROM fhost.jobs").await);
    library.fake.go.send(()).unwrap();
}

/// The apply finds the job running and queues nothing, so the pass must come again.
#[sqlx::test]
async fn a_policy_change_during_a_pass_gets_another_pass(pool: PgPool) {
    let library = library(&pool).await;
    let flagged = picture(230, 0, 0);
    publish(&library.catalog, &flagged, ".png").await;
    detect(&pool).await;
    assert_eq!(pass(&library).await, DONE);

    publish(&library.catalog, &picture(10, 0, 1), ".png").await;
    let running = passing(maintenance(&library));
    library.fake.shown(2).await;
    reject(&pool).await;
    library.fake.go.send(()).unwrap();
    assert_eq!(finished(running).await, Ran::Again(JobKind::Nsfw));
    // The run got somewhere: `maintenance status` says it is working, not stuck.
    let progressed = "progress_at >= (SELECT max(scored_at) FROM fhost.media_scores)
         FROM fhost.jobs";
    assert!(truth(&pool, progressed).await);
    let next = timeout(SLOW, maintenance(&library).run_one()).await;
    assert_eq!(next.unwrap().unwrap(), DONE);
    assert!(nsfw_blocked(&pool, &flagged).await);
}

/// Each upload arrives while the one before it is in the scorer, and finds the job running.
#[sqlx::test]
async fn uploads_during_a_pass_are_scored_by_it(pool: PgPool) {
    let library = library(&pool).await;
    publish(&library.catalog, &picture(10, 0, 1), ".png").await;
    detect(&pool).await;

    let running = passing(maintenance(&library));
    for (shown, red) in [(1, 20), (2, 30), (3, 40)] {
        library.fake.shown(shown).await;
        publish(&library.catalog, &picture(red, 0, 1), ".png").await;
        library.fake.go.send(()).unwrap();
    }
    library.fake.shown(4).await;
    library.fake.go.send(()).unwrap();
    assert_eq!(finished(running).await, DONE);
    assert_eq!(library.fake.seen(), [10, 20, 30, 40]);
}

#[sqlx::test]
async fn a_decoder_that_is_down_holds_up_no_other_file(pool: PgPool) {
    let library = library(&pool).await;
    let pictures = [picture(10, 0, 0), picture(20, 0, 0)];
    for bytes in &pictures {
        publish(&library.catalog, bytes, ".png").await;
    }
    let videos: Vec<Vec<u8>> = (0..5).map(video).collect();
    for bytes in &videos {
        publish(&library.catalog, bytes, ".mp4").await;
    }
    detect(&pool).await;

    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(job_failure(&pool).await.as_deref(), Some("scorer"));
    for bytes in &pictures {
        assert!(row(&pool, bytes, "score IS NOT NULL").await);
    }
    // The newest three are put off, the other two keep their place; none has a failure.
    for (n, bytes) in videos.iter().enumerate() {
        let next = if n < 2 {
            "next_at IS NULL"
        } else {
            "next_at > clock_timestamp()"
        };
        let holds = format!("failure IS NULL AND lease_token IS NULL AND {next}");
        assert!(row(&pool, bytes, &holds).await, "{n}");
    }
    assert_eq!(pass(&library).await, FAILED);
    for bytes in &videos {
        assert!(row(&pool, bytes, "next_at > clock_timestamp()").await);
    }
    assert_eq!(pass(&library).await, DONE);
}

/// Frames from a fake sidecar that reads the request, then does what `answer` says.
fn with_sidecar<F: Future<Output = ()> + Send>(
    library: &mut Library,
    answer: impl Fn(UnixStream) -> F + Send + 'static,
) {
    let socket = library.fake.dir.path().join("frames.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 28];
            stream.read_exact(&mut request).await.unwrap();
            answer(stream).await;
        }
    });
    let config = sandbox(library.fake.dir.path(), Some(socket));
    with_config(library, config);
}

fn with_config(library: &mut Library, config: SandboxConfig) {
    let scorer = Scorer::new(library.fake.socket.clone(), Duration::from_secs(1));
    library.catalog = library.catalog.clone().with_scorer(scorer, config);
}

/// A sidecar that dies on a video it has taken leaves that video's failure, so that none
/// is tried for ever and none stops another.
#[sqlx::test]
async fn videos_that_kill_the_decoder_do_not_starve_the_others(pool: PgPool) {
    let mut library = library(&pool).await;
    with_sidecar(&mut library, async |mut stream| {
        stream.write_all(b"0X0R\0\0\0\0\0").await.unwrap();
        let mut input = video(0);
        stream.read_exact(&mut input).await.unwrap();
        // The first is told that the job cannot go on; the others find the connection closed.
        if input == video(0) {
            stream.write_all(b"0X0R\x04\0\0\0\0").await.unwrap();
        }
    });
    for n in 0..4 {
        publish(&library.catalog, &video(n), ".mp4").await;
    }
    detect(&pool).await;

    assert_eq!(pass(&library).await, DONE);
    for n in 0..4 {
        let holds = "failure = 'decoder' AND failures = 1 AND next_at > clock_timestamp()";
        assert!(row(&pool, &video(n), holds).await, "{n}");
    }
}

#[sqlx::test]
async fn a_video_the_decoder_never_took_is_nobodys_failure(pool: PgPool) {
    let mut library = library(&pool).await;
    with_sidecar(&mut library, async |stream| drop(stream));
    publish(&library.catalog, &video(0), ".mp4").await;
    detect(&pool).await;

    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(job_failure(&pool).await.as_deref(), Some("scorer"));
    let holds = "failure IS NULL AND lease_token IS NULL AND next_at > clock_timestamp()";
    assert!(row(&pool, &video(0), holds).await);
}

/// What upload inspection records and `publish` here does not.
async fn inspected(pool: &PgPool, bytes: &[u8], class: &str) {
    sqlx::query(
        "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
         SELECT generation, 1, 'binary', $2 FROM fhost.generations WHERE digest = $1",
    )
    .bind(sha(bytes))
    .bind(class)
    .execute(pool)
    .await
    .unwrap();
}

/// Pictures, then newer videos that inspection saw.
async fn pictures_behind_videos(library: &Library, pictures: u8, videos: u8) {
    for red in 0..pictures {
        publish(&library.catalog, &picture(red, 0, 0), ".png").await;
    }
    for n in 0..videos {
        publish(&library.catalog, &video(n), ".mp4").await;
        inspected(&library.pool, &video(n), "mp4").await;
    }
}

#[sqlx::test]
async fn a_sidecar_outage_over_many_videos_costs_each_run_only_a_few(pool: PgPool) {
    let library = library(&pool).await;
    pictures_behind_videos(&library, 2, 20).await;
    detect(&pool).await;

    // Three videos are tried; the others are passed over before any work on them.
    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(rows(&pool).await, 3 + 2);
    assert_eq!(library.fake.seen(), [1, 0]);
    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(rows(&pool).await, 6 + 2);
}

#[sqlx::test]
async fn with_both_decoders_down_a_run_ends_early(pool: PgPool) {
    let mut library = library(&pool).await;
    let config = SandboxConfig {
        decode_bin: Some("/nonexistent".into()),
        ..sandbox(library.fake.dir.path(), None)
    };
    with_config(&mut library, config);
    pictures_behind_videos(&library, 10, 10).await;
    detect(&pool).await;

    assert_eq!(pass(&library).await, FAILED);
    assert_eq!(rows(&pool).await, 3 + 3);
}

#[sqlx::test]
async fn a_decoder_that_breaks_is_not_taken_for_broken_storage(pool: PgPool) {
    let mut library = library(&pool).await;
    // A worker that exits as `decode-raster` does when it cannot go on.
    let decoder = library.fake.dir.path().join("decoder");
    std::fs::write(&decoder, "#!/bin/sh\nexit 13\n").unwrap();
    std::fs::set_permissions(&decoder, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = SandboxConfig {
        decode_bin: Some(decoder),
        ..sandbox(library.fake.dir.path(), None)
    };
    with_config(&mut library, config);
    publish(&library.catalog, &picture(10, 0, 0), ".png").await;
    detect(&pool).await;

    assert_eq!(pass(&library).await, DONE);
    assert!(row(&pool, &picture(10, 0, 0), "failure = 'decoder'").await);
}

/// The job again, with the history of those before it.
async fn next_pass(library: &Library) -> Ran {
    jobs::enqueue(&library.pool, JobKind::Nsfw).await.unwrap();
    let ran = timeout(SLOW, maintenance(library).run_one()).await;
    ran.unwrap().unwrap()
}

/// Once a run has read every page in this hour, later ones stop at the first with nothing due.
/// A page of nothing due lies between the newest upload and the picture behind.
#[sqlx::test]
async fn one_run_an_hour_reads_every_page(pool: PgPool) {
    let library = library(&pool).await;
    let behind = picture(10, 0, 0);
    publish(&library.catalog, &behind, ".png").await;
    detect(&pool).await;
    for statement in [
        "CREATE TABLE public.seed AS
         SELECT sha256(n::text::bytea) AS digest, gen_random_uuid() AS generation
         FROM generate_series(1, 2500) n",
        "INSERT INTO fhost.generations
             (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         SELECT generation, 'private/' || generation, 'ordinary', 'present', generation,
             clock_timestamp(), digest, 1 FROM seed",
        "INSERT INTO fhost.payloads (digest, subject_id, size, kind, generation)
         SELECT digest, gen_random_uuid(), 1, 'binary', generation FROM seed",
        // The published picture is the oldest.
        "UPDATE fhost.generations SET lease_until = '2000-01-01'
         WHERE digest NOT IN (SELECT digest FROM seed)",
    ] {
        sql(&pool, statement).await;
    }
    // The storage check samples stored files.
    let keys: Vec<String> = sqlx::query_scalar("SELECT 'private/' || generation FROM public.seed")
        .fetch_all(&pool)
        .await
        .unwrap();
    for key in keys {
        std::fs::write(library.root.path().join(key), b"x").unwrap();
    }
    let due_again = "DELETE FROM fhost.media_scores";

    assert_eq!(pass(&library).await, DONE);
    assert_eq!(library.fake.seen(), [10]);
    // Moved within the hour, so that the test can run across the turn of one.
    sql(
        &pool,
        "UPDATE fhost.jobs SET created_at = clock_timestamp() + interval '1 minute'",
    )
    .await;
    sql(&pool, due_again).await;
    publish(&library.catalog, &picture(20, 0, 0), ".png").await;
    assert_eq!(next_pass(&library).await, DONE);
    assert_eq!(library.fake.seen(), [10, 20]);

    // The next hour's run reads on.
    sql(
        &pool,
        "UPDATE fhost.jobs SET created_at = clock_timestamp() - interval '2 hours'",
    )
    .await;
    assert_eq!(next_pass(&library).await, DONE);
    assert_eq!(library.fake.seen(), [10, 20, 10]);

    // So does the first under a new policy.
    sql(&pool, due_again).await;
    policy(&pool, rule(nsfw::Mode::Detect, 0.7)).await;
    assert_eq!(next_pass(&library).await, DONE);
    assert_eq!(library.fake.seen(), [10, 20, 10, 20, 10]);
}

/// The apply commits after the pass has read everything and before the job is complete.
#[sqlx::test]
async fn a_policy_applied_as_the_job_ends_is_not_lost(pool: PgPool) {
    let library = library(&pool).await;
    detect(&pool).await;
    let mut applying = pool.begin().await.unwrap();
    // The lock and the row of `policy apply`.
    for statement in [
        "SELECT pg_advisory_xact_lock(7418293105912350)",
        "INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames, max_bytes)
         VALUES ('reject', 0.8, 5, 120, 4000)",
    ] {
        sqlx::query(statement)
            .execute(&mut *applying)
            .await
            .unwrap();
    }
    let running = passing(maintenance(&library));
    timeout(SLOW, async {
        let waits = "EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database
             WHERE d.datname = current_database() AND l.locktype = 'advisory' AND NOT l.granted)";
        while !running.is_finished() && !truth(&pool, waits).await {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    applying.commit().await.unwrap();
    assert_eq!(finished(running).await, Ran::Again(JobKind::Nsfw));
}

/// A timer's drain does not start again while it runs, so the other kinds are still served.
#[sqlx::test]
async fn a_drain_runs_other_jobs_while_it_scores(pool: PgPool) {
    let library = library(&pool).await;
    publish(&library.catalog, &picture(10, 0, 1), ".png").await;
    detect(&pool).await;
    due_job(&pool).await;
    let worker = maintenance(&library);
    let others = async {
        library.fake.shown(1).await;
        sleep(Duration::from_millis(500)).await;
        jobs::enqueue(&pool, JobKind::Bans).await.unwrap();
        let done = "state = 'succeeded' FROM fhost.jobs WHERE kind = 'bans'";
        let served = timeout(Duration::from_secs(20), async {
            while !truth(&pool, done).await {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        library.fake.go.send(()).unwrap();
        served.expect("the bans job waited for the scoring");
    };
    let (clean, ()) = timeout(SLOW, async { tokio::join!(worker.work(true), others) })
        .await
        .unwrap();
    assert!(clean);
    assert!(truth(&pool, "bool_and(state = 'succeeded') FROM fhost.jobs").await);
}

/// The report counts what the job takes: a name counts while its link is active.
#[sqlx::test]
async fn the_report_does_not_wait_for_what_the_job_does_not_take(pool: PgPool) {
    let library = library(&pool).await;
    publish(&library.catalog, b"text under a picture's name", ".png").await;
    detect(&pool).await;
    let waiting = async || nsfw::coverage(&pool).await.unwrap().unwrap().never_scored;
    assert_eq!(waiting().await, 1);
    sql(&pool, "UPDATE fhost.links SET state = 'expired'").await;
    assert_eq!(waiting().await, 0);
    assert_eq!(pass(&library).await, DONE);
    assert_eq!(rows(&pool).await, 0);
}

#[sqlx::test]
async fn a_busy_decoder_is_waited_for_and_is_nobodys_failure(pool: PgPool) {
    let mut library = library(&pool).await;
    let socket = library.fake.dir.path().join("frames.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let asked = Arc::new(Mutex::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            *count.lock().unwrap() += 1;
            let mut request = [0; 28];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(b"0X0R\x03\0\0\0\0").await.unwrap();
        }
    });
    let scorer = Scorer::new(library.fake.socket.clone(), Duration::from_secs(1));
    let config = SandboxConfig {
        frames_timeout: Duration::from_secs(1),
        ..sandbox(library.fake.dir.path(), Some(socket))
    };
    library.catalog = library.catalog.with_scorer(scorer, config);
    publish(&library.catalog, &video(0), ".mp4").await;
    detect(&pool).await;

    assert_eq!(pass(&library).await, DONE);
    assert!(*asked.lock().unwrap() > 1);
    assert!(
        row(
            &pool,
            &video(0),
            "failure IS NULL AND lease_token IS NULL AND next_at > clock_timestamp()"
        )
        .await
    );
}

#[sqlx::test]
async fn a_long_scoring_holds_up_no_other_job(pool: PgPool) {
    let library = library(&pool).await;
    publish(&library.catalog, &picture(10, 0, 1), ".png").await;
    detect(&pool).await;

    let (stop, stopped) = watch::channel(false);
    let worker = Maintenance {
        stop: stopped,
        ..maintenance(&library)
    };
    due_job(&pool).await;
    let others = async {
        library.fake.shown(1).await;
        jobs::enqueue(&pool, JobKind::Bans).await.unwrap();
        timeout(SLOW, async {
            while !truth(
                &pool,
                "state = 'succeeded' FROM fhost.jobs WHERE kind = 'bans'",
            )
            .await
            {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            truth(
                &pool,
                "state = 'running' FROM fhost.jobs WHERE kind = 'nsfw'"
            )
            .await
        );
        stop.send_replace(true);
    };
    let (clean, ()) = timeout(SLOW, async { tokio::join!(worker.work(false), others) })
        .await
        .unwrap();
    assert!(clean);
    library.fake.go.send(()).unwrap();
}

/// `0x0` with the database and `settings`; its exit code and standard output.
async fn zero(pool: &PgPool, args: &[&str], settings: &[(&str, &str)]) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(args)
        .current_dir(dir.path())
        .env_clear()
        .env("DATABASE_URL", database_url(pool).await)
        .envs(settings.iter().copied())
        .kill_on_drop(true)
        .output();
    let output = timeout(SLOW, output).await.unwrap().unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

async fn queued(pool: &PgPool) -> bool {
    truth(
        pool,
        "count(*) = 1 FROM fhost.jobs WHERE kind = 'nsfw' AND state = 'pending'",
    )
    .await
}

#[sqlx::test]
async fn a_policy_apply_and_a_retry_queue_the_job(pool: PgPool) {
    let detect = [("SCAN_VIRUS", "off"), ("SCAN_NSFW", "detect")];
    assert_eq!(zero(&pool, &["policy", "apply"], &detect).await.0, Some(0));
    assert!(queued(&pool).await);
    sql(&pool, "DELETE FROM fhost.jobs").await;
    // No change of the rule, no job.
    assert_eq!(zero(&pool, &["policy", "apply"], &detect).await.0, Some(0));
    assert!(!queued(&pool).await);
    assert_eq!(zero(&pool, &["policy", "retry"], &[]).await.0, Some(0));
    assert!(queued(&pool).await);
}

/// The settings reach the worker process.
#[sqlx::test]
async fn a_worker_scores_with_the_sockets_it_is_given(pool: PgPool) {
    let library = library(&pool).await;
    let bytes = picture(10, 0, 0);
    publish(&library.catalog, &bytes, ".png").await;
    detect(&pool).await;
    due_job(&pool).await;
    let scratch = tempfile::tempdir().unwrap();
    let settings = [
        ("STORAGE_BACKEND", "local"),
        ("STORAGE_ROOT", library.root.path().to_str().unwrap()),
        ("STORAGE_SCRATCH", scratch.path().to_str().unwrap()),
        (
            "SCAN_NSFW_SCORER_SOCKET",
            library.fake.socket.to_str().unwrap(),
        ),
    ];
    assert_eq!(
        zero(&pool, &["worker", "--drain"], &settings).await.0,
        Some(0)
    );
    assert!(row(&pool, &bytes, "score IS NOT NULL").await);
}

async fn upload(addr: std::net::SocketAddr, name: &str, bytes: &[u8]) {
    let mut body = format!(
        "--edge\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(b"\r\n--edge--\r\n");
    let head = format!(
        "POST / HTTP/1.1\r\nHost: public\r\nConnection: close\r\n\
         Content-Type: multipart/form-data; boundary=edge\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut response = Vec::new();
    timeout(SLOW, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
}

#[sqlx::test]
async fn an_upload_of_media_queues_the_job(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    // Off, or not media: nothing is queued.
    upload(replica.public, "a.png", &picture(10, 0, 0)).await;
    // The upload answers before it looks at the policy, which must still be off then.
    sleep(Duration::from_millis(500)).await;
    detect(&pool).await;
    upload(replica.public, "b.txt", b"just some text").await;
    sleep(Duration::from_millis(500)).await;
    assert!(!queued(&pool).await);
    upload(replica.public, "c.png", &picture(20, 0, 0)).await;
    timeout(SLOW, async {
        while !queued(&pool).await {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
}

/// Nothing else scores a PDF, so its first page is judged when it is drawn.
#[sqlx::test]
async fn a_first_page_is_judged_only_in_reject(pool: PgPool) {
    let library = library(&pool).await;
    let scratch = library.fake.dir.path();
    let config = SandboxConfig {
        scratch_dir: scratch.to_path_buf(),
        ..SandboxConfig::default()
    };
    let cache = PosterCache::default();
    let red = publish(&library.catalog, &support::pdf(2, [250, 90, 90]), ".pdf").await;
    let dark = publish(&library.catalog, &support::pdf(2, [30, 90, 90]), ".pdf").await;
    let draw = async |link: &Link| {
        let path = format!("{}.pdf", link.id);
        let mut file = library.catalog.resolve(&path).await.unwrap();
        file.facts.class = ByteClass::Format("pdf".into());
        file.facts.revision = Some(1);
        media::poster_with(&file, &library.catalog, &config, &cache, scratch)
            .await
            .map(drop)
    };
    detect(&pool).await;
    assert_eq!(draw(&red).await, Ok(()));
    assert_eq!(library.fake.seen().len(), 0);

    reject(&pool).await;
    assert_eq!(draw(&dark).await, Ok(()));
    assert_eq!(draw(&red).await, Err(MediaError::Invalid));
    // Remembered, also that there is none.
    assert_eq!(draw(&red).await, Err(MediaError::Invalid));
    assert_eq!(library.fake.seen().len(), 2);
    policy(&pool, rule(nsfw::Mode::Reject, 0.99)).await;
    assert_eq!(draw(&red).await, Ok(()));

    // No answer is no picture, and not the last word.
    let odd = publish(&library.catalog, &support::pdf(2, [0, 1, 0]), ".pdf").await;
    std::fs::remove_file(&library.fake.socket).unwrap();
    assert_eq!(draw(&odd).await, Err(MediaError::Unavailable));
}
