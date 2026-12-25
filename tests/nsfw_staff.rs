//! Staff tools over NSFW scores and malware blocks, through the private API. The fake scorer
//! reads a picture's red as its score and waits on a picture with blue 1; the fake daemon
//! answers every file with the verdict the test last set.

mod support;

use std::{
    io::Cursor,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use image::{ImageFormat, Rgb, RgbImage};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use support::replica::*;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener, UnixStream},
    sync::watch,
    time::{sleep, timeout},
};
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Link, nsfw, scan as policies},
    jobs::{self, JobKind, Maintenance, Ran},
    media::{Sampling, sandbox::SandboxConfig},
    nsfw::{Scorer, scorer::serve},
    retention::Retention,
    scan::Scanner,
};

const SLOW: Duration = Duration::from_secs(60);
const MODEL: &str = "0101010101010101010101010101010101010101010101010101010101010101";

/// A picture of one colour.
fn picture(red: u8, blue: u8) -> Vec<u8> {
    let mut png = Cursor::new(Vec::new());
    RgbImage::from_pixel(8, 8, Rgb([red, 0, blue]))
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    png.into_inner()
}

fn sha(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

async fn publish(catalog: &Catalog, bytes: &[u8], extension: &str) -> Link {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::copy_from_slice(bytes))]).boxed())
        .await
        .unwrap();
    let name: String = sha(bytes)[..8].iter().map(|b| format!("{b:02x}")).collect();
    catalog
        .publish(
            staged,
            CanonicalName::new(name, extension),
            ByteKind::Binary,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap()
}

async fn policy(pool: &PgPool, virus: bool, mode: nsfw::Mode) {
    let rule = nsfw::Policy {
        revision: 0,
        mode,
        threshold: 0.8,
        sampling: Sampling {
            seconds: 5,
            max_frames: 120,
        },
        max_bytes: 4000,
    };
    policies::apply(pool, virus, 7, Some(&rule)).await.unwrap();
}

async fn sql(pool: &PgPool, statement: &str) {
    sqlx::query(statement).execute(pool).await.unwrap();
}

async fn truth(pool: &PgPool, condition: &str) -> bool {
    sqlx::query_scalar(&format!("SELECT {condition}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `condition` over `table`'s row of `bytes`; false without one.
async fn row(pool: &PgPool, table: &str, bytes: &[u8], condition: &str) -> bool {
    sqlx::query_scalar(&format!(
        "SELECT coalesce(bool_and({condition}), false) FROM fhost.{table} WHERE digest = $1"
    ))
    .bind(sha(bytes))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn blocks(pool: &PgPool, bytes: &[u8]) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT kind FROM fhost.restrictions
         WHERE digest = $1 AND scope = 'digest' AND lifted_at IS NULL ORDER BY kind",
    )
    .bind(sha(bytes))
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn restriction(pool: &PgPool, bytes: &[u8], kind: &str) -> String {
    sqlx::query_scalar(
        "SELECT id::text FROM fhost.restrictions
         WHERE digest = $1 AND kind = $2 AND lifted_at IS NULL",
    )
    .bind(sha(bytes))
    .bind(kind)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn audited(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM fhost.staff_audit WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A score as the job would have stored it under the policy of [`policy`].
async fn scored(pool: &PgPool, bytes: &[u8], score: f32) {
    sqlx::query(
        "INSERT INTO fhost.media_scores
             (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
         VALUES ($1, $2, 5, 120, $3, 1, '{0}', clock_timestamp())",
    )
    .bind(sha(bytes))
    .bind(MODEL)
    .bind(score)
    .execute(pool)
    .await
    .unwrap();
}

struct Stage {
    site: Site,
    replica: Replica,
    admin: Session,
    moderator: Session,
}

async fn stage(pool: &PgPool, settings: &[(&str, &str)]) -> Stage {
    let site = Site::new(pool).await;
    let replica = site
        .replica_with(&site.dir.path().join("scratch"), ORIGIN, settings)
        .await;
    let admin = login(replica.admin, "admin").await;
    create_moderator(replica.admin, &admin, "mod1").await;
    let moderator = login(replica.admin, "mod1").await;
    Stage {
        site,
        replica,
        admin,
        moderator,
    }
}

impl Stage {
    fn addr(&self) -> SocketAddr {
        self.replica.admin
    }

    async fn subject(&self, link: &Link) -> String {
        self.site.content_subject(link).await
    }

    /// Previews and applies as `session`; the applied response.
    async fn act(&self, session: &Session, action: &Value) -> (u16, Value) {
        let impact = previewed(self.addr(), session, action).await;
        let consent = impact["requires_bulk_consent"] == true;
        apply(self.addr(), session, action, "abuse", &impact, consent).await
    }

    async fn acted(&self, session: &Session, action: &Value) -> Value {
        let (status, body) = self.act(session, action).await;
        assert_eq!(status, 200, "{action}: {body}");
        body
    }

    async fn refused(&self, session: &Session, action: &Value) -> (u16, String) {
        let (status, body) = preview(self.addr(), session, action, "abuse").await;
        (status, body["error"].as_str().unwrap_or("").to_owned())
    }

    async fn detail(&self, subject: &str) -> Value {
        let path = format!("/api/v1/files/{subject}");
        let (status, body) = get(self.addr(), &self.moderator, &path).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    /// The subjects and scores of one page of a list, and where the next starts.
    async fn list(&self, query: &str) -> (Vec<String>, Option<String>) {
        let path = format!("/api/v1/files?{query}");
        let (status, body) = get(self.addr(), &self.moderator, &path).await;
        assert_eq!(status, 200, "{query}: {body}");
        let files = body["files"].as_array().unwrap().iter();
        (
            files
                .map(|file| file["subject"].as_str().unwrap().to_owned())
                .collect(),
            body["next_after"].as_str().map(str::to_owned),
        )
    }
}

fn allow(subjects: &[&str]) -> Value {
    json!({ "type": "allow", "subjects": subjects })
}

fn quarantine(subject: &str) -> Value {
    json!({ "type": "quarantine", "subjects": [subject] })
}

fn restore(restriction: &str) -> Value {
    json!({ "type": "restore", "restriction_ids": [restriction] })
}

fn recheck(subject: &str) -> Value {
    json!({ "type": "recheck", "subjects": [subject] })
}

/// A scorer that reads colours, and lets a waiting picture go when told.
struct Fake {
    dir: TempDir,
    socket: PathBuf,
    seen: Arc<AtomicUsize>,
    go: mpsc::Sender<()>,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("scorer.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let (go, gate) = mpsc::channel::<()>();
        let count = seen.clone();
        let infer = move |rgb: &[u8]| {
            count.fetch_add(1, Ordering::SeqCst);
            if rgb[2] == 1 {
                // A test that has ended lets go of everything.
                let _ = gate.recv_timeout(SLOW);
            }
            Some(f32::from(rgb[0]) / 255.0)
        };
        tokio::spawn(serve(listener, [1; 32], infer, std::future::pending()));
        Self {
            dir,
            socket,
            seen,
            go,
        }
    }

    async fn shown(&self) {
        timeout(SLOW, async {
            while self.seen.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the scorer was not shown the picture");
    }

    /// The `nsfw` job, run in this process.
    fn job(&self, site: &Site) -> Maintenance {
        let sandbox = SandboxConfig {
            socket: Some(self.dir.path().join("no-frames.sock")),
            scratch_dir: self.dir.path().to_path_buf(),
            decode_bin: Some(env!("CARGO_BIN_EXE_0x0").into()),
            frame_decoders: 64,
            ..SandboxConfig::default()
        };
        let scorer = Scorer::new(self.socket.clone(), Duration::from_secs(1));
        Maintenance {
            catalog: site.catalog.clone().with_scorer(scorer, sandbox),
            pool: site.pool.clone(),
            attribution_days: 7,
            expired_link_days: 30,
            stop: watch::channel(false).1,
        }
    }
}

async fn run(maintenance: Maintenance, kind: JobKind) {
    sql(&maintenance.pool, "DELETE FROM fhost.jobs").await;
    jobs::enqueue(&maintenance.pool, kind).await.unwrap();
    let ran = timeout(SLOW, maintenance.run_one()).await.unwrap().unwrap();
    assert!(matches!(ran, Ran::Done(done) if done == kind), "{ran:?}");
}

async fn queued(pool: &PgPool, kind: &str) {
    timeout(SLOW, async {
        let queued = format!(
            "EXISTS (SELECT 1 FROM fhost.jobs WHERE kind = '{kind}' AND state = 'pending')"
        );
        while !truth(pool, &queued).await {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} job was queued"));
}

#[sqlx::test]
async fn details_and_the_flagged_list(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    policy(&pool, false, nsfw::Mode::Detect).await;
    let mut subjects = Vec::new();
    let pictures: Vec<Vec<u8>> = (1..=8).map(|n| picture(n, 0)).collect();
    for (bytes, score) in pictures
        .iter()
        .zip([0.9, 0.95, 0.85, 0.5, 0.99, 0.97, 0.9, 0.8])
    {
        let link = publish(&stage.site.catalog, bytes, ".png").await;
        subjects.push(stage.subject(&link).await);
        scored(&pool, bytes, score).await;
    }
    // Allowed, and blocked, are not listed; nor is a score at the threshold.
    sqlx::query("UPDATE fhost.media_scores SET allowed_at = clock_timestamp() WHERE digest = $1")
        .bind(sha(&pictures[4]))
        .execute(&pool)
        .await
        .unwrap();
    stage
        .acted(&stage.moderator, &quarantine(&subjects[5]))
        .await;

    // Highest first; equal scores in a fixed order, each once, across pages of one.
    let mut listed = Vec::new();
    let mut query = "flagged=true&limit=1".to_owned();
    loop {
        let (page, next) = stage.list(&query).await;
        listed.extend(page);
        let Some(next) = next else { break };
        query = format!("flagged=true&limit=1&after={next}");
        assert!(listed.len() < 9, "{listed:?}");
    }
    assert_eq!(listed.len(), 4, "{listed:?}");
    assert_eq!(listed[0], subjects[1]);
    assert_eq!(listed[3], subjects[2]);
    assert!(listed[1..3].contains(&subjects[0]) && listed[1..3].contains(&subjects[6]));
    assert_eq!(stage.list("flagged=true").await, (listed.clone(), None));
    let (status, body) = get(stage.addr(), &stage.moderator, "/api/v1/files?flagged=true").await;
    assert_eq!(status, 200);
    let top = body["files"][0]["nsfw_score"].as_f64().unwrap();
    assert!((top - 0.95).abs() < 1e-6, "{body}");

    // The position stays when the file it starts after leaves the list.
    stage.acted(&stage.moderator, &allow(&[&listed[0]])).await;
    let (rest, _) = stage
        .list(&format!("flagged=true&after={}", listed[0]))
        .await;
    assert_eq!(rest, listed[1..]);

    let detail = stage.detail(&subjects[1]).await;
    let nsfw = &detail["nsfw"];
    assert!(
        (nsfw["score"].as_f64().unwrap() - 0.95).abs() < 1e-6,
        "{nsfw}"
    );
    assert!((nsfw["threshold"].as_f64().unwrap() - 0.8).abs() < 1e-6);
    assert_eq!(nsfw["over_threshold_when_scored_ms"], json!([0]));
    assert_eq!(nsfw["model"], MODEL);
    assert!(nsfw["allowed_at"].is_string(), "{nsfw}");
    assert_eq!(nsfw["failure"], Value::Null);

    sqlx::query(
        "UPDATE fhost.media_scores SET failure = 'decoder', failures = 1,
             next_at = clock_timestamp() + interval '5 minutes' WHERE digest = $1",
    )
    .bind(sha(&pictures[0]))
    .execute(&pool)
    .await
    .unwrap();
    let nsfw = stage.detail(&subjects[0]).await["nsfw"].clone();
    assert_eq!(nsfw["failure"], "decoder");
    assert!(nsfw["retry_at"].is_string(), "{nsfw}");
    assert!(nsfw["allowed_at"].is_null(), "{nsfw}");

    // Nothing is known of a file with no row.
    let text = publish(&stage.site.catalog, b"text", ".txt").await;
    let detail = stage.detail(&stage.subject(&text).await).await;
    assert_eq!(detail["nsfw"], Value::Null);

    for query in [
        "flagged=false",
        "flagged=true&flagged=true",
        "flagged=true&recheck=true",
        "flagged=true&limit=101",
        "flagged=true&after=no",
        "flagged=true&other=1",
    ] {
        let path = format!("/api/v1/files?{query}");
        let (status, body) = get(stage.addr(), &stage.moderator, &path).await;
        assert_eq!(status, 400, "{query}: {body}");
    }
    let path = format!("/api/v1/files?flagged=true&after={}", uuid::Uuid::new_v4());
    assert_eq!(get(stage.addr(), &stage.moderator, &path).await.0, 404);
    let (status, _) = raw(
        stage.addr(),
        "GET",
        "/api/v1/files?flagged=true",
        &[("Host", HOST)],
        "",
    )
    .await;
    assert_eq!(status, 401);
}

#[sqlx::test]
async fn allow_lifts_only_the_nsfw_block(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let fake = Fake::new();
    policy(&pool, false, nsfw::Mode::Reject).await;
    let (first, second) = (picture(250, 0), picture(251, 0));
    let mut subjects = Vec::new();
    // Published while detecting, blocked by the job under `reject`.
    policy(&pool, false, nsfw::Mode::Detect).await;
    for bytes in [&first, &second] {
        let link = publish(&stage.site.catalog, bytes, ".png").await;
        subjects.push(stage.subject(&link).await);
    }
    policy(&pool, false, nsfw::Mode::Reject).await;
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    assert_eq!(blocks(&pool, &first).await, ["nsfw"]);
    // Malware too on the second.
    sqlx::query(
        "INSERT INTO fhost.restrictions
             (id, scope, source, kind, digest, reason, created_by_kind)
         VALUES (gen_random_uuid(), 'digest', 'scanner', 'malware', $1, 'malware', 'system')",
    )
    .bind(sha(&second))
    .execute(&pool)
    .await
    .unwrap();

    let both = allow(&[&subjects[0], &subjects[1]]);
    let impact = previewed(stage.addr(), &stage.moderator, &both).await;
    assert_eq!(impact["scope"], "digest");
    assert_eq!(impact["requires_bulk_consent"], true);
    // A preview changes nothing.
    assert_eq!(blocks(&pool, &first).await, ["nsfw"]);
    assert!(row(&pool, "media_scores", &first, "allowed_at IS NULL").await);
    assert_eq!(audited(&pool, "nsfw_allow").await, 0);

    let (status, body) = apply(
        stage.addr(),
        &stage.moderator,
        &both,
        "abuse",
        &impact,
        false,
    )
    .await;
    assert_eq!(status, 422, "{body}");
    let (status, body) = apply(
        stage.addr(),
        &stage.moderator,
        &both,
        "abuse",
        &impact,
        true,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"].as_array().unwrap().len(), 2);
    for bytes in [&first, &second] {
        assert!(row(&pool, "media_scores", bytes, "allowed_at IS NOT NULL").await);
    }
    assert!(blocks(&pool, &first).await.is_empty());
    assert_eq!(blocks(&pool, &second).await, ["malware"]);
    assert!(row(&pool, "payloads", &first, "NOT blocked").await);
    assert!(row(&pool, "payloads", &second, "blocked").await);
    assert_eq!(audited(&pool, "nsfw_allow").await, 2);
    assert_eq!(audited(&pool, "restriction_restore").await, 2);
    // Single use.
    let (status, body) = apply(
        stage.addr(),
        &stage.moderator,
        &both,
        "abuse",
        &impact,
        true,
    )
    .await;
    assert_eq!(status, 409, "{body}");

    // Again changes nothing and audits nothing.
    stage.acted(&stage.moderator, &both).await;
    assert_eq!(audited(&pool, "nsfw_allow").await, 2);
    // The job does not block it again, whatever the threshold.
    sql(
        &pool,
        "UPDATE fhost.media_scores SET model = NULL, frame_seconds = NULL, max_frames = NULL,
                    score = NULL, frames = NULL, flagged_ms = NULL, scored_at = NULL",
    )
    .await;
    scored_again(&pool, &first).await;
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    assert!(blocks(&pool, &first).await.is_empty());

    // Targets and requests that are refused.
    for (action, expected) in [
        (allow(&[&uuid::Uuid::new_v4().to_string()]), 404),
        (
            json!({ "type": "allow", "network_id": uuid::Uuid::new_v4().to_string() }),
            422,
        ),
        (
            json!({ "type": "allow", "subjects": [subjects[0]], "hold_seconds": 60 }),
            422,
        ),
    ] {
        assert_eq!(stage.refused(&stage.moderator, &action).await.0, expected);
    }
    let reasonless = json!({ "action": allow(&[&subjects[0]]) });
    let (status, _) = send(
        stage.addr(),
        &stage.moderator,
        "POST",
        "/api/v1/actions/preview",
        &reasonless,
    )
    .await;
    assert_eq!(status, 400);
}

/// A score over the threshold, on the row that is there.
async fn scored_again(pool: &PgPool, bytes: &[u8]) {
    sqlx::query(
        "UPDATE fhost.media_scores SET model = $2, frame_seconds = 5, max_frames = 120,
             score = 0.99, frames = 1, flagged_ms = '{0}', scored_at = clock_timestamp()
         WHERE digest = $1",
    )
    .bind(sha(bytes))
    .bind(MODEL)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test]
async fn restoring_an_nsfw_block_allows_and_quarantine_withdraws(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let fake = Fake::new();
    policy(&pool, false, nsfw::Mode::Detect).await;
    let bytes = picture(250, 0);
    let link = publish(&stage.site.catalog, &bytes, ".png").await;
    let subject = stage.subject(&link).await;
    policy(&pool, false, nsfw::Mode::Reject).await;
    run(fake.job(&stage.site), JobKind::Nsfw).await;

    let block = restriction(&pool, &bytes, "nsfw").await;
    stage.acted(&stage.moderator, &restore(&block)).await;
    assert!(blocks(&pool, &bytes).await.is_empty());
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NOT NULL").await);
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    assert!(blocks(&pool, &bytes).await.is_empty());
    // It may be published again.
    publish(&stage.site.catalog, &bytes, ".png").await;

    stage.acted(&stage.moderator, &quarantine(&subject)).await;
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NULL").await);
    assert_eq!(audited(&pool, "content_quarantine").await, 1);
    // Allowed while quarantined: the quarantine stays, and quarantining again withdraws it.
    stage.acted(&stage.moderator, &allow(&[&subject])).await;
    assert_eq!(blocks(&pool, &bytes).await, ["quarantine"]);
    stage.acted(&stage.moderator, &quarantine(&subject)).await;
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NULL").await);
    assert_eq!(audited(&pool, "content_quarantine").await, 2);

    let block = restriction(&pool, &bytes, "quarantine").await;
    stage.acted(&stage.moderator, &restore(&block)).await;
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    assert_eq!(blocks(&pool, &bytes).await, ["nsfw"]);

    // Ban withdraws it too.
    stage.acted(&stage.moderator, &allow(&[&subject])).await;
    stage
        .acted(
            &stage.moderator,
            &json!({ "type": "ban", "subjects": [subject] }),
        )
        .await;
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NULL").await);
}

#[sqlx::test]
async fn allow_while_the_scorer_works(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let fake = Fake::new();
    policy(&pool, false, nsfw::Mode::Detect).await;
    let bytes = picture(250, 1);
    let link = publish(&stage.site.catalog, &bytes, ".png").await;
    let subject = stage.subject(&link).await;
    policy(&pool, false, nsfw::Mode::Reject).await;

    let running = tokio::spawn(run(fake.job(&stage.site), JobKind::Nsfw));
    fake.shown().await;
    stage.acted(&stage.moderator, &allow(&[&subject])).await;
    fake.go.send(()).unwrap();
    running.await.unwrap();

    assert!(
        row(
            &pool,
            "media_scores",
            &bytes,
            "allowed_at IS NOT NULL AND score > 0.9"
        )
        .await
    );
    assert!(blocks(&pool, &bytes).await.is_empty());
    assert_eq!(audited(&pool, "nsfw_block").await, 0);
}

/// The job blocks between the preview and the apply: the operator looks again.
#[sqlx::test]
async fn a_block_after_the_preview_makes_allow_stale(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let fake = Fake::new();
    policy(&pool, false, nsfw::Mode::Detect).await;
    let bytes = picture(250, 0);
    let link = publish(&stage.site.catalog, &bytes, ".png").await;
    let action = allow(&[&stage.subject(&link).await]);
    policy(&pool, false, nsfw::Mode::Reject).await;

    let impact = previewed(stage.addr(), &stage.moderator, &action).await;
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    let (status, body) = apply(
        stage.addr(),
        &stage.moderator,
        &action,
        "abuse",
        &impact,
        false,
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(blocks(&pool, &bytes).await, ["nsfw"]);
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NULL").await);
    // What was blocked was not rescanned for malware meanwhile: the job is queued for it.
    policies::apply(&pool, true, 7, None).await.unwrap();
    sql(&pool, "DELETE FROM fhost.jobs").await;
    stage.acted(&stage.moderator, &action).await;
    assert!(blocks(&pool, &bytes).await.is_empty());
    queued(&pool, "scans").await;
}

const DUE_NOW: &str = "score IS NULL AND next_at <= clock_timestamp()";

#[sqlx::test]
async fn restored_media_that_was_never_scored_is_next(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let (bytes, off) = (picture(10, 0), picture(11, 0));
    let mut links = Vec::new();
    for (bytes, extension) in [(&bytes[..], ".png"), (&off[..], ".png"), (b"text", ".txt")] {
        links.push(publish(&stage.site.catalog, bytes, extension).await);
    }
    let mut block = Vec::new();
    for (link, bytes) in links.iter().zip([&bytes[..], &off[..], b"text"]) {
        let subject = stage.subject(link).await;
        stage.acted(&stage.moderator, &quarantine(&subject)).await;
        block.push(restriction(&pool, bytes, "quarantine").await);
    }
    // With scoring off nothing is noted.
    stage.acted(&stage.moderator, &restore(&block[1])).await;
    assert!(!truth(&pool, "EXISTS (SELECT 1 FROM fhost.media_scores)").await);

    policy(&pool, false, nsfw::Mode::Detect).await;
    sql(&pool, "DELETE FROM fhost.jobs").await;
    for block in [&block[0], &block[2]] {
        stage.acted(&stage.moderator, &restore(block)).await;
    }
    assert!(row(&pool, "media_scores", &bytes, DUE_NOW).await);
    assert!(truth(&pool, "count(*) = 1 FROM fhost.media_scores").await);
    queued(&pool, "nsfw").await;

    // With the copy gone there is nothing for a run to find.
    let gone = picture(12, 0);
    let link = publish(&stage.site.catalog, &gone, ".png").await;
    stage
        .acted(&stage.moderator, &quarantine(&stage.subject(&link).await))
        .await;
    sqlx::query("UPDATE fhost.generations SET state = 'absent' WHERE digest = $1")
        .bind(sha(&gone))
        .execute(&pool)
        .await
        .unwrap();
    let block = restriction(&pool, &gone, "quarantine").await;
    stage.acted(&stage.moderator, &restore(&block)).await;
    assert!(truth(&pool, "count(*) = 1 FROM fhost.media_scores").await);
}

/// An empty row (allowed, then quarantined) or one of another sampling must not wait for the
/// next walk of everything: a later run stops at the first page with nothing due.
#[sqlx::test]
async fn restored_media_behind_newer_files_is_scored_by_the_queued_job(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let fake = Fake::new();
    policy(&pool, false, nsfw::Mode::Detect).await;
    let (empty, stale) = (picture(10, 0), picture(11, 0));
    let mut links = Vec::new();
    for bytes in [&empty, &stale] {
        let link = publish(&stage.site.catalog, bytes, ".png").await;
        let subject = stage.subject(&link).await;
        stage.acted(&stage.moderator, &allow(&[&subject])).await;
        stage.acted(&stage.moderator, &quarantine(&subject)).await;
        links.push(restriction(&pool, bytes, "quarantine").await);
    }
    sqlx::query(
        "UPDATE fhost.media_scores SET model = $2, frame_seconds = 4, max_frames = 120,
             score = 0.1, frames = 1, flagged_ms = '{}', scored_at = clock_timestamp()
         WHERE digest = $1",
    )
    .bind(sha(&stale))
    .bind(MODEL)
    .execute(&pool)
    .await
    .unwrap();
    // More than a page of newer files that are not media.
    for statement in [
        "CREATE TABLE public.seed AS
         SELECT sha256(n::text::bytea) AS digest, gen_random_uuid() AS generation
         FROM generate_series(1, 1001) n",
        "UPDATE fhost.generations SET lease_until = '2000-01-01'",
        "INSERT INTO fhost.generations
             (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         SELECT generation, 'private/' || generation, 'ordinary', 'present', generation,
             clock_timestamp(), digest, 1 FROM seed",
        "INSERT INTO fhost.payloads (digest, subject_id, size, kind, generation)
         SELECT digest, gen_random_uuid(), 1, 'binary', generation FROM seed",
    ] {
        sql(&pool, statement).await;
    }
    // The storage check samples stored files.
    let keys: Vec<String> = sqlx::query_scalar("SELECT 'private/' || generation FROM public.seed")
        .fetch_all(&pool)
        .await
        .unwrap();
    for key in keys {
        std::fs::write(stage.site.dir.path().join("data").join(key), b"x").unwrap();
    }
    // This hour's walk, moved within the hour so that the test can run across the turn of one.
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    sql(
        &pool,
        "UPDATE fhost.jobs SET created_at = clock_timestamp() + interval '1 minute'",
    )
    .await;

    for block in &links {
        stage.acted(&stage.moderator, &restore(block)).await;
    }
    queued(&pool, "nsfw").await;
    let ran = timeout(SLOW, fake.job(&stage.site).run_one()).await;
    let ran = ran.unwrap().unwrap();
    assert!(matches!(ran, Ran::Done(JobKind::Nsfw)), "{ran:?}");
    for bytes in [&empty, &stale] {
        assert!(row(&pool, "media_scores", bytes, "frame_seconds = 5").await);
    }
}

/// The restored file waits for a malware scan, so the `nsfw` job its restore queued finds
/// nothing: the scans job queues the next.
#[sqlx::test]
async fn a_clean_rescan_queues_scoring(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let fake = Fake::new();
    let daemon = Daemon::new();
    policy(&pool, false, nsfw::Mode::Detect).await;
    let bytes = picture(10, 0);
    let link = publish(&stage.site.catalog, &bytes, ".png").await;
    let subject = stage.subject(&link).await;
    stage.acted(&stage.moderator, &quarantine(&subject)).await;
    let block = restriction(&pool, &bytes, "quarantine").await;
    policy(&pool, true, nsfw::Mode::Detect).await;
    stage.acted(&stage.moderator, &restore(&block)).await;
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    assert!(row(&pool, "media_scores", &bytes, "score IS NULL").await);

    let scans = || {
        let mut job = fake.job(&stage.site);
        job.catalog = job
            .catalog
            .with_scanner(Scanner::new(daemon.socket.clone(), 4000));
        job
    };
    run(scans(), JobKind::Scans).await;
    assert_eq!(daemon.files(), 1);
    queued(&pool, "nsfw").await;
    let ran = timeout(SLOW, fake.job(&stage.site).run_one()).await;
    let ran = ran.unwrap().unwrap();
    assert!(matches!(ran, Ran::Done(JobKind::Nsfw)), "{ran:?}");
    assert!(row(&pool, "media_scores", &bytes, "score IS NOT NULL").await);

    // A pass with nothing to record queues none.
    run(scans(), JobKind::Scans).await;
    assert!(
        !truth(
            &pool,
            "EXISTS (SELECT 1 FROM fhost.jobs WHERE kind = 'nsfw')"
        )
        .await
    );
}

#[sqlx::test]
async fn a_purge_withdraws_the_allowance(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    policy(&pool, false, nsfw::Mode::Detect).await;
    let bytes = picture(10, 0);
    let link = publish(&stage.site.catalog, &bytes, ".png").await;
    let subject = stage.subject(&link).await;
    stage.acted(&stage.moderator, &allow(&[&subject])).await;
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NOT NULL").await);
    let purge = json!({ "type": "purge", "subjects": [subject] });
    stage.acted(&stage.admin, &purge).await;
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NULL").await);
}

/// The upload the scorer is busy with may still be refused; the next one is not.
#[sqlx::test]
async fn allow_while_an_upload_is_scored(pool: PgPool) {
    let fake = Fake::new();
    let socket = fake.socket.to_str().unwrap().to_owned();
    let stage = stage(&pool, &[("SCAN_NSFW_SCORER_SOCKET", &socket)]).await;
    policy(&pool, false, nsfw::Mode::Detect).await;
    let bytes = picture(250, 1);
    let link = publish(&stage.site.catalog, &bytes, ".png").await;
    let subject = stage.subject(&link).await;
    policy(&pool, false, nsfw::Mode::Reject).await;
    let public = stage.replica.public;

    let sent = bytes.clone();
    let uploading = tokio::spawn(async move { upload(public, &sent).await });
    fake.shown().await;
    stage.acted(&stage.moderator, &allow(&[&subject])).await;
    fake.go.send(()).unwrap();
    uploading.await.unwrap();
    assert_eq!(upload(public, &bytes).await, 200);
    assert!(blocks(&pool, &bytes).await.is_empty());
}

/// A preview of `allow` refuses what the apply would: an nsfw block beside a purge's ban.
#[sqlx::test]
async fn allow_of_purged_content_is_refused_at_the_preview(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let fake = Fake::new();
    policy(&pool, false, nsfw::Mode::Detect).await;
    let bytes = picture(250, 0);
    let link = publish(&stage.site.catalog, &bytes, ".png").await;
    let subject = stage.subject(&link).await;
    policy(&pool, false, nsfw::Mode::Reject).await;
    run(fake.job(&stage.site), JobKind::Nsfw).await;
    let purge = json!({ "type": "purge", "subjects": [subject] });
    stage.acted(&stage.admin, &purge).await;
    assert_eq!(blocks(&pool, &bytes).await, ["ban", "nsfw"]);

    // As a restore would answer each of them.
    let pending = (409, "purge pending".to_owned());
    assert_eq!(
        stage.refused(&stage.moderator, &allow(&[&subject])).await.0,
        403
    );
    assert_eq!(
        stage.refused(&stage.admin, &allow(&[&subject])).await,
        pending
    );
    assert!(row(&pool, "media_scores", &bytes, "allowed_at IS NULL").await);

    // Once the purge is over, lifting a block of purged content is for admins.
    sql(
        &pool,
        "UPDATE fhost.purges SET completed_at = clock_timestamp()",
    )
    .await;
    sql(&pool, "UPDATE fhost.payloads SET purge_pending = false").await;
    assert_eq!(
        stage.refused(&stage.moderator, &allow(&[&subject])).await.0,
        403
    );
    stage.acted(&stage.admin, &allow(&[&subject])).await;
    assert_eq!(blocks(&pool, &bytes).await, ["ban"]);
}

#[sqlx::test]
async fn a_reused_copy_that_was_never_scored_is_next(pool: PgPool) {
    let site = Site::new(&pool).await;
    site.catalog.ensure_storage_marker().await.unwrap();
    let bytes = picture(10, 0);
    publish(&site.catalog, &bytes, ".png").await;
    publish(&site.catalog, b"text", ".txt").await;
    publish(&site.catalog, &bytes, ".png").await;
    assert!(!truth(&pool, "EXISTS (SELECT 1 FROM fhost.media_scores)").await);

    policy(&pool, false, nsfw::Mode::Detect).await;
    publish(&site.catalog, &bytes, ".png").await;
    publish(&site.catalog, b"text", ".txt").await;
    assert!(row(&pool, "media_scores", &bytes, DUE_NOW).await);
    assert!(truth(&pool, "count(*) = 1 FROM fhost.media_scores").await);
    // A row that is there stays as it is.
    sql(
        &pool,
        "UPDATE fhost.media_scores SET next_at = clock_timestamp() + interval '1 day'",
    )
    .await;
    publish(&site.catalog, &bytes, ".png").await;
    assert!(row(&pool, "media_scores", &bytes, "next_at > clock_timestamp()").await);
}

/// No statement of a restore meets the 0019 trigger today; a stand-in raises its code.
#[sqlx::test]
async fn a_restore_the_score_rule_refuses_says_so(pool: PgPool) {
    let stage = stage(&pool, &[]).await;
    let link = publish(&stage.site.catalog, b"text", ".txt").await;
    let subject = stage.subject(&link).await;
    stage.acted(&stage.moderator, &quarantine(&subject)).await;
    let block = restriction(&pool, b"text", "quarantine").await;
    sql(
        &pool,
        "CREATE FUNCTION public.refuse() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused' USING ERRCODE = 'ZS002'; END $$",
    )
    .await;
    sql(
        &pool,
        "CREATE TRIGGER refuse BEFORE UPDATE ON fhost.restrictions
             FOR EACH ROW EXECUTE FUNCTION public.refuse()",
    )
    .await;
    let (status, body) = stage.act(&stage.moderator, &restore(&block)).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(
        body["error"], "content has not passed NSFW scoring; allow it first",
        "{body}"
    );
}

/// A daemon that answers every file with the verdict set last.
struct Daemon {
    _dir: TempDir,
    socket: PathBuf,
    verdict: Arc<Mutex<&'static [u8]>>,
    files: Arc<AtomicUsize>,
}

const OK: &[u8] = b"stream: OK\0";
const EICAR: &[u8] = b"stream: Eicar-Signature FOUND\0";

impl Daemon {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let verdict = Arc::new(Mutex::new(OK));
        let files = Arc::new(AtomicUsize::new(0));
        let (answer, count) = (verdict.clone(), files.clone());
        tokio::spawn(async move {
            loop {
                let stream = listener.accept().await.unwrap().0;
                tokio::spawn(converse(stream, answer.clone(), count.clone()));
            }
        });
        Self {
            _dir: dir,
            socket,
            verdict,
            files,
        }
    }

    fn answers(&self, verdict: &'static [u8]) {
        *self.verdict.lock().unwrap() = verdict;
    }

    fn files(&self) -> usize {
        self.files.load(Ordering::SeqCst)
    }
}

async fn converse(
    mut stream: UnixStream,
    verdict: Arc<Mutex<&'static [u8]>>,
    files: Arc<AtomicUsize>,
) {
    let mut command = Vec::new();
    while command.last() != Some(&0) {
        let Ok(byte) = stream.read_u8().await else {
            return;
        };
        command.push(byte);
    }
    if command == b"zVERSION\0" {
        let signed = sqlx::types::chrono::Utc::now().format("%a %b %e %H:%M:%S %Y");
        let reply = format!("ClamAV 1.5.5/28218/{signed}\0");
        let _ = stream.write_all(reply.as_bytes()).await;
        return;
    }
    loop {
        let Ok(length) = stream.read_u32().await else {
            return;
        };
        if length == 0 {
            break;
        }
        let mut chunk = vec![0; length as usize];
        if stream.read_exact(&mut chunk).await.is_err() {
            return;
        }
    }
    files.fetch_add(1, Ordering::SeqCst);
    let reply = *verdict.lock().unwrap();
    let _ = stream.write_all(reply).await;
}

/// An upload through the public port; its status.
async fn upload(addr: SocketAddr, bytes: &[u8]) -> u16 {
    let mut body =
        b"--edge\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n"
            .to_vec();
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
    let text = String::from_utf8_lossy(&response);
    text.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[sqlx::test]
async fn recheck_lets_the_next_upload_be_scanned_afresh(pool: PgPool) {
    let daemon = Daemon::new();
    let socket = daemon.socket.to_str().unwrap().to_owned();
    policy(&pool, true, nsfw::Mode::Off).await;
    let stage = stage(&pool, &[("SCAN_CLAMD_SOCKET", &socket)]).await;
    let bytes: &[u8] = b"bytes a daemon changes its mind about";
    let public = stage.replica.public;
    // Clean, published; then a new policy has it scanned again, and it is detected.
    assert_eq!(upload(public, bytes).await, 200);
    let subject: String = sqlx::query_scalar("SELECT subject_id::text FROM fhost.payloads")
        .fetch_one(&pool)
        .await
        .unwrap();
    policies::apply(&pool, true, 8, None).await.unwrap();
    daemon.answers(EICAR);
    assert_eq!(upload(public, bytes).await, 451);
    assert_eq!(blocks(&pool, bytes).await, ["malware"]);
    assert_eq!(daemon.files(), 2);
    assert!(
        row(
            &pool,
            "scans",
            bytes,
            "clean_at IS NOT NULL AND infected_at IS NOT NULL"
        )
        .await
    );

    let stored = "a copy is still stored; restore it instead";
    assert_eq!(
        stage.refused(&stage.admin, &recheck(&subject)).await,
        (409, stored.to_owned())
    );
    assert_eq!(stage.list("recheck=true").await, (vec![], None));
    // The hold ends and `reclaim` deletes the bytes.
    sql(&pool, "UPDATE fhost.generations SET hold_until = NULL").await;
    run(Fake::new().job(&stage.site), JobKind::Reclaim).await;
    assert!(truth(&pool, "bool_and(state = 'absent') FROM fhost.generations").await);
    assert_eq!(
        stage.list("recheck=true").await,
        (vec![subject.clone()], None)
    );

    // Admins only, and only with a scanner to judge the next upload.
    assert_eq!(
        stage.refused(&stage.moderator, &recheck(&subject)).await.0,
        403
    );
    policies::apply(&pool, false, 8, None).await.unwrap();
    assert_eq!(
        stage.refused(&stage.admin, &recheck(&subject)).await,
        (409, "no scanner is configured".to_owned())
    );
    policies::apply(&pool, true, 8, None).await.unwrap();

    // Any other block on the content refuses it.
    stage.acted(&stage.admin, &quarantine(&subject)).await;
    assert_eq!(
        stage.refused(&stage.admin, &recheck(&subject)).await,
        (409, "another block is on this content".to_owned())
    );
    assert_eq!(stage.list("recheck=true").await, (vec![], None));
    let block = restriction(&pool, bytes, "quarantine").await;
    stage.acted(&stage.admin, &restore(&block)).await;

    // An upload of the same bytes while the operator reads the preview is refused and
    // leaves nothing; one that is still staged at the apply refuses it.
    let impact = previewed(stage.addr(), &stage.admin, &recheck(&subject)).await;
    assert_eq!(impact["future_uploads"], "scanned_again");
    assert_eq!(upload(public, bytes).await, 451);
    assert_eq!(daemon.files(), 2);
    let staged = stage
        .site
        .catalog
        .stage(
            stream::iter([Ok(Bytes::from_static(
                b"bytes a daemon changes its mind about",
            ))])
            .boxed(),
        )
        .await
        .unwrap();
    let (status, body) = apply(
        stage.addr(),
        &stage.admin,
        &recheck(&subject),
        "abuse",
        &impact,
        false,
    )
    .await;
    let pending = "a copy is being uploaded or removed; try again";
    assert_eq!((status, &body["error"]), (409, &json!(pending)), "{body}");
    drop(staged);
    sql(
        &pool,
        "UPDATE fhost.generations SET state = 'absent' WHERE state <> 'absent'",
    )
    .await;
    assert_eq!(blocks(&pool, bytes).await, ["malware"]);
    assert_eq!(audited(&pool, "malware_recheck").await, 0);

    let impact = previewed(stage.addr(), &stage.admin, &recheck(&subject)).await;
    let (status, body) = apply(
        stage.addr(),
        &stage.moderator,
        &recheck(&subject),
        "abuse",
        &impact,
        false,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(blocks(&pool, bytes).await, ["malware"]);
    assert_eq!(audited(&pool, "malware_recheck").await, 0);

    let (status, body) = stage.act(&stage.admin, &recheck(&subject)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["digest_blocked"], false);
    assert!(blocks(&pool, bytes).await.is_empty());
    assert_eq!(audited(&pool, "malware_recheck").await, 1);
    assert!(!truth(&pool, "EXISTS (SELECT 1 FROM fhost.scans)").await);
    assert_eq!(stage.list("recheck=true").await, (vec![], None));
    assert_eq!(
        stage.refused(&stage.admin, &recheck(&subject)).await,
        (409, "content is not blocked as malware".to_owned())
    );
    // The old link is there again, with nothing to serve until the bytes are back.
    let link: String = sqlx::query_scalar("SELECT id || extension FROM fhost.links")
        .fetch_one(&pool)
        .await
        .unwrap();
    let path = format!("/{link}");
    assert_eq!(raw(public, "GET", &path, &[], "").await.0, 404);

    // Scanned again, and blocked again if still detected.
    assert_eq!(upload(public, bytes).await, 451);
    assert_eq!(daemon.files(), 3);
    assert_eq!(blocks(&pool, bytes).await, ["malware"]);

    // A false positive: after the next recheck it is scanned, passes and is published.
    sql(
        &pool,
        "UPDATE fhost.generations SET hold_until = NULL, state = 'absent'",
    )
    .await;
    stage.acted(&stage.admin, &recheck(&subject)).await;
    daemon.answers(OK);
    assert_eq!(upload(public, bytes).await, 200);
    assert_eq!(daemon.files(), 4);
}
