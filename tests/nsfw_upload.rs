//! Uploads under `reject`, over HTTP, against a fake scorer that reads the colour of harmless
//! pictures: red is the score, green 1 makes it hang up, blue 1 makes it wait to be let go.

mod support;

use std::{
    io::Cursor,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use image::{ImageFormat, Rgb, RgbImage};
use sqlx::PgPool;
use support::{
    replica::{ORIGIN, Replica, Site},
    session, wait_for_blocker,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener},
    task::JoinHandle,
    time::{sleep, timeout},
};
use zero_host::{
    catalog::{Limits, nsfw, scan},
    media::Sampling,
    nsfw::scorer::serve,
};

const SLOW: Duration = Duration::from_secs(60);

struct Fake {
    dir: TempDir,
    socket: PathBuf,
    /// The red of every frame, in the order it came.
    seen: Arc<Mutex<Vec<u8>>>,
    go: mpsc::Sender<()>,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("scorer.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (go, gate) = mpsc::channel::<()>();
        let log = seen.clone();
        let infer = move |rgb: &[u8]| {
            log.lock().unwrap().push(rgb[0]);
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

    /// Nobody can reach it from now on.
    fn down(&self) {
        std::fs::remove_file(&self.socket).unwrap();
    }
}

struct Host {
    _site: Site,
    fake: Fake,
    server: Replica,
}

/// A server with the fake scorer and, so that videos cannot be decoded, no frame sidecar.
async fn host(pool: &PgPool) -> Host {
    host_with(pool, &[]).await
}

async fn host_with(pool: &PgPool, extra: &[(&str, &str)]) -> Host {
    let site = Site::new(pool).await;
    let fake = Fake::new();
    let frames = fake.dir.path().join("no-frames.sock");
    let server = site
        .replica_with(
            &site.dir.path().join("scratch"),
            ORIGIN,
            &[
                &[
                    ("SCAN_NSFW_SCORER_SOCKET", fake.socket.to_str().unwrap()),
                    ("SCAN_NSFW_FRAMES_SOCKET", frames.to_str().unwrap()),
                    ("ACCESS_UPLOADS_PER_CLIENT", "16"),
                    ("ACCESS_COSTLY_JOBS_PER_CLIENT", "8"),
                ],
                extra,
            ]
            .concat(),
        )
        .await;
    Host {
        _site: site,
        fake,
        server,
    }
}

/// A picture of one colour.
fn picture(red: u8, green: u8, blue: u8) -> Vec<u8> {
    let mut png = Cursor::new(Vec::new());
    RgbImage::from_pixel(8, 8, Rgb([red, green, blue]))
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    png.into_inner()
}

/// Enough of an MP4 to be taken for one.
fn video() -> Vec<u8> {
    [b"\0\0\0\x18ftypisom\0\0\x02\0isomiso2".as_slice(), &[1; 16]].concat()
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

async fn policy(pool: &PgPool, mode: nsfw::Mode) {
    scan::apply(pool, false, 7, Some(&rule(mode, 0.8)))
        .await
        .unwrap();
}

async fn reject(pool: &PgPool) {
    policy(pool, nsfw::Mode::Reject).await;
}

/// Sends a whole upload and leaves the answer unread.
async fn send(addr: SocketAddr, name: &str, bytes: &[u8]) -> TcpStream {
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
    stream
}

async fn answer(mut stream: TcpStream) -> (u16, String) {
    let mut response = Vec::new();
    timeout(SLOW, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    (
        text.split_whitespace().nth(1).unwrap().parse().unwrap(),
        text,
    )
}

async fn upload(host: &Host, name: &str, bytes: &[u8]) -> (u16, String) {
    answer(send(host.server.public, name, bytes).await).await
}

/// An upload that runs on its own.
fn uploading(host: &Host, name: &'static str, bytes: Vec<u8>) -> JoinHandle<(u16, String)> {
    let addr = host.server.public;
    tokio::spawn(async move { answer(send(addr, name, &bytes).await).await })
}

async fn status(host: &Host, name: &str, bytes: &[u8], expected: u16) {
    let (status, response) = upload(host, name, bytes).await;
    assert_eq!(status, expected, "{name}: {response}");
    // Refused for now, saying when to come back.
    assert_eq!(
        retry_after(&response),
        (status == 503).then_some(30),
        "{response}"
    );
}

fn retry_after(response: &str) -> Option<u64> {
    let (_, rest) = response.split_once("retry-after: ")?;
    rest.split_once('\r')?.0.parse().ok()
}

/// Refused while a recorded failure waits out its back-off of `seconds`.
async fn backing_off(host: &Host, name: &str, bytes: &[u8], seconds: u64) {
    let (status, response) = upload(host, name, bytes).await;
    let wait = retry_after(&response).unwrap_or(0);
    assert_eq!(status, 503, "{name}: {response}");
    assert!((seconds - 30..=seconds).contains(&wait), "{response}");
}

async fn finished(running: JoinHandle<(u16, String)>, expected: u16) {
    let (status, response) = timeout(SLOW, running).await.unwrap().unwrap();
    assert_eq!(status, expected, "{response}");
}

async fn sql(pool: &PgPool, statement: &str) {
    sqlx::query(statement).execute(pool).await.unwrap();
}

async fn count(pool: &PgPool, rows: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM fhost.{rows}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn until(pool: &PgPool, rows: &str, expected: i64) {
    timeout(SLOW, async {
        while count(pool, rows).await != expected {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never {expected}: {rows}"));
}

async fn shown(fake: &Fake, frames: usize) {
    timeout(SLOW, async {
        while fake.seen().len() < frames {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the scorer was not shown enough");
}

/// Staged copies that are still stored and have no link.
const UNPUBLISHED: &str = "generations WHERE state NOT IN ('present', 'absent')";
const STORED: &str = "generations WHERE state <> 'absent'";
const STAGED: &str = "generations WHERE state = 'verified'";
const RESTRICTIONS: &str = "restrictions";

#[sqlx::test]
async fn identical_uploads_share_one_inference_after_the_first_leaves(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    let bytes = picture(0, 0, 1);

    let first = send(host.server.public, "a.png", &bytes).await;
    shown(&host.fake, 1).await;
    let others = [
        uploading(&host, "a.png", bytes.clone()),
        uploading(&host, "a.png", bytes.clone()),
    ];
    until(&pool, STAGED, 3).await;
    // Other files do not wait for the scorer.
    status(&host, "notes.txt", b"notes", 200).await;
    assert_eq!(count(&pool, "links").await, 1);
    drop(first);
    host.fake.go.send(()).unwrap();
    for upload in others {
        finished(upload, 200).await;
    }
    assert_eq!(host.fake.seen(), [0]);
    assert_eq!(count(&pool, "links").await, 2);
}

#[sqlx::test]
async fn over_the_threshold_leaves_a_score_and_nothing_else(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    let bytes = picture(255, 0, 1);

    // The client goes away: the server still drops the bytes it will not publish.
    let first = send(host.server.public, "a.png", &bytes).await;
    shown(&host.fake, 1).await;
    drop(first);
    host.fake.go.send(()).unwrap();
    until(&pool, "media_scores WHERE score = 1", 1).await;
    until(&pool, STORED, 0).await;
    // The same bytes may be stored from before: the job is called to block them.
    until(&pool, "jobs WHERE kind = 'nsfw'", 1).await;

    status(&host, "a.png", &bytes, 451).await;
    assert_eq!(count(&pool, STORED).await, 0);
    assert_eq!(host.fake.seen(), [255]);
    assert_eq!(count(&pool, "links").await, 0);
    assert_eq!(count(&pool, RESTRICTIONS).await, 0);
}

#[sqlx::test]
async fn a_published_picture_is_not_handed_out_again_over_the_threshold(pool: PgPool) {
    let host = host(&pool).await;
    policy(&pool, nsfw::Mode::Detect).await;
    let bytes = picture(255, 0, 0);
    status(&host, "a.png", &bytes, 200).await;
    reject(&pool).await;
    status(&host, "a.png", &bytes, 451).await;
    assert_eq!(count(&pool, UNPUBLISHED).await, 0);
    assert_eq!(count(&pool, STORED).await, 1);
    // The stored link goes down with the score, not at the job's next run.
    assert_eq!(count(&pool, "restrictions WHERE kind = 'nsfw'").await, 1);
}

#[sqlx::test]
async fn a_link_handed_out_unchanged_is_judged_too(pool: PgPool) {
    let host = host(&pool).await;
    policy(&pool, nsfw::Mode::Detect).await;
    let bytes = picture(255, 0, 0);
    status(&host, "a.png", &bytes, 200).await;
    // So far off that the next upload changes no row, and no trigger speaks up.
    sql(
        &pool,
        "UPDATE fhost.links SET expires_at = now() + interval '50 years'",
    )
    .await;
    finished(flipped(&host, &pool, bytes, 0.8, 5).await, 451).await;
    assert_eq!(count(&pool, UNPUBLISHED).await, 0);
}

/// Changes the policy while an upload waits to commit its link.
async fn flipped(
    host: &Host,
    pool: &PgPool,
    bytes: Vec<u8>,
    threshold: f32,
    seconds: i32,
) -> JoinHandle<(u16, String)> {
    let mut holder = session(pool).await;
    // What `policy apply` holds: `SCAN_POLICY_LOCK`, exclusively.
    sqlx::raw_sql("BEGIN; SELECT pg_advisory_xact_lock(7418293105912350)")
        .execute(&mut holder)
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut holder)
        .await
        .unwrap();
    let running = uploading(host, "a.png", bytes);
    wait_for_blocker(pool, pid).await;
    sqlx::query(
        "INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames, max_bytes)
         VALUES ('reject', $1, $2, 120, 4000)",
    )
    .bind(threshold)
    .bind(seconds)
    .execute(&mut holder)
    .await
    .unwrap();
    sqlx::raw_sql("COMMIT").execute(&mut holder).await.unwrap();
    running
}

#[sqlx::test]
async fn reject_that_arrives_before_the_commit_holds_the_upload(pool: PgPool) {
    let host = host(&pool).await;
    policy(&pool, nsfw::Mode::Detect).await;
    finished(flipped(&host, &pool, picture(255, 0, 0), 0.8, 5).await, 451).await;
    assert_eq!(count(&pool, "links").await, 0);
    assert_eq!(count(&pool, STORED).await, 0);

    policy(&pool, nsfw::Mode::Detect).await;
    finished(flipped(&host, &pool, picture(0, 0, 0), 0.8, 5).await, 200).await;
    assert_eq!(host.fake.seen(), [255, 0]);
}

#[sqlx::test]
async fn a_threshold_that_drops_before_the_commit_holds_the_upload(pool: PgPool) {
    let host = host(&pool).await;
    // Scored beforehand, so that the upload waits at its commit and not to record a score.
    scan::apply(&pool, false, 7, Some(&rule(nsfw::Mode::Reject, 0.5)))
        .await
        .unwrap();
    let bytes = picture(153, 0, 0);
    status(&host, "a.png", &bytes, 451).await;
    reject(&pool).await;
    finished(flipped(&host, &pool, bytes, 0.5, 5).await, 451).await;
    assert_eq!(host.fake.seen(), [153]);
    assert_eq!(count(&pool, "links").await, 0);
    assert_eq!(count(&pool, STORED).await, 0);
    assert_eq!(count(&pool, RESTRICTIONS).await, 0);
}

#[sqlx::test]
async fn a_sampling_change_before_the_commit_scores_again(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    let bytes = picture(0, 0, 0);
    status(&host, "a.png", &bytes, 200).await;
    finished(flipped(&host, &pool, bytes, 0.8, 6).await, 200).await;
    assert_eq!(host.fake.seen(), [0, 0]);
    assert_eq!(
        count(&pool, "media_scores WHERE frame_seconds = 6").await,
        1
    );
}

#[sqlx::test]
async fn a_score_by_another_model_is_taken_again(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    let bytes = picture(0, 0, 0);
    status(&host, "a.png", &bytes, 200).await;
    sql(
        &pool,
        "UPDATE fhost.media_scores SET model = repeat('2', 64)",
    )
    .await;
    status(&host, "a.png", &bytes, 200).await;
    assert_eq!(host.fake.seen(), [0, 0]);
}

/// Changes the policy while an upload's score is being taken.
async fn changed_while_scoring(pool: PgPool, red: u8, rule: nsfw::Policy) {
    let host = host(&pool).await;
    reject(&pool).await;
    let running = uploading(&host, "a.png", picture(red, 0, 1));
    shown(&host.fake, 1).await;
    scan::apply(&pool, false, 7, Some(&rule)).await.unwrap();
    host.fake.go.send(()).unwrap();
    finished(running, 200).await;
    assert_eq!(count(&pool, "links").await, 1);
    assert_eq!(count(&pool, RESTRICTIONS).await, 0);
    assert_eq!(host.fake.seen(), [red]);
}

#[sqlx::test]
async fn reject_that_ends_while_the_file_is_scored_lets_it_pass(pool: PgPool) {
    changed_while_scoring(pool, 255, rule(nsfw::Mode::Detect, 0.8)).await;
}

#[sqlx::test]
async fn a_threshold_raised_while_the_file_is_scored_lets_it_pass(pool: PgPool) {
    changed_while_scoring(pool, 230, rule(nsfw::Mode::Reject, 0.95)).await;
}

#[sqlx::test]
async fn reject_that_ends_between_the_refusal_and_the_check_is_no_503(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    // The database refuses once, after waiting to be let go.
    sql(&pool, "CREATE SEQUENCE public.refusals").await;
    sql(
        &pool,
        "CREATE OR REPLACE FUNCTION fhost.require_score() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN
             IF nextval('public.refusals') = 1 THEN
                 PERFORM pg_advisory_xact_lock(42);
                 RAISE EXCEPTION 'no' USING ERRCODE = 'ZS002';
             END IF;
             RETURN NEW;
         END $$",
    )
    .await;
    let mut holder = session(&pool).await;
    sqlx::raw_sql("SELECT pg_advisory_lock(42)")
        .execute(&mut holder)
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut holder)
        .await
        .unwrap();
    let running = uploading(&host, "a.png", picture(0, 0, 0));
    wait_for_blocker(&pool, pid).await;
    // By hand: `policy apply` would wait for the publishing transaction.
    sql(
        &pool,
        "INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames, max_bytes)
         VALUES ('detect', 0.8, 5, 120, 4000)",
    )
    .await;
    sqlx::raw_sql("SELECT pg_advisory_unlock(42)")
        .execute(&mut holder)
        .await
        .unwrap();
    finished(running, 200).await;
}

#[sqlx::test]
async fn a_database_refusal_ends_in_503(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    // As if the trigger never agreed with the server.
    sql(
        &pool,
        "CREATE OR REPLACE FUNCTION fhost.require_score() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'no' USING ERRCODE = 'ZS002'; END $$",
    )
    .await;
    status(&host, "a.png", &picture(0, 0, 0), 503).await;
    assert_eq!(count(&pool, "links").await, 0);
}

#[sqlx::test]
async fn allowed_content_publishes_whatever_the_score(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    let bytes = picture(255, 0, 0);
    status(&host, "a.png", &bytes, 451).await;
    sql(&pool, "UPDATE fhost.media_scores SET allowed_at = now()").await;
    host.fake.down();
    status(&host, "a.png", &bytes, 200).await;
    assert_eq!(host.fake.seen(), [255]);
    // Never without the malware checks.
    scan::apply(&pool, true, 7, None).await.unwrap();
    status(&host, "b.png", &bytes, 503).await;
}

#[sqlx::test]
async fn media_is_media_under_any_name(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;
    status(&host, "a.txt", &picture(255, 0, 0), 451).await;
    status(&host, "b.txt", &picture(0, 0, 0), 200).await;
    assert_eq!(host.fake.seen(), [255, 0]);
    // What cannot be checked is published as such.
    status(&host, "c.jpg", b"only text", 200).await;
    status(&host, "d.mkv", b"only text too", 200).await;
    assert_eq!(
        count(&pool, "media_scores WHERE failure = 'unsupported'").await,
        2
    );
    assert_eq!(count(&pool, "links").await, 3);
    host.fake.down();
    status(&host, "e.txt", b"plain text", 200).await;
}

#[sqlx::test]
async fn detect_and_off_publish_with_everything_down(pool: PgPool) {
    let host = host(&pool).await;
    host.fake.down();
    for mode in [nsfw::Mode::Detect, nsfw::Mode::Off] {
        policy(&pool, mode).await;
        status(&host, "a.png", &picture(255, 0, 0), 200).await;
        status(&host, "b.mp4", &video(), 200).await;
        status(&host, "c.jpg", b"only text", 200).await;
    }
    assert_eq!(count(&pool, "media_scores").await, 0);
}

#[sqlx::test]
async fn what_needs_no_waiting_is_answered_when_the_scan_used_up_the_wait(pool: PgPool) {
    let (_root, catalog) = support::catalog(&pool, Limits::default());
    for (mode, bytes, extension) in [
        (nsfw::Mode::Detect, picture(255, 0, 0), ".png"),
        (nsfw::Mode::Reject, b"plain text".to_vec(), ".txt"),
    ] {
        policy(&pool, mode).await;
        let input = stream::iter([Ok(Bytes::from(bytes))]).boxed();
        let staged = catalog.stage(input).await.unwrap();
        let gate = catalog.ensure_scored(&staged, extension, Duration::ZERO);
        assert_eq!(gate.await, Ok(()));
    }
}

#[sqlx::test]
async fn trouble_is_503_and_a_failure_waits(pool: PgPool) {
    let host = host(&pool).await;
    reject(&pool).await;

    // Larger than the policy takes: published unchecked.
    status(&host, "big.jpg", &[b'a'; 5000], 200).await;
    assert_eq!(
        count(&pool, "media_scores WHERE failure = 'limit'").await,
        1
    );
    // No frame sidecar: nobody's failure.
    status(&host, "a.mp4", &video(), 503).await;
    assert_eq!(
        count(&pool, "media_scores WHERE failure <> 'limit'").await,
        0
    );

    // The scorer hangs up: the file's failure, not tried again at once.
    let bytes = picture(0, 1, 0);
    backing_off(&host, "a.png", &bytes, 300).await;
    backing_off(&host, "a.png", &bytes, 300).await;
    assert_eq!(host.fake.seen(), [0]);
    sql(
        &pool,
        "UPDATE fhost.media_scores SET next_at = now() WHERE failure = 'scorer'",
    )
    .await;
    backing_off(&host, "a.png", &bytes, 600).await;
    assert_eq!(host.fake.seen(), [0, 0]);
    assert_eq!(count(&pool, "media_scores WHERE failures = 2").await, 1);

    // Unreadable: published unchecked, and again under the same policy.
    let broken = &picture(9, 0, 0)[..40];
    status(&host, "broken.png", broken, 200).await;
    status(&host, "again.png", broken, 200).await;
    assert_eq!(
        count(&pool, "media_scores WHERE failure = 'decoder'").await,
        1
    );
    // Not if an older model put it over the threshold.
    sql(
        &pool,
        "UPDATE fhost.media_scores SET model = repeat('b', 64), frame_seconds = 5,
             max_frames = 120, score = 1, frames = 1, flagged_ms = '{}', scored_at = now()
         WHERE failure = 'decoder'",
    )
    .await;
    status(&host, "older.png", broken, 451).await;

    // That the stored copy could not be read says nothing about the bytes just sent.
    sql(
        &pool,
        "UPDATE fhost.media_scores SET failure = 'storage', next_at = now() + interval '1 day'
         WHERE failure = 'scorer'",
    )
    .await;
    backing_off(&host, "a.png", &bytes, 1200).await;
    assert_eq!(host.fake.seen(), [0, 0, 0]);

    host.fake.down();
    status(&host, "new.png", &picture(2, 0, 0), 503).await;
    // Only the two that cannot be checked.
    assert_eq!(
        count(
            &pool,
            "payloads p WHERE EXISTS (SELECT FROM fhost.links l WHERE l.digest = p.digest)"
        )
        .await,
        2
    );
}

#[sqlx::test]
async fn only_so_many_uploads_are_scored_at_once(pool: PgPool) {
    scored_at_once(&pool, host(&pool).await, 4).await;
}

#[sqlx::test]
async fn how_many_are_scored_at_once_is_a_setting(pool: PgPool) {
    let host = host_with(&pool, &[("SCAN_NSFW_UPLOADS", "1")]).await;
    scored_at_once(&pool, host, 1).await;
}

async fn scored_at_once(pool: &PgPool, host: Host, limit: i64) {
    reject(pool).await;
    let uploads: Vec<_> = (0..5)
        .map(|red| uploading(&host, "a.png", picture(red, 0, 1)))
        .collect();
    until(pool, STAGED, 5).await;
    const LEASED: &str = "media_scores WHERE lease_until > clock_timestamp()";
    until(pool, LEASED, limit).await;
    sleep(Duration::from_secs(1)).await;
    assert_eq!(count(pool, LEASED).await, limit);
    status(&host, "notes.txt", b"notes", 200).await;
    for _ in &uploads {
        host.fake.go.send(()).unwrap();
    }
    for upload in uploads {
        finished(upload, 200).await;
    }
}
