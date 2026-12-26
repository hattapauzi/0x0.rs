//! The NSFW policy and the score of each picture or video, shared by every server through
//! PostgreSQL. The policy has a table of its own: changing it must not make malware
//! results due again.

use std::{panic::AssertUnwindSafe, sync::Arc, time::Duration};

use futures_util::{FutureExt, TryStreamExt};
use sha2::{Digest, Sha256};
use sqlx::{
    PgExecutor, PgPool, Postgres, Row, Transaction,
    postgres::PgRow,
    types::chrono::{DateTime, Utc},
};
use tokio::{
    io::AsyncReadExt,
    sync::OwnedSemaphorePermit,
    time::{Instant, sleep, timeout},
};
use uuid::Uuid;

use super::{
    ByteClass, Catalog, Error, FileFacts, Pace, Staged,
    inspect::{HEAD_LIMIT, classify_head},
    publish::lock_digest,
    scan::{self, FIRST_RETRY_SECONDS, POLL, RENEW, Rescan, hold, persist},
};
use crate::{
    jobs::{self, Failure, JobError, JobKind, Lease},
    media::{
        self, MediaError, POSTER_SOURCE_DEADLINE, Sampling, is_media_format_token,
        sandbox::SandboxConfig,
    },
    nsfw::{Frame, ScoreError, Scorer},
    staff::audit::{AuditAction, AuditReason},
    storage::{Scratch, Store},
};

/// What counts as media by a link's name: `fhost.media_extensions()` (migration 0019).
pub const MEDIA_EXTENSIONS: [&str; 35] = [
    ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".apng", ".gif", ".webp", ".avif", ".avifs", ".heic",
    ".heics", ".heif", ".heifs", ".jxl", ".jp2", ".bmp", ".ico", ".tif", ".tiff", ".mp4", ".m4v",
    ".webm", ".mkv", ".mov", ".qt", ".avi", ".wmv", ".flv", ".mpg", ".mpeg", ".ogv", ".3gp",
    ".3g2", ".m2ts",
];

/// `fhost.is_media`: by what inspection detected, or by the last suffix of the name.
pub fn is_media(class: &ByteClass, extension: &str) -> bool {
    matches!(class, ByteClass::Format(token) if is_media_format_token(token)
            || matches!(token.as_str(), "ftyp" | "ebml" | "bmp" | "ico" | "tiff" | "jxl"))
        || extension.rfind('.').is_some_and(|dot| {
            let suffix = extension[dot..].to_ascii_lowercase();
            MEDIA_EXTENSIONS.contains(&suffix.as_str())
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    /// Stored files are scored for staff; nothing is delayed or refused.
    Detect,
    /// Media is published only with a score at or below the threshold.
    Reject,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Detect => "detect",
            Self::Reject => "reject",
        }
    }
}

/// The newest row of `fhost.nsfw_policies`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Policy {
    /// Ignored by [`scan::apply`](super::scan::apply), which assigns the next one.
    pub revision: i32,
    pub mode: Mode,
    /// A score above this is flagged.
    pub threshold: f32,
    pub sampling: Sampling,
    /// Larger media is not scored.
    pub max_bytes: u64,
}

impl sqlx::FromRow<'_, PgRow> for Policy {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        let unsigned = |column| {
            u32::try_from(row.try_get::<i32, _>(column)?)
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))
        };
        Ok(Self {
            revision: row.try_get("revision")?,
            mode: match row.try_get::<&str, _>("mode")? {
                "off" => Mode::Off,
                "detect" => Mode::Detect,
                "reject" => Mode::Reject,
                _ => return Err(sqlx::Error::Decode("unknown NSFW mode".into())),
            },
            threshold: row.try_get("threshold")?,
            sampling: Sampling {
                seconds: unsigned("frame_seconds")?,
                max_frames: unsigned("max_frames")?,
            },
            max_bytes: u64::try_from(row.try_get::<i64, _>("max_bytes")?)
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
        })
    }
}

const COLUMNS: &str = "revision, mode, threshold, frame_seconds, max_frames, max_bytes";

pub(crate) async fn newest(executor: impl PgExecutor<'_>) -> Result<Option<Policy>, Error> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1"
    ))
    .fetch_optional(executor)
    .await?)
}

/// The newest revision, which stays the newest until `tx` ends.
pub(crate) async fn locked_revision(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<i32>, Error> {
    scan::lock_policy_tx(tx).await?;
    Ok(newest(&mut **tx).await?.map(|policy| policy.revision))
}

/// Whether the policy in force lets this content have a link under `extension`: the rule of
/// `fhost.require_score` (0019), which never sees a link that is handed out unchanged. The
/// caller holds the policy and the digest.
pub(super) async fn passes_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
    extension: &str,
) -> Result<bool, Error> {
    Ok(sqlx::query_scalar(
        "SELECT NOT EXISTS (
             SELECT 1 FROM (SELECT revision, mode, threshold, frame_seconds, max_frames
                            FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1) r
             WHERE r.mode = 'reject' AND fhost.is_media_content($1, $2) AND NOT EXISTS (
                 SELECT 1 FROM fhost.media_scores s
                 WHERE s.digest = $1 AND (s.allowed_at IS NOT NULL
                     OR (s.score <= r.threshold AND s.frame_seconds = r.frame_seconds
                         AND s.max_frames = r.max_frames)
                     OR (s.failure IN ('unsupported', 'limit', 'decoder')
                         AND s.failed_revision = r.revision
                         AND (s.score > r.threshold AND s.frame_seconds = r.frame_seconds
                             AND s.max_frames = r.max_frames) IS NOT TRUE))))",
    )
    .bind(digest.as_slice())
    .bind(extension)
    .fetch_one(&mut **tx)
    .await?)
}

/// While scoring is on, makes stored media due that has no score row, an empty one or a
/// score of another sampling: the walk of all files reaches an old one only late. The
/// caller holds the digest.
pub(super) async fn note_unscored_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO fhost.media_scores AS s (digest, next_at)
         SELECT $1, clock_timestamp() FROM fhost.payloads p
         JOIN fhost.generations g
             ON g.generation = p.generation AND g.digest = p.digest AND g.state = 'present'
         WHERE p.digest = $1
             AND (SELECT mode FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1) <> 'off'
             AND (fhost.is_media_content($1, NULL) OR EXISTS (
                 SELECT 1 FROM fhost.links WHERE digest = $1 AND state = 'active'
                     AND fhost.is_media(NULL, extension)))
         ON CONFLICT (digest) DO UPDATE SET next_at = excluded.next_at
         WHERE s.failure IS NULL AND s.next_at IS NULL AND s.allowed_at IS NULL
             AND (s.score IS NULL OR (s.frame_seconds, s.max_frames) <> (
                 SELECT frame_seconds, max_frames FROM fhost.nsfw_policies
                 ORDER BY revision DESC LIMIT 1))",
    )
    .bind(digest.as_slice())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Adds `rule` unless it is already in force; no policy at all means off. The caller
/// holds the policy lock exclusively.
pub(super) async fn apply_tx(
    tx: &mut Transaction<'_, Postgres>,
    rule: &Policy,
) -> Result<Option<Policy>, Error> {
    let unchanged = match newest(&mut **tx).await? {
        None => rule.mode == Mode::Off,
        Some(current) => {
            current
                == Policy {
                    revision: current.revision,
                    ..*rule
                }
        }
    };
    if unchanged {
        return Ok(None);
    }
    let policy = sqlx::query_as(&format!(
        "INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames, max_bytes)
         VALUES ($1, $2, $3, $4, $5) RETURNING {COLUMNS}"
    ))
    .bind(rule.mode.as_str())
    .bind(rule.threshold)
    .bind(rule.sampling.seconds as i32)
    .bind(rule.sampling.max_frames as i32)
    .bind(i64::try_from(rule.max_bytes).map_err(|_| Error::InvalidPolicy)?)
    .fetch_one(&mut **tx)
    .await?;
    Ok(Some(policy))
}

/// Makes every failed score due again, a refused upload's too; how many.
pub(super) async fn retry_tx(tx: &mut Transaction<'_, Postgres>) -> Result<u64, Error> {
    // Rows in digest order, as for scans.
    let failed: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT s.digest FROM fhost.media_scores s
         JOIN fhost.payloads p ON p.digest = s.digest
         WHERE NOT p.blocked AND NOT p.purge_pending AND s.failure IS NOT NULL
         ORDER BY s.digest FOR UPDATE OF s",
    )
    .fetch_all(&mut **tx)
    .await?;
    let due = sqlx::query(
        "UPDATE fhost.media_scores SET next_at = NULL, failed_revision = NULL
         WHERE digest = ANY($1) AND failure IS NOT NULL",
    )
    .bind(&failed)
    .execute(&mut **tx)
    .await?;
    Ok(due.rows_affected())
}

/// A score row that decides nothing any more: nothing of its digest is stored or on its way,
/// and 30 days have passed since it was scored, was due, or its bytes last came.
const FORGOTTEN: &str = "s.allowed_at IS NULL
    AND (s.lease_until > $1) IS NOT TRUE
    AND (s.scored_at > $1 - interval '30 days') IS NOT TRUE
    AND (s.next_at > $1 - interval '30 days') IS NOT TRUE
    AND NOT EXISTS (SELECT 1 FROM fhost.generations g WHERE g.digest = s.digest
        AND (g.state <> 'absent' OR g.lease_until > $1 - interval '30 days'))";

/// Deletes up to `limit` such rows, which refused uploads leave behind; how many.
pub(crate) async fn forget_scores_tx(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<u64, sqlx::Error> {
    // Digest and row, as `policy retry` locks rows alone; then judged again under both.
    let digests: Vec<Vec<u8>> = sqlx::query_scalar(&format!(
        "SELECT p.digest FROM fhost.media_scores s
         JOIN fhost.payloads p ON p.digest = s.digest
         WHERE {FORGOTTEN} LIMIT $2 FOR UPDATE OF p, s SKIP LOCKED"
    ))
    .bind(now)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await?;
    let deleted = sqlx::query(&format!(
        "DELETE FROM fhost.media_scores s WHERE s.digest = ANY($2) AND {FORGOTTEN}"
    ))
    .bind(now)
    .bind(digests)
    .execute(&mut **tx)
    .await?;
    Ok(deleted.rows_affected())
}

/// Every stored media file, linked or not, each counted once.
#[derive(Debug, Clone, Copy, PartialEq, sqlx::FromRow)]
pub struct Coverage {
    #[sqlx(flatten)]
    pub policy: Policy,
    /// At or below the threshold.
    pub scored: i64,
    pub flagged: i64,
    pub allowed: i64,
    /// Never scored, or only with another sampling.
    pub never_scored: i64,
    /// Unsupported or too large.
    pub not_checkable: i64,
    pub failing: i64,
    /// Of those, the ones that are the host's fault: the scorer or storage, not the file.
    pub failing_here: i64,
    pub blocked: i64,
    /// Some file has been waiting for a score for more than a day.
    pub late: bool,
}

/// One statement, so one snapshot and one reading of the clock. `None`: scoring is off.
/// Which model is current is not known here, so a score of any model counts.
pub async fn coverage(pool: &PgPool) -> Result<Option<Coverage>, Error> {
    coverage_on(pool).await
}

pub(crate) async fn coverage_on(executor: impl PgExecutor<'_>) -> Result<Option<Coverage>, Error> {
    Ok(sqlx::query_as(&format!(
        "WITH clock AS (SELECT clock_timestamp() AS at),
         policy AS (
             SELECT {COLUMNS},
                 -- Since when scoring has been required without a break.
                 (SELECT min(activated_at) FROM fhost.nsfw_policies
                  WHERE revision > coalesce(
                      (SELECT max(revision) FROM fhost.nsfw_policies WHERE mode = 'off'), 0))
                     AS required_since,
                 -- Since when the sampling has been this one.
                 (SELECT min(activated_at) FROM fhost.nsfw_policies
                  WHERE revision > coalesce(
                      (SELECT max(o.revision) FROM fhost.nsfw_policies o
                       WHERE (o.frame_seconds, o.max_frames)
                           <> (n.frame_seconds, n.max_frames)), 0)) AS sampled_since
             FROM (SELECT {COLUMNS} FROM fhost.nsfw_policies
                   ORDER BY revision DESC LIMIT 1) n
             WHERE mode <> 'off'),
         lifted AS (
             SELECT digest, max(lifted_at) AS at FROM fhost.restrictions
             WHERE scope = 'digest' AND lifted_at IS NOT NULL GROUP BY digest),
         named AS (
             SELECT DISTINCT digest FROM fhost.links
             WHERE state = 'active' AND fhost.is_media(NULL, extension)),
         files AS (
             SELECT s.failure, CASE
                     WHEN p.blocked THEN 'blocked'
                     WHEN s.allowed_at IS NOT NULL THEN 'allowed'
                     WHEN s.frame_seconds = policy.frame_seconds
                         AND s.max_frames = policy.max_frames
                     THEN CASE WHEN s.score > policy.threshold THEN 'flagged' ELSE 'scored' END
                     WHEN s.failure IN ('unsupported', 'limit') THEN 'not_checkable'
                     WHEN s.failure IS NOT NULL THEN 'failing'
                     ELSE 'never_scored'
                 END AS state,
                 -- `lease_until` of stored bytes is about when they arrived.
                 greatest(policy.required_since, lifted.at, g.lease_until,
                     CASE WHEN s.score IS NOT NULL THEN policy.sampled_since END) AS due
             FROM policy
             CROSS JOIN fhost.payloads p
             JOIN fhost.generations g
                 ON g.generation = p.generation AND g.digest = p.digest AND g.state = 'present'
             LEFT JOIN fhost.media_scores s ON s.digest = p.digest
             LEFT JOIN lifted ON lifted.digest = p.digest
             LEFT JOIN named ON named.digest = p.digest
             -- As `fhost.is_media_content`, probed per file: joined as a set it
             -- needs more shared memory than a container has by default.
             WHERE named.digest IS NOT NULL OR s.score IS NOT NULL OR EXISTS (
                 SELECT 1 FROM fhost.generations c
                 JOIN fhost.generation_facts f ON f.generation = c.generation
                 WHERE c.digest = p.digest AND fhost.is_media(f.byte_class, NULL))),
         counts AS (
             SELECT count(*) FILTER (WHERE state = 'scored') AS scored,
                 count(*) FILTER (WHERE state = 'flagged') AS flagged,
                 count(*) FILTER (WHERE state = 'allowed') AS allowed,
                 count(*) FILTER (WHERE state = 'never_scored') AS never_scored,
                 count(*) FILTER (WHERE state = 'not_checkable') AS not_checkable,
                 count(*) FILTER (WHERE state = 'failing') AS failing,
                 count(*) FILTER (WHERE state = 'failing' AND failure IN ('scorer', 'storage'))
                     AS failing_here,
                 count(*) FILTER (WHERE state = 'blocked') AS blocked,
                 coalesce(bool_or(state = 'never_scored' AND due <= at - interval '24 hours'),
                     false) AS late
             FROM files CROSS JOIN clock)
         SELECT {COLUMNS}, counts.* FROM policy CROSS JOIN counts"
    ))
    .fetch_optional(executor)
    .await?)
}

/// What the scorer made of one file.
struct Scored {
    /// The highest of the frames' scores.
    score: f32,
    frames: u32,
    flagged_ms: Vec<i64>,
}

/// Why a file has no score. A busy sidecar or a scorer that is down is nobody's failure
/// and is not recorded.
#[derive(Debug, Clone, Copy)]
enum ScoreFailure {
    Scorer,
    Decoder,
    Unsupported,
    Limit,
    Storage,
}

/// Queues the `nsfw` job while scoring is on; the hourly schedule covers for a failure.
pub(crate) async fn queue_if_on(pool: &PgPool) {
    if let Ok(Some(policy)) = newest(pool).await
        && policy.mode != Mode::Off
    {
        let _ = jobs::enqueue(pool, JobKind::Nsfw).await;
    }
}

impl Catalog {
    pub async fn nsfw_policy(&self) -> Result<Option<Policy>, Error> {
        newest(&self.pool).await
    }

    /// A lease on the score row, and the policy the result will belong to. `None` if
    /// there is nothing to do: scoring is off, the content is blocked or allowed, it has
    /// a score by `model` under this sampling, or somebody else holds the lease.
    async fn take_score_lease(
        &self,
        digest: [u8; 32],
        model: &str,
        lease: Duration,
    ) -> Result<Option<(Uuid, Policy)>, Error> {
        let mut tx = self.pool.begin().await?;
        lock_digest(&mut tx, digest).await?;
        let Some(policy) = newest(&mut *tx)
            .await?
            .filter(|policy| policy.mode != Mode::Off)
        else {
            return Ok(None);
        };
        sqlx::query("INSERT INTO fhost.media_scores (digest) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(digest.as_slice())
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT 1 FROM fhost.media_scores WHERE digest = $1 FOR UPDATE")
            .bind(digest.as_slice())
            .execute(&mut *tx)
            .await?;
        // Read after the locks, the clock included.
        let token = Uuid::new_v4();
        let taken = sqlx::query(
            "UPDATE fhost.media_scores s SET lease_token = $2,
                 lease_until = clock_timestamp() + make_interval(secs => $3)
             FROM fhost.payloads p
             WHERE s.digest = $1 AND p.digest = s.digest
                 AND NOT p.blocked AND NOT p.purge_pending AND s.allowed_at IS NULL
                 AND (s.lease_until <= clock_timestamp()) IS NOT FALSE
                 AND (s.model = $4 AND s.frame_seconds = $5 AND s.max_frames = $6) IS NOT TRUE",
        )
        .bind(digest.as_slice())
        .bind(token)
        .bind(lease.as_secs_f64())
        .bind(model)
        .bind(policy.sampling.seconds as i32)
        .bind(policy.sampling.max_frames as i32)
        .execute(&mut *tx)
        .await?;
        if taken.rows_affected() == 0 {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some((token, policy)))
    }
}

/// Stores the outcome under the lease [`Catalog::take_score_lease`] gave, with the policy
/// it came with, and ends the lease; `false` if the lease was no longer ours. Takes the
/// digest.
async fn record_score_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
    token: Uuid,
    policy: &Policy,
    model: &str,
    outcome: &Result<Scored, ScoreFailure>,
) -> Result<bool, Error> {
    lock_digest(tx, digest).await?;
    // The row too, as `policy retry` writes it under no digest lock: the clock is read
    // after every wait.
    sqlx::query("SELECT 1 FROM fhost.media_scores WHERE digest = $1 FOR UPDATE")
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await?;
    const OURS: &str = "WHERE digest = $1 AND lease_token = $2 AND lease_until > clock_timestamp()";
    let recorded = match outcome {
        Ok(scored) => {
            sqlx::query(&format!(
                "UPDATE fhost.media_scores SET lease_token = NULL, lease_until = NULL,
                     model = $3, frame_seconds = $4, max_frames = $5, score = $6, frames = $7,
                     flagged_ms = $8, scored_at = clock_timestamp(),
                     failure = NULL, failures = 0, next_at = NULL
                 {OURS}"
            ))
            .bind(digest.as_slice())
            .bind(token)
            .bind(model)
            .bind(policy.sampling.seconds as i32)
            .bind(policy.sampling.max_frames as i32)
            .bind(scored.score)
            .bind(scored.frames as i32)
            .bind(&scored.flagged_ms)
            .execute(&mut **tx)
            .await?
        }
        Err(failure) => {
            let failure = match failure {
                ScoreFailure::Scorer => "scorer",
                ScoreFailure::Decoder => "decoder",
                ScoreFailure::Unsupported => "unsupported",
                ScoreFailure::Limit => "limit",
                ScoreFailure::Storage => "storage",
            };
            // An earlier score stays: it may be usable again.
            sqlx::query(&format!(
                "UPDATE fhost.media_scores SET lease_token = NULL, lease_until = NULL,
                     failure = $3, failures = failures + 1, failed_revision = $4,
                     next_at = CASE WHEN $3 NOT IN ('unsupported', 'limit') THEN
                         clock_timestamp() + make_interval(
                             secs => least(86400, $5 * power(2, least(failures, 20)))) END
                 {OURS}"
            ))
            .bind(digest.as_slice())
            .bind(token)
            .bind(failure)
            .bind(policy.revision)
            .bind(FIRST_RETRY_SECONDS)
            .execute(&mut **tx)
            .await?
        }
    };
    Ok(recorded.rows_affected() == 1)
}

/// The least [`Catalog::ensure_scored`] gets.
const FIRST_LOOK: Duration = Duration::from_secs(5);

/// Why a staged upload may not be published under `reject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreGate {
    /// Over the threshold, or blocked for any reason.
    Refused,
    /// With the seconds a recorded failure still waits, if that is why.
    Unavailable(Option<u32>),
}

fn unavailable<E>(_: E) -> ScoreGate {
    ScoreGate::Unavailable(None)
}

/// What a waiting upload needs to know of its content.
#[derive(sqlx::FromRow)]
struct Gate {
    media: bool,
    blocked: bool,
    purging: bool,
    allowed: bool,
    /// Taken with the current sampling, by `model`.
    score: Option<f32>,
    model: Option<String>,
    /// Of the file itself, found under this policy, or of the host and still in its back-off.
    failure: Option<String>,
    /// Seconds until the recorded failure may be tried again.
    wait: Option<i32>,
    leased: bool,
}

const GATE: &str = "SELECT fhost.is_media_content(k.digest, $2) AS media,
        coalesce(p.blocked, false) AS blocked, coalesce(p.purge_pending, false) AS purging,
        s.allowed_at IS NOT NULL AS allowed,
        CASE WHEN s.frame_seconds = $3 AND s.max_frames = $4 THEN s.score END AS score, s.model,
        -- That a stored copy could not be read says nothing about the bytes just sent.
        CASE WHEN CASE WHEN s.failure IN ('unsupported', 'limit', 'decoder')
                           THEN s.failed_revision = $5
                       WHEN s.failure <> 'storage' THEN s.next_at > clock_timestamp() END
             THEN s.failure END AS failure,
        CASE WHEN s.next_at > clock_timestamp()
             THEN ceil(extract(epoch FROM s.next_at - clock_timestamp()))::integer END AS wait,
        coalesce(s.lease_until > clock_timestamp(), false) AS leased
    FROM (SELECT $1::bytea AS digest) k
    LEFT JOIN fhost.payloads p ON p.digest = k.digest
    LEFT JOIN fhost.media_scores s ON s.digest = k.digest";

/// Renewed while the work goes on, so that a crash holds the digest up only this long.
const SCORE_LEASE: Duration = Duration::from_secs(60);
/// Between tries while the frame sidecar is busy with another file.
const BUSY_PAUSE: Duration = Duration::from_secs(2);
/// How long a file waits after its frames could not be taken. Nothing is held against it,
/// but the newest file must not be the first of every run.
const DEFER: Duration = Duration::from_secs(5 * 60);
/// A run stops trying after this many files of one sort whose frames could not be taken.
const UNDECODED: u32 = 3;

impl ScorePhase {
    /// Whether a run whose pictures and videos could not be decoded this often should end
    /// its walk of this list.
    pub(crate) fn given_up(self, undecoded: [u32; 2]) -> bool {
        self != Self::Flagged && undecoded.iter().all(|count| *count >= UNDECODED)
    }
}

/// Whether to pass over a file that the page calls a video, before any work on it.
pub(crate) fn skips_video(video: bool, undecoded: [u32; 2]) -> bool {
    video && undecoded[1] >= UNDECODED
}

/// Whether some copy of `g`'s bytes was inspected and found to be a video that is scored.
const VIDEO: &str = "EXISTS (SELECT 1 FROM fhost.generations c
    JOIN fhost.generation_facts f ON f.generation = c.generation
    WHERE c.digest = g.digest AND f.byte_class IN ('mp4', 'webm'))";

/// Whether the job may score the stored file `p`, `g`, `m` now; `$1` to `$4` are the model,
/// the sampling and the policy revision. A file is media by the rule publishing uses, and
/// its malware state is the one publishing asks for. The lease is not looked at.
const DUE: &str = "p.generation = g.generation AND g.state = 'present'
    AND NOT p.blocked AND NOT p.purge_pending AND m.allowed_at IS NULL
    AND (m.model = $1 AND m.frame_seconds = $2 AND m.max_frames = $3) IS NOT TRUE
    AND (m.next_at IS NULL OR m.next_at <= statement_timestamp())
    AND (m.failure IN ('unsupported', 'limit') AND m.failed_revision = $4) IS NOT TRUE
    AND NOT EXISTS (
        SELECT 1 FROM (SELECT revision, virus, rescan_days FROM fhost.scan_policies
                       ORDER BY revision DESC LIMIT 1) r
        WHERE r.virus AND NOT EXISTS (
            SELECT 1 FROM fhost.scans c
            WHERE c.digest = p.digest AND c.failure IS NULL AND c.clean_revision = r.revision
                AND c.clean_at + make_interval(days => r.rescan_days) > statement_timestamp()
                AND (c.infected_at IS NULL OR c.infected_at <= c.clean_at)))
    AND (fhost.is_media_content(p.digest, NULL) OR EXISTS (
        SELECT 1 FROM fhost.links l WHERE l.digest = p.digest AND l.state = 'active'
            AND fhost.is_media(NULL, l.extension)))";

/// Whether `reject` blocks the content of the score `s` and has not yet: judged by the
/// newest policy and a score taken with its sampling. A block by staff is not this one.
const FLAGGED: &str = "EXISTS (
    SELECT 1 FROM (SELECT mode, threshold, frame_seconds, max_frames FROM fhost.nsfw_policies
                   ORDER BY revision DESC LIMIT 1) r
    JOIN fhost.payloads p ON p.digest = s.digest
    JOIN fhost.generations g
        ON g.generation = p.generation AND g.digest = p.digest AND g.state = 'present'
    WHERE r.mode = 'reject' AND s.score > r.threshold AND s.allowed_at IS NULL
        AND s.frame_seconds = r.frame_seconds AND s.max_frames = r.max_frames
        AND NOT p.purge_pending
        AND NOT EXISTS (SELECT 1 FROM fhost.restrictions x
            WHERE x.digest = s.digest AND x.scope = 'digest' AND x.kind = 'nsfw'
                AND x.lifted_at IS NULL))";

/// The lists of stored files the job goes through, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScorePhase {
    /// Stored scores over the threshold, under `reject`.
    Flagged,
    /// No score by this model and sampling, and never failed or put off; the newest first.
    New,
    /// Failed or put off, and the time to try again has come; the longest waiting first,
    /// so that files which never succeed take turns.
    Retry,
}

/// Where a list has been read up to: what it orders by, and the digest.
pub(crate) struct ScoreCursor {
    key: String,
    digest: Vec<u8>,
}

/// One page of a list: each due file and whether its facts say video, and where the next
/// page starts.
type Due = (Vec<([u8; 32], bool)>, Option<ScoreCursor>);

/// The page size is written into the text, as for scans.
fn page_query(phase: ScorePhase, limit: u32) -> String {
    match phase {
        ScorePhase::Flagged => format!(
            "SELECT s.digest, s.score::text, CASE WHEN {FLAGGED} THEN false END
             FROM (SELECT * FROM fhost.media_scores
                   WHERE score IS NOT NULL AND allowed_at IS NULL
                       AND (score, digest) > ($1::real, $2)
                   ORDER BY score, digest LIMIT {limit}) s
             ORDER BY s.score, s.digest"
        ),
        // Every stored file is read, as none needs a row: a page at a time, along its index.
        ScorePhase::New => format!(
            "SELECT g.digest, g.lease_until::text, CASE WHEN
                     m.failure IS NULL AND m.next_at IS NULL
                     AND (m.lease_until <= statement_timestamp()) IS NOT FALSE AND {DUE}
                     THEN {VIDEO} END
             FROM (SELECT digest, generation, state, lease_until FROM fhost.generations
                   WHERE state = 'present' AND (lease_until, digest) < ($5::timestamptz, $6)
                   ORDER BY lease_until DESC, digest DESC LIMIT {limit}) g
             LEFT JOIN fhost.payloads p ON p.digest = g.digest
             LEFT JOIN fhost.media_scores m ON m.digest = g.digest
             ORDER BY g.lease_until DESC, g.digest DESC"
        ),
        ScorePhase::Retry => format!(
            "SELECT m.digest, f.at::text, CASE WHEN
                     (m.lease_until <= statement_timestamp()) IS NOT FALSE AND {DUE}
                     THEN {VIDEO} END
             FROM (SELECT digest, coalesce(next_at, '-infinity'::timestamptz) AS at
                   FROM fhost.media_scores
                   WHERE (failure IS NOT NULL OR next_at IS NOT NULL)
                       AND (coalesce(next_at, '-infinity'::timestamptz), digest)
                           > ($5::timestamptz, $6)
                       AND coalesce(next_at, '-infinity'::timestamptz) <= statement_timestamp()
                   ORDER BY coalesce(next_at, '-infinity'::timestamptz), digest LIMIT {limit}) f
             JOIN fhost.media_scores m ON m.digest = f.digest
             LEFT JOIN fhost.payloads p ON p.digest = f.digest
             LEFT JOIN fhost.generations g ON g.generation = p.generation AND g.digest = p.digest
             ORDER BY f.at, f.digest"
        ),
    }
}

/// Why [`judge`] came back without a score.
enum Unjudged {
    /// The file's own failure, to be recorded.
    File(ScoreFailure),
    /// The frames could not be taken: nobody's failure.
    Undecoded { video: bool, down: bool },
    /// The scorer never saw the frames.
    Unreachable,
}

/// Scores the stored bytes of one generation under `policy`: no lock, no record. `skip` says
/// for pictures and for videos whether to take no frames of them.
async fn judge(
    store: &Store,
    (scorer, sandbox): &(Scorer, SandboxConfig),
    policy: &Policy,
    (generation, size, digest): (Uuid, u64, [u8; 32]),
    skip: [bool; 2],
) -> Result<Scored, Unjudged> {
    let storage = || Unjudged::File(ScoreFailure::Storage);
    if size > policy.max_bytes {
        return Err(Unjudged::File(ScoreFailure::Limit));
    }
    // What the bytes are, read from them: a copy may have no facts.
    let head = async {
        let stream = store.range(generation, 0..size.min(HEAD_LIMIT as u64));
        stream.await?.try_collect::<Vec<_>>().await
    };
    let head = match timeout(POSTER_SOURCE_DEADLINE, head).await {
        Ok(Ok(chunks)) => chunks.concat(),
        _ => return Err(storage()),
    };
    let (kind, class) = classify_head(&head, size, false);
    let video = match &class {
        ByteClass::Format(token) if is_media_format_token(token) => {
            matches!(token.as_str(), "mp4" | "webm")
        }
        _ => return Err(Unjudged::File(ScoreFailure::Unsupported)),
    };
    // shortcut: a file skipped here still costs a lease and a head read in every run. The page
    // query names videos by their facts, so only those without any still pay that.
    if skip[usize::from(video)] {
        return Err(Unjudged::Undecoded { video, down: false });
    }
    let copied = timeout(POSTER_SOURCE_DEADLINE, async {
        let stream = store.range(generation, 0..size).await?;
        Scratch::materialize(&sandbox.scratch_dir, stream, size).await
    });
    let Ok(Ok(mut scratch)) = copied.await else {
        return Err(storage());
    };
    if !holds(&mut scratch, size, digest).await {
        return Err(storage());
    }

    let facts = FileFacts {
        kind,
        class,
        revision: None,
        media: None,
    };
    let config = SandboxConfig {
        max_input_bytes: policy.max_bytes,
        ..sandbox.clone()
    };
    // The sidecar is busy with another file for at most this long.
    let give_up = Instant::now() + config.frames_timeout;
    let sampled = loop {
        match media::frames(&mut scratch, &facts, policy.sampling, &config).await {
            Err(MediaError::Busy) if Instant::now() < give_up => sleep(BUSY_PAUSE).await,
            done => break done,
        }
    };
    drop(scratch);
    let sampled = sampled.map_err(|error| match error {
        MediaError::Busy => Unjudged::Undecoded { video, down: false },
        MediaError::SandboxUnavailable => Unjudged::Undecoded { video, down: true },
        // `Unavailable` is the decoder giving up: storage is not to blame.
        MediaError::Invalid | MediaError::Timeout | MediaError::Unavailable => {
            Unjudged::File(ScoreFailure::Decoder)
        }
        MediaError::TooLarge => Unjudged::File(ScoreFailure::Limit),
        MediaError::Unsupported => Unjudged::File(ScoreFailure::Unsupported),
        _ => storage(),
    })?;
    let (times, frames): (Vec<u64>, Vec<Frame>) = sampled
        .into_iter()
        .map(|sampled| (sampled.at_ms, sampled.frame))
        .unzip();
    let scores = scorer.score(&frames).await.map_err(|error| match error {
        ScoreError::Unreachable => Unjudged::Unreachable,
        ScoreError::Unavailable => Unjudged::File(ScoreFailure::Scorer),
    })?;
    let mut flagged_ms: Vec<i64> = times
        .into_iter()
        .zip(&scores)
        .filter(|(_, score)| **score > policy.threshold)
        .map(|(at, _)| i64::try_from(at).unwrap_or(i64::MAX))
        .collect();
    // A picture with alpha is scored twice.
    flagged_ms.dedup();
    Ok(Scored {
        score: scores.iter().copied().fold(0.0, f32::max),
        frames: scores.len() as u32,
        flagged_ms,
    })
}

/// Whether the copy is what the catalog says it is.
async fn holds(scratch: &mut Scratch, size: u64, digest: [u8; 32]) -> bool {
    let file = scratch.file_mut();
    let mut hasher = Sha256::new();
    let mut chunk = vec![0; 64 * 1024];
    let mut length = 0;
    loop {
        match file.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&chunk[..read]);
                length += read as u64;
            }
            Err(_) => return false,
        }
    }
    length == size && <[u8; 32]>::from(hasher.finalize()) == digest
}

impl Catalog {
    /// Gives this catalog the NSFW scorer and how to take the frames it is shown.
    pub fn with_scorer(mut self, scorer: Scorer, frames: SandboxConfig) -> Self {
        self.scoring = Some(Arc::new((scorer, frames)));
        self
    }

    pub(crate) fn scoring(&self) -> Option<&(Scorer, SandboxConfig)> {
        self.scoring.as_deref()
    }

    /// Queues the `nsfw` job for a file that has just been published, without making the
    /// caller wait. The hourly schedule covers for one that could not be queued.
    pub fn queue_scoring(&self) {
        let pool = self.pool.clone();
        tokio::spawn(async move { queue_if_on(&pool).await });
    }

    /// Whether an `nsfw` job has still to read every page of the newest-first list: none
    /// queued in this clock hour (the schedule's) and since `revision` came in has
    /// succeeded.
    pub(crate) async fn whole_walk_due(&self, revision: i32) -> Result<bool, Error> {
        Ok(sqlx::query_scalar(
            "SELECT NOT EXISTS (
                 SELECT 1 FROM fhost.jobs j, fhost.nsfw_policies p
                 WHERE p.revision = $1 AND j.kind = 'nsfw' AND j.state = 'succeeded'
                     AND j.created_at > p.activated_at
                     AND j.created_at
                         >= to_timestamp(floor(extract(epoch FROM clock_timestamp()) / $2) * $2))",
        )
        .bind(revision)
        .bind(JobKind::Nsfw.cadence().as_secs() as i64)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Reads one page of `phase`.
    pub(crate) async fn due_scores(
        &self,
        policy: Policy,
        model: &str,
        phase: ScorePhase,
        after: Option<&ScoreCursor>,
        limit: u32,
    ) -> Result<Due, Error> {
        // Where the first page starts. No digest is above the highest one, so the flagged
        // list starts just above the threshold.
        let (key, digest) = match phase {
            ScorePhase::Flagged => (policy.threshold.to_string(), vec![0xff; 32]),
            ScorePhase::New => ("infinity".into(), vec![0xff; 32]),
            ScorePhase::Retry => ("-infinity".into(), Vec::new()),
        };
        let key = after.map_or(key, |after| after.key.clone());
        let digest = after.map_or(digest, |after| after.digest.clone());
        let sql = page_query(phase, limit);
        let mut query = sqlx::query_as(&sql);
        if phase != ScorePhase::Flagged {
            query = query
                .bind(model)
                .bind(policy.sampling.seconds as i32)
                .bind(policy.sampling.max_frames as i32)
                .bind(policy.revision);
        }
        // The last column is null for a file that is not due, else whether it is a video.
        let rows: Vec<(Vec<u8>, String, Option<bool>)> =
            query.bind(key).bind(digest).fetch_all(&self.pool).await?;
        let full = rows.len() == limit as usize;
        let mut due = Vec::new();
        let mut last = None;
        for (digest, key, video) in rows {
            if let Some(video) = video {
                due.push((
                    digest
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Unavailable)?,
                    video,
                ));
            }
            last = Some(ScoreCursor { key, digest });
        }
        Ok((due, last.filter(|_| full)))
    }

    /// Blocks one stored file for what its score shows, for the job.
    pub(crate) async fn block_flagged(
        &self,
        lease: &Lease,
        digest: [u8; 32],
    ) -> Result<(), JobError> {
        let unavailable = |_| JobError::Unavailable;
        let mut tx = lease.begin().await?;
        // Keeps the policy as it is until the block is in.
        scan::lock_policy_tx(&mut tx).await.map_err(unavailable)?;
        lock_digest(&mut tx, digest).await.map_err(unavailable)?;
        block_flagged_tx(&mut tx, digest)
            .await
            .map_err(unavailable)?;
        tx.commit().await?;
        Ok(())
    }

    /// The generation and size of a file that is still due.
    async fn due_file(
        &self,
        digest: [u8; 32],
        model: &str,
        policy: Policy,
    ) -> Result<Option<(Uuid, i64)>, Error> {
        Ok(sqlx::query_as(&format!(
            "SELECT g.generation, g.size FROM fhost.payloads p
             JOIN fhost.generations g ON g.generation = p.generation AND g.digest = p.digest
             LEFT JOIN fhost.media_scores m ON m.digest = p.digest
             WHERE p.digest = $5 AND {DUE}"
        ))
        .bind(model)
        .bind(policy.sampling.seconds as i32)
        .bind(policy.sampling.max_frames as i32)
        .bind(policy.revision)
        .bind(digest.as_slice())
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn renew_score_lease(&self, digest: [u8; 32], token: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE fhost.media_scores
             SET lease_until = clock_timestamp() + make_interval(secs => $3)
             WHERE digest = $1 AND lease_token = $2 AND lease_until > clock_timestamp()",
        )
        .bind(digest.as_slice())
        .bind(token)
        .bind(SCORE_LEASE.as_secs_f64())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Gives the lease back with nothing recorded; `defer` puts the file off.
    async fn release_score_lease(
        &self,
        digest: [u8; 32],
        token: Uuid,
        defer: Option<Duration>,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE fhost.media_scores SET lease_token = NULL, lease_until = NULL,
                 next_at = coalesce(clock_timestamp() + make_interval(secs => $3), next_at)
             WHERE digest = $1 AND lease_token = $2",
        )
        .bind(digest.as_slice())
        .bind(token)
        .bind(defer.map(|defer| defer.as_secs_f64()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Under `reject`, returns once the staged bytes, if they are media, have a score at or
    /// below the threshold or an allowance, or turn out not to be checkable, scoring them if
    /// nobody else is, or says why not.
    /// Waits at most `wait`; a scoring that was started goes on and records its result.
    pub async fn ensure_scored(
        &self,
        staged: &Staged,
        extension: &str,
        wait: Duration,
    ) -> Result<(), ScoreGate> {
        if !Arc::ptr_eq(&self.origin, &staged.origin) {
            return Err(ScoreGate::Unavailable(None));
        }
        // A scan may have used the whole wait: what needs no waiting still gets its answer.
        timeout(
            wait.max(FIRST_LOOK),
            self.score_or_follow(staged, extension),
        )
        .await
        .unwrap_or(Err(ScoreGate::Unavailable(None)))
    }

    async fn score_or_follow(&self, staged: &Staged, extension: &str) -> Result<(), ScoreGate> {
        // Kept across rounds to hold our place in the queue.
        let mut queued = None;
        loop {
            let policy = self.nsfw_policy().await.map_err(unavailable)?;
            let Some(policy) = policy.filter(|policy| policy.mode == Mode::Reject) else {
                return Ok(());
            };
            let found: Gate = sqlx::query_as(GATE)
                .bind(staged.digest.as_slice())
                .bind(extension)
                .bind(policy.sampling.seconds as i32)
                .bind(policy.sampling.max_frames as i32)
                .bind(policy.revision)
                .fetch_one(&self.pool)
                .await
                .map_err(unavailable)?;
            if !found.media {
                return Ok(());
            }
            if found.blocked {
                self.discard_staged(staged).await;
                return Err(ScoreGate::Refused);
            }
            if found.allowed {
                return Ok(());
            }
            if found.leased {
                // A slot must not sit in a queue place that nobody polls.
                queued = None;
                sleep(POLL).await;
                continue;
            }
            let Some((scorer, _)) = self.scoring() else {
                tracing::warn!("NSFW scoring is required but no scorer socket is configured");
                return Err(ScoreGate::Unavailable(None));
            };
            if let (Some(score), Some(model)) = (found.score, found.model)
                && scorer.model().await.map_err(unavailable)?.as_str() == model
            {
                if score <= policy.threshold {
                    return Ok(());
                }
                self.discard_staged(staged).await;
                return Err(ScoreGate::Refused);
            }
            match found.failure.as_deref() {
                // It cannot be checked: published as such, unless an older model flagged it.
                Some("unsupported" | "limit" | "decoder") => {
                    if found.score.is_some_and(|score| score > policy.threshold) {
                        self.discard_staged(staged).await;
                        return Err(ScoreGate::Refused);
                    }
                    return Ok(());
                }
                Some(_) => {
                    let wait = found.wait.and_then(|wait| u32::try_from(wait).ok());
                    return Err(ScoreGate::Unavailable(wait));
                }
                // No lease is given on content that is being purged.
                None if found.purging => return Err(ScoreGate::Unavailable(None)),
                None => {}
            }
            // The slot comes before the lease: a queued upload holds no digest.
            let slot =
                queued.get_or_insert_with(|| Box::pin(self.score_slots.clone().acquire_owned()));
            let slot = tokio::select! {
                slot = slot => slot.map_err(unavailable)?,
                () = sleep(POLL) => continue,
            };
            queued = None;
            let catalog = self.clone();
            let copy = Staged {
                origin: staged.origin.clone(),
                ..*staged
            };
            // Detached, so that a client that goes away stops nothing.
            let leader = tokio::spawn(async move { catalog.lead_score(copy, slot).await });
            if let Some(gate) = leader.await.map_err(unavailable)? {
                return Err(gate);
            }
        }
    }

    /// Scores the staged bytes under the lease of their digest. `Some` refuses this upload;
    /// `None` sends it back to the row, which says the rest.
    async fn lead_score(&self, staged: Staged, slot: OwnedSemaphorePermit) -> Option<ScoreGate> {
        let scoring = self.scoring()?;
        let Ok(model) = scoring.0.model().await else {
            tracing::warn!("NSFW scorer unavailable");
            return Some(ScoreGate::Unavailable(None));
        };
        let model = model.as_str();
        let lease = self.take_score_lease(staged.digest, model, SCORE_LEASE);
        let (token, policy) = match lease.await {
            Ok(Some(lease)) => lease,
            // Somebody else was quicker.
            Ok(None) => {
                drop(slot);
                sleep(POLL).await;
                return None;
            }
            Err(_) => return Some(ScoreGate::Unavailable(None)),
        };
        let file = (staged.generation, staged.size, staged.digest);
        let judged = self.judge_leased(scoring, &policy, file, [false; 2], token);
        let judged = judged.await;
        // The slot is for the frames; recording may take a while.
        drop(slot);
        let outcome = match judged {
            Ok(scored) => Ok(scored),
            // A staged copy that cannot be read back says nothing about a stored one.
            Err(Unjudged::File(failure)) if !matches!(failure, ScoreFailure::Storage) => {
                tracing::warn!(?failure, "upload could not be scored");
                Err(failure)
            }
            Err(_) => {
                tracing::warn!("upload could not be scored: nobody's failure");
                // A lease that cannot be given back lapses.
                let _ = self.release_score_lease(staged.digest, token, None).await;
                return Some(ScoreGate::Unavailable(None));
            }
        };
        let recorded = persist(false, Instant::now(), || {
            self.record_score(staged.digest, token, &policy, model, &outcome)
        })
        .await;
        let recorded = matches!(recorded, Ok(true));
        if !recorded {
            tracing::warn!("score was not recorded");
        }
        // The policy may have moved while the file was scored: the one in force now
        // decides, and a score taken with another sampling says nothing to it.
        let now = self.nsfw_policy().await.ok().flatten().unwrap_or(policy);
        let rejecting = now.mode == Mode::Reject;
        let refused = rejecting
            && now.sampling == policy.sampling
            && matches!(&outcome, Ok(scored) if scored.score > now.threshold);
        // Here, so that a client that went away leaves no refused copy behind. Refused even
        // if it could not be recorded.
        if refused {
            // The record blocks a stored copy; the job does if that failed.
            self.queue_scoring();
            self.discard_staged(&staged).await;
            return Some(ScoreGate::Refused);
        }
        (!recorded && rejecting).then_some(ScoreGate::Unavailable(None))
    }

    async fn record_score(
        &self,
        digest: [u8; 32],
        token: Uuid,
        policy: &Policy,
        model: &str,
        outcome: &Result<Scored, ScoreFailure>,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await?;
        // As the job does: a stored copy of these bytes may have a link already.
        scan::lock_policy_tx(&mut tx).await?;
        let ours = record_score_tx(&mut tx, digest, token, policy, model, outcome).await?;
        if ours {
            block_flagged_tx(&mut tx, digest).await?;
            tx.commit().await?;
        }
        Ok(ours)
    }

    /// [`judge`], renewing the score lease meanwhile.
    async fn judge_leased(
        &self,
        scoring: &(Scorer, SandboxConfig),
        policy: &Policy,
        file: (Uuid, u64, [u8; 32]),
        skip: [bool; 2],
        token: Uuid,
    ) -> Result<Scored, Unjudged> {
        // A panic is the file's failure, and so is recorded and frees the digest.
        let judged = judge(&self.store, scoring, policy, file, skip);
        let judged = AssertUnwindSafe(judged).catch_unwind();
        let renewing = async {
            loop {
                sleep(RENEW).await;
                // A database away for a moment decides nothing: recording will tell.
                let _ = self.renew_score_lease(file.2, token).await;
            }
        };
        tokio::select! {
            judged = judged => judged.unwrap_or(Err(Unjudged::File(ScoreFailure::Decoder))),
            () = renewing => unreachable!("renewing never ends"),
        }
    }

    /// Scores one stored file for the job. The result is recorded, and a block made, only
    /// while the job's lease and the file's are both still ours. `undecoded` counts the
    /// pictures and the videos of this run whose frames could not be taken, and `unfit`
    /// notes that a decoder was down.
    pub(crate) async fn rescore(
        &self,
        digest: [u8; 32],
        undecoded: &mut [u32; 2],
        unfit: &mut bool,
        pace: Pace<'_>,
    ) -> Result<Rescan, JobError> {
        let unavailable = |_| JobError::Unavailable;
        let Some(scoring) = self.scoring() else {
            return Ok(Rescan::Unfit);
        };
        // Asked before the lease: an outage is held against no file.
        let Ok(model) = scoring.0.model().await else {
            tracing::warn!("NSFW scorer unavailable");
            return Ok(Rescan::Unfit);
        };
        let model = model.as_str();
        let lease = self.take_score_lease(digest, model, SCORE_LEASE);
        let Some((token, policy)) = lease.await.map_err(unavailable)? else {
            return Ok(Rescan::Skipped);
        };
        // A page can be old by now, and the lease looks at less than it did.
        let file = self.due_file(digest, model, policy);
        let Some((generation, size)) = file.await.map_err(unavailable)? else {
            self.release_score_lease(digest, token, None)
                .await
                .map_err(unavailable)?;
            return Ok(Rescan::Skipped);
        };
        let size = u64::try_from(size).map_err(|_| JobError::Unavailable)?;
        let work = self.judge_leased(
            scoring,
            &policy,
            (generation, size, digest),
            undecoded.map(|count| count >= UNDECODED),
            token,
        );
        // Dropping the work closes its connections and kills its decoder.
        let judged = match hold(pace.lease, pace.stop.clone(), work).await {
            Ok(Some(judged)) => judged,
            Ok(None) => {
                self.release_score_lease(digest, token, None)
                    .await
                    .map_err(unavailable)?;
                return Ok(Rescan::Stopped);
            }
            Err(lost) => {
                let _ = self.release_score_lease(digest, token, None).await;
                return Err(lost);
            }
        };
        let outcome = match judged {
            Ok(scored) => Ok(scored),
            Err(Unjudged::File(failure)) => Err(failure),
            Err(Unjudged::Unreachable) => {
                tracing::warn!("NSFW scorer unavailable");
                self.release_score_lease(digest, token, None)
                    .await
                    .map_err(unavailable)?;
                return Ok(Rescan::Unfit);
            }
            Err(Unjudged::Undecoded { video, down }) => {
                let count = &mut undecoded[usize::from(video)];
                // One that was not tried keeps its place.
                let defer = (*count < UNDECODED).then_some(DEFER);
                *count += 1;
                if down {
                    tracing::warn!("frames could not be taken: the decoder is unavailable");
                    *unfit = true;
                }
                self.release_score_lease(digest, token, defer)
                    .await
                    .map_err(unavailable)?;
                return Ok(Rescan::Skipped);
            }
        };
        let recorded = async {
            let mut tx = pace.lease.begin().await?;
            // What decides about a block is the policy in force now, not the one the file
            // was leased under.
            scan::lock_policy_tx(&mut tx).await.map_err(unavailable)?;
            let ours = record_score_tx(&mut tx, digest, token, &policy, model, &outcome)
                .await
                .map_err(unavailable)?;
            if ours {
                block_flagged_tx(&mut tx, digest)
                    .await
                    .map_err(unavailable)?;
                tx.commit().await?;
            }
            Ok::<_, JobError>(ours)
        };
        match recorded.await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!("score was not recorded");
                return Ok(Rescan::Skipped);
            }
            Err(error) => {
                let _ = self.release_score_lease(digest, token, None).await;
                return Err(error);
            }
        }
        let Err(failure) = outcome else {
            return Ok(Rescan::Recorded);
        };
        tracing::warn!(?failure, "file could not be scored");
        Ok(match failure {
            ScoreFailure::Storage => Rescan::Failed(Failure::Storage),
            // It has its failure, so one that brings the scorer down goes behind the others.
            ScoreFailure::Scorer if scoring.0.model().await.is_err() => Rescan::Unfit,
            ScoreFailure::Scorer => Rescan::Failed(Failure::Scorer),
            // The file's own, and says nothing about the next one.
            ScoreFailure::Decoder | ScoreFailure::Unsupported | ScoreFailure::Limit => {
                Rescan::Recorded
            }
        })
    }
}

/// Blocks the content if `reject` says so about its stored score: [`FLAGGED`] is the rule.
/// The caller holds the policy and the digest.
async fn block_flagged_tx(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<(), Error> {
    // As for a record: the allowance is read after every wait.
    sqlx::query("SELECT 1 FROM fhost.media_scores WHERE digest = $1 FOR UPDATE")
        .bind(digest.as_slice())
        .execute(&mut **tx)
        .await?;
    let flagged: bool = sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM fhost.media_scores s WHERE s.digest = $1 AND {FLAGGED})"
    ))
    .bind(digest.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    if flagged {
        scan::block_tx(tx, digest, AuditReason::Nsfw, AuditAction::NsfwBlock).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{super::Limits, *};
    use crate::storage::Store;

    const DIGEST: [u8; 32] = [7; 32];
    const MODEL: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const LEASE: Duration = Duration::from_secs(60);

    fn catalog(pool: &PgPool) -> (tempfile::TempDir, Catalog) {
        let root = tempfile::tempdir().unwrap();
        let store = Store::local(root.path()).unwrap();
        let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        (root, catalog)
    }

    async fn apply(pool: &PgPool, mode: Mode, seconds: u32) {
        let rule = Policy {
            revision: 0,
            mode,
            threshold: 0.8,
            sampling: Sampling {
                seconds,
                max_frames: 120,
            },
            max_bytes: 1,
        };
        let mut tx = pool.begin().await.unwrap();
        apply_tx(&mut tx, &rule).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn take(catalog: &Catalog, model: &str) -> Option<(Uuid, Policy)> {
        catalog
            .take_score_lease(DIGEST, model, LEASE)
            .await
            .unwrap()
    }

    async fn record(
        catalog: &Catalog,
        (token, policy): (Uuid, Policy),
        outcome: Result<f32, ScoreFailure>,
    ) -> bool {
        let outcome = outcome.map(|score| Scored {
            score,
            frames: 2,
            flagged_ms: vec![5000],
        });
        let mut tx = catalog.pool.begin().await.unwrap();
        let ours = record_score_tx(&mut tx, DIGEST, token, &policy, MODEL, &outcome)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        ours
    }

    async fn check(pool: &PgPool, condition: &str) {
        let holds: bool = sqlx::query_scalar(&format!(
            "SELECT coalesce(({condition}), false) FROM fhost.media_scores"
        ))
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(holds, "{condition}");
    }

    async fn run(pool: &PgPool, sql: &str) {
        sqlx::query(sql).execute(pool).await.unwrap();
    }

    const EXPIRE: &str =
        "UPDATE fhost.media_scores SET lease_until = clock_timestamp() - interval '1 second'";

    #[sqlx::test]
    async fn nothing_is_leased_while_scoring_is_off(pool: PgPool) {
        let (_root, catalog) = catalog(&pool);
        assert!(take(&catalog, MODEL).await.is_none());
        apply(&pool, Mode::Detect, 5).await;
        apply(&pool, Mode::Off, 5).await;
        assert!(take(&catalog, MODEL).await.is_none());
    }

    #[sqlx::test]
    async fn one_holder_and_a_late_one_records_nothing(pool: PgPool) {
        let (_root, catalog) = catalog(&pool);
        apply(&pool, Mode::Detect, 5).await;
        let first = take(&catalog, MODEL).await.unwrap();
        assert!(take(&catalog, MODEL).await.is_none());

        run(&pool, EXPIRE).await;
        // Expired and nobody else there: still not ours.
        assert!(!record(&catalog, first, Ok(0.1)).await);
        let second = take(&catalog, MODEL).await.unwrap();
        assert!(!record(&catalog, first, Ok(0.1)).await);
        assert!(!record(&catalog, first, Err(ScoreFailure::Decoder)).await);
        check(
            &pool,
            "score IS NULL AND failure IS NULL AND lease_token IS NOT NULL",
        )
        .await;

        assert!(record(&catalog, second, Ok(0.9)).await);
        check(
            &pool,
            "score = 0.9::real AND frames = 2 AND flagged_ms = '{5000}' AND frame_seconds = 5
             AND max_frames = 120 AND lease_token IS NULL AND scored_at IS NOT NULL",
        )
        .await;
        assert!(!record(&catalog, second, Ok(0.1)).await);
    }

    #[sqlx::test]
    async fn a_lease_that_runs_out_while_the_record_waits_records_nothing(pool: PgPool) {
        let (_root, catalog) = catalog(&pool);
        apply(&pool, Mode::Detect, 5).await;
        let lease = take(&catalog, MODEL).await.unwrap();
        run(
            &pool,
            "UPDATE fhost.media_scores SET lease_until = clock_timestamp() + interval '1 second'",
        )
        .await;
        // Somebody else holds the row, not the digest, until the lease is over.
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM fhost.media_scores FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let release = async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            holder.commit().await.unwrap();
        };
        let (recorded, ()) = tokio::join!(record(&catalog, lease, Ok(0.1)), release);
        assert!(!recorded);
        check(&pool, "score IS NULL").await;
    }

    #[sqlx::test]
    async fn a_lease_that_runs_out_while_the_take_waits_is_taken(pool: PgPool) {
        let (_root, catalog) = catalog(&pool);
        apply(&pool, Mode::Detect, 5).await;
        take(&catalog, MODEL).await.unwrap();
        run(
            &pool,
            "UPDATE fhost.media_scores SET lease_until = clock_timestamp() + interval '1 second'",
        )
        .await;
        // Somebody else holds the row, not the digest, until the lease is over.
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM fhost.media_scores FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let release = async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            holder.commit().await.unwrap();
        };
        let (taken, ()) = tokio::join!(take(&catalog, MODEL), release);
        assert!(taken.is_some());
    }

    #[sqlx::test]
    async fn a_score_is_reused_for_the_same_model_and_sampling(pool: PgPool) {
        let (_root, catalog) = catalog(&pool);
        apply(&pool, Mode::Detect, 5).await;
        let lease = take(&catalog, MODEL).await.unwrap();
        assert!(record(&catalog, lease, Ok(0.1)).await);
        assert!(take(&catalog, MODEL).await.is_none());
        apply(&pool, Mode::Reject, 5).await;
        assert!(take(&catalog, MODEL).await.is_none());

        let by_other = take(&catalog, OTHER).await.unwrap();
        run(&pool, EXPIRE).await;
        // A new sampling while a score is being taken: stored under the old one, so due.
        let lease = take(&catalog, OTHER).await.unwrap();
        assert_ne!(lease.0, by_other.0);
        apply(&pool, Mode::Reject, 6).await;
        assert!(record(&catalog, lease, Ok(0.1)).await);
        check(&pool, "frame_seconds = 5").await;
        assert_eq!(take(&catalog, MODEL).await.unwrap().1.sampling.seconds, 6);
    }

    #[sqlx::test]
    async fn failures_back_off_and_a_score_ends_them(pool: PgPool) {
        let (_root, catalog) = catalog(&pool);
        apply(&pool, Mode::Detect, 5).await;
        for (failures, seconds) in [(1, 300), (2, 600)] {
            let lease = take(&catalog, MODEL).await.unwrap();
            assert!(record(&catalog, lease, Err(ScoreFailure::Scorer)).await);
            check(
                &pool,
                &format!(
                    "failure = 'scorer' AND failures = {failures} AND failed_revision = 1
                     AND lease_token IS NULL AND next_at - clock_timestamp()
                         BETWEEN interval '{} seconds' AND interval '{seconds} seconds'",
                    seconds - 30
                ),
            )
            .await;
        }
        for failure in [ScoreFailure::Decoder, ScoreFailure::Storage] {
            let lease = take(&catalog, MODEL).await.unwrap();
            assert!(record(&catalog, lease, Err(failure)).await);
            check(&pool, "next_at > clock_timestamp()").await;
        }
        let lease = take(&catalog, MODEL).await.unwrap();
        assert!(record(&catalog, lease, Err(ScoreFailure::Unsupported)).await);
        check(&pool, "failure = 'unsupported' AND next_at IS NULL").await;
        let lease = take(&catalog, MODEL).await.unwrap();
        assert!(record(&catalog, lease, Ok(0.1)).await);
        check(
            &pool,
            "failure IS NULL AND failures = 0 AND next_at IS NULL AND score = 0.1::real",
        )
        .await;
        // A later failure leaves the score of before.
        let lease = take(&catalog, OTHER).await.unwrap();
        assert!(record(&catalog, lease, Err(ScoreFailure::Limit)).await);
        check(&pool, "failure = 'limit' AND score = 0.1::real").await;
    }

    #[sqlx::test]
    async fn blocked_and_allowed_content_is_not_leased(pool: PgPool) {
        let (_root, catalog) = catalog(&pool);
        apply(&pool, Mode::Detect, 5).await;
        let lease = take(&catalog, MODEL).await.unwrap();

        // Malware is found while the scorer works: the score is kept, the block stays.
        let mut tx = pool.begin().await.unwrap();
        lock_digest(&mut tx, DIGEST).await.unwrap();
        super::super::scan::block_infected_tx(&mut tx, DIGEST, "Eicar")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(record(&catalog, lease, Ok(0.1)).await);
        let blocked: bool = sqlx::query_scalar("SELECT blocked FROM fhost.payloads")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(blocked);
        assert!(take(&catalog, OTHER).await.is_none());

        run(&pool, "UPDATE fhost.payloads SET blocked = false").await;
        run(
            &pool,
            "UPDATE fhost.media_scores SET allowed_at = clock_timestamp()",
        )
        .await;
        assert!(take(&catalog, OTHER).await.is_none());
    }
}
