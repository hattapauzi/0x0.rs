//! The NSFW policy and the score of each picture or video, shared by every server through
//! PostgreSQL. The policy has a table of its own: changing it must not make malware
//! results due again.

use std::time::Duration;

use sqlx::{PgExecutor, PgPool, Postgres, Row, Transaction, postgres::PgRow};
use uuid::Uuid;

use super::{
    ByteClass, Catalog, Error,
    publish::lock_digest,
    scan::{FIRST_RETRY_SECONDS, STORED},
};
use crate::media::{Sampling, is_media_format_token};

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

async fn newest(executor: impl PgExecutor<'_>) -> Result<Option<Policy>, Error> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1"
    ))
    .fetch_optional(executor)
    .await?)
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

/// Makes every failed score of a stored file due again; how many.
pub(super) async fn retry_tx(tx: &mut Transaction<'_, Postgres>) -> Result<u64, Error> {
    // Rows in digest order, as for scans.
    let failed: Vec<Vec<u8>> = sqlx::query_scalar(&format!(
        "SELECT s.digest FROM fhost.media_scores s
         JOIN fhost.payloads p ON p.digest = s.digest {STORED}
         WHERE g.generation IS NOT NULL AND NOT p.blocked AND NOT p.purge_pending
             AND s.failure IS NOT NULL
         ORDER BY s.digest FOR UPDATE OF s"
    ))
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
    pub blocked: i64,
    /// Some file has been waiting for a score for more than a day.
    pub late: bool,
}

/// One statement, so one snapshot and one reading of the clock. `None`: scoring is off.
/// Which model is current is not known here, so a score of any model counts.
pub async fn coverage(pool: &PgPool) -> Result<Option<Coverage>, Error> {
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
             SELECT DISTINCT digest FROM fhost.links WHERE fhost.is_media(NULL, extension)),
         files AS (
             SELECT CASE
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
             -- Any copy's facts, as in the trigger. Probed per file: joined as a set it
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
                 count(*) FILTER (WHERE state = 'blocked') AS blocked,
                 coalesce(bool_or(state = 'never_scored' AND due <= at - interval '24 hours'),
                     false) AS late
             FROM files CROSS JOIN clock)
         SELECT {COLUMNS}, counts.* FROM policy CROSS JOIN counts"
    ))
    .fetch_optional(pool)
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
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the scoring job and the upload gate record it")
)]
enum ScoreFailure {
    Scorer,
    Decoder,
    Unsupported,
    Limit,
    Storage,
}

impl Catalog {
    pub async fn nsfw_policy(&self) -> Result<Option<Policy>, Error> {
        newest(&self.pool).await
    }

    /// A lease on the score row, and the policy the result will belong to. `None` if
    /// there is nothing to do: scoring is off, the content is blocked or allowed, it has
    /// a score by `model` under this sampling, or somebody else holds the lease.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the scoring job and the upload gate take it")
    )]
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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the scoring job and the upload gate record with it"
    )
)]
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
