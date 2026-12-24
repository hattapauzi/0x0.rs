use std::time::Duration;

use sqlx::types::chrono::{DateTime, Utc};
use tokio::time::timeout;
use uuid::Uuid;

use super::{Catalog, Error, publish::lock_digest};
use crate::storage::key;

const DELETE_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const DELETE_LEASE_SECONDS: i64 = 60;
const SECOND_SWEEP_MIN_MS: i64 = 15 * 60 * 1000;
const INDETERMINATE_SWEEP_MS: i64 = 24 * 60 * 60 * 1000;

pub(super) struct DeleteClaim {
    pub(super) generation: Uuid,
    pub(super) key: String,
    pub(super) token: Uuid,
}

impl Catalog {
    /// Reconcile at most one generation. Callers may retry storage failures after backoff.
    pub async fn reconcile_one(&self) -> Result<bool, Error> {
        let Some(claim) = self.claim().await? else {
            return Ok(false);
        };
        if let Err(error) = self.remove(&claim).await {
            self.retry(&claim).await?;
            return Err(error);
        }
        self.finalize(claim).await?;
        Ok(true)
    }

    async fn claim(&self) -> Result<Option<DeleteClaim>, Error> {
        let mut cursor = None;
        loop {
            // Discovery must not lock a generation before its digest. The cursor
            // skips candidates that stopped being eligible while we waited.
            let candidate: Option<(Uuid, Option<[u8; 32]>, DateTime<Utc>)> = sqlx::query_as(
                "SELECT g.generation, g.digest, g.lease_until FROM fhost.generations g
                 WHERE ($1::timestamptz IS NULL OR (g.lease_until, g.generation) > ($1, $2))
                 AND (g.hold_until IS NULL OR g.hold_until <= statement_timestamp())
                 AND (g.operation_until IS NULL OR g.operation_until <= statement_timestamp())
                 AND ((g.lease_until <= statement_timestamp() AND
                       (g.state IN ('pending', 'verified', 'deleting') OR (g.state = 'absent' AND g.sweep_pending)))
                   OR (g.state = 'present' AND NOT EXISTS (
                       SELECT 1 FROM fhost.links l WHERE l.digest = g.digest AND l.state = 'active'
                         AND (l.expires_at IS NULL OR l.expires_at > statement_timestamp()))))
                 ORDER BY g.lease_until, g.generation LIMIT 1",
            )
            .bind(cursor.map(|(lease, _): (DateTime<Utc>, Uuid)| lease))
            .bind(cursor.map(|(_, generation)| generation))
            .fetch_optional(&self.pool).await?;
            let Some((generation, digest, lease)) = candidate else {
                return Ok(None);
            };
            cursor = Some((lease, generation));
            let mut tx = self.pool.begin().await?;
            if let Some(digest) = digest {
                lock_digest(&mut tx, digest).await?;
            }
            // A pre-digest stage may have verified during discovery; never claim
            // it without acquiring the digest lock on a subsequent attempt.
            let locked = sqlx::query_scalar::<_, Uuid>(
                "SELECT generation FROM fhost.generations
                 WHERE generation = $1 AND digest IS NOT DISTINCT FROM $2 FOR UPDATE",
            )
            .bind(generation)
            .bind(digest.as_ref().map(|bytes| bytes.as_slice()))
            .fetch_optional(&mut *tx)
            .await?;
            if locked.is_none() {
                tx.rollback().await?;
                continue;
            }
            let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await?;
            // Present generations no longer have a staging lease; references
            // and finite protections govern their lifetime.
            let token = Uuid::new_v4();
            let row: Option<(String, bool)> = sqlx::query_as(
                "UPDATE fhost.generations g SET
                     state = CASE WHEN g.state = 'absent' THEN 'absent' ELSE 'deleting' END,
                     delete_token = $3, lease_until = $2 + $4::bigint * interval '1 second'
                 WHERE g.generation = $1
                   AND (g.hold_until IS NULL OR g.hold_until <= $2)
                   AND (g.operation_until IS NULL OR g.operation_until <= $2)
                   AND ((g.lease_until <= $2 AND
                         (g.state IN ('pending', 'verified', 'deleting') OR (g.state = 'absent' AND g.sweep_pending))
                         AND NOT EXISTS (SELECT 1 FROM fhost.payloads p WHERE p.digest = g.digest AND p.generation = g.generation))
                     OR (g.state = 'present' AND NOT EXISTS (
                         SELECT 1 FROM fhost.links l WHERE l.digest = g.digest AND l.state = 'active'
                           AND (l.expires_at IS NULL OR l.expires_at > $2))))
                 RETURNING storage_key, state = 'deleting'",
            )
            .bind(generation).bind(now).bind(token).bind(DELETE_LEASE_SECONDS)
            .fetch_optional(&mut *tx).await?;
            let Some((key, deleting)) = row else {
                tx.rollback().await?;
                continue;
            };
            if deleting && let Some(digest) = digest {
                let detached = sqlx::query(
                    "UPDATE fhost.payloads SET generation = NULL WHERE digest = $1 AND generation = $2",
                )
                .bind(digest.as_slice()).bind(generation).execute(&mut *tx).await?;
                if detached.rows_affected() != 0 {
                    sqlx::query(
                        "UPDATE fhost.links SET state = 'expired'
                                 WHERE digest = $1 AND state = 'active' AND expires_at <= $2",
                    )
                    .bind(digest.as_slice())
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            tx.commit().await?;
            return Ok(Some(DeleteClaim {
                generation,
                key,
                token,
            }));
        }
    }

    /// Deletes an already committed claim outside SQL locks. A storage failure releases
    /// the claim, leaving the generation for a later attempt.
    pub(super) async fn delete_claimed(&self, claim: DeleteClaim) -> Result<(), Error> {
        if self.remove(&claim).await.is_err() {
            tracing::warn!("generation deletion failed; it remains claimable");
            return self.retry(&claim).await;
        }
        // A stale claim means another worker took over and will finalize.
        let _ = self.finalize(claim).await;
        Ok(())
    }

    async fn remove(&self, claim: &DeleteClaim) -> Result<(), Error> {
        if claim.key != key(claim.generation) {
            return Err(Error::Integrity);
        }
        timeout(DELETE_TIMEOUT, self.store.delete(claim.generation))
            .await
            .map_err(|_| Error::Unavailable)??;
        Ok(())
    }

    async fn finalize(&self, claim: DeleteClaim) -> Result<(), Error> {
        let changed = sqlx::query(
            "WITH owned AS MATERIALIZED (
                SELECT generation, lease_until FROM fhost.generations
                WHERE generation = $1 AND delete_token = $2 FOR UPDATE
             )
             UPDATE fhost.generations g SET state = 'absent', delete_token = NULL, delete_failures = 0,
                sweep_pending = g.sweep_pending AND (g.state = 'deleting' OR g.digest IS NULL),
                lease_until = clock_timestamp() + CASE WHEN g.state = 'deleting' THEN $3::bigint
                    ELSE $4::bigint END * interval '1 millisecond'
             FROM owned WHERE g.generation = owned.generation AND owned.lease_until > clock_timestamp()",
        )
        .bind(claim.generation).bind(claim.token)
        .bind(self.stage_lease_ms.max(SECOND_SWEEP_MIN_MS)).bind(INDETERMINATE_SWEEP_MS)
        .execute(&self.pool).await?;
        // Unless abort was confirmed before completion, pre-verification writes
        // can have an indeterminate outcome even after a second deletion.
        if changed.rows_affected() == 0 {
            return Err(Error::Stale);
        }
        Ok(())
    }

    async fn retry(&self, claim: &DeleteClaim) -> Result<(), Error> {
        sqlx::query(
            "WITH owned AS MATERIALIZED (
                SELECT generation, lease_until FROM fhost.generations
                WHERE generation = $1 AND delete_token = $2 FOR UPDATE
             )
             UPDATE fhost.generations g SET delete_token = NULL,
                 lease_until = clock_timestamp() + LEAST(120, 1 << g.delete_failures) * interval '1 second',
                 delete_failures = LEAST(7, g.delete_failures + 1)
             FROM owned WHERE g.generation = owned.generation AND owned.lease_until > clock_timestamp()",
        )
        .bind(claim.generation).bind(claim.token).execute(&self.pool).await?;
        Ok(())
    }
}
