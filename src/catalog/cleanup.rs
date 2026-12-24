use std::time::Duration;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use sqlx::types::chrono::{DateTime, Utc};
use tokio::time::timeout;
use uuid::Uuid;

use super::{Catalog, Error, publish::lock_digest};
use crate::storage::{StoreError, key};

const DELETE_TIMEOUT: Duration = Duration::from_secs(30);
const DISCOVERY_PAGE: u32 = 100;
/// The content of the object that marks a storage. Never a generation, so nothing reclaims it.
const MARKER: &[u8] = b"0x0 storage marker\n";
/// Present files looked up before a job deletes anything.
const STORAGE_SAMPLE: i64 = 5;
pub(super) const DELETE_LEASE_SECONDS: i64 = 60;
const SECOND_SWEEP_MIN_MS: i64 = 15 * 60 * 1000;
const INDETERMINATE_SWEEP_MS: i64 = 24 * 60 * 60 * 1000;

pub(super) struct DeleteClaim {
    pub(super) generation: Uuid,
    pub(super) key: String,
    pub(super) token: Uuid,
}

/// What became of a claimed deletion; a run reports the worst of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Deletion {
    Done,
    /// Another worker took the claim over: the copy is not recorded as gone by us.
    TakenOver,
    /// Storage refused; the claim is released for a later attempt.
    Refused,
}

pub(crate) enum Reclaimed {
    /// No longer eligible, or another worker finishes it.
    Skipped,
    Deleted,
    /// Storage refused; the claim is released for a later attempt.
    Refused(Error),
}

impl Catalog {
    /// Reconcile at most one generation. Callers may retry storage failures after backoff.
    pub async fn reconcile_one(&self) -> Result<bool, Error> {
        let mut after = None;
        loop {
            let (found, next) = self.reclaimable(after, DISCOVERY_PAGE).await?;
            for generation in found {
                if self.reclaim(generation).await? {
                    return Ok(true);
                }
            }
            if next.is_none() {
                return Ok(false);
            }
            after = next;
        }
    }

    /// Generations that looked reclaimable, in ID order after `after`, and the cursor for
    /// the next page. Only a hint: [`Catalog::reclaim`] judges each one again under locks.
    pub async fn reclaimable(
        &self,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<(Vec<Uuid>, Option<Uuid>), Error> {
        self.reclaimable_to(after, Uuid::max(), limit).await
    }

    /// [`Catalog::reclaimable`] that reads no further than `last`.
    pub(crate) async fn reclaimable_to(
        &self,
        after: Option<Uuid>,
        last: Uuid,
        limit: u32,
    ) -> Result<(Vec<Uuid>, Option<Uuid>), Error> {
        // Each half is an ordered scan of its own partial index. A page filled by unfinished
        // generations stops the present scan at its last one, so later pages do not rescan
        // live files. The nil UUID is never issued.
        let found: Vec<Uuid> = sqlx::query_scalar(
            "WITH unfinished AS MATERIALIZED (
                 SELECT g.generation FROM fhost.generations g
                 WHERE (g.state IN ('pending', 'verified', 'deleting')
                        OR (g.state = 'absent' AND g.sweep_pending))
                   AND g.generation > $1 AND g.generation <= $3
                   AND g.lease_until <= statement_timestamp()
                   AND (g.hold_until IS NULL OR g.hold_until <= statement_timestamp())
                   AND (g.operation_until IS NULL OR g.operation_until <= statement_timestamp())
                 ORDER BY g.generation LIMIT $2)
             (SELECT g.generation FROM fhost.generations g
              WHERE g.state = 'present' AND g.generation > $1
                AND g.generation <= COALESCE(
                    (SELECT generation FROM unfinished ORDER BY generation
                     OFFSET GREATEST($2 - 1, 0) LIMIT 1),
                    $3)
                AND (g.hold_until IS NULL OR g.hold_until <= statement_timestamp())
                AND (g.operation_until IS NULL OR g.operation_until <= statement_timestamp())
                -- No link of content blocked as malware counts as live.
                AND NOT EXISTS (
                    SELECT 1 FROM fhost.links l WHERE l.digest = g.digest AND l.state = 'active'
                      AND (l.expires_at IS NULL OR l.expires_at > statement_timestamp())
                      AND NOT EXISTS (
                          SELECT 1 FROM fhost.restrictions r
                          WHERE r.digest = l.digest AND r.scope = 'digest'
                            AND r.kind = 'malware' AND r.lifted_at IS NULL))
              ORDER BY g.generation LIMIT $2)
             UNION ALL
             SELECT generation FROM unfinished
             ORDER BY 1 LIMIT $2",
        )
        .bind(after.unwrap_or_default())
        .bind(i64::from(limit))
        .bind(last)
        .fetch_all(&self.pool)
        .await?;
        let next = found
            .last()
            .copied()
            .filter(|_| found.len() == limit as usize);
        Ok((found, next))
    }

    /// Deletes one generation's bytes if it is still eligible; `false` if it is not.
    pub async fn reclaim(&self, generation: Uuid) -> Result<bool, Error> {
        match self.try_reclaim(generation).await? {
            Reclaimed::Skipped => Ok(false),
            Reclaimed::Deleted => Ok(true),
            Reclaimed::Refused(error) => Err(error),
        }
    }

    /// [`Catalog::reclaim`] that tells a storage refusal apart from a database error.
    pub(crate) async fn try_reclaim(&self, generation: Uuid) -> Result<Reclaimed, Error> {
        let Some(claim) = self.claim(generation).await? else {
            return Ok(Reclaimed::Skipped);
        };
        if let Err(error) = self.remove(&claim).await {
            self.retry(&claim).await?;
            return Ok(Reclaimed::Refused(error));
        }
        self.finalize(claim).await?;
        Ok(Reclaimed::Deleted)
    }

    /// The one eligibility rule: digest lock, generation lock, then the clock.
    async fn claim(&self, generation: Uuid) -> Result<Option<DeleteClaim>, Error> {
        // Discovery must not lock a generation before its digest.
        let digest: Option<Option<[u8; 32]>> =
            sqlx::query_scalar("SELECT digest FROM fhost.generations WHERE generation = $1")
                .bind(generation)
                .fetch_optional(&self.pool)
                .await?;
        let Some(digest) = digest else {
            return Ok(None);
        };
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
            return Ok(None);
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
                       AND (l.expires_at IS NULL OR l.expires_at > $2)
                       AND NOT EXISTS (
                           SELECT 1 FROM fhost.restrictions r
                           WHERE r.digest = l.digest AND r.scope = 'digest'
                             AND r.kind = 'malware' AND r.lifted_at IS NULL))))
             RETURNING storage_key, state = 'deleting'",
        )
        .bind(generation).bind(now).bind(token).bind(DELETE_LEASE_SECONDS)
        .fetch_optional(&mut *tx).await?;
        let Some((key, deleting)) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        if deleting && let Some(digest) = digest {
            let detached = sqlx::query(
                "UPDATE fhost.payloads SET generation = NULL WHERE digest = $1 AND generation = $2",
            )
            .bind(digest.as_slice())
            .bind(generation)
            .execute(&mut *tx)
            .await?;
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
        Ok(Some(DeleteClaim {
            generation,
            key,
            token,
        }))
    }

    /// Whether an unfinished, unprotected generation still carries a storage refusal.
    /// Backoff hides it from discovery, so a run that found nothing has not succeeded.
    pub(crate) async fn deletion_refused(&self) -> Result<bool, Error> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM fhost.generations
                 WHERE (state IN ('pending', 'verified', 'deleting')
                        OR (state = 'absent' AND sweep_pending))
                   AND delete_failures > 0
                   AND (hold_until IS NULL OR hold_until <= statement_timestamp())
                   AND (operation_until IS NULL OR operation_until <= statement_timestamp()))",
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Marks the configured storage as this database's, or confirms that it still is. Only the
    /// server does this: a worker must not be able to make its own storage look right.
    /// Known limit: after a copy that took the marker along, a worker left on the old storage
    /// still passes unless the row was deleted before the server started on the copy.
    pub async fn ensure_storage_marker(&self) -> Result<(), Error> {
        loop {
            let old = self.storage_marker().await?;
            if let Some(old) = old {
                match self.find_marker(old).await {
                    Ok(()) => return Ok(()),
                    Err(Error::Absent) => {}
                    Err(error) => return Err(error),
                }
            }
            // Always a new ID: the old one may still exist wherever the storage was before.
            let new = Uuid::new_v4();
            self.write_marker(new).await?;
            let recorded = match old {
                None => sqlx::query(
                    "INSERT INTO fhost.storage_marker (marker) VALUES ($1) ON CONFLICT DO NOTHING",
                )
                .bind(new),
                Some(old) => {
                    sqlx::query("UPDATE fhost.storage_marker SET marker = $1 WHERE marker = $2")
                        .bind(new)
                        .bind(old)
                }
            }
            .execute(&self.pool)
            .await;
            match recorded {
                Ok(done) if done.rows_affected() == 1 => {
                    if old.is_some() {
                        tracing::warn!("storage marker was missing; wrote a new one");
                    }
                    return Ok(());
                }
                // Another server was first: check its marker.
                Ok(_) => self.drop_marker(new).await,
                Err(error) => {
                    // A statement the database refused changed nothing. After any other failure
                    // it may have committed, so the object stays.
                    if error.as_database_error().is_some() {
                        self.drop_marker(new).await;
                    }
                    return Err(error.into());
                }
            }
        }
    }

    /// Whether the configured storage holds the server's marker. Unlike the sample below, this
    /// judges even when there is no file left to look for.
    pub(crate) async fn storage_is_marked(&self) -> Result<bool, Error> {
        let found = match self.storage_marker().await? {
            Some(marker) => self.find_marker(marker).await,
            None => Err(Error::Absent),
        };
        match found {
            Ok(()) => return Ok(true),
            Err(Error::Absent) => tracing::warn!(
                "this storage is not the server's, or a v0.5.1 server has not started yet"
            ),
            Err(_) => tracing::warn!("storage marker could not be checked"),
        }
        Ok(false)
    }

    async fn storage_marker(&self) -> Result<Option<Uuid>, sqlx::Error> {
        sqlx::query_scalar("SELECT marker FROM fhost.storage_marker")
            .fetch_optional(&self.pool)
            .await
    }

    /// `Error::Absent` only when storage answers that the object is not there.
    async fn find_marker(&self, marker: Uuid) -> Result<(), Error> {
        timeout(DELETE_TIMEOUT, self.store.head_size(marker))
            .await
            .map_err(|_| Error::Unavailable)??;
        Ok(())
    }

    async fn write_marker(&self, marker: Uuid) -> Result<(), Error> {
        // shortcut: where writes work but reads are denied, or with versioning on, the delete
        // below fails too and each retry leaves a small object; clean up by hand if that happens.
        let written = timeout(DELETE_TIMEOUT, async {
            let mut writer = self.store.begin(marker).await?;
            writer.push(Bytes::from_static(MARKER)).await?;
            writer
                .finish(MARKER.len() as u64, Sha256::digest(MARKER).into())
                .await
        })
        .await
        .unwrap_or(Err(StoreError::Unavailable));
        if written.is_err() {
            self.drop_marker(marker).await;
        }
        Ok(written?)
    }

    /// Best effort: a stray marker object is harmless.
    async fn drop_marker(&self, marker: Uuid) {
        let _ = timeout(DELETE_TIMEOUT, self.store.delete(marker)).await;
    }

    /// Whether the configured storage is the one holding the known files. A delete
    /// anywhere else finds nothing, succeeds and would be recorded as done.
    /// Known limits: each check samples from a random point, so lost files fail it only
    /// until a sample holds one that exists (with none left, cleanup stays stopped and the
    /// bytes stay). With no `present` generation it cannot judge and passes.
    pub(crate) async fn storage_holds_files(&self) -> Result<bool, Error> {
        self.storage_holds_files_from(Uuid::new_v4()).await
    }

    async fn storage_holds_files_from(&self, start: Uuid) -> Result<bool, Error> {
        // Wraps around: an empty sample passes, so a start past the last file must not give one.
        // Both halves are ordered to use the partial index `generations_present`.
        let sample: Vec<Uuid> = sqlx::query_scalar(
            "(SELECT generation FROM fhost.generations
              WHERE state = 'present' AND generation >= $2 ORDER BY generation LIMIT $1)
             UNION ALL
             (SELECT generation FROM fhost.generations
              WHERE state = 'present' AND generation < $2 ORDER BY generation LIMIT $1)
             LIMIT $1",
        )
        .bind(STORAGE_SAMPLE)
        .bind(start)
        .fetch_all(&self.pool)
        .await?;
        let mut missing = false;
        for generation in sample {
            match timeout(DELETE_TIMEOUT, self.store.head_size(generation)).await {
                Ok(Ok(_)) => return Ok(true),
                // Unless another worker has just deleted it.
                Ok(Err(StoreError::Absent)) => {
                    missing |= sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS (SELECT 1 FROM fhost.generations
                         WHERE generation = $1 AND state = 'present')",
                    )
                    .bind(generation)
                    .fetch_one(&self.pool)
                    .await?;
                }
                _ => return Ok(false),
            }
        }
        if missing {
            tracing::warn!(
                "storage does not hold the known files; its settings must match the server's"
            );
        }
        Ok(!missing)
    }

    /// Deletes an already committed claim outside SQL locks. A refusal releases the claim,
    /// leaving the generation for a later attempt.
    pub(super) async fn delete_claimed(&self, claim: DeleteClaim) -> Result<Deletion, Error> {
        if self.remove(&claim).await.is_err() {
            tracing::warn!("generation deletion failed; it remains claimable");
            self.retry(&claim).await?;
            return Ok(Deletion::Refused);
        }
        match self.finalize(claim).await {
            Ok(()) => Ok(Deletion::Done),
            // A stale claim means another worker took over and will finalize.
            Err(Error::Stale) => Ok(Deletion::TakenOver),
            Err(error) => Err(error),
        }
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

#[cfg(test)]
mod tests {
    use sqlx::PgPool;
    use uuid::Uuid;

    use crate::{catalog::Catalog, storage::Store};

    #[sqlx::test]
    async fn discovery_stops_at_its_upper_bound(pool: PgPool) {
        sqlx::query(
            "INSERT INTO fhost.generations
                 (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
             SELECT g, 'private/' || g::text, 'ordinary', s, g, clock_timestamp(),
                    sha256(g::text::bytea), 1
             FROM (SELECT ('00000000-0000-0000-0000-00000000000' || n)::uuid AS g,
                          CASE WHEN n % 2 = 0 THEN 'present' ELSE 'deleting' END AS s
                   FROM generate_series(1, 6) n) seeded",
        )
        .execute(&pool)
        .await
        .unwrap();
        let root = tempfile::tempdir().unwrap();
        let store = Store::local(root.path()).unwrap();
        let catalog = Catalog::new(pool, store, Default::default()).unwrap();
        let id = |n| Uuid::from_u128(n);
        let (found, next) = catalog
            .reclaimable_to(Some(id(1)), id(4), 10)
            .await
            .unwrap();
        assert_eq!((found, next), (vec![id(2), id(3), id(4)], None));
    }

    /// `count` present generations from `first` up, in ID order.
    async fn seed_present(pool: &PgPool, first: u128, count: u128) {
        for id in first..first + count {
            sqlx::query(
                "INSERT INTO fhost.generations
                     (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
                 VALUES ($1, 'private/' || $1::text, 'ordinary', 'present', $1,
                         clock_timestamp(), sha256($1::text::bytea), 1)",
            )
            .bind(Uuid::from_u128(id))
            .execute(pool)
            .await
            .unwrap();
        }
    }

    fn store_with(root: &std::path::Path, ids: impl IntoIterator<Item = u128>) -> Store {
        std::fs::create_dir_all(root.join("private")).unwrap();
        for id in ids {
            let file = format!("private/{}", Uuid::from_u128(id));
            std::fs::write(root.join(file), b"x").unwrap();
        }
        Store::local(root).unwrap()
    }

    /// The lost rows come first in the table and in ID order, right after one good file.
    /// Only a start between those two samples lost files alone, and no v4 UUID falls there.
    #[sqlx::test]
    async fn lost_files_do_not_stop_every_storage_check(pool: PgPool) {
        seed_present(&pool, 2, 5).await;
        seed_present(&pool, 1, 1).await;
        let high = u128::MAX / 2;
        seed_present(&pool, high, 5).await;
        let root = tempfile::tempdir().unwrap();
        let store = store_with(root.path(), [1].into_iter().chain(high..high + 5));
        let catalog = Catalog::new(pool, store, Default::default()).unwrap();
        for _ in 0..20 {
            assert_eq!(catalog.storage_holds_files().await, Ok(true));
        }
    }

    #[sqlx::test]
    async fn a_start_past_every_file_still_samples(pool: PgPool) {
        seed_present(&pool, 1, 3).await;
        let root = tempfile::tempdir().unwrap();
        let store = store_with(root.path(), []);
        let catalog = Catalog::new(pool, store, Default::default()).unwrap();
        let past = Uuid::max();
        assert_eq!(catalog.storage_holds_files_from(past).await, Ok(false));
    }
}
