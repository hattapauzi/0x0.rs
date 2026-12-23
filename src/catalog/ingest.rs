use std::time::Duration;

use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use tokio::time::timeout;
use uuid::Uuid;

use super::{Catalog, Error, Staged};
use crate::storage::{ByteStream, Writer};

const ABORT: Duration = Duration::from_secs(2);
const VERIFIED_LEASE_MS: i64 = 15 * 60 * 1000;
const SLICE_SIZE: usize = 8 * 1024 * 1024;

pub(super) fn stage_lease_ms(total: Duration) -> Option<i64> {
    let lease = total.checked_add(ABORT)?;
    std::time::Instant::now().checked_add(lease)?;
    // Round up so converting to database precision never shortens the lease.
    i64::try_from(lease.as_nanos().div_ceil(1_000_000)).ok()
}

impl Catalog {
    /// Reserve and verify a private object without making it visible.
    pub async fn stage(&self, mut input: ByteStream) -> Result<Staged, Error> {
        let generation = Uuid::new_v4();
        let owner_token = Uuid::new_v4();
        let mut writer = None;
        let result = timeout(
            self.limits.total,
            self.stage_inner(&mut input, &mut writer, generation, owner_token),
        )
        .await
        .unwrap_or(Err(Error::Timeout));
        if let Some(writer) = writer {
            let completion_attempted = writer.completion_attempted();
            let _ = timeout(ABORT, async {
                if writer.abort().await.is_ok() && !completion_attempted {
                    // A successful abort cannot rule out an already attempted completion.
                    sqlx::query(
                        "UPDATE fhost.generations SET sweep_pending = false
                         WHERE generation = $1 AND owner_token = $2 AND state = 'pending'",
                    )
                    .bind(generation)
                    .bind(owner_token)
                    .execute(&self.pool)
                    .await?;
                }
                Ok::<_, sqlx::Error>(())
            })
            .await;
        }
        result
    }

    async fn stage_inner(
        &self,
        input: &mut ByteStream,
        writer: &mut Option<Writer>,
        generation: Uuid,
        owner_token: Uuid,
    ) -> Result<Staged, Error> {
        // The committed row remains the recovery record even if an object operation
        // is canceled or completes after the caller stops waiting.
        sqlx::query(
            "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until)
             VALUES ($1, 'private/' || $1::uuid::text, 'ordinary', 'pending', $2,
                     clock_timestamp() + $3::bigint * interval '1 millisecond')",
        )
        .bind(generation)
        .bind(owner_token)
        .bind(self.stage_lease_ms)
        .execute(&self.pool)
        .await?;

        let writer_ref = writer.insert(self.store.begin(generation).await?);
        let mut size = 0u64;
        let mut hasher = Sha256::new();
        while let Some(mut chunk) = timeout(self.limits.idle, async {
            loop {
                match input.try_next().await? {
                    Some(chunk) if chunk.is_empty() => tokio::task::consume_budget().await,
                    next => return Ok::<_, crate::storage::StoreError>(next),
                }
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Input)?
        {
            size = size
                .checked_add(chunk.len() as u64)
                .filter(|size| *size <= self.limits.bytes)
                .ok_or(Error::TooLarge)?;
            while !chunk.is_empty() {
                // Give the deadline a polling point even for a ready in-memory stream.
                tokio::task::yield_now().await;
                let slice = chunk.split_to(chunk.len().min(SLICE_SIZE));
                hasher.update(&slice);
                writer_ref.push(slice).await?;
            }
        }
        if size == 0 {
            return Err(Error::Empty);
        }
        let staged = Staged {
            origin: self.origin.clone(),
            generation,
            owner_token,
            digest: hasher.finalize().into(),
            size,
        };
        writer_ref
            .finish_in_place(staged.size, staged.digest)
            .await?;
        *writer = None;
        self.mark_verified(&staged).await?;
        Ok(staged)
    }

    async fn mark_verified(&self, staged: &Staged) -> Result<(), Error> {
        // Test wall-clock expiry only after locking the matching reservation.
        let updated = sqlx::query(
            "WITH owned AS MATERIALIZED (
                 SELECT generation, lease_until FROM fhost.generations
                 WHERE generation = $1 AND owner_token = $2 AND state = 'pending' FOR UPDATE
             )
             UPDATE fhost.generations AS g SET state = 'verified', digest = $3, size = $4,
                 lease_until = clock_timestamp() + $5::bigint * interval '1 millisecond'
             FROM owned WHERE g.generation = owned.generation AND owned.lease_until > clock_timestamp()",
        )
        .bind(staged.generation)
        .bind(staged.owner_token)
        .bind(staged.digest.as_slice())
        .bind(staged.size as i64)
        .bind(VERIFIED_LEASE_MS)
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
