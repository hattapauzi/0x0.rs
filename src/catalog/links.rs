//! Retiring expired link rows. Bytes are reclaimed separately, in `cleanup`.

use sqlx::{
    Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};

use super::{Catalog, Error, attribution};

/// Locks the digests of `links` in byte order, then reads the clock that judges them.
async fn lock_digests(
    tx: &mut Transaction<'_, Postgres>,
    links: &[(String, Vec<u8>)],
) -> Result<(Vec<String>, DateTime<Utc>), sqlx::Error> {
    let digests: Vec<&[u8]> = links.iter().map(|(_, digest)| digest.as_slice()).collect();
    sqlx::query(
        "SELECT digest FROM fhost.payloads WHERE digest = ANY($1) ORDER BY digest FOR UPDATE",
    )
    .bind(&digests)
    .execute(&mut **tx)
    .await?;
    let now = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    Ok((links.iter().map(|(id, _)| id.clone()).collect(), now))
}

impl Catalog {
    /// Marks up to `batch` links past their expiry as expired. Lookup never depends on it.
    pub async fn expire_links(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        batch: u32,
    ) -> Result<u64, Error> {
        let picked: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, digest FROM fhost.links
             WHERE state = 'active' AND expires_at <= statement_timestamp()
             ORDER BY expires_at LIMIT $1",
        )
        .bind(i64::from(batch))
        .fetch_all(&mut **tx)
        .await?;
        if picked.is_empty() {
            return Ok(0);
        }
        let (ids, now) = lock_digests(tx, &picked).await?;
        let expired = sqlx::query(
            "UPDATE fhost.links SET state = 'expired'
             WHERE id = ANY($1) AND state = 'active' AND expires_at <= $2",
        )
        .bind(&ids)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        Ok(expired.rows_affected())
    }

    /// Deletes up to `batch` links that expired more than `days` ago, with their
    /// attribution. Purged links are kept, as is every link of content that was ever
    /// restricted or is under a hold.
    pub async fn forget_links(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        days: u32,
        batch: u32,
    ) -> Result<u64, Error> {
        let days = i32::try_from(days).map_err(|_| Error::InvalidPolicy)?;
        attribution::lock_attribution_tx(tx).await?;
        let picked: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, digest FROM fhost.links l
             WHERE state = 'expired' AND NOT purged AND NOT restricted
               AND expires_at < statement_timestamp() - make_interval(days => $1)
               AND NOT EXISTS (SELECT 1 FROM fhost.restrictions r WHERE r.digest = l.digest)
               AND NOT EXISTS (SELECT 1 FROM fhost.generations g
                               WHERE g.digest = l.digest AND g.hold_until > statement_timestamp())
             ORDER BY expires_at LIMIT $2",
        )
        .bind(days)
        .bind(i64::from(batch))
        .fetch_all(&mut **tx)
        .await?;
        if picked.is_empty() {
            return Ok(0);
        }
        let (ids, now) = lock_digests(tx, &picked).await?;
        // Its own statement, so it sees what was committed while the locks were awaited.
        let forgotten = sqlx::query(
            "DELETE FROM fhost.links l
             WHERE id = ANY($1) AND state = 'expired' AND NOT purged AND NOT restricted
               AND expires_at < $2 - make_interval(days => $3)
               AND NOT EXISTS (SELECT 1 FROM fhost.restrictions r WHERE r.digest = l.digest)
               AND NOT EXISTS (SELECT 1 FROM fhost.generations g
                               WHERE g.digest = l.digest AND g.hold_until > $2)",
        )
        .bind(&ids)
        .bind(now)
        .bind(days)
        .execute(&mut **tx)
        .await?;
        Ok(forgotten.rows_affected())
    }
}
