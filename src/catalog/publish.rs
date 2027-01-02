use std::{borrow::Borrow, sync::Arc};

use sqlx::{
    Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use uuid::Uuid;

use super::{
    Catalog, Error, Staged,
    attribution::{self, UploadContext},
    cleanup::{DELETE_LEASE_SECONDS, DeleteClaim},
    facts::{FileFacts, encode_facts, verify_generation_facts},
    import::{ImportLink, Imported, insert_aliases_tx},
    nsfw, scan,
};
use crate::{
    names::{SHORT_CODE_LENGTH, is_prohibited_extension, is_short_code, short_kind},
    retention::{Retention, later},
    storage::StoreError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalName {
    basename: String,
    extension: String,
}

impl CanonicalName {
    /// Both parts must already be canonicalized by the trusted caller.
    pub fn new(basename: impl Into<String>, extension: impl Into<String>) -> Self {
        Self {
            basename: basename.into(),
            extension: extension.into(),
        }
    }

    pub fn basename(&self) -> &str {
        &self.basename
    }

    pub fn extension(&self) -> &str {
        &self.extension
    }
}

/// Classification supplied by trusted callers from the bytes, not the filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteKind {
    Text,
    Binary,
}

impl ByteKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Binary => "binary",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub id: String,
    pub extension: String,
    pub expires_ms: Option<i64>,
    /// Absent from older and imported links, until the same file is uploaded again.
    pub short_code: Option<String>,
}

impl Link {
    /// `<type>/<code>`, or `<id><ext>` of a link without a code.
    pub fn short_name(&self) -> String {
        match &self.short_code {
            Some(code) => format!("{}/{code}", short_kind(&self.extension)),
            None => format!("{}{}", self.id, self.extension),
        }
    }
}

const ATTEMPTS: usize = 8;

/// Which link a publication may give.
#[derive(Clone, Copy)]
enum Target<'a> {
    /// A random ID, or the one that has this file already, which may then live longer.
    New(Retention),
    /// The ID and expiry of a link that exists elsewhere. Nothing here is extended.
    Import(&'a ImportLink),
}

pub(super) async fn lock_digest(
    tx: &mut Transaction<'_, Postgres>,
    digest: [u8; 32],
) -> Result<(), Error> {
    let subject_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.payloads (digest, subject_id) VALUES ($1, $2)
         ON CONFLICT (digest) DO NOTHING",
    )
    .bind(digest.as_slice())
    .bind(subject_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("SELECT digest FROM fhost.payloads WHERE digest = $1 FOR UPDATE")
        .bind(digest.as_slice())
        .fetch_one(&mut **tx)
        .await?;
    Ok(())
}

impl Catalog {
    pub async fn publish(
        &self,
        staged: Staged,
        name: CanonicalName,
        kind: ByteKind,
        policy: Retention,
    ) -> Result<Link, Error> {
        self.publish_with_facts(&staged, name, kind, Target::New(policy), None, None)
            .await
            .map(|(link, _)| link)
    }

    /// Publish an inspected upload as the imported `link`, with its ID, expiry and aliases.
    ///
    /// A link or alias that has the ID already is left alone. A file that another link has
    /// under this name keeps that link, and the ID becomes an alias of it. Refusals are
    /// those of an upload; after [`Error::Unscanned`] the same `staged` may be tried again.
    pub async fn publish_import(
        &self,
        staged: &Staged,
        name: CanonicalName,
        facts: FileFacts,
        link: &ImportLink,
    ) -> Result<Imported, Error> {
        self.publish_inspected_inner(staged, name, facts, Target::Import(link), None)
            .await
            .map(|(_, imported)| imported)
    }

    /// Publish a staged upload using inspected [`FileFacts`] verified for that exact generation.
    ///
    /// Rejects legacy or malformed facts, prohibited extensions (defense in depth),
    /// and facts that do not match the row persisted in `fhost.generation_facts` for
    /// `staged`'s generation. On deduplication, the winning generation's facts are
    /// preserved and never overwritten; only a missing media result is filled in, from
    /// an upload whose revision, byte kind and byte class match.
    pub async fn publish_inspected(
        &self,
        staged: Staged,
        name: CanonicalName,
        facts: FileFacts,
        policy: Retention,
    ) -> Result<Link, Error> {
        self.publish_inspected_inner(&staged, name, facts, Target::New(policy), None)
            .await
            .map(|(link, _)| link)
    }

    /// Publish a public HTTP upload with server-derived client attribution and network ban checks.
    /// Takes a borrow too, for a caller that checks again and retries after
    /// [`Error::Unscanned`].
    pub async fn publish_upload(
        &self,
        staged: impl Borrow<Staged>,
        name: CanonicalName,
        facts: FileFacts,
        policy: Retention,
        context: UploadContext,
    ) -> Result<Link, Error> {
        if context.attribution_days > attribution::MAX_CATALOG_ATTRIBUTION_DAYS {
            return Err(Error::InvalidPolicy);
        }
        let target = Target::New(policy);
        self.publish_inspected_inner(staged.borrow(), name, facts, target, Some(context))
            .await
            .map(|(link, _)| link)
    }

    async fn publish_inspected_inner(
        &self,
        staged: &Staged,
        name: CanonicalName,
        facts: FileFacts,
        target: Target<'_>,
        context: Option<UploadContext>,
    ) -> Result<(Link, Imported), Error> {
        if !Arc::ptr_eq(&self.origin, &staged.origin) {
            return Err(Error::Stale);
        }
        if facts.is_legacy() || is_prohibited_extension(&name.extension) {
            return Err(Error::Input);
        }
        encode_facts(&facts)?;
        self.publish_with_facts(staged, name, facts.kind, target, Some(&facts), context)
            .await
    }

    async fn publish_with_facts(
        &self,
        staged: &Staged,
        name: CanonicalName,
        kind: ByteKind,
        target: Target<'_>,
        expected_facts: Option<&FileFacts>,
        context: Option<UploadContext>,
    ) -> Result<(Link, Imported), Error> {
        if !Arc::ptr_eq(&self.origin, &staged.origin) {
            return Err(Error::Stale);
        }
        for _ in 0..ATTEMPTS {
            match self
                .publish_attempt(staged, &name, kind, target, expected_facts, context)
                .await
            {
                Err(Error::Conflict) => continue,
                result => return result,
            }
        }
        Err(Error::Conflict)
    }

    async fn publish_attempt(
        &self,
        staged: &Staged,
        name: &CanonicalName,
        kind: ByteKind,
        target: Target<'_>,
        expected_facts: Option<&FileFacts>,
        context: Option<UploadContext>,
    ) -> Result<(Link, Imported), Error> {
        let digest = staged.digest.as_slice();
        let size = staged.size as i64;
        let observed = sqlx::query_scalar::<_, Uuid>(
            "SELECT generation FROM fhost.payloads JOIN fhost.generations USING (digest, generation)
             WHERE digest = $1 AND state = 'present' AND zone = 'ordinary'",
        ).bind(digest).fetch_optional(&self.pool).await?;
        let existing = match observed {
            Some(generation) => self.verify_for_publish(generation, staged).await,
            None => Err(StoreError::Absent),
        };
        let use_candidate = existing == Err(StoreError::Absent);
        let storage_check = if use_candidate {
            self.verify_for_publish(staged.generation, staged).await
        } else {
            existing
        };

        let mut tx = self.pool.begin().await?;
        if let Some(ctx) = context {
            attribution::check_ban_tx(&mut tx, ctx.client).await?;
        }
        // Before the digest, so the trigger on links does not take it out of order.
        let required = scan::lock_policy_tx(&mut tx)
            .await?
            .filter(|policy| policy.virus);
        lock_digest(&mut tx, staged.digest).await?;
        let record = match required {
            Some(_) => scan::lock_record_tx(&mut tx, staged.digest).await?,
            None => None,
        };
        let restricted: bool = sqlx::query_scalar(
            "WITH name_scope AS (
                 SELECT restricted FROM fhost.links WHERE digest = $1 AND extension = $2
                 AND canonical_name = $3 AND (state = 'active' OR restricted) FOR UPDATE
             )
             SELECT COALESCE((SELECT bool_or(restricted) FROM name_scope), false)
                 OR EXISTS (
                     SELECT 1 FROM fhost.restrictions r
                     WHERE r.digest = $1
                       AND r.extension = $2
                       AND r.canonical_name = $3
                       AND r.scope = 'link'
                       AND r.lifted_at IS NULL
                 )",
        )
        .bind(digest)
        .bind(&name.extension)
        .bind(&name.basename)
        .fetch_one(&mut *tx)
        .await?;
        let (blocked_flag, saved_size, authoritative): (bool, Option<i64>, Option<Uuid>) =
            sqlx::query_as(
                "SELECT blocked, size, generation FROM fhost.payloads WHERE digest = $1",
            )
            .bind(digest)
            .fetch_one(&mut *tx)
            .await?;
        let blocked_row: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM fhost.restrictions r
                 WHERE r.digest = $1 AND r.scope = 'digest' AND r.lifted_at IS NULL
             )",
        )
        .bind(digest)
        .fetch_one(&mut *tx)
        .await?;
        let blocked = blocked_flag || blocked_row;
        let current = if let Some(generation) = authoritative {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT generation FROM fhost.generations
                 WHERE generation = $1 AND state = 'present' AND zone = 'ordinary' FOR UPDATE",
            )
            .bind(generation)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            None
        };
        let lease: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT lease_until FROM fhost.generations WHERE generation = $1 AND owner_token = $2
             AND digest = $3 AND size = $4 AND state = 'verified' AND zone = 'ordinary' FOR UPDATE",
        )
        .bind(staged.generation)
        .bind(staged.owner_token)
        .bind(digest)
        .bind(size)
        .fetch_optional(&mut *tx)
        .await?;
        // A lock waiter must not evaluate leases or link expiry using transaction time.
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;
        let stale = lease.is_none_or(|lease| lease <= now);
        // A link that is here already is left alone, whatever became of it and its content.
        if let Target::Import(link) = target
            && !stale
        {
            let row: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT digest FROM fhost.links WHERE id = $1")
                    .bind(&link.id)
                    .fetch_optional(&mut *tx)
                    .await?;
            let present = match row {
                Some(other) if other != digest => return Err(Error::Integrity),
                Some(_) => true,
                None => is_alias_tx(&mut tx, &link.id, &name.extension).await?,
            };
            if present {
                if blocked {
                    self.discard_refused(tx, staged, now).await;
                    return Ok((unwritten(link, name), Imported::Present));
                }
                return leave_unpublished(tx, staged, now, link, name, Imported::Present).await;
            }
        }
        if blocked {
            // Blocked bytes must not stay behind, whichever way the upload is refused.
            self.discard_refused(tx, staged, now).await;
            return Err(if stale {
                Error::Stale
            } else {
                Error::Restricted
            });
        }
        if stale {
            return Err(Error::Stale);
        }
        if let Some(expected) = expected_facts {
            verify_generation_facts(&mut tx, staged.generation, expected).await?;
        }
        if restricted {
            return Err(Error::Restricted);
        }
        if saved_size.is_some_and(|saved_size| saved_size != size) {
            return Err(Error::Integrity);
        }
        if current != observed {
            return Err(Error::Conflict);
        }
        storage_check.map_err(|err| match err {
            StoreError::Integrity | StoreError::Absent | StoreError::InvalidRange => {
                Error::Integrity
            }
            _ => Error::Unavailable,
        })?;
        // Every way to a link passes here, new, revived, extended or with other bytes.
        // Engine and signatures were judged by `ensure_scanned` moments before.
        if let Some(rule) = required {
            match record {
                Some(record) if record.infected() => return Err(Error::Restricted),
                Some(record) if record.usable(rule, now) => {}
                _ => return Err(Error::Unscanned),
            }
        }
        if !nsfw::passes_tx(&mut tx, staged.digest, &name.extension).await? {
            return Err(Error::Unscanned);
        }
        let deadline = match target {
            Target::New(policy) => policy
                .deadline(now.timestamp_millis(), staged.size, self.limits.bytes)
                .map_err(|_| Error::InvalidPolicy)?,
            // Also one that no date can hold.
            Target::Import(link) => {
                if DateTime::from_timestamp_millis(link.expires_ms).is_none_or(|at| at <= now) {
                    return leave_unpublished(tx, staged, now, link, name, Imported::Expired).await;
                }
                Some(link.expires_ms)
            }
        };

        sqlx::query(
            "UPDATE fhost.links SET state = 'expired' WHERE digest = $1 AND extension = $2
             AND canonical_name = $3 AND state = 'active' AND expires_at <= $4",
        )
        .bind(digest)
        .bind(&name.extension)
        .bind(&name.basename)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if use_candidate {
            if let Some(missing) = current {
                mark_deleting(&mut tx, missing, now).await?;
            }
            sqlx::query("UPDATE fhost.generations SET state = 'present' WHERE generation = $1")
                .bind(staged.generation)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE fhost.payloads SET generation = $2, size = $3, kind = COALESCE(kind, $4) WHERE digest = $1")
                .bind(digest).bind(staged.generation).bind(size).bind(kind.as_str()).execute(&mut *tx).await?;
        } else {
            // The winner may have skipped or failed media validation that this upload passed.
            if let Some(winner) = current
                && expected_facts.is_some_and(|facts| facts.media.is_some())
            {
                sqlx::query(
                    "UPDATE fhost.generation_facts w SET media_kind = s.media_kind,
                         media_width = s.media_width, media_height = s.media_height,
                         media_duration_ms = s.media_duration_ms
                     FROM fhost.generation_facts s
                     WHERE w.generation = $1 AND s.generation = $2 AND w.media_kind IS NULL
                       AND (w.revision, w.byte_kind, w.byte_class)
                         = (s.revision, s.byte_kind, s.byte_class)",
                )
                .bind(winner)
                .bind(staged.generation)
                .execute(&mut *tx)
                .await?;
            }
            mark_deleting(&mut tx, staged.generation, now).await?;
        }

        let alias: Option<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT id, expires_at FROM fhost.links WHERE digest = $1 AND extension = $2
             AND canonical_name = $3 AND state = 'active'",
        )
        .bind(digest)
        .bind(&name.extension)
        .bind(&name.basename)
        .fetch_optional(&mut *tx)
        .await?;
        let (id, expires_ms) = if let Some((id, expires)) = alias {
            let previous = expires.map(|expires| expires.timestamp_millis());
            // An import never moves the expiry of a link that is here.
            let expires_ms = match target {
                Target::New(_) => later(previous, deadline),
                Target::Import(_) => previous,
            };
            if expires_ms != previous {
                sqlx::query("UPDATE fhost.links SET expires_at = $2 WHERE id = $1")
                    .bind(&id)
                    .bind(timestamp(expires_ms)?)
                    .execute(&mut *tx)
                    .await?;
            }
            (id, expires_ms)
        } else {
            let id = match target {
                Target::New(_) => random_id()?,
                Target::Import(link) => link.id.clone(),
            };
            let subject_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO fhost.links (id, subject_id, digest, extension, canonical_name, state, expires_at)
                 VALUES ($1, $2, $3, $4, $5, 'active', $6)",
            )
            .bind(&id)
            .bind(subject_id)
            .bind(digest)
            .bind(&name.extension)
            .bind(&name.basename)
            .bind(timestamp(deadline)?)
            .execute(&mut *tx)
            .await?;
            if let Some(ctx) = context {
                attribution::record_creator_tx(&mut tx, &id, ctx.client, ctx.attribution_days, now)
                    .await?;
            }
            (id, deadline)
        };
        let short_code = match target {
            Target::New(_) => Some(short_code_tx(&mut tx, &id).await?),
            Target::Import(_) => None,
        };
        let imported = match target {
            Target::Import(link) => {
                insert_aliases_tx(&mut tx, &id, &name.extension, &link.aliases).await?;
                if id == link.id {
                    Imported::Published
                } else {
                    let old = std::slice::from_ref(&link.id);
                    insert_aliases_tx(&mut tx, &id, &name.extension, old).await?;
                    Imported::Aliased
                }
            }
            Target::New(_) => Imported::Published,
        };
        // A copy that was there already may never have been scored.
        if !use_candidate {
            nsfw::note_unscored_tx(&mut tx, staged.digest).await?;
        }
        tx.commit().await?;
        let link = Link {
            id,
            extension: name.extension.clone(),
            expires_ms,
            short_code,
        };
        Ok((link, imported))
    }

    /// Deletes this upload's own staged copy at once. Best effort, as below.
    pub(super) async fn discard_staged(&self, staged: &Staged) {
        let locked = async {
            let mut tx = self.pool.begin().await?;
            lock_digest(&mut tx, staged.digest).await?;
            let now = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await?;
            Ok::<_, Error>((tx, now))
        }
        .await;
        match locked {
            Ok((tx, now)) => self.discard_refused(tx, staged, now).await,
            Err(_) => tracing::warn!("refused upload was not claimed for deletion"),
        }
    }

    /// Claims the refused staged generation under the digest lock, then deletes it outside
    /// SQL. Best effort: the refusal stands, and the generation stays claimable.
    async fn discard_refused(
        &self,
        mut tx: Transaction<'_, Postgres>,
        staged: &Staged,
        now: DateTime<Utc>,
    ) {
        let claimed = async {
            let token = Uuid::new_v4();
            let key: Option<String> = sqlx::query_scalar(
                "UPDATE fhost.generations SET state = 'deleting', delete_token = $4,
                     lease_until = $5 + $6::bigint * interval '1 second'
                 WHERE generation = $1 AND owner_token = $2 AND digest = $3
                   AND state IN ('verified', 'deleting')
                 RETURNING storage_key",
            )
            .bind(staged.generation)
            .bind(staged.owner_token)
            .bind(staged.digest.as_slice())
            .bind(token)
            .bind(now)
            .bind(DELETE_LEASE_SECONDS)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok::<_, Error>(key.map(|key| DeleteClaim {
                generation: staged.generation,
                key,
                token,
            }))
        }
        .await;
        match claimed {
            Ok(Some(claim)) => {
                if self.delete_claimed(claim).await.is_err() {
                    tracing::warn!("refused upload was not released; its claim will lapse");
                }
            }
            Ok(None) => {}
            Err(_) => tracing::warn!("refused upload was not claimed for deletion"),
        }
    }

    async fn verify_for_publish(
        &self,
        generation: Uuid,
        staged: &Staged,
    ) -> Result<(), StoreError> {
        tokio::time::timeout(
            self.limits.total,
            self.store.verify(generation, staged.size, staged.digest),
        )
        .await
        .unwrap_or(Err(StoreError::Unavailable))
    }
}

/// The short code of the link `id`, which gets one if it has none.
async fn short_code_tx(tx: &mut Transaction<'_, Postgres>, id: &str) -> Result<String, Error> {
    Ok(sqlx::query_scalar(
        "UPDATE fhost.links SET short_code = COALESCE(short_code, $2) WHERE id = $1
         RETURNING short_code",
    )
    .bind(id)
    .bind(random_short_code()?)
    .fetch_one(&mut **tx)
    .await?)
}

async fn is_alias_tx(
    tx: &mut Transaction<'_, Postgres>,
    alias: &str,
    extension: &str,
) -> Result<bool, Error> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM fhost.link_aliases WHERE alias = $1 AND extension = $2)",
    )
    .bind(alias)
    .bind(extension)
    .fetch_one(&mut **tx)
    .await?)
}

/// Ends an import that gives no link: the staged copy goes to the ordinary cleanup.
async fn leave_unpublished(
    mut tx: Transaction<'_, Postgres>,
    staged: &Staged,
    now: DateTime<Utc>,
    link: &ImportLink,
    name: &CanonicalName,
    imported: Imported,
) -> Result<(Link, Imported), Error> {
    mark_deleting(&mut tx, staged.generation, now).await?;
    tx.commit().await?;
    Ok((unwritten(link, name), imported))
}

/// Stands where the link of a publication would, for an import that wrote none.
fn unwritten(link: &ImportLink, name: &CanonicalName) -> Link {
    Link {
        id: link.id.clone(),
        extension: name.extension.clone(),
        expires_ms: None,
        short_code: None,
    }
}

async fn mark_deleting(
    tx: &mut Transaction<'_, Postgres>,
    generation: Uuid,
    now: DateTime<Utc>,
) -> Result<(), Error> {
    // Keep the immutable key and generation row as the durable cleanup record.
    sqlx::query(
        "UPDATE fhost.generations SET state = 'deleting', lease_until = $2 WHERE generation = $1",
    )
    .bind(generation)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn timestamp(ms: Option<i64>) -> Result<Option<DateTime<Utc>>, Error> {
    ms.map(|ms| DateTime::from_timestamp_millis(ms).ok_or(Error::InvalidPolicy))
        .transpose()
}

fn random_short_code() -> Result<String, Error> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    loop {
        let mut bytes = [0u8; SHORT_CODE_LENGTH];
        getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
        let code: String = bytes
            .iter()
            .map(|b| ALPHABET[(b & 63) as usize] as char)
            .collect();
        // Drawn again rather than mended, so that every code is as likely.
        if is_short_code(&code) {
            return Ok(code);
        }
    }
}

fn random_id() -> Result<String, Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(bytes
        .into_iter()
        .flat_map(|b| {
            [
                HEX[(b >> 4) as usize] as char,
                HEX[(b & 15) as usize] as char,
            ]
        })
        .collect())
}
