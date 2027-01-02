use std::{fmt, ops::Range, sync::Arc};

use sha2::{Digest, Sha256};
use sqlx::{
    Row,
    types::chrono::{DateTime, Utc},
};
use uuid::Uuid;

pub(crate) use super::facts::{DbFacts as PreviewDbFacts, decode_facts as decode_preview_facts};
use super::{
    Catalog, Error, Link, Staged,
    facts::{DbFacts, FileFacts, decode_facts},
};
use crate::names::short_kind;
use crate::storage::{ByteStream, StoreError};

pub struct Opened {
    pub link: Link,
    pub size: u64,
    pub stream: ByteStream,
}

/// Authorized link metadata pinned to a specific authoritative generation.
/// The generation identity stays private so callers never see storage keys or digests.
#[derive(Clone)]
pub struct Resolved {
    pub link: Link,
    pub canonical_name: String,
    pub size: u64,
    pub facts: FileFacts,
    pub cache_version: String,
    /// Of a PDF whose first page was drawn.
    pub pages: Option<u32>,
    /// The NSFW mode is `reject` and this is not media or could not be checked, so it has
    /// no score: other sites must not embed it.
    pub same_origin: bool,
    generation: Uuid,
}

impl Resolved {
    /// Keys process-local derivatives so that retiring a generation can drop them.
    /// Never shown to clients.
    pub fn generation(&self) -> Uuid {
        self.generation
    }
}

impl fmt::Debug for Resolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolved")
            .field("link", &self.link)
            .field("canonical_name", &self.canonical_name)
            .field("size", &self.size)
            .field("facts", &self.facts)
            .field("cache_version", &self.cache_version)
            .field("same_origin", &self.same_origin)
            .finish_non_exhaustive()
    }
}

fn validate_link_parts(id: &str, extension: &str) -> Result<(), Error> {
    if id.len() != 64
        || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || extension.contains(['/', '\0'])
    {
        return Err(Error::NotFound);
    }
    Ok(())
}

fn parse_path(path: &str) -> Result<(&str, &str), Error> {
    let id = path.get(..64).ok_or(Error::NotFound)?;
    let extension = &path[64..];
    validate_link_parts(id, extension)?;
    Ok((id, extension))
}

fn opaque_cache_version(
    id: &str,
    extension: &str,
    generation: Uuid,
    revision: Option<u32>,
) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    hasher.update(b"0x0-representation-v1\0");
    hasher.update((id.len() as u64).to_be_bytes());
    hasher.update(id.as_bytes());
    hasher.update((extension.len() as u64).to_be_bytes());
    hasher.update(extension.as_bytes());
    hasher.update(generation.as_bytes());
    match revision {
        Some(rev) => {
            hasher.update([1u8]);
            hasher.update(rev.to_be_bytes());
        }
        None => {
            hasher.update([0u8]);
        }
    }
    hasher
        .finalize()
        .into_iter()
        .flat_map(|b| {
            [
                HEX[(b >> 4) as usize] as char,
                HEX[(b & 15) as usize] as char,
            ]
        })
        .collect()
}

fn map_staged_error(error: StoreError) -> Error {
    // Missing staged bytes are a staged upload integrity failure, never a public 404.
    match error {
        StoreError::InvalidRange | StoreError::Absent | StoreError::Integrity => Error::Integrity,
        _ => Error::Unavailable,
    }
}

fn map_authorized_store_error(error: StoreError) -> Error {
    if error == StoreError::Absent {
        tracing::warn!("authorized generation missing in backing store");
    }
    match error {
        // The interval already fits catalog metadata. A backend range rejection is
        // an object inconsistency, not a client range error.
        StoreError::InvalidRange => Error::Integrity,
        other => other.into(),
    }
}

impl Catalog {
    /// Authorize an exact link path and pin its current generation without reading object bytes.
    pub async fn resolve(&self, path: &str) -> Result<Resolved, Error> {
        let (id, extension) = parse_path(path)?;
        self.authorize(id, extension).await
    }

    /// Keeps the page count of the PDF behind `link`.
    pub async fn save_pages(&self, link: &Link, pages: u32) -> Result<(), Error> {
        let pages = i32::try_from(pages).map_err(|_| Error::Input)?;
        sqlx::query(
            "UPDATE fhost.payloads SET pages = $2
             WHERE digest = (SELECT digest FROM fhost.links WHERE id = $1)
               AND pages IS DISTINCT FROM $2",
        )
        .bind(&link.id)
        .bind(pages)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Authorize the short link `<kind>/<code>`, as its long link.
    pub async fn resolve_short(&self, kind: &str, code: &str) -> Result<Resolved, Error> {
        let (id, extension): (String, String) =
            sqlx::query_as("SELECT id, extension FROM fhost.links WHERE short_code = $1")
                .bind(code)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(Error::NotFound)?;
        if kind != short_kind(&extension) {
            return Err(Error::NotFound);
        }
        self.authorize(&id, &extension).await
    }

    /// Re-authorize a resolved handle and verify backing object existence and size via HEAD.
    /// Re-checks database authorization after storage I/O so restrictions, expiry, or
    /// generation replacement landing during HEAD never leak cached or conditional success.
    pub async fn verify_resolved(&self, file: &Resolved) -> Result<(), Error> {
        let current = self.check_current(file).await?;
        let head_res = self.store.head_size(current.generation).await;
        let _ = self.check_current(file).await?;
        let actual_size = head_res.map_err(map_authorized_store_error)?;
        if actual_size != current.size {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    /// Re-authorize a resolved handle, require the same generation, and open the requested span.
    pub async fn open_resolved(
        &self,
        file: &Resolved,
        span: Option<Range<u64>>,
    ) -> Result<Opened, Error> {
        let current = self.check_current(file).await?;
        self.open_authorized(current, span).await
    }

    /// Authorize an exact link path and stream the requested byte span.
    pub async fn open(&self, path: &str, span: Option<Range<u64>>) -> Result<Opened, Error> {
        let current = self.resolve(path).await?;
        self.open_authorized(current, span).await
    }

    /// Stream a byte span from a known generation without resolving a public link.
    pub async fn open_generation(
        &self,
        generation: Uuid,
        span: Range<u64>,
    ) -> Result<ByteStream, Error> {
        if span.is_empty() {
            return Err(Error::Unsatisfiable { size: 0 });
        }
        self.store
            .range(generation, span)
            .await
            .map_err(map_authorized_store_error)
    }

    /// Stream verified bytes from an owned, still-leased staged upload.
    pub async fn staged_stream(&self, staged: &Staged) -> Result<ByteStream, Error> {
        if !Arc::ptr_eq(&self.origin, &staged.origin) {
            return Err(Error::Stale);
        }
        let alive: Option<bool> = sqlx::query_scalar(
            "SELECT lease_until > clock_timestamp()
             FROM fhost.generations
             WHERE generation = $1
               AND owner_token = $2
               AND digest = $3
               AND size = $4
               AND state = 'verified'
               AND zone = 'ordinary'",
        )
        .bind(staged.generation)
        .bind(staged.owner_token)
        .bind(staged.digest.as_slice())
        .bind(staged.size as i64)
        .fetch_optional(&self.pool)
        .await?;
        if alive != Some(true) {
            return Err(Error::Stale);
        }
        let actual_size = self
            .store
            .head_size(staged.generation)
            .await
            .map_err(map_staged_error)?;
        if actual_size != staged.size {
            return Err(Error::Integrity);
        }
        self.store
            .range(staged.generation, 0..staged.size)
            .await
            .map_err(map_staged_error)
    }

    async fn check_current(&self, file: &Resolved) -> Result<Resolved, Error> {
        validate_link_parts(&file.link.id, &file.link.extension)?;
        let current = self.authorize(&file.link.id, &file.link.extension).await?;
        if current.generation != file.generation {
            return Err(Error::NotFound);
        }
        if current.size != file.size {
            return Err(Error::Integrity);
        }
        Ok(current)
    }

    async fn open_authorized(
        &self,
        current: Resolved,
        span: Option<Range<u64>>,
    ) -> Result<Opened, Error> {
        let span = span.unwrap_or(0..current.size);
        if span.is_empty() || span.end > current.size {
            return Err(Error::Unsatisfiable { size: current.size });
        }
        // No database or cache locks are held across storage I/O or while streaming.
        // Re-check database authorization after opening the range and before returning
        // `Opened` (so headers are not emitted on restriction); once response bytes
        // are streamed to the client, bytes already sent cannot be recalled.
        let range_res = self.store.range(current.generation, span).await;
        let _ = self.check_current(&current).await?;
        let stream = range_res.map_err(map_authorized_store_error)?;
        Ok(Opened {
            link: current.link,
            size: current.size,
            stream,
        })
    }

    async fn authorize(&self, id: &str, extension: &str) -> Result<Resolved, Error> {
        // One database snapshot authorizes the path and pins its generation.
        // The read does not persist expiry or hold locks across storage I/O.
        let row = sqlx::query(
            "SELECT (
                        l.restricted
                        OR l.purged
                        OR p.blocked
                        OR EXISTS (
                            SELECT 1 FROM fhost.restrictions r
                            WHERE r.lifted_at IS NULL
                              AND ((r.scope = 'link' AND r.link_id = l.id)
                                OR (r.scope = 'digest' AND r.digest = p.digest))
                        )
                    ) AS restricted,
                    l.state = 'active' AND (l.expires_at IS NULL OR l.expires_at > clock_timestamp()) AS active,
                    l.expires_at,
                    l.canonical_name,
                    g.generation,
                    l.short_code,
                    p.pages,
                    p.size,
                    p.kind,
                    -- `CASE` asks what the content is only in `reject`; no policy is off.
                    CASE WHEN (SELECT mode FROM fhost.nsfw_policies
                               ORDER BY revision DESC LIMIT 1) = 'reject'
                        THEN NOT fhost.is_media_content(p.digest, l.extension)
                            OR EXISTS (SELECT 1 FROM fhost.media_scores s
                                WHERE s.digest = p.digest AND s.score IS NULL
                                    AND s.allowed_at IS NULL
                                    AND s.failure IN ('unsupported', 'limit', 'decoder'))
                        ELSE false
                    END AS same_origin,
                    gf.revision,
                    gf.byte_kind,
                    gf.byte_class,
                    gf.media_kind,
                    gf.media_width,
                    gf.media_height,
                    gf.media_duration_ms
             FROM fhost.links l
             JOIN fhost.payloads p USING (digest)
             LEFT JOIN fhost.generations g
                    ON g.digest = p.digest
                   AND g.generation = p.generation
                   AND g.state = 'present'
                   AND g.zone = 'ordinary'
             LEFT JOIN fhost.generation_facts gf
                    ON gf.generation = g.generation
             WHERE l.id = $1 AND l.extension = $2",
        )
        .bind(id)
        .bind(extension)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::NotFound)?;

        let restricted: bool = row.try_get("restricted")?;
        if restricted {
            return Err(Error::Restricted);
        }
        let active: bool = row.try_get("active")?;
        if !active {
            return Err(Error::NotFound);
        }
        let generation: Option<Uuid> = row.try_get("generation")?;
        let generation = generation.ok_or(Error::NotFound)?;
        let size: Option<i64> = row.try_get("size")?;
        let size = size
            .and_then(|s| u64::try_from(s).ok())
            .filter(|&s| s > 0)
            .ok_or(Error::Integrity)?;
        let coarse_kind: Option<String> = row.try_get("kind")?;
        let facts = decode_facts(
            coarse_kind.as_deref(),
            DbFacts {
                revision: row.try_get("revision")?,
                byte_kind: row.try_get("byte_kind")?,
                byte_class: row.try_get("byte_class")?,
                media_kind: row.try_get("media_kind")?,
                media_width: row.try_get("media_width")?,
                media_height: row.try_get("media_height")?,
                media_duration_ms: row.try_get("media_duration_ms")?,
            },
        )?;
        let expires_at: Option<DateTime<Utc>> = row.try_get("expires_at")?;
        let canonical_name: String = row.try_get("canonical_name")?;
        let cache_version = opaque_cache_version(id, extension, generation, facts.revision);
        Ok(Resolved {
            link: Link {
                id: id.to_owned(),
                extension: extension.to_owned(),
                expires_ms: expires_at.map(|at| at.timestamp_millis()),
                short_code: row.try_get("short_code")?,
            },
            canonical_name,
            size,
            facts,
            cache_version,
            pages: row
                .try_get::<Option<i32>, _>("pages")?
                .and_then(|pages| u32::try_from(pages).ok()),
            same_origin: row.try_get("same_origin")?,
            generation,
        })
    }
}
