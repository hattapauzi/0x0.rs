use std::sync::Arc;

use sqlx::types::chrono::{DateTime, Utc};

use super::{ByteKind, Catalog, Error, Staged};

/// Validated byte classification derived from verified file bytes, never caller MIME.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteClass {
    /// Legacy v0.2 record lacking validated facts; always download-only.
    Legacy(ByteKind),
    /// Validated plain text derived from verified bytes.
    Text,
    /// Validated binary bytes without a more specific structured format.
    Binary,
    /// Validated structured format token derived from verified bytes.
    Format(String),
}

/// Optional validated media metadata derived from verified bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaFacts {
    Image {
        width: u32,
        height: u32,
    },
    Video {
        width: u32,
        height: u32,
        duration_ms: Option<u64>,
    },
    Audio {
        duration_ms: Option<u64>,
    },
}

/// Metadata derived from verified bytes for a specific generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFacts {
    pub kind: ByteKind,
    pub class: ByteClass,
    /// Validation revision (`>= 1`) when backed by `fhost.generation_facts`,
    /// or `None` for legacy v0.2 records carrying only coarse `payloads.kind`.
    pub revision: Option<u32>,
    pub media: Option<MediaFacts>,
}

impl FileFacts {
    pub fn legacy(kind: ByteKind) -> Self {
        Self {
            kind,
            class: ByteClass::Legacy(kind),
            revision: None,
            media: None,
        }
    }

    pub fn is_legacy(&self) -> bool {
        self.revision.is_none() || matches!(self.class, ByteClass::Legacy(_))
    }

    /// Returns `true` when facts alone cannot establish safe inline presentation.
    /// Note that `ByteClass::Format(_)` still requires an explicit HTTP inline
    /// allowlist; no byte signature alone permits inline display.
    pub fn download_only(&self) -> bool {
        self.is_legacy() || matches!(self.class, ByteClass::Binary)
    }
}

pub(super) struct EncodedFacts<'a> {
    revision: i32,
    byte_kind: &'static str,
    byte_class: &'a str,
    media_kind: Option<&'static str>,
    media_width: Option<i32>,
    media_height: Option<i32>,
    media_duration_ms: Option<i64>,
}

pub(crate) struct DbFacts {
    pub revision: Option<i32>,
    pub byte_kind: Option<String>,
    pub byte_class: Option<String>,
    pub media_kind: Option<String>,
    pub media_width: Option<i32>,
    pub media_height: Option<i32>,
    pub media_duration_ms: Option<i64>,
}

fn is_valid_format_token(token: &str) -> bool {
    if token.is_empty() || token.len() > 64 || matches!(token, "legacy" | "text" | "binary") {
        return false;
    }
    let mut bytes = token.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'0'..=b'9'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

pub(super) fn encode_facts(facts: &FileFacts) -> Result<EncodedFacts<'_>, Error> {
    let revision = facts
        .revision
        .filter(|&rev| rev > 0)
        .and_then(|rev| i32::try_from(rev).ok())
        .ok_or(Error::Input)?;
    let byte_class = match &facts.class {
        ByteClass::Legacy(_) => return Err(Error::Input),
        ByteClass::Text => {
            if facts.kind != ByteKind::Text || facts.media.is_some() {
                return Err(Error::Input);
            }
            "text"
        }
        ByteClass::Binary => {
            if facts.kind != ByteKind::Binary {
                return Err(Error::Input);
            }
            "binary"
        }
        ByteClass::Format(token) => {
            if !is_valid_format_token(token) {
                return Err(Error::Input);
            }
            token.as_str()
        }
    };
    let (media_kind, media_width, media_height, media_duration_ms) = match facts.media {
        None => (None, None, None, None),
        Some(MediaFacts::Image { width, height }) => {
            let width = i32::try_from(width)
                .ok()
                .filter(|&w| w > 0)
                .ok_or(Error::Input)?;
            let height = i32::try_from(height)
                .ok()
                .filter(|&h| h > 0)
                .ok_or(Error::Input)?;
            (Some("image"), Some(width), Some(height), None)
        }
        Some(MediaFacts::Video {
            width,
            height,
            duration_ms,
        }) => {
            let width = i32::try_from(width)
                .ok()
                .filter(|&w| w > 0)
                .ok_or(Error::Input)?;
            let height = i32::try_from(height)
                .ok()
                .filter(|&h| h > 0)
                .ok_or(Error::Input)?;
            let duration_ms = duration_ms
                .map(|ms| i64::try_from(ms).map_err(|_| Error::Input))
                .transpose()?;
            (Some("video"), Some(width), Some(height), duration_ms)
        }
        Some(MediaFacts::Audio { duration_ms }) => {
            let duration_ms = duration_ms
                .map(|ms| i64::try_from(ms).map_err(|_| Error::Input))
                .transpose()?;
            (Some("audio"), None, None, duration_ms)
        }
    };
    Ok(EncodedFacts {
        revision,
        byte_kind: facts.kind.as_str(),
        byte_class,
        media_kind,
        media_width,
        media_height,
        media_duration_ms,
    })
}

fn parse_byte_kind(value: &str) -> Result<ByteKind, Error> {
    match value {
        "text" => Ok(ByteKind::Text),
        "binary" => Ok(ByteKind::Binary),
        _ => Err(Error::Integrity),
    }
}

pub(crate) fn decode_facts(coarse_kind: Option<&str>, db: DbFacts) -> Result<FileFacts, Error> {
    let Some(revision) = db.revision else {
        let kind = parse_byte_kind(coarse_kind.ok_or(Error::Integrity)?)?;
        return Ok(FileFacts::legacy(kind));
    };
    let revision = u32::try_from(revision)
        .ok()
        .filter(|&rev| rev > 0)
        .ok_or(Error::Integrity)?;
    let kind = parse_byte_kind(db.byte_kind.as_deref().ok_or(Error::Integrity)?)?;
    let class = match db.byte_class.as_deref().ok_or(Error::Integrity)? {
        "text" if kind == ByteKind::Text => ByteClass::Text,
        "binary" if kind == ByteKind::Binary => ByteClass::Binary,
        token if is_valid_format_token(token) => ByteClass::Format(token.to_owned()),
        _ => return Err(Error::Integrity),
    };
    let media = match db.media_kind.as_deref() {
        None => {
            if db.media_width.is_some()
                || db.media_height.is_some()
                || db.media_duration_ms.is_some()
            {
                return Err(Error::Integrity);
            }
            None
        }
        Some("image") => {
            if db.media_duration_ms.is_some() {
                return Err(Error::Integrity);
            }
            let width = db
                .media_width
                .and_then(|w| u32::try_from(w).ok())
                .filter(|&w| w > 0)
                .ok_or(Error::Integrity)?;
            let height = db
                .media_height
                .and_then(|h| u32::try_from(h).ok())
                .filter(|&h| h > 0)
                .ok_or(Error::Integrity)?;
            Some(MediaFacts::Image { width, height })
        }
        Some("video") => {
            let width = db
                .media_width
                .and_then(|w| u32::try_from(w).ok())
                .filter(|&w| w > 0)
                .ok_or(Error::Integrity)?;
            let height = db
                .media_height
                .and_then(|h| u32::try_from(h).ok())
                .filter(|&h| h > 0)
                .ok_or(Error::Integrity)?;
            let duration_ms = db
                .media_duration_ms
                .map(|ms| u64::try_from(ms).map_err(|_| Error::Integrity))
                .transpose()?;
            Some(MediaFacts::Video {
                width,
                height,
                duration_ms,
            })
        }
        Some("audio") => {
            if db.media_width.is_some() || db.media_height.is_some() {
                return Err(Error::Integrity);
            }
            let duration_ms = db
                .media_duration_ms
                .map(|ms| u64::try_from(ms).map_err(|_| Error::Integrity))
                .transpose()?;
            Some(MediaFacts::Audio { duration_ms })
        }
        Some(_) => return Err(Error::Integrity),
    };
    if matches!(class, ByteClass::Text) && media.is_some() {
        return Err(Error::Integrity);
    }
    Ok(FileFacts {
        kind,
        class,
        revision: Some(revision),
        media,
    })
}

impl Catalog {
    /// Persist validated facts derived from the staged upload's verified bytes
    /// under the active owner fence.
    pub async fn save_staged_facts(&self, staged: &Staged, facts: &FileFacts) -> Result<(), Error> {
        if !Arc::ptr_eq(&self.origin, &staged.origin) {
            return Err(Error::Stale);
        }
        let encoded = encode_facts(facts)?;
        let mut tx = self.pool.begin().await?;
        let lease: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT lease_until FROM fhost.generations
             WHERE generation = $1
               AND owner_token = $2
               AND digest = $3
               AND size = $4
               AND state = 'verified'
               AND zone = 'ordinary'
             FOR UPDATE",
        )
        .bind(staged.generation)
        .bind(staged.owner_token)
        .bind(staged.digest.as_slice())
        .bind(staged.size as i64)
        .fetch_optional(&mut *tx)
        .await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;
        if lease.is_none_or(|lease| lease <= now) {
            return Err(Error::Stale);
        }
        let existing_revision: Option<i32> = sqlx::query_scalar(
            "SELECT revision FROM fhost.generation_facts WHERE generation = $1 FOR UPDATE",
        )
        .bind(staged.generation)
        .fetch_optional(&mut *tx)
        .await?;
        if existing_revision.is_some_and(|existing| existing > encoded.revision) {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "INSERT INTO fhost.generation_facts (
                 generation, revision, byte_kind, byte_class,
                 media_kind, media_width, media_height, media_duration_ms
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (generation) DO UPDATE SET
                 revision = EXCLUDED.revision,
                 byte_kind = EXCLUDED.byte_kind,
                 byte_class = EXCLUDED.byte_class,
                 media_kind = EXCLUDED.media_kind,
                 media_width = EXCLUDED.media_width,
                 media_height = EXCLUDED.media_height,
                 media_duration_ms = EXCLUDED.media_duration_ms",
        )
        .bind(staged.generation)
        .bind(encoded.revision)
        .bind(encoded.byte_kind)
        .bind(encoded.byte_class)
        .bind(encoded.media_kind)
        .bind(encoded.media_width)
        .bind(encoded.media_height)
        .bind(encoded.media_duration_ms)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

pub(super) async fn verify_generation_facts(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    generation: uuid::Uuid,
    expected: &FileFacts,
) -> Result<(), Error> {
    use sqlx::Row;

    let row = sqlx::query(
        "SELECT revision, byte_kind, byte_class, media_kind, media_width, media_height, media_duration_ms
         FROM fhost.generation_facts
         WHERE generation = $1
         FOR SHARE",
    )
    .bind(generation)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::Input)?;
    let actual = decode_facts(
        None,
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
    if actual != *expected {
        return Err(Error::Input);
    }
    Ok(())
}
