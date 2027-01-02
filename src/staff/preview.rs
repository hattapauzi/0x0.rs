//! Safe staff previews for stored files.

use std::{fmt, io::Cursor, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use futures_util::TryStreamExt;
use image::{
    ColorType, ImageBuffer, ImageEncoder, ImageFormat, ImageReader, Limits, Rgb,
    codecs::jpeg::JpegEncoder,
    imageops::{self, FilterType},
};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::{
    io::AsyncReadExt,
    sync::Semaphore,
    time::{Instant, timeout},
};
use uuid::Uuid;

use super::{
    Permission, Principal, StaffError,
    audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
    sessions,
};
use crate::{
    catalog::{
        ByteClass, ByteKind, Catalog, Error as CatalogError, FileFacts, MediaFacts, PreviewDbFacts,
        decode_preview_facts,
    },
    media::{
        self, Background, MediaError, POSTER_SOURCE_DEADLINE, Pick, Pictures, Sampling,
        THUMBNAIL_SIDE,
        sandbox::{self, SandboxConfig},
    },
    storage::{Scratch, StoreError},
};

const TEXT_READ_DEADLINE: Duration = Duration::from_secs(30);
/// Tried in turn, until a picture is no larger than `PICTURE_BYTES`.
const JPEG_QUALITIES: [u8; 4] = [85, 60, 35, 10];
/// The terminal interface takes answers of 32 MiB, and there can be 26 pictures in Base64.
const PICTURE_BYTES: usize = 700_000;

/// Bounded, isolated preview generator for one server process.
#[derive(Clone)]
pub struct Previews {
    limit: usize,
    pictures: usize,
    text_bytes: usize,
    sandbox: SandboxConfig,
    slots: Arc<Semaphore>,
}

impl Previews {
    pub fn new(limit: usize, pictures: usize, text_bytes: usize, sandbox: SandboxConfig) -> Self {
        Self {
            limit,
            pictures,
            text_bytes,
            sandbox,
            slots: Arc::new(Semaphore::new(limit)),
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn sandbox(&self) -> &SandboxConfig {
        &self.sandbox
    }

    pub async fn preview(
        &self,
        catalog: &Catalog,
        principal: &Principal,
        subject: Uuid,
    ) -> Result<Preview, PreviewError> {
        if !principal.role().allows(Permission::Moderate) {
            return Err(PreviewError::Forbidden);
        }

        if self.limit == 0 {
            let mut tx = catalog
                .pool()
                .begin()
                .await
                .map_err(|_| PreviewError::Unavailable(1))?;
            let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
            if !role.allows(Permission::Moderate) {
                return Err(PreviewError::Forbidden);
            }
            return Err(PreviewError::NoPreview(NoPreviewReason::Disabled));
        }

        let _permit = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| PreviewError::Unavailable(1))?;

        let target = self
            .prepare_and_audit(catalog.pool(), principal, subject)
            .await?;

        match &target.kind {
            PreviewKind::Text => {
                let take = target.size.min(self.text_bytes as u64);
                let truncated = target.size > take;
                let mut stream = catalog
                    .open_generation(target.generation, 0..take)
                    .await
                    .map_err(|_| PreviewError::Unavailable(1))?;
                let deadline = Instant::now() + TEXT_READ_DEADLINE;
                let mut bytes = Vec::with_capacity(take as usize);
                loop {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|d| !d.is_zero())
                        .ok_or(PreviewError::Unavailable(1))?;
                    let next = timeout(remaining, stream.try_next())
                        .await
                        .map_err(|_| PreviewError::Unavailable(1))?;
                    match next {
                        Ok(Some(chunk)) => {
                            if bytes.len().saturating_add(chunk.len()) > take as usize {
                                return Err(PreviewError::Unavailable(1));
                            }
                            bytes.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(_) => return Err(PreviewError::Unavailable(1)),
                    }
                }
                if bytes.len() as u64 != take {
                    return Err(PreviewError::Unavailable(1));
                }

                recheck_gate_tx(catalog.pool(), principal, &target.digest, target.generation)
                    .await?;

                let slice = if truncated {
                    trim_incomplete_utf8_tail(&bytes)
                } else {
                    &bytes
                };
                let text = String::from_utf8_lossy(slice).into_owned();
                Ok(Preview::Text { truncated, text })
            }
            PreviewKind::FirstPage => {
                let mut scratch = self.copy(catalog, &target).await?;
                let page = sandbox::first_page(&mut scratch, &self.sandbox).await;
                drop(scratch);
                recheck_gate_tx(catalog.pool(), principal, &target.digest, target.generation)
                    .await?;
                let pictures = match page {
                    Err(MediaError::Timeout) => Vec::new(),
                    page => {
                        let jpeg = page.map_err(map_media_error)?.jpeg;
                        let page = tokio::task::spawn_blocking(move || encode_page(&jpeg))
                            .await
                            .map_err(|_| PreviewError::Unavailable(1))??;
                        vec![page]
                    }
                };
                Ok(Preview::Pictures {
                    complete: !pictures.is_empty(),
                    pictures,
                })
            }
            PreviewKind::Media {
                facts,
                dimensions,
                pick,
            } => {
                let mut scratch = self.copy(catalog, &target).await?;
                let decoded =
                    media::pictures(&mut scratch, facts, pick.clone(), &self.sandbox).await;
                drop(scratch);

                // Always re-verify malware/purge/generation before acting on decoded pictures.
                recheck_gate_tx(catalog.pool(), principal, &target.digest, target.generation)
                    .await?;

                let pictures = match decoded {
                    // Out of time before the first picture says nothing about the file.
                    Err(MediaError::Timeout) => Pictures {
                        frames: Vec::new(),
                        complete: false,
                        size: None,
                    },
                    decoded => decoded.map_err(map_media_error)?,
                };
                let sides = media::picture_size(pictures.size);
                let (width, height) = media::picture_size(pictures.size.or(*dimensions));

                let encoded = tokio::task::spawn_blocking(move || {
                    let mut encoded = Vec::with_capacity(pictures.frames.len());
                    for picture in pictures.frames {
                        let jpeg = encode_picture_jpeg(&picture.rgb, sides, (width, height))?;
                        encoded.push(PreviewPicture {
                            at_ms: picture.at_ms,
                            background: picture.background,
                            width,
                            height,
                            jpeg: BASE64.encode(&jpeg),
                        });
                    }
                    Ok::<_, PreviewError>(encoded)
                })
                .await
                .map_err(|_| PreviewError::Unavailable(1))??;

                Ok(Preview::Pictures {
                    complete: pictures.complete,
                    pictures: encoded,
                })
            }
        }
    }

    /// A copy of the stored bytes, checked to be those of the file.
    async fn copy(
        &self,
        catalog: &Catalog,
        target: &PreviewTarget,
    ) -> Result<Scratch, PreviewError> {
        let stream = catalog
            .open_generation(target.generation, 0..target.size)
            .await
            .map_err(|_| PreviewError::Unavailable(1))?;
        let mut scratch = timeout(
            POSTER_SOURCE_DEADLINE,
            Scratch::materialize(&self.sandbox.scratch_dir, stream, target.size),
        )
        .await
        .map_err(|_| PreviewError::Unavailable(1))?
        .map_err(map_store_error)?;
        if !verify_digest(&mut scratch, target.size, &target.digest).await {
            return Err(PreviewError::Unavailable(1));
        }
        Ok(scratch)
    }

    async fn prepare_and_audit(
        &self,
        pool: &PgPool,
        principal: &Principal,
        subject: Uuid,
    ) -> Result<PreviewTarget, PreviewError> {
        let mut tx = pool
            .begin()
            .await
            .map_err(|_| PreviewError::Unavailable(1))?;
        let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
        if !role.allows(Permission::Moderate) {
            return Err(PreviewError::Forbidden);
        }

        let row = sqlx::query(
            "SELECT p.subject_id AS content_subject,
                    p.digest,
                    p.size,
                    p.kind,
                    p.purge_pending,
                    g.generation AS present_generation,
                    gf.revision,
                    gf.byte_kind,
                    gf.byte_class,
                    gf.media_kind,
                    gf.media_width,
                    gf.media_height,
                    gf.media_duration_ms,
                    (
                        EXISTS (
                            SELECT 1 FROM fhost.scans s
                            WHERE s.digest = p.digest
                              AND s.infected_at IS NOT NULL
                              AND (s.clean_at IS NULL OR s.infected_at > s.clean_at)
                        )
                        OR EXISTS (
                            SELECT 1 FROM fhost.restrictions r
                            WHERE r.digest = p.digest
                              AND r.scope = 'digest'
                              AND r.kind = 'malware'
                              AND r.lifted_at IS NULL
                        )
                    ) AS malware,
                    (SELECT m.flagged_ms FROM fhost.media_scores m WHERE m.digest = p.digest)
                        AS flagged_ms
             FROM fhost.payloads p
             LEFT JOIN fhost.generations g
                    ON g.digest = p.digest
                   AND g.generation = p.generation
                   AND g.state = 'present'
                   AND g.zone = 'ordinary'
             LEFT JOIN fhost.generation_facts gf
                    ON gf.generation = g.generation
             WHERE p.digest = (
                 SELECT digest FROM fhost.payloads WHERE subject_id = $1
                 UNION ALL
                 SELECT digest FROM fhost.links WHERE subject_id = $1
                 LIMIT 1
             )",
        )
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| PreviewError::Unavailable(1))?
        .ok_or(PreviewError::NotFound)?;

        let malware: bool = row.get("malware");
        if malware {
            return Err(PreviewError::NoPreview(NoPreviewReason::Malware));
        }
        let purge_pending: bool = row.get("purge_pending");
        if purge_pending {
            return Err(PreviewError::NoPreview(NoPreviewReason::Purging));
        }
        let generation: Uuid = row
            .try_get::<Option<Uuid>, _>("present_generation")
            .map_err(|_| PreviewError::Unavailable(1))?
            .ok_or(PreviewError::NoPreview(NoPreviewReason::NotStored))?;
        let size = row
            .try_get::<Option<i64>, _>("size")
            .map_err(|_| PreviewError::Unavailable(1))?
            .and_then(|s| u64::try_from(s).ok())
            .filter(|&s| s > 0)
            .ok_or(PreviewError::NoPreview(NoPreviewReason::NotStored))?;

        let coarse_kind: Option<String> = row.get("kind");
        let facts = decode_preview_facts(
            coarse_kind.as_deref(),
            PreviewDbFacts {
                revision: row.get("revision"),
                byte_kind: row.get("byte_kind"),
                byte_class: row.get("byte_class"),
                media_kind: row.get("media_kind"),
                media_width: row.get("media_width"),
                media_height: row.get("media_height"),
                media_duration_ms: row.get("media_duration_ms"),
            },
        )
        .map_err(|_| PreviewError::Unavailable(1))?;

        let flagged_ms: Option<Vec<i64>> = row.get("flagged_ms");
        let kind = classify_preview(
            facts,
            size,
            self.sandbox.max_input_bytes,
            self.pictures,
            flagged_ms.as_deref(),
        )?;

        let content_subject: Uuid = row.get("content_subject");
        let digest_vec: Vec<u8> = row.get("digest");
        let digest: [u8; 32] = digest_vec
            .try_into()
            .map_err(|_| PreviewError::Unavailable(1))?;

        audit::append(
            &mut tx,
            AuditEvent::new(
                AuditActor::Staff(principal.account_id()),
                content_subject,
                AuditAction::ContentPreview,
                AuditReason::Investigation,
            ),
        )
        .await
        .map_err(|_| PreviewError::Unavailable(1))?;
        tx.commit()
            .await
            .map_err(|_| PreviewError::Unavailable(1))?;

        Ok(PreviewTarget {
            digest,
            generation,
            size,
            kind,
        })
    }
}

struct PreviewTarget {
    digest: [u8; 32],
    generation: Uuid,
    size: u64,
    kind: PreviewKind,
}

enum PreviewKind {
    Text,
    /// Of a PDF.
    FirstPage,
    Media {
        facts: FileFacts,
        dimensions: Option<(u32, u32)>,
        pick: Pick,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preview {
    Pictures {
        complete: bool,
        pictures: Vec<PreviewPicture>,
    },
    Text {
        truncated: bool,
        text: String,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct PreviewPicture {
    pub at_ms: u64,
    pub background: Option<Background>,
    pub width: u32,
    pub height: u32,
    pub jpeg: String,
}

impl fmt::Debug for PreviewPicture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreviewPicture")
            .field("at_ms", &self.at_ms)
            .field("background", &self.background)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPreviewReason {
    Unsupported,
    TooLarge,
    Damaged,
    NotStored,
    Malware,
    Purging,
    Disabled,
}

impl NoPreviewReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::TooLarge => "too_large",
            Self::Damaged => "damaged",
            Self::NotStored => "not_stored",
            Self::Malware => "malware",
            Self::Purging => "purging",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewError {
    Unauthenticated,
    Forbidden,
    NotFound,
    NoPreview(NoPreviewReason),
    Unavailable(u32),
}

impl From<StaffError> for PreviewError {
    fn from(err: StaffError) -> Self {
        match err {
            StaffError::Unauthenticated => Self::Unauthenticated,
            StaffError::Forbidden => Self::Forbidden,
            StaffError::NotFound => Self::NotFound,
            StaffError::Saturated(s) | StaffError::RateLimited(s) => Self::Unavailable(s.max(1)),
            _ => Self::Unavailable(1),
        }
    }
}

impl From<CatalogError> for PreviewError {
    fn from(err: CatalogError) -> Self {
        match err {
            CatalogError::NotFound => Self::NotFound,
            _ => Self::Unavailable(1),
        }
    }
}

fn map_store_error(_err: StoreError) -> PreviewError {
    PreviewError::Unavailable(1)
}

fn map_media_error(err: MediaError) -> PreviewError {
    match err {
        MediaError::Invalid => PreviewError::NoPreview(NoPreviewReason::Damaged),
        MediaError::TooLarge => PreviewError::NoPreview(NoPreviewReason::TooLarge),
        MediaError::Unsupported => PreviewError::NoPreview(NoPreviewReason::Unsupported),
        MediaError::Saturated(s) | MediaError::RateLimited(s) => {
            PreviewError::Unavailable(s.max(1))
        }
        MediaError::Busy
        | MediaError::Timeout
        | MediaError::SandboxUnavailable
        | MediaError::Unavailable
        | MediaError::Restricted
        | MediaError::NotFound
        | MediaError::Integrity => PreviewError::Unavailable(1),
    }
}

fn classify_preview(
    facts: FileFacts,
    size: u64,
    max_bytes: u64,
    pictures_limit: usize,
    flagged_ms: Option<&[i64]>,
) -> Result<PreviewKind, PreviewError> {
    if facts.is_legacy() {
        return match facts.kind {
            ByteKind::Text => Ok(PreviewKind::Text),
            ByteKind::Binary => Err(PreviewError::NoPreview(NoPreviewReason::Unsupported)),
        };
    }

    match &facts.class {
        ByteClass::Text => Ok(PreviewKind::Text),
        ByteClass::Format(token) if matches!(token.as_str(), "html" | "svg" | "xml") => {
            Ok(PreviewKind::Text)
        }
        ByteClass::Format(token) if token.as_str() == "pdf" => {
            if size > max_bytes {
                return Err(PreviewError::NoPreview(NoPreviewReason::TooLarge));
            }
            Ok(PreviewKind::FirstPage)
        }
        ByteClass::Format(token) if matches!(token.as_str(), "jpeg" | "png" | "gif" | "webp") => {
            if size > max_bytes {
                return Err(PreviewError::NoPreview(NoPreviewReason::TooLarge));
            }
            let dimensions = match facts.media {
                Some(MediaFacts::Image { width, height }) => Some((width, height)),
                _ => None,
            };
            // The check's frames of an animation are timed as a video's are.
            let pick =
                flagged_pick(flagged_ms, pictures_limit).unwrap_or(Pick::Sampled(Sampling {
                    seconds: 1,
                    max_frames: pictures_limit as u32,
                }));
            Ok(PreviewKind::Media {
                facts,
                dimensions,
                pick,
            })
        }
        ByteClass::Format(token) if matches!(token.as_str(), "mp4" | "webm") => {
            if size > max_bytes {
                return Err(PreviewError::NoPreview(NoPreviewReason::TooLarge));
            }
            let (dimensions, duration_ms) = match facts.media {
                Some(MediaFacts::Video {
                    width,
                    height,
                    duration_ms,
                }) => (Some((width, height)), duration_ms),
                _ => (None, None),
            };
            let pick = flagged_pick(flagged_ms, pictures_limit).unwrap_or_else(|| {
                let slots = pictures_limit.saturating_sub(2).max(1) as u64;
                let seconds = duration_ms
                    .map(|ms| (ms / 1000).div_ceil(slots).clamp(1, 600) as u32)
                    .unwrap_or(1);
                Pick::Sampled(Sampling {
                    seconds,
                    max_frames: pictures_limit as u32,
                })
            });
            Ok(PreviewKind::Media {
                facts,
                dimensions,
                pick,
            })
        }
        _ => Err(PreviewError::NoPreview(NoPreviewReason::Unsupported)),
    }
}

/// The moments the NSFW check flagged, if any.
fn flagged_pick(flagged_ms: Option<&[i64]>, limit: usize) -> Option<Pick> {
    let mut flagged: Vec<u64> = flagged_ms
        .unwrap_or_default()
        .iter()
        .filter_map(|&ms| u64::try_from(ms).ok())
        .collect();
    flagged.sort_unstable();
    flagged.dedup();
    (!flagged.is_empty()).then(|| Pick::At(spread_moments(&flagged, limit)))
}

/// Picks up to `limit` ascending moments evenly across `moments` (inclusive of ends when `limit >= 2`).
fn spread_moments(moments: &[u64], limit: usize) -> Vec<u64> {
    if moments.len() <= limit || limit == 0 {
        return moments.to_vec();
    }
    if limit == 1 {
        return vec![moments[0]];
    }
    let n = moments.len();
    (0..limit)
        .map(|i| moments[i * (n - 1) / (limit - 1)])
        .collect()
}

/// The sidecar's own JPEG goes no further than this.
fn encode_page(jpeg: &[u8]) -> Result<PreviewPicture, PreviewError> {
    let mut reader = ImageReader::with_format(Cursor::new(jpeg), ImageFormat::Jpeg);
    let mut limits = Limits::default();
    limits.max_image_width = Some(THUMBNAIL_SIDE);
    limits.max_image_height = Some(THUMBNAIL_SIDE);
    reader.limits(limits);
    let page = reader
        .decode()
        .map_err(|_| PreviewError::Unavailable(1))?
        .into_rgb8();
    let sides = page.dimensions();
    let jpeg = encode_picture_jpeg(page.as_raw(), sides, sides)?;
    Ok(PreviewPicture {
        at_ms: 0,
        background: None,
        width: sides.0,
        height: sides.1,
        jpeg: BASE64.encode(&jpeg),
    })
}

fn encode_picture_jpeg(
    rgb: &[u8],
    sides: (u32, u32),
    (width, height): (u32, u32),
) -> Result<Vec<u8>, PreviewError> {
    let buf: ImageBuffer<Rgb<u8>, &[u8]> =
        ImageBuffer::from_raw(sides.0, sides.1, rgb).ok_or(PreviewError::Unavailable(1))?;
    let resized = ((width, height) != sides)
        .then(|| imageops::resize(&buf, width, height, FilterType::Triangle));
    let pixels = resized.as_ref().map_or(rgb, |image| image.as_raw());
    let mut out = Vec::new();
    for quality in JPEG_QUALITIES {
        out.clear();
        JpegEncoder::new_with_quality(&mut out, quality)
            .write_image(pixels, width, height, ColorType::Rgb8.into())
            .map_err(|_| PreviewError::Unavailable(1))?;
        if out.len() <= PICTURE_BYTES {
            break;
        }
    }
    Ok(out)
}

async fn verify_digest(scratch: &mut Scratch, size: u64, expected: &[u8; 32]) -> bool {
    let file = scratch.file_mut();
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match file.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&chunk[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(_) => return false,
        }
    }
    total == size && <[u8; 32]>::from(hasher.finalize()) == *expected
}

async fn recheck_gate_tx(
    pool: &PgPool,
    principal: &Principal,
    digest: &[u8; 32],
    generation: Uuid,
) -> Result<(), PreviewError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| PreviewError::Unavailable(1))?;
    let (role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !role.allows(Permission::Moderate) {
        return Err(PreviewError::Forbidden);
    }
    let row = sqlx::query(
        "SELECT p.purge_pending,
                g.generation AS present_generation,
                (
                    EXISTS (
                        SELECT 1 FROM fhost.scans s
                        WHERE s.digest = p.digest
                          AND s.infected_at IS NOT NULL
                          AND (s.clean_at IS NULL OR s.infected_at > s.clean_at)
                    )
                    OR EXISTS (
                        SELECT 1 FROM fhost.restrictions r
                        WHERE r.digest = p.digest
                          AND r.scope = 'digest'
                          AND r.kind = 'malware'
                          AND r.lifted_at IS NULL
                    )
                ) AS malware
         FROM fhost.payloads p
         LEFT JOIN fhost.generations g
                ON g.digest = p.digest
               AND g.generation = p.generation
               AND g.state = 'present'
               AND g.zone = 'ordinary'
         WHERE p.digest = $1",
    )
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| PreviewError::Unavailable(1))?
    .ok_or(PreviewError::NotFound)?;

    let malware: bool = row.get("malware");
    if malware {
        return Err(PreviewError::NoPreview(NoPreviewReason::Malware));
    }
    let purge_pending: bool = row.get("purge_pending");
    if purge_pending {
        return Err(PreviewError::NoPreview(NoPreviewReason::Purging));
    }
    let present: Option<Uuid> = row
        .try_get("present_generation")
        .map_err(|_| PreviewError::Unavailable(1))?;
    if present != Some(generation) {
        return Err(PreviewError::NoPreview(NoPreviewReason::NotStored));
    }
    tx.commit()
        .await
        .map_err(|_| PreviewError::Unavailable(1))?;
    Ok(())
}

/// Drops an incomplete multi-byte UTF-8 sequence at the end of a truncated slice so
/// the cut falls on a character boundary without inserting a spurious replacement char.
fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let start = bytes.len().saturating_sub(3);
    for i in (start..bytes.len()).rev() {
        if bytes[i] & 0b1100_0000 != 0b1000_0000 {
            if let Err(err) = std::str::from_utf8(&bytes[i..])
                && err.valid_up_to() == 0
                && err.error_len().is_none()
            {
                return &bytes[..i];
            }
            break;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpegs_fit_the_answer_and_a_page_from_the_sidecar_is_checked() {
        let mut seed = 1u32;
        let noise = image::RgbImage::from_fn(THUMBNAIL_SIDE, THUMBNAIL_SIDE, |_, _| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let [_, r, g, b] = seed.to_le_bytes();
            Rgb([r, g, b])
        });
        let sides = noise.dimensions();
        let jpeg = encode_picture_jpeg(noise.as_raw(), sides, sides).unwrap();
        assert!(jpeg.len() <= PICTURE_BYTES, "{}", jpeg.len());

        let page = encode_page(&jpeg).unwrap();
        assert_eq!((page.width, page.height), sides);
        let wide = vec![0; (THUMBNAIL_SIDE as usize + 1) * 3];
        let sides = (THUMBNAIL_SIDE + 1, 1);
        let wide = encode_picture_jpeg(&wide, sides, sides).unwrap();
        for bad in [&wide[..], b"\xff\xd8\xff\xe0"] {
            assert_eq!(encode_page(bad), Err(PreviewError::Unavailable(1)));
        }
    }

    #[test]
    fn spread_selects_even_endpoints() {
        let forty: Vec<u64> = (0..40).map(|i| i * 1000).collect();
        let got = spread_moments(&forty, 6);
        assert_eq!(got, vec![0, 7000, 15000, 23000, 31000, 39000]);
        assert_eq!(spread_moments(&[100, 200, 300], 6), vec![100, 200, 300]);
        assert_eq!(spread_moments(&forty, 1), vec![0]);
    }

    #[test]
    fn utf8_tail_trim_handles_boundary_and_real_invalid_bytes() {
        let s = "a🦀";
        let bytes = s.as_bytes();
        assert_eq!(trim_incomplete_utf8_tail(&bytes[..4]), b"a");
        assert_eq!(trim_incomplete_utf8_tail(bytes), bytes);
        assert_eq!(trim_incomplete_utf8_tail(&[b'a', 0xff]), &[b'a', 0xff]);
    }
}
