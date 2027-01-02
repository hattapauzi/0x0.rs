mod mp4;
pub mod sandbox;

use std::{
    collections::VecDeque,
    env, fmt,
    fs::{self, File},
    io::{self, BufReader, Write},
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::StreamExt;
use image::{
    AnimationDecoder, DynamicImage, Frames, ImageDecoder, ImageFormat, ImageReader,
    Limits as ImageLimits, Rgb, RgbImage, RgbaImage,
    codecs::{gif::GifDecoder, jpeg::JpegEncoder, png::PngDecoder, webp::WebPDecoder},
    imageops::{self, FilterType},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use uuid::Uuid;
use zune_jpeg::{
    JpegDecoder,
    zune_core::{bytestream::ZCursor, colorspace::ColorSpace, options::DecoderOptions},
};

use crate::{
    catalog::{
        ByteClass, Catalog, Error as CatalogError, FileFacts, MediaFacts, Resolved, Staged,
        nsfw::{Mode, Policy},
        purge::DERIVATIVE_TTL,
    },
    limits::{Class, LimitError, Limiter, RateKey},
    nsfw::{FRAME_SIDE, Frame, MAX_FRAMES},
    storage::Scratch,
};
use sandbox::{SandboxConfig, VideoFormat};

/// Maximum pixels per raster frame (40 MP).
pub const MAX_RASTER_PIXELS: u64 = 40_000_000;
/// Maximum raster decoder allocation (512 MiB).
pub const MAX_RASTER_ALLOC_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum width or height for validated video dimensions.
pub const MAX_MEDIA_DIMENSION: u32 = 16_384;
/// Maximum raster header axis allowed before checking pixel count.
const MAX_RASTER_AXIS: u32 = 65_535;
/// Maximum byte length for extracted JPEG poster frames (2 MiB).
pub const MAX_POSTER_BYTES: usize = 2 * 1024 * 1024;
/// Longest side of a picture for chats, of an image or a PDF's first page.
pub const THUMBNAIL_SIDE: u32 = 1024;
/// WhatsApp documents 600 KB as its limit for such a picture; it once was 300 KB.
pub const THUMBNAIL_BYTES: usize = 300_000;
/// The JPEG qualities to try, until the picture is no larger than [`THUMBNAIL_BYTES`].
const THUMBNAIL_QUALITIES: [u8; 4] = [80, 50, 25, 10];
/// Maximum byte length for ffprobe JSON output (64 KiB).
pub const MAX_PROBE_BYTES: usize = 64 * 1024;
/// Wall-clock deadline for raster validation.
pub const RASTER_DEADLINE: Duration = Duration::from_secs(5);
/// Maximum concurrent isolated raster decode workers.
pub const MAX_CONCURRENT_RASTER_DECODERS: usize = 4;
/// Default concurrent poster jobs.
pub const POSTER_CONCURRENCY: usize = 2;
/// Maximum entries kept in the bounded poster cache.
pub const POSTER_CACHE_MAX_ENTRIES: usize = 64;
/// Maximum total bytes kept in the bounded poster cache.
pub const POSTER_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Wall-clock deadline for fetching a source video into scratch.
pub const POSTER_SOURCE_DEADLINE: Duration = Duration::from_secs(2 * 60);
/// For the score of a PDF's first page.
pub const SCORE_PAGE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaError {
    Unsupported,
    Invalid,
    TooLarge,
    Timeout,
    Busy,
    RateLimited(u32),
    Saturated(u32),
    SandboxUnavailable,
    Restricted,
    NotFound,
    Integrity,
    Unavailable,
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "unsupported media format",
            Self::Invalid => "invalid media content",
            Self::TooLarge => "media exceeds resource limits",
            Self::Timeout => "media job timed out",
            Self::Busy => "media worker busy",
            Self::RateLimited(_) => "media rate limit exceeded",
            Self::Saturated(_) => "media capacity saturated",
            Self::SandboxUnavailable => "media sandbox unavailable",
            Self::Restricted => "media restricted",
            Self::NotFound => "media not found",
            Self::Integrity => "media integrity error",
            Self::Unavailable => "media unavailable",
        })
    }
}

impl std::error::Error for MediaError {}

impl From<CatalogError> for MediaError {
    fn from(err: CatalogError) -> Self {
        match err {
            CatalogError::Restricted => Self::Restricted,
            CatalogError::NotFound | CatalogError::Absent => Self::NotFound,
            CatalogError::Unavailable
            | CatalogError::Conflict
            | CatalogError::Stale
            | CatalogError::Timeout
            | CatalogError::Unscanned => Self::Unavailable,
            CatalogError::Integrity
            | CatalogError::Unsatisfiable { .. }
            | CatalogError::Empty
            | CatalogError::TooLarge
            | CatalogError::Input
            | CatalogError::InvalidPolicy => Self::Integrity,
        }
    }
}

/// Returns `true` when `token` is a byte-class format token eligible for media validation.
pub fn is_media_format_token(token: &str) -> bool {
    matches!(token, "jpeg" | "png" | "gif" | "webp" | "mp4" | "webm")
}

/// Returns the exact safe serving MIME type for a media format token.
pub fn raw_mime_for_format(token: &str) -> Option<&'static str> {
    match token {
        "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "mp4" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        _ => None,
    }
}

fn final_extension(extension: &str) -> &str {
    if extension.is_empty() {
        return "";
    }
    match extension.rfind('.') {
        Some(idx) => &extension[idx..],
        None => "",
    }
}

/// Case-insensitive extension check used solely for inline media eligibility.
/// Link lookup itself remains strictly case-sensitive.
pub fn extension_matches_format(extension: &str, token: &str) -> bool {
    matches!(
        (
            final_extension(extension).to_ascii_lowercase().as_str(),
            token,
        ),
        (".jpg" | ".jpeg", "jpeg")
            | (".png" | ".apng", "png")
            | (".gif", "gif")
            | (".webp", "webp")
            | (".mp4", "mp4")
            | (".webm", "webm")
    )
}

/// Triple-check required for `/raw/` and canonical media presentation:
/// 1. Verified non-legacy `ByteClass::Format(token)`
/// 2. Matching extension (case-insensitive eligibility only)
/// 3. Persisted decoder-validated `MediaFacts` matching `token`
pub fn validated_raw_mime(file: &Resolved) -> Option<&'static str> {
    if file.facts.is_legacy() {
        return None;
    }
    let ByteClass::Format(token) = &file.facts.class else {
        return None;
    };
    if !extension_matches_format(&file.link.extension, token) {
        return None;
    }
    let media = file.facts.media?;
    match (token.as_str(), media) {
        ("jpeg" | "png" | "gif" | "webp", MediaFacts::Image { width, height })
            if width > 0 && height > 0 =>
        {
            raw_mime_for_format(token)
        }
        ("mp4" | "webm", MediaFacts::Video { width, height, .. }) if width > 0 && height > 0 => {
            raw_mime_for_format(token)
        }
        _ => None,
    }
}

/// A PDF by its bytes and its name, which browsers may open in their own viewer.
pub fn is_pdf(file: &Resolved) -> bool {
    matches!(&file.facts.class, ByteClass::Format(token) if token == "pdf")
        && !file.facts.is_legacy()
        && final_extension(&file.link.extension).eq_ignore_ascii_case(".pdf")
}

/// What `/thumb/` draws of a file.
enum Drawn<'a> {
    Video(VideoFormat),
    Image(&'a str),
    FirstPage,
}

fn drawn(file: &Resolved) -> Option<Drawn<'_>> {
    if is_pdf(file) {
        return Some(Drawn::FirstPage);
    }
    validated_raw_mime(file)?;
    let ByteClass::Format(token) = &file.facts.class else {
        return None;
    };
    Some(VideoFormat::from_token(token).map_or(Drawn::Image(token), Drawn::Video))
}

/// Whether [`poster`] can have a picture of this file.
pub fn has_poster(file: &Resolved) -> bool {
    drawn(file).is_some()
}

/// Whether content of these facts, published under `extension`, is worth validating: only
/// then can it be served inline.
pub fn needs_validation(facts: &FileFacts, extension: &str) -> bool {
    matches!(&facts.class, ByteClass::Format(token)
        if is_media_format_token(token) && extension_matches_format(extension, token))
}

/// Validates staged media once and saves what it finds. Content that fails validation, or
/// cannot be copied to scratch, is left without media facts and so stays an attachment.
pub async fn validate_staged(
    catalog: &Catalog,
    staged: &Staged,
    facts: &mut FileFacts,
    scratch: &Path,
    limit: u64,
    config: &SandboxConfig,
) -> Result<(), CatalogError> {
    if let Ok(stream) = catalog.staged_stream(staged).await
        && let Ok(mut scratch) = Scratch::materialize(scratch, stream, limit).await
    {
        validate_copy(catalog, staged, facts, &mut scratch, config).await?;
    }
    Ok(())
}

/// [`validate_staged`] for a caller that made the scratch copy of `staged` itself.
pub async fn validate_copy(
    catalog: &Catalog,
    staged: &Staged,
    facts: &mut FileFacts,
    copy: &mut Scratch,
    config: &SandboxConfig,
) -> Result<(), CatalogError> {
    match validate_with(copy, facts, config).await {
        Ok(media_facts) => {
            facts.media = Some(media_facts);
            catalog.save_staged_facts(staged, facts).await?;
        }
        Err(err) => {
            let format = match &facts.class {
                ByteClass::Format(token) => token.as_str(),
                _ => "",
            };
            tracing::warn!(%format, reason = %err, "media validation failed; storing as attachment only");
        }
    }
    Ok(())
}

/// Validate a staged media file using default sandbox configuration.
pub async fn validate(input: &mut Scratch, facts: &FileFacts) -> Result<MediaFacts, MediaError> {
    validate_with(input, facts, &SandboxConfig::default()).await
}

/// Validate a staged media file using explicit [`SandboxConfig`].
/// Raster images are decoded directly with strict dimension/memory/time limits.
/// Videos (`mp4`, `webm`) are probed exclusively inside the isolated sandbox.
pub async fn validate_with(
    input: &mut Scratch,
    facts: &FileFacts,
    config: &SandboxConfig,
) -> Result<MediaFacts, MediaError> {
    let ByteClass::Format(token) = &facts.class else {
        return Err(MediaError::Unsupported);
    };
    match token.as_str() {
        "jpeg" | "png" | "gif" | "webp" => validate_raster(input, token, config).await,
        "mp4" | "webm" => {
            let format = VideoFormat::from_token(token).ok_or(MediaError::Unsupported)?;
            let probe = sandbox::probe_video(input, format, config).await?;
            Ok(MediaFacts::Video {
                width: probe.width,
                height: probe.height,
                duration_ms: probe.duration_ms,
            })
        }
        _ => Err(MediaError::Unsupported),
    }
}

/// How to take pictures: one for every `seconds` of them, never more than `max_frames`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sampling {
    pub seconds: u32,
    pub max_frames: u32,
}

impl Sampling {
    fn valid(self) -> bool {
        self.seconds > 0 && (1..=MAX_FRAMES as u32).contains(&self.max_frames)
    }
}

/// The indices to score of the pictures that appear at `times`, ascending, where `gap` is the
/// sampling distance in the same unit. Each picture is on screen until the next, but counts for
/// at most twice the gap. That time is cut into equal windows no longer than the gap, unless
/// `max` makes them so, and the picture shown at a random moment of each is taken: a fixed
/// schedule can be dodged. Where they would be longer, half of them keep the gap's length and
/// cover the start, which everybody sees. The first and last pictures are always taken, given
/// `max` of 3.
fn choose(
    times: &[u64],
    gap: u64,
    max: usize,
    mut random: impl FnMut() -> Result<u64, MediaError>,
) -> Result<Vec<usize>, MediaError> {
    let count = times.len();
    if count <= max.min(2) {
        return Ok((0..count).collect());
    }
    // With room for them the two ends are certain and need no window. Without, nothing is
    // fixed: one or two moments are drawn from the whole file.
    let ends = usize::from(max >= 3);
    let cap = 2 * gap;
    // A last picture has no known end, and stays when a player stops.
    let span = |index: usize| {
        times
            .get(index + 1)
            .map_or(cap, |next| (next - times[index]).min(cap))
    };
    let total: u64 = (ends..count - ends).map(span).sum();
    let windows = total.div_ceil(gap).min((max - 2 * ends) as u64);
    // A single window has no others to leave the rest to.
    let head = if windows > 1 && total > windows * gap {
        windows.div_ceil(2)
    } else {
        0
    };
    // Where the first `n` windows end.
    let edge = |n: u64| match n.checked_sub(head) {
        None | Some(0) => n * gap,
        Some(past) => head * gap + past * (total - head * gap) / (windows - head),
    };
    let mut chosen: Vec<usize> = (0..ends).collect();
    let (mut index, mut before) = (ends, 0);
    for window in 0..windows {
        let from = edge(window);
        let moment = from + random()? % (edge(window + 1) - from);
        while before + span(index) <= moment {
            before += span(index);
            index += 1;
        }
        if chosen.last() != Some(&index) {
            chosen.push(index);
        }
    }
    if ends == 1 {
        chosen.push(count - 1);
    }
    Ok(chosen)
}

/// Where in its window each sample falls. Never a fixed stand-in when there is no randomness.
fn random() -> Result<u64, MediaError> {
    getrandom::u64().map_err(|_| MediaError::Unavailable)
}

/// Maximum number of explicit timestamps in [`Pick::At`].
pub const MAX_PICTURES_AT: usize = 12;

/// Which pictures to decode from a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    Sampled(Sampling),
    At(Vec<u64>),
}

impl Pick {
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Sampled(sampling) => sampling.valid(),
            Self::At(times) => {
                (1..=MAX_PICTURES_AT).contains(&times.len()) && times.is_sorted_by(|a, b| a < b)
            }
        }
    }

    pub(crate) fn max_records(&self) -> usize {
        // Each moment can produce white+black (2), plus up to 2 for an APNG hidden default.
        let moments = match self {
            Self::Sampled(sampling) => sampling.max_frames as usize,
            Self::At(times) => times.len(),
        };
        moments * 2 + 2
    }
}

/// Backdrop onto which a picture with transparency was blended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Background {
    White,
    Black,
}

impl Background {
    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::White => 1,
            Self::Black => 2,
        }
    }

    pub(crate) fn from_wire(byte: u8) -> Option<Option<Self>> {
        match byte {
            0 => Some(None),
            1 => Some(Some(Self::White)),
            2 => Some(Some(Self::Black)),
            _ => None,
        }
    }
}

/// The sides of what [`pictures`] makes of a picture that is shown at `size`: its own, with the
/// longer one between 384 and 1024. A square where the size could not be read.
pub fn picture_size(size: Option<(u32, u32)>) -> (u32, u32) {
    let (width, height) = size.unwrap_or_default();
    if width == 0 || height == 0 {
        return (FRAME_SIDE as u32, FRAME_SIDE as u32);
    }
    let longer = u64::from(width.max(height));
    let wanted = longer.clamp(FRAME_SIDE as u64, u64::from(THUMBNAIL_SIDE));
    let side = |side: u32| ((u64::from(side) * wanted + longer / 2) / longer).max(1) as u32;
    (side(width), side(height))
}

/// A decoded picture with its timestamp and optional transparency backdrop.
#[derive(Clone)]
pub struct Picture {
    pub at_ms: u64,
    pub background: Option<Background>,
    /// Three bytes a pixel, of the [`picture_size`] of [`Pictures::size`].
    pub rgb: Vec<u8>,
}

impl fmt::Debug for Picture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Picture")
            .field("at_ms", &self.at_ms)
            .field("background", &self.background)
            .finish_non_exhaustive()
    }
}

/// Decoded pictures from [`pictures`].
#[derive(Debug)]
pub struct Pictures {
    pub frames: Vec<Picture>,
    pub complete: bool,
    /// The size as it is shown, turned as the file says; `None` if it could not be read.
    pub size: Option<(u32, u32)>,
}

/// A frame and when it is on screen.
pub struct Sampled {
    pub at_ms: u64,
    pub frame: Frame,
}

/// Decode the frames to score, under the same isolation as validation and within
/// `config.frames_timeout`. All the frames that `sampling` asks for, or an error.
pub async fn frames(
    input: &mut Scratch,
    facts: &FileFacts,
    sampling: Sampling,
    config: &SandboxConfig,
) -> Result<Vec<Sampled>, MediaError> {
    let ByteClass::Format(token) = &facts.class else {
        return Err(MediaError::Unsupported);
    };
    if !sampling.valid() {
        return Err(MediaError::Unsupported);
    }
    match token.as_str() {
        "jpeg" | "png" | "gif" | "webp" => {
            let _permit = frame_permit(config)?;
            Box::pin(sandbox::run_raster_frames(input, token, sampling, config)).await
        }
        _ => {
            let format = VideoFormat::from_token(token).ok_or(MediaError::Unsupported)?;
            // A sidecar takes one job at a time by itself.
            let _permit = match config.socket {
                Some(_) => None,
                None => Some(frame_permit(config)?),
            };
            // Boxed: the copy buffers make these futures too big for a caller's stack.
            Box::pin(sandbox::video_frames(input, format, sampling, config)).await
        }
    }
}

/// Decode pictures from `input` as requested by `pick` within `config.frames_timeout`.
/// Callers control concurrency themselves; this never takes `frame_permit` or a raster slot.
pub async fn pictures(
    input: &mut Scratch,
    facts: &FileFacts,
    pick: Pick,
    config: &SandboxConfig,
) -> Result<Pictures, MediaError> {
    let ByteClass::Format(token) = &facts.class else {
        return Err(MediaError::Unsupported);
    };
    if !pick.valid() {
        return Err(MediaError::Unsupported);
    }
    match token.as_str() {
        "jpeg" | "png" | "gif" | "webp" => {
            Box::pin(sandbox::run_raster_pictures(input, token, pick, config)).await
        }
        _ => {
            let format = VideoFormat::from_token(token).ok_or(MediaError::Unsupported)?;
            Box::pin(sandbox::video_pictures(input, format, pick, config)).await
        }
    }
}

/// Frame jobs are long, so they never take the slots that upload validation needs.
/// The first call sets how many there are.
fn frame_permit(config: &SandboxConfig) -> Result<SemaphorePermit<'static>, MediaError> {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS
        .get_or_init(|| Semaphore::new(config.frame_decoders))
        .try_acquire()
        .map_err(|_| MediaError::Busy)
}

fn raster_slots() -> &'static Arc<Semaphore> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_RASTER_DECODERS)))
}

async fn validate_raster(
    input: &mut Scratch,
    format_token: &str,
    config: &SandboxConfig,
) -> Result<MediaFacts, MediaError> {
    let _permit = Arc::clone(raster_slots())
        .try_acquire_owned()
        .map_err(|_| MediaError::Busy)?;
    let (width, height) = sandbox::run_raster_worker(input, format_token, config).await?;
    Ok(MediaFacts::Image { width, height })
}

fn raster_format(format_token: &str) -> Option<ImageFormat> {
    match format_token {
        "jpeg" => Some(ImageFormat::Jpeg),
        "png" => Some(ImageFormat::Png),
        "gif" => Some(ImageFormat::Gif),
        "webp" => Some(ImageFormat::WebP),
        _ => None,
    }
}

fn raster_exit_code(done: Result<(), MediaError>) -> u8 {
    match done {
        Ok(()) => 0,
        Err(MediaError::Invalid) => 10,
        Err(MediaError::TooLarge) => 11,
        Err(MediaError::Unsupported) => 12,
        Err(_) => 13,
    }
}

/// Entrypoint for the isolated `0x0 decode-raster` worker subcommand.
/// Returns a distinct exit code so the parent maps exact `MediaError` variants:
/// `0` = valid (prints `{width}x{height}\n` to stdout), `10` = Invalid,
/// `11` = TooLarge, `12` = Unsupported, `13` = Unavailable.
/// With `sampling`, stdout holds frames instead: each a big-endian time in ms and the pixels.
pub fn run_decode_raster(format_token: &str, input_path: &Path, sampling: Option<Sampling>) -> u8 {
    let Some(format) = raster_format(format_token) else {
        return 12;
    };
    let done = match sampling {
        Some(sampling) => write_raster(format, input_path, DecodeMode::Frames(sampling)),
        None => decode_raster_file(format, input_path).map(|(width, height)| {
            println!("{width}x{height}");
        }),
    };
    raster_exit_code(done)
}

/// Entrypoint for `0x0 decode-raster --thumbnail`, writing a JPEG of the picture on white.
pub fn run_decode_raster_thumbnail(format_token: &str, input_path: &Path) -> u8 {
    let Some(format) = raster_format(format_token) else {
        return 12;
    };
    raster_exit_code(write_thumbnail(format, input_path))
}

fn write_thumbnail(format: ImageFormat, input_path: &Path) -> Result<(), MediaError> {
    raster_dimensions(format, input_path)?;
    let mut decoder = still_decoder(format, input_path)?;
    let orientation = decoder.orientation().map_err(map_image_error)?;
    let mut image = DynamicImage::from_decoder(decoder).map_err(map_image_error)?;
    if image.width().max(image.height()) > THUMBNAIL_SIDE {
        image = image.thumbnail(THUMBNAIL_SIDE, THUMBNAIL_SIDE);
    }
    image.apply_orientation(orientation);
    let mut rgb = RgbImage::from_pixel(image.width(), image.height(), Rgb([255; 3]));
    for (to, from) in rgb.pixels_mut().zip(image.into_rgba8().pixels()) {
        let alpha = u32::from(from[3]);
        for (to, &from) in to.0.iter_mut().zip(&from.0) {
            *to = ((u32::from(from) * alpha + 255 * (255 - alpha) + 127) / 255) as u8;
        }
    }
    let mut jpeg = Vec::new();
    for quality in THUMBNAIL_QUALITIES {
        jpeg.clear();
        JpegEncoder::new_with_quality(&mut jpeg, quality)
            .encode_image(&rgb)
            .map_err(|_| MediaError::Unavailable)?;
        if jpeg.len() <= THUMBNAIL_BYTES {
            break;
        }
    }
    let mut out = io::stdout().lock();
    out.write_all(&jpeg)
        .and_then(|()| out.flush())
        .map_err(|_| MediaError::Unavailable)
}

/// Entrypoint for `0x0 decode-raster --pictures`, writing picture records (with background byte).
pub fn run_decode_raster_pictures(format_token: &str, input_path: &Path, pick: Pick) -> u8 {
    if !pick.valid() {
        return 12;
    }
    let Some(format) = raster_format(format_token) else {
        return 12;
    };
    raster_exit_code(write_raster(format, input_path, DecodeMode::Pictures(pick)))
}

fn raster_limits() -> ImageLimits {
    let mut limits = ImageLimits::default();
    limits.max_image_width = Some(MAX_RASTER_AXIS);
    limits.max_image_height = Some(MAX_RASTER_AXIS);
    limits.max_alloc = Some(MAX_RASTER_ALLOC_BYTES);
    limits
}

/// The picture's size, checked before any pixel buffer exists.
fn raster_dimensions(format: ImageFormat, input_path: &Path) -> Result<(u32, u32), MediaError> {
    let mut file = File::open(input_path).map_err(|_| MediaError::Unavailable)?;
    let size = file.metadata().map_err(|_| MediaError::Unavailable)?.len();
    if size == 0 {
        return Err(MediaError::Invalid);
    }

    // Step 1: Check dimensions BEFORE allocating any pixel buffer.
    let mut dim_reader = ImageReader::with_format(BufReader::new(&mut file), format);
    dim_reader.limits(raster_limits());
    let (width, height) = dim_reader.into_dimensions().map_err(map_image_error)?;
    if width == 0 || height == 0 {
        return Err(MediaError::Invalid);
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or(MediaError::TooLarge)?;
    if pixels > MAX_RASTER_PIXELS {
        return Err(MediaError::TooLarge);
    }
    Ok((width, height))
}

fn decode_raster_file(format: ImageFormat, input_path: &Path) -> Result<(u32, u32), MediaError> {
    let (width, height) = raster_dimensions(format, input_path)?;

    // Step 2: Full decode to reject truncated or corrupt image bodies.
    let mut file = File::open(input_path).map_err(|_| MediaError::Unavailable)?;
    let mut full_reader = ImageReader::with_format(BufReader::new(&mut file), format);
    full_reader.limits(raster_limits());
    let img = full_reader.decode().map_err(map_image_error)?;
    if img.width() == 0 || img.height() == 0 || img.width() != width || img.height() != height {
        return Err(MediaError::Invalid);
    }
    Ok((width, height))
}

/// The frames of an animation, or `None` for a still picture.
fn animation(format: ImageFormat, input_path: &Path) -> Result<Option<Frames<'_>>, MediaError> {
    let reader = || {
        File::open(input_path)
            .map(BufReader::new)
            .map_err(|_| MediaError::Unavailable)
    };
    Ok(match format {
        ImageFormat::Gif => {
            let mut decoder = GifDecoder::new(reader()?).map_err(map_image_error)?;
            decoder
                .set_limits(raster_limits())
                .map_err(map_image_error)?;
            Some(decoder.into_frames())
        }
        ImageFormat::Png => {
            let decoder = PngDecoder::with_limits(reader()?, raster_limits());
            let decoder = decoder.map_err(map_image_error)?;
            if decoder.is_apng().map_err(map_image_error)? {
                Some(decoder.apng().map_err(map_image_error)?.into_frames())
            } else {
                None
            }
        }
        ImageFormat::WebP => {
            let decoder = WebPDecoder::new(reader()?).map_err(map_image_error)?;
            decoder.has_animation().then(|| decoder.into_frames())
        }
        _ => None,
    })
}

/// Browsers show a frame of 10 ms or less for 100 ms.
fn delay_ms(frame: &image::Frame) -> u64 {
    let (numerator, denominator) = frame.delay().numer_denom_ms();
    let delay = u64::from(numerator / denominator.max(1));
    if delay <= 10 { 100 } else { delay }
}

enum DecodeMode {
    Frames(Sampling),
    Pictures(Pick),
}

impl DecodeMode {
    /// Of each record, for a picture of `size`.
    fn sides(&self, size: (u32, u32)) -> (u32, u32) {
        match self {
            // The model's input: stretched to the square.
            Self::Frames(_) => (FRAME_SIDE as u32, FRAME_SIDE as u32),
            Self::Pictures(_) => picture_size(Some(size)),
        }
    }
}

fn write_raster(
    format: ImageFormat,
    input_path: &Path,
    mode: DecodeMode,
) -> Result<(), MediaError> {
    let canvas = raster_dimensions(format, input_path)?;
    if format == ImageFormat::Gif {
        frames_on_screen(input_path)?;
    }
    let mut out = io::stdout().lock();
    let pictures = matches!(mode, DecodeMode::Pictures(_));
    if let Some(frames) = animation(format, input_path)? {
        if pictures {
            write_size(&mut out, canvas)?;
        }
        write_animation(&mut out, frames, format, input_path, mode, canvas)?;
    } else {
        if let DecodeMode::Pictures(Pick::At(ref times)) = mode
            && times.as_slice() != [0]
        {
            return Err(MediaError::Invalid);
        }
        if format == ImageFormat::Jpeg {
            whole_jpeg(input_path)?;
        }
        let mut decoder = still_decoder(format, input_path)?;
        let orientation = decoder.orientation().map_err(map_image_error)?;
        let mut image = DynamicImage::from_decoder(decoder).map_err(map_image_error)?;
        image.apply_orientation(orientation);
        let size = (image.width(), image.height());
        if pictures {
            write_size(&mut out, size)?;
        }
        let sides = mode.sides(size);
        write_squares(
            &mut out,
            0,
            &flat_frames(image.into_rgba8(), sides),
            pictures,
        )?;
    }
    out.flush().map_err(|_| MediaError::Unavailable)
}

/// What precedes the picture records: the size that is made smaller in them.
fn write_size(out: &mut impl Write, (width, height): (u32, u32)) -> Result<(), MediaError> {
    out.write_all(&width.to_be_bytes())
        .and_then(|()| out.write_all(&height.to_be_bytes()))
        .map_err(|_| MediaError::Unavailable)
}

/// The strict decoder refuses damage that `image` reads past, though not all of it; it lets
/// restart markers of any number through, so their order is checked here. The pixels made
/// here are dropped at once.
fn whole_jpeg(input_path: &Path) -> Result<(), MediaError> {
    let data = fs::read(input_path).map_err(|_| MediaError::Unavailable)?;
    restarts_in_order(&data).ok_or(MediaError::Invalid)?;
    let options = DecoderOptions::default()
        .set_strict_mode(true)
        // The size is checked already.
        .set_max_width(MAX_RASTER_AXIS as usize)
        .set_max_height(MAX_RASTER_AXIS as usize);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(&data), options);
    decoder.decode_headers().map_err(|_| MediaError::Invalid)?;
    // As `image` asks for it: grey stays grey, everything else becomes RGB.
    if decoder.input_colorspace() == Some(ColorSpace::Luma) {
        decoder.set_options(options.jpeg_set_out_colorspace(ColorSpace::Luma));
    }
    decoder.decode().map_err(|_| MediaError::Invalid)?;
    Ok(())
}

/// In each scan up to the first end marker, restart markers run RST0 to RST7 in turn, and
/// only where a restart interval is set. `None` if not, or if the markers cannot be followed.
fn restarts_in_order(data: &[u8]) -> Option<()> {
    let mut rest = data.strip_prefix(&[0xff, 0xd8])?;
    let mut interval = 0;
    loop {
        rest = rest.strip_prefix(&[0xff])?;
        while let Some(after) = rest.strip_prefix(&[0xff]) {
            rest = after;
        }
        let (&marker, after) = rest.split_first()?;
        match marker {
            0xd9 => return Some(()),
            0x00 | 0x01 | 0xd0..=0xd8 => return None,
            _ => {}
        }
        let length = usize::from(u16::from_be_bytes([*after.first()?, *after.get(1)?]));
        let segment = after.get(2..length)?;
        rest = after.get(length..)?;
        if marker == 0xdd {
            interval = u16::from_be_bytes([*segment.first()?, *segment.get(1)?]);
        } else if marker == 0xda {
            let mut next = 0;
            // The scan's data ends before the first marker that is not a restart.
            loop {
                let marked = &rest[rest.iter().position(|&byte| byte == 0xff)?..];
                let code = marked.iter().position(|&byte| byte != 0xff)?;
                match marked[code] {
                    0x00 => {}
                    found @ 0xd0..=0xd7 => {
                        if interval == 0 || found != 0xd0 + next {
                            return None;
                        }
                        next = (next + 1) % 8;
                    }
                    _ => {
                        rest = marked;
                        break;
                    }
                }
                rest = &marked[code + 1..];
            }
        }
    }
}

/// Every frame of a GIF must lie on its screen: the decoder would check only that part.
fn frames_on_screen(input_path: &Path) -> Result<(), MediaError> {
    let file = File::open(input_path).map_err(|_| MediaError::Unavailable)?;
    let mut options = gif::DecodeOptions::new();
    options.skip_frame_decoding(true);
    let mut decoder = options
        .read_info(BufReader::new(file))
        .map_err(|_| MediaError::Invalid)?;
    let (width, height) = (u32::from(decoder.width()), u32::from(decoder.height()));
    while let Some(frame) = decoder.next_frame_info().map_err(|_| MediaError::Invalid)? {
        if u32::from(frame.left) + u32::from(frame.width) > width
            || u32::from(frame.top) + u32::from(frame.height) > height
        {
            return Err(MediaError::Unsupported);
        }
    }
    Ok(())
}

fn still_decoder(format: ImageFormat, input_path: &Path) -> Result<impl ImageDecoder, MediaError> {
    let mut reader = ImageReader::open(input_path).map_err(|_| MediaError::Unavailable)?;
    reader.set_format(format);
    reader.limits(raster_limits());
    reader.into_decoder().map_err(map_image_error)
}

fn write_animation(
    out: &mut impl Write,
    frames: Frames<'_>,
    format: ImageFormat,
    input_path: &Path,
    mode: DecodeMode,
    canvas: (u32, u32),
) -> Result<(), MediaError> {
    let sides = mode.sides(canvas);
    // The first pass lists when each frame appears.
    let mut times = Vec::new();
    let mut at = 0u64;
    let mut first = None;
    let mut alpha = false;
    for frame in frames {
        let frame = frame.map_err(map_image_error)?;
        let delay = delay_ms(&frame);
        alpha = alpha || frame.buffer().pixels().any(|pixel| pixel[3] < 255);
        if times.is_empty() && format == ImageFormat::Png {
            first = Some(flat_frames(frame.into_buffer(), sides));
        }
        times.push(at);
        at = at.saturating_add(delay);
    }
    if times.is_empty() {
        return Err(MediaError::Invalid);
    }

    let with_bg = matches!(mode, DecodeMode::Pictures(_));
    let apng_hidden = |first: Option<&Vec<(Option<Background>, Vec<u8>)>>| {
        first
            .map(|first| {
                let image = DynamicImage::from_decoder(still_decoder(format, input_path)?)
                    .map_err(map_image_error)?;
                let hidden = flat_frames(image.into_rgba8(), sides);
                Ok::<_, MediaError>((&hidden != first).then_some(hidden))
            })
            .transpose()
            .map(Option::flatten)
    };

    let chosen = match mode {
        DecodeMode::Frames(sampling) => {
            let mut max = sampling.max_frames as usize;
            // An APNG's default picture need not be part of its animation, and some viewers show it.
            if let Some(hidden) = apng_hidden(first.as_ref())? {
                write_squares(out, 0, &hidden, false)?;
                max = max.saturating_sub(hidden.len());
            }
            // Each picture with alpha makes two records, within the same limit.
            if alpha {
                max /= 2;
            }
            let gap = u64::from(sampling.seconds) * 1000;
            choose(&times, gap, max, random)?
        }
        DecodeMode::Pictures(Pick::Sampled(sampling)) => {
            let mut max = sampling.max_frames as usize;
            if let Some(hidden) = apng_hidden(first.as_ref())? {
                write_squares(out, 0, &hidden, true)?;
                max = max.saturating_sub(1);
            }
            let gap = u64::from(sampling.seconds) * 1000;
            choose(&times, gap, max, random)?
        }
        DecodeMode::Pictures(Pick::At(wanted)) => {
            let mut indices = Vec::with_capacity(wanted.len());
            for &t in &wanted {
                let idx = times.binary_search(&t).map_err(|_| MediaError::Invalid)?;
                indices.push(idx);
            }
            if wanted.first() == Some(&0)
                && let Some(hidden) = apng_hidden(first.as_ref())?
            {
                write_squares(out, 0, &hidden, true)?;
            }
            indices
        }
    };

    let mut chosen = chosen.into_iter().peekable();
    let again = animation(format, input_path)?.ok_or(MediaError::Invalid)?;
    for (index, frame) in again.enumerate() {
        if chosen.peek().is_none() {
            break;
        }
        let frame = frame.map_err(map_image_error)?;
        if chosen.next_if_eq(&index).is_some() {
            let at = *times.get(index).ok_or(MediaError::Invalid)?;
            write_squares(out, at, &flat_frames(frame.into_buffer(), sides), with_bg)?;
        }
    }
    if chosen.peek().is_some() {
        return Err(MediaError::Invalid);
    }
    Ok(())
}

/// Made `width` by `height`, bilinear, and blended on white. A picture with alpha is blended on
/// black as well, as what it shows depends on what is behind it.
fn flat_frames(
    mut image: RgbaImage,
    (width, height): (u32, u32),
) -> Vec<(Option<Background>, Vec<u8>)> {
    let mut clear = false;
    // On black first: the other follows from it and the alpha.
    for pixel in image.pixels_mut() {
        let alpha = u32::from(pixel[3]);
        clear |= alpha < 255;
        for channel in &mut pixel.0[..3] {
            *channel = ((u32::from(*channel) * alpha + 127) / 255) as u8;
        }
    }
    let square = imageops::resize(&image, width, height, FilterType::Triangle);
    let on_black: Vec<u8> = square.pixels().flat_map(|p| [p[0], p[1], p[2]]).collect();
    if !clear {
        return vec![(None, on_black)];
    }
    let on_white = square
        .pixels()
        .flat_map(|p| [p[0], p[1], p[2]].map(|channel| channel.saturating_add(255 - p[3])))
        .collect();
    vec![
        (Some(Background::White), on_white),
        (Some(Background::Black), on_black),
    ]
}

/// One record per square.
fn write_squares(
    out: &mut impl Write,
    at_ms: u64,
    squares: &[(Option<Background>, Vec<u8>)],
    with_bg: bool,
) -> Result<(), MediaError> {
    for (bg, rgb) in squares {
        out.write_all(&at_ms.to_be_bytes())
            .and_then(|()| {
                if with_bg {
                    out.write_all(&[bg.map_or(0, Background::as_u8)])?;
                }
                out.write_all(rgb)
            })
            .map_err(|_| MediaError::Unavailable)?;
    }
    out.flush().map_err(|_| MediaError::Unavailable)
}

fn map_image_error(err: image::ImageError) -> MediaError {
    match err {
        image::ImageError::Limits(_) => MediaError::TooLarge,
        _ => MediaError::Invalid,
    }
}

type CacheKey = (Uuid, Option<u32>);

struct CacheInner {
    entries: VecDeque<(CacheKey, Bytes, Instant)>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl CacheInner {
    fn get(&self, key: &CacheKey) -> Option<Bytes> {
        self.entries
            .iter()
            .find(|(k, _, expires)| k == key && *expires > Instant::now())
            .map(|(_, v, _)| v.clone())
    }

    fn remove(&mut self, key: &CacheKey) {
        if let Some(pos) = self.entries.iter().position(|(k, ..)| k == key)
            && let Some((_, removed, _)) = self.entries.remove(pos)
        {
            self.total_bytes = self.total_bytes.saturating_sub(removed.len());
        }
    }

    fn insert(&mut self, key: CacheKey, value: Bytes, expires: Instant) {
        if value.len() > self.max_bytes || self.max_entries == 0 {
            return;
        }
        self.remove(&key);
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(value.len()) > self.max_bytes
        {
            if let Some((_, oldest, _)) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(oldest.len());
            } else {
                break;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(value.len());
        self.entries.push_back((key, value, expires));
    }

    fn retain(&mut self, keep: impl Fn(&CacheKey, Instant) -> bool) {
        self.entries.retain(|(key, _, expires)| keep(key, *expires));
        self.total_bytes = self.entries.iter().map(|(_, v, _)| v.len()).sum();
    }
}

/// Bounded in-memory poster cache with concurrency limiting.
/// Authorization is ALWAYS re-verified via `Catalog::verify_resolved` on every hit.
#[derive(Clone)]
pub struct PosterCache {
    inner: Arc<Mutex<CacheInner>>,
    slots: Arc<Semaphore>,
    source_deadline: Duration,
}

impl Default for PosterCache {
    fn default() -> Self {
        Self::new(
            POSTER_CONCURRENCY,
            POSTER_CACHE_MAX_ENTRIES,
            POSTER_CACHE_MAX_BYTES,
        )
    }
}

impl PosterCache {
    pub fn new(concurrency: usize, max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CacheInner {
                entries: VecDeque::new(),
                total_bytes: 0,
                max_entries,
                max_bytes,
            })),
            slots: Arc::new(Semaphore::new(concurrency.max(1))),
            source_deadline: POSTER_SOURCE_DEADLINE,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Drops every poster derived from a generation.
    pub fn invalidate(&self, generation: Uuid) {
        self.lock().retain(|key, _| key.0 != generation);
    }

    /// Drops expired posters and returns the generations still cached.
    pub fn sweep(&self) -> Vec<Uuid> {
        let now = Instant::now();
        let mut inner = self.lock();
        inner.retain(|_, expires| expires > now);
        inner.entries.iter().map(|(key, ..)| key.0).collect()
    }

    /// Shortens how long fetching a video into scratch may take.
    pub fn with_source_deadline(mut self, deadline: Duration) -> Self {
        self.source_deadline = deadline.min(POSTER_SOURCE_DEADLINE);
        self
    }

    /// Expose a permit acquisition helper for concurrency/busy-slot tests.
    pub fn acquire_test_permit(&self) -> Result<OwnedSemaphorePermit, MediaError> {
        Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| MediaError::Busy)
    }
}

fn default_poster_cache() -> &'static PosterCache {
    static CACHE: OnceLock<PosterCache> = OnceLock::new();
    CACHE.get_or_init(PosterCache::default)
}

/// Draw or return the cached JPEG of a validated video, an image or a PDF, using defaults.
pub async fn poster(file: &Resolved, catalog: &Catalog) -> Result<Bytes, MediaError> {
    poster_with(
        file,
        catalog,
        &SandboxConfig::default(),
        default_poster_cache(),
        &env::temp_dir(),
    )
    .await
}

/// Draw or return the cached JPEG of a validated video, an image or a PDF, using explicit
/// sandbox config, bounded cache, and scratch directory.
pub async fn poster_with(
    file: &Resolved,
    catalog: &Catalog,
    config: &SandboxConfig,
    cache: &PosterCache,
    scratch_root: &Path,
) -> Result<Bytes, MediaError> {
    poster_with_limiter(file, catalog, config, cache, scratch_root, None).await
}

/// Draw or return the cached JPEG, gating only cache misses with `admission`.
///
/// While the NSFW mode is `reject`, a PDF's first page is scored too, as nothing else scores
/// a PDF: over the threshold, or without a score, there is no picture. The PDF stays public.
pub async fn poster_with_limiter(
    file: &Resolved,
    catalog: &Catalog,
    config: &SandboxConfig,
    cache: &PosterCache,
    scratch_root: &Path,
    admission: Option<(&Limiter, RateKey)>,
) -> Result<Bytes, MediaError> {
    let drawn = drawn(file).ok_or(MediaError::Unsupported)?;
    let judge = match drawn {
        Drawn::FirstPage => catalog
            .nsfw_policy()
            .await?
            .filter(|policy| policy.mode == Mode::Reject),
        _ => None,
    };
    // A picture that another policy let through is drawn and judged again.
    let revision = match &judge {
        Some(policy) => u32::try_from(policy.revision).ok(),
        None => file
            .facts
            .revision
            .filter(|_| !matches!(drawn, Drawn::FirstPage)),
    };
    let key: CacheKey = (file.generation(), revision);

    // Check cache FIRST, then re-verify authorization + backing object existence on EVERY hit.
    // Cache hits never write rate rows.
    let cached = cache
        .inner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key);
    if let Some(bytes) = cached {
        match catalog.verify_resolved(file).await {
            // Empty stands for a page that cannot be drawn or is over the threshold.
            Ok(()) if bytes.is_empty() => return Err(MediaError::Invalid),
            Ok(()) => return Ok(bytes),
            Err(err) => {
                cache
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
                return Err(err.into());
            }
        }
    }

    if file.size > config.picture_max_bytes {
        return Err(MediaError::TooLarge);
    }
    let first_page = matches!(drawn, Drawn::FirstPage);
    let work_permit = if let Some((limiter, rate_key)) = admission {
        Some(
            limiter
                .reserve(rate_key, Class::ExpensiveWork)
                .await
                .map_err(|err| match err {
                    LimitError::ClientRateLimited { retry_after_secs } => {
                        MediaError::RateLimited(retry_after_secs)
                    }
                    LimitError::GlobalSaturated { retry_after_secs } => {
                        MediaError::Saturated(retry_after_secs)
                    }
                    LimitError::Unavailable => MediaError::Unavailable,
                })?,
        )
    } else {
        None
    };

    let result = draw_uncached(file, catalog, config, cache, scratch_root, drawn, judge).await;
    if let Some(permit) = work_permit {
        let _ = permit.release().await;
    }
    let jpeg = match result {
        // Remembered, or one PDF asked for again and again would keep the sidecar busy.
        Err(MediaError::Invalid | MediaError::Timeout) if first_page => Bytes::new(),
        result => result?,
    };

    // Re-authorize after extraction and permit release before caching/returning
    // so revocation during extraction or permit settlement never leaks or caches bytes.
    catalog.verify_resolved(file).await?;

    cache
        .inner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, jpeg.clone(), Instant::now() + DERIVATIVE_TTL);
    if jpeg.is_empty() {
        return Err(MediaError::Invalid);
    }
    Ok(jpeg)
}

/// Empty for a page that is over the threshold of `judge`.
async fn draw_uncached(
    file: &Resolved,
    catalog: &Catalog,
    config: &SandboxConfig,
    cache: &PosterCache,
    scratch_root: &Path,
    drawn: Drawn<'_>,
    judge: Option<Policy>,
) -> Result<Bytes, MediaError> {
    // Acquire bounded poster slot without queuing; busy returns 503 + Retry-After: 1.
    let _permit = Arc::clone(&cache.slots)
        .try_acquire_owned()
        .map_err(|_| MediaError::Busy)?;

    // Dropping the copy on timeout removes it, so no full copy outlives a purge.
    let mut scratch = tokio::time::timeout(cache.source_deadline, async {
        let opened = catalog.open_resolved(file, None).await?;
        Scratch::materialize(scratch_root, opened.stream, config.picture_max_bytes)
            .await
            .map_err(|err| match err {
                crate::storage::StoreError::TooLarge => MediaError::TooLarge,
                crate::storage::StoreError::Absent => MediaError::NotFound,
                crate::storage::StoreError::Integrity => MediaError::Integrity,
                _ => MediaError::Unavailable,
            })
    })
    .await
    .map_err(|_| MediaError::Unavailable)??;

    let page = match drawn {
        Drawn::Video(format) => return sandbox::extract_poster(&mut scratch, format, config).await,
        // Not in the slots of uploads, which would lose their preview for good.
        Drawn::Image(token) => {
            return sandbox::run_raster_thumbnail(&mut scratch, token, config).await;
        }
        Drawn::FirstPage => sandbox::first_page(&mut scratch, config).await?,
    };
    drop(scratch);
    catalog.save_pages(&file.link, page.pages).await?;
    if let Some(policy) = judge {
        let score = score_page(&page.jpeg, catalog, &policy, scratch_root);
        let score = tokio::time::timeout(SCORE_PAGE_TIMEOUT, score)
            .await
            .map_err(|_| MediaError::Unavailable)??;
        if score > policy.threshold {
            return Ok(Bytes::new());
        }
    }
    Ok(page.jpeg)
}

async fn score_page(
    jpeg: &Bytes,
    catalog: &Catalog,
    policy: &Policy,
    scratch_root: &Path,
) -> Result<f32, MediaError> {
    let (scorer, config) = catalog.scoring().ok_or(MediaError::Unavailable)?;
    let stream = futures_util::stream::iter([Ok(jpeg.clone())]).boxed();
    let mut copy = Scratch::materialize(scratch_root, stream, MAX_POSTER_BYTES as u64)
        .await
        .map_err(|_| MediaError::Unavailable)?;
    // Not through `frames`: its slots are for the check of uploads.
    let taken: Vec<Frame> = sandbox::run_raster_frames(&mut copy, "jpeg", policy.sampling, config)
        .await
        .map_err(|_| MediaError::Unavailable)?
        .into_iter()
        .map(|sampled| sampled.frame)
        .collect();
    let scores = scorer.score(&taken).await;
    scores
        .map_err(|_| MediaError::Unavailable)?
        .into_iter()
        .reduce(f32::max)
        .ok_or(MediaError::Unavailable)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use futures_util::{StreamExt, stream};
    use sqlx::PgPool;

    use super::*;
    use crate::{
        catalog::{ByteKind, CanonicalName, Limits},
        limits::LimitConfig,
        retention::Retention,
        storage::Store,
    };

    #[test]
    fn pictures_keep_their_shape_between_384_and_1024() {
        for (size, sides) in [
            ((1000, 250), (1000, 250)),
            ((250, 4000), (64, 1024)),
            ((1920, 1080), (1024, 576)),
            ((16, 8), (384, 192)),
            ((10_000, 1), (1024, 1)),
        ] {
            assert_eq!(picture_size(Some(size)), sides);
        }
        assert_eq!(picture_size(None), (384, 384));
    }

    #[sqlx::test]
    async fn poster_cache_hit_skips_limiter_and_miss_gates_on_expensive_work(pool: PgPool) {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let store = Store::local(&data).unwrap();
        let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
        let staged = catalog
            .stage(stream::iter([Ok(Bytes::from_static(b"video-bytes"))]).boxed())
            .await
            .unwrap();
        let link = catalog
            .publish(
                staged,
                CanonicalName::new("clip.mp4", ".mp4"),
                ByteKind::Binary,
                Retention::Fixed { days: 10 },
            )
            .await
            .unwrap();

        // Mark generation_facts as a validated mp4 video so that it has a poster.
        sqlx::query(
            "INSERT INTO fhost.generation_facts
             (generation, revision, byte_kind, byte_class, media_kind, media_width, media_height, media_duration_ms)
             SELECT generation, 1, 'binary', 'mp4', 'video', 640, 360, 1000
             FROM fhost.payloads WHERE digest = (SELECT digest FROM fhost.links WHERE id = $1)",
        )
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();

        let resolved = catalog.resolve(&format!("{}.mp4", link.id)).await.unwrap();
        let cfg = SandboxConfig::with_socket_and_scratch(
            Some(dir.path().join("missing-sandbox.sock")),
            1024,
            dir.path().join("scratch"),
        );
        let cache = PosterCache::default();
        let limiter = Limiter::new(
            pool.clone(),
            LimitConfig {
                costly_jobs_per_client: 1,
                costly_jobs_global: 2,
                ..LimitConfig::default()
            },
        );
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));

        // Populate cache directly, then occupy the client's sole ExpensiveWork slot.
        let key: CacheKey = (resolved.generation(), resolved.facts.revision);
        let sentinel = Bytes::from_static(b"\xff\xd8\xff\xd9");
        cache
            .inner
            .lock()
            .unwrap()
            .insert(key, sentinel.clone(), Instant::now() + DERIVATIVE_TTL);
        let held = limiter
            .reserve(RateKey::client(ip), Class::ExpensiveWork)
            .await
            .unwrap();

        // Cache hit must succeed WITHOUT writing rate rows or checking ExpensiveWork admission.
        let hit = poster_with_limiter(
            &resolved,
            &catalog,
            &cfg,
            &cache,
            dir.path(),
            Some((&limiter, RateKey::client(ip))),
        )
        .await
        .unwrap();
        assert_eq!(hit, sentinel);

        // Cache miss while slot is held must fail with RateLimited (429), not hit sandbox.
        cache.inner.lock().unwrap().remove(&key);
        let miss = poster_with_limiter(
            &resolved,
            &catalog,
            &cfg,
            &cache,
            dir.path(),
            Some((&limiter, RateKey::client(ip))),
        )
        .await;
        assert!(matches!(miss, Err(MediaError::RateLimited(_))), "{miss:?}");

        held.release().await.unwrap();
    }

    /// `choose` with these draws, one for each window: how far into it the moment falls.
    fn chosen(times: &[u64], gap: u64, max: usize, draws: &[u64]) -> Vec<usize> {
        let mut draws = draws.iter();
        let found = choose(times, gap, max, || Ok(*draws.next().expect("a draw"))).unwrap();
        assert_eq!(draws.next(), None, "a draw left over");
        found
    }

    #[test]
    fn a_picture_is_taken_at_a_random_moment_of_each_window() {
        let second: Vec<u64> = (0..10).collect();
        // Eight seconds between the ends, in windows of 2, 3 and 3.
        assert_eq!(chosen(&second, 3, 600, &[0, 0, 0]), [0, 1, 3, 6, 9]);
        assert_eq!(chosen(&second, 3, 600, &[1, 2, 2]), [0, 2, 5, 8, 9]);
        // A draw past the window wraps within it.
        assert_eq!(chosen(&second, 3, 600, &[2, 3, 3]), [0, 1, 3, 6, 9]);
    }

    #[test]
    fn a_long_hold_counts_for_twice_the_gap() {
        // Blue, ten minutes of red, two more blue ones: red is all but one of the windows.
        let held = [0, 100, 600_100, 600_200];
        assert_eq!(chosen(&held, 5000, 120, &[0, 0, 0]), [0, 1, 3]);
        // The last moment of the last window falls in the picture after the hold.
        assert_eq!(chosen(&held, 5000, 120, &[3365, 3365, 3366]), [0, 1, 2, 3]);
        // A picture on screen for two windows is taken once.
        assert_eq!(chosen(&[0, 1, 11, 12], 1, 600, &[0; 3]), [0, 1, 2, 3]);
    }

    #[test]
    fn however_short_there_is_a_middle_sample() {
        assert_eq!(chosen(&[0, 1, 2], 1000, 120, &[0]), [0, 1, 2]);
        assert_eq!(chosen(&[0, 7], 1000, 120, &[]), [0, 1]);
        assert_eq!(chosen(&[0], 1000, 1, &[]), [0]);
        assert!(chosen(&[], 1000, 120, &[]).is_empty());
    }

    #[test]
    fn the_frame_limit_holds() {
        let many: Vec<u64> = (0..2000).collect();
        for max in [1, 2, 3, 600] {
            let mut next = 0u64;
            let found = choose(&many, 2, max, || {
                next = next.wrapping_add(0x9e37_79b9_7f4a_7c15);
                Ok(next)
            });
            let found = found.unwrap();
            assert!(
                (max.min(3)..=max).contains(&found.len()),
                "{max}: {found:?}"
            );
            assert!(found.is_sorted_by(|a, b| a < b));
            if max >= 3 {
                assert_eq!((found[0], found[found.len() - 1]), (0, 1999));
            }
        }
        // Below three nothing is certain, and every picture is within reach, the ends too.
        assert_eq!(chosen(&many, 2, 1, &[0]), [0]);
        assert_eq!(chosen(&many, 2, 1, &[2001]), [1999]);
        assert_eq!(chosen(&many, 2, 2, &[0, 0]), [0, 2]);
    }

    #[test]
    fn a_long_file_keeps_its_start() {
        let long: Vec<u64> = (0..2000).collect();
        // Ten windows: five as wide as the gap from the start, five over the rest.
        assert_eq!(
            chosen(&long, 5, 12, &[0; 10]),
            [0, 1, 6, 11, 16, 21, 26, 420, 815, 1209, 1604, 1999]
        );
        // Three: two of them are half, rounded up.
        assert_eq!(chosen(&long, 5, 5, &[4, 4, 0]), [0, 5, 10, 11, 1999]);
        // A single window has no others to leave the rest to.
        assert_eq!(chosen(&long, 5, 3, &[1000]), [0, 1001, 1999]);
    }

    #[test]
    fn no_randomness_is_an_error_and_not_a_schedule() {
        let found = choose(&[0, 1, 2], 1, 120, || Err(MediaError::Unavailable));
        assert_eq!(found, Err(MediaError::Unavailable));
    }

    #[test]
    fn restart_markers_are_followed_through_every_scan() {
        // An interval of 1; an APP1 that holds markers; scan data with FF 00 and fill bytes.
        let head = b"\xff\xd8\xff\xe1\0\x06\xff\xda\xff\xd9\xff\xdd\0\x04\0\x01";
        let sos = b"\xff\xda\0\x02";
        let turn: Vec<u8> = (0..10).flat_map(|i| [7, 0xff, 0xd0 + i % 8]).collect();
        let jpeg = |scan: &[u8]| [&head[..], sos, &turn, sos, scan, b"\xff\xd9"].concat();
        assert_eq!(restarts_in_order(&jpeg(&turn)), Some(()));
        let filled = b"\xff\0\xff\xff\xd0\xff\xff\0\xff\xd1";
        assert_eq!(restarts_in_order(&jpeg(filled)), Some(()));
        // The decoder reads a length after FF 01.
        let tem = [&head[..], b"\xff\x01", sos, b"\xff\xd9"].concat();
        assert_eq!(restarts_in_order(&tem), None);
        for scan in [&b"\xff\xd1"[..], b"\xff\xd0\xff\xd0"] {
            assert_eq!(restarts_in_order(&jpeg(scan)), None, "{scan:?}");
        }
        let off = b"\xff\xdd\0\x04\0\0";
        let turned_off = [&head[..], off, sos, b"\xff\xd0\xff\xd9"].concat();
        assert_eq!(restarts_in_order(&turned_off), None);
        for cut in [
            &b"\xff\xe0\0\x01"[..],
            b"\xff\xe0\0\x09ab",
            b"\xff\xda\0\x02ab\xff",
        ] {
            assert_eq!(
                restarts_in_order(&[&head[..], cut].concat()),
                None,
                "{cut:?}"
            );
        }
    }

    #[test]
    fn posters_retire_by_generation_and_age() {
        let [kept, dropped] = [1, 2].map(Uuid::from_u128);
        let cache = PosterCache::default();
        let jpeg = Bytes::from_static(b"poster");
        let expires = Instant::now() + DERIVATIVE_TTL;
        cache.lock().insert((kept, Some(1)), jpeg.clone(), expires);
        cache
            .lock()
            .insert((dropped, Some(1)), jpeg.clone(), expires);

        cache.invalidate(dropped);
        assert_eq!(cache.sweep(), vec![kept]);
        assert_eq!(cache.lock().total_bytes, jpeg.len());

        cache.lock().insert((kept, Some(1)), jpeg, Instant::now());
        assert!(cache.lock().get(&(kept, Some(1))).is_none());
        assert!(cache.sweep().is_empty());
        assert_eq!(cache.lock().total_bytes, 0);
    }
}
