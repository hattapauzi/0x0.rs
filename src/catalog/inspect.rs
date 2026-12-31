use std::{fmt, io::Cursor};

use bytes::Bytes;
use futures_util::{Stream, TryStreamExt, stream};
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt, SeekFrom},
};

use super::{ByteClass, ByteKind, Catalog, Error, FileFacts, Staged};
use crate::storage::{Scratch, StoreError};

/// Inspection revision persisted in `fhost.generation_facts`.
const INSPECT_REVISION: u32 = 1;

/// Maximum prefix bytes kept in memory for signature and markup sniffing.
pub(super) const HEAD_LIMIT: usize = 64 * 1024;

/// Maximum bytes of trimmed prefix inspected for HTML/SVG/XML markup sniffing.
const MARKUP_SNIFF_LIMIT: usize = 4096;

/// Maximum Central Directory entries parsed before failing closed.
const MAX_ZIP_ENTRIES: u64 = 65_536;

/// Maximum Central Directory byte length parsed before failing closed.
const MAX_ZIP_CD_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum trailing bytes searched for the ZIP End of Central Directory record.
const MAX_EOCD_SEARCH: u64 = 65_535 + 22;

const EOCD_LEN: usize = 22;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_FIXED_LEN: usize = 56;
const CD_HEADER_LEN: usize = 46;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectError {
    /// Detected prohibited executable or archive type (PE, Java class, JAR). (HTTP 415)
    Prohibited,
    /// Inspection could not complete safely (backend/DB error, lease lost,
    /// scratch I/O failure, or indeterminate/oversized archive metadata). (HTTP 503)
    Unavailable,
    /// Staged object failed integrity or size verification.
    Integrity,
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prohibited => "prohibited file type",
            Self::Unavailable => "file inspection unavailable",
            Self::Integrity => "staged object integrity verification failed",
        })
    }
}

impl std::error::Error for InspectError {}

impl From<Error> for InspectError {
    fn from(error: Error) -> Self {
        match error {
            Error::Integrity | Error::Absent => Self::Integrity,
            _ => Self::Unavailable,
        }
    }
}

impl From<StoreError> for InspectError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Integrity | StoreError::Absent => Self::Integrity,
            StoreError::Unavailable | StoreError::InvalidRange | StoreError::TooLarge => {
                Self::Unavailable
            }
        }
    }
}

/// Incremental UTF-8 + plain-text validator that handles multi-byte sequences
/// split across arbitrary chunk boundaries.
struct Utf8TextTracker {
    pending: [u8; 4],
    pending_len: usize,
    is_text: bool,
}

impl Utf8TextTracker {
    fn new() -> Self {
        Self {
            pending: [0; 4],
            pending_len: 0,
            is_text: true,
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        if !self.is_text || chunk.is_empty() {
            return;
        }
        if chunk.iter().any(|&b| {
            b == 0x00
                || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0B | 0x0C))
                || b == 0x7F
        }) {
            self.is_text = false;
            return;
        }

        let mut offset = 0;
        if self.pending_len > 0 {
            let need = (4 - self.pending_len).min(chunk.len());
            self.pending[self.pending_len..self.pending_len + need].copy_from_slice(&chunk[..need]);
            let combined_len = self.pending_len + need;
            match std::str::from_utf8(&self.pending[..combined_len]) {
                Ok(_) => {
                    self.pending_len = 0;
                    offset = need;
                }
                Err(err) => {
                    if err.error_len().is_some() {
                        // Consume only the first complete codepoint if valid bytes were added.
                        let valid = err.valid_up_to();
                        if valid == 0 {
                            self.is_text = false;
                            return;
                        }
                        if valid < self.pending_len {
                            self.is_text = false;
                            return;
                        }
                        offset = valid - self.pending_len;
                        self.pending_len = 0;
                    } else {
                        let valid = err.valid_up_to();
                        if valid > 0 {
                            // Completed the prior sequence and started another incomplete one.
                            if valid < self.pending_len {
                                self.is_text = false;
                                return;
                            }
                            offset = valid - self.pending_len;
                            self.pending_len = 0;
                        } else {
                            // Still incomplete; need more bytes from a subsequent chunk.
                            self.pending_len = combined_len;
                            return;
                        }
                    }
                }
            }
        }

        let rest = &chunk[offset..];
        match std::str::from_utf8(rest) {
            Ok(_) => {}
            Err(err) => {
                if err.error_len().is_some() {
                    self.is_text = false;
                } else {
                    let tail = &rest[err.valid_up_to()..];
                    self.pending[..tail.len()].copy_from_slice(tail);
                    self.pending_len = tail.len();
                }
            }
        }
    }

    fn finish(self) -> bool {
        self.is_text && self.pending_len == 0
    }
}

fn is_zip_signature(head: &[u8]) -> bool {
    head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
}

fn is_java_class(head: &[u8]) -> bool {
    if head.len() < 8 || head[..4] != [0xCA, 0xFE, 0xBA, 0xBE] {
        return false;
    }
    let major = u16::from_be_bytes([head[6], head[7]]);
    // Java class major versions start at 45 (JDK 1.1); cap at 80 for forward compatibility.
    // Mach-O universal fat binaries store nfat_arch (typically 1..=20) in bytes 4..8.
    (45..=80).contains(&major)
}

fn pe_header_offset(head: &[u8], total_size: u64) -> Option<u64> {
    if head.len() < 0x40 || !head.starts_with(b"MZ") {
        return None;
    }
    let offset = u32::from_le_bytes([head[0x3C], head[0x3D], head[0x3E], head[0x3F]]) as u64;
    if offset < 0x40 {
        return None;
    }
    offset
        .checked_add(4)
        .filter(|&end| end <= total_size)
        .map(|_| offset)
}

fn is_mp4(head: &[u8]) -> bool {
    if head.len() < 12 || &head[4..8] != b"ftyp" {
        return false;
    }
    matches!(
        &head[8..12],
        b"isom"
            | b"iso2"
            | b"iso3"
            | b"iso4"
            | b"iso5"
            | b"iso6"
            | b"avc1"
            | b"av01"
            | b"mp41"
            | b"mp42"
            | b"mmp4"
            | b"M4V "
            | b"M4A "
            | b"f4v "
            | b"dash"
    )
}

fn is_webm(head: &[u8]) -> bool {
    if head.len() < 12 || head[..4] != [0x1A, 0x45, 0xDF, 0xA3] {
        return false;
    }
    let window = &head[..head.len().min(64)];
    window.windows(4).any(|w| w.eq_ignore_ascii_case(b"webm"))
}

fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if is_ascii_ws(first) {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn trim_bom_ws_and_comments(mut bytes: &[u8]) -> &[u8] {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        bytes = rest;
    }
    loop {
        bytes = trim_ascii_ws(bytes);
        let Some(after_open) = bytes.strip_prefix(b"<!--") else {
            break;
        };
        let Some(close_pos) = after_open.windows(3).position(|w| w == b"-->") else {
            break;
        };
        bytes = &after_open[close_pos + 3..];
    }
    bytes
}

fn starts_with_tag(lower: &[u8], tag: &[u8]) -> bool {
    let Some(rest) = lower.strip_prefix(tag) else {
        return false;
    };
    match rest.first() {
        None => true,
        Some(&b) => is_ascii_ws(b) || matches!(b, b'>' | b'/'),
    }
}

fn doctype_kind(lower: &[u8]) -> Option<&'static str> {
    let rest = lower.strip_prefix(b"<!doctype")?;
    let first = *rest.first()?;
    if !is_ascii_ws(first) {
        return None;
    }
    let after_ws = trim_ascii_ws(rest);
    if starts_with_tag(after_ws, b"svg") {
        Some("svg")
    } else if starts_with_tag(after_ws, b"html") {
        Some("html")
    } else {
        None
    }
}

fn contains_tag(lower: &[u8], tag: &[u8]) -> bool {
    lower.windows(tag.len()).enumerate().any(|(idx, win)| {
        win == tag
            && matches!(
                lower.get(idx + tag.len()),
                Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/') | None
            )
    })
}

fn contains_doctype_svg(lower: &[u8]) -> bool {
    let needle = b"<!doctype";
    lower
        .windows(needle.len())
        .enumerate()
        .any(|(idx, win)| win == needle && doctype_kind(&lower[idx..]) == Some("svg"))
}

fn is_xml_pi(lower: &[u8]) -> bool {
    let Some(rest) = lower.strip_prefix(b"<?xml") else {
        return false;
    };
    matches!(rest.first(), Some(&b) if is_ascii_ws(b) || matches!(b, b'?' | b'-'))
}

fn sniff_markup(head: &[u8]) -> Option<&'static str> {
    let trimmed = trim_bom_ws_and_comments(head);
    if !trimmed.starts_with(b"<") {
        return None;
    }
    let sample_len = trimmed.len().min(MARKUP_SNIFF_LIMIT);
    let lower: Vec<u8> = trimmed[..sample_len]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();

    if starts_with_tag(&lower, b"<svg") || doctype_kind(&lower) == Some("svg") {
        return Some("svg");
    }
    if is_xml_pi(&lower) {
        if contains_tag(&lower, b"<svg") || contains_doctype_svg(&lower) {
            return Some("svg");
        }
        return Some("xml");
    }
    if doctype_kind(&lower) == Some("html")
        || starts_with_tag(&lower, b"<html")
        || starts_with_tag(&lower, b"<head")
        || starts_with_tag(&lower, b"<body")
        || starts_with_tag(&lower, b"<script")
        || starts_with_tag(&lower, b"<iframe")
        || starts_with_tag(&lower, b"<object")
        || starts_with_tag(&lower, b"<embed")
        || starts_with_tag(&lower, b"<style")
        || starts_with_tag(&lower, b"<title")
        || starts_with_tag(&lower, b"<meta")
    {
        return Some("html");
    }
    None
}

/// Starts with the size of a DIB header that a browser decodes.
fn is_dib_header(data: &[u8]) -> bool {
    data.first_chunk()
        .is_some_and(|&size| matches!(u32::from_le_bytes(size), 12 | 16..=64 | 108 | 124))
}

/// An ICO or CUR whose directory fits in the file, with an entry that points at a PNG or
/// a DIB. What lies past `head` is taken for one.
fn is_icon(head: &[u8], size: u64) -> bool {
    let Some(&count) = head.get(4..).and_then(|rest| rest.first_chunk()) else {
        return false;
    };
    let end = 6 + 16 * usize::from(u16::from_le_bytes(count));
    if end == 6 || end as u64 > size {
        return false;
    }
    end > head.len()
        || head[6..end].chunks_exact(16).any(|entry| {
            let at = read_u32_le(entry, 12) as usize;
            at as u64 + 4 <= size
                && head
                    .get(at..at + 4)
                    .is_none_or(|image| image == b"\x89PNG" || is_dib_header(image))
        })
}

/// Whether a walk over the top-level boxes within the head meets one that QuickTime and MP4
/// players start from: `ftyp` need not come first. A box's type counts before its size,
/// as a size of 0 means "to the end of the file".
fn has_movie_box(head: &[u8]) -> bool {
    let word = |at: usize| head.get(at..)?.first_chunk::<8>();
    let mut at = 0;
    while let Some(&[a, b, c, d, ref kind @ ..]) = word(at) {
        if matches!(
            kind,
            b"ftyp"
                | b"moov"
                | b"mdat"
                | b"pnot"
                | b"udta"
                | b"ediw"
                | b"wide"
                | b"free"
                | b"junk"
                | b"pict"
                | b"skip"
                | b"uuid"
                | b"prfl"
        ) {
            return true;
        }
        let size = match u32::from_be_bytes([a, b, c, d]) {
            1 => word(at + 8).map_or(0, |large| u64::from_be_bytes(*large)),
            size => size.into(),
        };
        let next = usize::try_from(size)
            .ok()
            .filter(|&size| size >= 8)
            .and_then(|size| at.checked_add(size));
        let Some(next) = next else { break };
        at = next;
    }
    false
}

/// Pictures and videos that are neither decoded nor served inline, named so that they
/// count as media (`fhost.is_media`). Only what browsers themselves reject a file for may
/// rule one out, or junk in an ignored field would let a picture through.
fn other_media(head: &[u8], size: u64) -> Option<&'static str> {
    Some(match head {
        [_, _, _, _, b'f', b't', b'y', b'p', ..] => "ftyp",
        [0x1A, 0x45, 0xDF, 0xA3, ..] => "ebml",
        [b'I', b'I', 42 | 43, 0, ..] | [b'M', b'M', 0, 42 | 43, ..] => "tiff",
        [0xFF, 0x0A, ..] => "jxl",
        [0, 0, 0, 0x0C, rest @ ..] if rest.starts_with(b"JXL \r\n\x87\n") => "jxl",
        [b'B', b'M', ..] if head.get(14..).is_some_and(is_dib_header) => "bmp",
        [0, 0, 1 | 2, 0, ..] if is_icon(head, size) => "ico",
        _ if has_movie_box(head) => "ftyp",
        _ => return None,
    })
}

pub(super) fn classify_head(head: &[u8], size: u64, is_text: bool) -> (ByteKind, ByteClass) {
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return (ByteKind::Binary, ByteClass::Format("jpeg".into()));
    }
    if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return (ByteKind::Binary, ByteClass::Format("png".into()));
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return (ByteKind::Binary, ByteClass::Format("gif".into()));
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return (ByteKind::Binary, ByteClass::Format("webp".into()));
    }
    if is_mp4(head) {
        return (ByteKind::Binary, ByteClass::Format("mp4".into()));
    }
    if is_webm(head) {
        return (ByteKind::Binary, ByteClass::Format("webm".into()));
    }
    if head.starts_with(b"%PDF-") {
        return (ByteKind::Binary, ByteClass::Format("pdf".into()));
    }
    if let Some(markup) = sniff_markup(head) {
        let kind = if is_text {
            ByteKind::Text
        } else {
            ByteKind::Binary
        };
        return (kind, ByteClass::Format(markup.into()));
    }
    if is_text {
        // Real headers of the formats below hold bytes that no text has.
        (ByteKind::Text, ByteClass::Text)
    } else if let Some(token) = other_media(head, size) {
        (ByteKind::Binary, ByteClass::Format(token.into()))
    } else {
        (ByteKind::Binary, ByteClass::Binary)
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

fn is_jar_entry_name(raw_name: &[u8]) -> bool {
    // Normalize separators and collapse redundant `.`, `..`, and empty segments.
    let normalized: Vec<u8> = raw_name
        .iter()
        .map(|&b| if b == b'\\' { b'/' } else { b })
        .collect();
    let mut segments: Vec<&[u8]> = Vec::new();
    for segment in normalized.split(|&b| b == b'/') {
        if segment.is_empty() || segment == b"." {
            continue;
        }
        if segment == b".." {
            segments.pop();
            continue;
        }
        segments.push(segment);
    }
    if let Some(last) = segments.last()
        && last.len() >= 6
        && last[last.len() - 6..].eq_ignore_ascii_case(b".class")
    {
        return true;
    }
    segments.len() == 2
        && segments[0].eq_ignore_ascii_case(b"META-INF")
        && segments[1].eq_ignore_ascii_case(b"MANIFEST.MF")
}

fn has_jar_extra_field(extra: &[u8]) -> Result<bool, InspectError> {
    let mut pos = 0;
    while pos < extra.len() {
        let header_end = pos.checked_add(4).ok_or(InspectError::Unavailable)?;
        if header_end > extra.len() {
            return Err(InspectError::Unavailable);
        }
        let header_id = read_u16_le(extra, pos);
        let data_size = read_u16_le(extra, pos + 2) as usize;
        let next = header_end
            .checked_add(data_size)
            .ok_or(InspectError::Unavailable)?;
        if next > extra.len() {
            return Err(InspectError::Unavailable);
        }
        if header_id == 0xCAFE {
            return Ok(true);
        }
        pos = next;
    }
    Ok(false)
}

async fn inspect_zip_reader<R: AsyncRead + AsyncSeek + Unpin>(
    reader: &mut R,
    file_len: u64,
) -> Result<(), InspectError> {
    if file_len < EOCD_LEN as u64 {
        return Err(InspectError::Unavailable);
    }

    let search_len = file_len.min(MAX_EOCD_SEARCH);
    let search_start = file_len - search_len;
    reader
        .seek(SeekFrom::Start(search_start))
        .await
        .map_err(|_| InspectError::Unavailable)?;
    let mut tail = vec![0u8; search_len as usize];
    reader
        .read_exact(&mut tail)
        .await
        .map_err(|_| InspectError::Unavailable)?;

    let mut eocd_rel = None;
    for i in (0..=tail.len() - EOCD_LEN).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment_len = read_u16_le(&tail, i + 20) as usize;
            if i + EOCD_LEN + comment_len == tail.len() {
                eocd_rel = Some(i);
                break;
            }
        }
    }
    let eocd_rel = eocd_rel.ok_or(InspectError::Unavailable)?;
    let eocd = &tail[eocd_rel..eocd_rel + EOCD_LEN];
    let eocd_offset = search_start + eocd_rel as u64;

    let disk_number = read_u16_le(eocd, 4);
    let cd_disk = read_u16_le(eocd, 6);
    let entries_on_disk_16 = read_u16_le(eocd, 8);
    let total_entries_16 = read_u16_le(eocd, 10);
    let cd_size_32 = read_u32_le(eocd, 12);
    let cd_offset_32 = read_u32_le(eocd, 16);

    let (total_entries, cd_size, cd_offset, cd_limit) = if entries_on_disk_16 == u16::MAX
        || total_entries_16 == u16::MAX
        || cd_size_32 == u32::MAX
        || cd_offset_32 == u32::MAX
    {
        if eocd_offset < ZIP64_LOCATOR_LEN as u64 {
            return Err(InspectError::Unavailable);
        }
        let locator_offset = eocd_offset - ZIP64_LOCATOR_LEN as u64;
        reader
            .seek(SeekFrom::Start(locator_offset))
            .await
            .map_err(|_| InspectError::Unavailable)?;
        let mut loc = [0u8; ZIP64_LOCATOR_LEN];
        reader
            .read_exact(&mut loc)
            .await
            .map_err(|_| InspectError::Unavailable)?;
        if &loc[..4] != b"PK\x06\x07" {
            return Err(InspectError::Unavailable);
        }
        let loc_cd_disk = read_u32_le(&loc, 4);
        let zip64_eocd_offset = read_u64_le(&loc, 8);
        let total_disks = read_u32_le(&loc, 16);
        if loc_cd_disk != 0 || total_disks != 1 {
            return Err(InspectError::Unavailable);
        }
        if zip64_eocd_offset
            .checked_add(ZIP64_EOCD_FIXED_LEN as u64)
            .is_none_or(|end| end > locator_offset)
        {
            return Err(InspectError::Unavailable);
        }
        reader
            .seek(SeekFrom::Start(zip64_eocd_offset))
            .await
            .map_err(|_| InspectError::Unavailable)?;
        let mut z64 = [0u8; ZIP64_EOCD_FIXED_LEN];
        reader
            .read_exact(&mut z64)
            .await
            .map_err(|_| InspectError::Unavailable)?;
        if &z64[..4] != b"PK\x06\x06" {
            return Err(InspectError::Unavailable);
        }
        let record_size = read_u64_le(&z64, 4);
        if record_size < (ZIP64_EOCD_FIXED_LEN - 12) as u64 {
            return Err(InspectError::Unavailable);
        }
        let disk_num = read_u32_le(&z64, 16);
        let z64_cd_disk = read_u32_le(&z64, 20);
        let z64_entries_disk = read_u64_le(&z64, 24);
        let z64_entries_total = read_u64_le(&z64, 32);
        let z64_cd_size = read_u64_le(&z64, 40);
        let z64_cd_offset = read_u64_le(&z64, 48);
        if disk_num != 0 || z64_cd_disk != 0 || z64_entries_disk != z64_entries_total {
            return Err(InspectError::Unavailable);
        }
        (
            z64_entries_total,
            z64_cd_size,
            z64_cd_offset,
            zip64_eocd_offset,
        )
    } else {
        if disk_number != 0 || cd_disk != 0 || entries_on_disk_16 != total_entries_16 {
            return Err(InspectError::Unavailable);
        }
        (
            total_entries_16 as u64,
            cd_size_32 as u64,
            cd_offset_32 as u64,
            eocd_offset,
        )
    };

    // Enforce metadata caps BEFORE any entry allocation.
    if total_entries > MAX_ZIP_ENTRIES || cd_size > MAX_ZIP_CD_BYTES {
        return Err(InspectError::Unavailable);
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= cd_limit)
        .ok_or(InspectError::Unavailable)?;

    reader
        .seek(SeekFrom::Start(cd_offset))
        .await
        .map_err(|_| InspectError::Unavailable)?;

    let mut pos = cd_offset;
    let mut header = [0u8; CD_HEADER_LEN];
    let mut name_buf = Vec::new();
    let mut extra_buf = Vec::new();

    for _ in 0..total_entries {
        let header_end = pos
            .checked_add(CD_HEADER_LEN as u64)
            .filter(|&end| end <= cd_end)
            .ok_or(InspectError::Unavailable)?;
        reader
            .read_exact(&mut header)
            .await
            .map_err(|_| InspectError::Unavailable)?;
        if &header[..4] != b"PK\x01\x02" {
            return Err(InspectError::Unavailable);
        }
        let name_len = read_u16_le(&header, 28) as usize;
        let extra_len = read_u16_le(&header, 30) as usize;
        let comment_len = read_u16_le(&header, 32) as u64;
        let entry_end = header_end
            .checked_add(name_len as u64)
            .and_then(|v| v.checked_add(extra_len as u64))
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
            .ok_or(InspectError::Unavailable)?;

        name_buf.resize(name_len, 0);
        if name_len > 0 {
            reader
                .read_exact(&mut name_buf)
                .await
                .map_err(|_| InspectError::Unavailable)?;
            if is_jar_entry_name(&name_buf) {
                return Err(InspectError::Prohibited);
            }
        }

        extra_buf.resize(extra_len, 0);
        if extra_len > 0 {
            reader
                .read_exact(&mut extra_buf)
                .await
                .map_err(|_| InspectError::Unavailable)?;
            if has_jar_extra_field(&extra_buf)? {
                return Err(InspectError::Prohibited);
            }
        }

        if comment_len > 0 {
            reader
                .seek(SeekFrom::Start(entry_end))
                .await
                .map_err(|_| InspectError::Unavailable)?;
        }
        pos = entry_end;
    }

    if pos != cd_end {
        return Err(InspectError::Unavailable);
    }
    Ok(())
}

fn capture_pe_bytes(
    range_start: u64,
    bytes: &[u8],
    pe_offset: u64,
    pe_sig: &mut [u8; 4],
    pe_mask: &mut u8,
) {
    let range_end = range_start.saturating_add(bytes.len() as u64);
    let pe_end = pe_offset.saturating_add(4);
    let overlap_start = range_start.max(pe_offset);
    let overlap_end = range_end.min(pe_end);
    for pos in overlap_start..overlap_end {
        let dst = (pos - pe_offset) as usize;
        let src = (pos - range_start) as usize;
        pe_sig[dst] = bytes[src];
        *pe_mask |= 1 << dst;
    }
}

/// Reads content of `size` bytes and judges it. `None` is a ZIP longer than the head kept
/// in memory, whose directory [`inspect_long_zip`] reads from a seekable copy.
async fn inspect_stream<E>(
    mut stream: impl Stream<Item = Result<Bytes, E>> + Unpin,
    size: u64,
) -> Result<Option<(ByteKind, ByteClass)>, InspectError>
where
    InspectError: From<E>,
{
    let mut head = Vec::new();
    let mut tracker = Utf8TextTracker::new();
    let mut total_read: u64 = 0;
    let mut checked_prefix = false;
    let mut pe_offset: Option<u64> = None;
    let mut pe_sig = [0u8; 4];
    let mut pe_mask: u8 = 0;

    while let Some(chunk) = stream.try_next().await? {
        let chunk_start = total_read;
        total_read = total_read
            .checked_add(chunk.len() as u64)
            .ok_or(InspectError::Integrity)?;
        if head.len() < HEAD_LIMIT {
            let take = chunk.len().min(HEAD_LIMIT - head.len());
            head.extend_from_slice(&chunk[..take]);
        }
        if !checked_prefix && (head.len() >= 0x40 || total_read == size) {
            checked_prefix = true;
            if is_java_class(&head) {
                return Err(InspectError::Prohibited);
            }
            if !is_zip_signature(&head)
                && let Some(offset) = pe_header_offset(&head, size)
            {
                pe_offset = Some(offset);
                capture_pe_bytes(0, &head, offset, &mut pe_sig, &mut pe_mask);
            }
        }
        if let Some(offset) = pe_offset {
            capture_pe_bytes(chunk_start, &chunk, offset, &mut pe_sig, &mut pe_mask);
            if pe_mask == 0b1111 {
                if &pe_sig == b"PE\0\0" {
                    return Err(InspectError::Prohibited);
                }
                pe_offset = None;
            }
        }
        if (head.len() == HEAD_LIMIT || total_read == size)
            && is_zip_signature(&head)
            && size > head.len() as u64
        {
            return Ok(None);
        }
        tracker.feed(&chunk);
    }

    if total_read != size || pe_offset.is_some() {
        return Err(InspectError::Integrity);
    }
    Ok(Some(if is_zip_signature(&head) {
        let mut cursor = Cursor::new(head.as_slice());
        inspect_zip_reader(&mut cursor, head.len() as u64).await?;
        (ByteKind::Binary, ByteClass::Format("zip".into()))
    } else {
        let is_text = tracker.finish();
        classify_head(&head, size, is_text)
    }))
}

async fn inspect_long_zip(
    file: &mut File,
    size: u64,
) -> Result<(ByteKind, ByteClass), InspectError> {
    let actual_len = file
        .metadata()
        .await
        .map_err(|_| InspectError::Unavailable)?
        .len();
    if actual_len != size {
        return Err(InspectError::Integrity);
    }
    inspect_zip_reader(file, actual_len).await?;
    Ok((ByteKind::Binary, ByteClass::Format("zip".into())))
}

fn inspected((kind, class): (ByteKind, ByteClass)) -> FileFacts {
    FileFacts {
        kind,
        class,
        revision: Some(INSPECT_REVISION),
        media: None,
    }
}

/// [`Catalog::inspect`] for a local file of `size` bytes, read from its beginning. Nothing
/// is written.
pub async fn inspect_file(file: &mut File, size: u64) -> Result<FileFacts, InspectError> {
    file.seek(SeekFrom::Start(0))
        .await
        .map_err(|_| InspectError::Unavailable)?;
    let chunks = stream::try_unfold(&mut *file, |file| async move {
        let mut chunk = vec![0; HEAD_LIMIT];
        let read = file
            .read(&mut chunk)
            .await
            .map_err(|_| InspectError::Unavailable)?;
        chunk.truncate(read);
        Ok::<_, InspectError>((read > 0).then(|| (Bytes::from(chunk), file)))
    });
    let content = match inspect_stream(Box::pin(chunks), size).await? {
        Some(content) => content,
        None => inspect_long_zip(file, size).await?,
    };
    Ok(inspected(content))
}

impl Catalog {
    /// Inspect verified bytes of an owned staged upload without buffering the full
    /// object in memory or extracting archive entries, then persist derived
    /// [`FileFacts`] to `fhost.generation_facts` under the owner fence.
    ///
    /// Returns [`InspectError::Prohibited`] without persisting safe facts when a
    /// Windows PE executable, Java class file, or JAR archive is detected.
    /// Returns [`InspectError::Unavailable`] (fail closed) on backend/lease/scratch
    /// failures or indeterminate/oversized archive metadata.
    pub async fn inspect(&self, staged: &Staged) -> Result<FileFacts, InspectError> {
        let content = match inspect_stream(self.staged_stream(staged).await?, staged.size).await? {
            Some(content) => content,
            None => {
                let scratch_stream = self.staged_stream(staged).await?;
                let fallback = std::env::temp_dir();
                let scratch_root = self.scratch_dir.as_deref().unwrap_or(&fallback);
                let mut scratch =
                    Scratch::materialize(scratch_root, scratch_stream, self.limits.bytes).await?;
                inspect_long_zip(scratch.file_mut(), staged.size).await?
            }
        };

        let facts = inspected(content);
        self.save_staged_facts(staged, &facts).await?;
        Ok(facts)
    }
}
