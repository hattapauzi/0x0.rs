use std::ops::Range;

use axum::http::{HeaderMap, HeaderValue, header};
use sha2::{Digest, Sha256};

use super::errors::Surface;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    Unsatisfiable,
}

/// Parse a single HTTP `Range` header value for a resource of `size` bytes.
///
/// - Returns `Ok(Some(start..end))` (half-open) for valid single `bytes=start-end`,
///   open `bytes=start-`, or suffix `bytes=-n` ranges (clamped to `0..size`).
/// - Returns `Ok(None)` for non-`bytes` range units, invalid UTF-8, or multiple
///   comma-separated ranges (caller should serve the complete `200` response).
/// - Returns `Err(RangeError::Unsatisfiable)` when a single `bytes=` range cannot
///   be satisfied (`size == 0`, `start >= size`, `start > end`, `-0`, overflow,
///   or malformed `bytes=` syntax).
pub fn single_range(value: &[u8], size: u64) -> Result<Option<Range<u64>>, RangeError> {
    let Ok(raw) = std::str::from_utf8(value) else {
        return Ok(None);
    };
    let trimmed = raw.trim_matches([' ', '\t']);
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return Ok(None);
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return Ok(None);
    }
    if spec.contains(',') {
        return Ok(None);
    }
    let spec = spec.trim_matches([' ', '\t']);
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return Err(RangeError::Unsatisfiable);
    };
    if end_str.contains('-') {
        return Err(RangeError::Unsatisfiable);
    }
    if size == 0 {
        return Err(RangeError::Unsatisfiable);
    }

    match (start_str.is_empty(), end_str.is_empty()) {
        (true, true) => Err(RangeError::Unsatisfiable),
        (true, false) => {
            let suffix = parse_digits_u64(end_str)?;
            if suffix == 0 {
                return Err(RangeError::Unsatisfiable);
            }
            let start = size.saturating_sub(suffix);
            Ok(Some(start..size))
        }
        (false, true) => {
            let start = parse_digits_u64(start_str)?;
            if start >= size {
                return Err(RangeError::Unsatisfiable);
            }
            Ok(Some(start..size))
        }
        (false, false) => {
            let start = parse_digits_u64(start_str)?;
            let end = parse_digits_u64(end_str)?;
            if start >= size || start > end {
                return Err(RangeError::Unsatisfiable);
            }
            let clamped_end = end.min(size - 1);
            Ok(Some(start..clamped_end + 1))
        }
    }
}

fn parse_digits_u64(s: &str) -> Result<u64, RangeError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeError::Unsatisfiable);
    }
    s.parse::<u64>().map_err(|_| RangeError::Unsatisfiable)
}

/// Build a safe `Content-Disposition: attachment` header containing both a quoted
/// ASCII fallback and an RFC 5987 UTF-8 `filename*` parameter.
pub fn content_disposition(filename: &str) -> HeaderValue {
    let mut ascii = String::with_capacity(filename.len());
    for ch in filename.chars() {
        if ch.is_ascii_alphanumeric()
            || matches!(ch, '.' | '-' | '_' | ' ' | '(' | ')' | '+' | '[' | ']')
        {
            ascii.push(ch);
        } else {
            ascii.push('_');
        }
    }
    let ascii = if ascii.is_empty() || ascii.bytes().all(|b| matches!(b, b'.' | b' ' | b'_')) {
        "file"
    } else {
        ascii.as_str()
    };

    let mut encoded = String::with_capacity(filename.len());
    for &b in filename.as_bytes() {
        if is_rfc5987_attr_char(b) {
            encoded.push(b as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            encoded.push('%');
            encoded.push(HEX[(b >> 4) as usize] as char);
            encoded.push(HEX[(b & 0x0f) as usize] as char);
        }
    }

    let value = format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}");
    HeaderValue::from_str(&value).expect("sanitized Content-Disposition must be valid header value")
}

/// RFC 5987 `attr-char`:
/// ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~"
fn is_rfc5987_attr_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Build an opaque strong `ETag` bound to the link's `cache_version`, surface, and
/// representation variant. Never exposes raw content digests or storage keys.
pub fn etag(cache_version: &str, surface: Surface, variant: &str) -> HeaderValue {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let surface_tag: u8 = match surface {
        Surface::Canonical => 1,
        Surface::Download => 2,
        Surface::Raw => 3,
        Surface::Poster => 4,
        Surface::Csv => 5,
    };
    let mut hasher = Sha256::new();
    hasher.update(b"0x0-etag-v1\0");
    hasher.update([surface_tag]);
    hasher.update((cache_version.len() as u64).to_be_bytes());
    hasher.update(cache_version.as_bytes());
    hasher.update((variant.len() as u64).to_be_bytes());
    hasher.update(variant.as_bytes());
    let digest = hasher.finalize();

    let mut out = String::with_capacity(34);
    out.push('"');
    for &b in &digest[..16] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out.push('"');
    HeaderValue::from_str(&out).expect("hex ETag is valid header value")
}

/// Weak comparison per RFC 9110 §13.1.2 for `If-None-Match`.
pub fn if_none_match(header: Option<&HeaderValue>, target: &HeaderValue) -> bool {
    let (Some(raw), Ok(target_str)) = (header.and_then(|v| v.to_str().ok()), target.to_str())
    else {
        return false;
    };
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed == "*" {
        return true;
    }
    let target_tag = strip_weak(target_str);
    split_etags(trimmed).any(|candidate| strip_weak(candidate) == target_tag)
}

/// Evaluate `Range` gated by strong `If-Range` comparison against `etag`.
pub fn evaluate_range(
    headers: &HeaderMap,
    etag: &HeaderValue,
    size: u64,
) -> Result<Option<Range<u64>>, RangeError> {
    let Some(range_header) = headers.get(header::RANGE) else {
        return Ok(None);
    };
    if !if_range_matches(headers.get(header::IF_RANGE), etag) {
        return Ok(None);
    }
    single_range(range_header.as_bytes(), size)
}

/// Strong comparison per RFC 9110 §13.1.5 for `If-Range`.
/// Returns `true` when `If-Range` is absent (allowing `Range` to proceed).
/// HTTP-dates and weak ETags never match because no `Last-Modified` validator is emitted.
pub fn if_range_matches(header: Option<&HeaderValue>, target: &HeaderValue) -> bool {
    let Some(raw) = header else {
        return true;
    };
    let (Ok(raw_str), Ok(target_str)) = (raw.to_str(), target.to_str()) else {
        return false;
    };
    let candidate = raw_str.trim_matches([' ', '\t']);
    if candidate.starts_with("W/") || !candidate.starts_with('"') || !candidate.ends_with('"') {
        return false;
    }
    candidate == target_str
}

fn strip_weak(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

fn split_etags(input: &str) -> impl Iterator<Item = &str> {
    let mut rest = input;
    std::iter::from_fn(move || {
        loop {
            rest = rest.trim_start_matches([' ', '\t', ',']);
            if rest.is_empty() {
                return None;
            }
            let start = rest;
            let after_weak = rest.strip_prefix("W/").unwrap_or(rest);
            if let Some(after_quote) = after_weak.strip_prefix('"') {
                let offset =
                    after_weak.len() - after_quote.len() + (start.len() - after_weak.len());
                if let Some(end_quote) = after_quote.find('"') {
                    let end = offset + end_quote + 1;
                    let item = &start[..end];
                    rest = &start[end..];
                    return Some(item);
                }
                rest = "";
                return Some(start.trim_end_matches([' ', '\t']));
            }
            match rest.find(',') {
                Some(idx) => {
                    let item = rest[..idx].trim_end_matches([' ', '\t']);
                    rest = &rest[idx + 1..];
                    if !item.is_empty() {
                        return Some(item);
                    }
                }
                None => {
                    let item = rest.trim_end_matches([' ', '\t']);
                    rest = "";
                    return (!item.is_empty()).then_some(item);
                }
            }
        }
    })
}
