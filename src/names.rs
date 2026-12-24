use std::fmt;

use unicode_normalization::UnicodeNormalization;

use crate::catalog::{ByteClass, ByteKind, CanonicalName, FileFacts};

/// Maximum UTF-8 byte length for a canonical basename (including inferred extension).
pub const MAX_BASENAME_BYTES: usize = 255;

/// Maximum byte length for an extracted extension (including leading dots).
pub const MAX_EXTENSION_BYTES: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Malformed name, invalid UTF-8, disallowed control/BiDi codepoint,
    /// `.`/`..`, trailing path separator, invalid suffix, or canonical basename
    /// exceeding 255 UTF-8 bytes after NFC normalization and inference. (HTTP 400)
    Invalid,
    /// Prohibited final extension (`.exe`, `.class`, `.jar` case-insensitively). (HTTP 415)
    Prohibited,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid filename",
            Self::Prohibited => "prohibited file extension",
        })
    }
}

impl std::error::Error for NameError {}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn has_disallowed_char(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_bidi_control(c))
}

fn is_valid_suffix_label(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Whether `name` is the exact `<id><ext>` of a public link: 64 lowercase hex digits and, at
/// most, a short alphanumeric extension. Nothing is decoded or normalized.
pub fn is_link_name(name: &str) -> bool {
    let Some((id, extension)) = name.split_at_checked(64) else {
        return false;
    };
    id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && (extension.is_empty() || extension.starts_with('.'))
        && extension.len() <= MAX_EXTENSION_BYTES
        && extension
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.')
}

/// Returns `true` if the final dot-separated suffix is prohibited
/// (`.exe`, `.class`, or `.jar`, matched case-insensitively).
pub(crate) fn is_prohibited_extension(extension: &str) -> bool {
    let Some(last_dot) = extension.rfind('.') else {
        return false;
    };
    let final_suffix = &extension[last_dot..];
    matches!(
        final_suffix.to_ascii_lowercase().as_str(),
        ".exe" | ".class" | ".jar"
    )
}

/// Deterministic fallback extension appended to extensionless filenames,
/// derived solely from verified [`FileFacts`].
///
/// Mapping:
/// - `Format("jpeg")` -> `.jpg`
/// - `Format("png")`  -> `.png`
/// - `Format("gif")`  -> `.gif`
/// - `Format("webp")` -> `.webp`
/// - `Format("mp4")`  -> `.mp4`
/// - `Format("webm")` -> `.webm`
/// - `Format("pdf")`  -> `.pdf`
/// - `Text`           -> `.txt`
/// - `Binary` / `Legacy(_)` -> `.bin`
/// - Other formats (`html`, `svg`, `xml`, `zip`, etc.): `.txt` when verified
///   as plain UTF-8 text, otherwise `.bin`. Markup formats never infer active
///   markup extensions.
pub fn inferred_extension(facts: &FileFacts) -> &'static str {
    match &facts.class {
        ByteClass::Format(token) => match token.as_str() {
            "jpeg" => ".jpg",
            "png" => ".png",
            "gif" => ".gif",
            "webp" => ".webp",
            "mp4" => ".mp4",
            "webm" => ".webm",
            "pdf" => ".pdf",
            "zip" => ".bin",
            _ => match facts.kind {
                ByteKind::Text => ".txt",
                ByteKind::Binary => ".bin",
            },
        },
        ByteClass::Text => ".txt",
        ByteClass::Binary | ByteClass::Legacy(_) => ".bin",
    }
}

/// Validate and canonicalize an untrusted caller filename against verified byte facts.
///
/// - Missing, empty (`""`), and stdin (`"-"`) names fall back to `"file"`.
/// - Splits on both `/` and `\` and takes the final component. A non-empty input
///   ending with a separator (empty final component) is rejected as `NameError::Invalid`.
/// - Normalizes to Unicode NFC and rejects `.`, `..`, NUL, C0/C1/DEL controls,
///   and BiDi formatting controls.
/// - Preserves original case in both basename and extension; case-folding is used
///   solely for safety checks.
/// - A leading `.` (e.g. `.profile`, `.Tar.GZ`) does not count as a suffix separator.
/// - Keeps up to two final nonempty ASCII-alphanumeric suffixes including dots when
///   their combined length is `<= 9` bytes; otherwise keeps the final valid suffix.
///   Empty or non-ASCII-alphanumeric or overlong (`> 9` bytes) final suffixes are rejected.
/// - Denies final `.exe`, `.class`, and `.jar` case-insensitively as `NameError::Prohibited`.
/// - Appends [`inferred_extension(facts)`] when the name is extensionless.
/// - Rejects any canonical basename exceeding 255 UTF-8 bytes after normalization and
///   inference without truncation.
pub fn canonicalize(raw: Option<&[u8]>, facts: &FileFacts) -> Result<CanonicalName, NameError> {
    let component = match raw {
        None => "file",
        Some(bytes) => {
            let decoded = std::str::from_utf8(bytes).map_err(|_| NameError::Invalid)?;
            if has_disallowed_char(decoded) {
                return Err(NameError::Invalid);
            }
            if decoded.is_empty() || decoded == "-" {
                "file"
            } else {
                let last = decoded.rsplit(['/', '\\']).next().unwrap_or("");
                if last.is_empty() {
                    return Err(NameError::Invalid);
                }
                last
            }
        }
    };

    let normalized: String = component.nfc().collect();
    if normalized.is_empty()
        || normalized == "."
        || normalized == ".."
        || has_disallowed_char(&normalized)
    {
        return Err(NameError::Invalid);
    }

    // Leading dot belongs to the stem (e.g. `.profile` is extensionless; `.Tar.GZ` has `.GZ`).
    let search_start = usize::from(normalized.starts_with('.'));
    let (basename, extension) = if let Some(last_rel) = normalized[search_start..].rfind('.') {
        let last_dot = search_start + last_rel;
        let last_label = &normalized[last_dot + 1..];
        if !is_valid_suffix_label(last_label) {
            return Err(NameError::Invalid);
        }
        let final_ext = &normalized[last_dot..];
        if is_prohibited_extension(final_ext) {
            return Err(NameError::Prohibited);
        }
        if final_ext.len() > MAX_EXTENSION_BYTES {
            return Err(NameError::Invalid);
        }
        let ext = if let Some(prev_rel) = normalized[search_start..last_dot].rfind('.') {
            let prev_dot = search_start + prev_rel;
            let prev_label = &normalized[prev_dot + 1..last_dot];
            let compound = &normalized[prev_dot..];
            if is_valid_suffix_label(prev_label) && compound.len() <= MAX_EXTENSION_BYTES {
                compound
            } else {
                final_ext
            }
        } else {
            final_ext
        };
        if normalized.len() > MAX_BASENAME_BYTES {
            return Err(NameError::Invalid);
        }
        (normalized.clone(), ext.to_owned())
    } else {
        let ext = inferred_extension(facts);
        let total_len = normalized
            .len()
            .checked_add(ext.len())
            .ok_or(NameError::Invalid)?;
        if total_len > MAX_BASENAME_BYTES {
            return Err(NameError::Invalid);
        }
        let mut full = String::with_capacity(total_len);
        full.push_str(&normalized);
        full.push_str(ext);
        (full, ext.to_owned())
    };

    Ok(CanonicalName::new(basename, extension))
}
