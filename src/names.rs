use std::fmt;

use unicode_normalization::UnicodeNormalization;

use crate::catalog::{ByteClass, ByteKind, CanonicalName, FileFacts};

/// Maximum UTF-8 byte length for a canonical basename (including inferred extension).
pub const MAX_BASENAME_BYTES: usize = 255;

/// Maximum byte length for an extracted extension (including leading dots).
pub const MAX_EXTENSION_BYTES: usize = 9;

/// About 2^66 codes: at 1,000 guesses a second against 10,000 links, one hit in 200,000 years.
pub(crate) const SHORT_CODE_LENGTH: usize = 11;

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
/// most, a short extension of letters, digits, dots, `_` and `-`. Nothing is decoded or
/// normalized.
pub fn is_link_name(name: &str) -> bool {
    let Some((id, extension)) = name.split_at_checked(64) else {
        return false;
    };
    id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && (extension.is_empty() || extension.starts_with('.'))
        && extension.len() <= MAX_EXTENSION_BYTES
        && extension
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The `(<type>, <code>)` of a short link's `<type>/<code>`. The code has 11 letters, digits, `-`
/// and `_`, and begins and ends with a letter or digit. Whether the type is right is not checked.
pub fn short_link(name: &str) -> Option<(&str, &str)> {
    name.split_once('/')
        .filter(|(kind, code)| !kind.is_empty() && is_short_code(code))
}

pub(crate) fn is_short_code(code: &str) -> bool {
    let code = code.as_bytes();
    code.len() == SHORT_CODE_LENGTH
        && code
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && code[0].is_ascii_alphanumeric()
        && code[SHORT_CODE_LENGTH - 1].is_ascii_alphanumeric()
}

/// The `<type>` of a short link to a file with `extension`, such as `mp4` or `tar.gz`.
pub fn short_kind(extension: &str) -> String {
    extension.trim_start_matches('.').to_ascii_lowercase()
}

/// Whether an imported link may keep `extension`, which is part of its address: one or more
/// parts, each a dot and at least one ASCII letter, digit, `_` or `-`.
pub fn is_imported_extension(extension: &str) -> bool {
    extension.len() <= MAX_EXTENSION_BYTES
        && extension.strip_prefix('.').is_some_and(|parts| {
            parts.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
        })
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

/// What content of the class `content` is, when `extension` names another format: a file called
/// `.jpg` that is a ZIP archive, for example. `None` also where either says too little to tell.
/// `content` is a `byte_class` as the database keeps it.
pub fn contradiction(extension: &str, content: &str) -> Option<&'static str> {
    let last = extension.rsplit('.').next().unwrap_or_default();
    // What content of this name may be taken for, and whether it is always recognised.
    let (expected, always): (&[&str], bool) = match last.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" | "jpe" | "jfif" => (&["jpeg"], true),
        "png" | "apng" => (&["png"], true),
        "gif" => (&["gif"], true),
        "webp" => (&["webp"], true),
        "pdf" => (&["pdf"], true),
        "zip" => (&["zip"], true),
        "bmp" => (&["bmp"], false),
        "ico" | "cur" => (&["ico"], false),
        "tif" | "tiff" => (&["tiff"], false),
        "jxl" => (&["jxl"], false),
        "mp4" | "m4v" | "m4a" | "m4b" | "mov" | "3gp" | "3g2" | "f4v" | "heic" | "heif"
        | "avif" => (&["mp4", "ftyp"], false),
        "webm" | "mkv" | "mka" => (&["webm", "ebml"], false),
        // Office files with a password are no ZIP archives.
        "docx" | "docm" | "dotx" | "xlsx" | "xlsm" | "xltx" | "pptx" | "pptm" | "ppsx" | "odt"
        | "ods" | "odp" | "odg" | "epub" | "apk" | "cbz" | "kmz" | "3mf" => (&["zip"], false),
        "html" | "htm" | "xhtml" | "svg" | "xml" | "txt" | "md" | "markdown" | "csv" | "tsv"
        | "log" | "json" | "yaml" | "yml" | "toml" | "ini" | "conf" | "css" | "js" | "ts"
        | "py" | "rs" | "c" | "h" | "cpp" | "go" | "sh" | "sql" => {
            (&["text", "html", "svg", "xml"], false)
        }
        "mp3" | "ogg" | "oga" | "ogv" | "opus" | "flac" | "wav" | "aac" | "avi" | "rar" | "7z"
        | "gz" | "tgz" | "bz2" | "xz" | "zst" | "tar" | "iso" | "doc" | "xls" | "ppt" | "psd" => {
            (&[], false)
        }
        _ => return None,
    };
    if expected.contains(&content) || (content == "binary" && !always) {
        return None;
    }
    Some(match content {
        "binary" => "unknown",
        "text" => "text",
        "jpeg" => "jpg",
        "png" => "png",
        "gif" => "gif",
        "webp" => "webp",
        "mp4" | "ftyp" => "mp4",
        "webm" => "webm",
        "ebml" => "mkv",
        "pdf" => "pdf",
        "zip" => "zip",
        "bmp" => "bmp",
        "ico" => "ico",
        "tiff" => "tiff",
        "jxl" => "jxl",
        "html" => "html",
        "svg" => "svg",
        "xml" => "xml",
        _ => return None,
    })
}

/// NFC, refusing what no basename may be.
fn normalize(component: &str) -> Result<String, NameError> {
    let normalized: String = component.nfc().collect();
    if normalized.is_empty()
        || normalized == "."
        || normalized == ".."
        || has_disallowed_char(&normalized)
    {
        return Err(NameError::Invalid);
    }
    Ok(normalized)
}

/// The name of an imported link, whose `extension` is already part of its address and is kept.
/// Without a name it is `<link><extension>`.
pub fn imported(
    raw: Option<&[u8]>,
    link: &str,
    extension: &str,
) -> Result<CanonicalName, NameError> {
    if is_prohibited_extension(extension) {
        return Err(NameError::Prohibited);
    }
    let basename = match raw {
        None => format!("{link}{extension}"),
        Some(bytes) => {
            let name = normalize(std::str::from_utf8(bytes).map_err(|_| NameError::Invalid)?)?;
            if name.contains(['/', '\\']) || name.len() > MAX_BASENAME_BYTES {
                return Err(NameError::Invalid);
            }
            if is_prohibited_extension(&name) {
                return Err(NameError::Prohibited);
            }
            name
        }
    };
    Ok(CanonicalName::new(basename, extension))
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

    let normalized = normalize(component)?;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_contradicted_only_by_what_is_sure() {
        for (extension, content, really) in [
            (".jpg", "zip", Some("zip")),
            (".JPG", "jpeg", None),
            (".png", "jpeg", Some("jpg")),
            (".pdf", "binary", Some("unknown")),
            (".txt", "pdf", Some("pdf")),
            (".txt", "html", None),
            // Text in an older encoding.
            (".txt", "binary", None),
            (".docx", "zip", None),
            (".docx", "binary", None),
            (".docx", "text", Some("text")),
            (".tar.gz", "binary", None),
            (".mp3", "zip", Some("zip")),
            (".mov", "ftyp", None),
            (".mkv", "ebml", None),
            (".dat", "zip", None),
            ("", "zip", None),
        ] {
            assert_eq!(
                contradiction(extension, content),
                really,
                "{extension} {content}"
            );
        }
    }

    fn link() -> String {
        "a".repeat(64)
    }

    #[test]
    fn an_imported_link_without_a_name_is_named_after_itself() {
        let name = imported(None, &link(), ".txt").unwrap();
        assert_eq!(name.basename(), format!("{}.txt", link()));
        assert_eq!(name.extension(), ".txt");
    }

    #[test]
    fn an_imported_name_is_nfc_and_keeps_the_given_extension() {
        let name = imported(Some("Cafe\u{301}.TXT".as_bytes()), &link(), ".txt").unwrap();
        assert_eq!(name.basename(), "Caf\u{e9}.TXT");
        assert_eq!(name.extension(), ".txt");
        // an upload refuses this suffix
        let name = imported(Some(b"x._abcdefg"), &link(), "._abcdefg").unwrap();
        assert_eq!(name.extension(), "._abcdefg");
        let long = format!("{}.txt", "a".repeat(251));
        assert!(imported(Some(long.as_bytes()), &link(), ".txt").is_ok());
    }

    #[test]
    fn an_imported_name_is_refused() {
        for (raw, extension) in [
            (Some(&b"a.jar"[..]), ".jar"),
            (None, ".EXE"),
            // the name is what a browser saves, whatever the address ends in
            (Some(b"x.exe"), ".txt"),
            (Some(b"x.CLASS"), ".txt"),
            (Some(b"x.txt.jar"), ".txt"),
        ] {
            assert_eq!(
                imported(raw, &link(), extension).err(),
                Some(NameError::Prohibited)
            );
        }
        let long = "a".repeat(256);
        for raw in [
            &b"\xff.txt"[..],
            b"a\nb",
            "a\u{202e}b".as_bytes(),
            b"a/b",
            b"a\\b",
            b".",
            b"..",
            b"",
            long.as_bytes(),
        ] {
            assert_eq!(
                imported(Some(raw), &link(), ".txt").err(),
                Some(NameError::Invalid),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn short_links_are_a_type_and_a_code() {
        for ok in ["mp4/4uhD_5ct-8x", "tar.gz/a-_______-9", "csv/AAAAAAAAAAA"] {
            assert_eq!(short_link(ok), ok.split_once('/'), "{ok:?}");
        }
        for no in [
            "4uhD_5ct-8x",
            "/4uhD_5ct-8x",
            "mp4/4uhD_5ct-8",
            "mp4/4uhD_5ct-8xy",
            "mp4/-uhD_5ct-8x",
            "mp4/4uhD_5ct-8_",
            "mp4/4uhD.5ct-8x",
            "mp4/4uhD%5ct-8x",
            "mp4/4uhD_5ct-8é",
            "a/mp4/4uhD_5ct-8x",
        ] {
            assert_eq!(short_link(no), None, "{no:?}");
        }
        assert_eq!(short_kind(".Tar.GZ"), "tar.gz");
    }

    #[test]
    fn link_names_may_have_underscores_and_hyphens_in_the_extension() {
        for ok in ["", ".", "..", ".tar.gz", "._abcdefg", ".ab_cd-e"] {
            assert!(is_link_name(&format!("{}{ok}", link())), "{ok:?}");
        }
        for no in [".abcdefghi", ".a%b", ".a/b", ".a b"] {
            assert!(!is_link_name(&format!("{}{no}", link())), "{no:?}");
        }
    }
}
