//! A picture of each kind of file, for the chat previews of those without one of their own.

use axum::{
    body::Body,
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};

use super::{
    errors::{PublicError, Surface},
    files,
    home::static_asset,
};

macro_rules! pictures {
    ($($name:literal),*) => {
        &[$(($name, include_bytes!(concat!("../../assets/types/", $name, ".png")))),*]
    };
}

const PICTURES: &[(&str, &[u8])] = pictures![
    "archive", "audio", "document", "file", "image", "pdf", "sheet", "slides", "text", "video"
];

/// The name of the picture for a file called `extension`. It is taken from the name alone, as
/// Office files are ZIP archives by their bytes.
pub fn of(extension: &str) -> &'static str {
    let last = extension.rsplit('.').next().unwrap_or_default();
    match last.to_ascii_lowercase().as_str() {
        "zip" | "rar" | "7z" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "tar" => "archive",
        "mp3" | "flac" | "ogg" | "oga" | "opus" | "wav" | "m4a" | "aac" => "audio",
        "doc" | "docx" | "odt" | "rtf" | "pages" => "document",
        "jpg" | "jpeg" | "png" | "apng" | "gif" | "webp" | "avif" | "heic" | "svg" | "bmp"
        | "tif" | "tiff" => "image",
        "pdf" => "pdf",
        "xls" | "xlsx" | "xlsm" | "ods" | "csv" | "tsv" | "numbers" => "sheet",
        "ppt" | "pptx" | "odp" | "key" => "slides",
        "txt" | "md" | "markdown" | "log" | "json" | "xml" | "html" | "htm" | "yaml" | "yml"
        | "toml" | "ini" | "conf" | "rs" | "py" | "js" | "ts" | "css" | "c" | "h" | "cpp"
        | "go" | "sh" | "sql" | "diff" | "patch" => "text",
        "mp4" | "webm" | "mkv" | "mov" | "avi" | "m4v" | "ogv" => "video",
        _ => "file",
    }
}

fn find(name: &str) -> Option<&'static [u8]> {
    let (_, png) = PICTURES.iter().find(|(known, _)| *known == name)?;
    Some(png)
}

pub async fn serve(Path(file): Path<String>, headers: HeaderMap) -> Response {
    match file.strip_suffix(".png").and_then(find) {
        Some(png) => static_asset("image/png", png),
        None => files::error_response(
            PublicError::NotFound,
            headers.get(header::ACCEPT),
            Surface::Canonical,
            false,
        ),
    }
}

/// Instead of a first page that there is no picture of. Asked for again the next time.
pub fn instead_of_page(is_head: bool) -> Response {
    let png = find("pdf").unwrap_or_default();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, png.len())
        .body(if is_head { Body::empty() } else { png.into() })
        .expect("valid picture")
}

#[cfg(test)]
mod tests {
    use super::{find, of};

    #[test]
    fn every_kind_has_a_picture() {
        for (extension, kind) in [
            (".ZIP", "archive"),
            (".tar.gz", "archive"),
            (".mp3", "audio"),
            (".docx", "document"),
            (".svg", "image"),
            (".pdf", "pdf"),
            (".Xlsx", "sheet"),
            (".pptx", "slides"),
            (".md", "text"),
            (".mkv", "video"),
            (".bin", "file"),
            ("", "file"),
        ] {
            assert_eq!(of(extension), kind, "{extension}");
            assert!(find(kind).unwrap().starts_with(b"\x89PNG"), "{kind}");
        }
    }
}
