use askama::Template;
use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use zero_host::{
    catalog::{ByteClass, MediaFacts, Resolved},
    media,
};

use super::text::{SafeText, TextKind};

const PREVIEW_CSS: &str = include_str!("../../assets/preview.css");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Representation {
    Attachment,
    Text,
    Markdown,
    Diagram,
    Csv,
    Raster,
    Video,
}

#[derive(Template)]
#[template(path = "media.html")]
struct MediaTemplate<'a> {
    filename: &'a str,
    size_display: String,
    download_url: String,
    raw_url: String,
    poster_url: String,
    og_type: &'static str,
    og_media_url: String,
    og_poster_url: String,
    mime: &'static str,
    is_video: bool,
    width: u32,
    height: u32,
    duration_display: Option<String>,
    nonce: &'a str,
    preview_css: &'static str,
}

#[derive(Template)]
#[template(path = "preview.html")]
struct PreviewTemplate<'a> {
    filename: &'a str,
    size_display: String,
    download_url: String,
    nonce: &'a str,
    preview_css: &'static str,
    content: &'a str,
    has_diagram: bool,
}

#[derive(Template)]
#[template(path = "text.html")]
struct TextTemplate<'a> {
    filename: &'a str,
    size_display: String,
    download_url: String,
    nonce: &'a str,
    preview_css: &'static str,
    content: &'a str,
    has_diagram: bool,
}

#[derive(Template)]
#[template(path = "diagram_preview.html")]
struct DiagramTemplate<'a> {
    filename: &'a str,
    size_display: String,
    download_url: String,
    nonce: &'a str,
    preview_css: &'static str,
    content: &'a str,
    has_diagram: bool,
}

/// Select the canonical representation solely from verified non-legacy byte facts
/// and a strict case-folded extension allowlist. Active markup, document, script,
/// style, feed, binary, and legacy records always remain opaque attachments.
pub fn choose(file: &Resolved) -> Representation {
    if let Some(mime) = media::validated_raw_mime(file) {
        return if mime.starts_with("video/") {
            Representation::Video
        } else {
            Representation::Raster
        };
    }

    if file.facts.is_legacy() || !matches!(file.facts.class, ByteClass::Text) {
        return Representation::Attachment;
    }

    let final_ext = final_extension(&file.link.extension);
    match final_ext.to_ascii_lowercase().as_str() {
        ".md" | ".markdown" => Representation::Markdown,
        ".mmd" | ".mermaid" => Representation::Diagram,
        ".csv" => Representation::Csv,
        "" | ".txt" | ".text" | ".log" | ".nfo" | ".asc" | ".rst" | ".adoc" | ".org" | ".json"
        | ".toml" | ".yaml" | ".yml" | ".ini" | ".cfg" | ".conf" | ".diff" | ".patch" | ".sql"
        | ".rs" | ".go" | ".c" | ".h" | ".cc" | ".cpp" | ".hpp" => Representation::Text,
        _ => Representation::Attachment,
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

pub(super) fn generate_nonce() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("CSPRNG failure generating CSP nonce");
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn format_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB ({bytes} B)", bytes as f64 / KIB)
    } else {
        format!("{:.1} MiB ({bytes} B)", bytes as f64 / MIB)
    }
}

/// Build an HTML preview response wrapping sanitized `SafeText` with a fresh
/// per-response CSP nonce. Never emits a strong `ETag` so nonce-varying HTML is
/// never reused via `304 Not Modified`.
pub fn page(file: &Resolved, safe: &SafeText, is_head: bool) -> Response {
    let nonce = generate_nonce();
    let download_url = format!("/download/{}{}", file.link.id, file.link.extension);
    let size_display = format_size(file.size);

    let has_diagram = safe.has_diagram();
    let rendered = match safe.kind() {
        TextKind::Plain => TextTemplate {
            filename: &file.canonical_name,
            size_display,
            download_url,
            nonce: &nonce,
            preview_css: PREVIEW_CSS,
            content: safe.as_html(),
            has_diagram: false,
        }
        .render(),
        TextKind::Markdown => PreviewTemplate {
            filename: &file.canonical_name,
            size_display,
            download_url,
            nonce: &nonce,
            preview_css: PREVIEW_CSS,
            content: safe.as_html(),
            has_diagram,
        }
        .render(),
        TextKind::Diagram => DiagramTemplate {
            filename: &file.canonical_name,
            size_display,
            download_url,
            nonce: &nonce,
            preview_css: PREVIEW_CSS,
            content: safe.as_html(),
            has_diagram,
        }
        .render(),
    };

    let html = match rendered {
        Ok(html) => html,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(header::CACHE_CONTROL, "no-store")
                .header(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                )
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header("referrer-policy", "no-referrer")
                .header("x-robots-tag", "noindex")
                .body(Body::empty())
                .expect("valid error response");
        }
    };

    let frame_src = if has_diagram { "'self'" } else { "'none'" };
    let csp = format!(
        "default-src 'none'; style-src 'self' 'nonce-{nonce}'; script-src 'self' 'nonce-{nonce}'; img-src 'self'; media-src 'self'; frame-src {frame_src}; object-src 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'; frame-ancestors 'none'"
    );
    let content_len = html.len();
    let body = if is_head {
        Body::empty()
    } else {
        Body::from(html)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .header("origin-agent-cluster", "?1")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .body(body)
        .expect("valid preview response")
}

fn format_duration(ms: u64) -> String {
    let total_secs = ms / 1000;
    let tenths = (ms % 1000) / 100;
    if total_secs >= 3600 {
        let h = total_secs / 3600;
        let m = (total_secs % 3600) / 60;
        let s = total_secs % 60;
        format!("{h}:{m:02}:{s:02}")
    } else if total_secs >= 60 {
        let m = total_secs / 60;
        let s = total_secs % 60;
        format!("{m}:{s:02}")
    } else {
        format!("{total_secs}.{tenths} s")
    }
}

/// Build an HTML canonical preview response for validated raster images and videos
/// with a strict per-response nonce CSP and safe local OpenGraph metadata.
pub fn media_page(file: &Resolved, origin: &str, is_head: bool) -> Response {
    let Some(mime) = media::validated_raw_mime(file) else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .expect("valid 404 response");
    };
    let (is_video, width, height, duration_display) = match file.facts.media {
        Some(MediaFacts::Image { width, height }) => (false, width, height, None),
        Some(MediaFacts::Video {
            width,
            height,
            duration_ms,
        }) => (true, width, height, duration_ms.map(format_duration)),
        _ => {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .expect("valid 404 response");
        }
    };

    let nonce = generate_nonce();
    let suffix = format!("{}{}", file.link.id, file.link.extension);
    let download_url = format!("/download/{suffix}");
    let raw_url = format!("/raw/{suffix}");
    let poster_url = format!("/thumb/{suffix}/poster.jpg");
    let og_media_url = format!("{origin}{raw_url}");
    let og_poster_url = format!("{origin}{poster_url}");

    let rendered = MediaTemplate {
        filename: &file.canonical_name,
        size_display: format_size(file.size),
        download_url,
        raw_url,
        poster_url,
        og_type: if is_video { "video.other" } else { "image" },
        og_media_url,
        og_poster_url,
        mime,
        is_video,
        width,
        height,
        duration_display,
        nonce: &nonce,
        preview_css: PREVIEW_CSS,
    }
    .render();

    let html = match rendered {
        Ok(html) => html,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(header::CACHE_CONTROL, "no-store")
                .header(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                )
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header("referrer-policy", "no-referrer")
                .header("x-robots-tag", "noindex")
                .body(Body::empty())
                .expect("valid error response");
        }
    };

    let csp = format!(
        "default-src 'none'; style-src 'self' 'nonce-{nonce}'; img-src 'self'; media-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'; frame-ancestors 'none'"
    );
    let content_len = html.len();
    let body = if is_head {
        Body::empty()
    } else {
        Body::from(html)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .header("origin-agent-cluster", "?1")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .body(body)
        .expect("valid media preview response")
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use futures_util::{StreamExt, stream};
    use sqlx::PgPool;
    use zero_host::{
        catalog::{ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, Limits, MediaFacts},
        retention::Retention,
        storage::Store,
    };

    use super::*;
    use crate::http::files::text;

    #[sqlx::test]
    async fn preview_pages_emit_origin_agent_cluster_header(pool: PgPool) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        std::fs::create_dir_all(&root).unwrap();
        let store = Store::local(&root).unwrap();
        let catalog = Catalog::new(pool, store, Limits::default()).unwrap();

        let text_facts = FileFacts {
            kind: ByteKind::Text,
            class: ByteClass::Text,
            revision: Some(1),
            media: None,
        };
        let text_staged = catalog
            .stage(stream::iter([Ok(Bytes::from_static(b"hello\n"))]).boxed())
            .await
            .unwrap();
        catalog
            .save_staged_facts(&text_staged, &text_facts)
            .await
            .unwrap();
        let text_link = catalog
            .publish_inspected(
                text_staged,
                CanonicalName::new("note.txt", ".txt"),
                text_facts,
                Retention::Fixed { days: 1 },
            )
            .await
            .unwrap();
        let text_file = catalog
            .resolve(&format!("{}{}", text_link.id, text_link.extension))
            .await
            .unwrap();
        let safe = text::render_plain_with_limits(
            "hello\n",
            text::MAX_OUTPUT_BYTES,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        let text_resp = page(&text_file, &safe, false);
        assert_eq!(text_resp.status(), StatusCode::OK);
        assert_eq!(text_resp.headers()["origin-agent-cluster"], "?1");

        let img_facts = FileFacts {
            kind: ByteKind::Binary,
            class: ByteClass::Format("png".into()),
            revision: Some(1),
            media: Some(MediaFacts::Image {
                width: 16,
                height: 16,
            }),
        };
        let img_staged = catalog
            .stage(stream::iter([Ok(Bytes::from_static(b"\x89PNG\r\n\x1a\n"))]).boxed())
            .await
            .unwrap();
        catalog
            .save_staged_facts(&img_staged, &img_facts)
            .await
            .unwrap();
        let img_link = catalog
            .publish_inspected(
                img_staged,
                CanonicalName::new("pic.png", ".png"),
                img_facts,
                Retention::Fixed { days: 1 },
            )
            .await
            .unwrap();
        let img_file = catalog
            .resolve(&format!("{}{}", img_link.id, img_link.extension))
            .await
            .unwrap();
        let media_resp = media_page(&img_file, "https://files.example.test", false);
        assert_eq!(media_resp.status(), StatusCode::OK);
        assert_eq!(media_resp.headers()["origin-agent-cluster"], "?1");
    }
}
