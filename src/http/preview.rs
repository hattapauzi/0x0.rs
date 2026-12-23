use askama::Template;
use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use zero_host::catalog::{ByteClass, Resolved};

use super::text::{SafeText, TextKind};

const PREVIEW_CSS: &str = include_str!("../../assets/preview.css");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Representation {
    Attachment,
    Text,
    Markdown,
    Diagram,
    Csv,
    #[allow(dead_code)] // Reserved for Task 10 validated image previews.
    Raster,
    #[allow(dead_code)] // Reserved for Task 10 validated video previews.
    Video,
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
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .body(body)
        .expect("valid preview response")
}
