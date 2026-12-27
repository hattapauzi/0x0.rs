use askama::Template;
use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use zero_host::retention::Retention;

use crate::config::PublicSettings;

use super::PublicState;
pub(crate) use super::errors::prefers_html;

const HOME_CSP: &str = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const PUBLIC_CSS: &[u8] = include_bytes!("../../assets/public.css");
const UPLOAD_JS: &[u8] = include_bytes!("../../assets/upload.js");

#[derive(Template)]
#[template(path = "home.html")]
struct HomeTemplate<'a> {
    origin: &'a str,
    max_bytes: u64,
    max_size_human: &'a str,
    retention_text: &'a str,
    curl_file_cmd: &'a str,
    curl_stdin_cmd: &'a str,
}

pub async fn index(State(state): State<PublicState>, headers: HeaderMap) -> Response {
    let settings = &state.settings;
    let accept = headers.get(header::ACCEPT);

    if settings.ui && prefers_html(accept) {
        let max_size_human = format_bytes(settings.max_bytes);
        let retention_text = format_retention(settings.retention);
        let curl_file_cmd = format!("curl -F 'file=@example.pdf' {}/", settings.origin);
        let curl_stdin_cmd = format!("cmd | curl -F 'file=@-' {}/", settings.origin);
        let rendered = HomeTemplate {
            origin: &settings.origin,
            max_bytes: settings.max_bytes,
            max_size_human: &max_size_human,
            retention_text: &retention_text,
            curl_file_cmd: &curl_file_cmd,
            curl_stdin_cmd: &curl_stdin_cmd,
        }
        .render();

        if let Ok(html) = rendered {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header(header::VARY, "Accept")
                .header(header::CACHE_CONTROL, "no-cache")
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header("referrer-policy", "no-referrer")
                .header("x-robots-tag", "noindex")
                .header(header::CONTENT_SECURITY_POLICY, HOME_CSP)
                .header(header::CONTENT_LENGTH, html.len().to_string())
                .body(Body::from(html))
                .expect("valid HTML home response");
        }
    }

    let body = plain_instructions(settings, state.fetch.enabled);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::VARY, "Accept")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .expect("valid plain-text home response")
}

pub async fn options() -> Response {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::ALLOW, "GET, HEAD, POST, OPTIONS")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .body(Body::empty())
        .expect("valid options response")
}

pub async fn css() -> Response {
    static_asset("text/css; charset=utf-8", PUBLIC_CSS)
}

pub async fn js() -> Response {
    static_asset("text/javascript; charset=utf-8", UPLOAD_JS)
}

pub(crate) fn static_asset(content_type: &'static str, bytes: &'static [u8]) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::CONTENT_LENGTH, bytes.len().to_string())
        .body(Body::from(bytes))
        .expect("valid static asset response")
}

fn plain_instructions(settings: &PublicSettings, fetch_enabled: bool) -> String {
    let max_size = format_bytes(settings.max_bytes);
    let retention = format_retention(settings.retention);
    let fetch_line = if fetch_enabled {
        format!(
            "  curl -H 'Authorization: Bearer <token>' -F 'url=https://example.org/file' {origin}/\n",
            origin = settings.origin
        )
    } else {
        String::new()
    };
    format!(
        "0x0.rs — Anonymous File Host\n\
\n\
Origin: {origin}\n\
Maximum file size: {max_size} ({max_bytes} bytes)\n\
Retention: {retention}\n\
\n\
Upload:\n\
  curl -F 'file=@example.pdf' {origin}/\n\
  cmd | curl -F 'file=@-' {origin}/\n\
{fetch_line}\
\n\
Response:\n\
  200 OK returns the uploaded file URL in text/plain.\n\
  X-Expires carries a UTC Unix timestamp in milliseconds when retention is finite,\n\
  and is omitted when retention is permanent.\n",
        origin = settings.origin,
        max_bytes = settings.max_bytes,
    )
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB && bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn format_retention(retention: Retention) -> String {
    match retention {
        Retention::Dynamic { min_days, max_days } => {
            format!("dynamic ({min_days}–{max_days} days; smaller files kept longer)")
        }
        Retention::Fixed { days } => format!("fixed ({days} days)"),
        Retention::Permanent => "permanent (files do not expire)".to_owned(),
    }
}
