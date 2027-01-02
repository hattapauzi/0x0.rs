//! `/<type>/<code>`: a page for chat applications to read, which sends people on to the long link.

use askama::Template;
use axum::{
    body::Body,
    http::{Method, StatusCode, header, request::Parts},
    response::Response,
};
use zero_host::{
    catalog::{MediaFacts, Resolved},
    media,
};

use super::{
    PublicState,
    errors::{PublicError, Surface},
    files::{self, preview::format_duration},
};

const CSP: &str = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

struct Media {
    mime: &'static str,
    width: u32,
    height: u32,
}

#[derive(Template)]
#[template(path = "short.html")]
struct ShortTemplate<'a> {
    filename: &'a str,
    site: &'a str,
    origin: &'a str,
    /// `<id><ext>` of the long link.
    target: String,
    description: String,
    is_video: bool,
    media: Option<Media>,
}

pub async fn serve(state: &PublicState, kind: &str, code: &str, head: Parts) -> Response {
    let accept = head.headers.get(header::ACCEPT);
    let is_head = head.method == Method::HEAD;
    match head.method {
        Method::GET | Method::HEAD => {}
        Method::OPTIONS => return files::options_response(),
        _ => {
            return files::error_response(
                PublicError::MethodNotAllowed(files::ALLOW_FILE_METHODS),
                accept,
                Surface::Canonical,
                false,
            );
        }
    }
    let file = match state.catalog.resolve_short(kind, code).await {
        Ok(file) => file,
        Err(err) => return files::map_catalog_error(err, accept, Surface::Canonical, is_head),
    };
    // Neither follows the page's refresh, so that `curl -L` still gets somewhere.
    let forwards = head
        .headers
        .get(header::USER_AGENT)
        .and_then(|agent| agent.to_str().ok())
        .is_some_and(|agent| {
            let agent = agent.to_ascii_lowercase();
            agent.starts_with("curl/") || agent.starts_with("wget")
        });
    let builder = Response::builder()
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::VARY, "User-Agent")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex");
    if forwards {
        return builder
            .status(StatusCode::FOUND)
            .header(
                header::LOCATION,
                format!("/{}{}", file.link.id, file.link.extension),
            )
            .body(Body::empty())
            .expect("valid redirect");
    }
    let Ok(html) = page(&file, &state.settings.origin) else {
        return files::error_response(PublicError::Integrity, accept, Surface::Canonical, is_head);
    };
    builder
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, CSP)
        .header(header::CONTENT_LENGTH, html.len())
        .body(if is_head { Body::empty() } else { html.into() })
        .expect("valid short link page")
}

fn page(file: &Resolved, origin: &str) -> Result<String, askama::Error> {
    let (is_video, duration_ms, dimensions) = match file.facts.media {
        Some(MediaFacts::Image { width, height }) => (false, None, Some((width, height))),
        Some(MediaFacts::Video {
            width,
            height,
            duration_ms,
        }) => (true, duration_ms, Some((width, height))),
        _ => (false, None, None),
    };
    let media = media::validated_raw_mime(file)
        .zip(dimensions)
        .map(|(mime, (width, height))| Media {
            mime,
            width,
            height,
        });
    let mut description = vec![size(file.size)];
    if !is_video && let Some(kind) = file.link.extension.strip_prefix('.') {
        description.insert(0, kind.to_ascii_uppercase());
    }
    description.extend(duration_ms.map(format_duration));
    description.extend(dimensions.map(|(width, height)| format!("{width}×{height}")));
    ShortTemplate {
        filename: &file.canonical_name,
        site: origin.split_once("://").map_or(origin, |(_, host)| host),
        origin,
        target: format!("{}{}", file.link.id, file.link.extension),
        description: description.join(" · "),
        is_video,
        media,
    }
    .render()
}

/// Short, for one line in a chat: `26 KB`, `24.4 MB`.
fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..999_500 => format!("{:.0} KB", bytes as f64 / 1e3),
        999_500..999_950_000 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.1} GB", bytes as f64 / 1e9),
    }
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn sizes_are_short() {
        for (bytes, text) in [
            (999, "999 B"),
            (1_000, "1 KB"),
            (26_400, "26 KB"),
            (999_499, "999 KB"),
            (999_500, "1.0 MB"),
            (24_400_000, "24.4 MB"),
            (999_950_000, "1.0 GB"),
        ] {
            assert_eq!(size(bytes), text);
        }
    }
}
