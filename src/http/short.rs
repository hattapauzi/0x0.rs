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
    types,
};

const CSP: &str = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

struct Video {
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
    video: Option<Video>,
    picture: String,
    /// How large chat applications should show the picture.
    card: &'static str,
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
    let largest = state.media_config.picture_max_bytes;
    let Ok(html) = page(&file, &state.settings.origin, largest) else {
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

/// Files over `largest` get no picture of their own.
fn page(file: &Resolved, origin: &str, largest: u64) -> Result<String, askama::Error> {
    let target = format!("{}{}", file.link.id, file.link.extension);
    let mime = media::validated_raw_mime(file);
    let mut description = Vec::new();
    let mut video = None;
    match (mime, file.facts.media) {
        (
            Some(mime),
            Some(MediaFacts::Video {
                width,
                height,
                duration_ms,
            }),
        ) => {
            description.push(size(file.size));
            description.extend(duration_ms.map(format_duration));
            description.push(format!("{width}×{height}"));
            video = Some(Video {
                mime,
                width,
                height,
            });
        }
        (_, facts) => {
            let kind = file.link.extension.trim_start_matches('.');
            if !kind.is_empty() {
                description.push(kind.to_ascii_uppercase());
            }
            description.push(size(file.size));
            if let (Some(_), Some(MediaFacts::Image { width, height })) = (mime, facts) {
                description.push(format!("{width}×{height}"));
            }
            // The same bytes under another name are no PDF.
            let pages = file.pages.filter(|_| media::is_pdf(file));
            description.extend(pages.map(|pages| match pages {
                1 => "1 page".to_owned(),
                pages => format!("{pages} pages"),
            }));
        }
    }
    let (picture, card) = match mime {
        // As it is, so that it moves.
        Some("image/gif") => (format!("/raw/{target}"), "summary_large_image"),
        _ if video.is_some() => (format!("/thumb/{target}/poster.jpg"), "player"),
        _ if media::has_poster(file) && file.size <= largest => {
            (format!("/thumb/{target}/poster.jpg"), "summary_large_image")
        }
        _ => {
            let name = types::of(&file.link.extension);
            (format!("/assets/types/{name}.png"), "summary")
        }
    };
    ShortTemplate {
        filename: &file.canonical_name,
        site: origin.split_once("://").map_or(origin, |(_, host)| host),
        origin,
        target,
        description: description.join(" · "),
        video,
        picture,
        card,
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
