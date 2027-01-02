use std::io;

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    response::Response,
};
use futures_util::TryStreamExt;
use zero_host::{
    catalog::Resolved,
    limits::RateKey,
    media::{self, MediaError},
};

use super::{
    PublicState,
    client::ClientIp,
    errors::{PublicError, Surface},
    files,
    headers::{self, RangeError},
    types,
};

const RAW_CSP: &str = "default-src 'none'; img-src 'self'; media-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
const ALLOW_FILE_METHODS: &str = "GET, HEAD, OPTIONS";
const BUSY_RETRY_AFTER_SECS: u32 = 1;

pub async fn serve_raw(
    state: &PublicState,
    resolved: &Resolved,
    is_head: bool,
    req_headers: &HeaderMap,
) -> Response {
    let accept = req_headers.get(header::ACCEPT);
    let Some(mime) = media::validated_raw_mime(resolved) else {
        return files::error_response(PublicError::NotFound, accept, Surface::Raw, is_head);
    };

    let etag = headers::etag(&resolved.cache_version, Surface::Raw, mime);

    // Re-authorize and verify backing object existence/size BEFORE 304 or HEAD 200.
    if let Err(err) = state.catalog.verify_resolved(resolved).await {
        return files::map_catalog_error(err, accept, Surface::Raw, is_head);
    }

    if headers::if_none_match(req_headers.get(header::IF_NONE_MATCH), &etag) {
        return files::not_modified_with_csp(etag, RAW_CSP);
    }

    let requested_range = match headers::evaluate_range(req_headers, &etag, resolved.size) {
        Ok(range) => range,
        Err(RangeError::Unsatisfiable) => {
            return files::error_response(
                PublicError::RangeNotSatisfiable {
                    size: resolved.size,
                },
                accept,
                Surface::Raw,
                is_head,
            );
        }
    };

    let (status, content_len, content_range) = match &requested_range {
        Some(span) => (
            StatusCode::PARTIAL_CONTENT,
            span.end - span.start,
            Some(format!(
                "bytes {}-{}/{}",
                span.start,
                span.end - 1,
                resolved.size
            )),
        ),
        None => (StatusCode::OK, resolved.size, None),
    };

    let body = if is_head {
        Body::empty()
    } else {
        let opened = match state.catalog.open_resolved(resolved, requested_range).await {
            Ok(opened) => opened,
            Err(err) => return files::map_catalog_error(err, accept, Surface::Raw, false),
        };
        // No locks are held while streaming; once headers and body bytes have been
        // sent to the client, already-transmitted bytes cannot be recalled.
        let stream = opened.stream.map_err(|_| io::Error::other("stream failed"));
        Body::from_stream(stream)
    };

    let mut builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, mime)
        .header(
            header::CONTENT_DISPOSITION,
            inline_disposition(&resolved.canonical_name),
        )
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, RAW_CSP)
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::ETAG, etag)
        .header(header::CONTENT_LENGTH, content_len.to_string());

    if let Some(range_header) = content_range {
        builder = builder.header(header::CONTENT_RANGE, range_header);
    }

    builder.body(body).expect("valid raw media response")
}

pub async fn serve_poster(state: &PublicState, raw_path: &str, head: Parts) -> Response {
    let client_ip = head.extensions.get::<ClientIp>().copied();
    let method = head.method;
    let req_headers = head.headers;
    let accept = req_headers.get(header::ACCEPT);
    let is_head = method == Method::HEAD;

    match method {
        Method::GET | Method::HEAD => {}
        Method::OPTIONS => return files::options_response(),
        _ => {
            return files::error_response(
                PublicError::MethodNotAllowed(ALLOW_FILE_METHODS),
                accept,
                Surface::Poster,
                false,
            );
        }
    }

    let link_path = raw_path.strip_suffix("/poster.jpg").unwrap_or(raw_path);
    if !files::is_exact_raw_path(link_path) {
        return files::error_response(PublicError::NotFound, accept, Surface::Poster, is_head);
    }

    let resolved = match state.catalog.resolve(link_path).await {
        Ok(resolved) => resolved,
        Err(err) => return files::map_catalog_error(err, accept, Surface::Poster, is_head),
    };

    if !media::has_poster(&resolved) {
        return files::error_response(PublicError::NotFound, accept, Surface::Poster, is_head);
    }

    // Re-verify backing object existence/size before acquiring a poster slot or
    // hitting MediaError conversion (so confirmed absent objects return 404).
    if let Err(err) = state.catalog.verify_resolved(&resolved).await {
        return files::map_catalog_error(err, accept, Surface::Poster, is_head);
    }

    let Some(ClientIp(ip)) = client_ip else {
        return files::error_response(PublicError::Integrity, accept, Surface::Poster, is_head);
    };

    let jpeg = match media::poster_with_limiter(
        &resolved,
        &state.catalog,
        &state.media_config,
        &state.poster_cache,
        state.settings.scratch_dir(),
        Some((&state.limiter, RateKey::client(ip))),
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(err) => {
            if !matches!(
                err,
                MediaError::Restricted | MediaError::NotFound | MediaError::Integrity
            ) && let Err(auth_err) = state.catalog.verify_resolved(&resolved).await
            {
                return files::map_catalog_error(auth_err, accept, Surface::Poster, is_head);
            }
            // The chat preview of a PDF names this address whether or not its page can be shown.
            if media::is_pdf(&resolved)
                && !matches!(
                    err,
                    MediaError::Restricted | MediaError::NotFound | MediaError::Integrity
                )
            {
                return types::instead_of_page(is_head);
            }
            let public_err = match err {
                MediaError::RateLimited(retry_after) => {
                    PublicError::RateLimited("too many requests", retry_after)
                }
                MediaError::Saturated(retry_after) => {
                    PublicError::Unavailable("poster service temporarily unavailable", retry_after)
                }
                MediaError::Busy | MediaError::SandboxUnavailable => PublicError::Unavailable(
                    "poster service temporarily unavailable",
                    BUSY_RETRY_AFTER_SECS,
                ),
                MediaError::Unavailable | MediaError::Timeout => PublicError::Unavailable(
                    "service temporarily unavailable",
                    files::RETRY_AFTER_SECS,
                ),
                MediaError::Restricted => PublicError::Restricted,
                MediaError::Integrity => PublicError::Integrity,
                MediaError::NotFound
                | MediaError::Invalid
                | MediaError::Unsupported
                | MediaError::TooLarge => PublicError::NotFound,
            };
            return files::error_response(public_err, accept, Surface::Poster, is_head);
        }
    };

    let etag = headers::etag(&resolved.cache_version, Surface::Poster, "poster-jpg");
    if headers::if_none_match(req_headers.get(header::IF_NONE_MATCH), &etag) {
        return files::not_modified_with_csp(etag, RAW_CSP);
    }

    let len = jpeg.len();
    let body = if is_head {
        Body::empty()
    } else {
        Body::from(jpeg)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONTENT_TYPE, "image/jpeg")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, RAW_CSP)
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::ETAG, etag)
        .header(header::CONTENT_LENGTH, len.to_string())
        .body(body)
        .expect("valid poster response")
}

pub(crate) fn inline_disposition(filename: &str) -> HeaderValue {
    let att = headers::content_disposition(filename);
    let text = att.to_str().unwrap_or("attachment");
    let inline = text
        .strip_prefix("attachment")
        .map(|rest| format!("inline{rest}"))
        .unwrap_or_else(|| "inline".to_owned());
    HeaderValue::from_str(&inline).unwrap_or_else(|_| HeaderValue::from_static("inline"))
}
