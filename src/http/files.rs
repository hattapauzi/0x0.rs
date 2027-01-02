#[path = "csv.rs"]
pub(crate) mod csv;
#[cfg(test)]
#[path = "csv_tests.rs"]
mod csv_tests;
#[path = "diagram.rs"]
pub(crate) mod diagram;
#[path = "preview.rs"]
pub(crate) mod preview;
#[cfg(test)]
#[path = "preview_tests.rs"]
mod preview_tests;
#[path = "text.rs"]
pub(crate) mod text;

use std::io;

use axum::{
    body::Body,
    http::{HeaderValue, Method, StatusCode, header, request::Parts},
    response::Response,
};
use futures_util::TryStreamExt;
use zero_host::catalog::Error as CatalogError;

use super::{
    PublicState,
    errors::{PublicError, Surface},
    headers::{self, RangeError},
};

pub const MAX_URI_BYTES: usize = 4096;

pub(crate) const ALLOW_FILE_METHODS: &str = "GET, HEAD, OPTIONS";
const FILE_CSP: &str = "sandbox; default-src 'none'";
/// For the browser's own viewer, which `sandbox` turns off and which styles its page inline.
const PDF_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
pub(crate) const RETRY_AFTER_SECS: u32 = 30;

pub async fn serve_file(
    state: &PublicState,
    path: &str,
    surface: Surface,
    head: Parts,
) -> Response {
    // Poster routes allow a single `/poster.jpg` suffix and handle validation internally.
    if surface == Surface::Poster {
        return super::media::serve_poster(state, path, head).await;
    }

    let method = head.method;
    let headers = head.headers;
    let accept = headers.get(header::ACCEPT);
    let is_head = method == Method::HEAD;

    match method {
        Method::GET | Method::HEAD => {}
        Method::OPTIONS => return options_response(),
        _ => {
            return error_response(
                PublicError::MethodNotAllowed(ALLOW_FILE_METHODS),
                accept,
                surface,
                false,
            );
        }
    }

    // Step 1: Reject percent-encoding, separators, backslashes, and control bytes
    // before any restriction or catalog lookup so alternate spellings return 404.
    if !is_exact_raw_path(path) {
        return error_response(PublicError::NotFound, accept, surface, is_head);
    }

    // Steps 2 & 3 (authorization + expiry/absence + outage):
    // Catalog::resolve enforces exact spelling -> 451 restricted (even expired) -> 404 absent/expired -> 503 outage.
    let resolved = match state.catalog.resolve(path).await {
        Ok(resolved) => resolved,
        Err(err) => return map_catalog_error(err, accept, surface, is_head),
    };

    // Raw media route requires triple check (matching extension + byte verdict + validated MediaFacts).
    if surface == Surface::Raw {
        return super::media::serve_raw(state, &resolved, is_head, &headers).await;
    }

    // Step 3 (representation eligibility):
    // Only canonical and /download/ are served here; /csv/ returns 404.
    if !matches!(surface, Surface::Canonical | Surface::Download) {
        return error_response(PublicError::NotFound, accept, surface, is_head);
    }

    // Step 4: On canonical routes, render validated image/video previews,
    // seekable CSV grids, or bounded text / sanitized Markdown / isolated diagram previews.
    if surface == Surface::Canonical {
        match preview::choose(&resolved) {
            preview::Representation::Raster | preview::Representation::Video => {
                if let Err(err) = state.catalog.verify_resolved(&resolved).await {
                    return map_catalog_error(err, accept, surface, is_head);
                }
                return preview::media_page(&resolved, &state.settings.origin, is_head);
            }
            preview::Representation::Csv => {
                if let Err(err) = state.catalog.verify_resolved(&resolved).await {
                    return map_catalog_error(err, accept, surface, is_head);
                }
                return csv::page(&resolved, is_head);
            }
            preview::Representation::Text
            | preview::Representation::Markdown
            | preview::Representation::Diagram => {
                match text::render(&resolved, &state.catalog).await {
                    Ok(safe) => return preview::page(&resolved, &safe, is_head),
                    Err(text::PreviewError::Restricted) => {
                        return error_response(PublicError::Restricted, accept, surface, is_head);
                    }
                    Err(text::PreviewError::NotFound) => {
                        return error_response(PublicError::NotFound, accept, surface, is_head);
                    }
                    Err(text::PreviewError::Unavailable) => {
                        return error_response(
                            PublicError::Unavailable(
                                "service temporarily unavailable",
                                RETRY_AFTER_SECS,
                            ),
                            accept,
                            surface,
                            is_head,
                        );
                    }
                    Err(text::PreviewError::Integrity) => {
                        return error_response(PublicError::Integrity, accept, surface, is_head);
                    }
                    Err(
                        text::PreviewError::TooLarge
                        | text::PreviewError::Timeout
                        | text::PreviewError::InvalidUtf8
                        | text::PreviewError::Unsupported,
                    ) => {}
                }
            }
            preview::Representation::Attachment => {}
        }
    }

    let viewed = surface == Surface::Canonical && zero_host::media::is_pdf(&resolved);
    let (variant, csp, content_type) = if viewed {
        ("pdf", PDF_CSP, "application/pdf")
    } else {
        ("attachment", FILE_CSP, "application/octet-stream")
    };
    let etag = headers::etag(&resolved.cache_version, surface, variant);
    let rangeable = viewed || matches!(surface, Surface::Download | Surface::Raw);

    // Step 5: Verify backing object existence and exact size BEFORE returning 304 or HEAD 200.
    if let Err(err) = state.catalog.verify_resolved(&resolved).await {
        return map_catalog_error(err, accept, surface, is_head);
    }

    // Every answer for the file's own bytes passes through here.
    let embedding = |mut response: Response| {
        if resolved.same_origin {
            response.headers_mut().insert(
                "cross-origin-resource-policy",
                HeaderValue::from_static("same-origin"),
            );
        }
        response
    };

    // Step 6: Evaluate conditional validator only after authorization, eligibility, and storage check.
    if headers::if_none_match(headers.get(header::IF_NONE_MATCH), &etag) {
        return embedding(not_modified_with_csp(etag, csp));
    }

    // Step 7: Evaluate Range / If-Range on rangeable surfaces.
    let requested_range = if rangeable {
        match headers::evaluate_range(&headers, &etag, resolved.size) {
            Ok(range) => range,
            Err(RangeError::Unsatisfiable) => {
                return embedding(error_response(
                    PublicError::RangeNotSatisfiable {
                        size: resolved.size,
                    },
                    accept,
                    surface,
                    is_head,
                ));
            }
        }
    } else {
        None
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

    let disposition = if viewed {
        super::media::inline_disposition(&resolved.canonical_name)
    } else {
        headers::content_disposition(&resolved.canonical_name)
    };
    let accept_ranges = if rangeable { "bytes" } else { "none" };

    let body = if is_head {
        Body::empty()
    } else {
        let opened = match state
            .catalog
            .open_resolved(&resolved, requested_range)
            .await
        {
            Ok(opened) => opened,
            Err(err) => return map_catalog_error(err, accept, surface, false),
        };
        // Propagate stream errors cleanly so Hyper terminates/resets the connection
        // instead of appending an error body. No database or cache locks are held
        // while streaming; once response bytes have been transmitted, bytes already
        // sent cannot be recalled if a restriction lands mid-stream.
        let stream = opened.stream.map_err(|_| io::Error::other("stream failed"));
        Body::from_stream(stream)
    };

    let mut builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ACCEPT_RANGES, accept_ranges)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::ETAG, etag)
        .header(header::CONTENT_LENGTH, content_len.to_string());

    if let Some(range_header) = content_range {
        builder = builder.header(header::CONTENT_RANGE, range_header);
    }

    embedding(builder.body(body).expect("valid file response"))
}

pub(crate) fn is_exact_raw_path(path: &str) -> bool {
    !path.is_empty()
        && !path.bytes().any(|b| {
            matches!(b, b'%' | b'/' | b'\\' | b'\0' | b'?' | b'#') || b < 0x20 || b == 0x7f
        })
}

pub(crate) fn options_response() -> Response {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::ALLOW, ALLOW_FILE_METHODS)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .body(Body::empty())
        .expect("valid OPTIONS response")
}

pub(crate) fn not_modified(etag: HeaderValue) -> Response {
    not_modified_with_csp(etag, FILE_CSP)
}

pub(crate) fn not_modified_with_csp(etag: HeaderValue, csp: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ETAG, etag)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .body(Body::empty())
        .expect("valid 304 response")
}

pub(crate) fn error_response(
    error: PublicError,
    accept: Option<&HeaderValue>,
    surface: Surface,
    is_head: bool,
) -> Response {
    let response = error.response(accept, surface);
    if is_head {
        let (parts, _) = response.into_parts();
        Response::from_parts(parts, Body::empty())
    } else {
        response
    }
}

pub(crate) fn map_catalog_error(
    error: CatalogError,
    accept: Option<&HeaderValue>,
    surface: Surface,
    is_head: bool,
) -> Response {
    let public_error = match error {
        CatalogError::NotFound | CatalogError::Absent => PublicError::NotFound,
        CatalogError::Restricted => PublicError::Restricted,
        CatalogError::Unsatisfiable { size } => PublicError::RangeNotSatisfiable { size },
        CatalogError::Unavailable
        | CatalogError::Conflict
        | CatalogError::Stale
        | CatalogError::Timeout
        | CatalogError::Unscanned => {
            PublicError::Unavailable("service temporarily unavailable", RETRY_AFTER_SECS)
        }
        CatalogError::Integrity
        | CatalogError::Empty
        | CatalogError::TooLarge
        | CatalogError::Input
        | CatalogError::InvalidPolicy => PublicError::Integrity,
    };
    error_response(public_error, accept, surface, is_head)
}
