use askama::Template;
use axum::{
    body::Body,
    http::{HeaderValue, Method, StatusCode, header, request::Parts},
    response::Response,
};
use zero_host::{
    catalog::Resolved,
    csv::{CsvCache, CsvError, CsvIndex, CsvQuery},
    limits::{Class, LimitError, RateKey},
};

use super::{
    error_response, is_exact_raw_path, map_catalog_error, not_modified, options_response,
    preview::{self, Representation},
};
use crate::http::{
    PublicState,
    client::ClientIp,
    errors::{PublicError, Surface},
    headers,
};

const ALLOW_CSV_METHODS: &str = "GET, HEAD, OPTIONS";
const BUSY_RETRY_AFTER_SECS: u32 = 1;
const GRID_CSS: &str = include_str!("../../assets/grid.css");
pub(crate) const GRID_JS: &[u8] = include_bytes!("../../assets/grid.js");

#[derive(Template)]
#[template(path = "grid.html")]
struct GridTemplate<'a> {
    filename: &'a str,
    size_display: String,
    download_url: String,
    csv_url: String,
    nonce: &'a str,
    grid_css: &'static str,
}

/// Render the interactive virtual CSV grid HTML page with a fresh per-response
/// nonce CSP that permits only same-origin `connect-src 'self'` requests for
/// `/csv/<id><ext>`.
pub fn page(file: &Resolved, is_head: bool) -> Response {
    let nonce = preview::generate_nonce();
    let download_url = format!("/download/{}{}", file.link.id, file.link.extension);
    let csv_url = format!("/csv/{}{}", file.link.id, file.link.extension);
    let size_display = preview::format_size(file.size);

    let html = match (GridTemplate {
        filename: &file.canonical_name,
        size_display,
        download_url,
        csv_url,
        nonce: &nonce,
        grid_css: GRID_CSS,
    })
    .render()
    {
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
        "default-src 'none'; style-src 'self' 'nonce-{nonce}'; script-src 'self' 'nonce-{nonce}'; connect-src 'self'; img-src 'none'; media-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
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
        .expect("valid CSV grid response")
}

/// Serve `/csv/<id><ext>?rb=<u64>&cb=<u64>` or `?r=<u64>&c=<u64>` as JSON.
/// Authorization ALWAYS runs before touching the cache or indexer semaphore.
pub async fn serve(state: &PublicState, cache: &CsvCache, path: &str, head: Parts) -> Response {
    let method = head.method;
    let headers = head.headers;
    let accept = headers.get(header::ACCEPT);
    let is_head = method == Method::HEAD;

    match method {
        Method::GET | Method::HEAD => {}
        Method::OPTIONS => return options_response(),
        _ => {
            return error_response(
                PublicError::MethodNotAllowed(ALLOW_CSV_METHODS),
                accept,
                Surface::Csv,
                false,
            );
        }
    }

    if !is_exact_raw_path(path) {
        return error_response(PublicError::NotFound, accept, Surface::Csv, is_head);
    }

    // Step 1: Authorize link strictly BEFORE touching cache or semaphore.
    let resolved = match state.catalog.resolve(path).await {
        Ok(resolved) => resolved,
        Err(err) => return map_catalog_error(err, accept, Surface::Csv, is_head),
    };

    // Step 2: Only eligible verified non-legacy ByteClass::Text `.csv` files.
    if preview::choose(&resolved) != Representation::Csv {
        return error_response(PublicError::NotFound, accept, Surface::Csv, is_head);
    }

    // Step 3: Strictly parse tile/cell query parameters.
    let query = match CsvQuery::parse(head.uri.query()) {
        Ok(query) => query,
        Err(_) => {
            return error_response(
                PublicError::BadRequest("invalid csv query"),
                accept,
                Surface::Csv,
                is_head,
            );
        }
    };

    let etag = headers::etag(&resolved.cache_version, Surface::Csv, &query.etag_variant());

    // Step 4: Look up opaque generation/revision cache; only on cache miss reserve
    // a shared ExpensiveWork permit and acquire a per-worker indexer permit.
    let index = match cache.get(&resolved.cache_version, resolved.facts.revision) {
        Some(index) => index,
        None => {
            let Some(&ClientIp(ip)) = head.extensions.get::<ClientIp>() else {
                return error_response(PublicError::Integrity, accept, Surface::Csv, is_head);
            };
            let work_permit = match state
                .limiter
                .reserve(RateKey::client(ip), Class::ExpensiveWork)
                .await
            {
                Ok(permit) => permit,
                Err(LimitError::ClientRateLimited { retry_after_secs }) => {
                    return error_response(
                        PublicError::RateLimited("too many requests", retry_after_secs),
                        accept,
                        Surface::Csv,
                        is_head,
                    );
                }
                Err(LimitError::GlobalSaturated { retry_after_secs }) => {
                    return error_response(
                        PublicError::Unavailable("csv indexer busy", retry_after_secs),
                        accept,
                        Surface::Csv,
                        is_head,
                    );
                }
                Err(LimitError::Unavailable) => {
                    return error_response(
                        PublicError::Unavailable(
                            "service temporarily unavailable",
                            BUSY_RETRY_AFTER_SECS,
                        ),
                        accept,
                        Surface::Csv,
                        is_head,
                    );
                }
            };

            let built_res = async {
                let Some(_permit) = cache.try_acquire_indexer() else {
                    return Err(error_response(
                        PublicError::Unavailable("csv indexer busy", BUSY_RETRY_AFTER_SECS),
                        accept,
                        Surface::Csv,
                        is_head,
                    ));
                };
                let opened = match state.catalog.open_resolved(&resolved, None).await {
                    Ok(opened) => opened,
                    Err(err) => return Err(map_catalog_error(err, accept, Surface::Csv, is_head)),
                };
                match CsvIndex::build(
                    opened.stream,
                    cache.scratch_root(),
                    state.settings.max_bytes,
                )
                .await
                {
                    Ok(built) => Ok(std::sync::Arc::new(built)),
                    Err(err) => {
                        if !matches!(
                            err,
                            CsvError::Restricted | CsvError::NotFound | CsvError::Integrity
                        ) && let Err(auth_err) = state.catalog.verify_resolved(&resolved).await
                        {
                            return Err(map_catalog_error(auth_err, accept, Surface::Csv, is_head));
                        }
                        Err(map_csv_error(err, accept, is_head))
                    }
                }
            }
            .await;

            let _ = work_permit.release().await;
            let built = match built_res {
                Ok(built) => built,
                Err(resp) => return resp,
            };
            // Reauthorize after indexing and permit release before inserting into cache.
            if let Err(err) = state.catalog.verify_resolved(&resolved).await {
                return map_catalog_error(err, accept, Surface::Csv, is_head);
            }
            cache.insert(
                resolved.cache_version.clone(),
                resolved.facts.revision,
                std::sync::Arc::clone(&built),
            );
            built
        }
    };

    // Step 5: Evaluate conditional validator only AFTER authorization, eligibility,
    // index validity, and backing object existence/size check.
    if headers::if_none_match(headers.get(header::IF_NONE_MATCH), &etag) {
        if let Err(err) = state.catalog.verify_resolved(&resolved).await {
            cache.remove(&resolved.cache_version, resolved.facts.revision);
            return map_catalog_error(err, accept, Surface::Csv, is_head);
        }
        return not_modified(etag);
    }

    // Step 6: Seek directly to target row(s) span and encode bounded JSON.
    let json = match index.read(query, &resolved, &state.catalog).await {
        Ok(json) => json,
        Err(err) => {
            if matches!(
                err,
                CsvError::Restricted | CsvError::NotFound | CsvError::Integrity
            ) {
                cache.remove(&resolved.cache_version, resolved.facts.revision);
            }
            return map_csv_error(err, accept, is_head);
        }
    };

    let content_len = json.len();
    let body = if is_head {
        Body::empty()
    } else {
        Body::from(json)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-robots-tag", "noindex")
        .header(header::ETAG, etag)
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .body(body)
        .expect("valid CSV JSON response")
}

fn map_csv_error(error: CsvError, accept: Option<&HeaderValue>, is_head: bool) -> Response {
    let public_error = match error {
        CsvError::BadQuery => PublicError::BadRequest("invalid csv query"),
        CsvError::Unrenderable => PublicError::UnprocessableEntity("csv cannot be rendered"),
        CsvError::Timeout => {
            PublicError::UnprocessableEntity("csv preview exceeded processing deadline")
        }
        CsvError::Busy => PublicError::Unavailable("csv indexer busy", BUSY_RETRY_AFTER_SECS),
        CsvError::Restricted => PublicError::Restricted,
        CsvError::NotFound => PublicError::NotFound,
        CsvError::Unavailable => {
            PublicError::Unavailable("service temporarily unavailable", super::RETRY_AFTER_SECS)
        }
        CsvError::Integrity => PublicError::Integrity,
    };
    error_response(public_error, accept, Surface::Csv, is_head)
}
