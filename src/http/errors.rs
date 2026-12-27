use askama::Template;
use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::Response,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Canonical,
    Download,
    Raw,
    Poster,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicError {
    BadRequest(&'static str),
    Unauthorized(&'static str),
    RequestTimeout(&'static str),
    PayloadTooLarge(&'static str),
    UriTooLong,
    UnsupportedMediaType(&'static str),
    UnprocessableEntity(&'static str),
    RateLimited(&'static str, u32),
    Unavailable(&'static str, u32),
    BadGateway(&'static str),
    GatewayTimeout(&'static str),
    NotFound,
    Restricted,
    RangeNotSatisfiable {
        size: u64,
    },
    MethodNotAllowed(&'static str),
    /// Object storage or metadata integrity failure. Mapped to 500 Internal Server Error
    /// with `Cache-Control: no-store` so corruption is never masqueraded as 404 absence
    /// and is distinguishable from transient 503 storage outages.
    Integrity,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate<'a> {
    code: u16,
    reason: &'static str,
    message: &'a str,
}

const ERROR_CSP: &str = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'";

impl PublicError {
    pub fn response(self, accept: Option<&HeaderValue>, surface: Surface) -> Response {
        let (status, reason, message) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "Bad Request", msg),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "Unauthorized", msg),
            Self::RequestTimeout(msg) => (StatusCode::REQUEST_TIMEOUT, "Request Timeout", msg),
            Self::PayloadTooLarge(msg) => (StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large", msg),
            Self::UriTooLong => (
                StatusCode::URI_TOO_LONG,
                "URI Too Long",
                "request URI exceeds limit",
            ),
            Self::UnsupportedMediaType(msg) => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Unsupported Media Type",
                msg,
            ),
            Self::UnprocessableEntity(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Unprocessable Entity",
                msg,
            ),
            Self::RateLimited(msg, _) => (StatusCode::TOO_MANY_REQUESTS, "Too Many Requests", msg),
            Self::Unavailable(msg, _) => {
                (StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable", msg)
            }
            Self::BadGateway(msg) => (StatusCode::BAD_GATEWAY, "Bad Gateway", msg),
            Self::GatewayTimeout(msg) => (StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout", msg),
            Self::NotFound => (StatusCode::NOT_FOUND, "Not Found", "not found"),
            Self::Restricted => (
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                "Unavailable For Legal Reasons",
                "unavailable for legal reasons",
            ),
            Self::RangeNotSatisfiable { .. } => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                "Range Not Satisfiable",
                "range not satisfiable",
            ),
            Self::MethodNotAllowed(_) => (
                StatusCode::METHOD_NOT_ALLOWED,
                "Method Not Allowed",
                "method not allowed",
            ),
            Self::Integrity => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                "internal error",
            ),
        };

        let code = status.as_u16();
        let mut builder = Response::builder()
            .status(status)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header("referrer-policy", "no-referrer")
            .header("x-robots-tag", "noindex");

        match self {
            Self::RateLimited(_, retry_after) | Self::Unavailable(_, retry_after) => {
                builder = builder.header(header::RETRY_AFTER, retry_after.to_string());
            }
            Self::RangeNotSatisfiable { size } => {
                builder = builder.header(header::CONTENT_RANGE, format!("bytes */{size}"));
            }
            Self::MethodNotAllowed(allow) => {
                builder = builder.header(header::ALLOW, allow);
            }
            _ => {}
        }

        let body = if surface == Surface::Csv {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            json_error_body(code, message)
        } else {
            builder = builder.header(header::VARY, "Accept");
            if prefers_html(accept) {
                let rendered = ErrorTemplate {
                    code,
                    reason,
                    message,
                }
                .render()
                .unwrap_or_else(|_| format!("{code} {reason}: {message}\n"));
                builder = builder
                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .header(header::CONTENT_SECURITY_POLICY, ERROR_CSP);
                rendered
            } else {
                builder = builder.header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
                format!("{code} {reason}: {message}\n")
            }
        };

        builder = builder.header(header::CONTENT_LENGTH, body.len().to_string());
        builder
            .body(Body::from(body))
            .expect("valid error response")
    }
}

fn json_error_body(code: u16, message: &str) -> String {
    let mut out = String::with_capacity(message.len() + 32);
    out.push_str("{\"status\":");
    out.push_str(&code.to_string());
    out.push_str(",\"error\":\"");
    for ch in message.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push_str("\"}\n");
    out
}

/// Returns `true` only when `Accept` explicitly prefers `text/html` over `text/plain`.
/// Ties, absent, malformed, or wildcard-only headers default to plain text.
pub(crate) fn prefers_html(accept: Option<&HeaderValue>) -> bool {
    let Some(raw) = accept.and_then(|v| v.to_str().ok()) else {
        return false;
    };

    // Track (specificity, q_milli) for text/html and text/plain independently.
    // Specificity: 0 = none, 1 = */*, 2 = text/*, 3 = exact type/subtype.
    let mut html_best: (u8, u16) = (0, 0);
    let mut plain_best: (u8, u16) = (0, 0);

    for item in raw.split(',') {
        let mut parts = item.split(';');
        let Some(media_type) = parts.next().map(str::trim) else {
            continue;
        };
        if media_type.is_empty() {
            continue;
        }
        let Some((ty, sub)) = media_type.split_once('/') else {
            continue;
        };
        let ty = ty.trim();
        let sub = sub.trim();
        if ty.is_empty() || sub.is_empty() || (ty == "*" && sub != "*") {
            continue;
        }

        let mut q: u16 = 1000;
        let mut valid_q = true;
        for param in parts {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            if let Some((k, v)) = param.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
            {
                match parse_q_milli(v.trim()) {
                    Some(parsed) => q = parsed,
                    None => {
                        valid_q = false;
                        break;
                    }
                }
            }
        }
        if !valid_q {
            continue;
        }

        if ty == "*" && sub == "*" {
            if 1 > html_best.0 || (1 == html_best.0 && q > html_best.1) {
                html_best = (1, q);
            }
            if 1 > plain_best.0 || (1 == plain_best.0 && q > plain_best.1) {
                plain_best = (1, q);
            }
        } else if ty.eq_ignore_ascii_case("text") && sub == "*" {
            if 2 > html_best.0 || (2 == html_best.0 && q > html_best.1) {
                html_best = (2, q);
            }
            if 2 > plain_best.0 || (2 == plain_best.0 && q > plain_best.1) {
                plain_best = (2, q);
            }
        } else if ty.eq_ignore_ascii_case("text") && sub.eq_ignore_ascii_case("html") {
            if 3 > html_best.0 || (3 == html_best.0 && q > html_best.1) {
                html_best = (3, q);
            }
        } else if ty.eq_ignore_ascii_case("text")
            && sub.eq_ignore_ascii_case("plain")
            && (3 > plain_best.0 || (3 == plain_best.0 && q > plain_best.1))
        {
            plain_best = (3, q);
        }
    }

    let html_q = if html_best.0 > 0 { html_best.1 } else { 0 };
    let plain_q = if plain_best.0 > 0 { plain_best.1 } else { 0 };
    html_q > plain_q
}

/// Parses an RFC 9110 qvalue (`0`..`1` with up to 3 fractional digits) into 0..=1000.
fn parse_q_milli(s: &str) -> Option<u16> {
    if s == "0" {
        return Some(0);
    }
    if s == "1" {
        return Some(1000);
    }
    if let Some(frac) = s.strip_prefix("0.") {
        if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut val: u16 = 0;
        for b in frac.bytes() {
            val = val * 10 + u16::from(b - b'0');
        }
        for _ in frac.len()..3 {
            val *= 10;
        }
        return Some(val);
    }
    if let Some(frac) = s.strip_prefix("1.") {
        if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b == b'0') {
            return None;
        }
        return Some(1000);
    }
    None
}
