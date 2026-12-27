pub mod accounts;
pub mod actions;
pub mod auth;
pub mod files;
pub mod networks;
pub mod pages;
pub mod previews;
pub mod status;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, delete, get, post},
};
use ipnet::IpNet;
use serde::de::DeserializeOwned;
use uuid::Uuid;
use zero_host::{
    catalog::{Catalog, NetworkError},
    csv::CsvCache,
    limits::Limiter,
    media::PosterCache,
    staff::{
        Credential, Principal, SESSION_COOKIE_NAME, Secret, Staff, StaffError, preview::Previews,
        status::StatusMonitor,
    },
};

use crate::http::client::ClientIp;

pub const MAX_STAFF_BODY_BYTES: usize = 16 * 1024;
pub const CSRF_HEADER: &str = "x-csrf-token";
const ERROR_CSP: &str = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'";

const CREDENTIAL_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "session",
    "auth",
    "bearer",
    "api_key",
    "key",
    "secret",
    "password",
    "csrf",
    "csrf_token",
];

/// This process's public derivative caches, so a purge can evict them.
#[derive(Clone)]
pub struct Derivatives {
    pub csv: Arc<CsvCache>,
    pub posters: PosterCache,
}

#[derive(Clone)]
pub struct StaffState {
    pub staff: Staff,
    pub catalog: Catalog,
    pub limiter: Limiter,
    pub derivatives: Derivatives,
    pub trusted_proxies: Arc<[IpNet]>,
    pub attribution_days: u32,
    pub previews: Previews,
    pub status: Arc<StatusMonitor>,
    origin: Arc<OriginAuthority>,
}

#[derive(Clone)]
struct OriginAuthority {
    exact_origin: String,
    host_lower: String,
    explicit_port: Option<u16>,
    default_port: u16,
}

impl StaffState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        staff: Staff,
        catalog: Catalog,
        limiter: Limiter,
        derivatives: Derivatives,
        trusted_proxies: Arc<[IpNet]>,
        staff_origin: &str,
        attribution_days: u32,
        previews: Previews,
    ) -> Result<Self, &'static str> {
        let origin = OriginAuthority::parse(staff_origin)?;
        let status = Arc::new(StatusMonitor::for_catalog(catalog.clone()));
        Ok(Self {
            staff,
            catalog,
            limiter,
            derivatives,
            trusted_proxies,
            attribution_days,
            previews,
            status,
            origin: Arc::new(origin),
        })
    }

    pub fn with_status(mut self, status: StatusMonitor) -> Self {
        self.status = Arc::new(status);
        self
    }
}

impl OriginAuthority {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or("staff_origin must include scheme")?;
        let default_port = if scheme == "https" {
            443
        } else if scheme == "http" {
            80
        } else {
            return Err("staff_origin must be http or https");
        };
        if rest.is_empty() || rest.contains('/') || rest.contains('@') {
            return Err("staff_origin must be a bare authority");
        }
        let (host_lower, explicit_port) = parse_authority(rest)?;
        Ok(Self {
            exact_origin: raw.to_owned(),
            host_lower,
            explicit_port,
            default_port,
        })
    }

    fn matches_host(&self, host_header: &str) -> Result<bool, ()> {
        let (host, port) = parse_authority(host_header).map_err(|_| ())?;
        if host != self.host_lower {
            return Ok(false);
        }
        let ok = match self.explicit_port {
            Some(expected) => port == Some(expected),
            None => port.is_none() || port == Some(self.default_port),
        };
        Ok(ok)
    }
}

fn parse_authority(raw: &str) -> Result<(String, Option<u16>), &'static str> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#'))
    {
        return Err("invalid authority");
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let (addr_str, tail) = after_open.split_once(']').ok_or("invalid IPv6 authority")?;
        let ip: Ipv6Addr = addr_str.parse().map_err(|_| "invalid IPv6 address")?;
        let port = match tail {
            "" => None,
            tail => Some(parse_port(
                tail.strip_prefix(':').ok_or("invalid port delimiter")?,
            )?),
        };
        Ok((format!("[{ip}]"), port))
    } else {
        let (host_str, port) = match raw.split_once(':') {
            Some((h, p)) => (h, Some(parse_port(p)?)),
            None => (raw, None),
        };
        if host_str.is_empty() || host_str.contains(':') {
            return Err("invalid host");
        }
        if let Ok(ip) = host_str.parse::<Ipv4Addr>() {
            Ok((ip.to_string(), port))
        } else {
            Ok((host_str.to_ascii_lowercase(), port))
        }
    }
}

fn parse_port(raw: &str) -> Result<u16, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port");
    }
    let port: u16 = raw.parse().map_err(|_| "invalid port")?;
    if port == 0 {
        return Err("zero port");
    }
    Ok(port)
}

pub fn router(state: StaffState) -> Router {
    Router::new()
        .route("/sessions", post(auth::create_session))
        .route("/me", get(auth::me))
        .route("/sessions/current", delete(auth::delete_current_session))
        .route(
            "/accounts",
            get(accounts::list_accounts).post(accounts::create_account),
        )
        .route(
            "/accounts/{id}",
            axum::routing::patch(accounts::update_account),
        )
        .route("/tokens", get(auth::list_tokens).post(auth::issue_token))
        .route("/tokens/{id}", delete(auth::revoke_token))
        .route(
            "/networks",
            get(networks::list_networks).post(networks::create_network),
        )
        .route("/networks/{id}", delete(networks::delete_network))
        .route("/networks/{id}/links", get(networks::list_network_links))
        .route("/files", get(files::list_files))
        .route("/files/{subject}", get(files::get_file))
        .route("/files/{subject}/audit", get(files::file_audit))
        .route("/files/{subject}/preview", post(previews::preview))
        .route("/audit", get(files::list_audit))
        .route("/actions/preview", post(actions::preview))
        .route("/actions/apply", post(actions::apply))
        .route("/purges/{subject}", get(actions::purge_status))
        .route("/purges/{subject}/retry", post(actions::retry_purge))
        .route("/status", get(status::get_status))
        .fallback(staff_not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_staff_boundary,
        ))
        .with_state(state)
}

/// The API paths that `router`, nested at `/api/v1`, does not get.
pub fn outside_v1(state: StaffState) -> Router {
    Router::new()
        .route("/api", any(staff_not_found))
        .route("/api/", any(staff_not_found))
        .route("/api/{*rest}", any(staff_not_found))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_staff_boundary,
        ))
        .with_state(state)
}

async fn staff_not_found() -> Response {
    StaffHttpError::NotFound.into_response()
}

async fn enforce_staff_boundary(
    State(state): State<StaffState>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(err) = check_request_boundary(&state, req.method(), req.uri(), req.headers()) {
        return with_security_headers(err.into_response());
    }
    let resp = next.run(req).await;
    with_security_headers(resp)
}

fn check_request_boundary(
    state: &StaffState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(), StaffHttpError> {
    // Validate Host header against configured staff_origin authority.
    let host_values: Vec<&HeaderValue> = headers.get_all(header::HOST).iter().collect();
    if host_values.len() != 1 {
        return Err(StaffHttpError::BadRequest);
    }
    let host_str = host_values[0]
        .to_str()
        .map_err(|_| StaffHttpError::BadRequest)?;
    match state.origin.matches_host(host_str) {
        Ok(true) => {}
        Ok(false) => return Err(StaffHttpError::Forbidden),
        Err(()) => return Err(StaffHttpError::BadRequest),
    }

    // Reject credential-like query parameters everywhere on the staff API.
    if let Some(query) = uri.query() {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let key = pair.split('=').next().unwrap_or("");
            if CREDENTIAL_QUERY_KEYS
                .iter()
                .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
            {
                return Err(StaffHttpError::Unauthenticated);
            }
        }
    }

    let is_mutation = matches!(
        *method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    );
    let origin_values: Vec<&HeaderValue> = headers.get_all(header::ORIGIN).iter().collect();
    if is_mutation {
        if origin_values.len() != 1 {
            return Err(StaffHttpError::Forbidden);
        }
        let origin_str = origin_values[0]
            .to_str()
            .map_err(|_| StaffHttpError::Forbidden)?;
        if origin_str != state.origin.exact_origin {
            return Err(StaffHttpError::Forbidden);
        }

        let ct_values: Vec<&HeaderValue> = headers.get_all(header::CONTENT_TYPE).iter().collect();
        if ct_values.len() != 1 {
            return Err(StaffHttpError::UnsupportedMediaType);
        }
        let ct_str = ct_values[0]
            .to_str()
            .map_err(|_| StaffHttpError::UnsupportedMediaType)?;
        if !is_json_content_type(ct_str) {
            return Err(StaffHttpError::UnsupportedMediaType);
        }
    } else if !origin_values.is_empty() {
        if origin_values.len() != 1 {
            return Err(StaffHttpError::Forbidden);
        }
        let origin_str = origin_values[0]
            .to_str()
            .map_err(|_| StaffHttpError::Forbidden)?;
        if origin_str != state.origin.exact_origin {
            return Err(StaffHttpError::Forbidden);
        }
    }

    Ok(())
}

fn is_json_content_type(raw: &str) -> bool {
    let mut parts = raw.split(';');
    let Some(media_type) = parts.next().map(str::trim) else {
        return false;
    };
    if !media_type.eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let Some((k, v)) = param.split_once('=') else {
            return false;
        };
        if k.trim().eq_ignore_ascii_case("charset") {
            let v = v.trim().trim_matches('"');
            if !v.eq_ignore_ascii_case("utf-8") {
                return false;
            }
        }
    }
    true
}

fn with_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ERROR_CSP),
    );
    response
}

pub(super) fn client_ip(extensions: &axum::http::Extensions) -> Result<IpAddr, StaffHttpError> {
    extensions
        .get::<ClientIp>()
        .map(|ClientIp(ip)| *ip)
        .ok_or(StaffHttpError::Unavailable(1))
}

pub(super) async fn authenticate_session(
    state: &StaffState,
    headers: &HeaderMap,
) -> Result<Principal, StaffHttpError> {
    // Reject Bearer/Authorization credentials on staff endpoints (no cross-use of fetch tokens).
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(StaffHttpError::Unauthenticated);
    }

    let mut found: Option<&str> = None;
    for header_val in headers.get_all(header::COOKIE) {
        let Ok(raw) = header_val.to_str() else {
            return Err(StaffHttpError::Unauthenticated);
        };
        for pair in raw.split(';') {
            let pair = pair.trim();
            if let Some((name, value)) = pair.split_once('=')
                && name.trim() == SESSION_COOKIE_NAME
            {
                if found.is_some() {
                    return Err(StaffHttpError::Unauthenticated);
                }
                found = Some(value.trim());
            }
        }
    }

    let Some(secret) = found else {
        return Err(StaffHttpError::Unauthenticated);
    };

    state
        .staff
        .authenticate(Credential::Session(Secret::new(secret.to_owned())))
        .await
        .map_err(StaffHttpError::from)
}

/// For `GET`: a page that sends its token learns when the cookie now names another session.
pub(super) async fn authenticate_read(
    state: &StaffState,
    headers: &HeaderMap,
) -> Result<Principal, StaffHttpError> {
    let principal = authenticate_session(state, headers).await?;
    if headers.contains_key(CSRF_HEADER) {
        verify_csrf(&principal, headers).map_err(|_| StaffHttpError::Unauthenticated)?;
    }
    Ok(principal)
}

pub(super) fn verify_csrf(
    principal: &Principal,
    headers: &HeaderMap,
) -> Result<(), StaffHttpError> {
    let values: Vec<&HeaderValue> = headers.get_all(CSRF_HEADER).iter().collect();
    if values.len() != 1 {
        return Err(StaffHttpError::Forbidden);
    }
    let candidate = values[0].to_str().map_err(|_| StaffHttpError::Forbidden)?;
    principal
        .verify_csrf(candidate)
        .map_err(StaffHttpError::from)
}

pub(super) async fn authenticate_mutation(
    state: &StaffState,
    headers: &HeaderMap,
) -> Result<Principal, StaffHttpError> {
    let principal = authenticate_session(state, headers).await?;
    verify_csrf(&principal, headers)?;
    Ok(principal)
}

pub(super) async fn read_json_body<T: DeserializeOwned>(body: Body) -> Result<T, StaffHttpError> {
    let bytes = to_bytes(body, MAX_STAFF_BODY_BYTES)
        .await
        .map_err(|_| StaffHttpError::PayloadTooLarge)?;
    serde_json::from_slice::<T>(&bytes).map_err(|_| StaffHttpError::BadRequest)
}

pub(super) async fn ensure_empty_body(body: Body) -> Result<(), StaffHttpError> {
    let bytes = to_bytes(body, MAX_STAFF_BODY_BYTES)
        .await
        .map_err(|_| StaffHttpError::PayloadTooLarge)?;
    if !bytes.is_empty() {
        return Err(StaffHttpError::BadRequest);
    }
    Ok(())
}

pub(super) fn reject_unexpected_query(uri: &Uri) -> Result<(), StaffHttpError> {
    if uri.query().is_some_and(|q| !q.is_empty()) {
        return Err(StaffHttpError::BadRequest);
    }
    Ok(())
}

pub(super) fn parse_page_query(
    uri: &Uri,
    default_limit: u32,
    max_limit: u32,
) -> Result<(Option<Uuid>, u32), StaffHttpError> {
    parse_page(uri.query().unwrap_or(""), default_limit, max_limit)
}

pub(super) fn parse_page(
    query: &str,
    default_limit: u32,
    max_limit: u32,
) -> Result<(Option<Uuid>, u32), StaffHttpError> {
    let mut after: Option<Uuid> = None;
    let mut limit: Option<u32> = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').ok_or(StaffHttpError::BadRequest)?;
        match k {
            "limit" => {
                if limit.is_some() || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(StaffHttpError::BadRequest);
                }
                let parsed: u32 = v.parse().map_err(|_| StaffHttpError::BadRequest)?;
                if parsed == 0 || parsed > max_limit {
                    return Err(StaffHttpError::BadRequest);
                }
                limit = Some(parsed);
            }
            "after" => {
                if after.is_some() {
                    return Err(StaffHttpError::BadRequest);
                }
                let id = Uuid::parse_str(v).map_err(|_| StaffHttpError::BadRequest)?;
                after = Some(id);
            }
            _ => return Err(StaffHttpError::BadRequest),
        }
    }

    Ok((after, limit.unwrap_or(default_limit)))
}

pub(super) fn json_response<T: serde::Serialize>(
    status: StatusCode,
    payload: &T,
) -> Result<Response, StaffHttpError> {
    let body = serde_json::to_vec(payload).map_err(|_| StaffHttpError::Unavailable(1))?;
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .map_err(|_| StaffHttpError::Unavailable(1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StaffHttpError {
    BadRequest,
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict(&'static str),
    PayloadTooLarge,
    UnsupportedMediaType,
    UnprocessableEntity(&'static str),
    RateLimited(u32),
    Unavailable(u32),
}

impl From<StaffError> for StaffHttpError {
    fn from(err: StaffError) -> Self {
        match err {
            StaffError::InvalidName => Self::UnprocessableEntity("invalid account name"),
            StaffError::InvalidPassword => Self::UnprocessableEntity("invalid password"),
            StaffError::InvalidRole => Self::UnprocessableEntity("invalid role"),
            StaffError::InvalidTokenName => Self::UnprocessableEntity("invalid token name"),
            StaffError::InvalidTokenScope => Self::UnprocessableEntity("invalid token scope"),
            StaffError::InvalidInput => Self::BadRequest,
            StaffError::DuplicateName => Self::Conflict("account already exists"),
            StaffError::LastAdmin => {
                Self::Conflict("cannot disable or demote the last enabled administrator")
            }
            StaffError::AlreadyBootstrapped => Self::Conflict("already bootstrapped"),
            StaffError::Unauthenticated => Self::Unauthenticated,
            StaffError::Forbidden => Self::Forbidden,
            StaffError::NotFound => Self::NotFound,
            StaffError::RateLimited(retry_after) => Self::RateLimited(retry_after),
            StaffError::Saturated(retry_after) => Self::Unavailable(retry_after),
            StaffError::Busy | StaffError::Unavailable => Self::Unavailable(1),
        }
    }
}

impl From<NetworkError> for StaffHttpError {
    fn from(err: NetworkError) -> Self {
        match err {
            NetworkError::InvalidNetwork => Self::UnprocessableEntity("invalid network or CIDR"),
            NetworkError::InvalidReason => Self::UnprocessableEntity("invalid reason"),
            NetworkError::InvalidExpiry => Self::UnprocessableEntity("invalid expiry"),
            NetworkError::InvalidInput => Self::BadRequest,
            NetworkError::Unauthenticated => Self::Unauthenticated,
            NetworkError::Forbidden => Self::Forbidden,
            NetworkError::NotFound => Self::NotFound,
            NetworkError::Unavailable => Self::Unavailable(1),
        }
    }
}

impl IntoResponse for StaffHttpError {
    fn into_response(self) -> Response {
        let (status, message, retry_after) = match self {
            Self::BadRequest => (StatusCode::BAD_REQUEST, "bad request", None),
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated", None),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden", None),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found", None),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg, None),
            Self::PayloadTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload too large", None),
            Self::UnsupportedMediaType => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported media type",
                None,
            ),
            Self::UnprocessableEntity(msg) => (StatusCode::UNPROCESSABLE_ENTITY, msg, None),
            Self::RateLimited(secs) => (
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests",
                Some(secs),
            ),
            Self::Unavailable(secs) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service unavailable",
                Some(secs),
            ),
        };

        let body = serde_json::json!({
            "status": status.as_u16(),
            "error": message,
        })
        .to_string();

        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, body.len().to_string());
        if let Some(secs) = retry_after {
            builder = builder.header(header::RETRY_AFTER, secs.max(1).to_string());
        }
        builder
            .body(Body::from(body))
            .expect("valid staff error response")
    }
}
