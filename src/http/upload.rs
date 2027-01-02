use std::{net::IpAddr, time::Duration};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use tokio::time::Instant;
use uuid::Uuid;
use zero_host::{
    catalog::{
        Error as CatalogError, InspectError, Link, ScanGate, ScoreGate, Staged, UploadContext,
        nsfw, verified_lease_ms,
    },
    fetch::{
        FetchError, FetchOptions, fetch_to_catalog,
        policy::{DestinationPolicy, parse_initial_url},
    },
    limits::{Class, LimitError, Permit, RateKey},
    media::{self, MediaError},
    metrics::{Metrics, UploadOutcome, UploadSource},
    names::{NameError, canonicalize},
    scan::Scanner,
    staff::{StaffError, TOKEN_PREFIX},
};

use super::{
    PublicState,
    client::ClientIp,
    errors::{PublicError, Surface},
    multipart,
};

/// Further rounds of the checks for an upload that a policy change overtook.
const RECHECKS: u32 = 2;
/// What a client is told to wait when its file cannot be checked now.
const SCAN_RETRY_SECONDS: u32 = 30;
/// How often a waiting upload keeps its concurrency slot alive.
const PERMIT_RENEWAL: Duration = Duration::from_secs(10);
/// How long an answer waits for the picture of the file.
const PICTURE_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadError {
    BadRequest,
    UrlField,
    Unauthorized,
    Restricted,
    Timeout,
    TooLarge,
    UnsupportedMedia,
    Empty,
    Unscannable,
    UrlNotAllowed,
    BadGateway,
    GatewayTimeout,
    RateLimited(u32),
    Saturated(u32),
    Unavailable,
}

impl UploadError {
    fn metric_outcome(self) -> UploadOutcome {
        match self {
            Self::BadRequest | Self::UrlField => UploadOutcome::BadRequest,
            Self::Unauthorized => UploadOutcome::Unauthorized,
            Self::Restricted => UploadOutcome::Restricted,
            Self::Timeout => UploadOutcome::Timeout,
            Self::TooLarge => UploadOutcome::TooLarge,
            Self::UnsupportedMedia => UploadOutcome::UnsupportedMedia,
            Self::Empty => UploadOutcome::Empty,
            Self::Unscannable => UploadOutcome::Unscannable,
            Self::UrlNotAllowed => UploadOutcome::UrlNotAllowed,
            Self::BadGateway => UploadOutcome::BadGateway,
            Self::GatewayTimeout => UploadOutcome::GatewayTimeout,
            Self::RateLimited(_) => UploadOutcome::RateLimited,
            Self::Saturated(_) => UploadOutcome::Saturated,
            Self::Unavailable => UploadOutcome::Unavailable,
        }
    }

    fn outcome_label(self) -> &'static str {
        self.metric_outcome().as_str()
    }

    fn into_public(self) -> PublicError {
        match self {
            Self::BadRequest | Self::UrlField => PublicError::BadRequest("bad request"),
            Self::Unauthorized => PublicError::Unauthorized("unauthorized"),
            Self::Restricted => PublicError::Restricted,
            Self::Timeout => PublicError::RequestTimeout("request timeout"),
            Self::TooLarge => PublicError::PayloadTooLarge("payload too large"),
            Self::UnsupportedMedia => PublicError::UnsupportedMediaType("unsupported media type"),
            Self::Empty => PublicError::UnprocessableEntity("empty file"),
            Self::Unscannable => {
                PublicError::UnprocessableEntity("file exceeds the malware scan limits")
            }
            Self::UrlNotAllowed => PublicError::UnprocessableEntity("URL not allowed"),
            Self::BadGateway => PublicError::BadGateway("bad gateway"),
            Self::GatewayTimeout => PublicError::GatewayTimeout("gateway timeout"),
            Self::RateLimited(retry_after) => {
                PublicError::RateLimited("too many requests", retry_after)
            }
            Self::Saturated(retry_after) => {
                PublicError::Unavailable("service unavailable", retry_after)
            }
            Self::Unavailable => PublicError::Unavailable("service unavailable", 1),
        }
    }
}

pub(super) fn map_limit_error(err: LimitError) -> UploadError {
    match err {
        LimitError::ClientRateLimited { retry_after_secs } => {
            UploadError::RateLimited(retry_after_secs)
        }
        LimitError::GlobalSaturated { retry_after_secs } => {
            UploadError::Saturated(retry_after_secs)
        }
        LimitError::Unavailable => UploadError::Unavailable,
    }
}

struct UploadMetricsGuard<'a> {
    metrics: &'a Metrics,
    source: UploadSource,
    started: Instant,
    in_flight: bool,
    finished: bool,
}

impl<'a> UploadMetricsGuard<'a> {
    fn new(metrics: &'a Metrics, source: UploadSource) -> Self {
        Self {
            metrics,
            source,
            started: Instant::now(),
            in_flight: false,
            finished: false,
        }
    }

    fn set_source(&mut self, source: UploadSource) {
        self.source = source;
    }

    fn enter_in_flight(&mut self) {
        if !self.in_flight {
            self.metrics.begin_upload(self.source);
            self.in_flight = true;
        }
    }

    fn leave_in_flight(&mut self) {
        if self.in_flight {
            self.metrics.end_in_flight(self.source);
            self.in_flight = false;
        }
    }

    fn finish(mut self, outcome: UploadOutcome) {
        self.leave_in_flight();
        self.metrics
            .record_upload_finished(self.source, outcome, self.started.elapsed());
        self.finished = true;
    }
}

impl Drop for UploadMetricsGuard<'_> {
    fn drop(&mut self) {
        self.leave_in_flight();
        if !self.finished {
            self.metrics.record_upload_finished(
                self.source,
                UploadOutcome::Aborted,
                self.started.elapsed(),
            );
        }
    }
}

pub async fn upload(State(state): State<PublicState>, request: Request) -> Response {
    let accept = request.headers().get(header::ACCEPT).cloned();
    let mut metrics_guard = UploadMetricsGuard::new(&state.metrics, UploadSource::File);
    let result = handle_upload(&state, request, &mut metrics_guard).await;
    match result {
        Ok(response) => {
            metrics_guard.finish(UploadOutcome::Ok);
            response
        }
        Err(err) => {
            metrics_guard.finish(err.metric_outcome());
            err.into_public()
                .response(accept.as_ref(), Surface::Canonical)
        }
    }
}

/// The scanner, if the policy wants uploads scanned, and only if it is fit to do so.
async fn required_scanner(state: &PublicState) -> Result<Option<&Scanner>, UploadError> {
    let policy = state
        .catalog
        .policy()
        .await
        .map_err(|_| UploadError::Unavailable)?;
    if !policy.is_some_and(|policy| policy.virus) {
        return Ok(None);
    }
    let Some(scanner) = &state.scanner else {
        tracing::warn!("scanning is required but no scanner socket is configured");
        return Err(UploadError::Saturated(SCAN_RETRY_SECONDS));
    };
    state
        .catalog
        .scan_health(scanner)
        .await
        .map_err(gate_error)?;
    Ok(Some(scanner))
}

fn gate_error(gate: ScanGate) -> UploadError {
    match gate {
        ScanGate::Infected => UploadError::Restricted,
        ScanGate::TooLarge => UploadError::Unscannable,
        ScanGate::Unavailable => UploadError::Saturated(SCAN_RETRY_SECONDS),
    }
}

/// The catalog deletes an infected or blocked staged copy at once; any other refused one
/// is left to the ordinary cleanup of lapsed leases.
pub(super) async fn await_scan(
    state: &PublicState,
    scanner: &Scanner,
    staged: &Staged,
    wait: Duration,
    permit: &mut Permit,
) -> Result<(), UploadError> {
    let gate = state.catalog.ensure_scanned(scanner, staged, wait);
    renewing(permit, gate).await.map_err(gate_error)
}

/// Keeps the upload's concurrency slot alive while `work` goes on.
async fn renewing<T>(permit: &mut Permit, work: impl Future<Output = T>) -> T {
    tokio::pin!(work);
    loop {
        tokio::select! {
            done = &mut work => return done,
            () = tokio::time::sleep(PERMIT_RENEWAL) => {
                let _ = permit.renew().await;
            }
        }
    }
}

/// What the policies want of a staged upload before it gets a link: a clean scan and, under
/// `reject`, a score for a picture or video. The scan first: no decoder sees infected bytes.
async fn check(
    state: &PublicState,
    scanner: Option<&Scanner>,
    staged: &Staged,
    extension: &str,
    received: Instant,
    permit: &mut Permit,
) -> Result<(), UploadError> {
    // Scanning may have been required while the body came in.
    let scanner = match scanner {
        Some(scanner) => Some(scanner),
        None => required_scanner(state).await?,
    };
    let left = || state.scan_wait.saturating_sub(received.elapsed());
    if let Some(scanner) = scanner {
        await_scan(state, scanner, staged, left(), permit).await?;
    }
    let gate = state.catalog.ensure_scored(staged, extension, left());
    renewing(permit, gate).await.map_err(|gate| match gate {
        ScoreGate::Refused => UploadError::Restricted,
        ScoreGate::Unavailable(wait) => UploadError::Saturated(wait.unwrap_or(SCAN_RETRY_SECONDS)),
    })
}

fn extract_fetch_bearer(headers: &HeaderMap) -> Result<Option<String>, UploadError> {
    let mut found: Option<String> = None;
    for value in headers.get_all(header::AUTHORIZATION) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        let trimmed = text.trim();
        let Some((scheme, token)) = trimmed.split_once(' ') else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            continue;
        }
        let token = token.trim_start();
        if token.starts_with(TOKEN_PREFIX) {
            if found.is_some() {
                return Err(UploadError::BadRequest);
            }
            found = Some(token.to_owned());
        }
    }
    Ok(found)
}

async fn verify_fetch_token(state: &PublicState, bearer: &str) -> Result<Uuid, UploadError> {
    state
        .staff
        .verify_fetch(bearer)
        .await
        .map_err(|err| match err {
            StaffError::Unavailable => UploadError::Unavailable,
            _ => UploadError::Unauthorized,
        })
}

fn map_fetch_error(err: FetchError) -> UploadError {
    match err {
        FetchError::BadUrl => UploadError::BadRequest,
        FetchError::UrlNotAllowed => UploadError::UrlNotAllowed,
        FetchError::BadGateway => UploadError::BadGateway,
        FetchError::GatewayTimeout => UploadError::GatewayTimeout,
        FetchError::TooLarge => UploadError::TooLarge,
        FetchError::Empty => UploadError::Empty,
        FetchError::Limit(e) => map_limit_error(e),
        FetchError::Restricted => UploadError::Restricted,
        FetchError::Unavailable => UploadError::Unavailable,
    }
}

async fn handle_upload(
    state: &PublicState,
    request: Request,
    metrics_guard: &mut UploadMetricsGuard<'_>,
) -> Result<Response, UploadError> {
    if state.shutdown.is_stopping() {
        return Err(UploadError::Unavailable);
    }
    let ClientIp(ip) = request
        .extensions()
        .get::<ClientIp>()
        .copied()
        .ok_or(UploadError::Unavailable)?;

    // Reject banned clients before reading body bytes or consuming upload rate slots.
    state
        .catalog
        .check_network_ban(ip)
        .await
        .map_err(|err| match err {
            CatalogError::Restricted => UploadError::Restricted,
            _ => UploadError::Unavailable,
        })?;

    if state.fetch.enabled
        && let Some(bearer) = extract_fetch_bearer(request.headers())?
    {
        metrics_guard.set_source(UploadSource::Url);
        return handle_url_upload(state, request, ip, &bearer, metrics_guard).await;
    }

    let boundary = multipart::parse_boundary(request.headers())?;

    // Enforce declared body size cap (413) before charging rate quota (429).
    if let Some(len) = request.headers().get(header::CONTENT_LENGTH) {
        let text = len.to_str().map_err(|_| UploadError::BadRequest)?;
        let declared: u64 = text.trim().parse().map_err(|_| UploadError::BadRequest)?;
        if declared
            > state
                .settings
                .max_bytes
                .saturating_add(multipart::MAX_FRAMING_BYTES)
        {
            return Err(UploadError::TooLarge);
        }
    }

    let key = RateKey::client(ip);
    let mut permit = state
        .limiter
        .reserve(key.clone(), Class::Upload)
        .await
        .map_err(map_limit_error)?;

    let upload_guard = state.shutdown.begin_upload();
    metrics_guard.enter_in_flight();
    let keep_alive = permit.keep_alive();
    let result = run_file_upload(state, request, &boundary, ip, &key, &mut permit).await;
    drop(keep_alive);
    let _ = permit.release().await;
    metrics_guard.leave_in_flight();
    drop(upload_guard);
    match result {
        Err(UploadError::UrlField) if state.fetch.enabled => {
            metrics_guard.set_source(UploadSource::Url);
            Err(UploadError::Unauthorized)
        }
        Err(UploadError::UrlField) => {
            metrics_guard.set_source(UploadSource::Url);
            Err(UploadError::BadRequest)
        }
        other => other,
    }
}

async fn handle_url_upload(
    state: &PublicState,
    request: Request,
    ip: IpAddr,
    bearer: &str,
    metrics_guard: &mut UploadMetricsGuard<'_>,
) -> Result<Response, UploadError> {
    let token_id = verify_fetch_token(state, bearer).await?;
    let boundary = multipart::parse_boundary(request.headers())?;
    if let Some(len) = request.headers().get(header::CONTENT_LENGTH) {
        let text = len.to_str().map_err(|_| UploadError::BadRequest)?;
        let declared: u64 = text.trim().parse().map_err(|_| UploadError::BadRequest)?;
        if declared > multipart::MAX_URL_FIELD_BYTES + multipart::MAX_FRAMING_BYTES {
            return Err(UploadError::BadRequest);
        }
    }

    let limits = multipart::MultipartLimits::for_state(state);
    let raw_url = multipart::receive_url(request.into_body(), &boundary, limits).await?;
    if parse_initial_url(&raw_url).is_err() {
        return Err(UploadError::BadRequest);
    }

    let key = RateKey::token(token_id);
    let mut permit = state
        .limiter
        .reserve(key.clone(), Class::Fetch)
        .await
        .map_err(map_limit_error)?;

    let upload_guard = state.shutdown.begin_upload();
    metrics_guard.enter_in_flight();
    let keep_alive = permit.keep_alive();
    let result = run_url_upload(state, &raw_url, bearer, token_id, ip, &key, &mut permit).await;
    drop(keep_alive);
    let _ = permit.release().await;
    metrics_guard.leave_in_flight();
    drop(upload_guard);

    let outcome = match &result {
        Ok(_) => "ok",
        Err(err) => err.outcome_label(),
    };
    tracing::info!(%token_id, outcome, "url upload");
    result
}

async fn run_url_upload(
    state: &PublicState,
    raw_url: &str,
    bearer: &str,
    _token_id: Uuid,
    ip: IpAddr,
    key: &RateKey,
    permit: &mut Permit,
) -> Result<Response, UploadError> {
    let scanner = required_scanner(state).await?;

    let recv_started = Instant::now();
    #[cfg(test)]
    let (staged, raw_filename) = if let Some(hook) = &state.test_fetcher {
        let taken = std::mem::replace(
            permit,
            state
                .limiter
                .reserve(RateKey::token(Uuid::new_v4()), Class::Fetch)
                .await
                .map_err(map_limit_error)?,
        );
        let (returned, res) = hook(raw_url.to_owned(), state.catalog.clone(), taken).await;
        let dummy = std::mem::replace(permit, returned);
        let _ = dummy.release().await;
        res.map_err(map_fetch_error)?
    } else {
        fetch_real(state, raw_url, permit).await?
    };

    #[cfg(not(test))]
    let (staged, raw_filename) = fetch_real(state, raw_url, permit).await?;
    state
        .metrics
        .record_upload_receive(UploadSource::Url, recv_started.elapsed(), staged.size());

    finish_staged_upload(
        state,
        scanner,
        staged,
        raw_filename,
        ip,
        key,
        permit,
        Some(bearer),
        UploadSource::Url,
    )
    .await
}

async fn fetch_real(
    state: &PublicState,
    raw_url: &str,
    permit: &mut Permit,
) -> Result<(Staged, Option<Vec<u8>>), UploadError> {
    let options = FetchOptions {
        max_bytes: state.fetch.max_bytes,
        total_timeout: state.fetch.total_timeout(),
        connect_timeout: state.fetch.connect_timeout(),
        idle_timeout: state.fetch.idle_timeout(),
        max_redirects: state.fetch.redirects,
        verified_lease_ms: verified_lease_ms(state.scan_wait),
        policy: DestinationPolicy::new(
            state.fetch.ports.clone(),
            state.fetch.deny_networks.clone(),
            &state.settings.origin,
            state.access.staff_origin.as_deref(),
        ),
    };
    fetch_to_catalog(raw_url, &options, &state.catalog, permit)
        .await
        .map_err(map_fetch_error)
}

async fn run_file_upload(
    state: &PublicState,
    request: Request,
    boundary: &str,
    ip: IpAddr,
    key: &RateKey,
    permit: &mut Permit,
) -> Result<Response, UploadError> {
    // Without a healthy scanner no body byte is read.
    let scanner = required_scanner(state).await?;

    let recv_started = Instant::now();
    let (staged, raw_filename) =
        multipart::receive(request.into_body(), boundary, state, Some(permit)).await?;
    state
        .metrics
        .record_upload_receive(UploadSource::File, recv_started.elapsed(), staged.size());
    finish_staged_upload(
        state,
        scanner,
        staged,
        raw_filename,
        ip,
        key,
        permit,
        None,
        UploadSource::File,
    )
    .await
}

/// Draws the picture for the chat that the link is about to be pasted into: applications ask
/// for it at once and do not wait long. What fails here is tried again when it is asked for.
async fn draw_picture(state: &PublicState, link: &Link) {
    let path = format!("{}{}", link.id, link.extension);
    if let Ok(file) = state.catalog.resolve(&path).await
        // Chats get a GIF itself.
        && media::validated_raw_mime(&file) != Some("image/gif")
    {
        let (config, cache) = (&state.media_config, &state.poster_cache);
        let scratch = state.settings.scratch_dir();
        while let Err(MediaError::Busy) =
            media::poster_with(&file, &state.catalog, config, cache, scratch).await
        {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_staged_upload(
    state: &PublicState,
    scanner: Option<&Scanner>,
    staged: Staged,
    raw_filename: Option<Vec<u8>>,
    ip: IpAddr,
    key: &RateKey,
    permit: &mut Permit,
    fetch_bearer: Option<&str>,
    source: UploadSource,
) -> Result<Response, UploadError> {
    let received = Instant::now();

    let mut facts = state
        .catalog
        .inspect(&staged)
        .await
        .map_err(|err| match err {
            InspectError::Prohibited => UploadError::UnsupportedMedia,
            InspectError::Unavailable | InspectError::Integrity => UploadError::Unavailable,
        })?;

    // Canonicalize and reject prohibited extensions or invalid names BEFORE any
    // media decode or sandbox validation work.
    let name = canonicalize(raw_filename.as_deref(), &facts).map_err(|err| match err {
        NameError::Invalid => UploadError::BadRequest,
        NameError::Prohibited => UploadError::UnsupportedMedia,
    })?;

    // Before any decoder sees the bytes.
    let checks_started = Instant::now();
    let check_res = check(state, scanner, &staged, name.extension(), received, permit).await;
    state
        .metrics
        .record_upload_checks(source, checks_started.elapsed());
    check_res?;

    // Validate media-signature uploads once before publication; never probe on page view.
    // Skip wasted decode/sandbox work when the canonical extension cannot serve inline media.
    // Failed validation leaves `facts.media = None` so the upload remains a safe attachment
    // and `/raw/` denies it.
    if media::needs_validation(&facts, name.extension()) {
        let work_permit = state
            .limiter
            .reserve(key.clone(), Class::ExpensiveWork)
            .await
            .map_err(map_limit_error)?;
        let work_keep_alive = work_permit.keep_alive();

        let validation = media::validate_staged(
            &state.catalog,
            &staged,
            &mut facts,
            state.settings.scratch_dir(),
            state.settings.max_bytes,
            &state.media_config,
        )
        .await;
        drop(work_keep_alive);
        let _ = work_permit.release().await;
        validation.map_err(|_| UploadError::Unavailable)?;
    }

    let context = UploadContext::new(ip, state.access.attribution_days);
    let media = nsfw::is_media(&facts.class, name.extension());
    let mut rechecks = 0;
    let published = loop {
        if let Some(bearer) = fetch_bearer {
            verify_fetch_token(state, bearer).await?;
        }
        let before = state.catalog.nsfw_policy().await.ok().flatten();
        let published = state.catalog.publish_upload(
            &staged,
            name.clone(),
            facts.clone(),
            state.settings.retention,
            context,
        );
        match published.await {
            // The policy moved under the upload: check it again. Only under `reject`, or
            // when the NSFW policy has just changed; a scan policy that moved keeps its 503.
            Err(CatalogError::Unscanned)
                if rechecks < RECHECKS
                    && matches!(state.catalog.nsfw_policy().await,
                        Ok(now) if now != before
                            || now.is_some_and(|policy| policy.mode == nsfw::Mode::Reject)) =>
            {
                rechecks += 1;
                check(state, scanner, &staged, name.extension(), received, permit).await?;
            }
            published => break published,
        }
    };
    let link = published.map_err(|err| match err {
        CatalogError::Empty => UploadError::Empty,
        CatalogError::TooLarge => UploadError::TooLarge,
        CatalogError::Timeout => UploadError::Timeout,
        CatalogError::Input => UploadError::BadRequest,
        CatalogError::Restricted => UploadError::Restricted,
        CatalogError::Unscanned => UploadError::Saturated(SCAN_RETRY_SECONDS),
        CatalogError::Unavailable
        | CatalogError::Stale
        | CatalogError::Absent
        | CatalogError::Integrity
        | CatalogError::NotFound
        | CatalogError::Unsatisfiable { .. }
        | CatalogError::InvalidPolicy
        | CatalogError::Conflict => UploadError::Unavailable,
    })?;

    if media {
        state.catalog.queue_scoring();
    }
    // This process's pictures end with it.
    if !state.shutdown.is_stopping() {
        let _ = tokio::time::timeout(PICTURE_WAIT, draw_picture(state, &link)).await;
    }

    let body = format!("{}/{}\n", state.settings.origin, link.short_name());
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response();
    if let Some(expires_ms) = link.expires_ms
        && let Ok(value) = HeaderValue::from_str(&expires_ms.to_string())
    {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("x-expires"), value);
    }
    Ok(response)
}
