mod client;
mod errors;
mod files;
#[cfg(test)]
mod files_tests;
mod headers;
mod home;
#[cfg(test)]
mod home_tests;
mod media;
mod multipart;
mod short;
mod staff;
mod types;
mod upload;
#[cfg(test)]
mod upload_tests;

use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ipnet::IpNet;
use sqlx::PgPool;
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
    task::{JoinHandle, JoinSet},
    time::Instant,
};
use zero_host::{
    catalog::{Catalog, Error as CatalogError},
    csv::CsvCache,
    limits::Limiter,
    media::{PosterCache, sandbox::SandboxConfig},
    metrics::{HttpListener, Metrics},
    names::{is_link_name, short_link},
    scan::Scanner,
    staff::{
        Secret, Staff,
        preview::Previews,
        status::{ServerSettings, StatusMonitor, StatusSockets},
    },
};

use crate::{
    config::{AccessSettings, FetchSettings, PreviewSettings, PublicSettings},
    db,
};

/// Longest wait for ordinary public requests and downloads during shutdown.
const ORDINARY_DRAIN: Duration = Duration::from_secs(10);
/// Extra pause after the last running upload hands over its answer so it can be sent.
const UPLOAD_FLUSH_GRACE: Duration = Duration::from_secs(1);
/// Longest wait for the staff listener and database pool to close together.
const ADMIN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for cut-off upload scans to release their scan leases.
const SCAN_ABORT_WAIT: Duration = Duration::from_secs(2);
#[cfg(test)]
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(test)]
const DEFAULT_SCAN_WAIT: Duration = Duration::from_secs(300);
/// How often a replica rechecks which cached derivatives it may still hold.
const DERIVATIVE_SWEEP_INTERVAL: Duration = Duration::from_secs(2);
/// Retries of the storage marker back off from one second up to this.
const MARKER_RETRY_MAX: Duration = Duration::from_secs(60);

/// Tracks whether the server is stopping and how many uploads are running.
#[derive(Clone, Default)]
pub struct ShutdownTracker {
    stopping: Arc<AtomicBool>,
    active_uploads: Arc<AtomicUsize>,
    idle: Arc<Notify>,
    last_upload_finished: Arc<std::sync::Mutex<Option<Instant>>>,
}

impl ShutdownTracker {
    pub fn set_stopping(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    pub fn active_uploads(&self) -> usize {
        self.active_uploads.load(Ordering::Acquire)
    }

    pub fn begin_upload(&self) -> UploadGuard {
        self.active_uploads.fetch_add(1, Ordering::AcqRel);
        UploadGuard {
            tracker: self.clone(),
        }
    }

    pub(crate) fn idle_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.idle.notified()
    }

    fn flush_grace_remaining(&self) -> Duration {
        let guard = self
            .last_upload_finished
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.map_or(Duration::ZERO, |at| {
            UPLOAD_FLUSH_GRACE.saturating_sub(at.elapsed())
        })
    }
}

pub struct UploadGuard {
    tracker: ShutdownTracker,
}

impl Drop for UploadGuard {
    fn drop(&mut self) {
        if self.tracker.active_uploads.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut guard = self
                .tracker
                .last_upload_finished
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(Instant::now());
            self.tracker.idle.notify_waiters();
        }
    }
}

#[cfg(test)]
pub(crate) type TestFetcher = Arc<
    dyn Fn(
            String,
            Catalog,
            zero_host::limits::Permit,
        ) -> std::pin::Pin<
            Box<
                dyn Future<
                        Output = (
                            zero_host::limits::Permit,
                            Result<
                                (zero_host::catalog::Staged, Option<Vec<u8>>),
                                zero_host::fetch::FetchError,
                            >,
                        ),
                    > + Send,
            >,
        > + Send
        + Sync,
>;

#[derive(Clone)]
pub struct PublicState {
    pub catalog: Catalog,
    pub settings: Arc<PublicSettings>,
    pub access: Arc<AccessSettings>,
    pub fetch: Arc<FetchSettings>,
    pub staff: Staff,
    pub media_config: Arc<SandboxConfig>,
    pub csv_cache: Arc<CsvCache>,
    pub poster_cache: PosterCache,
    pub limiter: Limiter,
    pub scanner: Option<Scanner>,
    pub status_settings: ServerSettings,
    pub status_sockets: StatusSockets,
    pub server_drain: Duration,
    pub scan_wait: Duration,
    pub shutdown: ShutdownTracker,
    pub metrics: Arc<Metrics>,
    pub metrics_token: Option<Secret>,
    #[cfg(test)]
    pub(crate) test_fetcher: Option<TestFetcher>,
}

#[cfg(test)]
impl PublicState {
    pub(crate) fn for_test(catalog: Catalog, settings: Arc<PublicSettings>) -> Self {
        let access = AccessSettings::default();
        let metrics = Arc::new(Metrics::default());
        let limiter = Limiter::new(catalog.pool().clone(), access.limit_config())
            .with_metrics(Arc::clone(&metrics));
        let staff = Staff::new(catalog.pool().clone());
        Self {
            staff,
            catalog,
            media_config: Arc::new(SandboxConfig::with_socket_and_scratch(
                None,
                settings.max_bytes,
                settings.scratch_dir().to_path_buf(),
            )),
            csv_cache: Arc::new(CsvCache::new(settings.scratch_dir().to_path_buf())),
            settings,
            access: Arc::new(access),
            fetch: Arc::new(FetchSettings::default()),
            poster_cache: PosterCache::default(),
            limiter,
            scanner: None,
            status_settings: ServerSettings::default(),
            status_sockets: StatusSockets::default(),
            server_drain: DEFAULT_DRAIN_TIMEOUT,
            scan_wait: DEFAULT_SCAN_WAIT,
            shutdown: ShutdownTracker::default(),
            metrics,
            metrics_token: None,
            #[cfg(test)]
            test_fetcher: None,
        }
    }
}

/// Peer injected by router tests that bypass the listener.
#[cfg(test)]
pub(crate) const TEST_PEER: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9)),
    50000,
);

/// The public router with the socket identity a real listener would provide.
#[cfg(test)]
pub(crate) fn public_for_test(state: PublicState) -> Router {
    public(state).layer(axum::extract::connect_info::MockConnectInfo(TEST_PEER))
}

pub fn public(state: PublicState) -> Router {
    let trusted: Arc<[IpNet]> = state.access.trusted_proxies.as_slice().into();
    let metrics = Arc::clone(&state.metrics);
    Router::new()
        .route(
            "/",
            get(home::index)
                .options(home::options)
                .merge(post(upload::upload).layer(DefaultBodyLimit::disable()))
                .fallback(home_method_not_allowed),
        )
        .route("/assets/public.css", get(home::css))
        .route("/assets/upload.js", get(home::js))
        .route("/assets/diagram.js", get(files::diagram::host_js))
        .route("/assets/diagram-frame", get(files::diagram::frame_html))
        .route("/assets/diagram-frame.js", get(files::diagram::frame_js))
        .route(
            "/assets/vendor/mermaid/mermaid.min.js",
            get(files::diagram::mermaid_js),
        )
        .route("/assets/grid.js", get(grid_js))
        .route("/assets/types/{file}", get(types::serve))
        .fallback(public_dispatch)
        .layer(axum::middleware::from_fn(enforce_uri_length))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(trusted, client::layer))
        .layer(middleware::from_fn_with_state(
            (metrics, HttpListener::Public),
            count_http_requests,
        ))
}

async fn grid_js() -> Response {
    home::static_asset("text/javascript; charset=utf-8", files::csv::GRID_JS)
}

async fn home_method_not_allowed(req: Request) -> Response {
    let is_head = req.method() == Method::HEAD;
    let accept = req.headers().get(header::ACCEPT);
    files::error_response(
        errors::PublicError::MethodNotAllowed("GET, HEAD, POST, OPTIONS"),
        accept,
        errors::Surface::Canonical,
        is_head,
    )
}

fn classify_public_path(raw_path: &str) -> Option<(errors::Surface, &str)> {
    if let Some(rest) = raw_path.strip_prefix("/download/") {
        Some((errors::Surface::Download, rest))
    } else if let Some(rest) = raw_path.strip_prefix("/raw/") {
        Some((errors::Surface::Raw, rest))
    } else if let Some(rest) = raw_path.strip_prefix("/thumb/") {
        Some((errors::Surface::Poster, rest))
    } else if let Some(rest) = raw_path.strip_prefix("/csv/") {
        Some((errors::Surface::Csv, rest))
    } else if let Some(rest) = raw_path.strip_prefix('/')
        && !rest.is_empty()
        && !matches!(rest, "healthz" | "readyz" | "metrics" | "admin")
        && rest != "api"
        && !rest.starts_with("api/")
        && !rest.starts_with("admin/")
    {
        Some((errors::Surface::Canonical, rest))
    } else {
        None
    }
}

fn raw_uri_len(uri: &Uri) -> usize {
    uri.path_and_query()
        .map(|pq| pq.as_str().len())
        .unwrap_or_else(|| uri.path().len())
}

async fn enforce_uri_length(req: Request, next: Next) -> Response {
    if raw_uri_len(req.uri()) > files::MAX_URI_BYTES {
        let is_head = req.method() == Method::HEAD;
        let accept = req.headers().get(header::ACCEPT).cloned();
        let surface = classify_public_path(req.uri().path())
            .map(|(surface, _)| surface)
            .unwrap_or(errors::Surface::Canonical);
        return files::error_response(
            errors::PublicError::UriTooLong,
            accept.as_ref(),
            surface,
            is_head,
        );
    }
    next.run(req).await
}

async fn public_dispatch(State(state): State<PublicState>, req: Request) -> Response {
    // Drop the request body immediately before awaiting catalog/storage I/O.
    let (head, _body) = req.into_parts();
    // Before the other routes: a type may be called `csv` or `raw`, and no code has the form of
    // a file name there.
    let path = head.uri.path().to_owned();
    if let Some((kind, code)) = path.strip_prefix('/').and_then(short_link) {
        return short::serve(&state, kind, code, head).await;
    }
    let Some((surface, rest)) = classify_public_path(head.uri.path()) else {
        let is_head = head.method == Method::HEAD;
        let accept = head.headers.get(header::ACCEPT);
        return files::error_response(
            errors::PublicError::NotFound,
            accept,
            errors::Surface::Canonical,
            is_head,
        );
    };
    let rest = rest.to_owned();
    let method = head.method.clone();
    let query = head.uri.query().map(str::to_owned);
    let accept = head.headers.get(header::ACCEPT).cloned();
    let response = if surface == errors::Surface::Csv {
        files::csv::serve(&state, &state.csv_cache, &rest, head).await
    } else {
        files::serve_file(&state, &rest, surface, head).await
    };
    if response.status() != StatusCode::NOT_FOUND || !matches!(method, Method::GET | Method::HEAD) {
        return response;
    }
    redirect_alias(&state.catalog, surface, &rest, query.as_deref())
        .await
        .unwrap_or_else(|error| {
            let is_head = method == Method::HEAD;
            match error {
                CatalogError::NotFound | CatalogError::Absent => response,
                error => files::map_catalog_error(error, accept.as_ref(), surface, is_head),
            }
        })
}

/// The `301` for an imported address, which is asked for only after a `404`.
async fn redirect_alias(
    catalog: &Catalog,
    surface: errors::Surface,
    rest: &str,
    query: Option<&str>,
) -> Result<Response, CatalogError> {
    let (prefix, name, suffix) = match surface {
        errors::Surface::Canonical => ("/", rest, ""),
        errors::Surface::Download => ("/download/", rest, ""),
        errors::Surface::Raw => ("/raw/", rest, ""),
        errors::Surface::Csv => ("/csv/", rest, ""),
        errors::Surface::Poster => match rest.strip_suffix("/poster.jpg") {
            Some(name) => ("/thumb/", name, "/poster.jpg"),
            None => ("/thumb/", rest, ""),
        },
    };
    if !files::is_exact_raw_path(name) {
        return Err(CatalogError::NotFound);
    }
    let target = catalog.alias_target(name).await?;
    if !is_link_name(&target) {
        return Err(CatalogError::Integrity);
    }
    let query = query.map(|query| format!("?{query}")).unwrap_or_default();
    // A query that no header can carry leaves the `404`.
    let location = HeaderValue::from_str(&format!("{prefix}{target}{suffix}{query}"))
        .map_err(|_| CatalogError::NotFound)?;
    Ok((
        StatusCode::MOVED_PERMANENTLY,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (
                header::HeaderName::from_static("x-robots-tag"),
                HeaderValue::from_static("noindex"),
            ),
        ],
    )
        .into_response())
}

#[derive(Clone)]
struct InternalState {
    pool: PgPool,
    shutdown: ShutdownTracker,
}

#[derive(Clone)]
struct MetricsEndpointState {
    pool: PgPool,
    shutdown: ShutdownTracker,
    metrics: Arc<Metrics>,
    status: Arc<StatusMonitor>,
    token: Secret,
}

async fn count_http_requests(
    State((metrics, listener)): State<(Arc<Metrics>, HttpListener)>,
    req: Request,
    next: Next,
) -> Response {
    let resp = next.run(req).await;
    metrics.record_http_response(listener, resp.status().as_u16());
    resp
}

#[cfg(test)]
pub fn internal(pool: PgPool) -> Router {
    internal_with_staff(pool, None)
}

#[cfg(test)]
pub fn internal_with_staff(pool: PgPool, staff_state: Option<staff::StaffState>) -> Router {
    let shutdown = staff_state
        .as_ref()
        .map(|s| s.shutdown.clone())
        .unwrap_or_default();
    internal_with_staff_and_shutdown(pool, staff_state, shutdown)
}

#[cfg(test)]
pub fn internal_with_staff_and_shutdown(
    pool: PgPool,
    staff_state: Option<staff::StaffState>,
    shutdown: ShutdownTracker,
) -> Router {
    internal_with_all(
        pool,
        staff_state,
        shutdown,
        Arc::new(Metrics::default()),
        None,
    )
}

fn internal_with_all(
    pool: PgPool,
    staff_state: Option<staff::StaffState>,
    shutdown: ShutdownTracker,
    metrics: Arc<Metrics>,
    metrics_endpoint: Option<MetricsEndpointState>,
) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(InternalState { pool, shutdown });
    if let Some(metrics_state) = metrics_endpoint {
        router = router.route("/metrics", get(serve_metrics).with_state(metrics_state));
    }
    if let Some(staff_state) = staff_state {
        let trusted = staff_state.trusted_proxies.clone();
        router = router.merge(staff::outside_v1(staff_state.clone()));
        router = router.merge(staff::pages::router(
            staff_state.clone(),
            staff::pages::FILES,
        ));
        let api = staff::router(staff_state)
            .layer(axum::middleware::from_fn_with_state(trusted, client::layer));
        router = router.nest("/api/v1", api);
    }
    router.layer(middleware::from_fn_with_state(
        (metrics, HttpListener::Admin),
        count_http_requests,
    ))
}

async fn serve_metrics(State(state): State<MetricsEndpointState>, headers: HeaderMap) -> Response {
    if !valid_bearer_token(&headers, &state.token) {
        return no_store(StatusCode::UNAUTHORIZED);
    }
    let shared = state.status.metrics_snapshot().await;
    let body = state
        .metrics
        .render(&state.pool, state.shutdown.is_stopping(), shared.as_ref());
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, zero_host::metrics::CONTENT_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

fn valid_bearer_token(headers: &HeaderMap, expected: &Secret) -> bool {
    let mut vals = headers.get_all(header::AUTHORIZATION).iter();
    let Some(val) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(raw) = val.to_str() else {
        return false;
    };
    let Some((scheme, token)) = raw.trim().split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let token = token.trim_start();
    bool::from(token.as_bytes().ct_eq(expected.expose().as_bytes()))
}

pub async fn serve(
    public_bind: SocketAddr,
    admin_bind: SocketAddr,
    pool: PgPool,
    mut state: PublicState,
    staff_service: Staff,
) -> io::Result<()> {
    if state.settings.validate().is_err() {
        tracing::error!("invalid public settings");
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid public settings",
        ));
    }
    if state.access.validate(&state.settings.origin).is_err()
        || state
            .access
            .validate_upload_budget(state.settings.max_bytes)
            .is_err()
        || state.fetch.validate(state.settings.max_bytes).is_err()
    {
        tracing::error!("invalid access settings");
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid access settings",
        ));
    }

    let (scan_stop_tx, scan_stop_rx) = watch::channel(false);
    state.catalog = state.catalog.with_scan_stop(scan_stop_rx);

    let status_monitor = if state.access.staff_origin.is_some() || state.metrics_token.is_some() {
        Some(Arc::new(StatusMonitor::new(
            state.catalog.clone(),
            state.status_sockets.clone(),
            state.status_settings.clone(),
        )))
    } else {
        None
    };

    let staff_state = match state.access.staff_origin.as_deref() {
        Some(origin) => {
            let trusted: Arc<[IpNet]> = state.access.trusted_proxies.as_slice().into();
            let preview: &PreviewSettings = &state.access.preview;
            let previews = Previews::new(
                preview.previews as usize,
                preview.pictures as usize,
                preview.text_bytes as usize,
                state.access.preview_sandbox(state.settings.scratch_dir()),
            );
            let built = staff::StaffState::new(
                staff_service,
                state.catalog.clone(),
                state.limiter.clone(),
                staff::Derivatives {
                    csv: state.csv_cache.clone(),
                    posters: state.poster_cache.clone(),
                },
                trusted,
                origin,
                state.access.attribution_days,
                previews,
            )
            .map_err(|_| {
                tracing::error!("invalid staff_origin");
                io::Error::new(io::ErrorKind::InvalidInput, "invalid staff_origin")
            })?
            .with_status(Arc::clone(status_monitor.as_ref().expect("status monitor")))
            .with_shutdown(state.shutdown.clone());
            Some(built)
        }
        None => None,
    };

    let metrics_endpoint = state
        .metrics_token
        .as_ref()
        .map(|token| MetricsEndpointState {
            pool: pool.clone(),
            shutdown: state.shutdown.clone(),
            metrics: Arc::clone(&state.metrics),
            status: Arc::clone(status_monitor.as_ref().expect("status monitor")),
            token: token.clone(),
        });

    if !db::ready(&pool).await {
        tracing::error!("database schema is not ready");
        return Err(io::Error::other("database schema is not ready"));
    }

    let shutdown_sig = match shutdown_signal() {
        Ok(shutdown) => shutdown,
        Err(err) => {
            tracing::error!(error_kind = ?err.kind(), "failed to register shutdown signals");
            return Err(err);
        }
    };

    let public_listener = match TcpListener::bind(public_bind).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(listener = "public", error_kind = ?err.kind(), "failed to bind listener");
            return Err(err);
        }
    };
    let admin_listener = match TcpListener::bind(admin_bind).await {
        Ok(listener) => listener,
        Err(err) => {
            drop(public_listener);
            tracing::error!(listener = "admin", error_kind = ?err.kind(), "failed to bind listener");
            return Err(err);
        }
    };

    let public_addr = public_listener.local_addr()?;
    let admin_addr = admin_listener.local_addr()?;
    tracing::info!(%public_addr, %admin_addr, "listeners bound");

    let (public_stop_tx, public_stop_rx) = watch::channel(false);
    let (admin_stop_tx, admin_stop_rx) = watch::channel(false);

    let (catalog, csv, posters) = (
        state.catalog.clone(),
        state.csv_cache.clone(),
        state.poster_cache.clone(),
    );
    let marked = catalog.clone();
    let mut background = JoinSet::new();
    // Beside the listeners: serving does not depend on the marker.
    background.spawn(async move {
        let mut wait = Duration::from_secs(1);
        while marked.ensure_storage_marker().await.is_err() {
            tracing::warn!("storage marker not ensured; retrying");
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(MARKER_RETRY_MAX);
        }
    });
    let sweep_catalog = catalog.clone();
    background.spawn(async move {
        let mut tick = tokio::time::interval(DERIVATIVE_SWEEP_INTERVAL);
        loop {
            tick.tick().await;
            sweep_catalog.retire_derivatives(&csv, &posters).await;
        }
    });

    let shutdown = state.shutdown.clone();
    let metrics = Arc::clone(&state.metrics);
    let drain_total = state.server_drain;

    let public_server = tokio::spawn(async move {
        axum::serve(
            public_listener,
            public(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(wait_for_stop(public_stop_rx))
        .await
    });

    let admin_pool = pool.clone();
    let admin_shutdown = shutdown.clone();
    let admin_server = tokio::spawn(async move {
        axum::serve(
            admin_listener,
            internal_with_all(
                admin_pool,
                staff_state,
                admin_shutdown,
                metrics,
                metrics_endpoint,
            )
            .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(wait_for_stop(admin_stop_rx))
        .await
    });

    let result = supervise(
        public_server,
        admin_server,
        public_stop_tx,
        admin_stop_tx,
        scan_stop_tx,
        shutdown,
        catalog,
        drain_total,
        shutdown_sig,
        pool,
    )
    .await;
    background.abort_all();
    result
}

async fn healthz() -> Response {
    no_store(StatusCode::OK)
}

async fn readyz(State(state): State<InternalState>) -> Response {
    if state.shutdown.is_stopping() {
        return no_store(StatusCode::SERVICE_UNAVAILABLE);
    }
    if db::ready(&state.pool).await {
        no_store(StatusCode::OK)
    } else {
        no_store(StatusCode::SERVICE_UNAVAILABLE)
    }
}

fn no_store(status: StatusCode) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

async fn wait_for_stop(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopping| *stopping).await;
}

pub(crate) fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        Ok(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
            // Keep signal streams alive so a second signal changes nothing.
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = interrupt.recv() => if res.is_none() { break; },
                        res = terminate.recv() => if res.is_none() { break; },
                    }
                }
            });
        })
    }

    #[cfg(not(unix))]
    {
        Ok(async {
            if tokio::signal::ctrl_c().await.is_err() {
                tracing::warn!("failed to install Ctrl-C handler");
                std::future::pending::<()>().await;
            }
        })
    }
}

fn map_server_result(
    res: Result<io::Result<()>, tokio::task::JoinError>,
    label: &str,
) -> Option<io::Error> {
    match res {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(err),
        Err(_) => Some(io::Error::other(format!("{label} listener task failed"))),
    }
}

fn map_unexpected_exit(
    res: Result<io::Result<()>, tokio::task::JoinError>,
    label: &str,
) -> io::Error {
    match res {
        Ok(Err(err)) => err,
        Ok(Ok(())) => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("{label} listener exited unexpectedly"),
        ),
        Err(_) => io::Error::other(format!("{label} listener task failed")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn supervise(
    mut public_server: JoinHandle<io::Result<()>>,
    mut admin_server: JoinHandle<io::Result<()>>,
    public_stop: watch::Sender<bool>,
    admin_stop: watch::Sender<bool>,
    scan_stop: watch::Sender<bool>,
    shutdown: ShutdownTracker,
    catalog: Catalog,
    drain_total: Duration,
    shutdown_sig: impl Future<Output = ()>,
    pool: PgPool,
) -> io::Result<()> {
    let mut public_finished = false;
    let mut admin_finished = false;

    let mut first_error = tokio::select! {
        () = shutdown_sig => {
            tracing::info!("shutdown signal received; draining listeners");
            None
        }
        res = &mut public_server => {
            public_finished = true;
            let error = map_unexpected_exit(res, "public");
            tracing::error!(error_kind = ?error.kind(), "public listener stopped unexpectedly; draining");
            Some(error)
        }
        res = &mut admin_server => {
            admin_finished = true;
            let error = map_unexpected_exit(res, "admin");
            tracing::error!(error_kind = ?error.kind(), "admin listener stopped unexpectedly; draining");
            Some(error)
        }
    };

    shutdown.set_stopping();
    let _ = public_stop.send(true);
    let signal_at = Instant::now();
    let ordinary_wait = ORDINARY_DRAIN.min(drain_total);

    if !public_finished {
        match tokio::time::timeout(ordinary_wait, &mut public_server).await {
            Ok(res) => {
                public_finished = true;
                if first_error.is_none() {
                    first_error = map_server_result(res, "public");
                }
            }
            Err(_) => {
                // Ordinary requests had their 10s; wait now only while uploads run.
                let deadline = signal_at + drain_total;
                let mut uploads_drained = false;
                loop {
                    if shutdown.active_uploads() == 0 {
                        uploads_drained = true;
                        break;
                    }
                    let notified = shutdown.idle_notified();
                    if shutdown.active_uploads() == 0 {
                        uploads_drained = true;
                        break;
                    }
                    tokio::select! {
                        res = &mut public_server => {
                            public_finished = true;
                            if first_error.is_none() {
                                first_error = map_server_result(res, "public");
                            }
                            break;
                        }
                        () = tokio::time::sleep_until(deadline) => break,
                        () = notified => {}
                    }
                }
                if !public_finished && uploads_drained {
                    let flush = shutdown.flush_grace_remaining();
                    if !flush.is_zero()
                        && let Ok(res) = tokio::time::timeout(flush, &mut public_server).await
                    {
                        public_finished = true;
                        if first_error.is_none() {
                            first_error = map_server_result(res, "public");
                        }
                    }
                }
            }
        }
    }

    let cut_off = shutdown.active_uploads();
    if cut_off > 0 || catalog.active_scans() > 0 {
        let _ = scan_stop.send(true);
        let _ = tokio::time::timeout(SCAN_ABORT_WAIT, catalog.wait_scans_idle()).await;
    }

    if !public_finished {
        public_server.abort();
    }

    let _ = admin_stop.send(true);
    let admin_abort = admin_server.abort_handle();
    let admin_and_pool = tokio::time::timeout(ADMIN_DRAIN_TIMEOUT, async {
        let admin_err = if !admin_finished {
            map_server_result(admin_server.await, "admin")
        } else {
            None
        };
        pool.close().await;
        admin_err
    })
    .await;

    if cut_off > 0 {
        if admin_and_pool.is_err() {
            admin_abort.abort();
        }
        tracing::error!(cut_off, "shutdown timed out with active uploads");
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "shutdown drain timed out",
        ));
    }

    match admin_and_pool {
        Ok(admin_err) => {
            if let Some(err) = first_error.or(admin_err) {
                Err(err)
            } else {
                tracing::info!(cut_off = 0, "listeners drained and database pool closed");
                Ok(())
            }
        }
        Err(_) => {
            admin_abort.abort();
            tracing::error!("admin shutdown drain timed out; aborted remaining listener");
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "shutdown drain timed out",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, ErrorKind},
        time::Duration,
    };

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, StatusCode},
        response::Response,
    };
    use sqlx::{
        PgPool,
        postgres::{PgConnectOptions, PgPoolOptions},
    };
    use tokio::{
        net::TcpListener,
        sync::{oneshot, watch},
        time::timeout,
    };
    use tower::ServiceExt;

    use super::*;

    async fn get_response(app: Router, path: &str) -> Response {
        app.oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    }

    async fn status(app: Router, path: &str) -> StatusCode {
        get_response(app, path).await.status()
    }

    async fn free_addr() -> std::net::SocketAddr {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    }

    fn test_public_state(pool: &PgPool) -> (PublicState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let settings = PublicSettings {
            origin: "http://127.0.0.1:8080".into(),
            ui: true,
            max_bytes: 536_870_912,
            retention: zero_host::retention::Retention::default(),
            storage: crate::config::StorageSettings::Local {
                root: data,
                scratch: dir.path().join("scratch"),
            },
        };
        let catalog = settings.catalog(pool.clone()).unwrap();
        (PublicState::for_test(catalog, Arc::new(settings)), dir)
    }

    #[sqlx::test]
    async fn private_health_survives_database_loss(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        for path in [
            "/healthz",
            "/readyz",
            "/metrics",
            "/admin",
            "/review",
            "/tokens",
            "/licenses.txt",
        ] {
            assert_eq!(
                status(public_for_test(state.clone()), path).await,
                StatusCode::NOT_FOUND
            );
        }
        for path in ["/", "/download/abc", "/raw/abc", "/thumb/abc", "/csv/abc"] {
            assert_eq!(
                status(internal(pool.clone()), path).await,
                StatusCode::NOT_FOUND
            );
        }
        let ready_ok = get_response(internal(pool.clone()), "/readyz").await;
        assert_eq!(ready_ok.status(), StatusCode::OK);
        pool.close().await;
        let live = get_response(internal(pool.clone()), "/healthz").await;
        assert_eq!(live.status(), StatusCode::OK);
        let ready_failed = get_response(internal(pool), "/readyz").await;
        assert_eq!(ready_failed.status(), StatusCode::SERVICE_UNAVAILABLE);
        for response in [live, ready_ok, ready_failed] {
            assert_eq!(response.headers()["cache-control"], "no-store");
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert!(body.is_empty());
        }
    }

    fn trusting(mut state: PublicState, nets: &[&str]) -> PublicState {
        state.access = Arc::new(AccessSettings {
            trusted_proxies: nets.iter().map(|net| net.parse().unwrap()).collect(),
            ..AccessSettings::default()
        });
        state
    }

    async fn get_with_xff(app: Router, xff: &str) -> Response {
        app.oneshot(
            Request::builder()
                .uri("/assets/public.css")
                .header("x-forwarded-for", xff)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn client_layer_records_resolved_address() {
        use axum::{Extension, extract::connect_info::MockConnectInfo, routing::get};

        async fn echo(Extension(client::ClientIp(ip)): Extension<client::ClientIp>) -> String {
            ip.to_string()
        }
        let trusted: Arc<[IpNet]> = ["10.0.0.0/8".parse().unwrap()].as_slice().into();
        let app = |peer: &str| {
            Router::new()
                .route("/assets/public.css", get(echo))
                .layer(axum::middleware::from_fn_with_state(
                    trusted.clone(),
                    client::layer,
                ))
                .layer(MockConnectInfo(SocketAddr::new(
                    peer.parse().unwrap(),
                    4000,
                )))
        };
        let body = |response: Response| async {
            String::from_utf8(to_bytes(response.into_body(), 64).await.unwrap().to_vec()).unwrap()
        };
        let forwarded = get_with_xff(app("10.0.0.2"), "192.0.2.9, 198.51.100.4, 10.0.0.1").await;
        assert_eq!(body(forwarded).await, "198.51.100.4");
        let spoofed = get_with_xff(app("198.51.100.77"), "192.0.2.9").await;
        assert_eq!(body(spoofed).await, "198.51.100.77");
        let mapped = get_with_xff(app("::ffff:10.0.0.2"), "192.0.2.9").await;
        assert_eq!(body(mapped).await, "192.0.2.9");
    }

    #[sqlx::test]
    async fn public_requests_require_socket_identity(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        let response = get_response(public(state.clone()), "/assets/public.css").await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let response = get_response(public_for_test(state), "/assets/public.css").await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test]
    async fn malformed_forwarding_only_matters_from_trusted_peers(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        let trusted = trusting(state.clone(), &["203.0.113.0/24"]);
        let untrusted = trusting(state, &["192.0.2.0/24"]);
        for xff in ["garbage", ",", "192.0.2.1,,10.0.0.1"] {
            let rejected = get_with_xff(public_for_test(trusted.clone()), xff).await;
            assert_eq!(rejected.status(), StatusCode::BAD_REQUEST, "{xff}");
            assert_eq!(rejected.headers()[header::CACHE_CONTROL], "no-store");
            let ignored = get_with_xff(public_for_test(untrusted.clone()), xff).await;
            assert_eq!(ignored.status(), StatusCode::OK, "{xff}");
        }
        let oversized = "192.0.2.1, ".repeat(client::MAX_HOPS + 1);
        let rejected = get_with_xff(public_for_test(trusted), &oversized).await;
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test]
    async fn internal_probes_need_no_client_resolution(pool: PgPool) {
        // No ConnectInfo and a malformed forwarding header: probes never consult either.
        let response = internal(pool.clone())
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header("x-forwarded-for", "garbage")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(status(internal(pool), "/readyz").await, StatusCode::OK);
    }

    #[sqlx::test]
    async fn internal_staff_subrouter_uses_client_layer_independently_of_probes(pool: PgPool) {
        use axum::extract::connect_info::MockConnectInfo;

        let staff_service = Staff::new(pool.clone());
        let access = AccessSettings {
            trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
            staff_origin: Some("https://staff.example.test".into()),
            ..AccessSettings::default()
        };
        let limiter = Limiter::new(pool.clone(), access.limit_config());
        let root = tempfile::tempdir().unwrap();
        let catalog = Catalog::new(
            pool.clone(),
            zero_host::storage::Store::local(root.path()).unwrap(),
            zero_host::catalog::Limits::default(),
        )
        .unwrap();
        let previews = Previews::new(
            access.preview.previews as usize,
            access.preview.pictures as usize,
            access.preview.text_bytes as usize,
            access.preview_sandbox(root.path()),
        );
        let staff_state = staff::StaffState::new(
            staff_service,
            catalog,
            limiter,
            staff::Derivatives {
                csv: Arc::new(CsvCache::new(root.path().to_path_buf())),
                posters: PosterCache::default(),
            },
            access.trusted_proxies.as_slice().into(),
            access.staff_origin.as_deref().unwrap(),
            access.attribution_days,
            previews,
        )
        .unwrap();

        let app = internal_with_staff(pool, Some(staff_state));

        // Probes stay outside client::layer (work with no ConnectInfo and malformed XFF).
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header("x-forwarded-for", "garbage")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // /api/v1/* requires ConnectInfo via client::layer.
        let no_peer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions")
                    .header("host", "staff.example.test")
                    .header("origin", "https://staff.example.test")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_peer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(no_peer.headers()[header::CACHE_CONTROL], "no-store");

        // With MockConnectInfo from a trusted proxy, malformed XFF fails with 400.
        let with_peer = app.layer(MockConnectInfo(SocketAddr::new(
            "10.0.0.2".parse().unwrap(),
            4000,
        )));
        let bad_xff = with_peer
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions")
                    .header("host", "staff.example.test")
                    .header("origin", "https://staff.example.test")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "garbage")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_xff.status(), StatusCode::BAD_REQUEST);
        assert_eq!(bad_xff.headers()[header::CACHE_CONTROL], "no-store");
    }

    async fn raw_get(addr: SocketAddr, path: &str, extra: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let Ok(mut stream) = tokio::net::TcpStream::connect(addr).await else {
            return String::new();
        };
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra}\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    }

    #[sqlx::test]
    async fn real_sockets_resolve_peers_on_both_listeners(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        let state = trusting(state, &["127.0.0.0/8"]);
        let public_addr = free_addr().await;
        let admin_addr = free_addr().await;
        let staff_service = Staff::new(pool.clone());
        let server = tokio::spawn(serve(public_addr, admin_addr, pool, state, staff_service));
        let mut ready = String::new();
        for _ in 0..100 {
            ready = raw_get(admin_addr, "/healthz", "").await;
            if ready.starts_with("HTTP/1.1 200") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
        // The loopback peer is trusted, so its malformed chain is rejected on the public port...
        let rejected = raw_get(
            public_addr,
            "/assets/public.css",
            "X-Forwarded-For: bogus\r\n",
        )
        .await;
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
        let accepted = raw_get(
            public_addr,
            "/assets/public.css",
            "X-Forwarded-For: 198.51.100.4\r\n",
        )
        .await;
        assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");
        // ...while the private probes and the readiness check ignore forwarding entirely.
        let probe = raw_get(admin_addr, "/readyz", "X-Forwarded-For: bogus\r\n").await;
        assert!(probe.starts_with("HTTP/1.1 200"), "{probe}");
        server.abort();
    }

    #[sqlx::test]
    async fn invalid_settings_fail_before_bind(pool: PgPool) {
        let (mut state, _dir) = test_public_state(&pool);
        let mut bad = (*state.settings).clone();
        bad.origin = "ftp://invalid".into();
        state.settings = Arc::new(bad);
        let public_addr = free_addr().await;
        let admin_addr = free_addr().await;
        let staff_service = Staff::new(pool.clone());
        let err = timeout(
            Duration::from_secs(5),
            serve(public_addr, admin_addr, pool, state, staff_service),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(TcpListener::bind(public_addr).await.is_ok());
        assert!(TcpListener::bind(admin_addr).await.is_ok());
    }

    #[sqlx::test(migrations = false)]
    async fn reject_unmigrated_startup(empty_pool: PgPool) {
        let (state, _dir) = test_public_state(&empty_pool);
        let public_addr = free_addr().await;
        let admin_addr = free_addr().await;
        let staff_service = Staff::new(empty_pool.clone());
        assert!(
            timeout(
                Duration::from_secs(5),
                serve(public_addr, admin_addr, empty_pool, state, staff_service),
            )
            .await
            .unwrap()
            .is_err()
        );
        assert!(TcpListener::bind(public_addr).await.is_ok());
    }

    #[sqlx::test]
    async fn second_bind_releases_first(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        let guard = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_addr = guard.local_addr().unwrap();
        let public_addr = free_addr().await;
        let staff_service = Staff::new(pool.clone());
        let error = timeout(
            Duration::from_secs(5),
            serve(public_addr, busy_addr, pool, state, staff_service),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
        assert!(TcpListener::bind(public_addr).await.is_ok());
        drop(guard);
    }

    #[sqlx::test]
    async fn listener_error_stops_sibling(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        let sibling_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sibling_addr = sibling_listener.local_addr().unwrap();
        let (public_stop, _) = watch::channel(false);
        let (admin_stop, admin_rx) = watch::channel(false);
        let (scan_stop, _) = watch::channel(false);
        let public_server =
            tokio::spawn(async { Err(io::Error::other("injected listener failure")) });
        let admin_server = tokio::spawn(async move {
            axum::serve(sibling_listener, Router::new())
                .with_graceful_shutdown(wait_for_stop(admin_rx))
                .await
        });
        let supervisor = supervise(
            public_server,
            admin_server,
            public_stop,
            admin_stop,
            scan_stop,
            ShutdownTracker::default(),
            state.catalog,
            Duration::from_secs(120),
            std::future::pending(),
            pool,
        );
        assert!(
            timeout(Duration::from_secs(2), supervisor)
                .await
                .unwrap()
                .is_err()
        );
        assert!(TcpListener::bind(sibling_addr).await.is_ok());
    }

    #[sqlx::test]
    async fn unexpected_listener_ok_fails_supervisor(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        let sibling_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sibling_addr = sibling_listener.local_addr().unwrap();
        let (public_stop, _) = watch::channel(false);
        let (admin_stop, admin_rx) = watch::channel(false);
        let (scan_stop, _) = watch::channel(false);
        let public_server = tokio::spawn(async { Ok(()) });
        let admin_server = tokio::spawn(async move {
            axum::serve(sibling_listener, Router::new())
                .with_graceful_shutdown(wait_for_stop(admin_rx))
                .await
        });
        let supervisor = supervise(
            public_server,
            admin_server,
            public_stop,
            admin_stop,
            scan_stop,
            ShutdownTracker::default(),
            state.catalog,
            Duration::from_secs(120),
            std::future::pending(),
            pool,
        );
        assert!(
            timeout(Duration::from_secs(2), supervisor)
                .await
                .unwrap()
                .is_err()
        );
        assert!(TcpListener::bind(sibling_addr).await.is_ok());
    }

    #[sqlx::test]
    async fn clean_shutdown_stops_listeners(pool: PgPool) {
        let (state, _dir) = test_public_state(&pool);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (public_stop, public_rx) = watch::channel(false);
        let (admin_stop, admin_rx) = watch::channel(false);
        let (scan_stop, _) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let public_server = tokio::spawn(async move {
            axum::serve(listener, Router::new())
                .with_graceful_shutdown(wait_for_stop(public_rx))
                .await
        });
        let admin_server = tokio::spawn(async move {
            wait_for_stop(admin_rx).await;
            Ok(())
        });
        let supervisor = supervise(
            public_server,
            admin_server,
            public_stop,
            admin_stop,
            scan_stop,
            ShutdownTracker::default(),
            state.catalog,
            Duration::from_secs(120),
            async move {
                let _ = shutdown_rx.await;
            },
            pool,
        );
        shutdown_tx.send(()).unwrap();
        assert!(
            timeout(Duration::from_secs(2), supervisor)
                .await
                .unwrap()
                .is_ok()
        );
        assert!(TcpListener::bind(addr).await.is_ok());
    }

    #[tokio::test]
    async fn shutdown_signal_registers_eagerly_and_waits() {
        let shutdown = shutdown_signal().unwrap();
        assert!(timeout(Duration::from_millis(20), shutdown).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_downloads_do_not_hold_shutdown_past_ordinary_drain() {
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new());
        let dir = tempfile::tempdir().unwrap();
        let catalog = Catalog::new(
            pool.clone(),
            zero_host::storage::Store::local(dir.path()).unwrap(),
            zero_host::catalog::Limits::default(),
        )
        .unwrap();
        let (public_stop, public_rx) = watch::channel(false);
        let (admin_stop, admin_rx) = watch::channel(false);
        let (scan_stop, _) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let public_server = tokio::spawn(async move {
            wait_for_stop(public_rx).await;
            std::future::pending::<()>().await;
            Ok(())
        });
        let admin_server = tokio::spawn(async move {
            wait_for_stop(admin_rx).await;
            Ok(())
        });
        let draining = tokio::spawn(supervise(
            public_server,
            admin_server,
            public_stop,
            admin_stop,
            scan_stop,
            ShutdownTracker::default(),
            catalog,
            Duration::from_secs(120),
            async move {
                let _ = shutdown_rx.await;
            },
            pool,
        ));
        shutdown_tx.send(()).unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert!(!draining.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(draining.is_finished());
        assert!(draining.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn staff_requests_running_at_shutdown_finish_while_new_ones_get_503() {
        use axum::{extract::State, routing::get};

        let shutdown = ShutdownTracker::default();
        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

        let app = Router::new()
            .route(
                "/slow",
                get({
                    let entered_tx = Arc::clone(&entered_tx);
                    let release_rx = Arc::clone(&release_rx);
                    move || async move {
                        if let Some(tx) = entered_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release_rx.lock().await.take() {
                            let _ = rx.await;
                        }
                        StatusCode::OK
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                shutdown.clone(),
                |State(shutdown): State<ShutdownTracker>,
                 req: axum::extract::Request,
                 next: Next| async move {
                    if shutdown.is_stopping() {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(header::RETRY_AFTER, "1")],
                        )
                            .into_response();
                    }
                    next.run(req).await
                },
            ))
            .with_state(shutdown.clone());

        let inflight = tokio::spawn(
            app.clone()
                .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap()),
        );
        entered_rx.await.unwrap();

        shutdown.set_stopping();

        let rejected = app
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(rejected.headers()[header::RETRY_AFTER], "1");

        release_tx.send(()).unwrap();
        assert_eq!(inflight.await.unwrap().unwrap().status(), StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn active_upload_holds_shutdown_until_finish_or_drain_deadline() {
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new());
        let dir = tempfile::tempdir().unwrap();
        let catalog = Catalog::new(
            pool.clone(),
            zero_host::storage::Store::local(dir.path()).unwrap(),
            zero_host::catalog::Limits::default(),
        )
        .unwrap();
        // Finishes before SERVER_DRAIN_SECONDS -> clean exit after 1s flush grace.
        let shutdown = ShutdownTracker::default();
        let guard = shutdown.begin_upload();
        let (public_stop, public_rx) = watch::channel(false);
        let (admin_stop, admin_rx) = watch::channel(false);
        let (scan_stop, _) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let public_server = tokio::spawn(async move {
            wait_for_stop(public_rx).await;
            std::future::pending::<()>().await;
            Ok(())
        });
        let admin_server = tokio::spawn(async move {
            wait_for_stop(admin_rx).await;
            Ok(())
        });
        let draining = tokio::spawn(supervise(
            public_server,
            admin_server,
            public_stop,
            admin_stop,
            scan_stop,
            shutdown.clone(),
            catalog.clone(),
            Duration::from_secs(30),
            async move {
                let _ = shutdown_rx.await;
            },
            pool.clone(),
        ));
        shutdown_tx.send(()).unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(15)).await;
        tokio::task::yield_now().await;
        assert!(!draining.is_finished());
        drop(guard);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(draining.is_finished());
        assert!(draining.await.unwrap().is_ok());

        // Still running at SERVER_DRAIN_SECONDS -> TimedOut error.
        let shutdown2 = ShutdownTracker::default();
        let _guard2 = shutdown2.begin_upload();
        let (public_stop2, public_rx2) = watch::channel(false);
        let (admin_stop2, admin_rx2) = watch::channel(false);
        let (scan_stop2, _) = watch::channel(false);
        let (shutdown_tx2, shutdown_rx2) = oneshot::channel::<()>();
        let public_server2 = tokio::spawn(async move {
            wait_for_stop(public_rx2).await;
            std::future::pending::<()>().await;
            Ok(())
        });
        let admin_server2 = tokio::spawn(async move {
            wait_for_stop(admin_rx2).await;
            Ok(())
        });
        let draining2 = tokio::spawn(supervise(
            public_server2,
            admin_server2,
            public_stop2,
            admin_stop2,
            scan_stop2,
            shutdown2,
            catalog,
            Duration::from_secs(20),
            async move {
                let _ = shutdown_rx2.await;
            },
            pool,
        ));
        shutdown_tx2.send(()).unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(19)).await;
        tokio::task::yield_now().await;
        assert!(!draining2.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(draining2.is_finished());
        assert_eq!(
            draining2.await.unwrap().unwrap_err().kind(),
            ErrorKind::TimedOut
        );
    }
}
