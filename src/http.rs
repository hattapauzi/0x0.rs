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
mod upload;
#[cfg(test)]
mod upload_tests;

use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Extension, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{Method, StatusCode, Uri, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use zero_host::{
    catalog::Catalog,
    csv::CsvCache,
    media::{PosterCache, sandbox::SandboxConfig},
};

use crate::{config::PublicSettings, db};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct PublicState {
    pub catalog: Catalog,
    pub settings: Arc<PublicSettings>,
    pub media_config: Arc<SandboxConfig>,
    pub poster_cache: PosterCache,
}

#[cfg(test)]
impl PublicState {
    pub(crate) fn for_test(catalog: Catalog, settings: Arc<PublicSettings>) -> Self {
        Self {
            catalog,
            media_config: Arc::new(SandboxConfig::with_socket_and_scratch(
                None,
                settings.max_bytes,
                settings.scratch_dir().to_path_buf(),
            )),
            settings,
            poster_cache: PosterCache::default(),
        }
    }
}

pub fn public(state: PublicState) -> Router {
    let csv_cache = Arc::new(CsvCache::new(state.settings.scratch_dir().to_path_buf()));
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
        .fallback(public_dispatch)
        .layer(Extension(csv_cache))
        .layer(axum::middleware::from_fn(enforce_uri_length))
        .with_state(state)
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

async fn public_dispatch(
    State(state): State<PublicState>,
    Extension(csv_cache): Extension<Arc<CsvCache>>,
    req: Request,
) -> Response {
    // Drop the request body immediately before awaiting catalog/storage I/O.
    let (head, _body) = req.into_parts();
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
    if surface == errors::Surface::Csv {
        return files::csv::serve(&state, &csv_cache, &rest, head).await;
    }
    files::serve_file(&state, &rest, surface, head).await
}

pub fn internal(pool: PgPool) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(pool)
}

pub async fn serve(
    public_bind: SocketAddr,
    admin_bind: SocketAddr,
    pool: PgPool,
    state: PublicState,
) -> io::Result<()> {
    if state.settings.validate().is_err() {
        tracing::error!("invalid public settings");
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid public settings",
        ));
    }

    if !db::ready(&pool).await {
        tracing::error!("database schema is not ready");
        return Err(io::Error::other("database schema is not ready"));
    }

    let shutdown = match shutdown_signal() {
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

    let (stop, _) = watch::channel(false);
    let mut servers = JoinSet::new();

    let public_stop = stop.subscribe();
    servers.spawn(async move {
        axum::serve(public_listener, public(state))
            .with_graceful_shutdown(wait_for_stop(public_stop))
            .await
    });

    let admin_stop = stop.subscribe();
    let admin_pool = pool.clone();
    servers.spawn(async move {
        axum::serve(admin_listener, internal(admin_pool))
            .with_graceful_shutdown(wait_for_stop(admin_stop))
            .await
    });

    supervise(servers, stop, shutdown, pool).await
}

async fn healthz() -> Response {
    no_store(StatusCode::OK)
}

async fn readyz(State(pool): State<PgPool>) -> Response {
    if db::ready(&pool).await {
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

fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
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

async fn supervise(
    mut servers: JoinSet<io::Result<()>>,
    stop: watch::Sender<bool>,
    shutdown: impl Future<Output = ()>,
    pool: PgPool,
) -> io::Result<()> {
    let first_error = tokio::select! {
        () = shutdown => {
            tracing::info!("shutdown signal received; draining listeners");
            None
        }
        exited = servers.join_next() => {
            let error = match exited {
                Some(Ok(Err(err))) => err,
                Some(Ok(Ok(()))) => {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "http listener exited unexpectedly")
                }
                Some(Err(_)) => io::Error::other("http listener task failed"),
                None => io::Error::other("no http listeners running"),
            };
            tracing::error!(error_kind = ?error.kind(), "http listener stopped unexpectedly; draining");
            Some(error)
        }
    };

    let _ = stop.send(true);

    let drained = tokio::time::timeout(DRAIN_TIMEOUT, async {
        let mut drain_error = first_error;
        while let Some(joined) = servers.join_next().await {
            let err = match joined {
                Ok(Ok(())) => None,
                Ok(Err(err)) => Some(err),
                Err(_) => Some(io::Error::other("http listener task failed")),
            };
            if drain_error.is_none() {
                drain_error = err;
            }
        }
        pool.close().await;
        drain_error
    })
    .await;

    match drained {
        Ok(None) => {
            tracing::info!("listeners drained and database pool closed");
            Ok(())
        }
        Ok(Some(err)) => Err(err),
        Err(_) => {
            servers.abort_all();
            drop(servers);
            tracing::error!("shutdown drain timed out; aborted remaining listeners");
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
        task::JoinSet,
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
        for path in ["/healthz", "/readyz", "/metrics", "/admin"] {
            assert_eq!(
                status(public(state.clone()), path).await,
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

    #[sqlx::test]
    async fn invalid_settings_fail_before_bind(pool: PgPool) {
        let (mut state, _dir) = test_public_state(&pool);
        let mut bad = (*state.settings).clone();
        bad.origin = "ftp://invalid".into();
        state.settings = Arc::new(bad);
        let public_addr = free_addr().await;
        let admin_addr = free_addr().await;
        let err = timeout(
            Duration::from_secs(5),
            serve(public_addr, admin_addr, pool, state),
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
        assert!(
            timeout(
                Duration::from_secs(5),
                serve(public_addr, admin_addr, empty_pool, state),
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
        let error = timeout(
            Duration::from_secs(5),
            serve(public_addr, busy_addr, pool, state),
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
        let sibling_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sibling_addr = sibling_listener.local_addr().unwrap();
        let (stop, _) = watch::channel(false);
        let mut servers = JoinSet::new();
        let sibling_stop = stop.subscribe();
        servers.spawn(async move {
            axum::serve(sibling_listener, Router::new())
                .with_graceful_shutdown(wait_for_stop(sibling_stop))
                .await
        });
        servers.spawn(async { Err(io::Error::other("injected listener failure")) });
        let supervisor = supervise(servers, stop, std::future::pending(), pool);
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
        let sibling_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sibling_addr = sibling_listener.local_addr().unwrap();
        let (stop, _) = watch::channel(false);
        let mut servers = JoinSet::new();
        let sibling_stop = stop.subscribe();
        servers.spawn(async move {
            axum::serve(sibling_listener, Router::new())
                .with_graceful_shutdown(wait_for_stop(sibling_stop))
                .await
        });
        servers.spawn(async { Ok(()) });
        let supervisor = supervise(servers, stop, std::future::pending(), pool);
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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, _) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let mut servers = JoinSet::new();
        let server_stop = stop.subscribe();
        servers.spawn(async move {
            axum::serve(listener, Router::new())
                .with_graceful_shutdown(wait_for_stop(server_stop))
                .await
        });
        let supervisor = supervise(
            servers,
            stop,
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
    async fn drain_has_one_deadline() {
        let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new());
        let (stop, stop_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let mut servers = JoinSet::new();
        servers.spawn(async move {
            wait_for_stop(stop_rx).await;
            std::future::pending::<()>().await;
            Ok(())
        });
        let draining = tokio::spawn(supervise(
            servers,
            stop,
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
        assert_eq!(
            draining.await.unwrap().unwrap_err().kind(),
            ErrorKind::TimedOut
        );
    }
}
