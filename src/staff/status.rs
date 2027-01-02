//! Server health, coverage counts, background jobs, component checks and allow-listed settings.

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use sqlx::{
    PgPool, Postgres, Transaction,
    types::chrono::{DateTime, Utc},
};
use tokio::{sync::Mutex, time::timeout};

use super::impact;
use crate::{
    catalog::{
        Catalog, nsfw,
        scan::{self, MAX_CLOCK_SKEW, MAX_SIGNATURE_AGE},
    },
    jobs::JobKind,
    media::sandbox::{self, SandboxConfig},
    retention::Retention,
};

const COMPONENT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_LOCK_TIMEOUT: &str = "500ms";

/// Non-secret server and policy settings exposed by `GET /status`.
pub const ALLOWED_SETTINGS: &[&str] = &[
    "SERVER_DRAIN_SECONDS",
    "DATABASE_MAX_CONNECTIONS",
    "PUBLIC_ORIGIN",
    "PUBLIC_UI",
    "PUBLIC_MAX_BYTES",
    "PUBLIC_RETENTION",
    "PUBLIC_FIXED_DAYS",
    "PUBLIC_MIN_DAYS",
    "PUBLIC_MAX_DAYS",
    "STORAGE_BACKEND",
    "ACCESS_DEVELOPMENT",
    "ACCESS_ATTRIBUTION_DAYS",
    "ACCESS_LOGIN_ATTEMPTS",
    "ACCESS_LOGIN_WINDOW_MINUTES",
    "ACCESS_ACCOUNT_LOGIN_ATTEMPTS",
    "ACCESS_UPLOAD_STARTS_PER_HOUR",
    "ACCESS_UPLOAD_BYTES_PER_HOUR",
    "ACCESS_UPLOADS_PER_CLIENT",
    "ACCESS_COSTLY_JOBS_PER_CLIENT",
    "ACCESS_UPLOADS_GLOBAL",
    "ACCESS_COSTLY_JOBS_GLOBAL",
    "ACCESS_UPLOAD_SECONDS",
    "ACCESS_UPLOAD_IDLE_SECONDS",
    "ACCESS_PREVIEWS",
    "ACCESS_PREVIEW_SECONDS",
    "ACCESS_PREVIEW_PICTURES",
    "ACCESS_PREVIEW_TEXT_BYTES",
    "ACCESS_PREVIEW_MAX_BYTES",
    "ACCESS_STATUS_SECONDS",
    "SCAN_MAX_BYTES",
    "SCAN_WAIT_SECONDS",
    "SCAN_UPLOADS",
    "SCAN_NSFW_SCORE_SECONDS",
    "SCAN_NSFW_DECODE_SECONDS",
    "SCAN_NSFW_DECODERS",
    "MEDIA_MAX_INPUT_BYTES",
    "SCAN_NSFW_UPLOADS",
    "SCAN_VIRUS",
    "SCAN_RESCAN_DAYS",
    "SCAN_NSFW",
    "SCAN_NSFW_THRESHOLD",
    "SCAN_NSFW_FRAME_SECONDS",
    "SCAN_NSFW_MAX_FRAMES",
    "SCAN_NSFW_MAX_BYTES",
    "FETCH_ENABLED",
    "FETCH_MAX_BYTES",
    "FETCH_SECONDS",
    "FETCH_CONNECT_SECONDS",
    "FETCH_IDLE_SECONDS",
    "FETCH_REDIRECTS",
    "FETCH_PORTS",
    "FETCH_DENY_NETWORKS",
    "FETCH_STARTS_PER_HOUR",
    "FETCH_BYTES_PER_HOUR",
    "FETCHES_PER_TOKEN",
    "FETCHES_GLOBAL",
];

/// Settings intentionally kept out of `GET /status`: secrets, credentials, paths, addresses,
/// and worker-only knobs.
pub const HIDDEN_SETTINGS: &[&str] = &[
    "DATABASE_URL",
    "DATABASE_URL_FILE",
    "PUBLIC_BIND",
    "ADMIN_BIND",
    "STORAGE_ROOT",
    "STORAGE_SCRATCH",
    "STORAGE_BUCKET",
    "STORAGE_ENDPOINT",
    "STORAGE_REGION",
    "STORAGE_ACCESS_KEY",
    "STORAGE_ACCESS_KEY_FILE",
    "STORAGE_SECRET_KEY",
    "STORAGE_SECRET_KEY_FILE",
    "ACCESS_TRUSTED_PROXIES",
    "ACCESS_STAFF_ORIGIN",
    "METRICS_TOKEN",
    "METRICS_TOKEN_FILE",
    "MEDIA_SANDBOX_SOCKET",
    "SCAN_CLAMD_SOCKET",
    "SCAN_NSFW_SCORER_SOCKET",
    "SCAN_NSFW_FRAMES_SOCKET",
    "ACCESS_PREVIEW_SOCKET",
    "MAINTENANCE_EXPIRED_LINK_DAYS",
];

/// Whether the NSFW coverage indicates no server-side failure or overdue scoring.
pub fn nsfw_healthy(coverage: Option<&nsfw::Coverage>) -> bool {
    coverage.is_none_or(|found| found.failing_here == 0 && !found.late)
}

/// Verdict shared between `policy status` and `GET /status`.
pub fn healthy(malware: Option<&scan::Coverage>, nsfw: Option<&nsfw::Coverage>) -> bool {
    let Some(found) = malware else {
        return false;
    };
    (!found.policy.virus || (found.failing == 0 && !found.late)) && nsfw_healthy(nsfw)
}

/// Non-secret server configuration shown in `GET /status`.
#[derive(Clone, Debug)]
pub struct ServerSettings {
    pub server_drain_seconds: u64,
    pub database_max_connections: u32,
    pub public_origin: String,
    pub public_ui: bool,
    pub public_max_bytes: u64,
    pub retention: Retention,
    pub storage_backend: &'static str,
    pub access_development: bool,
    pub access_attribution_days: u32,
    pub access_login_attempts: u32,
    pub access_login_window_minutes: u32,
    pub access_account_login_attempts: u32,
    pub access_upload_starts_per_hour: u32,
    pub access_upload_bytes_per_hour: u64,
    pub access_uploads_per_client: u32,
    pub access_costly_jobs_per_client: u32,
    pub access_uploads_global: u32,
    pub access_costly_jobs_global: u32,
    pub access_upload_seconds: u32,
    pub access_upload_idle_seconds: u32,
    pub access_previews: u32,
    pub access_preview_seconds: u32,
    pub access_preview_pictures: u32,
    pub access_preview_text_bytes: u32,
    pub access_preview_max_bytes: u64,
    pub access_status_seconds: u32,
    pub scan_max_bytes: u64,
    pub scan_wait_seconds: u64,
    pub scan_uploads: usize,
    pub scan_nsfw_score_seconds: u64,
    pub scan_nsfw_decode_seconds: u64,
    pub scan_nsfw_decoders: usize,
    pub media_max_input_bytes: u64,
    pub scan_nsfw_uploads: usize,
    pub fetch_enabled: bool,
    pub fetch_max_bytes: u64,
    pub fetch_seconds: u32,
    pub fetch_connect_seconds: u32,
    pub fetch_idle_seconds: u32,
    pub fetch_redirects: u32,
    pub fetch_ports: String,
    pub fetch_deny_networks_count: usize,
    pub fetch_starts_per_hour: u32,
    pub fetch_bytes_per_hour: u64,
    pub fetches_per_token: u32,
    pub fetches_global: u32,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            server_drain_seconds: 120,
            database_max_connections: 16,
            public_origin: "http://127.0.0.1:8080".into(),
            public_ui: false,
            public_max_bytes: 536_870_912,
            retention: Retention::Dynamic {
                min_days: 30,
                max_days: 365,
            },
            storage_backend: "local",
            access_development: false,
            access_attribution_days: 7,
            access_login_attempts: 10,
            access_login_window_minutes: 15,
            access_account_login_attempts: 10,
            access_upload_starts_per_hour: 60,
            access_upload_bytes_per_hour: 2 * 1024 * 1024 * 1024,
            access_uploads_per_client: 4,
            access_costly_jobs_per_client: 2,
            access_uploads_global: 64,
            access_costly_jobs_global: 8,
            access_upload_seconds: 900,
            access_upload_idle_seconds: 30,
            access_previews: 2,
            access_preview_seconds: 120,
            access_preview_pictures: 6,
            access_preview_text_bytes: 65_536,
            access_preview_max_bytes: 96 * 1024 * 1024,
            access_status_seconds: 60,
            scan_max_bytes: 536_870_912,
            scan_wait_seconds: 300,
            scan_uploads: 4,
            scan_nsfw_score_seconds: 10,
            scan_nsfw_decode_seconds: 120,
            scan_nsfw_decoders: 1,
            media_max_input_bytes: 96 * 1024 * 1024,
            scan_nsfw_uploads: 4,
            fetch_enabled: false,
            fetch_max_bytes: 536_870_912,
            fetch_seconds: 300,
            fetch_connect_seconds: 10,
            fetch_idle_seconds: 30,
            fetch_redirects: 3,
            fetch_ports: "80,443".into(),
            fetch_deny_networks_count: 0,
            fetch_starts_per_hour: 60,
            fetch_bytes_per_hour: 2 * 1024 * 1024 * 1024,
            fetches_per_token: 4,
            fetches_global: 16,
        }
    }
}

impl ServerSettings {
    fn collect(
        &self,
        scan_policy: Option<scan::Policy>,
        nsfw_policy: Option<nsfw::Policy>,
    ) -> Vec<SettingValue> {
        let mut out = vec![
            SettingValue::new("SERVER_DRAIN_SECONDS", self.server_drain_seconds),
            SettingValue::new("DATABASE_MAX_CONNECTIONS", self.database_max_connections),
            SettingValue::new("PUBLIC_ORIGIN", &self.public_origin),
            SettingValue::new("PUBLIC_UI", self.public_ui),
            SettingValue::new("PUBLIC_MAX_BYTES", self.public_max_bytes),
        ];
        match self.retention {
            Retention::Dynamic { min_days, max_days } => {
                out.push(SettingValue::new("PUBLIC_RETENTION", "dynamic"));
                out.push(SettingValue::new("PUBLIC_MIN_DAYS", min_days));
                out.push(SettingValue::new("PUBLIC_MAX_DAYS", max_days));
            }
            Retention::Fixed { days } => {
                out.push(SettingValue::new("PUBLIC_RETENTION", "fixed"));
                out.push(SettingValue::new("PUBLIC_FIXED_DAYS", days));
            }
            Retention::Permanent => {
                out.push(SettingValue::new("PUBLIC_RETENTION", "permanent"));
            }
        }
        out.extend([
            SettingValue::new("STORAGE_BACKEND", self.storage_backend),
            SettingValue::new("ACCESS_DEVELOPMENT", self.access_development),
            SettingValue::new("ACCESS_ATTRIBUTION_DAYS", self.access_attribution_days),
            SettingValue::new("ACCESS_LOGIN_ATTEMPTS", self.access_login_attempts),
            SettingValue::new(
                "ACCESS_LOGIN_WINDOW_MINUTES",
                self.access_login_window_minutes,
            ),
            SettingValue::new(
                "ACCESS_ACCOUNT_LOGIN_ATTEMPTS",
                self.access_account_login_attempts,
            ),
            SettingValue::new(
                "ACCESS_UPLOAD_STARTS_PER_HOUR",
                self.access_upload_starts_per_hour,
            ),
            SettingValue::new(
                "ACCESS_UPLOAD_BYTES_PER_HOUR",
                self.access_upload_bytes_per_hour,
            ),
            SettingValue::new("ACCESS_UPLOADS_PER_CLIENT", self.access_uploads_per_client),
            SettingValue::new(
                "ACCESS_COSTLY_JOBS_PER_CLIENT",
                self.access_costly_jobs_per_client,
            ),
            SettingValue::new("ACCESS_UPLOADS_GLOBAL", self.access_uploads_global),
            SettingValue::new("ACCESS_COSTLY_JOBS_GLOBAL", self.access_costly_jobs_global),
            SettingValue::new("ACCESS_UPLOAD_SECONDS", self.access_upload_seconds),
            SettingValue::new(
                "ACCESS_UPLOAD_IDLE_SECONDS",
                self.access_upload_idle_seconds,
            ),
            SettingValue::new("ACCESS_PREVIEWS", self.access_previews),
            SettingValue::new("ACCESS_PREVIEW_SECONDS", self.access_preview_seconds),
            SettingValue::new("ACCESS_PREVIEW_PICTURES", self.access_preview_pictures),
            SettingValue::new("ACCESS_PREVIEW_TEXT_BYTES", self.access_preview_text_bytes),
            SettingValue::new("ACCESS_PREVIEW_MAX_BYTES", self.access_preview_max_bytes),
            SettingValue::new("ACCESS_STATUS_SECONDS", self.access_status_seconds),
            SettingValue::new("SCAN_MAX_BYTES", self.scan_max_bytes),
            SettingValue::new("SCAN_WAIT_SECONDS", self.scan_wait_seconds),
            SettingValue::new("SCAN_UPLOADS", self.scan_uploads),
            SettingValue::new("SCAN_NSFW_SCORE_SECONDS", self.scan_nsfw_score_seconds),
            SettingValue::new("SCAN_NSFW_DECODE_SECONDS", self.scan_nsfw_decode_seconds),
            SettingValue::new("SCAN_NSFW_DECODERS", self.scan_nsfw_decoders),
            SettingValue::new("MEDIA_MAX_INPUT_BYTES", self.media_max_input_bytes),
            SettingValue::new("SCAN_NSFW_UPLOADS", self.scan_nsfw_uploads),
            SettingValue::new("FETCH_ENABLED", self.fetch_enabled),
            SettingValue::new("FETCH_MAX_BYTES", self.fetch_max_bytes),
            SettingValue::new("FETCH_SECONDS", self.fetch_seconds),
            SettingValue::new("FETCH_CONNECT_SECONDS", self.fetch_connect_seconds),
            SettingValue::new("FETCH_IDLE_SECONDS", self.fetch_idle_seconds),
            SettingValue::new("FETCH_REDIRECTS", self.fetch_redirects),
            SettingValue::new("FETCH_PORTS", &self.fetch_ports),
            SettingValue::new("FETCH_DENY_NETWORKS", self.fetch_deny_networks_count),
            SettingValue::new("FETCH_STARTS_PER_HOUR", self.fetch_starts_per_hour),
            SettingValue::new("FETCH_BYTES_PER_HOUR", self.fetch_bytes_per_hour),
            SettingValue::new("FETCHES_PER_TOKEN", self.fetches_per_token),
            SettingValue::new("FETCHES_GLOBAL", self.fetches_global),
        ]);
        if let Some(policy) = scan_policy {
            out.push(SettingValue::new(
                "SCAN_VIRUS",
                if policy.virus { "required" } else { "off" },
            ));
            out.push(SettingValue::new("SCAN_RESCAN_DAYS", policy.rescan_days));
        }
        if let Some(policy) = nsfw_policy {
            out.push(SettingValue::new("SCAN_NSFW", policy.mode.as_str()));
            out.push(SettingValue::new("SCAN_NSFW_THRESHOLD", policy.threshold));
            out.push(SettingValue::new(
                "SCAN_NSFW_FRAME_SECONDS",
                policy.sampling.seconds,
            ));
            out.push(SettingValue::new(
                "SCAN_NSFW_MAX_FRAMES",
                policy.sampling.max_frames,
            ));
            out.push(SettingValue::new("SCAN_NSFW_MAX_BYTES", policy.max_bytes));
        }
        out
    }
}

/// Optional Unix socket paths for the media sidecars.
#[derive(Clone, Default)]
pub struct StatusSockets {
    pub media: Option<PathBuf>,
    pub frames: Option<PathBuf>,
    pub previews: Option<PathBuf>,
}

/// Socket paths stay out of diagnostics.
impl fmt::Debug for StatusSockets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatusSockets")
            .field("media", &self.media.as_ref().map(|_| "[REDACTED]"))
            .field("frames", &self.frames.as_ref().map(|_| "[REDACTED]"))
            .field("previews", &self.previews.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct ListCounts {
    pub flagged: Option<i64>,
    pub unchecked: Option<i64>,
    pub blocked: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct StorageCounts {
    pub files: i64,
    pub bytes: i64,
}

#[derive(Clone, Debug)]
pub struct JobFailure {
    pub at: DateTime<Utc>,
    pub failure: String,
}

#[derive(Clone, Debug)]
pub struct JobStatus {
    pub kind: &'static str,
    pub last_success: Option<DateTime<Utc>>,
    pub running: bool,
    pub waiting_since: Option<DateTime<Utc>>,
    pub last_failure: Option<JobFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentState {
    Ok,
    Failed,
    Off,
    Unknown,
}

impl ComponentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Off => "off",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ComponentStatus {
    pub name: &'static str,
    pub state: ComponentState,
    pub detail: Option<String>,
    pub signature_age_seconds: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct SettingValue {
    pub name: &'static str,
    pub value: String,
}

impl SettingValue {
    fn new(name: &'static str, value: impl ToString) -> Self {
        Self {
            name,
            value: value.to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CountsSnapshot {
    pub counted_at: DateTime<Utc>,
    pub healthy: Option<bool>,
    pub malware: Option<scan::Coverage>,
    pub nsfw: Option<nsfw::Coverage>,
    pub lists: ListCounts,
    pub storage: Option<StorageCounts>,
    pub jobs: Option<Vec<JobStatus>>,
    pub settings: Vec<SettingValue>,
}

#[derive(Clone, Debug)]
pub struct StatusReport {
    pub version: &'static str,
    pub counts: CountsSnapshot,
    pub components: Vec<ComponentStatus>,
}

struct CachedCounts {
    finished_at: Instant,
    snapshot: CountsSnapshot,
}

const METRICS_REFRESH_WAIT: Duration = Duration::from_secs(3);

struct CachedMetrics {
    finished_at: Instant,
    report: StatusReport,
}

#[derive(Default)]
struct MetricsCache {
    latest: Option<CachedMetrics>,
    refreshing: bool,
    notify: Arc<tokio::sync::Notify>,
}

/// Caches expensive table counts for `ACCESS_STATUS_SECONDS` while checking components freshly.
pub struct StatusMonitor {
    catalog: Catalog,
    sockets: StatusSockets,
    server_settings: ServerSettings,
    ttl: Duration,
    cache: Arc<Mutex<Option<CachedCounts>>>,
    metrics_cache: Arc<std::sync::Mutex<MetricsCache>>,
}

impl StatusMonitor {
    pub fn new(catalog: Catalog, sockets: StatusSockets, server_settings: ServerSettings) -> Self {
        let ttl = Duration::from_secs(u64::from(server_settings.access_status_seconds));
        Self {
            catalog,
            sockets,
            server_settings,
            ttl,
            cache: Arc::default(),
            metrics_cache: Arc::default(),
        }
    }

    pub fn for_catalog(catalog: Catalog) -> Self {
        let frames = catalog.scoring().and_then(|(_, cfg)| cfg.socket.clone());
        Self::new(
            catalog,
            StatusSockets {
                media: None,
                frames,
                previews: None,
            },
            ServerSettings::default(),
        )
    }

    /// Returns cached counts (coalescing concurrent refreshes) and fresh component checks.
    pub async fn report(&self) -> StatusReport {
        let (counts, components) = tokio::join!(
            self.counts_with(|| {
                collect_counts(self.catalog.clone(), self.server_settings.clone())
            }),
            self.check_components()
        );
        StatusReport {
            version: env!("CARGO_PKG_VERSION"),
            counts,
            components,
        }
    }

    /// Returns a shared status snapshot for `/metrics`:
    /// - Immediately returns a snapshot younger than `ACCESS_STATUS_SECONDS`.
    /// - Renews older snapshots in the background (coalesced) and never waits over 3 seconds.
    /// - Returns `None` if no snapshot younger than `3 * ACCESS_STATUS_SECONDS` exists.
    pub async fn metrics_snapshot(&self) -> Option<StatusReport> {
        let catalog = self.catalog.clone();
        let sockets = self.sockets.clone();
        let settings = self.server_settings.clone();
        let ttl = self.ttl;
        self.metrics_snapshot_with(ttl, METRICS_REFRESH_WAIT, || async move {
            let monitor = Self::new(catalog, sockets, settings);
            monitor.report().await
        })
        .await
    }

    async fn metrics_snapshot_with<F, Fut>(
        &self,
        ttl: Duration,
        wait_cap: Duration,
        fetch: F,
    ) -> Option<StatusReport>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = StatusReport> + Send + 'static,
    {
        let max_age = ttl.saturating_mul(3);
        let (usable, is_fresh, notify) = {
            let mut guard = self
                .metrics_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let latest_usable = guard
                .latest
                .as_ref()
                .filter(|c| c.finished_at.elapsed() < max_age)
                .map(|c| (c.report.clone(), c.finished_at.elapsed() < ttl));
            if let Some((report, true)) = latest_usable {
                return Some(report);
            }
            if !guard.refreshing {
                guard.refreshing = true;
                let cache = Arc::clone(&self.metrics_cache);
                let notify = Arc::clone(&guard.notify);
                tokio::spawn(async move {
                    struct ResetGuard {
                        cache: Arc<std::sync::Mutex<MetricsCache>>,
                        notify: Arc<tokio::sync::Notify>,
                    }
                    impl Drop for ResetGuard {
                        fn drop(&mut self) {
                            let mut guard = self
                                .cache
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.refreshing = false;
                            self.notify.notify_waiters();
                        }
                    }
                    let _reset = ResetGuard {
                        cache: Arc::clone(&cache),
                        notify,
                    };
                    let report = fetch().await;
                    let mut guard = cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.latest = Some(CachedMetrics {
                        finished_at: Instant::now(),
                        report,
                    });
                });
            }
            let notify = Arc::clone(&guard.notify);
            (latest_usable.map(|(r, _)| r), false, notify)
        };
        let _ = is_fresh;
        if let Some(report) = usable {
            return Some(report);
        }
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(cached) = self
            .metrics_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest
            .as_ref()
            .filter(|c| c.finished_at.elapsed() < max_age)
            .map(|c| c.report.clone())
        {
            return Some(cached);
        }
        let _ = timeout(wait_cap, notified).await;
        self.metrics_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .latest
            .as_ref()
            .filter(|c| c.finished_at.elapsed() < max_age)
            .map(|c| c.report.clone())
    }

    async fn counts_with<F, Fut>(&self, fetch: F) -> CountsSnapshot
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = CountsSnapshot> + Send + 'static,
    {
        let arrived = Instant::now();
        let mut guard = Arc::clone(&self.cache).lock_owned().await;
        if let Some(cached) = guard.as_ref()
            && (cached.finished_at >= arrived || cached.finished_at.elapsed() < self.ttl)
        {
            return cached.snapshot.clone();
        }
        // A task of its own: PostgreSQL goes on counting after a client leaves, so the lock must
        // too. A panic frees it.
        let fetch = fetch();
        let refresh = tokio::spawn(async move {
            let snapshot = fetch.await;
            *guard = Some(CachedCounts {
                finished_at: Instant::now(),
                snapshot: snapshot.clone(),
            });
            snapshot
        });
        match refresh.await {
            Ok(snapshot) => snapshot,
            Err(error) => std::panic::resume_unwind(error.into_panic()),
        }
    }

    async fn check_components(&self) -> Vec<ComponentStatus> {
        let frames_enabled = self.catalog.scoring().is_some();
        let previews_enabled = self.server_settings.access_previews > 0;
        let local = SandboxConfig::default();
        let (db, storage, scanner, media, frames, previews, scorer) = tokio::join!(
            self.check_database(),
            self.check_storage(),
            self.check_scanner(),
            check_sandbox("media", self.sockets.media.as_deref(), true, &local),
            check_sandbox(
                "frames",
                self.sockets.frames.as_deref(),
                frames_enabled,
                &local
            ),
            check_sandbox(
                "previews",
                self.sockets.previews.as_deref(),
                previews_enabled,
                &local
            ),
            self.check_scorer(),
        );
        vec![db, storage, scanner, media, frames, previews, scorer]
    }

    async fn check_database(&self) -> ComponentStatus {
        let res = timeout(
            COMPONENT_TIMEOUT,
            sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(self.catalog.pool()),
        )
        .await;
        let (state, detail) = match res {
            Ok(Ok(_)) => (ComponentState::Ok, None),
            Ok(Err(_)) => (ComponentState::Failed, Some("unavailable".into())),
            Err(_) => (ComponentState::Failed, Some("timeout".into())),
        };
        ComponentStatus {
            name: "database",
            state,
            detail,
            signature_age_seconds: None,
        }
    }

    async fn check_storage(&self) -> ComponentStatus {
        let res = timeout(COMPONENT_TIMEOUT, self.catalog.storage_is_marked()).await;
        let (state, detail) = match res {
            Ok(Ok(true)) => (ComponentState::Ok, None),
            Ok(Ok(false)) => (
                ComponentState::Failed,
                Some("marker missing or unreachable".into()),
            ),
            Ok(Err(_)) => (
                ComponentState::Failed,
                Some("marker could not be read".into()),
            ),
            Err(_) => (ComponentState::Failed, Some("timeout".into())),
        };
        ComponentStatus {
            name: "storage",
            state,
            detail,
            signature_age_seconds: None,
        }
    }

    async fn check_scanner(&self) -> ComponentStatus {
        let Some(scanner) = self.catalog.scanner() else {
            return ComponentStatus {
                name: "malware scanner",
                state: ComponentState::Off,
                detail: None,
                signature_age_seconds: None,
            };
        };
        let pool = self.catalog.pool();
        let res = timeout(COMPONENT_TIMEOUT, async {
            let engine = scanner.engine().await?;
            let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(pool)
                .await
                .unwrap_or_else(|_| Utc::now());
            Ok::<_, crate::scan::ScanError>((engine, now))
        })
        .await;
        let (state, detail, signature_age_seconds) = match res {
            Ok(Ok((engine, now))) => {
                let age_secs = now.timestamp() - engine.signed_at.timestamp();
                let age = format_signature_age(age_secs);
                if engine.signed_at < now - MAX_SIGNATURE_AGE
                    || engine.signed_at > now + MAX_CLOCK_SKEW
                {
                    (
                        ComponentState::Failed,
                        Some(format!("{age} (stale)")),
                        Some(age_secs),
                    )
                } else {
                    (ComponentState::Ok, Some(age), Some(age_secs))
                }
            }
            Ok(Err(_)) => (ComponentState::Failed, Some("unavailable".into()), None),
            Err(_) => (ComponentState::Failed, Some("timeout".into()), None),
        };
        ComponentStatus {
            name: "malware scanner",
            state,
            detail,
            signature_age_seconds,
        }
    }

    async fn check_scorer(&self) -> ComponentStatus {
        let Some((scorer, _)) = self.catalog.scoring() else {
            return ComponentStatus {
                name: "scorer",
                state: ComponentState::Off,
                detail: None,
                signature_age_seconds: None,
            };
        };
        let (state, detail) = match timeout(COMPONENT_TIMEOUT, scorer.model()).await {
            Ok(Ok(_)) => (ComponentState::Ok, None),
            Ok(Err(_)) => (ComponentState::Failed, Some("unavailable".into())),
            Err(_) => (ComponentState::Failed, Some("timeout".into())),
        };
        ComponentStatus {
            name: "scorer",
            state,
            detail,
            signature_age_seconds: None,
        }
    }
}

async fn collect_counts(catalog: Catalog, server_settings: ServerSettings) -> CountsSnapshot {
    let pool = catalog.pool();
    let counted_at = Utc::now();

    // Sequential execution: running both coverage queries at once can exceed default container
    // shared memory. Each runs in its own read-only transaction with a short lock_timeout.
    let malware_res = read_part(pool, |tx| Box::pin(scan::coverage_on(&mut **tx))).await;
    let nsfw_res = read_part(pool, |tx| Box::pin(nsfw::coverage_on(&mut **tx))).await;

    let healthy = match (&malware_res, &nsfw_res) {
        (Ok(malware), Ok(nsfw)) => Some(healthy(malware.as_ref(), nsfw.as_ref())),
        _ => None,
    };
    let malware = malware_res.ok().flatten();
    let nsfw = nsfw_res.ok().flatten();

    let flagged = read_part(pool, |tx| Box::pin(count_flagged(tx))).await.ok();
    let unchecked = read_part(pool, |tx| Box::pin(count_unchecked(tx)))
        .await
        .ok();
    let blocked = read_part(pool, |tx| Box::pin(count_blocked(tx))).await.ok();

    let storage = read_part(pool, |tx| Box::pin(count_storage(tx))).await.ok();
    let jobs = read_part(pool, |tx| Box::pin(read_jobs(tx))).await.ok();

    let scan_policy = read_part(pool, |tx| Box::pin(scan::newest(&mut **tx)))
        .await
        .ok()
        .flatten();
    let nsfw_policy = read_part(pool, |tx| Box::pin(nsfw::newest(&mut **tx)))
        .await
        .ok()
        .flatten();
    let settings = server_settings.collect(scan_policy, nsfw_policy);

    CountsSnapshot {
        counted_at,
        healthy,
        malware,
        nsfw,
        lists: ListCounts {
            flagged,
            unchecked,
            blocked,
        },
        storage,
        jobs,
        settings,
    }
}

async fn check_sandbox(
    name: &'static str,
    socket: Option<&Path>,
    enabled: bool,
    local: &SandboxConfig,
) -> ComponentStatus {
    if !enabled {
        return ComponentStatus {
            name,
            state: ComponentState::Off,
            detail: None,
            signature_age_seconds: None,
        };
    }
    let Some(socket) = socket else {
        let programs = [&local.bwrap_bin, &local.ffprobe_bin, &local.ffmpeg_bin];
        let (state, detail) = if programs.iter().all(|program| program.is_file()) {
            (ComponentState::Ok, "local")
        } else {
            (
                ComponentState::Failed,
                "bwrap, ffprobe or ffmpeg is missing",
            )
        };
        return ComponentStatus {
            name,
            state,
            detail: Some(detail.into()),
            signature_age_seconds: None,
        };
    };
    let (state, detail) = if sandbox::answers(socket).await {
        (ComponentState::Ok, None)
    } else {
        (ComponentState::Failed, Some("unavailable".into()))
    };
    ComponentStatus {
        name,
        state,
        detail,
        signature_age_seconds: None,
    }
}

fn format_signature_age(secs: i64) -> String {
    if secs < 0 {
        return "signatures from the future".into();
    }
    if secs < 60 {
        return "signatures <1m old".into();
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("signatures {mins}m old");
    }
    format!("signatures {}h old", secs / 3600)
}

async fn read_part<T, E, F>(pool: &PgPool, f: F) -> Result<T, ()>
where
    for<'a> F: FnOnce(
        &'a mut Transaction<'static, Postgres>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>,
{
    let mut tx = pool.begin().await.map_err(|_| ())?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
    sqlx::query(&format!("SET LOCAL lock_timeout = '{READ_LOCK_TIMEOUT}'"))
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
    let res = f(&mut tx).await.map_err(|_| ())?;
    let _ = tx.rollback().await;
    Ok(res)
}

async fn count_flagged(tx: &mut Transaction<'static, Postgres>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*)
         FROM fhost.media_scores s
         JOIN fhost.payloads p ON p.digest = s.digest
         WHERE NOT p.blocked AND s.score IS NOT NULL AND s.allowed_at IS NULL
           AND s.score > (SELECT threshold FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1)",
    )
    .fetch_one(&mut **tx)
    .await
}

async fn count_unchecked(tx: &mut Transaction<'static, Postgres>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT count(*) FROM ({}) unchecked_digests",
        impact::UNCHECKED_SQL
    ))
    .fetch_one(&mut **tx)
    .await
}

async fn count_blocked(tx: &mut Transaction<'static, Postgres>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(DISTINCT digest)
         FROM fhost.restrictions
         WHERE scope = 'digest' AND lifted_at IS NULL",
    )
    .fetch_one(&mut **tx)
    .await
}

async fn count_storage(
    tx: &mut Transaction<'static, Postgres>,
) -> Result<StorageCounts, sqlx::Error> {
    let (files, bytes): (i64, i64) = sqlx::query_as(
        "SELECT count(*), coalesce(sum(g.size), 0)::bigint
         FROM fhost.payloads p
         JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
         WHERE g.state = 'present' AND g.zone = 'ordinary'",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(StorageCounts { files, bytes })
}

async fn read_jobs(tx: &mut Transaction<'static, Postgres>) -> Result<Vec<JobStatus>, sqlx::Error> {
    type Row = (
        String,
        Option<DateTime<Utc>>,
        bool,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT k.kind,
             s.at AS last_success,
             coalesce(a.state = 'running', false) AS running,
             CASE WHEN a.state = 'pending' THEN a.created_at END AS waiting_since,
             f.at AS last_failure_at,
             f.failure AS last_failure_reason
         FROM unnest($1::text[]) WITH ORDINALITY AS k(kind, n)
         LEFT JOIN fhost.jobs a ON a.kind = k.kind AND a.state IN ('pending', 'running')
         LEFT JOIN LATERAL (
             SELECT max(finished_at) AS at FROM fhost.jobs
             WHERE kind = k.kind AND state = 'succeeded'
         ) s ON true
         LEFT JOIN LATERAL (
             SELECT finished_at AS at, failure FROM fhost.jobs
             WHERE kind = k.kind AND state = 'failed'
             ORDER BY finished_at DESC, id DESC LIMIT 1
         ) f ON true
         ORDER BY k.n",
    )
    .bind(JobKind::ALL.map(JobKind::as_str).to_vec())
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(kind, last_success, running, waiting_since, fail_at, fail_reason)| JobStatus {
                kind: JobKind::parse(&kind).map_or("unknown", JobKind::as_str),
                last_success,
                running,
                waiting_since,
                last_failure: fail_at
                    .zip(fail_reason)
                    .map(|(at, failure)| JobFailure { at, failure }),
            },
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Barrier;

    use super::*;
    use crate::{catalog::Limits, storage::Store};

    #[tokio::test]
    async fn twenty_concurrent_counts_coalesce_to_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::local(dir.path()).unwrap();
        let pool = PgPool::connect_lazy("postgres://fhost@127.0.0.1:1/fhost").unwrap();
        let catalog = Catalog::new(pool, store, Limits::default()).unwrap();
        let monitor = Arc::new(StatusMonitor::for_catalog(catalog));

        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(20));

        let mut handles = Vec::with_capacity(20);
        for _ in 0..20 {
            let monitor = Arc::clone(&monitor);
            let calls = Arc::clone(&calls);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                monitor
                    .counts_with(|| async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        CountsSnapshot {
                            counted_at: Utc::now(),
                            healthy: Some(true),
                            malware: None,
                            nsfw: None,
                            lists: ListCounts {
                                flagged: Some(0),
                                unchecked: Some(0),
                                blocked: Some(0),
                            },
                            storage: Some(StorageCounts { files: 0, bytes: 0 }),
                            jobs: Some(Vec::new()),
                            settings: Vec::new(),
                        }
                    })
                    .await
            }));
        }

        let mut timestamps = Vec::new();
        for handle in handles {
            timestamps.push(handle.await.unwrap().counted_at);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(timestamps.windows(2).all(|w| w[0] == w[1]));
    }

    fn snapshot() -> CountsSnapshot {
        CountsSnapshot {
            counted_at: Utc::now(),
            healthy: None,
            malware: None,
            nsfw: None,
            lists: ListCounts {
                flagged: None,
                unchecked: None,
                blocked: None,
            },
            storage: None,
            jobs: None,
            settings: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_local_sandbox_without_its_programs_is_not_ok() {
        let local = SandboxConfig {
            bwrap_bin: "/nonexistent/bwrap".into(),
            ..SandboxConfig::default()
        };
        let status = check_sandbox("previews", None, true, &local).await;
        assert_eq!(status.state, ComponentState::Failed, "{status:?}");
    }

    #[tokio::test]
    async fn a_count_outlives_its_request_and_a_failed_one_blocks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::local(dir.path()).unwrap();
        let pool = PgPool::connect_lazy("postgres://fhost@127.0.0.1:1/fhost").unwrap();
        let catalog = Catalog::new(pool, store, Limits::default()).unwrap();
        let monitor = Arc::new(StatusMonitor::for_catalog(catalog));
        let calls = Arc::new(AtomicUsize::new(0));
        let count = || {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                snapshot()
            }
        };

        let left =
            tokio::time::timeout(Duration::from_millis(20), monitor.counts_with(count)).await;
        assert!(left.is_err(), "the count was too quick");
        monitor.counts_with(count).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a second count was started"
        );

        *monitor.cache.lock().await = None;
        let other = Arc::clone(&monitor);
        let failed =
            tokio::spawn(
                async move { other.counts_with(|| async { panic!("count failed") }).await },
            );
        assert!(failed.await.unwrap_err().is_panic());
        monitor.counts_with(count).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn metrics_snapshot_coalesces_refreshes_returns_stale_and_drops_expired() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::local(dir.path()).unwrap();
        let pool = PgPool::connect_lazy("postgres://fhost@127.0.0.1:1/fhost").unwrap();
        let catalog = Catalog::new(pool, store, Limits::default()).unwrap();
        let monitor = Arc::new(StatusMonitor::for_catalog(catalog));
        let ttl = Duration::from_millis(80);
        let wait_cap = Duration::from_millis(60);

        let dummy_report = || StatusReport {
            version: "test",
            counts: snapshot(),
            components: Vec::new(),
        };

        // 1. Slow first fetch exceeding wait_cap returns None within wait_cap.
        let started = Instant::now();
        let first = monitor
            .metrics_snapshot_with(ttl, wait_cap, move || async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                dummy_report()
            })
            .await;
        assert!(first.is_none());
        assert!(started.elapsed() < Duration::from_millis(110));

        // Wait for background refresh to finish populating cache; next call gets it immediately.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let cached = monitor
            .metrics_snapshot_with(ttl, wait_cap, move || async move {
                panic!("should hit fresh cache");
            })
            .await;
        assert!(cached.is_some());

        // 2. Past ttl but < 3*ttl: returns cached immediately while triggering background refresh.
        tokio::time::sleep(Duration::from_millis(90)).await;
        let refreshes = Arc::new(AtomicUsize::new(0));
        let refreshes_clone = Arc::clone(&refreshes);
        let stale_ok = monitor
            .metrics_snapshot_with(ttl, wait_cap, move || async move {
                refreshes_clone.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(30)).await;
                dummy_report()
            })
            .await;
        assert!(stale_ok.is_some());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(refreshes.load(Ordering::SeqCst), 1);

        // 3. Past 3*ttl: expired snapshot is withheld if refresh does not beat wait_cap.
        tokio::time::sleep(Duration::from_millis(260)).await;
        let expired = monitor
            .metrics_snapshot_with(ttl, wait_cap, move || async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                dummy_report()
            })
            .await;
        assert!(expired.is_none());
    }
}
