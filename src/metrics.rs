//! Lock-free process metrics and Prometheus text exposition renderer.

use std::{
    fmt::Write,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use sqlx::PgPool;

use crate::staff::status::{ComponentState, StatusReport};

pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const BUCKETS: &[(f64, &str)] = &[
    (0.05, "0.05"),
    (0.1, "0.1"),
    (0.25, "0.25"),
    (0.5, "0.5"),
    (1.0, "1"),
    (2.5, "2.5"),
    (5.0, "5"),
    (10.0, "10"),
    (30.0, "30"),
    (60.0, "60"),
    (120.0, "120"),
    (300.0, "300"),
];
const BIN_COUNT: usize = BUCKETS.len() + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum UploadSource {
    File = 0,
    Url = 1,
}

impl UploadSource {
    pub const ALL: [Self; 2] = [Self::File, Self::Url];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Url => "url",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum UploadOutcome {
    Ok = 0,
    BadRequest = 1,
    Unauthorized = 2,
    Restricted = 3,
    Timeout = 4,
    TooLarge = 5,
    UnsupportedMedia = 6,
    Empty = 7,
    Unscannable = 8,
    UrlNotAllowed = 9,
    BadGateway = 10,
    GatewayTimeout = 11,
    RateLimited = 12,
    Saturated = 13,
    Unavailable = 14,
    Aborted = 15,
}

impl UploadOutcome {
    pub const ALL: [Self; 16] = [
        Self::Ok,
        Self::BadRequest,
        Self::Unauthorized,
        Self::Restricted,
        Self::Timeout,
        Self::TooLarge,
        Self::UnsupportedMedia,
        Self::Empty,
        Self::Unscannable,
        Self::UrlNotAllowed,
        Self::BadGateway,
        Self::GatewayTimeout,
        Self::RateLimited,
        Self::Saturated,
        Self::Unavailable,
        Self::Aborted,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::BadRequest => "bad_request",
            Self::Unauthorized => "unauthorized",
            Self::Restricted => "restricted",
            Self::Timeout => "timeout",
            Self::TooLarge => "too_large",
            Self::UnsupportedMedia => "unsupported_media",
            Self::Empty => "empty",
            Self::Unscannable => "unscannable",
            Self::UrlNotAllowed => "url_not_allowed",
            Self::BadGateway => "bad_gateway",
            Self::GatewayTimeout => "gateway_timeout",
            Self::RateLimited => "rate_limited",
            Self::Saturated => "saturated",
            Self::Unavailable => "unavailable",
            Self::Aborted => "aborted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum HttpListener {
    Public = 0,
    Admin = 1,
}

impl HttpListener {
    pub const ALL: [Self; 2] = [Self::Public, Self::Admin];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Admin => "admin",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum StatusClass {
    S2xx = 0,
    S3xx = 1,
    S4xx = 2,
    S5xx = 3,
    Other = 4,
}

impl StatusClass {
    const ALL: [Self; 5] = [
        Self::S2xx,
        Self::S3xx,
        Self::S4xx,
        Self::S5xx,
        Self::Other,
    ];

    fn from_code(code: u16) -> Self {
        match code {
            200..=299 => Self::S2xx,
            300..=399 => Self::S3xx,
            400..=499 => Self::S4xx,
            500..=599 => Self::S5xx,
            _ => Self::Other,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::S2xx => "2xx",
            Self::S3xx => "3xx",
            Self::S4xx => "4xx",
            Self::S5xx => "5xx",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum LimitKind {
    UploadStarts = 0,
    UploadBytes = 1,
    UploadsPerClient = 2,
    UploadsGlobal = 3,
    FetchStarts = 4,
    FetchBytes = 5,
    FetchesPerToken = 6,
    FetchesGlobal = 7,
    CostlyJobsPerClient = 8,
    CostlyJobsGlobal = 9,
    LoginAttempts = 10,
    GlobalKeys = 11,
}

impl LimitKind {
    pub const ALL: [Self; 12] = [
        Self::UploadStarts,
        Self::UploadBytes,
        Self::UploadsPerClient,
        Self::UploadsGlobal,
        Self::FetchStarts,
        Self::FetchBytes,
        Self::FetchesPerToken,
        Self::FetchesGlobal,
        Self::CostlyJobsPerClient,
        Self::CostlyJobsGlobal,
        Self::LoginAttempts,
        Self::GlobalKeys,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UploadStarts => "upload_starts",
            Self::UploadBytes => "upload_bytes",
            Self::UploadsPerClient => "uploads_per_client",
            Self::UploadsGlobal => "uploads_global",
            Self::FetchStarts => "fetch_starts",
            Self::FetchBytes => "fetch_bytes",
            Self::FetchesPerToken => "fetches_per_token",
            Self::FetchesGlobal => "fetches_global",
            Self::CostlyJobsPerClient => "costly_jobs_per_client",
            Self::CostlyJobsGlobal => "costly_jobs_global",
            Self::LoginAttempts => "login_attempts",
            Self::GlobalKeys => "global_keys",
        }
    }
}

#[derive(Default)]
struct DurationHistogram {
    bins: [AtomicU64; BIN_COUNT],
    sum_nanos: AtomicU64,
}

impl DurationHistogram {
    fn observe(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let idx = BUCKETS
            .iter()
            .position(|(upper, _)| secs <= *upper)
            .unwrap_or(BUCKETS.len());
        self.bins[idx].fetch_add(1, Ordering::Relaxed);
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
    }

    fn write_series(&self, out: &mut String, name: &str, source: UploadSource) {
        let mut cum = 0u64;
        for (i, (_, label)) in BUCKETS.iter().enumerate() {
            cum += self.bins[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{name}_bucket{{source=\"{}\",le=\"{label}\"}} {cum}",
                source.as_str()
            );
        }
        cum += self.bins[BUCKETS.len()].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "{name}_bucket{{source=\"{}\",le=\"+Inf\"}} {cum}",
            source.as_str()
        );
        let sum_secs = self.sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let _ = writeln!(
            out,
            "{name}_sum{{source=\"{}\"}} {sum_secs:.9}",
            source.as_str()
        );
        let _ = writeln!(
            out,
            "{name}_count{{source=\"{}\"}} {cum}",
            source.as_str()
        );
    }
}

#[derive(Default)]
pub struct Metrics {
    uploads_in_flight: [AtomicUsize; 2],
    uploads_total: [[AtomicU64; UploadOutcome::ALL.len()]; 2],
    upload_bytes_total: [AtomicU64; 2],
    upload_receive_duration: [DurationHistogram; 2],
    upload_checks_duration: [DurationHistogram; 2],
    upload_duration: [DurationHistogram; 2],
    http_requests_total: [[AtomicU64; StatusClass::ALL.len()]; 2],
    limit_rejections_total: [AtomicU64; LimitKind::ALL.len()],
}

impl Metrics {
    pub fn begin_upload(&self, source: UploadSource) {
        self.uploads_in_flight[source as usize].fetch_add(1, Ordering::AcqRel);
    }

    pub fn end_in_flight(&self, source: UploadSource) {
        self.uploads_in_flight[source as usize].fetch_sub(1, Ordering::AcqRel);
    }

    pub fn record_upload_receive(&self, source: UploadSource, elapsed: Duration, bytes: u64) {
        self.upload_bytes_total[source as usize].fetch_add(bytes, Ordering::Relaxed);
        self.upload_receive_duration[source as usize].observe(elapsed);
    }

    pub fn record_upload_checks(&self, source: UploadSource, elapsed: Duration) {
        self.upload_checks_duration[source as usize].observe(elapsed);
    }

    pub fn record_upload_finished(
        &self,
        source: UploadSource,
        outcome: UploadOutcome,
        total_elapsed: Duration,
    ) {
        self.uploads_total[source as usize][outcome as usize].fetch_add(1, Ordering::Relaxed);
        self.upload_duration[source as usize].observe(total_elapsed);
    }

    pub fn record_http_response(&self, listener: HttpListener, status: u16) {
        let class = StatusClass::from_code(status);
        self.http_requests_total[listener as usize][class as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_limit_rejection(&self, kind: LimitKind) {
        self.limit_rejections_total[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Renders per-copy and (when fresh) shared metrics in Prometheus text exposition format.
    pub fn render(&self, pool: &PgPool, stopping: bool, shared: Option<&StatusReport>) -> String {
        let mut out = String::with_capacity(4096);

        let version = escape_label_value(env!("CARGO_PKG_VERSION"));
        let _ = writeln!(out, "# HELP zero_host_info Version information for this copy.");
        let _ = writeln!(out, "# TYPE zero_host_info gauge");
        let _ = writeln!(out, "zero_host_info{{version=\"{version}\"}} 1");

        let _ = writeln!(
            out,
            "# HELP zero_host_stopping Whether this copy is stopping (1) or serving (0)."
        );
        let _ = writeln!(out, "# TYPE zero_host_stopping gauge");
        let _ = writeln!(out, "zero_host_stopping {}", u8::from(stopping));

        let _ = writeln!(
            out,
            "# HELP zero_host_uploads_in_flight Uploads currently running on this copy by source."
        );
        let _ = writeln!(out, "# TYPE zero_host_uploads_in_flight gauge");
        for src in UploadSource::ALL {
            let v = self.uploads_in_flight[src as usize].load(Ordering::Acquire);
            let _ = writeln!(
                out,
                "zero_host_uploads_in_flight{{source=\"{}\"}} {v}",
                src.as_str()
            );
        }

        let _ = writeln!(
            out,
            "# HELP zero_host_uploads_total Completed uploads on this copy by source and outcome."
        );
        let _ = writeln!(out, "# TYPE zero_host_uploads_total counter");
        for src in UploadSource::ALL {
            for outcome in UploadOutcome::ALL {
                let v = self.uploads_total[src as usize][outcome as usize].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "zero_host_uploads_total{{source=\"{}\",outcome=\"{}\"}} {v}",
                    src.as_str(),
                    outcome.as_str()
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP zero_host_upload_bytes_total Payload bytes received on this copy by source."
        );
        let _ = writeln!(out, "# TYPE zero_host_upload_bytes_total counter");
        for src in UploadSource::ALL {
            let v = self.upload_bytes_total[src as usize].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "zero_host_upload_bytes_total{{source=\"{}\"}} {v}",
                src.as_str()
            );
        }

        write_histogram_metric(
            &mut out,
            "zero_host_upload_receive_duration_seconds",
            "Time spent receiving or fetching upload payloads on this copy.",
            &self.upload_receive_duration,
        );
        write_histogram_metric(
            &mut out,
            "zero_host_upload_checks_duration_seconds",
            "Time spent in malware and NSFW checks during uploads on this copy.",
            &self.upload_checks_duration,
        );
        write_histogram_metric(
            &mut out,
            "zero_host_upload_duration_seconds",
            "Total duration of uploads on this copy.",
            &self.upload_duration,
        );

        let _ = writeln!(
            out,
            "# HELP zero_host_http_requests_total HTTP responses sent by this copy by listener and status class."
        );
        let _ = writeln!(out, "# TYPE zero_host_http_requests_total counter");
        for listener in HttpListener::ALL {
            for class in StatusClass::ALL {
                let v =
                    self.http_requests_total[listener as usize][class as usize].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "zero_host_http_requests_total{{listener=\"{}\",status=\"{}\"}} {v}",
                    listener.as_str(),
                    class.as_str()
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP zero_host_limit_rejections_total Requests refused by a rate or concurrency limit."
        );
        let _ = writeln!(out, "# TYPE zero_host_limit_rejections_total counter");
        for kind in LimitKind::ALL {
            let v = self.limit_rejections_total[kind as usize].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "zero_host_limit_rejections_total{{limit=\"{}\"}} {v}",
                kind.as_str()
            );
        }

        let in_use = pool.size().saturating_sub(pool.num_idle() as u32);
        let max_conns = pool.options().get_max_connections();
        let _ = writeln!(
            out,
            "# HELP zero_host_db_pool_connections_in_use PostgreSQL pool connections currently in use on this copy."
        );
        let _ = writeln!(out, "# TYPE zero_host_db_pool_connections_in_use gauge");
        let _ = writeln!(out, "zero_host_db_pool_connections_in_use {in_use}");

        let _ = writeln!(
            out,
            "# HELP zero_host_db_pool_connections_max Maximum configured PostgreSQL pool connections on this copy."
        );
        let _ = writeln!(out, "# TYPE zero_host_db_pool_connections_max gauge");
        let _ = writeln!(out, "zero_host_db_pool_connections_max {max_conns}");

        let _ = writeln!(
            out,
            "# HELP zero_host_shared_up Whether a fresh shared status snapshot is available (1) or stale/unavailable (0)."
        );
        let _ = writeln!(out, "# TYPE zero_host_shared_up gauge");
        let Some(report) = shared else {
            let _ = writeln!(out, "zero_host_shared_up 0");
            return out;
        };
        let _ = writeln!(out, "zero_host_shared_up 1");

        render_shared(&mut out, report);
        out
    }
}

fn write_histogram_metric(
    out: &mut String,
    name: &str,
    help: &str,
    histograms: &[DurationHistogram; 2],
) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} histogram");
    for src in UploadSource::ALL {
        histograms[src as usize].write_series(out, name, src);
    }
}

fn render_shared(out: &mut String, report: &StatusReport) {
    if let Some(jobs) = &report.counts.jobs
        && !jobs.is_empty()
    {
        let _ = writeln!(
            out,
            "# HELP zero_host_shared_job_running Whether each background job kind is currently running (1) or idle (0)."
        );
        let _ = writeln!(out, "# TYPE zero_host_shared_job_running gauge");
        for job in jobs {
            let _ = writeln!(
                out,
                "zero_host_shared_job_running{{kind=\"{}\"}} {}",
                job.kind,
                u8::from(job.running)
            );
        }

        let _ = writeln!(
            out,
            "# HELP zero_host_shared_job_wait_seconds Seconds the oldest pending job of each kind has been waiting."
        );
        let _ = writeln!(out, "# TYPE zero_host_shared_job_wait_seconds gauge");
        for job in jobs {
            let wait = job
                .waiting_since
                .map_or(0, |since| (report.counts.counted_at - since).num_seconds().max(0));
            let _ = writeln!(
                out,
                "zero_host_shared_job_wait_seconds{{kind=\"{}\"}} {wait}",
                job.kind
            );
        }

        if jobs.iter().any(|j| j.last_success.is_some()) {
            let _ = writeln!(
                out,
                "# HELP zero_host_shared_job_last_success_timestamp_seconds Unix timestamp of last successful run per job kind."
            );
            let _ = writeln!(
                out,
                "# TYPE zero_host_shared_job_last_success_timestamp_seconds gauge"
            );
            for job in jobs {
                if let Some(ts) = job.last_success {
                    let _ = writeln!(
                        out,
                        "zero_host_shared_job_last_success_timestamp_seconds{{kind=\"{}\"}} {}",
                        job.kind,
                        ts.timestamp()
                    );
                }
            }
        }

        if jobs.iter().any(|j| j.last_failure.is_some()) {
            let _ = writeln!(
                out,
                "# HELP zero_host_shared_job_last_failure_timestamp_seconds Unix timestamp of last failed run per job kind."
            );
            let _ = writeln!(
                out,
                "# TYPE zero_host_shared_job_last_failure_timestamp_seconds gauge"
            );
            for job in jobs {
                if let Some(fail) = &job.last_failure {
                    let _ = writeln!(
                        out,
                        "zero_host_shared_job_last_failure_timestamp_seconds{{kind=\"{}\"}} {}",
                        job.kind,
                        fail.at.timestamp()
                    );
                }
            }
        }
    }

    if let Some(storage) = &report.counts.storage {
        let _ = writeln!(
            out,
            "# HELP zero_host_shared_stored_files Number of present ordinary files across the deployment."
        );
        let _ = writeln!(out, "# TYPE zero_host_shared_stored_files gauge");
        let _ = writeln!(out, "zero_host_shared_stored_files {}", storage.files);

        let _ = writeln!(
            out,
            "# HELP zero_host_shared_stored_bytes Total bytes of present ordinary files across the deployment."
        );
        let _ = writeln!(out, "# TYPE zero_host_shared_stored_bytes gauge");
        let _ = writeln!(out, "zero_host_shared_stored_bytes {}", storage.bytes);
    }

    let states = [
        ("flagged", report.counts.lists.flagged),
        ("unchecked", report.counts.lists.unchecked),
        ("blocked", report.counts.lists.blocked),
    ];
    if states.iter().any(|(_, v)| v.is_some()) {
        let _ = writeln!(
            out,
            "# HELP zero_host_shared_files_by_state Moderation and checking queue counts across the deployment."
        );
        let _ = writeln!(out, "# TYPE zero_host_shared_files_by_state gauge");
        for (state, val) in states {
            if let Some(n) = val {
                let _ = writeln!(
                    out,
                    "zero_host_shared_files_by_state{{state=\"{state}\"}} {n}"
                );
            }
        }
    }

    let component_rows: Vec<(&'static str, u8)> = report
        .components
        .iter()
        .filter_map(|comp| {
            let label = match comp.name {
                "database" => "database",
                "malware scanner" => "scanner",
                "scorer" => "scorer",
                "storage" => "storage",
                _ => return None,
            };
            Some((label, u8::from(comp.state == ComponentState::Ok)))
        })
        .collect();
    if !component_rows.is_empty() {
        let _ = writeln!(
            out,
            "# HELP zero_host_shared_component_up Whether each core component check succeeded (1) or failed/off (0)."
        );
        let _ = writeln!(out, "# TYPE zero_host_shared_component_up gauge");
        for (label, up) in component_rows {
            let _ = writeln!(
                out,
                "zero_host_shared_component_up{{component=\"{label}\"}} {up}"
            );
        }
    }

    if let Some(age) = report
        .components
        .iter()
        .find(|c| c.name == "malware scanner")
        .and_then(|c| c.signature_age_seconds)
    {
        let _ = writeln!(
            out,
            "# HELP zero_host_shared_malware_signature_age_seconds Age in seconds of malware scanner signatures."
        );
        let _ = writeln!(
            out,
            "# TYPE zero_host_shared_malware_signature_age_seconds gauge"
        );
        let _ = writeln!(out, "zero_host_shared_malware_signature_age_seconds {age}");
    }
}

fn escape_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}
