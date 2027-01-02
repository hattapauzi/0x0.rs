use std::{
    fmt, fs,
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use sqlx::postgres::PgConnectOptions;
use uuid::Uuid;
use zero_host::{
    catalog::nsfw,
    jobs::{EXPIRED_LINK_DAYS, JobKind},
    media::{
        Sampling,
        sandbox::{SIDECAR_DEFAULT_MAX_INPUT, SandboxConfig},
    },
    nsfw::Scorer,
    staff::{Secret as StaffSecret, status::ServerSettings},
};

mod access;
mod fetch;
mod public;

pub use access::{AccessSettings, PreviewSettings};
pub use fetch::FetchSettings;
pub use public::PublicSettings;
#[cfg(test)]
pub use public::StorageSettings;

#[derive(Parser)]
#[command(name = "0x0")]
pub struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    database_max_connections: Option<u32>,
    #[arg(long, global = true)]
    public_bind: Option<String>,
    #[arg(long, global = true)]
    admin_bind: Option<String>,
    #[arg(long, global = true)]
    server_drain_seconds: Option<u32>,
    #[arg(long, global = true)]
    public_origin: Option<String>,
    #[arg(long, global = true)]
    public_ui: Option<bool>,
    #[arg(long, global = true)]
    public_max_bytes: Option<u64>,
    #[arg(long, global = true)]
    public_retention: Option<String>,
    #[arg(long, global = true)]
    public_fixed_days: Option<u32>,
    #[arg(long, global = true)]
    public_min_days: Option<u32>,
    #[arg(long, global = true)]
    public_max_days: Option<u32>,
    #[arg(long, global = true)]
    storage_backend: Option<String>,
    #[arg(long, global = true)]
    storage_root: Option<String>,
    #[arg(long, global = true)]
    storage_scratch: Option<String>,
    #[arg(long, global = true)]
    storage_bucket: Option<String>,
    #[arg(long, global = true)]
    storage_endpoint: Option<String>,
    #[arg(long, global = true)]
    storage_region: Option<String>,
    #[arg(long, global = true)]
    media_sandbox_socket: Option<String>,
    #[arg(long, global = true)]
    scan_clamd_socket: Option<String>,
    #[arg(long, global = true)]
    scan_wait_seconds: Option<u32>,
    #[arg(long, global = true)]
    scan_uploads: Option<u32>,
    #[arg(long, global = true)]
    scan_nsfw_scorer_socket: Option<String>,
    #[arg(long, global = true)]
    scan_nsfw_frames_socket: Option<String>,
    /// Seconds each picture may add to the wait for the NSFW scorer, 1 to 300, default 10.
    /// The scorer takes one picture at a time, so this must exceed the time per picture
    /// times the number of files scored at once.
    #[arg(long, global = true)]
    scan_nsfw_score_seconds: Option<u32>,
    /// Seconds to take the frames of one file for NSFW scoring, 5 to 600, default 120.
    #[arg(long, global = true)]
    scan_nsfw_decode_seconds: Option<u32>,
    /// Files that one process takes frames from at once, 1 to 4, default 1.
    #[arg(long, global = true)]
    scan_nsfw_decoders: Option<u32>,
    /// Uploads that one server scores at once under `reject`, 1 to 16, default 4.
    #[arg(long, global = true)]
    scan_nsfw_uploads: Option<u32>,
    #[arg(long, global = true)]
    access_trusted_proxies: Option<String>,
    #[arg(long, global = true)]
    access_staff_origin: Option<String>,
    #[arg(long, global = true)]
    access_development: Option<bool>,
    #[arg(long, global = true)]
    access_attribution_days: Option<u32>,
    #[arg(long, global = true)]
    access_login_attempts: Option<u32>,
    #[arg(long, global = true)]
    access_login_window_minutes: Option<u32>,
    #[arg(long, global = true)]
    access_account_login_attempts: Option<u32>,
    #[arg(long, global = true)]
    access_upload_starts_per_hour: Option<u32>,
    #[arg(long, global = true)]
    access_upload_bytes_per_hour: Option<u64>,
    #[arg(long, global = true)]
    access_uploads_per_client: Option<u32>,
    #[arg(long, global = true)]
    access_costly_jobs_per_client: Option<u32>,
    #[arg(long, global = true)]
    access_uploads_global: Option<u32>,
    #[arg(long, global = true)]
    access_costly_jobs_global: Option<u32>,
    #[arg(long, global = true)]
    access_upload_seconds: Option<u32>,
    #[arg(long, global = true)]
    access_upload_idle_seconds: Option<u32>,
    #[arg(long, global = true)]
    access_previews: Option<u32>,
    #[arg(long, global = true)]
    access_preview_seconds: Option<u32>,
    #[arg(long, global = true)]
    access_preview_pictures: Option<u32>,
    #[arg(long, global = true)]
    access_preview_text_bytes: Option<u32>,
    #[arg(long, global = true)]
    access_preview_max_bytes: Option<u64>,
    #[arg(long, global = true)]
    access_preview_socket: Option<String>,
    #[arg(long, global = true)]
    access_status_seconds: Option<u32>,
    #[arg(long, global = true)]
    maintenance_expired_link_days: Option<u32>,
    #[arg(long, global = true)]
    fetch_enabled: Option<bool>,
    #[arg(long, global = true)]
    fetch_max_bytes: Option<u64>,
    #[arg(long, global = true)]
    fetch_seconds: Option<u32>,
    #[arg(long, global = true)]
    fetch_connect_seconds: Option<u32>,
    #[arg(long, global = true)]
    fetch_idle_seconds: Option<u32>,
    #[arg(long, global = true)]
    fetch_redirects: Option<u32>,
    #[arg(long, global = true)]
    fetch_ports: Option<String>,
    #[arg(long, global = true)]
    fetch_deny_networks: Option<String>,
    #[arg(long, global = true)]
    fetch_starts_per_hour: Option<u32>,
    #[arg(long, global = true)]
    fetch_bytes_per_hour: Option<u64>,
    #[arg(long, global = true)]
    fetches_per_token: Option<u32>,
    #[arg(long, global = true)]
    fetches_global: Option<u32>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Validate configuration without opening listeners.
    Check,
    /// Apply database migrations and exit.
    Migrate,
    /// Serve public traffic and private health endpoints.
    Serve,
    /// Staff account and moderation commands.
    Staff {
        #[command(flatten)]
        remote: StaffRemote,
        #[command(subcommand)]
        command: StaffCommand,
    },
    /// Operator maintenance that needs only database credentials.
    Maintenance {
        #[command(subcommand)]
        command: MaintenanceCommand,
    },
    /// The scanning rules of every server; needs only the database.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Queue maintenance jobs on schedule; needs only the database.
    Scheduler {
        /// Queue what is due now and exit.
        #[arg(long)]
        once: bool,
    },
    /// Run queued maintenance jobs.
    Worker {
        /// Exit once no job is due.
        #[arg(long)]
        drain: bool,
    },
    /// Queue maintenance jobs now; needs only the database.
    Prune {
        /// Only this kind, instead of all.
        #[arg(long, value_parser = job_kind)]
        job: Option<JobKind>,
    },
    /// Copy the links and files of an exported 0x0-dockerized. Without --apply nothing is
    /// written.
    Import {
        /// The CSV file with the exported rows.
        #[arg(long)]
        rows: PathBuf,
        /// The exported `up` directory.
        #[arg(long)]
        files: PathBuf,
        /// The old server's MAX_SIZE in MiB, on which every expiry depends.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=8_388_608))]
        source_max_mib: u64,
        /// `<link><ext>`, or `row:<id>` for an unreadable row, to leave out.
        #[arg(long)]
        exclude: Vec<String>,
        /// Write what the report says.
        #[arg(long)]
        apply: bool,
    },
    /// Run the isolated read-only, networkless, secretless media sidecar.
    MediaSandbox {
        #[arg(long)]
        socket: PathBuf,
        /// Maximum accepted video input bytes (must fit inside the sidecar `/tmp` tmpfs).
        #[arg(long, default_value_t = SIDECAR_DEFAULT_MAX_INPUT)]
        max_input_bytes: u64,
    },
    /// Run the networkless, secretless NSFW scorer; needs ONNX Runtime at ORT_DYLIB_PATH.
    NsfwScorer {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        model: PathBuf,
        /// Threads of one inference.
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u16).range(1..=256))]
        threads: u16,
    },
    /// The NSFW model file.
    Model {
        #[command(subcommand)]
        command: ModelCommand,
    },
    /// Internal worker that decodes and validates a single raster image without DB/storage config.
    DecodeRaster {
        #[arg(long)]
        format: String,
        #[arg(long)]
        input: PathBuf,
        /// With `--max-frames`, write frames for the NSFW scorer instead of the dimensions.
        #[arg(long, requires = "max_frames", value_parser = clap::value_parser!(u32).range(1..))]
        frame_seconds: Option<u32>,
        #[arg(long, requires = "frame_seconds", value_parser = clap::value_parser!(u32).range(1..=600))]
        max_frames: Option<u32>,
        /// Write picture records (with background byte) instead of frame records.
        #[arg(long)]
        pictures: bool,
        /// Specific timestamps in milliseconds to extract (1 to 12, ascending, distinct).
        #[arg(long, conflicts_with_all = ["frame_seconds", "max_frames"])]
        at: Vec<u64>,
        /// Write a small JPEG instead.
        #[arg(long, conflicts_with_all = ["frame_seconds", "max_frames", "pictures", "at"])]
        thumbnail: bool,
    },
    /// Internal diagnostic probe verifying per-job Landlock ruleset enforcement.
    #[command(hide = true)]
    MediaLandlockProbe {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long = "deny")]
        deny: Vec<PathBuf>,
    },
}

/// How `staff` commands reach the private API. Passwords are never arguments.
#[derive(Args)]
pub struct StaffRemote {
    /// Private staff origin, such as https://staff.example (or STAFF_ENDPOINT).
    #[arg(long, global = true)]
    pub endpoint: Option<String>,
    /// Extra PEM trust anchor for a private TLS proxy (or STAFF_CA_CERT).
    #[arg(long, global = true)]
    pub ca_cert: Option<PathBuf>,
    /// Staff account to sign in as (or STAFF_LOGIN).
    #[arg(long, global = true)]
    pub login: Option<String>,
    /// Read passwords and confirmations from standard input, one per line.
    #[arg(long, global = true)]
    pub password_stdin: bool,
}

fn job_kind(value: &str) -> Result<JobKind, String> {
    JobKind::parse(value).ok_or_else(|| {
        let kinds = JobKind::ALL.map(JobKind::as_str).join(", ");
        format!("expected one of {kinds}")
    })
}

#[derive(Subcommand)]
pub enum ModelCommand {
    /// Download the pinned model, or install a local copy, after verifying it.
    Fetch {
        /// The directory that receives model.onnx.
        #[arg(long)]
        dir: PathBuf,
        /// Install this file instead of downloading.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Accept a custom compatible model with this SHA-256.
        #[arg(long, requires = "from")]
        sha256: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum MaintenanceCommand {
    /// Show each job kind's health; exit 1 if any is unhealthy.
    Status,
    /// Delete upload attribution that is past its disclosure window.
    ScrubAttribution {
        /// Rows deleted per transaction.
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(1..=10_000))]
        batch: u32,
    },
}

#[derive(Subcommand)]
pub enum PolicyCommand {
    /// Store the rules that SCAN_VIRUS, SCAN_RESCAN_DAYS and SCAN_NSFW* describe.
    Apply,
    /// Show the rules and what they cover of every stored file; exit 1 if scans or scores
    /// fail or lag by more than a day, or no rule exists.
    Status,
    /// Let every failed scan and score be tried again, those of files too large included.
    Retry,
}

#[derive(Subcommand)]
pub enum StaffCommand {
    /// Provision the initial administrator account on an empty installation (needs the database).
    Bootstrap {
        /// Staff account username.
        #[arg(long)]
        name: String,
    },
    /// Manage staff accounts (Admin).
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Manage scoped fetch tokens (Admin).
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// List and inspect files.
    File {
        #[command(subcommand)]
        command: FileCommand,
    },
    /// Preview or apply moderation actions.
    Action {
        #[command(subcommand)]
        command: ActionCommand,
    },
    /// Block, list and unblock client networks.
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },
    /// Read the audit log.
    Audit {
        #[arg(long)]
        before: Option<i64>,
        #[arg(long)]
        subject: Option<Uuid>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Follow and retry purges (Admin).
    Purge {
        #[command(subcommand)]
        command: PurgeCommand,
    },
    /// Show server health, coverage counts, jobs, components and settings.
    Status,
    /// Open the full-screen terminal interface.
    Tui,
}

#[derive(Args)]
pub struct PageArgs {
    /// Continue after this ID (`next_after` of the previous page).
    #[arg(long)]
    pub after: Option<Uuid>,
    #[arg(long)]
    pub limit: Option<u32>,
}

#[derive(Subcommand)]
pub enum AccountCommand {
    List(PageArgs),
    /// The new account's password is prompted for, or read as the second input line.
    Create {
        username: String,
        #[arg(long, value_parser = ["admin", "moderator"])]
        role: String,
    },
    #[command(group(clap::ArgGroup::new("change").required(true).multiple(true)))]
    Update {
        id: Uuid,
        #[arg(long, group = "change", value_parser = ["admin", "moderator"])]
        role: Option<String>,
        #[arg(long, group = "change")]
        enabled: Option<bool>,
        #[arg(long, group = "change")]
        reset_password: bool,
    },
}

#[derive(Subcommand)]
pub enum TokenCommand {
    List(PageArgs),
    /// The token is shown once: on a terminal, or in a new private file.
    Issue {
        name: String,
        /// Create this file with mode 0600 and write the token to it.
        #[arg(long)]
        output_file: Option<PathBuf>,
    },
    Revoke {
        id: Uuid,
    },
}

#[derive(Subcommand)]
pub enum FileCommand {
    List {
        /// Stored files, newest copy first.
        #[arg(long, group = "filter")]
        newest: bool,
        /// Scored over the current NSFW threshold, not allowed or blocked; highest first.
        #[arg(long, group = "filter")]
        flagged: bool,
        /// Stored, unblocked files whose malware scan or NSFW check could not be done.
        #[arg(long, group = "filter")]
        unchecked: bool,
        /// Content with an active block, newest block first.
        #[arg(long, group = "filter")]
        blocked: bool,
        /// Blocked as malware with no stored copy left: what `action apply recheck` takes.
        #[arg(long, group = "filter")]
        recheck: bool,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Find a link's subjects from its public URL, `<id><ext>` or `<type>/<code>`; the URL is never fetched.
    Find { link: String },
    Inspect {
        subject: Uuid,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show the audit history of a file, all its links and its restrictions.
    History {
        subject: Uuid,
        #[arg(long)]
        before: Option<i64>,
        #[arg(long)]
        limit: Option<u32>,
    },
}

#[derive(Subcommand)]
pub enum ActionCommand {
    /// Show what an action would change.
    Preview(ActionArgs),
    /// Show the impact, ask for confirmation and apply it.
    Apply(ActionArgs),
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum ActionType {
    RemoveLink,
    Quarantine,
    Ban,
    SetHold,
    /// Admin only.
    ReleaseHold,
    Restore,
    Purge,
    /// Allow content whatever it scores, and lift its NSFW block.
    Allow,
    /// Forget a malware detection whose bytes are gone, so the next upload is scanned (Admin).
    Recheck,
    /// Mark an unchecked file as reviewed so it leaves the unchecked list.
    Review,
}

impl ActionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RemoveLink => "remove_link",
            Self::Quarantine => "quarantine",
            Self::Ban => "ban",
            Self::SetHold => "set_hold",
            Self::ReleaseHold => "release_hold",
            Self::Restore => "restore",
            Self::Purge => "purge",
            Self::Allow => "allow",
            Self::Recheck => "recheck",
            Self::Review => "review",
        }
    }
}

#[derive(Args)]
pub struct ActionArgs {
    pub kind: ActionType,
    /// abuse, spam, malware, nsfw, copyright, policy_violation, investigation, false_positive,
    /// operator_request or administration.
    #[arg(long)]
    pub reason: String,
    /// Link or content subject; repeatable.
    #[arg(long)]
    pub subject: Vec<Uuid>,
    /// Select the links attributed to a blocked network.
    #[arg(long)]
    pub network: Option<Uuid>,
    /// Restriction to lift (`restore`); repeatable.
    #[arg(long)]
    pub restriction: Vec<Uuid>,
    #[arg(long)]
    pub hold_seconds: Option<u64>,
    /// RFC 3339 timestamp.
    #[arg(long)]
    pub hold_until: Option<String>,
}

#[derive(Subcommand)]
pub enum NetworkCommand {
    Block {
        /// IP address or CIDR network.
        network: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, conflicts_with = "expires_at")]
        duration_seconds: Option<u64>,
        /// RFC 3339 timestamp.
        #[arg(long)]
        expires_at: Option<String>,
    },
    List(PageArgs),
    /// Links attributed to a blocked network (at most 100).
    Links {
        id: Uuid,
        #[arg(long)]
        limit: Option<u32>,
    },
    Unblock {
        id: Uuid,
    },
}

#[derive(Subcommand)]
pub enum PurgeCommand {
    Status { subject: Uuid },
    Retry { subject: Uuid },
}

pub struct DatabaseSettings {
    pub database: PgConnectOptions,
    pub database_max_connections: u32,
}

impl fmt::Debug for DatabaseSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseSettings")
            .field("database", &"[REDACTED]")
            .field("database_max_connections", &self.database_max_connections)
            .finish()
    }
}

pub struct Settings {
    pub public_bind: SocketAddr,
    pub admin_bind: SocketAddr,
    pub server_drain: Duration,
    pub metrics_token: Option<StaffSecret>,
    pub database: PgConnectOptions,
    pub database_max_connections: u32,
    pub public: PublicSettings,
    pub access: AccessSettings,
    pub fetch: FetchSettings,
    pub media_sandbox_socket: Option<PathBuf>,
    pub media_max_input_bytes: u64,
    pub scan_clamd_socket: Option<PathBuf>,
    pub scan_max_bytes: u64,
    pub scan_wait: Duration,
    pub scan_uploads: usize,
    pub scan_nsfw_scorer_socket: Option<PathBuf>,
    /// The frame sidecar, apart from the poster sidecar; without it videos need `bwrap`.
    pub scan_nsfw_frames_socket: Option<PathBuf>,
    pub scan_nsfw_per_frame: Duration,
    pub scan_nsfw_decode: Duration,
    pub scan_nsfw_decoders: usize,
    pub scan_nsfw_uploads: usize,
    pub expired_link_days: u32,
}

impl Settings {
    /// The NSFW scorer's client and how to take the frames for it, if it has a socket.
    pub fn scoring(&self) -> Option<(Scorer, SandboxConfig)> {
        let socket = self.scan_nsfw_scorer_socket.clone()?;
        let frames = SandboxConfig {
            frames_timeout: self.scan_nsfw_decode,
            frame_decoders: self.scan_nsfw_decoders,
            ..SandboxConfig::with_socket_and_scratch(
                self.scan_nsfw_frames_socket.clone(),
                self.public.max_bytes,
                self.public.scratch_dir().to_path_buf(),
            )
        };
        Some((Scorer::new(socket, self.scan_nsfw_per_frame), frames))
    }

    /// Sandbox configuration for staff previews, independent of NSFW scoring.
    #[allow(dead_code)]
    pub fn preview_sandbox(&self) -> SandboxConfig {
        self.access.preview_sandbox(self.public.scratch_dir())
    }

    /// Non-secret server settings allow-listed for `GET /status`.
    pub fn server_status_settings(&self) -> ServerSettings {
        let storage_backend = match self.public.storage {
            public::StorageSettings::Local { .. } => "local",
            public::StorageSettings::S3 { .. } => "s3",
        };
        ServerSettings {
            server_drain_seconds: self.server_drain.as_secs(),
            database_max_connections: self.database_max_connections,
            public_origin: self.public.origin.clone(),
            public_ui: self.public.ui,
            public_max_bytes: self.public.max_bytes,
            retention: self.public.retention,
            storage_backend,
            access_development: self.access.development,
            access_attribution_days: self.access.attribution_days,
            access_login_attempts: self.access.login_attempts,
            access_login_window_minutes: self.access.login_window_minutes,
            access_account_login_attempts: self.access.account_login_attempts,
            access_upload_starts_per_hour: self.access.upload_starts_per_hour,
            access_upload_bytes_per_hour: self.access.upload_bytes_per_hour,
            access_uploads_per_client: self.access.uploads_per_client,
            access_costly_jobs_per_client: self.access.costly_jobs_per_client,
            access_uploads_global: self.access.uploads_global,
            access_costly_jobs_global: self.access.costly_jobs_global,
            access_upload_seconds: self.access.upload_seconds,
            access_upload_idle_seconds: self.access.upload_idle_seconds,
            access_previews: self.access.preview.previews,
            access_preview_seconds: self.access.preview.seconds,
            access_preview_pictures: self.access.preview.pictures,
            access_preview_text_bytes: self.access.preview.text_bytes,
            access_preview_max_bytes: self.access.preview.max_bytes,
            access_status_seconds: self.access.status_seconds,
            scan_max_bytes: self.scan_max_bytes,
            scan_wait_seconds: self.scan_wait.as_secs(),
            scan_uploads: self.scan_uploads,
            scan_nsfw_score_seconds: self.scan_nsfw_per_frame.as_secs(),
            scan_nsfw_decode_seconds: self.scan_nsfw_decode.as_secs(),
            scan_nsfw_decoders: self.scan_nsfw_decoders,
            media_max_input_bytes: self.media_max_input_bytes,
            scan_nsfw_uploads: self.scan_nsfw_uploads,
            fetch_enabled: self.fetch.enabled,
            fetch_max_bytes: self.fetch.max_bytes,
            fetch_seconds: self.fetch.seconds,
            fetch_connect_seconds: self.fetch.connect_seconds,
            fetch_idle_seconds: self.fetch.idle_seconds,
            fetch_redirects: self.fetch.redirects,
            fetch_ports: self.fetch.ports_display(),
            fetch_deny_networks_count: self.fetch.deny_networks.len(),
            fetch_starts_per_hour: self.fetch.starts_per_hour,
            fetch_bytes_per_hour: self.fetch.bytes_per_hour,
            fetches_per_token: self.fetch.per_token,
            fetches_global: self.fetch.global,
        }
    }

    pub fn limit_config(&self) -> zero_host::limits::LimitConfig {
        let mut cfg = self.access.limit_config();
        self.fetch.apply_to_limit_config(&mut cfg);
        cfg
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("public_bind", &self.public_bind)
            .field("admin_bind", &self.admin_bind)
            .field("metrics_token", &self.metrics_token)
            .field("database", &"[REDACTED]")
            .field("public", &self.public)
            .finish()
    }
}

#[derive(Debug)]
pub struct ConfigError(&'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    server: ServerConfig,
    database: DatabaseConfig,
    public: public::PublicFileConfig,
    storage: public::StorageFileConfig,
    media: MediaFileConfig,
    access: access::AccessFileConfig,
    fetch: fetch::FetchFileConfig,
    scan: ScanFileConfig,
    maintenance: MaintenanceFileConfig,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct MaintenanceFileConfig {
    expired_link_days: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MediaFileConfig {
    sandbox_socket: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanFileConfig {
    clamd_socket: Option<String>,
    wait_seconds: Option<u32>,
    uploads: Option<u32>,
    nsfw_scorer_socket: Option<String>,
    nsfw_frames_socket: Option<String>,
    max_bytes: Option<u64>,
    virus: Option<String>,
    rescan_days: Option<u32>,
    nsfw_score_seconds: Option<u32>,
    nsfw_decode_seconds: Option<u32>,
    nsfw: Option<String>,
    nsfw_threshold: Option<f32>,
    nsfw_frame_seconds: Option<u32>,
    nsfw_max_frames: Option<u32>,
    nsfw_max_bytes: Option<u64>,
    nsfw_decoders: Option<u32>,
    nsfw_uploads: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseConfig {
    url: Option<String>,
    max_connections: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerConfig {
    public_bind: Option<String>,
    admin_bind: Option<String>,
    drain_seconds: Option<u32>,
    metrics_token: Option<String>,
}

impl Settings {
    fn read_file_config(cli: &Cli) -> Result<FileConfig, ConfigError> {
        let path = cli.config.as_deref().unwrap_or(Path::new("config.toml"));
        match fs::read_to_string(path) {
            Ok(text) => toml::from_str::<FileConfig>(&text).map_err(|_| {
                ConfigError(
                    "config: use valid TOML with only [server], [database], [public], [storage], [media], [access], [fetch], [scan], and [maintenance] fields",
                )
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound && cli.config.is_none() => {
                Ok(FileConfig::default())
            }
            Err(_) => Err(ConfigError(
                "config: provide a readable UTF-8 config.toml or --config file",
            )),
        }
    }

    pub fn load_database(
        cli: &Cli,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<DatabaseSettings, ConfigError> {
        let file = Self::read_file_config(cli)?;
        let database = load_database(
            lookup("DATABASE_URL"),
            lookup("DATABASE_URL_FILE"),
            file.database.url,
        )?;
        let database_max_connections = load_max_connections(
            cli.database_max_connections,
            lookup("DATABASE_MAX_CONNECTIONS"),
            file.database.max_connections,
        )?;
        Ok(DatabaseSettings {
            database,
            database_max_connections,
        })
    }

    /// The attribution window alone, for maintenance that has no storage or public settings.
    pub fn load_attribution_days(
        cli: &Cli,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<u32, ConfigError> {
        let file = Self::read_file_config(cli)?;
        access::load_attribution_days(cli, &file.access, &lookup)
    }

    /// What `policy apply` stores: whether virus scans are required, and how often again.
    pub fn load_scan_policy(
        cli: &Cli,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<(bool, i32), ConfigError> {
        const VIRUS: &str = "scan: set SCAN_VIRUS or [scan].virus to required or off";
        const DAYS: &str = "scan: SCAN_RESCAN_DAYS or [scan].rescan_days must be between 1 and 30";
        let file = Self::read_file_config(cli)?.scan;
        let virus = match lookup("SCAN_VIRUS").or(file.virus).as_deref() {
            Some("required") => true,
            Some("off") => false,
            _ => return Err(ConfigError(VIRUS)),
        };
        let days = access::number(None, lookup("SCAN_RESCAN_DAYS"), file.rescan_days, 7, DAYS)?;
        if !(1..=30).contains(&days) {
            return Err(ConfigError(DAYS));
        }
        Ok((virus, days as i32))
    }

    /// The NSFW policy `policy apply` stores; its revision is assigned then.
    pub fn load_nsfw_policy(
        cli: &Cli,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<nsfw::Policy, ConfigError> {
        const MODE: &str = "scan: SCAN_NSFW or [scan].nsfw must be off, detect or reject";
        const THRESHOLD: &str =
            "scan: SCAN_NSFW_THRESHOLD or [scan].nsfw_threshold must be between 0.01 and 1";
        const SECONDS: &str =
            "scan: SCAN_NSFW_FRAME_SECONDS or [scan].nsfw_frame_seconds must be between 1 and 600";
        const FRAMES: &str =
            "scan: SCAN_NSFW_MAX_FRAMES or [scan].nsfw_max_frames must be between 4 and 600";
        const BYTES: &str =
            "scan: SCAN_NSFW_MAX_BYTES or [scan].nsfw_max_bytes must be a positive integer";
        let file = Self::read_file_config(cli)?.scan;
        let mode = match lookup("SCAN_NSFW").or(file.nsfw).as_deref() {
            None | Some("off") => nsfw::Mode::Off,
            Some("detect") => nsfw::Mode::Detect,
            Some("reject") => nsfw::Mode::Reject,
            Some(_) => return Err(ConfigError(MODE)),
        };
        let threshold = match lookup("SCAN_NSFW_THRESHOLD") {
            Some(raw) => raw.parse().map_err(|_| ConfigError(THRESHOLD))?,
            None => file.nsfw_threshold.unwrap_or(0.8),
        };
        // NaN is in no range.
        if !(0.01..=1.0).contains(&threshold) {
            return Err(ConfigError(THRESHOLD));
        }
        let count = |name, file, default, least, guidance| {
            let value = access::number(None, lookup(name), file, default, guidance)?;
            if !(least..=600).contains(&value) {
                return Err(ConfigError(guidance));
            }
            Ok(value)
        };
        let sampling = Sampling {
            seconds: count(
                "SCAN_NSFW_FRAME_SECONDS",
                file.nsfw_frame_seconds,
                5,
                1,
                SECONDS,
            )?,
            // A picture with alpha takes two, and an APNG can have a default picture too.
            max_frames: count("SCAN_NSFW_MAX_FRAMES", file.nsfw_max_frames, 120, 4, FRAMES)?,
        };
        let max_bytes = match lookup("SCAN_NSFW_MAX_BYTES") {
            Some(raw) => public::parse_u64(&raw, BYTES)?,
            None => file.nsfw_max_bytes.unwrap_or(96 << 20),
        };
        if max_bytes == 0 || max_bytes > i64::MAX as u64 {
            return Err(ConfigError(BYTES));
        }
        Ok(nsfw::Policy {
            revision: 0,
            mode,
            threshold,
            sampling,
            max_bytes,
        })
    }

    pub fn load(cli: &Cli, lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let file = Self::read_file_config(cli)?;

        let public_bind = parse_bind(
            cli.public_bind
                .clone()
                .or_else(|| lookup("PUBLIC_BIND"))
                .or(file.server.public_bind)
                .as_deref()
                .unwrap_or("127.0.0.1:8080"),
            "public_bind: use an IP address and a nonzero port",
        )?;
        let admin_bind = parse_bind(
            cli.admin_bind
                .clone()
                .or_else(|| lookup("ADMIN_BIND"))
                .or(file.server.admin_bind)
                .as_deref()
                .unwrap_or("127.0.0.1:8082"),
            "admin_bind: use an IP address and a nonzero port",
        )?;

        let (public_ip, admin_ip) = (public_bind.ip(), admin_bind.ip());
        if public_bind.port() == admin_bind.port()
            && (public_ip == admin_ip || public_ip.is_unspecified() || admin_ip.is_unspecified())
        {
            return Err(ConfigError(
                "public_bind and admin_bind overlap; choose distinct ports or non-overlapping addresses",
            ));
        }

        let server_drain = load_range_duration(
            cli.server_drain_seconds,
            lookup("SERVER_DRAIN_SECONDS"),
            file.server.drain_seconds,
            120,
            10,
            3600,
            "server: SERVER_DRAIN_SECONDS must be between 10 and 3600",
        )?;
        let metrics_token = load_metrics_token(
            lookup("METRICS_TOKEN"),
            lookup("METRICS_TOKEN_FILE"),
            file.server.metrics_token,
        )?;

        let database = load_database(
            lookup("DATABASE_URL"),
            lookup("DATABASE_URL_FILE"),
            file.database.url,
        )?;
        let database_max_connections = load_max_connections(
            cli.database_max_connections,
            lookup("DATABASE_MAX_CONNECTIONS"),
            file.database.max_connections,
        )?;
        let public = public::load_public(cli, file.public, file.storage, &lookup)?;
        let access =
            access::load_access(cli, file.access, &lookup, &public.origin, public.max_bytes)?;
        let fetch = fetch::load_fetch(cli, file.fetch, &lookup, public.max_bytes)?;
        let media_sandbox_socket = cli
            .media_sandbox_socket
            .clone()
            .or_else(|| lookup("MEDIA_SANDBOX_SOCKET"))
            .or(file.media.sandbox_socket)
            .map(|raw| {
                if raw.is_empty() || raw.chars().any(char::is_control) {
                    return Err(ConfigError(
                        "media: sandbox_socket must be a non-empty valid path",
                    ));
                }
                Ok(PathBuf::from(raw))
            })
            .transpose()?;
        const MEDIA_BYTES: &str = "media: MEDIA_MAX_INPUT_BYTES must be a positive integer";
        let media_max_input_bytes = match lookup("MEDIA_MAX_INPUT_BYTES") {
            Some(raw) => public::parse_u64(&raw, MEDIA_BYTES)?,
            // The sidecar takes no more, and scratch may be in memory there.
            None if media_sandbox_socket.is_some() => SIDECAR_DEFAULT_MAX_INPUT,
            None => public.max_bytes,
        };
        if media_max_input_bytes == 0 {
            return Err(ConfigError(MEDIA_BYTES));
        }
        let scan_nsfw_per_frame = load_scan_nsfw_per_frame(cli, &file.scan, &lookup)?;
        let scan_nsfw_decode = load_scan_nsfw_decode(cli, &file.scan, &lookup)?;
        let scan_nsfw_decoders = load_scan_nsfw_decoders(cli, &file.scan, &lookup)?;
        let scan_nsfw_uploads = load_scan_nsfw_uploads(cli, &file.scan, &lookup)?;
        let scan_nsfw_scorer_socket = load_socket(
            cli.scan_nsfw_scorer_socket.clone(),
            lookup("SCAN_NSFW_SCORER_SOCKET"),
            file.scan.nsfw_scorer_socket,
            "scan: nsfw_scorer_socket must be a non-empty valid path",
        )?;
        let scan_nsfw_frames_socket = load_socket(
            cli.scan_nsfw_frames_socket.clone(),
            lookup("SCAN_NSFW_FRAMES_SOCKET"),
            file.scan.nsfw_frames_socket,
            "scan: nsfw_frames_socket must be a non-empty valid path",
        )?;
        let scan_clamd_socket = load_socket(
            cli.scan_clamd_socket.clone(),
            lookup("SCAN_CLAMD_SOCKET"),
            file.scan.clamd_socket,
            "scan: clamd_socket must be a non-empty valid path",
        )?;
        let scan_max_bytes = load_scan_max_bytes(lookup("SCAN_MAX_BYTES"), file.scan.max_bytes)?;
        let scan_wait = load_range_duration(
            cli.scan_wait_seconds,
            lookup("SCAN_WAIT_SECONDS"),
            file.scan.wait_seconds,
            300,
            30,
            3600,
            "scan: SCAN_WAIT_SECONDS must be between 30 and 3600",
        )?;
        let scan_uploads = load_range_usize(
            cli.scan_uploads,
            lookup("SCAN_UPLOADS"),
            file.scan.uploads,
            4,
            1,
            16,
            "scan: SCAN_UPLOADS must be between 1 and 16",
        )?;
        if scan_clamd_socket.is_some() && public.max_bytes > scan_max_bytes {
            return Err(ConfigError(
                "scan: public max_bytes must not exceed scan max_bytes",
            ));
        }
        Ok(Self {
            public_bind,
            admin_bind,
            server_drain,
            metrics_token,
            database,
            database_max_connections,
            public,
            access,
            fetch,
            media_sandbox_socket,
            media_max_input_bytes,
            scan_clamd_socket,
            scan_max_bytes,
            scan_wait,
            scan_uploads,
            scan_nsfw_scorer_socket,
            scan_nsfw_frames_socket,
            scan_nsfw_per_frame,
            scan_nsfw_decode,
            scan_nsfw_decoders,
            scan_nsfw_uploads,
            expired_link_days: load_expired_link_days(cli, &file.maintenance, &lookup)?,
        })
    }
}

fn load_socket(
    cli: Option<String>,
    env: Option<String>,
    file: Option<String>,
    guidance: &'static str,
) -> Result<Option<PathBuf>, ConfigError> {
    cli.or(env)
        .or(file)
        .map(|raw| {
            if raw.is_empty() || raw.chars().any(char::is_control) {
                return Err(ConfigError(guidance));
            }
            Ok(PathBuf::from(raw))
        })
        .transpose()
}

fn load_expired_link_days(
    cli: &Cli,
    file: &MaintenanceFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<u32, ConfigError> {
    const GUIDANCE: &str = "maintenance: expired_link_days must be between 1 and 3650";
    let days = access::number(
        cli.maintenance_expired_link_days,
        lookup("MAINTENANCE_EXPIRED_LINK_DAYS"),
        file.expired_link_days,
        30,
        GUIDANCE,
    )?;
    if !EXPIRED_LINK_DAYS.contains(&days) {
        return Err(ConfigError(GUIDANCE));
    }
    Ok(days)
}

fn load_range_duration(
    cli: Option<u32>,
    env: Option<String>,
    file: Option<u32>,
    default: u32,
    min: u32,
    max: u32,
    guidance: &'static str,
) -> Result<Duration, ConfigError> {
    let seconds = access::number(cli, env, file, default, guidance)?;
    if !(min..=max).contains(&seconds) {
        return Err(ConfigError(guidance));
    }
    Ok(Duration::from_secs(seconds.into()))
}

fn load_range_usize(
    cli: Option<u32>,
    env: Option<String>,
    file: Option<u32>,
    default: u32,
    min: u32,
    max: u32,
    guidance: &'static str,
) -> Result<usize, ConfigError> {
    let count = access::number(cli, env, file, default, guidance)?;
    if !(min..=max).contains(&count) {
        return Err(ConfigError(guidance));
    }
    Ok(count as usize)
}

fn load_scan_nsfw_per_frame(
    cli: &Cli,
    file: &ScanFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Duration, ConfigError> {
    const GUIDANCE: &str = "scan: SCAN_NSFW_SCORE_SECONDS must be between 1 and 300";
    let seconds = access::number(
        cli.scan_nsfw_score_seconds,
        lookup("SCAN_NSFW_SCORE_SECONDS"),
        file.nsfw_score_seconds,
        10,
        GUIDANCE,
    )?;
    if !(1..=300).contains(&seconds) {
        return Err(ConfigError(GUIDANCE));
    }
    Ok(Duration::from_secs(seconds.into()))
}

fn load_scan_nsfw_decode(
    cli: &Cli,
    file: &ScanFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Duration, ConfigError> {
    const GUIDANCE: &str = "scan: SCAN_NSFW_DECODE_SECONDS must be between 5 and 600";
    let seconds = access::number(
        cli.scan_nsfw_decode_seconds,
        lookup("SCAN_NSFW_DECODE_SECONDS"),
        file.nsfw_decode_seconds,
        120,
        GUIDANCE,
    )?;
    if !(5..=600).contains(&seconds) {
        return Err(ConfigError(GUIDANCE));
    }
    Ok(Duration::from_secs(seconds.into()))
}

fn load_scan_nsfw_decoders(
    cli: &Cli,
    file: &ScanFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<usize, ConfigError> {
    const GUIDANCE: &str = "scan: SCAN_NSFW_DECODERS must be between 1 and 4";
    let decoders = access::number(
        cli.scan_nsfw_decoders,
        lookup("SCAN_NSFW_DECODERS"),
        file.nsfw_decoders,
        1,
        GUIDANCE,
    )?;
    if !(1..=4).contains(&decoders) {
        return Err(ConfigError(GUIDANCE));
    }
    Ok(decoders as usize)
}

fn load_scan_nsfw_uploads(
    cli: &Cli,
    file: &ScanFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<usize, ConfigError> {
    const GUIDANCE: &str = "scan: SCAN_NSFW_UPLOADS must be between 1 and 16";
    let uploads = access::number(
        cli.scan_nsfw_uploads,
        lookup("SCAN_NSFW_UPLOADS"),
        file.nsfw_uploads,
        4,
        GUIDANCE,
    )?;
    if !(1..=16).contains(&uploads) {
        return Err(ConfigError(GUIDANCE));
    }
    Ok(uploads as usize)
}

fn load_scan_max_bytes(env: Option<String>, file: Option<u64>) -> Result<u64, ConfigError> {
    // ClamAV silently lowers a larger MaxFileSize to this.
    const LARGEST: u64 = 2_147_483_645;
    const GUIDANCE: &str = "scan: max_bytes must be a positive integer";
    let value = match env {
        Some(raw) => public::parse_u64(&raw, GUIDANCE)?,
        None => file.unwrap_or(public::DEFAULT_MAX_BYTES),
    };
    if value == 0 {
        return Err(ConfigError(GUIDANCE));
    }
    if value > LARGEST {
        return Err(ConfigError(
            "scan: max_bytes must be at most 2147483645, the largest file ClamAV scans",
        ));
    }
    Ok(value)
}

pub(super) fn read_secret_file(
    path: &str,
    too_big_msg: &'static str,
    unreadable_msg: &'static str,
    invalid_msg: &'static str,
) -> Result<String, ConfigError> {
    const MAX_BYTES: usize = 8192;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes))
        .map_err(|_| ConfigError(unreadable_msg))?;
    if bytes.len() > MAX_BYTES {
        return Err(ConfigError(too_big_msg));
    }
    if bytes.pop_if(|byte| *byte == b'\n').is_some() {
        bytes.pop_if(|byte| *byte == b'\r');
    }
    String::from_utf8(bytes).map_err(|_| ConfigError(invalid_msg))
}

fn load_metrics_token(
    direct: Option<String>,
    file: Option<String>,
    fallback: Option<String>,
) -> Result<Option<StaffSecret>, ConfigError> {
    const GUIDANCE: &str =
        "metrics: token must be 32 to 256 printable non-whitespace ASCII characters";
    let token = match (direct, file) {
        (Some(_), Some(_)) => {
            return Err(ConfigError(
                "metrics: set only one of METRICS_TOKEN and METRICS_TOKEN_FILE",
            ));
        }
        (Some(raw), None) => Some(raw),
        (None, Some(path)) => Some(read_secret_file(
            &path,
            "metrics: METRICS_TOKEN_FILE exceeds 8192 bytes",
            "metrics: provide a readable METRICS_TOKEN_FILE",
            GUIDANCE,
        )?),
        (None, None) => fallback,
    };
    let Some(token) = token else {
        return Ok(None);
    };
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ConfigError(GUIDANCE));
    }
    Ok(Some(StaffSecret::new(token)))
}

fn load_database(
    direct: Option<String>,
    file: Option<String>,
    fallback: Option<String>,
) -> Result<PgConnectOptions, ConfigError> {
    const INVALID_URI: ConfigError = ConfigError("database: provide a valid PostgreSQL URI");
    let uri = match (direct, file) {
        (Some(_), Some(_)) => {
            return Err(ConfigError(
                "database: set only one of DATABASE_URL and DATABASE_URL_FILE",
            ));
        }
        (Some(uri), None) => uri,
        (None, Some(path)) => read_secret_file(
            &path,
            "database: DATABASE_URL_FILE exceeds 8192 bytes",
            "database: provide a readable DATABASE_URL_FILE",
            INVALID_URI.0,
        )?,
        (None, None) => fallback.ok_or(ConfigError(
            "database: set DATABASE_URL, DATABASE_URL_FILE, or [database].url",
        ))?,
    };
    if uri.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || uri.match_indices('%').any(|(index, _)| {
            !uri.as_bytes()
                .get(index + 1..index + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        })
        || !["postgres://", "postgresql://"]
            .iter()
            .any(|scheme| uri.starts_with(scheme))
    {
        return Err(INVALID_URI);
    }
    uri.parse().map_err(|_| INVALID_URI)
}

fn load_max_connections(
    cli: Option<u32>,
    env: Option<String>,
    file: Option<u32>,
) -> Result<u32, ConfigError> {
    const GUIDANCE: &str = "database: max_connections must be between 1 and 4096";
    let value = match (cli, env) {
        (Some(v), _) => v,
        (None, Some(raw)) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ConfigError(GUIDANCE));
            }
            raw.parse().map_err(|_| ConfigError(GUIDANCE))?
        }
        (None, None) => file.unwrap_or(crate::db::DEFAULT_MAX_CONNECTIONS),
    };
    if !(1..=4096).contains(&value) {
        return Err(ConfigError(GUIDANCE));
    }
    Ok(value)
}

fn parse_bind(value: &str, guidance: &'static str) -> Result<SocketAddr, ConfigError> {
    let addr: SocketAddr = value.parse().map_err(|_| ConfigError(guidance))?;
    if addr.port() == 0 {
        return Err(ConfigError(guidance));
    }
    Ok(match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |ip| SocketAddr::from((ip, v6.port()))),
        SocketAddr::V4(_) => addr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    use clap::Parser;

    fn load(
        path: &Path,
        args: &[&str],
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Settings, ConfigError> {
        let cli = Cli::try_parse_from(
            ["0x0", "--config", path.to_str().unwrap()]
                .into_iter()
                .chain(args.iter().copied()),
        )
        .unwrap();
        Settings::load(&cli, lookup)
    }

    fn fixture_database(key: &str) -> Option<String> {
        (key == "DATABASE_URL").then(|| "postgres://user:fixture@127.0.0.1:1/db".into())
    }

    #[test]
    fn settings_debug_redacts_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "[database]\nurl = \"postgres://user:sentinel-secret@127.0.0.1:1/db\"\n",
        )
        .unwrap();
        let settings = load(&path, &["check"], |_| None).unwrap();
        let debug = format!("{settings:?}");
        assert!(!debug.contains("sentinel-secret"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn precedence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "[server]\npublic_bind = \"127.0.0.1:9010\"\n").unwrap();
        let settings = load(
            &path,
            &["--public-bind", "127.0.0.1:9030", "check"],
            |key| match key {
                "PUBLIC_BIND" => Some("invalid".into()),
                _ => fixture_database(key),
            },
        )
        .unwrap();
        assert_eq!(settings.public_bind.to_string(), "127.0.0.1:9030");
        let without_cli = load(&path, &["check"], |key| match key {
            "PUBLIC_BIND" => Some("127.0.0.1:9020".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(without_cli.public_bind.to_string(), "127.0.0.1:9020");
        let file_only = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(file_only.public_bind.to_string(), "127.0.0.1:9010");
        fs::write(&path, "").unwrap();
        let defaults = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(defaults.public_bind.to_string(), "127.0.0.1:8080");
        assert_eq!(defaults.admin_bind.to_string(), "127.0.0.1:8082");
    }

    #[test]
    fn global_flags_on_either_side_of_subcommand() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let flags = [
            "--config",
            path.to_str().unwrap(),
            "--public-bind",
            "127.0.0.1:9030",
            "--admin-bind",
            "127.0.0.1:9031",
        ];
        let before =
            Cli::try_parse_from(["0x0"].into_iter().chain(flags).chain(["check"])).unwrap();
        let after = Cli::try_parse_from(["0x0", "check"].into_iter().chain(flags)).unwrap();
        let lookup = |key: &str| match key {
            "PUBLIC_BIND" | "ADMIN_BIND" => Some("invalid".into()),
            _ => fixture_database(key),
        };
        let before = Settings::load(&before, lookup).unwrap();
        let after = Settings::load(&after, lookup).unwrap();
        assert_eq!(before.public_bind, after.public_bind);
        assert_eq!(before.admin_bind, after.admin_bind);
        assert_eq!(after.public_bind.to_string(), "127.0.0.1:9030");
        assert_eq!(after.admin_bind.to_string(), "127.0.0.1:9031");
    }

    #[test]
    fn reject_invalid_winner_and_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "[server]\npublic_bind = \"127.0.0.1:9010\"\n").unwrap();
        let invalid_winner = load(&path, &["check"], |key| match key {
            "PUBLIC_BIND" => Some("invalid-bind-sentinel".into()),
            _ => fixture_database(key),
        });
        assert!(invalid_winner.is_err());
        let message = invalid_winner.unwrap_err().to_string();
        assert!(message.contains("public_bind"));
        assert!(!message.contains("invalid-bind-sentinel"));
        let empty_winner = load(&path, &["check"], |key| match key {
            "PUBLIC_BIND" => Some(String::new()),
            _ => fixture_database(key),
        });
        assert!(empty_winner.is_err());
        let binds = |public, admin| {
            load(
                &path,
                &["check", "--public-bind", public, "--admin-bind", admin],
                fixture_database,
            )
        };
        let same_socket = binds("127.0.0.1:8080", "127.0.0.1:8080");
        assert!(same_socket.is_err());
        let mapped_overlap = binds("[::ffff:127.0.0.1]:8080", "127.0.0.1:8080");
        assert!(mapped_overlap.is_err());
        let wildcard_overlap = binds("[::]:8080", "127.0.0.1:8080");
        assert!(wildcard_overlap.is_err());
        let compose_binds = binds("0.0.0.0:8080", "0.0.0.0:8082");
        assert!(compose_binds.is_ok());
        let ipv6 = binds("[::1]:8080", "[::1]:8082").unwrap();
        assert_eq!(ipv6.public_bind.to_string(), "[::1]:8080");
        assert_eq!(ipv6.admin_bind.to_string(), "[::1]:8082");
        assert!(binds("127.0.0.1:0", "127.0.0.1:8082").is_err());
        assert!(binds("127.0.0.1:8080", "127.0.0.1:0").is_err());
        fs::write(&path, "[server]\nunknown = \"sentinel\"\n").unwrap();
        let unknown_toml_key = load(&path, &["check"], fixture_database);
        assert!(unknown_toml_key.is_err());
        let explicit_missing_file = load(
            &dir.path().join("missing.toml"),
            &["check"],
            fixture_database,
        );
        assert!(explicit_missing_file.is_err());
    }

    #[test]
    fn public_config_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let defaults = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(defaults.public.origin, "http://127.0.0.1:8080");
        assert!(!defaults.public.ui);
        assert_eq!(defaults.public.max_bytes, 536_870_912);
        assert_eq!(
            defaults.public.retention,
            zero_host::retention::Retention::Dynamic {
                min_days: 30,
                max_days: 365,
            }
        );
        match &defaults.public.storage {
            StorageSettings::Local { root, scratch } => {
                assert_eq!(root, Path::new("./data"));
                assert_eq!(scratch, Path::new("./scratch"));
            }
            StorageSettings::S3 { .. } => panic!("default storage must be local"),
        }

        fs::write(
            &path,
            "[public]\norigin = \"https://toml.example/\"\nui = true\nmax_bytes = 1024\nretention = \"fixed\"\nfixed_days = 7\n[storage]\nroot = \"/tmp/toml-data\"\nscratch = \"/tmp/toml-scratch\"\n",
        )
        .unwrap();
        let from_toml = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(from_toml.public.origin, "https://toml.example");
        assert!(from_toml.public.ui);
        assert_eq!(from_toml.public.max_bytes, 1024);
        assert_eq!(
            from_toml.public.retention,
            zero_host::retention::Retention::Fixed { days: 7 }
        );

        // Env switching retention mode to dynamic ignores TOML fixed_days.
        let env_dynamic_default = load(&path, &["check"], |key| match key {
            "PUBLIC_RETENTION" => Some("dynamic".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(
            env_dynamic_default.public.retention,
            zero_host::retention::Retention::Dynamic {
                min_days: 30,
                max_days: 365,
            }
        );

        let from_env = load(&path, &["check"], |key| match key {
            "PUBLIC_ORIGIN" => Some("https://env.example:8443/".into()),
            "PUBLIC_UI" => Some("true".into()),
            "PUBLIC_MAX_BYTES" => Some("2048".into()),
            "PUBLIC_RETENTION" => Some("dynamic".into()),
            "PUBLIC_MIN_DAYS" => Some("5".into()),
            "PUBLIC_MAX_DAYS" => Some("15".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(
            from_env.public.retention,
            zero_host::retention::Retention::Dynamic {
                min_days: 5,
                max_days: 15,
            }
        );

        // Same-tier conflict is still rejected even when overriding a lower-tier mode.
        let same_tier_conflict = load(&path, &["check"], |key| match key {
            "PUBLIC_RETENTION" => Some("dynamic".into()),
            "PUBLIC_FIXED_DAYS" => Some("14".into()),
            _ => fixture_database(key),
        });
        assert!(same_tier_conflict.is_err());

        // Switching backend from TOML local to env s3 ignores TOML root; CLI can switch back.
        let ak_file = dir.path().join("ak");
        let sk_file = dir.path().join("sk");
        fs::write(&ak_file, "ak-fixture\n").unwrap();
        fs::write(&sk_file, "sk-fixture\n").unwrap();
        let env_s3 = load(&path, &["check"], |key| match key {
            "STORAGE_BACKEND" => Some("s3".into()),
            "STORAGE_BUCKET" => Some("env-bucket".into()),
            "STORAGE_ENDPOINT" => Some("https://s3.env.example".into()),
            "STORAGE_REGION" => Some("eu-west-1".into()),
            "STORAGE_ACCESS_KEY_FILE" => Some(ak_file.to_str().unwrap().into()),
            "STORAGE_SECRET_KEY_FILE" => Some(sk_file.to_str().unwrap().into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert!(matches!(env_s3.public.storage, StorageSettings::S3 { .. }));

        let cli_local = load(
            &path,
            &["--storage-backend", "local", "check"],
            |key| match key {
                "STORAGE_BACKEND" => Some("s3".into()),
                "STORAGE_BUCKET" => Some("env-bucket".into()),
                "STORAGE_ENDPOINT" => Some("https://s3.env.example".into()),
                "STORAGE_REGION" => Some("eu-west-1".into()),
                "STORAGE_ACCESS_KEY_FILE" => Some(ak_file.to_str().unwrap().into()),
                "STORAGE_SECRET_KEY_FILE" => Some(sk_file.to_str().unwrap().into()),
                _ => fixture_database(key),
            },
        )
        .unwrap();
        assert!(matches!(
            cli_local.public.storage,
            StorageSettings::Local { .. }
        ));

        let cli_s3 = load(
            &path,
            &[
                "--storage-backend",
                "s3",
                "--storage-bucket",
                "cli-bucket",
                "--storage-endpoint",
                "https://s3.cli.example",
                "--storage-region",
                "us-west-2",
                "check",
            ],
            |key| match key {
                "STORAGE_BACKEND" => Some("s3".into()),
                "STORAGE_BUCKET" => Some("env-bucket".into()),
                "STORAGE_ENDPOINT" => Some("http://insecure.example".into()),
                "STORAGE_REGION" => Some("eu-west-1".into()),
                "STORAGE_ACCESS_KEY_FILE" => Some(ak_file.to_str().unwrap().into()),
                "STORAGE_SECRET_KEY_FILE" => Some(sk_file.to_str().unwrap().into()),
                _ => fixture_database(key),
            },
        )
        .unwrap();
        match &cli_s3.public.storage {
            StorageSettings::S3 {
                bucket,
                endpoint,
                region,
                ..
            } => {
                assert_eq!(bucket, "cli-bucket");
                assert_eq!(endpoint, "https://s3.cli.example");
                assert_eq!(region, "us-west-2");
            }
            StorageSettings::Local { .. } => panic!("expected s3"),
        }

        let from_env_clean = load(&path, &["check"], |key| match key {
            "PUBLIC_ORIGIN" => Some("https://env.example:8443/".into()),
            "PUBLIC_UI" => Some("true".into()),
            "PUBLIC_MAX_BYTES" => Some("2048".into()),
            "PUBLIC_RETENTION" => Some("fixed".into()),
            "PUBLIC_FIXED_DAYS" => Some("14".into()),
            "STORAGE_ROOT" => Some("/tmp/env-data".into()),
            "STORAGE_SCRATCH" => Some("/tmp/env-scratch".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(from_env_clean.public.origin, "https://env.example:8443");
        assert!(from_env_clean.public.ui);
        assert_eq!(from_env_clean.public.max_bytes, 2048);
        assert_eq!(
            from_env_clean.public.retention,
            zero_host::retention::Retention::Fixed { days: 14 }
        );

        let cli = Cli::try_parse_from([
            "0x0",
            "--config",
            path.to_str().unwrap(),
            "--public-origin",
            "http://[::1]:8080/",
            "--public-ui",
            "false",
            "--public-max-bytes",
            "4096",
            "--public-retention",
            "fixed",
            "--public-fixed-days",
            "21",
            "--storage-root",
            "/tmp/cli-data",
            "--storage-scratch",
            "/tmp/cli-scratch",
            "check",
        ])
        .unwrap();
        let from_cli = Settings::load(&cli, |key| match key {
            "PUBLIC_ORIGIN" => Some("ftp://invalid".into()),
            "PUBLIC_UI" => Some("invalid".into()),
            "PUBLIC_MAX_BYTES" => Some("0".into()),
            "PUBLIC_RETENTION" => Some("invalid".into()),
            "PUBLIC_FIXED_DAYS" => Some("0".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(from_cli.public.origin, "http://[::1]:8080");
        assert!(!from_cli.public.ui);
        assert_eq!(from_cli.public.max_bytes, 4096);
        assert_eq!(
            from_cli.public.retention,
            zero_host::retention::Retention::Fixed { days: 21 }
        );
        match &from_cli.public.storage {
            StorageSettings::Local { scratch, .. } | StorageSettings::S3 { scratch, .. } => {
                assert_eq!(scratch, Path::new("/tmp/cli-scratch"));
            }
        }
    }

    #[test]
    fn scan_nsfw_score_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let per_frame = |args: &[&str], value: Option<&str>| {
            load(&path, args, |key| match key {
                "SCAN_NSFW_SCORE_SECONDS" => value.map(str::to_owned),
                _ => fixture_database(key),
            })
            .map(|settings| settings.scan_nsfw_per_frame.as_secs())
            .map_err(|error| error.to_string())
        };
        assert_eq!(per_frame(&["check"], None), Ok(10));
        assert_eq!(per_frame(&["check"], Some("1")), Ok(1));
        assert_eq!(per_frame(&["check"], Some("300")), Ok(300));
        for bad in ["0", "301", "", "-1", "5s"] {
            assert_eq!(
                per_frame(&["check"], Some(bad)),
                Err("scan: SCAN_NSFW_SCORE_SECONDS must be between 1 and 300".to_owned()),
                "{bad}"
            );
        }
        fs::write(&path, "[scan]\nnsfw_score_seconds = 20\n").unwrap();
        assert_eq!(per_frame(&["check"], None), Ok(20));
        assert_eq!(per_frame(&["check"], Some("30")), Ok(30));
        let flag = ["--scan-nsfw-score-seconds", "40", "check"];
        assert_eq!(per_frame(&flag, Some("30")), Ok(40));
    }

    #[test]
    fn scan_nsfw_decode_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let limit = |args: &[&str], value: Option<&str>| {
            load(&path, args, |key| match key {
                "SCAN_NSFW_DECODE_SECONDS" => value.map(str::to_owned),
                _ => fixture_database(key),
            })
            .map(|settings| settings.scan_nsfw_decode.as_secs())
            .map_err(|error| error.to_string())
        };
        assert_eq!(limit(&["check"], None), Ok(120));
        assert_eq!(limit(&["check"], Some("5")), Ok(5));
        assert_eq!(limit(&["check"], Some("600")), Ok(600));
        for bad in ["4", "601", "", "-1", "1m"] {
            assert_eq!(
                limit(&["check"], Some(bad)),
                Err("scan: SCAN_NSFW_DECODE_SECONDS must be between 5 and 600".to_owned()),
                "{bad}"
            );
        }
        fs::write(&path, "[scan]\nnsfw_decode_seconds = 20\n").unwrap();
        assert_eq!(limit(&["check"], None), Ok(20));
        assert_eq!(limit(&["check"], Some("30")), Ok(30));
        let flag = ["--scan-nsfw-decode-seconds", "40", "check"];
        assert_eq!(limit(&flag, Some("30")), Ok(40));
    }

    #[test]
    fn scan_nsfw_decoders() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let decoders = |value: Option<&str>| {
            load(&path, &["check"], |key| match key {
                "SCAN_NSFW_DECODERS" => value.map(str::to_owned),
                _ => fixture_database(key),
            })
            .map(|settings| settings.scan_nsfw_decoders)
            .map_err(|error| error.to_string())
        };
        assert_eq!(decoders(None), Ok(1));
        assert_eq!(decoders(Some("4")), Ok(4));
        for bad in ["0", "5", "", "two"] {
            assert_eq!(
                decoders(Some(bad)),
                Err("scan: SCAN_NSFW_DECODERS must be between 1 and 4".to_owned()),
                "{bad}"
            );
        }
        fs::write(&path, "[scan]\nnsfw_decoders = 2\n").unwrap();
        assert_eq!(decoders(None), Ok(2));
    }

    #[test]
    fn media_max_input_bytes_follows_the_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let largest = |bytes: Option<&str>, socket: Option<&str>| {
            load(&path, &["check"], |key| match key {
                "MEDIA_MAX_INPUT_BYTES" => bytes.map(str::to_owned),
                "MEDIA_SANDBOX_SOCKET" => socket.map(str::to_owned),
                _ => fixture_database(key),
            })
            .map(|settings| settings.media_max_input_bytes)
            .ok()
        };
        let socket = Some("/run/media.sock");
        assert_eq!(largest(None, None), Some(512 << 20));
        assert_eq!(largest(None, socket), Some(96 << 20));
        assert_eq!(largest(Some("5"), socket), Some(5));
        assert_eq!(largest(Some("0"), socket), None);
    }

    #[test]
    fn scan_nsfw_uploads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let uploads = |value: Option<&str>| {
            load(&path, &["check"], |key| match key {
                "SCAN_NSFW_UPLOADS" => value.map(str::to_owned),
                _ => fixture_database(key),
            })
            .map(|settings| settings.scan_nsfw_uploads)
            .map_err(|error| error.to_string())
        };
        assert_eq!(uploads(None), Ok(4));
        assert_eq!(uploads(Some("1")), Ok(1));
        assert_eq!(uploads(Some("16")), Ok(16));
        for bad in ["0", "17", "", "two"] {
            assert_eq!(
                uploads(Some(bad)),
                Err("scan: SCAN_NSFW_UPLOADS must be between 1 and 16".to_owned()),
                "{bad}"
            );
        }
        fs::write(&path, "[scan]\nnsfw_uploads = 2\n").unwrap();
        assert_eq!(uploads(None), Ok(2));
    }

    #[test]
    fn import_arguments() {
        let parse = |extra: &[&str]| {
            let args = ["0x0", "import", "--rows", "files.csv", "--files", "up"];
            Cli::try_parse_from(args.iter().chain(extra)).map(|cli| cli.command)
        };
        assert!(parse(&[]).is_err());
        for bad in ["0", "8388609", "", "-1", "8G"] {
            assert!(parse(&["--source-max-mib", bad]).is_err(), "{bad}");
        }
        for good in ["1", "8388608"] {
            assert!(parse(&["--source-max-mib", good]).is_ok(), "{good}");
        }
        let extra = [
            "--source-max-mib",
            "8192",
            "--exclude",
            "a",
            "--exclude",
            "row:1",
        ];
        let Ok(Command::Import { exclude, apply, .. }) = parse(&extra) else {
            panic!("not an import");
        };
        assert_eq!((exclude, apply), (vec!["a".into(), "row:1".into()], false));
    }

    #[test]
    fn scan_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let defaults = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(defaults.scan_clamd_socket, None);
        assert_eq!(defaults.scan_max_bytes, 536_870_912);

        fs::write(
            &path,
            "[scan]\nclamd_socket = \"/toml.sock\"\nmax_bytes = 536870913\n",
        )
        .unwrap();
        let toml = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(toml.scan_clamd_socket, Some("/toml.sock".into()));
        assert_eq!(toml.scan_max_bytes, 536_870_913);
        let env = |key: &str| match key {
            "SCAN_CLAMD_SOCKET" => Some("/env.sock".into()),
            "SCAN_MAX_BYTES" => Some("1000".into()),
            "PUBLIC_MAX_BYTES" => Some("1000".into()),
            _ => fixture_database(key),
        };
        let from_env = load(&path, &["check"], env).unwrap();
        assert_eq!(from_env.scan_clamd_socket, Some("/env.sock".into()));
        assert_eq!(from_env.scan_max_bytes, 1000);
        let cli = load(&path, &["--scan-clamd-socket", "/cli.sock", "check"], env).unwrap();
        assert_eq!(cli.scan_clamd_socket, Some("/cli.sock".into()));

        fs::write(&path, "").unwrap();
        let load_with = |vars: &[(&str, &str)]| {
            load(&path, &["check"], |key| {
                vars.iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| (*value).to_string())
                    .or_else(|| fixture_database(key))
            })
        };
        let socket = ("SCAN_CLAMD_SOCKET", "/clamd.sock");
        let above = ("PUBLIC_MAX_BYTES", "536870913");
        let mismatch = "scan: public max_bytes must not exceed scan max_bytes";
        let message = |vars: &[(&str, &str)]| load_with(vars).unwrap_err().to_string();
        assert_eq!(message(&[socket, above]), mismatch);
        // Without a scanner, its cap limits nothing.
        assert!(load_with(&[above]).is_ok());
        assert_eq!(message(&[socket, ("SCAN_MAX_BYTES", "1")]), mismatch);
        assert!(load_with(&[("SCAN_MAX_BYTES", "2147483645")]).is_ok());
        assert_eq!(
            message(&[("SCAN_MAX_BYTES", "2147483646")]),
            "scan: max_bytes must be at most 2147483645, the largest file ClamAV scans"
        );
        for bad in ["0", "", "-1", "512M"] {
            assert!(load_with(&[("SCAN_MAX_BYTES", bad)]).is_err());
        }
        assert!(load_with(&[("SCAN_CLAMD_SOCKET", "")]).is_err());
    }

    #[test]
    fn public_config_reject_unsafe_origin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        for bad in [
            "http://user@files.example",
            "http://user:pass@files.example",
            "ftp://files.example",
            "https://files.example?a=1",
            "https://files.example#hash",
            "https://files.example/path",
            "https://files.example/\t",
            "https://files.example:0",
            "https://[::1]:bad",
            "https://[::1:8080",
            "https://files.example\\x",
            "https://files.example/%2f",
            "https://999.999.999.999",
            "https://127.1",
            "https://-bad.example",
        ] {
            let result = load(&path, &["check"], |key| match key {
                "PUBLIC_ORIGIN" => Some(bad.into()),
                _ => fixture_database(key),
            });
            assert!(result.is_err(), "expected error for {bad:?}");
        }
        for (input, expected) in [
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            ("https://FILES.Example:8443/", "https://files.example:8443"),
            ("http://[::1]:8080", "http://[::1]:8080"),
            ("https://[2001:DB8::1]:9443/", "https://[2001:db8::1]:9443"),
        ] {
            let settings = load(&path, &["check"], |key| match key {
                "PUBLIC_ORIGIN" => Some(input.into()),
                _ => fixture_database(key),
            })
            .unwrap();
            assert_eq!(settings.public.origin, expected);
        }
    }

    #[test]
    fn public_config_retention_and_storage_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        for vars in [
            &[("PUBLIC_RETENTION", "fixed")][..],
            &[("PUBLIC_RETENTION", "dynamic"), ("PUBLIC_FIXED_DAYS", "1")][..],
            &[
                ("PUBLIC_RETENTION", "fixed"),
                ("PUBLIC_MIN_DAYS", "1"),
                ("PUBLIC_FIXED_DAYS", "2"),
            ][..],
            &[("PUBLIC_RETENTION", "permanent"), ("PUBLIC_MAX_DAYS", "10")][..],
            &[("PUBLIC_RETENTION", "dynamic"), ("PUBLIC_MIN_DAYS", "400")][..],
            &[("PUBLIC_RETENTION", "dynamic"), ("PUBLIC_MIN_DAYS", "0")][..],
            &[
                ("PUBLIC_RETENTION", "dynamic"),
                ("PUBLIC_MAX_DAYS", "4294967295"),
            ][..],
            &[("PUBLIC_RETENTION", "fixed"), ("PUBLIC_FIXED_DAYS", "0")][..],
            &[
                ("PUBLIC_RETENTION", "fixed"),
                ("PUBLIC_FIXED_DAYS", "4294967295"),
            ][..],
            &[("PUBLIC_MAX_BYTES", "0")][..],
            &[("PUBLIC_MAX_BYTES", "9223372036854775808")][..],
            &[("STORAGE_ROOT", "./data"), ("STORAGE_SCRATCH", "data")][..],
            &[
                ("STORAGE_ROOT", "./data"),
                ("STORAGE_SCRATCH", "data/sub/.."),
            ][..],
            &[
                ("STORAGE_ROOT", "./data"),
                ("STORAGE_SCRATCH", "./data/scratch"),
            ][..],
            &[
                ("STORAGE_ROOT", "./data/sub"),
                ("STORAGE_SCRATCH", "./data"),
            ][..],
        ] {
            let res = load(&path, &["check"], |key| {
                vars.iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_string())
                    .or_else(|| fixture_database(key))
            });
            assert!(res.is_err(), "expected error for {vars:?}");
        }

        // Relative path matching equivalent absolute path must be rejected.
        let abs_data = std::env::current_dir().unwrap().join("data");
        let abs_overlap = load(&path, &["check"], |key| match key {
            "STORAGE_ROOT" => Some("./data".into()),
            "STORAGE_SCRATCH" => Some(abs_data.to_str().unwrap().into()),
            _ => fixture_database(key),
        });
        assert!(abs_overlap.is_err());

        // Sibling prefix directories remain allowed.
        let sibling_ok = load(&path, &["check"], |key| match key {
            "STORAGE_ROOT" => Some("./data".into()),
            "STORAGE_SCRATCH" => Some("./data2".into()),
            _ => fixture_database(key),
        });
        assert!(sibling_ok.is_ok());

        // TOML must reject S3 secrets without echoing sentinel values.
        for key in ["access_key", "secret_key"] {
            fs::write(
                &path,
                format!("[storage]\nbackend = \"s3\"\n{key} = \"toml-secret-sentinel\"\n"),
            )
            .unwrap();
            let err = load(&path, &["check"], fixture_database).unwrap_err();
            assert!(!err.to_string().contains("toml-secret-sentinel"));
        }
    }

    #[test]
    fn public_config_store_secrets_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let ak_file = dir.path().join("ak");
        let sk_file = dir.path().join("sk");
        fs::write(&path, "").unwrap();
        fs::write(&ak_file, "ak-sentinel-value\r\n").unwrap();
        fs::write(&sk_file, "sk-sentinel-value\n").unwrap();

        let conflict = load(&path, &["check"], |key| match key {
            "STORAGE_BACKEND" => Some("s3".into()),
            "STORAGE_BUCKET" => Some("private-bucket".into()),
            "STORAGE_ENDPOINT" => Some("https://s3.example".into()),
            "STORAGE_REGION" => Some("us-east-1".into()),
            "STORAGE_ACCESS_KEY" => Some("ak-sentinel-value".into()),
            "STORAGE_ACCESS_KEY_FILE" => Some(ak_file.to_str().unwrap().into()),
            "STORAGE_SECRET_KEY_FILE" => Some(sk_file.to_str().unwrap().into()),
            _ => fixture_database(key),
        });
        assert!(conflict.is_err());
        assert!(
            !conflict
                .unwrap_err()
                .to_string()
                .contains("ak-sentinel-value")
        );

        let local_with_secret = load(&path, &["check"], |key| match key {
            "STORAGE_ACCESS_KEY" => Some("ak-sentinel-value".into()),
            _ => fixture_database(key),
        });
        assert!(local_with_secret.is_err());
        assert!(
            !local_with_secret
                .unwrap_err()
                .to_string()
                .contains("ak-sentinel-value")
        );

        let over_limit = dir.path().join("ak-big");
        fs::write(&over_limit, "x".repeat(8193)).unwrap();
        let big = load(&path, &["check"], |key| match key {
            "STORAGE_BACKEND" => Some("s3".into()),
            "STORAGE_BUCKET" => Some("private-bucket".into()),
            "STORAGE_ENDPOINT" => Some("https://s3.example".into()),
            "STORAGE_REGION" => Some("us-east-1".into()),
            "STORAGE_ACCESS_KEY_FILE" => Some(over_limit.to_str().unwrap().into()),
            "STORAGE_SECRET_KEY_FILE" => Some(sk_file.to_str().unwrap().into()),
            _ => fixture_database(key),
        });
        assert!(big.is_err());

        for loopback in [
            "http://127.0.0.1:9000",
            "http://localhost:9000",
            "http://[::1]:9000",
            "https://s3.example",
        ] {
            let ok = load(&path, &["check"], |key| match key {
                "STORAGE_BACKEND" => Some("s3".into()),
                "STORAGE_BUCKET" => Some("private-bucket".into()),
                "STORAGE_ENDPOINT" => Some(loopback.into()),
                "STORAGE_REGION" => Some("us-east-1".into()),
                "STORAGE_ACCESS_KEY_FILE" => Some(ak_file.to_str().unwrap().into()),
                "STORAGE_SECRET_KEY_FILE" => Some(sk_file.to_str().unwrap().into()),
                _ => fixture_database(key),
            })
            .unwrap();
            let debug = format!("{ok:?}");
            assert!(!debug.contains("ak-sentinel-value"));
            assert!(!debug.contains("sk-sentinel-value"));
            assert!(debug.contains("[REDACTED]"));
        }

        for remote_http in [
            "http://s3.example",
            "http://10.0.0.1:9000",
            "http://0.0.0.0:9000",
            "http://127.0.0.1.evil.example:9000",
            "http://localhost.evil.example:9000",
            "http://[::ffff:127.0.0.1]:9000",
        ] {
            let err = load(&path, &["check"], |key| match key {
                "STORAGE_BACKEND" => Some("s3".into()),
                "STORAGE_BUCKET" => Some("private-bucket".into()),
                "STORAGE_ENDPOINT" => Some(remote_http.into()),
                "STORAGE_REGION" => Some("us-east-1".into()),
                "STORAGE_ACCESS_KEY_FILE" => Some(ak_file.to_str().unwrap().into()),
                "STORAGE_SECRET_KEY_FILE" => Some(sk_file.to_str().unwrap().into()),
                _ => fixture_database(key),
            });
            assert!(
                err.is_err(),
                "should reject non-loopback HTTP {remote_http}"
            );
        }
    }

    #[test]
    fn fetch_settings_precedence_bounds_and_disabled_cross_checks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let defaults = load(&path, &["check"], fixture_database).unwrap();
        assert!(!defaults.fetch.enabled);
        assert_eq!(defaults.fetch.max_bytes, defaults.public.max_bytes);
        assert_eq!(defaults.fetch.seconds, 300);
        assert_eq!(defaults.fetch.connect_seconds, 10);
        assert_eq!(defaults.fetch.idle_seconds, 30);
        assert_eq!(defaults.fetch.redirects, 3);
        assert_eq!(defaults.fetch.ports, vec![80, 443]);
        assert!(defaults.fetch.deny_networks.is_empty());
        assert_eq!(defaults.fetch.starts_per_hour, 60);
        assert_eq!(defaults.fetch.bytes_per_hour, 2 * 1024 * 1024 * 1024);
        assert_eq!(defaults.fetch.per_token, 4);
        assert_eq!(defaults.fetch.global, 16);

        // Unchanged .env with large PUBLIC_MAX_BYTES (> default 2 GiB fetch hourly budget) starts
        // cleanly when FETCH_ENABLED=false, and fails cross-check when FETCH_ENABLED=true.
        let large_bytes = "3221225472";
        assert!(
            load(&path, &["check"], |key| match key {
                "PUBLIC_MAX_BYTES" => Some(large_bytes.into()),
                "ACCESS_UPLOAD_BYTES_PER_HOUR" => Some(large_bytes.into()),
                _ => fixture_database(key),
            })
            .is_ok()
        );
        assert!(
            load(&path, &["check"], |key| match key {
                "PUBLIC_MAX_BYTES" => Some(large_bytes.into()),
                "ACCESS_UPLOAD_BYTES_PER_HOUR" => Some(large_bytes.into()),
                "FETCH_ENABLED" => Some("true".into()),
                _ => fixture_database(key),
            })
            .is_err()
        );
        assert!(
            load(&path, &["check"], |key| match key {
                "PUBLIC_MAX_BYTES" => Some(large_bytes.into()),
                "ACCESS_UPLOAD_BYTES_PER_HOUR" => Some(large_bytes.into()),
                "FETCH_ENABLED" => Some("true".into()),
                "FETCH_MAX_BYTES" => Some("1048576".into()),
                _ => fixture_database(key),
            })
            .is_ok()
        );

        let deny_65 = (1..=65)
            .map(|_| "198.51.100.0/24")
            .collect::<Vec<_>>()
            .join(",");
        let ports_17 = (1..=17)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        for (key, bad) in [
            ("FETCH_ENABLED", "yes"),
            ("FETCH_MAX_BYTES", "0"),
            ("FETCH_SECONDS", "9"),
            ("FETCH_SECONDS", "3601"),
            ("FETCH_CONNECT_SECONDS", "0"),
            ("FETCH_CONNECT_SECONDS", "61"),
            ("FETCH_IDLE_SECONDS", "4"),
            ("FETCH_IDLE_SECONDS", "601"),
            ("FETCH_REDIRECTS", "6"),
            ("FETCH_PORTS", ""),
            ("FETCH_PORTS", "0"),
            ("FETCH_PORTS", "80,80"),
            ("FETCH_PORTS", &ports_17),
            ("FETCH_DENY_NETWORKS", "10.0.0.1/8"),
            ("FETCH_DENY_NETWORKS", &deny_65),
            ("FETCH_STARTS_PER_HOUR", "0"),
            ("FETCH_BYTES_PER_HOUR", "0"),
            ("FETCHES_PER_TOKEN", "0"),
            ("FETCHES_GLOBAL", "0"),
        ] {
            assert!(
                load(&path, &["check"], |k| {
                    if k == key {
                        Some(bad.into())
                    } else {
                        fixture_database(k)
                    }
                })
                .is_err(),
                "{key}={bad}"
            );
        }

        // Redaction of deny_networks in Debug.
        let with_deny = load(&path, &["check"], |key| match key {
            "FETCH_DENY_NETWORKS" => Some("198.51.100.0/24, 2001:db8::/32".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        let dbg = format!("{:?}", with_deny.fetch);
        assert!(!dbg.contains("198.51.100"), "{dbg}");
        assert!(dbg.contains("deny_networks_count: 2"), "{dbg}");
    }

    #[test]
    fn v08_drain_and_scan_limit_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let defaults = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(defaults.server_drain, Duration::from_secs(120));
        assert_eq!(defaults.scan_wait, Duration::from_secs(300));
        assert_eq!(defaults.scan_uploads, 4);
        assert_eq!(defaults.access.upload_seconds, 900);
        assert_eq!(defaults.access.upload_idle_seconds, 30);

        let min = load(&path, &["check"], |key| match key {
            "SERVER_DRAIN_SECONDS" => Some("10".into()),
            "SCAN_WAIT_SECONDS" => Some("30".into()),
            "SCAN_UPLOADS" => Some("1".into()),
            "ACCESS_UPLOAD_SECONDS" => Some("60".into()),
            "ACCESS_UPLOAD_IDLE_SECONDS" => Some("5".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(min.server_drain, Duration::from_secs(10));
        assert_eq!(min.scan_wait, Duration::from_secs(30));
        assert_eq!(min.scan_uploads, 1);

        let max = load(&path, &["check"], |key| match key {
            "SERVER_DRAIN_SECONDS" => Some("3600".into()),
            "SCAN_WAIT_SECONDS" => Some("3600".into()),
            "SCAN_UPLOADS" => Some("16".into()),
            "ACCESS_UPLOAD_SECONDS" => Some("86400".into()),
            "ACCESS_UPLOAD_IDLE_SECONDS" => Some("600".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(max.server_drain, Duration::from_secs(3600));
        assert_eq!(max.scan_wait, Duration::from_secs(3600));
        assert_eq!(max.scan_uploads, 16);

        for (key, bad) in [
            ("SERVER_DRAIN_SECONDS", "9"),
            ("SERVER_DRAIN_SECONDS", "3601"),
            ("SCAN_WAIT_SECONDS", "29"),
            ("SCAN_WAIT_SECONDS", "3601"),
            ("SCAN_UPLOADS", "0"),
            ("SCAN_UPLOADS", "17"),
            ("ACCESS_UPLOAD_SECONDS", "59"),
            ("ACCESS_UPLOAD_SECONDS", "86401"),
            ("ACCESS_UPLOAD_IDLE_SECONDS", "4"),
            ("ACCESS_UPLOAD_IDLE_SECONDS", "601"),
        ] {
            assert!(
                load(&path, &["check"], |k| {
                    if k == key {
                        Some(bad.into())
                    } else {
                        fixture_database(k)
                    }
                })
                .is_err(),
                "{key}={bad}"
            );
        }
    }

    #[test]
    fn database_max_connections_precedence_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();
        let default = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(
            default.database_max_connections,
            crate::db::DEFAULT_MAX_CONNECTIONS
        );
        assert!(default.database_max_connections > 5);

        fs::write(&path, "[database]\nmax_connections = 16\n").unwrap();
        let from_toml = load(&path, &["check"], fixture_database).unwrap();
        assert_eq!(from_toml.database_max_connections, 16);

        let from_env = load(&path, &["check"], |key| match key {
            "DATABASE_MAX_CONNECTIONS" => Some("48".into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(from_env.database_max_connections, 48);

        let from_cli = load(
            &path,
            &["--database-max-connections", "64", "check"],
            |key| match key {
                "DATABASE_MAX_CONNECTIONS" => Some("invalid".into()),
                _ => fixture_database(key),
            },
        )
        .unwrap();
        assert_eq!(from_cli.database_max_connections, 64);

        for bad in ["0", "4097", "abc", ""] {
            assert!(
                load(&path, &["check"], |key| match key {
                    "DATABASE_MAX_CONNECTIONS" => Some(bad.into()),
                    _ => fixture_database(key),
                })
                .is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn metrics_token_validation_file_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "").unwrap();

        let unset = load(&path, &["check"], fixture_database).unwrap();
        assert!(unset.metrics_token.is_none());

        let valid32 = "a".repeat(32);
        let from_env = load(&path, &["check"], |key| match key {
            "METRICS_TOKEN" => Some(valid32.clone()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(from_env.metrics_token.as_ref().unwrap().expose(), valid32);
        let dbg = format!("{from_env:?}");
        assert!(!dbg.contains(&valid32));
        assert!(dbg.contains("[REDACTED]"));

        // METRICS_TOKEN_FILE strips trailing CRLF and rejects setting both.
        let tok_file = dir.path().join("metrics.tok");
        let valid256 = "z".repeat(256);
        fs::write(&tok_file, format!("{valid256}\r\n")).unwrap();
        let from_file = load(&path, &["check"], |key| match key {
            "METRICS_TOKEN_FILE" => Some(tok_file.to_str().unwrap().into()),
            _ => fixture_database(key),
        })
        .unwrap();
        assert_eq!(from_file.metrics_token.as_ref().unwrap().expose(), valid256);
        assert!(
            load(&path, &["check"], |key| match key {
                "METRICS_TOKEN" => Some(valid32.clone()),
                "METRICS_TOKEN_FILE" => Some(tok_file.to_str().unwrap().into()),
                _ => fixture_database(key),
            })
            .is_err()
        );

        // Reject too short, too long, whitespace, and non-ASCII.
        let short31 = "a".repeat(31);
        let long257 = "a".repeat(257);
        let space = format!("{} b", "a".repeat(30));
        let non_ascii = format!("{}é", "a".repeat(31));
        for bad in [&short31, &long257, &space, &non_ascii] {
            assert!(
                load(&path, &["check"], |key| match key {
                    "METRICS_TOKEN" => Some(bad.clone()),
                    _ => fixture_database(key),
                })
                .is_err(),
                "{bad:?}"
            );
        }
    }
}
