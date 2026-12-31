use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

use object_store::aws::AmazonS3Builder;
use serde::Deserialize;
use sqlx::{
    PgPool,
    types::chrono::{DateTime, Utc},
};
use zero_host::{
    catalog::{Catalog, Limits},
    retention::Retention,
    storage::Store,
};

use super::{Cli, ConfigError, read_secret_file};

pub const DEFAULT_ORIGIN: &str = "http://127.0.0.1:8080";
pub const DEFAULT_UI: bool = false;
pub const DEFAULT_MAX_BYTES: u64 = 536_870_912;
pub const DEFAULT_MIN_DAYS: u32 = 30;
pub const DEFAULT_MAX_DAYS: u32 = 365;
pub const DEFAULT_LOCAL_ROOT: &str = "./data";
pub const DEFAULT_SCRATCH: &str = "./scratch";

const DAY_MS: i64 = 86_400_000;

#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Clone, Debug)]
pub enum StorageSettings {
    Local {
        root: PathBuf,
        scratch: PathBuf,
    },
    S3 {
        bucket: String,
        endpoint: String,
        region: String,
        access_key: Secret,
        secret_key: Secret,
        scratch: PathBuf,
    },
}

#[derive(Clone, Debug)]
pub struct PublicSettings {
    pub origin: String,
    // Read by public handlers added in later v0.3 tasks.
    #[allow(dead_code)]
    pub ui: bool,
    pub max_bytes: u64,
    pub retention: Retention,
    pub storage: StorageSettings,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicFileConfig {
    origin: Option<String>,
    ui: Option<bool>,
    max_bytes: Option<u64>,
    retention: Option<String>,
    fixed_days: Option<u32>,
    min_days: Option<u32>,
    max_days: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StorageFileConfig {
    backend: Option<String>,
    root: Option<String>,
    scratch: Option<String>,
    bucket: Option<String>,
    endpoint: Option<String>,
    region: Option<String>,
}

pub(super) struct ParsedOrigin {
    pub(super) origin: String,
    pub(super) host: HostKind,
    pub(super) is_https: bool,
}

pub(super) enum HostKind {
    Ip(IpAddr),
    Name(String),
}

impl ParsedOrigin {
    pub(super) fn is_loopback(&self) -> bool {
        match &self.host {
            HostKind::Ip(ip) => ip.is_loopback(),
            HostKind::Name(name) => name == "localhost",
        }
    }
}

impl PublicSettings {
    pub fn scratch_dir(&self) -> &Path {
        match &self.storage {
            StorageSettings::Local { scratch, .. } | StorageSettings::S3 { scratch, .. } => scratch,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let origin = parse_origin(
            &self.origin,
            "public: origin must be an HTTP(S) origin without path, query, fragment, userinfo, or controls",
        )?;
        if origin.origin != self.origin {
            return Err(ConfigError(
                "public: origin must be normalized without a trailing slash",
            ));
        }

        if self.max_bytes == 0 || self.max_bytes > i64::MAX as u64 {
            return Err(ConfigError(
                "public: max_bytes must be between 1 and 9223372036854775807",
            ));
        }

        validate_retention(self.retention, self.max_bytes)?;

        match &self.storage {
            StorageSettings::Local { root, scratch } => {
                validate_path(root, "storage: root must be a non-empty valid path")?;
                validate_path(scratch, "storage: scratch must be a non-empty valid path")?;
                if paths_overlap(root, scratch)? {
                    return Err(ConfigError(
                        "storage: root and scratch must be separate non-overlapping directories",
                    ));
                }
            }
            StorageSettings::S3 {
                bucket,
                endpoint,
                region,
                access_key,
                secret_key,
                scratch,
            } => {
                validate_non_blank_token(bucket, "storage: bucket must be non-empty")?;
                validate_non_blank_token(region, "storage: region must be non-empty")?;
                validate_non_blank_token(
                    access_key.expose(),
                    "storage: access_key must be non-empty without whitespace or controls",
                )?;
                validate_non_blank_token(
                    secret_key.expose(),
                    "storage: secret_key must be non-empty without whitespace or controls",
                )?;
                validate_path(scratch, "storage: scratch must be a non-empty valid path")?;
                let parsed =
                    parse_origin(endpoint, "storage: endpoint must be a valid HTTP(S) origin")?;
                if !parsed.is_https && !parsed.is_loopback() {
                    return Err(ConfigError(
                        "storage: S3 endpoint requires HTTPS outside loopback",
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn catalog(&self, pool: PgPool) -> Result<Catalog, ConfigError> {
        let limits = Limits {
            bytes: self.max_bytes,
            ..Limits::default()
        };
        self.catalog_with(pool, limits)
    }

    /// [`PublicSettings::catalog`] for files that may differ from what an upload may be.
    pub fn catalog_with(&self, pool: PgPool, limits: Limits) -> Result<Catalog, ConfigError> {
        self.validate()?;
        let store = match &self.storage {
            StorageSettings::Local { root, .. } => Store::local(root)
                .map_err(|_| ConfigError("storage: failed to open local store"))?,
            StorageSettings::S3 {
                bucket,
                endpoint,
                region,
                access_key,
                secret_key,
                ..
            } => {
                let parsed =
                    parse_origin(endpoint, "storage: endpoint must be a valid HTTP(S) origin")?;
                let mut builder = AmazonS3Builder::new()
                    .with_bucket_name(bucket)
                    .with_endpoint(&parsed.origin)
                    .with_region(region)
                    .with_access_key_id(access_key.expose())
                    .with_secret_access_key(secret_key.expose());
                if !parsed.is_https {
                    if !parsed.is_loopback() {
                        return Err(ConfigError(
                            "storage: S3 endpoint requires HTTPS outside loopback",
                        ));
                    }
                    builder = builder.with_allow_http(true);
                }
                Store::s3(builder)
                    .map_err(|_| ConfigError("storage: failed to configure S3 store"))?
            }
        };
        Catalog::new(pool, store, limits)
            .map(|catalog| catalog.with_scratch(self.scratch_dir().to_path_buf()))
            .map_err(|_| ConfigError("catalog: invalid limits"))
    }
}

pub(super) fn load_public(
    cli: &Cli,
    public_file: PublicFileConfig,
    storage_file: StorageFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<PublicSettings, ConfigError> {
    let raw_origin = cli
        .public_origin
        .clone()
        .or_else(|| lookup("PUBLIC_ORIGIN"))
        .or(public_file.origin);
    let origin = match raw_origin {
        Some(value) => parse_origin(
            &value,
            "public: origin must be an HTTP(S) origin without path, query, fragment, userinfo, or controls",
        )?
        .origin,
        None => DEFAULT_ORIGIN.to_string(),
    };

    let ui = match (cli.public_ui, lookup("PUBLIC_UI"), public_file.ui) {
        (Some(value), _, _) => value,
        (None, Some(value), _) => parse_bool(&value, "public: PUBLIC_UI must be true or false")?,
        (None, None, Some(value)) => value,
        (None, None, None) => DEFAULT_UI,
    };

    let max_bytes = match (
        cli.public_max_bytes,
        lookup("PUBLIC_MAX_BYTES"),
        public_file.max_bytes,
    ) {
        (Some(value), _, _) => value,
        (None, Some(value), _) => {
            parse_u64(&value, "public: max_bytes must be a positive integer")?
        }
        (None, None, Some(value)) => value,
        (None, None, None) => DEFAULT_MAX_BYTES,
    };

    let mut mode = "dynamic".to_string();
    let mut fixed_days: Option<DayValue> = None;
    let mut min_days: Option<DayValue> = None;
    let mut max_days: Option<DayValue> = None;

    // Fold TOML -> env -> CLI so switching retention mode clears lower-tier mode-specific fields
    // while keeping conflicts within the same tier or active mode as errors.
    if let Some(m) = public_file.retention {
        mode = m;
    }
    if let Some(v) = public_file.fixed_days {
        fixed_days = Some(DayValue::Parsed(v));
    }
    if let Some(v) = public_file.min_days {
        min_days = Some(DayValue::Parsed(v));
    }
    if let Some(v) = public_file.max_days {
        max_days = Some(DayValue::Parsed(v));
    }

    if let Some(m) = lookup("PUBLIC_RETENTION") {
        if m != mode {
            fixed_days = None;
            min_days = None;
            max_days = None;
        }
        mode = m;
    }
    if let Some(v) = lookup("PUBLIC_FIXED_DAYS") {
        fixed_days = Some(DayValue::Raw(v));
    }
    if let Some(v) = lookup("PUBLIC_MIN_DAYS") {
        min_days = Some(DayValue::Raw(v));
    }
    if let Some(v) = lookup("PUBLIC_MAX_DAYS") {
        max_days = Some(DayValue::Raw(v));
    }

    if let Some(m) = &cli.public_retention {
        if *m != mode {
            fixed_days = None;
            min_days = None;
            max_days = None;
        }
        mode = m.clone();
    }
    if let Some(v) = cli.public_fixed_days {
        fixed_days = Some(DayValue::Parsed(v));
    }
    if let Some(v) = cli.public_min_days {
        min_days = Some(DayValue::Parsed(v));
    }
    if let Some(v) = cli.public_max_days {
        max_days = Some(DayValue::Parsed(v));
    }

    let fixed_days = fixed_days
        .map(|v| v.resolve("public: fixed_days must be a positive integer"))
        .transpose()?;
    let min_days = min_days
        .map(|v| v.resolve("public: min_days must be a positive integer"))
        .transpose()?;
    let max_days = max_days
        .map(|v| v.resolve("public: max_days must be a positive integer"))
        .transpose()?;

    let retention = match mode.as_str() {
        "dynamic" => {
            if fixed_days.is_some() {
                return Err(ConfigError(
                    "public: fixed_days is only valid when retention is fixed",
                ));
            }
            Retention::Dynamic {
                min_days: min_days.unwrap_or(DEFAULT_MIN_DAYS),
                max_days: max_days.unwrap_or(DEFAULT_MAX_DAYS),
            }
        }
        "fixed" => {
            if min_days.is_some() || max_days.is_some() {
                return Err(ConfigError(
                    "public: min_days and max_days are only valid when retention is dynamic",
                ));
            }
            Retention::Fixed {
                days: fixed_days.ok_or(ConfigError(
                    "public: fixed_days is required when retention is fixed",
                ))?,
            }
        }
        "permanent" => {
            if fixed_days.is_some() || min_days.is_some() || max_days.is_some() {
                return Err(ConfigError(
                    "public: retention day fields are not valid when retention is permanent",
                ));
            }
            Retention::Permanent
        }
        _ => {
            return Err(ConfigError(
                "public: retention must be dynamic, fixed, or permanent",
            ));
        }
    };

    let storage = load_storage(cli, storage_file, lookup)?;
    let settings = PublicSettings {
        origin,
        ui,
        max_bytes,
        retention,
        storage,
    };
    settings.validate()?;
    Ok(settings)
}

enum DayValue {
    Parsed(u32),
    Raw(String),
}

impl DayValue {
    fn resolve(self, guidance: &'static str) -> Result<u32, ConfigError> {
        match self {
            Self::Parsed(value) => Ok(value),
            Self::Raw(raw) => parse_u32(&raw, guidance),
        }
    }
}

fn load_storage(
    cli: &Cli,
    file: StorageFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<StorageSettings, ConfigError> {
    let scratch = cli
        .storage_scratch
        .clone()
        .or_else(|| lookup("STORAGE_SCRATCH"))
        .or(file.scratch)
        .unwrap_or_else(|| DEFAULT_SCRATCH.to_string());

    // Fold TOML -> env -> CLI so switching storage backend clears lower-tier fields belonging
    // to the other backend while still rejecting conflicts within the same tier or active mode.
    let mut backend = file.backend.unwrap_or_else(|| "local".to_string());
    let mut root = file.root;
    let mut bucket = file.bucket;
    let mut endpoint = file.endpoint;
    let mut region = file.region;
    if let Some(env_backend) = lookup("STORAGE_BACKEND") {
        if env_backend != backend {
            match env_backend.as_str() {
                "local" => {
                    bucket = None;
                    endpoint = None;
                    region = None;
                }
                "s3" => {
                    root = None;
                }
                _ => {}
            }
        }
        backend = env_backend;
    }
    if let Some(v) = lookup("STORAGE_ROOT") {
        root = Some(v);
    }
    if let Some(v) = lookup("STORAGE_BUCKET") {
        bucket = Some(v);
    }
    if let Some(v) = lookup("STORAGE_ENDPOINT") {
        endpoint = Some(v);
    }
    if let Some(v) = lookup("STORAGE_REGION") {
        region = Some(v);
    }
    let mut ak_env = lookup("STORAGE_ACCESS_KEY");
    let mut ak_file = lookup("STORAGE_ACCESS_KEY_FILE");
    let mut sk_env = lookup("STORAGE_SECRET_KEY");
    let mut sk_file = lookup("STORAGE_SECRET_KEY_FILE");

    if let Some(cli_backend) = &cli.storage_backend {
        if *cli_backend != backend {
            match cli_backend.as_str() {
                "local" => {
                    bucket = None;
                    endpoint = None;
                    region = None;
                    ak_env = None;
                    ak_file = None;
                    sk_env = None;
                    sk_file = None;
                }
                "s3" => {
                    root = None;
                }
                _ => {}
            }
        }
        backend = cli_backend.clone();
    }
    if let Some(v) = &cli.storage_root {
        root = Some(v.clone());
    }
    if let Some(v) = &cli.storage_bucket {
        bucket = Some(v.clone());
    }
    if let Some(v) = &cli.storage_endpoint {
        endpoint = Some(v.clone());
    }
    if let Some(v) = &cli.storage_region {
        region = Some(v.clone());
    }

    match backend.as_str() {
        "local" => {
            if bucket.is_some()
                || endpoint.is_some()
                || region.is_some()
                || ak_env.is_some()
                || ak_file.is_some()
                || sk_env.is_some()
                || sk_file.is_some()
            {
                return Err(ConfigError(
                    "storage: S3 settings are only valid when backend is s3",
                ));
            }
            let root = root.unwrap_or_else(|| DEFAULT_LOCAL_ROOT.to_string());
            Ok(StorageSettings::Local {
                root: PathBuf::from(root),
                scratch: PathBuf::from(scratch),
            })
        }
        "s3" => {
            if root.is_some() {
                return Err(ConfigError(
                    "storage: root is only valid when backend is local",
                ));
            }
            let bucket = bucket.ok_or(ConfigError("storage: bucket is required for s3 backend"))?;
            let raw_endpoint =
                endpoint.ok_or(ConfigError("storage: endpoint is required for s3 backend"))?;
            let parsed_endpoint = parse_origin(
                &raw_endpoint,
                "storage: endpoint must be a valid HTTP(S) origin",
            )?;
            let region = region.ok_or(ConfigError("storage: region is required for s3 backend"))?;
            let access_key = load_secret(
                ak_env,
                ak_file,
                SecretMessages {
                    conflict: "storage: set only one of STORAGE_ACCESS_KEY and STORAGE_ACCESS_KEY_FILE",
                    too_big: "storage: STORAGE_ACCESS_KEY_FILE exceeds 8192 bytes",
                    unreadable: "storage: provide a readable STORAGE_ACCESS_KEY_FILE",
                    invalid: "storage: access_key must be non-empty valid UTF-8",
                    missing: "storage: set STORAGE_ACCESS_KEY or STORAGE_ACCESS_KEY_FILE",
                },
            )?;
            let secret_key = load_secret(
                sk_env,
                sk_file,
                SecretMessages {
                    conflict: "storage: set only one of STORAGE_SECRET_KEY and STORAGE_SECRET_KEY_FILE",
                    too_big: "storage: STORAGE_SECRET_KEY_FILE exceeds 8192 bytes",
                    unreadable: "storage: provide a readable STORAGE_SECRET_KEY_FILE",
                    invalid: "storage: secret_key must be non-empty valid UTF-8",
                    missing: "storage: set STORAGE_SECRET_KEY or STORAGE_SECRET_KEY_FILE",
                },
            )?;
            Ok(StorageSettings::S3 {
                bucket,
                endpoint: parsed_endpoint.origin,
                region,
                access_key: Secret::new(access_key),
                secret_key: Secret::new(secret_key),
                scratch: PathBuf::from(scratch),
            })
        }
        _ => Err(ConfigError("storage: backend must be local or s3")),
    }
}

struct SecretMessages {
    conflict: &'static str,
    too_big: &'static str,
    unreadable: &'static str,
    invalid: &'static str,
    missing: &'static str,
}

fn load_secret(
    direct: Option<String>,
    file: Option<String>,
    messages: SecretMessages,
) -> Result<String, ConfigError> {
    let value = match (direct, file) {
        (Some(_), Some(_)) => return Err(ConfigError(messages.conflict)),
        (Some(value), None) => value,
        (None, Some(path)) => read_secret_file(
            &path,
            messages.too_big,
            messages.unreadable,
            messages.invalid,
        )?,
        (None, None) => return Err(ConfigError(messages.missing)),
    };
    validate_non_blank_token(&value, messages.invalid)?;
    Ok(value)
}

fn validate_retention(retention: Retention, max_bytes: u64) -> Result<(), ConfigError> {
    let now_ms = Utc::now().timestamp_millis();
    match retention {
        Retention::Dynamic { min_days, max_days } => {
            if min_days == 0 || min_days > max_days {
                return Err(ConfigError(
                    "public: dynamic retention requires 1 <= min_days <= max_days",
                ));
            }
            let min_ms = i64::from(min_days)
                .checked_mul(DAY_MS)
                .ok_or(ConfigError("public: min_days overflows timestamp range"))?;
            let max_ms = i64::from(max_days)
                .checked_mul(DAY_MS)
                .ok_or(ConfigError("public: max_days overflows timestamp range"))?;
            if now_ms
                .checked_add(min_ms)
                .and_then(DateTime::<Utc>::from_timestamp_millis)
                .is_none()
                || now_ms
                    .checked_add(max_ms)
                    .and_then(DateTime::<Utc>::from_timestamp_millis)
                    .is_none()
            {
                return Err(ConfigError(
                    "public: retention duration overflows supported timestamp range",
                ));
            }
        }
        Retention::Fixed { days } => {
            if days == 0 {
                return Err(ConfigError("public: fixed_days must be greater than 0"));
            }
            let duration_ms = i64::from(days)
                .checked_mul(DAY_MS)
                .ok_or(ConfigError("public: fixed_days overflows timestamp range"))?;
            if now_ms
                .checked_add(duration_ms)
                .and_then(DateTime::<Utc>::from_timestamp_millis)
                .is_none()
            {
                return Err(ConfigError(
                    "public: retention duration overflows supported timestamp range",
                ));
            }
        }
        Retention::Permanent => return Ok(()),
    }

    for size in [1u64, max_bytes] {
        let deadline = retention
            .deadline(now_ms, size, max_bytes)
            .map_err(|_| ConfigError("public: invalid retention policy"))?;
        if let Some(ms) = deadline
            && DateTime::<Utc>::from_timestamp_millis(ms).is_none()
        {
            return Err(ConfigError(
                "public: retention duration overflows supported timestamp range",
            ));
        }
    }
    Ok(())
}

pub(super) fn parse_origin(raw: &str, guidance: &'static str) -> Result<ParsedOrigin, ConfigError> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '\\' | '%' | '?' | '#'))
    {
        return Err(ConfigError(guidance));
    }

    let (scheme_raw, rest) = raw.split_once("://").ok_or(ConfigError(guidance))?;
    let (scheme, is_https) = if scheme_raw.eq_ignore_ascii_case("https") {
        ("https", true)
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        ("http", false)
    } else {
        return Err(ConfigError(guidance));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !matches!(path, "" | "/") || authority.is_empty() || authority.contains('@') {
        return Err(ConfigError(guidance));
    }

    let (host, normalized_host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (addr_str, tail) = after_open.split_once(']').ok_or(ConfigError(guidance))?;
        let ip: Ipv6Addr = addr_str.parse().map_err(|_| ConfigError(guidance))?;
        let port = match tail {
            "" => None,
            tail => Some(parse_port(
                tail.strip_prefix(':').ok_or(ConfigError(guidance))?,
                guidance,
            )?),
        };
        (HostKind::Ip(IpAddr::V6(ip)), format!("[{ip}]"), port)
    } else {
        let (host_str, port) = match authority.split_once(':') {
            Some((host_str, port_str)) => (host_str, Some(parse_port(port_str, guidance)?)),
            None => (authority, None),
        };
        if host_str.is_empty() || host_str.len() > 253 {
            return Err(ConfigError(guidance));
        }
        if let Ok(ip) = host_str.parse::<Ipv4Addr>() {
            (HostKind::Ip(IpAddr::V4(ip)), ip.to_string(), port)
        } else {
            let lower = host_str.to_ascii_lowercase();
            let labels: Vec<&str> = lower.split('.').collect();
            if labels.iter().any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }) {
                return Err(ConfigError(guidance));
            }
            if labels
                .last()
                .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(ConfigError(guidance));
            }
            (HostKind::Name(lower.clone()), lower, port)
        }
    };

    let origin = match port {
        Some(port) => format!("{scheme}://{normalized_host}:{port}"),
        None => format!("{scheme}://{normalized_host}"),
    };
    origin
        .parse::<axum::http::Uri>()
        .map_err(|_| ConfigError(guidance))?;

    Ok(ParsedOrigin {
        origin,
        host,
        is_https,
    })
}

fn parse_port(raw: &str, guidance: &'static str) -> Result<u16, ConfigError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError(guidance));
    }
    let port: u16 = raw.parse().map_err(|_| ConfigError(guidance))?;
    if port == 0 {
        return Err(ConfigError(guidance));
    }
    Ok(port)
}

pub(super) fn parse_bool(raw: &str, guidance: &'static str) -> Result<bool, ConfigError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError(guidance)),
    }
}

pub(super) fn parse_u64(raw: &str, guidance: &'static str) -> Result<u64, ConfigError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError(guidance));
    }
    raw.parse().map_err(|_| ConfigError(guidance))
}

pub(super) fn parse_u32(raw: &str, guidance: &'static str) -> Result<u32, ConfigError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError(guidance));
    }
    raw.parse().map_err(|_| ConfigError(guidance))
}

fn validate_path(path: &Path, guidance: &'static str) -> Result<(), ConfigError> {
    let text = path.to_str().ok_or(ConfigError(guidance))?;
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(ConfigError(guidance));
    }
    Ok(())
}

fn paths_overlap(a: &Path, b: &Path) -> Result<bool, ConfigError> {
    let cwd = if a.is_relative() || b.is_relative() {
        Some(std::env::current_dir().map_err(|_| {
            ConfigError("storage: unable to resolve relative path against current directory")
        })?)
    } else {
        None
    };
    let norm_a = normalize_lexical(a, cwd.as_deref());
    let norm_b = normalize_lexical(b, cwd.as_deref());
    Ok(norm_a.starts_with(&norm_b) || norm_b.starts_with(&norm_a))
}

fn normalize_lexical(path: &Path, cwd: Option<&Path>) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    let prefix = if path.is_relative() { cwd } else { None };
    for comp in prefix
        .into_iter()
        .flat_map(Path::components)
        .chain(path.components())
    {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(Component::RootDir);
    }
    out
}

fn validate_non_blank_token(value: &str, guidance: &'static str) -> Result<(), ConfigError> {
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(ConfigError(guidance));
    }
    Ok(())
}
