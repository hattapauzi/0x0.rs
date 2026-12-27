use std::{fmt, time::Duration};

use ipnet::IpNet;
use serde::Deserialize;
use zero_host::limits::LimitConfig;

use super::{
    Cli, ConfigError,
    access::{number, parse_networks},
    public::{parse_bool, parse_u64},
};

pub const DEFAULT_FETCH_BYTES_PER_HOUR: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FETCH_PORTS: usize = 16;
const MAX_DENY_NETWORKS: usize = 64;
const DENY_NETWORKS_GUIDANCE: &str = "fetch: deny_networks must list up to 64 IP addresses or CIDR networks without host bits, separated by commas";
const PORTS_GUIDANCE: &str =
    "fetch: ports must list 1 to 16 distinct port numbers between 1 and 65535";

/// Settings for fetching uploads from remote URLs (`[fetch]` / `FETCH_*`).
#[derive(Clone)]
pub struct FetchSettings {
    pub enabled: bool,
    pub max_bytes: u64,
    pub seconds: u32,
    pub connect_seconds: u32,
    pub idle_seconds: u32,
    pub redirects: u32,
    pub ports: Vec<u16>,
    pub deny_networks: Vec<IpNet>,
    pub starts_per_hour: u32,
    pub bytes_per_hour: u64,
    pub per_token: u32,
    pub global: u32,
}

/// Configured deny networks stay out of diagnostics.
impl fmt::Debug for FetchSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchSettings")
            .field("enabled", &self.enabled)
            .field("max_bytes", &self.max_bytes)
            .field("seconds", &self.seconds)
            .field("connect_seconds", &self.connect_seconds)
            .field("idle_seconds", &self.idle_seconds)
            .field("redirects", &self.redirects)
            .field("ports", &self.ports)
            .field("deny_networks_count", &self.deny_networks.len())
            .field("starts_per_hour", &self.starts_per_hour)
            .field("bytes_per_hour", &self.bytes_per_hour)
            .field("per_token", &self.per_token)
            .field("global", &self.global)
            .finish()
    }
}

impl Default for FetchSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: super::public::DEFAULT_MAX_BYTES,
            seconds: 300,
            connect_seconds: 10,
            idle_seconds: 30,
            redirects: 3,
            ports: vec![80, 443],
            deny_networks: Vec::new(),
            starts_per_hour: 60,
            bytes_per_hour: DEFAULT_FETCH_BYTES_PER_HOUR,
            per_token: 4,
            global: 16,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FetchFileConfig {
    enabled: Option<bool>,
    max_bytes: Option<u64>,
    seconds: Option<u32>,
    connect_seconds: Option<u32>,
    idle_seconds: Option<u32>,
    redirects: Option<u32>,
    ports: Option<Vec<u16>>,
    deny_networks: Option<Vec<String>>,
    starts_per_hour: Option<u32>,
    bytes_per_hour: Option<u64>,
    per_token: Option<u32>,
    global: Option<u32>,
}

impl FetchSettings {
    pub fn validate(&self, public_max_bytes: u64) -> Result<(), ConfigError> {
        if self.max_bytes == 0 || self.max_bytes > i64::MAX as u64 {
            return Err(ConfigError(
                "fetch: max_bytes must be between 1 and 9223372036854775807",
            ));
        }
        if !(10..=3600).contains(&self.seconds) {
            return Err(ConfigError("fetch: seconds must be between 10 and 3600"));
        }
        if !(1..=60).contains(&self.connect_seconds) {
            return Err(ConfigError(
                "fetch: connect_seconds must be between 1 and 60",
            ));
        }
        if !(5..=600).contains(&self.idle_seconds) {
            return Err(ConfigError(
                "fetch: idle_seconds must be between 5 and 600",
            ));
        }
        if self.redirects > 5 {
            return Err(ConfigError("fetch: redirects must be between 0 and 5"));
        }
        if self.ports.is_empty() || self.ports.len() > MAX_FETCH_PORTS || self.ports.contains(&0)
        {
            return Err(ConfigError(PORTS_GUIDANCE));
        }
        for (i, port) in self.ports.iter().enumerate() {
            if self.ports[i + 1..].contains(port) {
                return Err(ConfigError(PORTS_GUIDANCE));
            }
        }
        if self.deny_networks.len() > MAX_DENY_NETWORKS {
            return Err(ConfigError(DENY_NETWORKS_GUIDANCE));
        }
        for net in &self.deny_networks {
            if net.trunc() != *net {
                return Err(ConfigError(DENY_NETWORKS_GUIDANCE));
            }
        }
        if self.starts_per_hour == 0
            || self.bytes_per_hour == 0
            || self.per_token == 0
            || self.global == 0
        {
            return Err(ConfigError("fetch: rate limits must be greater than 0"));
        }

        // Cross-field checks only run when fetching is enabled so an unchanged .env with a large
        // PUBLIC_MAX_BYTES starts cleanly.
        if self.enabled {
            if self.max_bytes > public_max_bytes {
                return Err(ConfigError(
                    "fetch: max_bytes must not exceed public max_bytes",
                ));
            }
            if self.bytes_per_hour < self.max_bytes {
                return Err(ConfigError(
                    "fetch: bytes_per_hour must be at least fetch max_bytes",
                ));
            }
            if self.global < self.per_token {
                return Err(ConfigError(
                    "fetch: global concurrency limit must be at least per_token limit",
                ));
            }
        }
        Ok(())
    }

    pub fn apply_to_limit_config(&self, cfg: &mut LimitConfig) {
        cfg.fetch_starts_per_hour = self.starts_per_hour;
        cfg.fetch_bytes_per_hour = self.bytes_per_hour;
        cfg.fetch_per_client = self.per_token;
        cfg.fetch_global = self.global;
    }

    pub fn total_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.seconds))
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.connect_seconds))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.idle_seconds))
    }

    pub fn ports_display(&self) -> String {
        self.ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
}

pub(super) fn load_fetch(
    cli: &Cli,
    file: FetchFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
    public_max_bytes: u64,
) -> Result<FetchSettings, ConfigError> {
    let defaults = FetchSettings::default();
    let enabled = match (cli.fetch_enabled, lookup("FETCH_ENABLED")) {
        (Some(value), _) => value,
        (None, Some(raw)) => parse_bool(&raw, "fetch: FETCH_ENABLED must be true or false")?,
        (None, None) => file.enabled.unwrap_or(defaults.enabled),
    };
    let max_bytes = match (
        cli.fetch_max_bytes,
        lookup("FETCH_MAX_BYTES"),
        file.max_bytes,
    ) {
        (Some(value), _, _) => value,
        (None, Some(raw), _) => parse_u64(
            &raw,
            "fetch: max_bytes must be between 1 and 9223372036854775807",
        )?,
        (None, None, Some(value)) => value,
        (None, None, None) => public_max_bytes,
    };
    let bytes_per_hour = match (
        cli.fetch_bytes_per_hour,
        lookup("FETCH_BYTES_PER_HOUR"),
        file.bytes_per_hour,
    ) {
        (Some(value), _, _) => value,
        (None, Some(raw), _) => parse_u64(&raw, "fetch: bytes_per_hour must be a positive integer")?,
        (None, None, Some(value)) => value,
        (None, None, None) => defaults.bytes_per_hour,
    };
    let ports = match (
        cli.fetch_ports.clone().or_else(|| lookup("FETCH_PORTS")),
        file.ports,
    ) {
        (Some(raw), _) => parse_ports(&raw)?,
        (None, Some(entries)) => entries,
        (None, None) => defaults.ports,
    };
    let raw_deny = cli
        .fetch_deny_networks
        .clone()
        .or_else(|| lookup("FETCH_DENY_NETWORKS"));
    let deny_networks = match (raw_deny, file.deny_networks) {
        (Some(raw), _) => parse_networks(raw.split(','), DENY_NETWORKS_GUIDANCE)?,
        (None, Some(entries)) => {
            parse_networks(entries.iter().map(String::as_str), DENY_NETWORKS_GUIDANCE)?
        }
        (None, None) => Vec::new(),
    };

    let settings = FetchSettings {
        enabled,
        max_bytes,
        seconds: number(
            cli.fetch_seconds,
            lookup("FETCH_SECONDS"),
            file.seconds,
            defaults.seconds,
            "fetch: seconds must be between 10 and 3600",
        )?,
        connect_seconds: number(
            cli.fetch_connect_seconds,
            lookup("FETCH_CONNECT_SECONDS"),
            file.connect_seconds,
            defaults.connect_seconds,
            "fetch: connect_seconds must be between 1 and 60",
        )?,
        idle_seconds: number(
            cli.fetch_idle_seconds,
            lookup("FETCH_IDLE_SECONDS"),
            file.idle_seconds,
            defaults.idle_seconds,
            "fetch: idle_seconds must be between 5 and 600",
        )?,
        redirects: number(
            cli.fetch_redirects,
            lookup("FETCH_REDIRECTS"),
            file.redirects,
            defaults.redirects,
            "fetch: redirects must be between 0 and 5",
        )?,
        ports,
        deny_networks,
        starts_per_hour: number(
            cli.fetch_starts_per_hour,
            lookup("FETCH_STARTS_PER_HOUR"),
            file.starts_per_hour,
            defaults.starts_per_hour,
            "fetch: starts_per_hour must be a positive integer",
        )?,
        bytes_per_hour,
        per_token: number(
            cli.fetches_per_token,
            lookup("FETCHES_PER_TOKEN"),
            file.per_token,
            defaults.per_token,
            "fetch: fetches_per_token must be a positive integer",
        )?,
        global: number(
            cli.fetches_global,
            lookup("FETCHES_GLOBAL"),
            file.global,
            defaults.global,
            "fetch: fetches_global must be a positive integer",
        )?,
    };
    settings.validate(public_max_bytes)?;
    Ok(settings)
}

fn parse_ports(raw: &str) -> Result<Vec<u16>, ConfigError> {
    let entries: Vec<&str> = raw
        .split(',')
        .map(|entry| entry.trim_matches([' ', '\t']))
        .collect();
    if entries.is_empty() || entries.iter().any(|entry| entry.is_empty()) {
        return Err(ConfigError(PORTS_GUIDANCE));
    }
    let mut ports = Vec::with_capacity(entries.len());
    for entry in entries {
        if !entry.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConfigError(PORTS_GUIDANCE));
        }
        let port: u16 = entry.parse().map_err(|_| ConfigError(PORTS_GUIDANCE))?;
        if port == 0 || ports.contains(&port) {
            return Err(ConfigError(PORTS_GUIDANCE));
        }
        ports.push(port);
    }
    Ok(ports)
}
