use std::{fmt, net::IpAddr, str::FromStr};

use ipnet::{IpNet, Ipv4Net};
use serde::Deserialize;

use super::{
    Cli, ConfigError,
    public::{HostKind, parse_bool, parse_origin},
};

pub const DEFAULT_ATTRIBUTION_DAYS: u32 = 7;
const MAX_ATTRIBUTION_DAYS: u32 = 3650;
const MAX_LOGIN_WINDOW_MINUTES: u32 = 1440;

const STAFF_ORIGIN_GUIDANCE: &str = "access: staff_origin must be a normalized HTTP(S) origin without path, query, fragment, userinfo, or controls";
const PROXIES_GUIDANCE: &str = "access: trusted_proxies must list IP addresses or CIDR networks without host bits, separated by commas";

/// Client-address trust, private staff origin and abuse-control limits.
#[derive(Clone)]
pub struct AccessSettings {
    pub trusted_proxies: Vec<IpNet>,
    pub staff_origin: Option<String>,
    pub development: bool,
    pub attribution_days: u32,
    pub login_attempts: u32,
    pub login_window_minutes: u32,
    pub account_login_attempts: u32,
    pub upload_starts_per_hour: u32,
    pub upload_bytes_per_hour: u64,
    pub uploads_per_client: u32,
    pub costly_jobs_per_client: u32,
    pub uploads_global: u32,
    pub costly_jobs_global: u32,
}

/// Addresses and the private origin stay out of diagnostics.
impl fmt::Debug for AccessSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessSettings")
            .field("trusted_proxies", &"[REDACTED]")
            .field("staff_origin", &"[REDACTED]")
            .field("development", &self.development)
            .field("attribution_days", &self.attribution_days)
            .field("login_attempts", &self.login_attempts)
            .field("login_window_minutes", &self.login_window_minutes)
            .field("account_login_attempts", &self.account_login_attempts)
            .field("upload_starts_per_hour", &self.upload_starts_per_hour)
            .field("upload_bytes_per_hour", &self.upload_bytes_per_hour)
            .field("uploads_per_client", &self.uploads_per_client)
            .field("costly_jobs_per_client", &self.costly_jobs_per_client)
            .field("uploads_global", &self.uploads_global)
            .field("costly_jobs_global", &self.costly_jobs_global)
            .finish()
    }
}

impl Default for AccessSettings {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            staff_origin: None,
            development: false,
            attribution_days: DEFAULT_ATTRIBUTION_DAYS,
            login_attempts: 10,
            login_window_minutes: 15,
            account_login_attempts: 10,
            upload_starts_per_hour: 60,
            upload_bytes_per_hour: 2 * 1024 * 1024 * 1024,
            uploads_per_client: 4,
            costly_jobs_per_client: 2,
            uploads_global: 64,
            costly_jobs_global: 8,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccessFileConfig {
    trusted_proxies: Option<Vec<String>>,
    staff_origin: Option<String>,
    development: Option<bool>,
    attribution_days: Option<u32>,
    login_attempts: Option<u32>,
    login_window_minutes: Option<u32>,
    account_login_attempts: Option<u32>,
    upload_starts_per_hour: Option<u32>,
    upload_bytes_per_hour: Option<u64>,
    uploads_per_client: Option<u32>,
    costly_jobs_per_client: Option<u32>,
    uploads_global: Option<u32>,
    costly_jobs_global: Option<u32>,
}

impl AccessSettings {
    pub fn validate(&self, public_origin: &str) -> Result<(), ConfigError> {
        for net in &self.trusted_proxies {
            if net.trunc() != *net {
                return Err(ConfigError(PROXIES_GUIDANCE));
            }
        }
        if let Some(staff) = &self.staff_origin {
            let staff_origin = parse_origin(staff, STAFF_ORIGIN_GUIDANCE)?;
            if staff_origin.origin != *staff {
                return Err(ConfigError(STAFF_ORIGIN_GUIDANCE));
            }
            let public = parse_origin(
                public_origin,
                "public: origin must be an HTTP(S) origin without path, query, fragment, userinfo, or controls",
            )?;
            let same_host = match (&staff_origin.host, &public.host) {
                (HostKind::Ip(a), HostKind::Ip(b)) => a.to_canonical() == b.to_canonical(),
                (HostKind::Name(a), HostKind::Name(b)) => a == b,
                _ => false,
            };
            if same_host {
                return Err(ConfigError(
                    "access: staff_origin must use a hostname distinct from public origin",
                ));
            }
            let http_allowed = self.development && staff_origin.is_loopback();
            if !staff_origin.is_https && !http_allowed {
                return Err(ConfigError(
                    "access: staff_origin requires HTTPS outside explicit loopback development",
                ));
            }
        }
        check_attribution_days(self.attribution_days)?;
        if self.login_window_minutes == 0 || self.login_window_minutes > MAX_LOGIN_WINDOW_MINUTES {
            return Err(ConfigError(
                "access: login_window_minutes must be between 1 and 1440",
            ));
        }
        let counts = [
            self.login_attempts,
            self.account_login_attempts,
            self.upload_starts_per_hour,
            self.uploads_per_client,
            self.costly_jobs_per_client,
            self.uploads_global,
            self.costly_jobs_global,
        ];
        if counts.contains(&0) || self.upload_bytes_per_hour == 0 {
            return Err(ConfigError("access: rate limits must be greater than 0"));
        }
        if self.uploads_global < self.uploads_per_client
            || self.costly_jobs_global < self.costly_jobs_per_client
        {
            return Err(ConfigError(
                "access: global concurrency limits must be at least the per-client limits",
            ));
        }
        Ok(())
    }

    /// One client must be able to upload at least one maximum-size file per hour.
    pub fn validate_upload_budget(&self, max_upload_size: u64) -> Result<(), ConfigError> {
        if self.upload_bytes_per_hour < max_upload_size {
            return Err(ConfigError(
                "access: upload_bytes_per_hour must be at least public max_bytes",
            ));
        }
        Ok(())
    }

    /// Builds shared rate-limiter configuration from validated `[access]` settings.
    pub fn limit_config(&self) -> zero_host::limits::LimitConfig {
        zero_host::limits::LimitConfig {
            login_attempts: self.login_attempts,
            login_window: std::time::Duration::from_secs(u64::from(self.login_window_minutes) * 60),
            account_login_attempts: self.account_login_attempts,
            upload_starts_per_hour: self.upload_starts_per_hour,
            upload_bytes_per_hour: self.upload_bytes_per_hour,
            uploads_per_client: self.uploads_per_client,
            uploads_global: self.uploads_global,
            costly_jobs_per_client: self.costly_jobs_per_client,
            costly_jobs_global: self.costly_jobs_global,
            ..zero_host::limits::LimitConfig::default()
        }
    }
}

fn check_attribution_days(days: u32) -> Result<(), ConfigError> {
    if days > MAX_ATTRIBUTION_DAYS {
        return Err(ConfigError(
            "access: attribution_days must be between 0 and 3650",
        ));
    }
    Ok(())
}

pub(super) fn load_attribution_days(
    cli: &Cli,
    file: &AccessFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<u32, ConfigError> {
    let days = number(
        cli.access_attribution_days,
        lookup("ACCESS_ATTRIBUTION_DAYS"),
        file.attribution_days,
        DEFAULT_ATTRIBUTION_DAYS,
        "access: attribution_days must be a non-negative integer",
    )?;
    check_attribution_days(days)?;
    Ok(days)
}

pub(super) fn load_access(
    cli: &Cli,
    file: AccessFileConfig,
    lookup: &impl Fn(&str) -> Option<String>,
    public_origin: &str,
    max_upload_size: u64,
) -> Result<AccessSettings, ConfigError> {
    let defaults = AccessSettings::default();
    let attribution_days = load_attribution_days(cli, &file, lookup)?;
    let raw_proxies = cli
        .access_trusted_proxies
        .clone()
        .or_else(|| lookup("ACCESS_TRUSTED_PROXIES"));
    let proxies = match (raw_proxies, file.trusted_proxies) {
        (Some(raw), _) => parse_proxies(raw.split(','))?,
        (None, Some(entries)) => parse_proxies(entries.iter().map(String::as_str))?,
        (None, None) => Vec::new(),
    };
    let staff_origin = cli
        .access_staff_origin
        .clone()
        .or_else(|| lookup("ACCESS_STAFF_ORIGIN"))
        .or(file.staff_origin)
        .map(|raw| parse_origin(&raw, STAFF_ORIGIN_GUIDANCE).map(|parsed| parsed.origin))
        .transpose()?;
    let development = match (cli.access_development, lookup("ACCESS_DEVELOPMENT")) {
        (Some(value), _) => value,
        (None, Some(raw)) => parse_bool(&raw, "access: ACCESS_DEVELOPMENT must be true or false")?,
        (None, None) => file.development.unwrap_or(defaults.development),
    };
    let settings = AccessSettings {
        trusted_proxies: proxies,
        staff_origin,
        development,
        attribution_days,
        login_attempts: number(
            cli.access_login_attempts,
            lookup("ACCESS_LOGIN_ATTEMPTS"),
            file.login_attempts,
            defaults.login_attempts,
            "access: login_attempts must be a positive integer",
        )?,
        login_window_minutes: number(
            cli.access_login_window_minutes,
            lookup("ACCESS_LOGIN_WINDOW_MINUTES"),
            file.login_window_minutes,
            defaults.login_window_minutes,
            "access: login_window_minutes must be a positive integer",
        )?,
        account_login_attempts: number(
            cli.access_account_login_attempts,
            lookup("ACCESS_ACCOUNT_LOGIN_ATTEMPTS"),
            file.account_login_attempts,
            defaults.account_login_attempts,
            "access: account_login_attempts must be a positive integer",
        )?,
        upload_starts_per_hour: number(
            cli.access_upload_starts_per_hour,
            lookup("ACCESS_UPLOAD_STARTS_PER_HOUR"),
            file.upload_starts_per_hour,
            defaults.upload_starts_per_hour,
            "access: upload_starts_per_hour must be a positive integer",
        )?,
        upload_bytes_per_hour: number(
            cli.access_upload_bytes_per_hour,
            lookup("ACCESS_UPLOAD_BYTES_PER_HOUR"),
            file.upload_bytes_per_hour,
            defaults.upload_bytes_per_hour,
            "access: upload_bytes_per_hour must be a positive integer",
        )?,
        uploads_per_client: number(
            cli.access_uploads_per_client,
            lookup("ACCESS_UPLOADS_PER_CLIENT"),
            file.uploads_per_client,
            defaults.uploads_per_client,
            "access: uploads_per_client must be a positive integer",
        )?,
        costly_jobs_per_client: number(
            cli.access_costly_jobs_per_client,
            lookup("ACCESS_COSTLY_JOBS_PER_CLIENT"),
            file.costly_jobs_per_client,
            defaults.costly_jobs_per_client,
            "access: costly_jobs_per_client must be a positive integer",
        )?,
        uploads_global: number(
            cli.access_uploads_global,
            lookup("ACCESS_UPLOADS_GLOBAL"),
            file.uploads_global,
            defaults.uploads_global,
            "access: uploads_global must be a positive integer",
        )?,
        costly_jobs_global: number(
            cli.access_costly_jobs_global,
            lookup("ACCESS_COSTLY_JOBS_GLOBAL"),
            file.costly_jobs_global,
            defaults.costly_jobs_global,
            "access: costly_jobs_global must be a positive integer",
        )?,
    };
    settings.validate(public_origin)?;
    settings.validate_upload_budget(max_upload_size)?;
    Ok(settings)
}

pub(super) fn number<T: FromStr>(
    cli: Option<T>,
    env: Option<String>,
    file: Option<T>,
    default: T,
    guidance: &'static str,
) -> Result<T, ConfigError> {
    match (cli, env) {
        (Some(value), _) => Ok(value),
        (None, Some(raw)) => {
            if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ConfigError(guidance));
            }
            raw.parse().map_err(|_| ConfigError(guidance))
        }
        (None, None) => Ok(file.unwrap_or(default)),
    }
}

/// Parses a comma-separated list; a list that is entirely blank is empty.
fn parse_proxies<'a>(entries: impl Iterator<Item = &'a str>) -> Result<Vec<IpNet>, ConfigError> {
    let entries: Vec<&str> = entries
        .map(|entry| entry.trim_matches([' ', '\t']))
        .collect();
    if entries.iter().all(|entry| entry.is_empty()) {
        return Ok(Vec::new());
    }
    entries.into_iter().map(parse_proxy).collect()
}

fn parse_proxy(entry: &str) -> Result<IpNet, ConfigError> {
    let net = if entry.contains('/') {
        IpNet::from_str(entry).map_err(|_| ConfigError(PROXIES_GUIDANCE))?
    } else {
        IpNet::from(IpAddr::from_str(entry).map_err(|_| ConfigError(PROXIES_GUIDANCE))?)
    };
    if net.trunc() != net {
        return Err(ConfigError(PROXIES_GUIDANCE));
    }
    // Client addresses are normalized from IPv4-mapped form before trust checks.
    if let IpNet::V6(v6) = net
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.addr().to_ipv4_mapped()
    {
        return Ipv4Net::new(v4, v6.prefix_len() - 96)
            .map(IpNet::V4)
            .map_err(|_| ConfigError(PROXIES_GUIDANCE));
    }
    Ok(net)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use clap::Parser;
    use ipnet::IpNet;

    use crate::config::{Cli, ConfigError, Settings};

    use super::AccessSettings;

    fn load(path: &Path, args: &[&str], env: &[(&str, &str)]) -> Result<Settings, ConfigError> {
        let cli = Cli::try_parse_from(
            ["0x0", "--config", path.to_str().unwrap()]
                .into_iter()
                .chain(args.iter().copied())
                .chain(["check"]),
        )
        .unwrap();
        Settings::load(&cli, |key| {
            if key == "DATABASE_URL" {
                return Some("postgres://user:fixture@127.0.0.1:1/db".into());
            }
            env.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).into())
        })
    }

    fn config(toml: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, toml).unwrap();
        (dir, path)
    }

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    #[test]
    fn defaults() {
        let (_dir, path) = config("");
        let access = load(&path, &[], &[]).unwrap().access;
        assert!(access.trusted_proxies.is_empty());
        assert_eq!(access.staff_origin, None);
        assert!(!access.development);
        assert_eq!(access.attribution_days, 7);
        assert_eq!(access.login_attempts, 10);
        assert_eq!(access.login_window_minutes, 15);
        assert_eq!(access.account_login_attempts, 10);
        assert_eq!(access.upload_starts_per_hour, 60);
        assert_eq!(access.upload_bytes_per_hour, 2 * 1024 * 1024 * 1024);
        assert_eq!(access.uploads_per_client, 4);
        assert_eq!(access.costly_jobs_per_client, 2);
        assert_eq!(access.uploads_global, 64);
        assert_eq!(access.costly_jobs_global, 8);
    }

    #[test]
    fn debug_redacts_addresses() {
        let access = AccessSettings {
            trusted_proxies: vec![net("198.51.100.0/24")],
            staff_origin: Some("https://staff.secret.example".into()),
            ..AccessSettings::default()
        };
        let shown = format!("{access:?}");
        assert!(shown.contains("attribution_days: 7"), "{shown}");
        assert!(
            !shown.contains("198.51") && !shown.contains("secret"),
            "{shown}"
        );
    }

    #[test]
    fn precedence() {
        let (_dir, path) = config(
            "[access]\ntrusted_proxies = [\"10.0.0.0/8\"]\nstaff_origin = \"https://toml.example\"\ndevelopment = false\nattribution_days = 3\nlogin_attempts = 5\n",
        );
        let from_toml = load(&path, &[], &[]).unwrap().access;
        assert_eq!(from_toml.trusted_proxies, vec![net("10.0.0.0/8")]);
        assert_eq!(
            from_toml.staff_origin.as_deref(),
            Some("https://toml.example")
        );
        assert_eq!(from_toml.attribution_days, 3);
        assert_eq!(from_toml.login_attempts, 5);

        let env = [
            ("ACCESS_TRUSTED_PROXIES", "192.0.2.0/24, 2001:db8::/32"),
            ("ACCESS_STAFF_ORIGIN", "https://env.example/"),
            ("ACCESS_DEVELOPMENT", "true"),
            ("ACCESS_ATTRIBUTION_DAYS", "9"),
            ("ACCESS_LOGIN_ATTEMPTS", "6"),
        ];
        let from_env = load(&path, &[], &env).unwrap().access;
        assert_eq!(
            from_env.trusted_proxies,
            vec![net("192.0.2.0/24"), net("2001:db8::/32")]
        );
        assert_eq!(
            from_env.staff_origin.as_deref(),
            Some("https://env.example")
        );
        assert!(from_env.development);
        assert_eq!(from_env.attribution_days, 9);
        assert_eq!(from_env.login_attempts, 6);

        let from_cli = load(
            &path,
            &[
                "--access-trusted-proxies",
                "198.51.100.7",
                "--access-staff-origin",
                "https://cli.example",
                "--access-development",
                "false",
                "--access-attribution-days",
                "0",
                "--access-login-attempts",
                "7",
            ],
            &env,
        )
        .unwrap()
        .access;
        assert_eq!(from_cli.trusted_proxies, vec![net("198.51.100.7/32")]);
        assert_eq!(
            from_cli.staff_origin.as_deref(),
            Some("https://cli.example")
        );
        assert!(!from_cli.development);
        assert_eq!(from_cli.attribution_days, 0);
        assert_eq!(from_cli.login_attempts, 7);

        // An empty winner clears the lower-precedence proxy list; an invalid winner fails.
        let cleared = load(&path, &["--access-trusted-proxies", ""], &env)
            .unwrap()
            .access;
        assert!(cleared.trusted_proxies.is_empty());
        assert!(load(&path, &[], &[("ACCESS_LOGIN_ATTEMPTS", "many")]).is_err());
        assert!(load(&path, &[], &[("ACCESS_DEVELOPMENT", "yes")]).is_err());
    }

    #[test]
    fn trusted_proxies_syntax() {
        let (_dir, path) = config("");
        let load_proxies = |value: &str| {
            load(&path, &[], &[("ACCESS_TRUSTED_PROXIES", value)]).map(|s| s.access.trusted_proxies)
        };
        assert_eq!(
            load_proxies(" 10.0.0.0/8 ,\t172.16.0.1,fd00::/8 ").unwrap(),
            vec![net("10.0.0.0/8"), net("172.16.0.1/32"), net("fd00::/8")]
        );
        // Mapped IPv4 ranges are normalized to the IPv4 form used for trust checks.
        assert_eq!(
            load_proxies("::ffff:10.0.0.0/104").unwrap(),
            vec![net("10.0.0.0/8")]
        );
        assert_eq!(
            load_proxies("::ffff:10.0.0.7").unwrap(),
            vec![net("10.0.0.7/32")]
        );
        for bad in [
            "10.0.0.1/8",
            "2001:db8::1/32",
            "::ffff:10.0.0.1/104",
            "10.0.0.0/33",
            "not-an-ip",
            "10.0.0.0/8,",
            ",10.0.0.0/8",
            "10.0.0.0/8,,10.1.0.0/16",
            "10.0.0.0/",
        ] {
            let error = load_proxies(bad).unwrap_err().to_string();
            assert!(error.contains("trusted_proxies"), "{bad}: {error}");
            assert!(!error.contains(bad), "{bad}: {error}");
        }
        let (_dir, path) = config("[access]\ntrusted_proxies = [\"10.0.0.1/8\"]\n");
        assert!(load(&path, &[], &[]).is_err());
    }

    fn settings(staff: &str, development: bool) -> AccessSettings {
        AccessSettings {
            staff_origin: Some(staff.into()),
            development,
            ..AccessSettings::default()
        }
    }

    #[test]
    fn staff_origin() {
        let public = "https://example.test";
        let ok = |staff: &str, dev: bool, public: &str| settings(staff, dev).validate(public);
        assert!(AccessSettings::default().validate(public).is_ok());
        assert!(ok("https://staff.example.test", false, public).is_ok());
        assert!(ok("https://staff.example.test:8443", false, public).is_ok());
        // The private origin must have its own hostname, whatever the port.
        assert!(ok("https://example.test:8443", false, public).is_err());
        assert!(ok("https://EXAMPLE.test", false, public).is_err());
        assert!(ok("https://example.test", false, public).is_err());
        // Credentials, paths, queries, fragments and non-canonical forms are rejected.
        for bad in [
            "https://user:secret@staff.example.test",
            "https://staff.example.test/admin",
            "https://staff.example.test/",
            "https://staff.example.test?x=1",
            "https://staff.example.test#frag",
            "https://STAFF.example.test",
            "ftp://staff.example.test",
            "staff.example.test",
            "",
        ] {
            let error = ok(bad, false, public).unwrap_err().to_string();
            assert!(!error.contains("secret"), "{bad}: {error}");
            assert!(ok(bad, true, public).is_err(), "{bad}");
        }
        // HTTPS is required outside explicit loopback development.
        assert!(ok("http://staff.example.test", false, public).is_err());
        assert!(ok("http://staff.example.test", true, public).is_err());
        assert!(ok("http://localhost:8082", false, public).is_err());
        assert!(ok("http://127.0.0.1:8082", false, public).is_err());
        assert!(ok("http://localhost:8082", true, public).is_ok());
        assert!(ok("http://[::1]:8082", true, public).is_ok());
        assert!(ok("https://localhost:8082", false, public).is_ok());
        // Loopback still needs a hostname distinct from the public origin.
        let local = "http://127.0.0.1:8080";
        assert!(ok("http://127.0.0.1:8082", true, local).is_err());
        assert!(ok("http://localhost:8082", true, local).is_ok());
        assert!(ok("http://localhost:8082", true, "http://localhost:8080").is_err());
        assert!(ok("http://127.0.0.1:8082", true, "http://localhost:8080").is_ok());
    }

    #[test]
    fn rate_settings_are_validated() {
        let public = "https://example.test";
        let valid = |change: fn(&mut AccessSettings)| {
            let mut access = AccessSettings::default();
            change(&mut access);
            access.validate(public)
        };
        assert!(valid(|_| {}).is_ok());
        for zero in [
            (|a: &mut AccessSettings| a.login_attempts = 0) as fn(&mut AccessSettings),
            |a| a.login_window_minutes = 0,
            |a| a.account_login_attempts = 0,
            |a| a.upload_starts_per_hour = 0,
            |a| a.upload_bytes_per_hour = 0,
            |a| a.uploads_per_client = 0,
            |a| a.costly_jobs_per_client = 0,
            |a| a.uploads_global = 0,
            |a| a.costly_jobs_global = 0,
        ] {
            assert!(valid(zero).is_err());
        }
        assert!(valid(|a| a.login_window_minutes = 1441).is_err());
        assert!(valid(|a| a.uploads_global = a.uploads_per_client - 1).is_err());
        assert!(valid(|a| a.uploads_global = a.uploads_per_client).is_ok());
        assert!(valid(|a| a.costly_jobs_global = a.costly_jobs_per_client - 1).is_err());
        assert!(valid(|a| a.attribution_days = 0).is_ok());
        assert!(valid(|a| a.attribution_days = 3650).is_ok());
        assert!(valid(|a| a.attribution_days = 3651).is_err());
    }

    #[test]
    fn hourly_upload_budget_must_fit_one_upload() {
        let (_dir, path) = config("[public]\nmax_bytes = 4294967296\n");
        assert!(load(&path, &[], &[]).is_err());
        assert!(
            load(
                &path,
                &[],
                &[("ACCESS_UPLOAD_BYTES_PER_HOUR", "4294967296")]
            )
            .is_ok()
        );
        assert!(
            load(
                &path,
                &[],
                &[("ACCESS_UPLOAD_BYTES_PER_HOUR", "4294967295")]
            )
            .is_err()
        );
    }

    #[test]
    fn load_validates_staff_origin_against_public_origin() {
        let (_dir, path) = config("");
        let staff = |value: &'static str| {
            load(
                &path,
                &[],
                &[
                    ("ACCESS_STAFF_ORIGIN", value),
                    ("ACCESS_DEVELOPMENT", "true"),
                ],
            )
        };
        assert!(staff("http://localhost:8082").is_ok());
        assert!(staff("http://127.0.0.1:8082").is_err());
    }
}
