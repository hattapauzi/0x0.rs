use std::{
    fmt, fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use clap::{Parser, Subcommand};
use serde::Deserialize;

#[derive(Parser)]
#[command(name = "0x0")]
pub struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    public_bind: Option<String>,
    #[arg(long, global = true)]
    admin_bind: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Validate configuration without opening listeners.
    Check,
}

#[derive(Debug)]
pub struct Settings {
    pub public_bind: SocketAddr,
    pub admin_bind: SocketAddr,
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
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerConfig {
    public_bind: Option<String>,
    admin_bind: Option<String>,
}

impl Settings {
    pub fn load(cli: &Cli, lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let path = cli.config.as_deref().unwrap_or(Path::new("config.toml"));
        let file = match fs::read_to_string(path) {
            Ok(text) => toml::from_str::<FileConfig>(&text).map_err(|_| {
                ConfigError("config: use valid TOML with only [server] and its public_bind and admin_bind string fields")
            })?,
            Err(err) if err.kind() == io::ErrorKind::NotFound && cli.config.is_none() => {
                FileConfig::default()
            }
            Err(_) => return Err(ConfigError("config: provide a readable UTF-8 config.toml or --config file")),
        };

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

        Ok(Self {
            public_bind,
            admin_bind,
        })
    }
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

    #[test]
    fn precedence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "[server]\npublic_bind = \"127.0.0.1:9010\"\n").unwrap();
        let settings = load(
            &path,
            &["--public-bind", "127.0.0.1:9030", "check"],
            |key| (key == "PUBLIC_BIND").then(|| "invalid".into()),
        )
        .unwrap();
        assert_eq!(settings.public_bind.to_string(), "127.0.0.1:9030");
        let without_cli = load(&path, &["check"], |key| {
            (key == "PUBLIC_BIND").then(|| "127.0.0.1:9020".into())
        })
        .unwrap();
        assert_eq!(without_cli.public_bind.to_string(), "127.0.0.1:9020");
        let file_only = load(&path, &["check"], |_| None).unwrap();
        assert_eq!(file_only.public_bind.to_string(), "127.0.0.1:9010");
        fs::write(&path, "").unwrap();
        let defaults = load(&path, &["check"], |_| None).unwrap();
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
        let before = Settings::load(&before, |_| Some("invalid".into())).unwrap();
        let after = Settings::load(&after, |_| Some("invalid".into())).unwrap();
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
        let invalid_winner = load(&path, &["check"], |key| {
            (key == "PUBLIC_BIND").then(|| "invalid-bind-sentinel".into())
        });
        assert!(invalid_winner.is_err());
        let message = invalid_winner.unwrap_err().to_string();
        assert!(message.contains("public_bind"));
        assert!(!message.contains("invalid-bind-sentinel"));
        let empty_winner = load(&path, &["check"], |key| {
            (key == "PUBLIC_BIND").then(String::new)
        });
        assert!(empty_winner.is_err());
        let binds = |public, admin| {
            load(
                &path,
                &["check", "--public-bind", public, "--admin-bind", admin],
                |_| None,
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
        assert!(binds("127.0.0.1:0", "127.0.0.1:8082").is_err());
        assert!(binds("127.0.0.1:8080", "127.0.0.1:0").is_err());
        fs::write(&path, "[server]\nunknown = \"sentinel\"\n").unwrap();
        let unknown_toml_key = load(&path, &["check"], |_| None);
        assert!(unknown_toml_key.is_err());
        let explicit_missing_file = load(&dir.path().join("missing.toml"), &["check"], |_| None);
        assert!(explicit_missing_file.is_err());
    }
}
