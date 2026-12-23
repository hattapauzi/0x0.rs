mod config;
mod db;
mod http;

use std::{env, io, process::ExitCode, sync::Arc};

use clap::Parser;
use config::{Cli, Command, Settings};
use http::PublicState;
use sqlx::postgres::PgConnectOptions;

use zero_host::media::{self, sandbox::SandboxConfig};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // Run the secretless media sidecar BEFORE loading database/storage settings.
    if let Command::MediaSandbox {
        socket,
        max_input_bytes,
    } = cli.command
    {
        if max_input_bytes == 0 {
            eprintln!("media-sandbox: max_input_bytes must be greater than 0");
            return ExitCode::from(2);
        }
        let config = SandboxConfig {
            max_input_bytes,
            ..SandboxConfig::default()
        };
        return match media::sandbox::run_sidecar(&socket, &config).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(2)
            }
        };
    }

    let settings = match Settings::load(&cli, |key| {
        env::var_os(key).map(|value| value.into_string().unwrap_or_default())
    }) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Check => ExitCode::SUCCESS,
        Command::Migrate => match run_migrate(settings.database).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        },
        Command::Serve => {
            // Initialize tracing only after Settings::load so URI parsing cannot emit secrets.
            let _ = tracing_subscriber::fmt()
                .with_writer(io::stderr)
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .try_init();
            match run_serve(settings).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::from(1)
                }
            }
        }
        Command::MediaSandbox { .. } => unreachable!(),
    }
}

async fn run_migrate(options: PgConnectOptions) -> Result<(), &'static str> {
    let pool = db::connect(options)
        .await
        .map_err(|_| "database: failed to connect to PostgreSQL")?;
    let result = db::migrate(&pool)
        .await
        .map_err(|_| "database: failed to apply migrations");
    pool.close().await;
    result
}

async fn run_serve(settings: Settings) -> Result<(), &'static str> {
    let pool = db::connect(settings.database)
        .await
        .map_err(|_| "database: failed to connect to PostgreSQL")?;
    let catalog = settings
        .public
        .catalog(pool.clone())
        .map_err(|_| "storage: failed to initialize catalog")?;
    let media_config = Arc::new(SandboxConfig::with_socket(
        settings.media_sandbox_socket,
        settings.public.max_bytes,
    ));
    let state = PublicState {
        catalog,
        settings: Arc::new(settings.public),
        media_config,
        poster_cache: media::PosterCache::default(),
    };
    http::serve(settings.public_bind, settings.admin_bind, pool, state)
        .await
        .map_err(|_| "server: failed to run listeners")
}
