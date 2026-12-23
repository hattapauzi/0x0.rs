mod config;
mod db;
mod http;

use std::{env, io, net::SocketAddr, process::ExitCode};

use clap::Parser;
use config::{Cli, Command, Settings};
use sqlx::postgres::PgConnectOptions;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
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
            match run_serve(settings.public_bind, settings.admin_bind, settings.database).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::from(1)
                }
            }
        }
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

async fn run_serve(
    public_bind: SocketAddr,
    admin_bind: SocketAddr,
    options: PgConnectOptions,
) -> Result<(), &'static str> {
    let pool = db::connect(options)
        .await
        .map_err(|_| "database: failed to connect to PostgreSQL")?;
    http::serve(public_bind, admin_bind, pool)
        .await
        .map_err(|_| "server: failed to run listeners")
}
