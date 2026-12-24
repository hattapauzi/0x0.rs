mod config;
mod db;
mod http;

use std::{env, io, process::ExitCode, sync::Arc};

use clap::Parser;
use config::{Cli, Command, Settings};
use http::PublicState;
use sqlx::postgres::PgConnectOptions;

use zero_host::{
    limits::Limiter,
    media::{self, sandbox::SandboxConfig},
};

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Run single-threaded internal workers BEFORE constructing Tokio or loading DB/storage config.
    // This keeps virtual address space minimal under RLIMIT_AS = 768 MiB.
    match cli.command {
        Command::DecodeRaster { format, input } => {
            return ExitCode::from(media::run_decode_raster(&format, &input));
        }
        Command::MediaLandlockProbe { input, out, deny } => {
            return match media::sandbox::run_landlock_probe(&input, &out, &deny) {
                Ok(()) => {
                    println!("landlock-probe: ok");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::from(2)
                }
            };
        }
        _ => {}
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("runtime: failed to initialize async runtime");
            return ExitCode::from(2);
        }
    };

    runtime.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> ExitCode {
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
            scratch_dir: std::path::PathBuf::from("/tmp"),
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
        Command::MediaSandbox { .. }
        | Command::DecodeRaster { .. }
        | Command::MediaLandlockProbe { .. } => unreachable!(),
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
    let pool = db::connect_with_max(settings.database, settings.database_max_connections)
        .await
        .map_err(|_| "database: failed to connect to PostgreSQL")?;
    let catalog = settings
        .public
        .catalog(pool.clone())
        .map_err(|_| "storage: failed to initialize catalog")?;
    let media_config = Arc::new(SandboxConfig::with_socket_and_scratch(
        settings.media_sandbox_socket,
        settings.public.max_bytes,
        settings.public.scratch_dir().to_path_buf(),
    ));
    let limiter = Limiter::new(pool.clone(), settings.access.limit_config());
    let state = PublicState {
        catalog,
        settings: Arc::new(settings.public),
        access: Arc::new(settings.access),
        media_config,
        poster_cache: media::PosterCache::default(),
        limiter,
    };
    http::serve(settings.public_bind, settings.admin_bind, pool, state)
        .await
        .map_err(|_| "server: failed to run listeners")
}
