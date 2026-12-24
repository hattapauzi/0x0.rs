mod config;
mod db;
mod http;
mod staff_cli;

use std::{
    env,
    io::{self, Read},
    process::ExitCode,
    sync::Arc,
};

use clap::Parser;
use config::{
    Cli, Command, DatabaseSettings, MaintenanceCommand, Settings, StaffCommand, StaffRemote,
};
use http::PublicState;
use zeroize::Zeroize;

use zero_host::{
    catalog::attribution,
    csv::CsvCache,
    limits::Limiter,
    media::{self, sandbox::SandboxConfig},
    staff::{MAX_PASSWORD_BYTES, Secret, Staff, StaffError, normalize_name},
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

    let lookup = |key: &str| env::var_os(key).map(|value| value.into_string().unwrap_or_default());

    match &cli.command {
        Command::Migrate => {
            let db_settings = match Settings::load_database(&cli, lookup) {
                Ok(settings) => settings,
                Err(error) => {
                    eprintln!("{error}");
                    return ExitCode::from(2);
                }
            };
            return match run_migrate(db_settings).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::from(1)
                }
            };
        }
        Command::Staff { .. } => return run_staff(cli, lookup).await,
        Command::Maintenance {
            command: MaintenanceCommand::ScrubAttribution { batch },
        } => return run_scrub(&cli, *batch, lookup).await,
        Command::Check | Command::Serve => {}
        Command::MediaSandbox { .. }
        | Command::DecodeRaster { .. }
        | Command::MediaLandlockProbe { .. } => unreachable!(),
    }

    let settings = match Settings::load(&cli, lookup) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Check => ExitCode::SUCCESS,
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
        Command::Migrate
        | Command::Staff { .. }
        | Command::Maintenance { .. }
        | Command::MediaSandbox { .. }
        | Command::DecodeRaster { .. }
        | Command::MediaLandlockProbe { .. } => unreachable!(),
    }
}

async fn run_migrate(settings: DatabaseSettings) -> Result<(), &'static str> {
    let pool = db::connect_with_max(settings.database, settings.database_max_connections)
        .await
        .map_err(|_| "database: failed to connect to PostgreSQL")?;
    let result = db::migrate(&pool)
        .await
        .map_err(|_| "database: failed to apply migrations");
    pool.close().await;
    result
}

/// Most batches one `scrub-attribution` run deletes before asking to be rerun.
const MAX_SCRUB_BATCHES: u32 = 1000;

async fn run_scrub(cli: &Cli, batch: u32, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    let settings = Settings::load_database(cli, &lookup)
        .and_then(|db| Ok((db, Settings::load_attribution_days(cli, &lookup)?)));
    let (settings, days) = match settings {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let Ok(pool) = db::connect_with_max(settings.database, settings.database_max_connections).await
    else {
        eprintln!("database: failed to connect to PostgreSQL");
        return ExitCode::from(1);
    };
    if !db::ready(&pool).await {
        pool.close().await;
        eprintln!("database: schema is not ready");
        return ExitCode::from(1);
    }
    let (mut total, mut outcome) = (0, Err("more attribution may remain; run again"));
    for _ in 0..MAX_SCRUB_BATCHES {
        let Ok(deleted) = attribution::scrub(&pool, days, batch).await else {
            outcome = Err("scrub failed");
            break;
        };
        total += deleted;
        // The scrub waits for rows another writer holds, so a short batch means none are left.
        if deleted < u64::from(batch) {
            outcome = Ok(());
            break;
        }
    }
    pool.close().await;
    println!("scrubbed {total}");
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("maintenance: {message}");
            ExitCode::from(1)
        }
    }
}

async fn run_staff(cli: Cli, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    if matches!(
        cli.command,
        Command::Staff {
            command: StaffCommand::Bootstrap { .. },
            ..
        }
    ) {
        return run_bootstrap(&cli, lookup).await;
    }
    let Command::Staff { remote, command } = cli.command else {
        unreachable!()
    };
    let StaffRemote {
        endpoint,
        ca_cert,
        login,
        password_stdin,
    } = remote;
    let endpoint = staff_cli::StaffEndpoint {
        url: endpoint.or_else(|| lookup("STAFF_ENDPOINT")),
        ca_cert: ca_cert.or_else(|| lookup("STAFF_CA_CERT").map(Into::into)),
        login: login.or_else(|| lookup("STAFF_LOGIN")),
        password_stdin,
    };
    match staff_cli::run(command, endpoint).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Not eprintln!: a closed stderr must not turn into a panic.
            let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("{error}\n"));
            ExitCode::from(error.exit_code())
        }
    }
}

async fn run_bootstrap(cli: &Cli, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    let Command::Staff {
        remote,
        command: StaffCommand::Bootstrap { name },
    } = &cli.command
    else {
        unreachable!()
    };
    if !remote.password_stdin {
        eprintln!("staff: --password-stdin is required");
        return ExitCode::from(2);
    }
    if let Err(err) = normalize_name(name) {
        eprintln!("{err}");
        return ExitCode::from(2);
    }
    let db_settings = match Settings::load_database(cli, lookup) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let password = match read_password_stdin() {
        Ok(secret) => secret,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let pool = match db::connect_with_max(
        db_settings.database,
        db_settings.database_max_connections,
    )
    .await
    {
        Ok(pool) => pool,
        Err(_) => {
            eprintln!("database: failed to connect to PostgreSQL");
            return ExitCode::from(1);
        }
    };
    if !db::ready(&pool).await {
        pool.close().await;
        eprintln!("database: schema is not ready");
        return ExitCode::from(1);
    }
    let code = match Staff::new(pool.clone()).bootstrap(name, password).await {
        Ok(account_id) => {
            println!("{account_id}");
            ExitCode::SUCCESS
        }
        Err(err @ (StaffError::InvalidName | StaffError::InvalidPassword)) => {
            eprintln!("{err}");
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    };
    pool.close().await;
    code
}

fn read_password_stdin() -> Result<Secret, &'static str> {
    let mut bytes = Vec::with_capacity(MAX_PASSWORD_BYTES + 3);
    if io::stdin()
        .take((MAX_PASSWORD_BYTES + 3) as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        bytes.zeroize();
        return Err("staff: failed to read password from standard input");
    }
    if bytes.pop_if(|byte| *byte == b'\n').is_some() {
        bytes.pop_if(|byte| *byte == b'\r');
    }
    if bytes.is_empty() || bytes.len() > MAX_PASSWORD_BYTES {
        bytes.zeroize();
        return Err("staff: password must be between 1 and 1024 bytes");
    }
    let mut text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            let mut raw = err.into_bytes();
            raw.zeroize();
            return Err("staff: password must be valid UTF-8");
        }
    };
    if text.contains(['\r', '\n', '\0']) {
        text.zeroize();
        return Err("staff: password must be a single line without NUL bytes");
    }
    Ok(Secret::new(text))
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
    let staff = Staff::new(pool.clone());
    let state = PublicState {
        catalog,
        csv_cache: Arc::new(CsvCache::new(settings.public.scratch_dir().to_path_buf())),
        settings: Arc::new(settings.public),
        access: Arc::new(settings.access),
        media_config,
        poster_cache: media::PosterCache::default(),
        limiter,
    };
    http::serve(
        settings.public_bind,
        settings.admin_bind,
        pool,
        state,
        staff,
    )
    .await
    .map_err(|_| "server: failed to run listeners")
}
