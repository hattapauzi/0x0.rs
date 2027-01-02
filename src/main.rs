mod config;
mod db;
mod http;
mod staff_cli;
mod staff_client;
mod staff_tui;

use std::{
    collections::BTreeSet,
    env,
    fs::File,
    io::{self, Read},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::Parser;
use config::{
    Cli, Command, DatabaseSettings, MaintenanceCommand, ModelCommand, PolicyCommand, Settings,
    StaffCommand, StaffRemote,
};
use http::PublicState;
use sqlx::PgPool;
use tokio::{sync::watch, time::timeout};
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};
use zeroize::Zeroize;

use zero_host::{
    catalog::{
        Catalog, ImportLock, Limits, Policy, attribution, import_lock, nsfw as scoring, scan,
    },
    csv::CsvCache,
    import::{
        ImportError,
        plan::{self, Options, Plan},
        report, run,
        source::{SourceError, read_rows},
    },
    jobs::{self, JobKind, Maintenance},
    limits::Limiter,
    media::{self, sandbox::SandboxConfig},
    metrics::Metrics,
    nsfw,
    scan::Scanner,
    staff::{
        MAX_PASSWORD_BYTES, Secret, Staff, StaffError, normalize_name,
        status::{self, StatusSockets},
    },
};

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Run single-threaded internal workers BEFORE constructing Tokio or loading DB/storage config.
    // This keeps virtual address space minimal under RLIMIT_AS = 768 MiB.
    match cli.command {
        Command::DecodeRaster {
            format,
            input,
            frame_seconds,
            max_frames,
            pictures,
            at,
            thumbnail,
        } => {
            if thumbnail {
                return ExitCode::from(media::run_decode_raster_thumbnail(&format, &input));
            }
            let sampling =
                frame_seconds
                    .zip(max_frames)
                    .map(|(seconds, max_frames)| media::Sampling {
                        seconds,
                        max_frames,
                    });
            if pictures || !at.is_empty() {
                let pick = match (sampling, at.is_empty()) {
                    (Some(sampling), true) => media::Pick::Sampled(sampling),
                    (None, false) => media::Pick::At(at),
                    _ => return ExitCode::from(12),
                };
                return ExitCode::from(media::run_decode_raster_pictures(&format, &input, pick));
            }
            return ExitCode::from(media::run_decode_raster(&format, &input, sampling));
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

    let import = matches!(cli.command, Command::Import { .. });
    let code = runtime.block_on(async_main(cli));
    if import {
        // Hashing a file cannot be cancelled, and dropping the runtime would wait for it.
        runtime.shutdown_timeout(Duration::from_millis(500));
    }
    code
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

    // The scorer and the model download need no database or storage settings either.
    if let Command::NsfwScorer {
        socket,
        model,
        threads,
    } = &cli.command
    {
        return match nsfw::scorer::run(socket, model, *threads).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(2)
            }
        };
    }
    if let Command::Model {
        command: ModelCommand::Fetch { dir, from, sha256 },
    } = &cli.command
    {
        let done = match from {
            Some(from) => nsfw::model::install(dir, from, sha256.as_deref()),
            // A signal drops the download, which removes its temporary file.
            None => match http::shutdown_signal() {
                Ok(stop) => tokio::select! {
                    done = nsfw::model::fetch(dir) => done,
                    () = stop => Err("model: interrupted".to_owned()),
                },
                Err(_) => Err("runtime: failed to watch signals".to_owned()),
            },
        };
        return match done {
            Ok(installed) => {
                let what = if installed {
                    "installed"
                } else {
                    "already present"
                };
                println!("model: {what}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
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
        Command::Maintenance {
            command: MaintenanceCommand::Status,
        } => return run_status(&cli, lookup).await,
        Command::Prune { job } => return run_prune(&cli, *job, lookup).await,
        Command::Policy {
            command: PolicyCommand::Apply,
        } => return run_policy_apply(&cli, lookup).await,
        Command::Policy {
            command: PolicyCommand::Status,
        } => return run_policy_status(&cli, lookup).await,
        Command::Policy {
            command: PolicyCommand::Retry,
        } => return run_policy_retry(&cli, lookup).await,
        Command::Scheduler { once } => return run_scheduler(&cli, *once, lookup).await,
        Command::Check | Command::Serve | Command::Worker { .. } | Command::Import { .. } => {}
        Command::MediaSandbox { .. }
        | Command::NsfwScorer { .. }
        | Command::Model { .. }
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
        Command::Worker { drain } => run_worker(settings, drain).await,
        Command::Import {
            rows,
            files,
            source_max_mib,
            exclude,
            apply,
        } => {
            let request = ImportRequest {
                rows,
                files,
                source_max_bytes: source_max_mib << 20,
                exclude: exclude.into_iter().collect(),
                apply,
            };
            run_import(settings, request).await
        }
        Command::Migrate
        | Command::Staff { .. }
        | Command::Maintenance { .. }
        | Command::Policy { .. }
        | Command::Scheduler { .. }
        | Command::Prune { .. }
        | Command::MediaSandbox { .. }
        | Command::NsfwScorer { .. }
        | Command::Model { .. }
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
    let pool = match ready_pool(settings).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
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
    // Not println!: a closed stdout must not turn into a panic.
    let _ = io::Write::write_all(&mut io::stdout(), format!("scrubbed {total}\n").as_bytes());
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("maintenance: {message}");
            ExitCode::from(1)
        }
    }
}

/// A pool on a migrated database, or the exit code after saying why not.
async fn ready_pool(settings: DatabaseSettings) -> Result<PgPool, ExitCode> {
    let Ok(pool) = db::connect_with_max(settings.database, settings.database_max_connections).await
    else {
        eprintln!("database: failed to connect to PostgreSQL");
        return Err(ExitCode::from(1));
    };
    if !db::ready(&pool).await {
        pool.close().await;
        eprintln!("database: schema is not ready");
        return Err(ExitCode::from(1));
    }
    Ok(pool)
}

/// [`ready_pool`] for the commands that need nothing but the database.
async fn database_only(
    cli: &Cli,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<PgPool, ExitCode> {
    match Settings::load_database(cli, lookup) {
        Ok(settings) => ready_pool(settings).await,
        Err(error) => {
            eprintln!("{error}");
            Err(ExitCode::from(2))
        }
    }
}

/// Turns `true` on SIGINT or SIGTERM. Call before any work, so none is interrupted.
fn stop_signal() -> Result<watch::Receiver<bool>, ExitCode> {
    let Ok(shutdown) = http::shutdown_signal() else {
        eprintln!("runtime: failed to watch signals");
        return Err(ExitCode::from(2));
    };
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        stop.send_replace(true);
        // Not eprintln!: a closed stderr must not turn into a panic.
        let _ = io::Write::write_all(&mut io::stderr(), b"stopping\n");
    });
    Ok(stopped)
}

/// Logs from this crate's library only: the storage client's own messages carry URLs and keys.
fn init_job_logs() {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_ansi(false)
        .finish()
        .with(Targets::new().with_target("zero_host", tracing::Level::INFO))
        .try_init();
}

async fn run_status(cli: &Cli, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    let pool = match database_only(cli, lookup).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
    let kinds = jobs::status(&pool).await;
    pool.close().await;
    let Ok(kinds) = kinds else {
        eprintln!("maintenance: status failed");
        return ExitCode::from(1);
    };
    let mut code = ExitCode::SUCCESS;
    let mut lines = String::new();
    for status in kinds {
        let last = status.last_success.map_or("never".into(), |at| {
            at.format("%Y-%m-%dT%H:%M:%SZ").to_string()
        });
        lines += &format!(
            "{} state={} last_success={last} attempts={} failure={} health={}\n",
            status.kind,
            status.state,
            status.attempts,
            status.failure.as_deref().unwrap_or("none"),
            status.health,
        );
        if status.health != "ok" && status.health != "working" {
            code = ExitCode::from(1);
        }
    }
    // Not println!: a closed stdout must not turn into a panic.
    let _ = io::Write::write_all(&mut io::stdout(), lines.as_bytes());
    code
}

fn describe_nsfw(policy: scoring::Policy) -> String {
    format!(
        "nsfw revision {}: {}, threshold {}, a frame every {} seconds, at most {} frames, \
         files up to {} bytes\n",
        policy.revision,
        policy.mode.as_str(),
        policy.threshold,
        policy.sampling.seconds,
        policy.sampling.max_frames,
        policy.max_bytes,
    )
}

/// The NSFW line of `policy status`.
fn nsfw_status(coverage: Option<scoring::Coverage>) -> String {
    let Some(found) = coverage else {
        return "nsfw=off\n".into();
    };
    format!(
        "nsfw={} scored={} flagged={} allowed={} never_scored={} not_checkable={} failing={} \
         blocked={}\n",
        found.policy.mode.as_str(),
        found.scored,
        found.flagged,
        found.allowed,
        found.never_scored,
        found.not_checkable,
        found.failing,
        found.blocked,
    )
}

fn describe(policy: Policy) -> String {
    format!(
        "revision {}: virus {}, rescan every {} days\n",
        policy.revision,
        if policy.virus { "required" } else { "off" },
        policy.rescan_days,
    )
}

async fn run_policy_apply(cli: &Cli, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    let (virus, rescan_days) = match Settings::load_scan_policy(cli, &lookup) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let nsfw = match Settings::load_nsfw_policy(cli, &lookup) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let pool = match database_only(cli, lookup).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
    let applied = scan::apply(&pool, virus, rescan_days, Some(&nsfw)).await;
    // The hourly schedule covers for a job that could not be queued now.
    if matches!(applied, Ok((Some(_), _))) && jobs::enqueue(&pool, JobKind::Scans).await.is_err() {
        eprintln!("policy: the scans job was not queued");
    }
    // A lower threshold or `reject` blocks what stored scores show, on that run.
    let rescore = matches!(applied, Ok((_, Some(policy))) if policy.mode != scoring::Mode::Off);
    if rescore && jobs::enqueue(&pool, JobKind::Nsfw).await.is_err() {
        eprintln!("policy: the nsfw job was not queued");
    }
    pool.close().await;
    let Ok((scan, nsfw)) = applied else {
        eprintln!("policy: apply failed");
        return ExitCode::from(1);
    };
    let mut line = scan.map(describe).unwrap_or_default();
    line += &nsfw.map(describe_nsfw).unwrap_or_default();
    if line.is_empty() {
        line = "unchanged\n".into();
    }
    // Not println!: a closed stdout must not turn into a panic.
    let _ = io::Write::write_all(&mut io::stdout(), line.as_bytes());
    ExitCode::SUCCESS
}

async fn run_policy_retry(cli: &Cli, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    let pool = match database_only(cli, lookup).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
    let due = scan::retry(&pool).await;
    pool.close().await;
    let Ok(due) = due else {
        eprintln!("policy: retry failed");
        return ExitCode::from(1);
    };
    // Not println!: a closed stdout must not turn into a panic.
    let _ = io::Write::write_all(&mut io::stdout(), format!("retry={due}\n").as_bytes());
    ExitCode::SUCCESS
}

async fn run_policy_status(cli: &Cli, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    let pool = match database_only(cli, lookup).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
    // One after the other: at once, their parallel plans need more shared memory than a
    // PostgreSQL container has by default.
    let coverage = async {
        Ok::<_, zero_host::catalog::Error>((
            scan::coverage(&pool).await?,
            scoring::coverage(&pool).await?,
        ))
    }
    .await;
    pool.close().await;
    let Ok((coverage, scores)) = coverage else {
        eprintln!("policy: status failed");
        return ExitCode::from(1);
    };
    let healthy = status::healthy(coverage.as_ref(), scores.as_ref());
    let nsfw_line = nsfw_status(scores);
    let text = match coverage {
        None => "scanning was never configured\n".into(),
        Some(found) => format!(
            "{}clean={} never_scanned={} overdue={} too_large={} failing={} infected={}\n\
             {nsfw_line}",
            describe(found.policy),
            found.clean,
            found.never_scanned,
            found.overdue,
            found.too_large,
            found.failing,
            found.infected,
        ),
    };
    // Not println!: a closed stdout must not turn into a panic.
    let _ = io::Write::write_all(&mut io::stdout(), text.as_bytes());
    ExitCode::from(u8::from(!healthy))
}

async fn run_prune(
    cli: &Cli,
    job: Option<JobKind>,
    lookup: impl Fn(&str) -> Option<String>,
) -> ExitCode {
    let pool = match database_only(cli, lookup).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
    let kinds = job.map_or(JobKind::ALL.to_vec(), |kind| vec![kind]);
    let mut code = ExitCode::SUCCESS;
    let mut queued = String::new();
    for kind in kinds {
        let outcome = match jobs::enqueue(&pool, kind).await {
            Ok(jobs::Enqueued::Created(_)) => "created",
            Ok(jobs::Enqueued::Existing(_)) => "already queued",
            Err(_) => {
                eprintln!("maintenance: prune failed");
                code = ExitCode::from(1);
                continue;
            }
        };
        queued += &format!("{} {outcome}\n", kind.as_str());
    }
    pool.close().await;
    // Not println!: a closed stdout must not turn into a panic.
    let _ = io::Write::write_all(&mut io::stdout(), queued.as_bytes());
    code
}

async fn run_scheduler(cli: &Cli, once: bool, lookup: impl Fn(&str) -> Option<String>) -> ExitCode {
    // One pass keeps the default signals, which can interrupt it.
    let stop = match (!once).then(stop_signal).transpose() {
        Ok(stop) => stop,
        Err(code) => return code,
    };
    let pool = match database_only(cli, lookup).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
    init_job_logs();
    let mut code = ExitCode::SUCCESS;
    if let Some(stop) = stop {
        jobs::scheduler(&pool, &stop).await;
    } else if jobs::schedule_due(&pool).await.is_err() {
        eprintln!("maintenance: scheduling failed");
        code = ExitCode::from(1);
    }
    pool.close().await;
    code
}

/// The catalog with the NSFW scorer, if a socket for it is set.
fn with_scorer(catalog: Catalog, scoring: Option<(nsfw::Scorer, SandboxConfig)>) -> Catalog {
    match scoring {
        Some((scorer, frames)) => catalog.with_scorer(scorer, frames),
        None => catalog,
    }
}

async fn run_worker(settings: Settings, drain: bool) -> ExitCode {
    let scoring = settings.scoring();
    let stop = match stop_signal() {
        Ok(stop) => stop,
        Err(code) => return code,
    };
    let database = DatabaseSettings {
        database: settings.database,
        database_max_connections: settings.database_max_connections,
    };
    let pool = match ready_pool(database).await {
        Ok(pool) => pool,
        Err(code) => return code,
    };
    let Ok(catalog) = settings.public.catalog(pool.clone()) else {
        pool.close().await;
        eprintln!("storage: failed to initialize catalog");
        return ExitCode::from(1);
    };
    // For the nsfw and scans jobs.
    let catalog = with_scorer(catalog, scoring);
    let catalog = match settings.scan_clamd_socket {
        Some(socket) => catalog.with_scanner(Scanner::new(socket, settings.scan_max_bytes)),
        None => catalog,
    };
    init_job_logs();
    let maintenance = Maintenance {
        catalog,
        pool: pool.clone(),
        attribution_days: settings.access.attribution_days,
        expired_link_days: settings.expired_link_days,
        stop,
    };
    let clean = maintenance.work(drain).await;
    pool.close().await;
    ExitCode::from(u8::from(!clean))
}

struct ImportRequest {
    rows: PathBuf,
    files: PathBuf,
    source_max_bytes: u64,
    exclude: BTreeSet<String>,
    apply: bool,
}

/// An import as far as it goes without writing.
struct PlannedImport {
    catalog: Catalog,
    options: Options,
    tools: run::Tools,
    plan: Plan,
    /// Held until the program ends.
    _lock: Option<ImportLock>,
}

/// Not println!: a closed stdout must not turn into a panic.
fn print_report(plan: &Plan, outcome: Option<&run::Outcome>) {
    let text = report::render(plan, outcome);
    let _ = io::Write::write_all(&mut io::stdout(), text.as_bytes());
}

async fn plan_import(
    settings: Settings,
    request: &ImportRequest,
    stop: watch::Receiver<bool>,
) -> Result<PlannedImport, ExitCode> {
    let scoring = settings.scoring();
    let database = DatabaseSettings {
        database: settings.database,
        database_max_connections: settings.database_max_connections,
    };
    let pool = ready_pool(database).await?;
    let unavailable = |_| {
        eprintln!("import: the database is unavailable");
        ExitCode::from(1)
    };
    let policy = scan::newest(&pool).await.map_err(unavailable)?;
    let required = policy.is_some_and(|policy| policy.virus);
    if required && settings.scan_clamd_socket.is_none() {
        eprintln!("import: scanning is required: set SCAN_CLAMD_SOCKET");
        return Err(ExitCode::from(2));
    }
    // What is scanned may be larger than what is taken as an upload.
    let limit = if required {
        settings.scan_max_bytes
    } else {
        settings.public.max_bytes
    };
    let limits = Limits {
        bytes: limit,
        idle: Duration::from_secs(30),
        total: Duration::from_secs(6 * 3600),
    };
    let Ok(catalog) = settings.public.catalog_with(pool.clone(), limits) else {
        eprintln!("storage: failed to initialize catalog");
        return Err(ExitCode::from(1));
    };
    let catalog = with_scorer(catalog, scoring).with_scan_stop(stop);
    let scanner = settings
        .scan_clamd_socket
        .map(|socket| Scanner::new(socket, settings.scan_max_bytes));
    let catalog = match &scanner {
        Some(scanner) => catalog.with_scanner(scanner.clone()),
        None => catalog,
    };
    let scratch = settings.public.scratch_dir().to_path_buf();
    let tools = run::Tools {
        scanner,
        media: SandboxConfig::with_socket_and_scratch(
            settings.media_sandbox_socket,
            limit,
            scratch.clone(),
        ),
        scratch,
    };
    let lock = if request.apply {
        let Some(lock) = import_lock(&pool).await.map_err(unavailable)? else {
            eprintln!("import: {}", ImportError::Running);
            return Err(ExitCode::from(1));
        };
        Some(lock)
    } else {
        None
    };
    let options = Options {
        files: request.files.clone(),
        source_max_bytes: request.source_max_bytes,
        limit,
        exclude: request.exclude.clone(),
    };
    let rows = request.rows.clone();
    let rows = tokio::task::spawn_blocking(move || {
        read_rows(File::open(rows).map_err(|_| SourceError::Io)?)
    })
    .await
    .unwrap_or(Err(SourceError::Io));
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64);
    let planned = async { plan::make(&catalog, rows?, &options, now_ms).await };
    let plan = planned.await.map_err(|error| {
        eprintln!("import: {error}");
        ExitCode::from(if matches!(error, ImportError::Exclude(_)) {
            2
        } else {
            1
        })
    })?;
    Ok(PlannedImport {
        catalog,
        options,
        tools,
        plan,
        _lock: lock,
    })
}

async fn run_import(settings: Settings, request: ImportRequest) -> ExitCode {
    let stop = match stop_signal() {
        Ok(stop) => stop,
        Err(code) => return code,
    };
    init_job_logs();
    let mut stopped = stop.clone();
    let planned = tokio::select! {
        biased;
        _ = stopped.wait_for(|&stopping| stopping) => {
            eprintln!("import: interrupted; nothing was written");
            return ExitCode::from(1);
        }
        planned = plan_import(settings, &request, stop) => planned,
    };
    let planned = match planned {
        Ok(planned) => planned,
        Err(code) => return code,
    };
    let plan = &planned.plan;
    let code = if !request.apply {
        print_report(plan, None);
        u8::from(!plan.problems.is_empty())
    } else if !plan.problems.is_empty() {
        print_report(plan, None);
        eprintln!("import: fix or exclude the problems; nothing was written");
        1
    } else {
        let catalog = &planned.catalog;
        let outcome = run::apply(catalog, plan, &planned.options, &planned.tools).await;
        print_report(plan, Some(&outcome));
        u8::from(outcome.stopped.is_some() || !outcome.unchecked.is_empty())
    };
    // A check that was cut off may still hold a connection.
    let _ = timeout(Duration::from_millis(500), planned.catalog.pool().close()).await;
    ExitCode::from(code)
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
    let result = match command {
        StaffCommand::Tui => staff_tui::run(endpoint).await,
        other => staff_cli::run(other, endpoint).await,
    };
    match result {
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
    let status_settings = settings.server_status_settings();
    let limit_config = settings.limit_config();
    let status_sockets = StatusSockets {
        media: settings.media_sandbox_socket.clone(),
        frames: settings.scan_nsfw_frames_socket.clone(),
        previews: settings.access.preview.socket.clone(),
    };
    let scoring = settings.scoring();
    let pool = db::connect_with_max(settings.database, settings.database_max_connections)
        .await
        .map_err(|_| "database: failed to connect to PostgreSQL")?;
    let catalog = settings
        .public
        .catalog(pool.clone())
        .map_err(|_| "storage: failed to initialize catalog")?;
    let catalog = with_scorer(catalog, scoring)
        .with_scan_slots(settings.scan_uploads)
        .with_score_slots(settings.scan_nsfw_uploads);
    let media_config = Arc::new(SandboxConfig {
        picture_max_bytes: settings.media_max_input_bytes,
        ..SandboxConfig::with_socket_and_scratch(
            settings.media_sandbox_socket,
            settings.public.max_bytes,
            settings.public.scratch_dir().to_path_buf(),
        )
    });
    let metrics = Arc::new(Metrics::default());
    let limiter = Limiter::new(pool.clone(), limit_config).with_metrics(Arc::clone(&metrics));
    let staff = Staff::new(pool.clone());
    let scanner = settings
        .scan_clamd_socket
        .map(|socket| Scanner::new(socket, settings.scan_max_bytes));
    let catalog = match &scanner {
        Some(scanner) => catalog.with_scanner(scanner.clone()),
        None => catalog,
    };
    let state = PublicState {
        catalog,
        csv_cache: Arc::new(CsvCache::new(settings.public.scratch_dir().to_path_buf())),
        settings: Arc::new(settings.public),
        access: Arc::new(settings.access),
        fetch: Arc::new(settings.fetch),
        staff: staff.clone(),
        media_config,
        poster_cache: media::PosterCache::default(),
        limiter,
        scanner,
        status_settings,
        status_sockets,
        server_drain: settings.server_drain,
        scan_wait: settings.scan_wait,
        shutdown: http::ShutdownTracker::default(),
        metrics,
        metrics_token: settings.metrics_token,
        #[cfg(test)]
        test_fetcher: None,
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
