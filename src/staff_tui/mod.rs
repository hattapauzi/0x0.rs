//! Full-screen terminal interface for staff (`0x0 staff tui`).

pub mod accounts;
pub mod action;
pub mod app;
pub mod audit;
pub mod dialog;
pub mod draw;
pub mod networks;
pub mod picture;
pub mod safe;
#[cfg(test)]
mod screen_tests;
pub mod status;
pub mod tokens;

use std::{
    fs,
    io::{self, IsTerminal, Stdout, Write},
    mem::ManuallyDrop,
    os::fd::{AsRawFd, RawFd},
    panic::PanicHookInfo,
    sync::{Arc, Mutex},
    time::Duration,
};

use crossterm::{
    cursor::Show,
    event::{DisableBracketedPaste, EnableBracketedPaste, EventStream},
    execute,
    terminal::{
        Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
        enable_raw_mode,
    },
};
use futures_util::StreamExt;
use ratatui::{Terminal, backend::CrosstermBackend};
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{mpsc, oneshot},
    task::AbortHandle,
};
use uuid::Uuid;
use zero_host::staff::{SESSION_COOKIE_NAME, impact::ActionKind};
use zeroize::Zeroizing;

use crate::staff_client::{
    Api, CliError, ExchangeError, Input, Interrupts, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT,
    RESTORE_TIMEOUT, StaffEndpoint, failed, usage,
};
use app::{App, Failure, ListFilter, Me, Request, RequestKind};

/// Previews can decode long videos in the sidecar and return up to 1 MiB of text + JSON.
pub(crate) const PREVIEW_TIMEOUT: Duration = Duration::from_secs(640);
pub(crate) const PREVIEW_MAX_BYTES: usize = 32 * 1024 * 1024;
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

fn restore_terminal() {
    let mut out = io::stdout();
    let _ = execute!(out, DisableBracketedPaste, LeaveAlternateScreen, Show);
    let _ = out.flush();
    let _ = disable_raw_mode();
}

type PanicHook = Box<dyn Fn(&PanicHookInfo<'_>) + Send + Sync + 'static>;

struct TerminalGuard {
    /// Never dropped: Ratatui would report a cursor it cannot show with `eprintln!`, which
    /// panics on a terminal that is gone, before the logout. `restore_terminal` shows it.
    terminal: ManuallyDrop<Terminal<CrosstermBackend<Stdout>>>,
    prev_hook: Option<PanicHook>,
}

impl TerminalGuard {
    fn enter() -> Result<Self, CliError> {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {
            restore_terminal();
            let _ = io::stderr().write_all(b"staff: terminal interface panicked\n");
        }));

        if enable_raw_mode().is_err() {
            std::panic::set_hook(prev);
            return Err(failed("cannot enter raw terminal mode"));
        }
        if execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste).is_err() {
            restore_terminal();
            std::panic::set_hook(prev);
            return Err(failed("cannot enter alternate screen"));
        }
        let backend = CrosstermBackend::new(io::stdout());
        let terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(_) => {
                restore_terminal();
                std::panic::set_hook(prev);
                return Err(failed("cannot initialize terminal"));
            }
        };
        Ok(Self {
            terminal: ManuallyDrop::new(terminal),
            prev_hook: Some(prev),
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
        if !std::thread::panicking()
            && let Some(prev) = self.prev_hook.take()
        {
            std::panic::set_hook(prev);
        }
    }
}

fn validate_terminal(endpoint: &StaffEndpoint) -> Result<(), CliError> {
    if endpoint.password_stdin {
        return Err(usage("--password-stdin cannot be used with `staff tui`"));
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(usage("`staff tui` requires a terminal"));
    }
    if fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_err()
    {
        return Err(usage("no controlling terminal"));
    }
    let (w, h) = crossterm::terminal::size().map_err(|_| usage("cannot read terminal size"))?;
    if w < 80 || h < 24 {
        return Err(usage("terminal must be at least 80x24"));
    }
    Ok(())
}

pub async fn run(endpoint: StaffEndpoint) -> Result<(), CliError> {
    validate_terminal(&endpoint)?;
    let url = endpoint
        .url
        .ok_or_else(|| usage("set --endpoint or STAFF_ENDPOINT"))?;
    let name = endpoint
        .login
        .ok_or_else(|| usage("set --login or STAFF_LOGIN"))?;
    let mut api = Api::new(&url, endpoint.ca_cert.as_deref())?;

    let input = Input { stdin: false };
    let mut interrupts = Interrupts::new()?;
    let password = interrupts.guard(input.password("Password: ")).await?;

    api.login(&name, &password).await?;
    drop(password);

    let me_value = match api.get("/me").await {
        Ok(v) => v,
        Err(err) => {
            let _ = tokio::time::timeout(LOGOUT_TIMEOUT, api.delete("/sessions/current")).await;
            return Err(err);
        }
    };
    let Some(me) = Me::from_value(&me_value) else {
        let _ = tokio::time::timeout(LOGOUT_TIMEOUT, api.delete("/sessions/current")).await;
        return Err(failed("invalid /me response"));
    };

    let (mut app, initial_reqs) = App::new(me);
    if let Some(msg) = app.fatal_error {
        let _ = tokio::time::timeout(LOGOUT_TIMEOUT, api.delete("/sessions/current")).await;
        return Err(failed(msg));
    }

    let api = Arc::new(Mutex::new(api));
    let mut guard = TerminalGuard::enter()?;
    app.pixels = picture::Pixels::detect(app.colours);
    // A terminal that does not know the question may have printed it.
    let _ = execute!(io::stdout(), Clear(ClearType::All));
    if let Ok(area) = guard.terminal.size() {
        app.size = (area.width, area.height);
    }

    let loop_result = run_loop(&mut guard.terminal, &api, &mut app, initial_reqs).await;
    drop(guard);
    let loop_result = with_warning(loop_result, app.unfinished());

    let logout_ok = if app.reauth.is_some() {
        true
    } else {
        let final_api = api.lock().expect("api mutex").clone();
        let ended =
            tokio::time::timeout(LOGOUT_TIMEOUT, final_api.delete("/sessions/current")).await;
        matches!(ended, Ok(Ok(_)))
    };

    match (loop_result, logout_ok) {
        (Ok(()), false) => Err(failed("the session was not ended and lasts until expiry")),
        (Err(error), false) => {
            let _ = writeln!(
                io::stderr(),
                "staff: the session was not ended and lasts until expiry"
            );
            Err(error)
        }
        (result, true) => result,
    }
}

/// Quitting does not wait for a change that was sent; it says so.
fn with_warning(result: Result<(), CliError>, unfinished: Option<String>) -> Result<(), CliError> {
    let Some(message) = unfinished else {
        return result;
    };
    match result {
        Ok(()) => Err(CliError::Failed(message)),
        Err(CliError::Interrupted(code)) => Err(CliError::InterruptedAfter(code, message)),
        Err(error) => {
            let _ = writeln!(io::stderr(), "staff: {message}");
            Err(error)
        }
    }
}

/// Resolves when the terminal behind `fd` is gone. SIGHUP reaches only a session leader, so a
/// program started by a script hears nothing, and crossterm spins on the end of input.
fn hang_up(fd: RawFd) -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    // Never joined: it ends with the process.
    std::thread::spawn(move || {
        let mut watched = libc::pollfd {
            fd,
            events: 0, // hang-up and error are reported anyway
            revents: 0,
        };
        loop {
            // SAFETY: one valid pollfd, and the count says one.
            let ready = unsafe { libc::poll(&mut watched, 1, -1) };
            if ready > 0 {
                break;
            }
            if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                // Cannot watch: never report a hang-up that may not be one.
                std::mem::forget(tx);
                return;
            }
        }
        let _ = tx.send(());
    });
    rx
}

async fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    api: &Arc<Mutex<Api>>,
    app: &mut App,
    initial_reqs: Vec<Request>,
) -> Result<(), CliError> {
    let mut sigint = signal(SignalKind::interrupt()).map_err(|_| failed("cannot watch signals"))?;
    let mut sigterm =
        signal(SignalKind::terminate()).map_err(|_| failed("cannot watch signals"))?;
    let mut sighup = signal(SignalKind::hangup()).map_err(|_| failed("cannot watch signals"))?;

    let mut hung_up = hang_up(io::stdin().as_raw_fd());

    let (tx, mut rx) = mpsc::unbounded_channel();
    // The one request that costs the server enough to be worth giving up.
    let mut preview = None;
    spawn_requests(api, &tx, initial_reqs, &mut preview);

    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    terminal
        .draw(|f| draw::draw(app, f))
        .map_err(|_| failed("cannot draw terminal"))?;

    loop {
        if app.should_quit() {
            if let Some(msg) = app.fatal_error {
                return Err(failed(msg));
            }
            return Ok(());
        }

        tokio::select! {
            biased;
            _ = sigint.recv() => return Err(CliError::Interrupted(130)),
            _ = sigterm.recv() => return Err(CliError::Interrupted(143)),
            _ = sighup.recv() => return Err(CliError::Interrupted(129)),
            _ = &mut hung_up => return Err(CliError::Interrupted(129)),
            Some((req, res)) = rx.recv() => {
                let follow = app.answer(req, res);
                spawn_requests(api, &tx, follow, &mut preview);
            }
            maybe_event = events.next() => {
                match maybe_event {
                    Some(Ok(ev)) => {
                        let follow = app.event(ev);
                        spawn_requests(api, &tx, follow, &mut preview);
                    }
                    Some(Err(_)) | None => return Ok(()),
                }
            }
            _ = tick.tick(), if app.needs_tick() => {
                app.tick();
                let follow = app.poll();
                spawn_requests(api, &tx, follow, &mut preview);
            }
        }

        drop_abandoned(app, &mut preview);
        terminal
            .draw(|f| draw::draw(app, f))
            .map_err(|_| failed("cannot draw terminal"))?;
    }
}

/// Stops a preview whose file was left or reloaded: the server then frees its slot.
fn drop_abandoned(app: &mut App, preview: &mut Option<(u64, AbortHandle)>) {
    if let Some((id, task)) = preview
        && app.abandoned(*id)
    {
        task.abort();
        *preview = None;
    }
}

fn spawn_requests(
    api: &Arc<Mutex<Api>>,
    tx: &mpsc::UnboundedSender<(Request, Result<Value, Failure>)>,
    reqs: Vec<Request>,
    preview: &mut Option<(u64, AbortHandle)>,
) {
    for req in reqs {
        let api = Arc::clone(api);
        let tx = tx.clone();
        let id = req.id;
        let is_preview = matches!(req.kind, RequestKind::Preview { .. });
        let task = tokio::spawn(async move {
            let res = execute_request(&api, &req.kind).await;
            let _ = tx.send((req, res));
        });
        if is_preview {
            *preview = Some((id, task.abort_handle()));
        }
    }
}

pub(crate) fn apply_timeout(kind: ActionKind) -> Duration {
    match kind {
        ActionKind::Restore | ActionKind::Allow => RESTORE_TIMEOUT,
        _ => REQUEST_TIMEOUT,
    }
}

pub(crate) fn request_limits(kind: &RequestKind) -> (Duration, usize) {
    match kind {
        RequestKind::Preview { .. } => (PREVIEW_TIMEOUT, PREVIEW_MAX_BYTES),
        RequestKind::ActionApply { kind, .. } => (apply_timeout(*kind), MAX_RESPONSE_BYTES),
        _ => (REQUEST_TIMEOUT, MAX_RESPONSE_BYTES),
    }
}

async fn execute_request(api: &Arc<Mutex<Api>>, kind: &RequestKind) -> Result<Value, Failure> {
    let mut client = api.lock().expect("api mutex").clone();

    if let RequestKind::Login { name, password } = kind {
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({ "name": name, "password": password.as_str() }))
                .map_err(|_| Failure::Other("invalid request".to_owned()))?,
        );
        let payload = body.to_vec();
        drop(body);
        let (status, headers, bytes) = client
            .exchange_raw(
                Method::POST,
                "/sessions",
                Some(payload),
                REQUEST_TIMEOUT,
                MAX_RESPONSE_BYTES,
            )
            .await
            .map_err(|err| map_exchange_error(err, false))?;
        let value = map_http_response(status, &headers, &bytes)?;
        let prefix = format!("{SESSION_COOKIE_NAME}=");
        let mut cookie = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()?.split(';').next())
            .find(|pair| pair.starts_with(&prefix))
            .and_then(|pair| header::HeaderValue::from_str(pair).ok())
            .ok_or_else(|| Failure::Other("login returned no session".to_owned()))?;
        cookie.set_sensitive(true);
        let csrf = value["csrf_token"]
            .as_str()
            .ok_or_else(|| Failure::Other("login returned no session".to_owned()))?
            .to_owned();
        client.set_session(cookie, csrf);
        *api.lock().expect("api mutex") = client;
        return Ok(value);
    }

    let (method, path, body) = match kind {
        RequestKind::ListFiles { filter, after } => {
            let f = match filter {
                ListFilter::Flagged => "flagged=true",
                ListFilter::Unchecked => "unchecked=true",
                ListFilter::Blocked => "blocked=true",
                ListFilter::Newest => "newest=true",
            };
            let path = match after {
                Some(id) => format!("/files?{f}&after={id}"),
                None => format!("/files?{f}"),
            };
            (Method::GET, path, None)
        }
        RequestKind::Status => (Method::GET, "/status".to_owned(), None),
        RequestKind::FileDetail { subject, after } => {
            let path = match after {
                Some(id) => format!("/files/{subject}?after={id}"),
                None => format!("/files/{subject}"),
            };
            (Method::GET, path, None)
        }
        RequestKind::FileHistory { subject, before } => {
            let path = match before {
                Some(seq) => format!("/files/{subject}/audit?before={seq}"),
                None => format!("/files/{subject}/audit"),
            };
            (Method::GET, path, None)
        }
        RequestKind::FindLink { link_name } => {
            (Method::GET, format!("/files?link={link_name}"), None)
        }
        RequestKind::Search { text } => (
            Method::POST,
            "/files/search".to_owned(),
            Some(json!({ "text": text }).to_string().into_bytes()),
        ),
        RequestKind::Preview { subject } => (
            Method::POST,
            format!("/files/{subject}/preview"),
            Some(b"{}".to_vec()),
        ),
        RequestKind::Me => (Method::GET, "/me".to_owned(), None),
        RequestKind::ActionPreview { body } => (
            Method::POST,
            "/actions/preview".to_owned(),
            Some(
                serde_json::to_vec(body)
                    .map_err(|_| Failure::Other("invalid request".to_owned()))?,
            ),
        ),
        RequestKind::ActionApply { body, .. } => (
            Method::POST,
            "/actions/apply".to_owned(),
            Some(
                serde_json::to_vec(body)
                    .map_err(|_| Failure::Other("invalid request".to_owned()))?,
            ),
        ),
        RequestKind::Networks { after } => (Method::GET, paged("/networks", *after), None),
        RequestKind::NetworkLinks { network } => {
            (Method::GET, format!("/networks/{network}/links"), None)
        }
        RequestKind::Audit { before } => {
            let path = match before {
                Some(seq) => format!("/audit?before={seq}"),
                None => "/audit".to_owned(),
            };
            (Method::GET, path, None)
        }
        RequestKind::Accounts { after } => (Method::GET, paged("/accounts", *after), None),
        RequestKind::Tokens { after } => (Method::GET, paged("/tokens", *after), None),
        RequestKind::PurgeStatus { subject } => (Method::GET, format!("/purges/{subject}"), None),
        RequestKind::Mutate { op, body } => {
            let (method, path) = op.route();
            let body = body
                .as_ref()
                .filter(|_| method != Method::DELETE)
                .map(|b| b.as_str().as_bytes().to_vec());
            (method, path, body)
        }
        RequestKind::Login { .. } => unreachable!(),
    };

    let (timeout, max_bytes) = request_limits(kind);
    // These two change nothing either.
    let reads = method == Method::GET
        || matches!(
            kind,
            RequestKind::Search { .. } | RequestKind::Preview { .. }
        );
    let (status, headers, bytes) = client
        .exchange_raw(method, &path, body, timeout, max_bytes)
        .await
        .map_err(|err| map_exchange_error(err, reads))?;
    // An issued token is in these bytes.
    let bytes = Zeroizing::new(bytes);
    match kind {
        RequestKind::Mutate { .. } | RequestKind::ActionApply { .. } => {
            map_change_response(status, &headers, &bytes)
        }
        _ => map_http_response(status, &headers, &bytes),
    }
}

fn paged(path: &str, after: Option<Uuid>) -> String {
    match after {
        Some(after) => format!("{path}?after={after}"),
        None => path.to_owned(),
    }
}

/// Only a refusal proves that a change did not happen: a proxy's 502 or a broken answer does not.
/// 503 stays a wait, which the screens word accordingly.
fn map_change_response(
    status: StatusCode,
    headers: &header::HeaderMap,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let unclear = |_| Failure::Unknown;
    match map_http_response(status, headers, bytes) {
        Err(err @ Failure::Other(_)) if !status.is_client_error() => Err(unclear(err)),
        other => other,
    }
}

fn map_exchange_error(err: ExchangeError, reads: bool) -> Failure {
    match (err, reads) {
        (ExchangeError::Connect, _) => Failure::Offline,
        (ExchangeError::Timeout, true) => Failure::Other("request timed out".to_owned()),
        (ExchangeError::TooLarge, true) => Failure::Other("response is too large".to_owned()),
        (ExchangeError::Transport, true) => Failure::Other("request failed".to_owned()),
        (ExchangeError::Timeout | ExchangeError::Transport | ExchangeError::TooLarge, false) => {
            Failure::Unknown
        }
    }
}

fn map_http_response(
    status: StatusCode,
    headers: &header::HeaderMap,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let value: Option<Value> = serde_json::from_slice(bytes).ok();
    if status.is_success() {
        return value.ok_or_else(|| Failure::Other("invalid response".to_owned()));
    }
    let error = value
        .as_ref()
        .and_then(|v| v["error"].as_str())
        .unwrap_or("unexpected response");
    match status {
        StatusCode::UNAUTHORIZED => Err(Failure::Unauthenticated),
        StatusCode::FORBIDDEN => Err(Failure::Forbidden),
        StatusCode::NOT_FOUND => Err(Failure::NotFound),
        StatusCode::CONFLICT => {
            let reason = if error == "no preview" {
                value
                    .as_ref()
                    .and_then(|v| v["reason"].as_str())
                    .unwrap_or(error)
            } else {
                error
            };
            Err(Failure::Conflict(reason.to_owned()))
        }
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
            let wait = headers
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let unavailable = status == StatusCode::SERVICE_UNAVAILABLE;
            Err(Failure::Wait(error.to_owned(), wait, unavailable))
        }
        _ => Err(Failure::Other(format!(
            "server answered {}: {error}",
            status.as_u16()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    #[tokio::test]
    async fn leaving_a_file_or_reloading_it_gives_up_its_preview() {
        let me = Me {
            account_id: Uuid::new_v4().to_string(),
            name: "alice".to_owned(),
            role: app::Role::Admin,
            version: Some("0.7.0".to_owned()),
        };
        let key = |app: &mut App, code| {
            app.event(app::Event::Key(app::KeyEvent::new(
                code,
                app::KeyModifiers::NONE,
            )))
        };
        for leave in [
            app::KeyCode::Esc,
            app::KeyCode::Char('r'),
            app::KeyCode::Char('2'),
        ] {
            let (mut app, reqs) = App::new(me.clone());
            let _ = app.answer(
                reqs[0].clone(),
                Ok(json!({ "files": [{ "subject": Uuid::new_v4().to_string() }] })),
            );
            key(&mut app, app::KeyCode::Enter);
            let asked = key(&mut app, app::KeyCode::Char('v'));
            let task = tokio::spawn(std::future::pending::<()>());
            let mut preview = Some((asked[0].id, task.abort_handle()));
            drop_abandoned(&mut app, &mut preview);
            assert!(preview.is_some(), "still wanted");
            key(&mut app, leave);
            drop_abandoned(&mut app, &mut preview);
            assert!(preview.is_none());
            assert!(task.await.unwrap_err().is_cancelled(), "{leave:?}");
        }
    }

    #[tokio::test]
    async fn a_hang_up_is_noticed_without_a_signal() {
        let (reader, writer) = io::pipe().unwrap();
        let mut hung_up = hang_up(reader.as_raw_fd());
        let early = tokio::time::timeout(Duration::from_millis(50), &mut hung_up).await;
        assert!(early.is_err(), "reported while open: {early:?}");
        drop(writer);
        let gone = tokio::time::timeout(Duration::from_secs(5), hung_up).await;
        assert_eq!(gone, Ok(Ok(())));
    }

    #[test]
    fn preview_gets_640s_and_32mib_limits() {
        let subject = Uuid::new_v4();
        let (timeout, max_bytes) = request_limits(&RequestKind::Preview { subject });
        assert_eq!(timeout, Duration::from_secs(640));
        assert_eq!(max_bytes, 32 * 1024 * 1024);

        let (std_timeout, std_max) = request_limits(&RequestKind::Status);
        assert_eq!(std_timeout, Duration::from_secs(120));
        assert_eq!(std_max, 4 * 1024 * 1024);

        let (restore_timeout, _) = request_limits(&RequestKind::ActionApply {
            kind: ActionKind::Restore,
            body: json!({}),
        });
        assert_eq!(restore_timeout, Duration::from_secs(360));

        let (allow_timeout, _) = request_limits(&RequestKind::ActionApply {
            kind: ActionKind::Allow,
            body: json!({}),
        });
        assert_eq!(allow_timeout, Duration::from_secs(360));

        let (purge_timeout, _) = request_limits(&RequestKind::ActionApply {
            kind: ActionKind::Purge,
            body: json!({}),
        });
        assert_eq!(purge_timeout, Duration::from_secs(120));
    }

    #[test]
    fn one_mib_text_preview_full_of_control_chars_sanitizes_cleanly() {
        let me = Me {
            account_id: Uuid::new_v4().to_string(),
            name: "alice".to_owned(),
            role: app::Role::Admin,
            version: Some("0.7.0".to_owned()),
        };
        let (mut app, reqs) = App::new(me);
        let subject = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({
                "files": [{
                    "subject": subject.to_string(),
                    "name": "hostile.txt",
                    "stored_since": null,
                    "size": 1_048_576,
                    "kind": "text/plain",
                    "blocked": false,
                    "stored": true,
                    "hold_until": null,
                    "link_count": 1,
                    "restriction_count": 0,
                    "nsfw_score": null,
                    "unchecked": [],
                    "block": null
                }],
                "next_after": null
            })),
        );
        let _ = app.event(app::Event::Key(app::KeyEvent::new(
            app::KeyCode::Enter,
            app::KeyModifiers::NONE,
        )));
        let pv = app.event(app::Event::Key(app::KeyEvent::new(
            app::KeyCode::Char('v'),
            app::KeyModifiers::NONE,
        )));

        let pattern = "\x1b[31m\x00\x07\x7f\u{0085}\u{202e}\u{e0001}abc\tdef\n";
        let mut big = String::with_capacity(1024 * 1024 + 64);
        while big.len() < 1024 * 1024 {
            big.push_str(pattern);
        }
        big.truncate(1024 * 1024);

        let _ = app.answer(
            pv[0].clone(),
            Ok(json!({
                "kind": "text",
                "truncated": true,
                "text": big
            })),
        );

        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|f| draw::draw(&app, f)).unwrap();
        let buf = terminal.backend().buffer();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let sym = buf[(x, y)].symbol();
                assert!(
                    !sym.chars()
                        .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{e0001}')),
                    "dangerous char in rendered 1 MiB preview: {sym:?}"
                );
            }
        }
    }

    #[test]
    fn validate_terminal_refuses_password_stdin_with_usage_exit_2() {
        let ep = StaffEndpoint {
            url: Some("https://staff.example".to_owned()),
            ca_cert: None,
            login: Some("alice".to_owned()),
            password_stdin: true,
        };
        let err = validate_terminal(&ep).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn a_change_is_unknown_unless_the_server_refused_it() {
        let headers = header::HeaderMap::new();
        let change = |status, bytes: &[u8]| map_change_response(status, &headers, bytes);
        assert_eq!(change(StatusCode::BAD_GATEWAY, b""), Err(Failure::Unknown));
        assert_eq!(change(StatusCode::CREATED, b"{"), Err(Failure::Unknown));
        assert_eq!(
            change(
                StatusCode::UNPROCESSABLE_ENTITY,
                br#"{"error":"invalid token name"}"#
            ),
            Err(Failure::Other(
                "server answered 422: invalid token name".to_owned()
            ))
        );
    }

    #[test]
    fn quitting_with_an_unfinished_change_fails_and_says_so() {
        let warned = |result| with_warning(result, Some("A token may exist".to_owned()));
        let quit = warned(Ok(())).unwrap_err();
        assert_eq!(quit.exit_code(), 1);
        assert_eq!(quit.to_string(), "staff: A token may exist");
        let signal = warned(Err(CliError::Interrupted(143))).unwrap_err();
        assert_eq!(signal.exit_code(), 143);
        assert!(signal.to_string().contains("A token may exist"));
        assert!(with_warning(Ok(()), None).is_ok());
    }

    #[test]
    fn maps_http_statuses_to_failures() {
        let headers = header::HeaderMap::new();
        assert_eq!(
            map_http_response(StatusCode::UNAUTHORIZED, &headers, b"{}"),
            Err(Failure::Unauthenticated)
        );
        assert_eq!(
            map_http_response(StatusCode::FORBIDDEN, &headers, b"{}"),
            Err(Failure::Forbidden)
        );
        assert_eq!(
            map_http_response(StatusCode::NOT_FOUND, &headers, b"{}"),
            Err(Failure::NotFound)
        );
        assert_eq!(
            map_http_response(
                StatusCode::CONFLICT,
                &headers,
                br#"{"error":"no preview","reason":"malware"}"#
            ),
            Err(Failure::Conflict("malware".to_owned()))
        );
        let mut retry = header::HeaderMap::new();
        retry.insert(header::RETRY_AFTER, "7".parse().unwrap());
        assert_eq!(
            map_http_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &retry,
                br#"{"error":"busy"}"#
            ),
            Err(Failure::Wait("busy".to_owned(), Some(7), true))
        );
    }
}
