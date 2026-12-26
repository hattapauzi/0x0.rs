//! `0x0 staff`: a client of the private staff API. It needs no server configuration, holds one
//! session for one command and ends that session on every exit path.

use std::{
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::{Certificate, Client, Method, StatusCode, Url, header, redirect};
use serde_json::{Map, Value, json};
use tokio::{
    signal::unix::{Signal, SignalKind, signal},
    sync::oneshot,
};
use uuid::Uuid;
use zero_host::{
    names::is_link_name,
    staff::{MAX_PASSWORD_BYTES, SESSION_COOKIE_NAME},
};
use zeroize::Zeroizing;

use crate::config::{
    AccountCommand, ActionArgs, ActionCommand, ActionType, FileCommand, NetworkCommand, PageArgs,
    PurgeCommand, StaffCommand, TokenCommand,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Applying a restore reads the file twice and scans it. Longer than a confirmation lasts.
const RESTORE_TIMEOUT: Duration = Duration::from_secs(360);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CA_BYTES: u64 = 1024 * 1024;

/// Where to connect and who to sign in as. No field holds a secret.
pub struct StaffEndpoint {
    pub url: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub login: Option<String>,
    pub password_stdin: bool,
}

/// Messages are already safe to print on a terminal.
#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Failed(String),
    Interrupted(u8),
    /// A signal that arrived during work which had to finish, with what that work did.
    InterruptedAfter(u8, String),
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Failed(_) => 1,
            Self::Usage(_) => 2,
            Self::Interrupted(code) | Self::InterruptedAfter(code, _) => *code,
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(message) | Self::Failed(message) => write!(f, "staff: {message}"),
            Self::InterruptedAfter(_, message) => write!(f, "staff: interrupted; {message}"),
            Self::Interrupted(_) => {
                f.write_str("staff: interrupted; check the audit log for any change in flight")
            }
        }
    }
}

impl std::error::Error for CliError {}

fn usage(message: &str) -> CliError {
    CliError::Usage(message.to_owned())
}

fn failed(message: &str) -> CliError {
    CliError::Failed(message.to_owned())
}

/// Escapes everything a terminal could act on: C0 (including ESC), DEL, C1, BiDi controls and the
/// Unicode line separators. Applied to serialized JSON the result is still the same JSON, because
/// those characters can only occur raw inside strings; the structural newlines are kept.
fn escape(text: &str, keep_newlines: bool) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        let dangerous = c.is_control()
            || matches!(
                c,
                '\u{61c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            );
        if dangerous && !(keep_newlines && c == '\n') {
            safe.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            safe.push(c);
        }
    }
    safe
}

fn show(value: &Value) -> Result<(), CliError> {
    let text = serde_json::to_string_pretty(value).map_err(|_| failed("invalid response"))?;
    writeln!(io::stdout().lock(), "{}", escape(&text, true))
        .map_err(|_| failed("cannot write to standard output"))
}

/// Terminal echo stays off until this is dropped, including when an interrupt cancels the read.
struct EchoOff {
    tty: fs::File,
    saved: libc::termios,
}

impl EchoOff {
    fn new(tty: fs::File) -> io::Result<Self> {
        // SAFETY: termios is plain data that tcgetattr fully initializes on success.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and `saved` is a valid out-pointer.
        if unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // SAFETY: the descriptor is open and `quiet` came from tcgetattr.
        if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSAFLUSH, &quiet) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { tty, saved })
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores the attributes read from this same open descriptor.
        unsafe { libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSAFLUSH, &self.saved) };
        let _ = self.tty.write_all(b"\n");
    }
}

/// Reads one line on a detached thread, so an interrupt never has to wait for input.
async fn line_from<R: BufRead>(
    open: impl FnOnce() -> R + Send + 'static,
) -> Result<Zeroizing<String>, CliError> {
    let (send, receive) = oneshot::channel();
    std::thread::spawn(move || {
        let mut line = Zeroizing::new(String::with_capacity(MAX_PASSWORD_BYTES + 3));
        // Opened here because a locked standard input cannot move between threads.
        let read = open()
            .take((MAX_PASSWORD_BYTES + 3) as u64)
            .read_line(&mut line);
        let _ = send.send(read.map(|_| line));
    });
    let mut line = receive
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| failed("cannot read input"))?;
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(line)
}

#[derive(Clone, Copy)]
struct Input {
    stdin: bool,
}

impl Input {
    /// Protected standard input when asked for, the controlling terminal otherwise.
    async fn read(self, prompt: &str, secret: bool) -> Result<Zeroizing<String>, CliError> {
        if self.stdin {
            if io::stdin().is_terminal() {
                return Err(usage(
                    "--password-stdin refuses a terminal; omit it to be prompted",
                ));
            }
            if !secret {
                let _ = write!(io::stderr(), "{prompt}");
                let _ = writeln!(io::stderr());
            }
            return line_from(|| io::stdin().lock()).await;
        }
        let no_tty = |_| usage("no terminal to prompt on; use --password-stdin");
        let mut tty = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(no_tty)?;
        let _echo = match secret {
            true => Some(EchoOff::new(tty.try_clone().map_err(no_tty)?).map_err(no_tty)?),
            false => None,
        };
        tty.write_all(prompt.as_bytes()).map_err(no_tty)?;
        line_from(move || io::BufReader::new(tty)).await
    }

    async fn password(self, prompt: &str) -> Result<Zeroizing<String>, CliError> {
        let password = self.read(prompt, true).await?;
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES || password.contains('\0') {
            return Err(usage("password must be between 1 and 1024 bytes"));
        }
        Ok(password)
    }

    /// A password being set: typed twice on a terminal.
    async fn new_password(self) -> Result<Zeroizing<String>, CliError> {
        let password = self.password("New account password: ").await?;
        if !self.stdin && *self.password("Repeat new password: ").await? != *password {
            return Err(usage("passwords do not match"));
        }
        Ok(password)
    }
}

/// The protected destination of a newly issued token, opened before the token exists.
enum Destination {
    File {
        file: fs::File,
        path: PathBuf,
        keep: bool,
    },
    Terminal,
}

impl Destination {
    fn open(path: Option<&Path>) -> Result<Self, CliError> {
        let Some(path) = path else {
            return if io::stdout().is_terminal() {
                Ok(Self::Terminal)
            } else {
                Err(usage(
                    "standard output is not a terminal; give --output-file for the token",
                ))
            };
        };
        // Exclusive creation also refuses a symbolic link in the final component.
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| usage("cannot create --output-file; it must not already exist"))?;
        let destination = Self::File {
            file,
            path: path.to_owned(),
            keep: false,
        };
        if let Self::File { file, .. } = &destination {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| failed("cannot protect --output-file"))?;
        }
        Ok(destination)
    }

    fn write(&mut self, token: &str) -> io::Result<()> {
        match self {
            Self::File { file, keep, .. } => {
                writeln!(file, "{token}")?;
                file.sync_all()?;
                *keep = true;
                Ok(())
            }
            Self::Terminal => writeln!(io::stdout().lock(), "{}", escape(token, false)),
        }
    }
}

impl Drop for Destination {
    fn drop(&mut self) {
        if let Self::File {
            path, keep: false, ..
        } = self
        {
            let _ = fs::remove_file(path);
        }
    }
}

struct Api {
    client: Client,
    origin: String,
    cookie: Option<header::HeaderValue>,
    csrf: String,
}

impl Api {
    fn new(url: &str, ca_cert: Option<&Path>) -> Result<Self, CliError> {
        let bad =
            || usage("endpoint must be a bare https:// origin, such as https://staff.example");
        let parsed = Url::parse(url).map_err(|_| bad())?;
        let origin = parsed.origin().ascii_serialization();
        // Anything beyond the origin (credentials, path, query) makes these differ.
        if parsed.scheme() != "https" || url.strip_suffix('/').unwrap_or(url) != origin {
            return Err(bad());
        }
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT);
        if let Some(path) = ca_cert {
            let bad_ca = || usage("--ca-cert must be a readable PEM certificate file");
            let mut pem = Vec::new();
            fs::File::open(path)
                .and_then(|file| file.take(MAX_CA_BYTES).read_to_end(&mut pem))
                .map_err(|_| bad_ca())?;
            let certificates = Certificate::from_pem_bundle(&pem).map_err(|_| bad_ca())?;
            if certificates.is_empty() {
                return Err(bad_ca());
            }
            builder = builder.tls_certs_merge(certificates);
        }
        Ok(Self {
            client: builder
                .build()
                .map_err(|_| failed("cannot initialize TLS"))?,
            origin,
            cookie: None,
            csrf: String::new(),
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(header::HeaderMap, Value), CliError> {
        let (status, headers, bytes) = self.exchange(method, path, body, REQUEST_TIMEOUT).await?;
        let value = answer(status, &headers, &bytes)?;
        Ok((headers, value))
    }

    /// One request and its whole, bounded response, whatever its status.
    async fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        limit: Duration,
    ) -> Result<(StatusCode, header::HeaderMap, Vec<u8>), CliError> {
        let mut request = self
            .client
            .request(method.clone(), format!("{}/api/v1{path}", self.origin))
            .timeout(limit);
        if let Some(cookie) = &self.cookie {
            request = request.header(header::COOKIE, cookie);
        }
        if method != Method::GET {
            request = request
                .header(header::ORIGIN, &self.origin)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-csrf-token", &self.csrf);
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        let transport = |error: reqwest::Error| {
            failed(if error.is_timeout() {
                "request timed out"
            } else if error.is_connect() {
                "connection failed (check the endpoint and its TLS certificate)"
            } else {
                "request failed"
            })
        };
        let mut response = request.send().await.map_err(transport)?;
        let status = response.status();
        let headers = response.headers().clone();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(failed("response is too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, headers, bytes))
    }

    async fn get(&self, path: &str) -> Result<Value, CliError> {
        Ok(self.send(Method::GET, path, None).await?.1)
    }

    async fn post(&self, method: Method, path: &str, body: &Value) -> Result<Value, CliError> {
        let body = serde_json::to_vec(body).map_err(|_| failed("invalid request"))?;
        Ok(self.send(method, path, Some(body)).await?.1)
    }

    async fn delete(&self, path: &str) -> Result<Value, CliError> {
        Ok(self.send(Method::DELETE, path, None).await?.1)
    }

    async fn login(&mut self, name: &str, password: &str) -> Result<(), CliError> {
        let body = serde_json::to_vec(&json!({ "name": name, "password": password }))
            .map_err(|_| failed("invalid request"))?;
        let (headers, value) = self.send(Method::POST, "/sessions", Some(body)).await?;
        let prefix = format!("{SESSION_COOKIE_NAME}=");
        let mut cookie = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok()?.split(';').next())
            .find(|pair| pair.starts_with(&prefix))
            .and_then(|pair| header::HeaderValue::from_str(pair).ok())
            .ok_or_else(|| failed("login returned no session"))?;
        cookie.set_sensitive(true);
        self.csrf = value["csrf_token"]
            .as_str()
            .ok_or_else(|| failed("login returned no session"))?
            .to_owned();
        self.cookie = Some(cookie);
        Ok(())
    }
}

/// The body of a successful response, or the server's refusal.
fn answer(
    status: StatusCode,
    headers: &header::HeaderMap,
    bytes: &[u8],
) -> Result<Value, CliError> {
    let value: Option<Value> = serde_json::from_slice(bytes).ok();
    if !status.is_success() {
        let message = value
            .as_ref()
            .and_then(|value| value["error"].as_str())
            .unwrap_or("unexpected response");
        let retry = headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(|secs| format!(" (retry after {secs} s)"))
            .unwrap_or_default();
        return Err(CliError::Failed(escape(
            &format!("server answered {}: {message}{retry}", status.as_u16()),
            false,
        )));
    }
    value.ok_or_else(|| failed("invalid response"))
}

/// The link name in a public URL or bare `<id><ext>`, read locally and never fetched.
fn link_name(given: &str) -> Result<String, CliError> {
    let name = if given.contains("://") {
        Url::parse(given)
            .ok()
            .filter(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
            .and_then(|url| url.path().strip_prefix('/').map(str::to_owned))
    } else {
        Some(given.to_owned())
    };
    name.filter(|name| is_link_name(name))
        .ok_or_else(|| usage("give a file's public URL or its <id><ext>"))
}

/// Everything secret or local is gathered before signing in.
struct Prepared {
    new_password: Option<Zeroizing<String>>,
    destination: Option<Destination>,
}

async fn prepare(command: &StaffCommand, input: Input) -> Result<Prepared, CliError> {
    let mut prepared = Prepared {
        new_password: None,
        destination: None,
    };
    match command {
        StaffCommand::Account {
            command: AccountCommand::Create { .. },
        }
        | StaffCommand::Account {
            command:
                AccountCommand::Update {
                    reset_password: true,
                    ..
                },
        } => prepared.new_password = Some(input.new_password().await?),
        StaffCommand::Token {
            command: TokenCommand::Issue { output_file, .. },
        } => prepared.destination = Some(Destination::open(output_file.as_deref())?),
        StaffCommand::File {
            command: FileCommand::Find { link },
        } => drop(link_name(link)?),
        _ => {}
    }
    Ok(prepared)
}

fn page(path: &str, page: &PageArgs) -> String {
    let query: Vec<String> = [
        page.after.map(|after| format!("after={after}")),
        page.limit.map(|limit| format!("limit={limit}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", query.join("&"))
    }
}

/// How long to wait for an apply to be answered.
fn apply_timeout(kind: ActionType) -> Duration {
    match kind {
        // `allow` lifts a block as `restore` does, and reads the file first.
        ActionType::Restore | ActionType::Allow => RESTORE_TIMEOUT,
        _ => REQUEST_TIMEOUT,
    }
}

fn strings(ids: &[Uuid]) -> Value {
    ids.iter().map(Uuid::to_string).collect::<Vec<_>>().into()
}

fn action_body(args: &ActionArgs) -> Value {
    let mut action = Map::new();
    action.insert("type".into(), json!(args.kind.as_str()));
    if !args.subject.is_empty() {
        action.insert("subjects".into(), strings(&args.subject));
    }
    if !args.restriction.is_empty() {
        action.insert("restriction_ids".into(), strings(&args.restriction));
    }
    if let Some(network) = args.network {
        action.insert("network_id".into(), json!(network.to_string()));
    }
    if let Some(seconds) = args.hold_seconds {
        action.insert("hold_seconds".into(), json!(seconds));
    }
    if let Some(until) = &args.hold_until {
        action.insert("hold_until".into(), json!(until));
    }
    json!({ "action": action, "reason": args.reason })
}

/// Previews, shows the impact and applies only what the operator types back in this session.
async fn action(api: &Api, input: Input, command: &ActionCommand) -> Result<(), CliError> {
    let (args, apply) = match command {
        ActionCommand::Preview(args) => (args, false),
        ActionCommand::Apply(args) => (args, true),
    };
    let mut body = action_body(args);
    let mut impact = api.post(Method::POST, "/actions/preview", &body).await?;
    // The confirmation secret is only usable inside this session and is never shown.
    let confirmation = impact
        .as_object_mut()
        .and_then(|fields| fields.remove("confirmation"))
        .ok_or_else(|| failed("invalid response"))?;
    show(&impact)?;
    if !apply {
        return Ok(());
    }
    let bulk = impact["requires_bulk_consent"].as_bool().unwrap_or(true);
    let phrase = match bulk {
        true => format!(
            "apply bulk {}",
            impact["affected"]["alias_count"].as_i64().unwrap_or(0)
        ),
        false => "apply".to_owned(),
    };
    let prompt = format!("Type \"{phrase}\" to apply the impact shown above: ");
    if *input.read(&prompt, false).await? != phrase {
        return Err(failed("not confirmed; nothing changed"));
    }
    body["confirmation"] = confirmation;
    body["confirm_bulk"] = json!(bulk);
    let body = serde_json::to_vec(&body).map_err(|_| failed("invalid request"))?;
    let limit = apply_timeout(args.kind);
    let (status, headers, bytes) = api
        .exchange(Method::POST, "/actions/apply", Some(body), limit)
        .await?;
    show(&answer(status, &headers, &bytes)?)
}

async fn execute(
    api: &Api,
    input: Input,
    command: &StaffCommand,
    new_password: Option<Zeroizing<String>>,
) -> Result<(), CliError> {
    let value = match command {
        StaffCommand::Bootstrap { .. } => return Err(usage("bootstrap is a database command")),
        StaffCommand::Account { command } => match command {
            AccountCommand::List(args) => api.get(&page("/accounts", args)).await?,
            AccountCommand::Create { username, role } => {
                let password = new_password.as_deref();
                let body = json!({ "name": username, "role": role, "password": password });
                api.post(Method::POST, "/accounts", &body).await?
            }
            AccountCommand::Update {
                id, role, enabled, ..
            } => {
                let mut body = Map::new();
                if let Some(role) = role {
                    body.insert("role".into(), json!(role));
                }
                if let Some(enabled) = enabled {
                    body.insert("enabled".into(), json!(enabled));
                }
                if let Some(password) = new_password.as_deref() {
                    body.insert("password".into(), json!(password));
                }
                let path = format!("/accounts/{id}");
                api.post(Method::PATCH, &path, &body.into()).await?
            }
        },
        StaffCommand::Token { command } => match command {
            TokenCommand::List(args) => api.get(&page("/tokens", args)).await?,
            TokenCommand::Issue { .. } => return Err(usage("issuing is not cancellable")),
            TokenCommand::Revoke { id } => api.delete(&format!("/tokens/{id}")).await?,
        },
        StaffCommand::File { command } => match command {
            FileCommand::List {
                newest,
                flagged,
                unchecked,
                blocked,
                recheck,
                page: args,
            } => {
                let path = page("/files", args);
                let filter = match (newest, flagged, unchecked, blocked, recheck) {
                    (true, _, _, _, _) => Some("newest=true"),
                    (_, true, _, _, _) => Some("flagged=true"),
                    (_, _, true, _, _) => Some("unchecked=true"),
                    (_, _, _, true, _) => Some("blocked=true"),
                    (_, _, _, _, true) => Some("recheck=true"),
                    _ => None,
                };
                match filter {
                    Some(filter) => {
                        let join = if path.contains('?') { '&' } else { '?' };
                        api.get(&format!("{path}{join}{filter}")).await?
                    }
                    None => api.get(&path).await?,
                }
            }
            FileCommand::Find { link } => {
                api.get(&format!("/files?link={}", link_name(link)?))
                    .await?
            }
            FileCommand::Inspect {
                subject,
                page: args,
            } => api.get(&page(&format!("/files/{subject}"), args)).await?,
            FileCommand::History {
                subject,
                before,
                limit,
            } => {
                api.get(&audit_path(
                    &format!("/files/{subject}/audit"),
                    *before,
                    None,
                    *limit,
                ))
                .await?
            }
        },
        StaffCommand::Action { command } => return action(api, input, command).await,
        StaffCommand::Network { command } => match command {
            NetworkCommand::Block {
                network,
                reason,
                duration_seconds,
                expires_at,
            } => {
                let body = json!({
                    "network": network,
                    "reason": reason,
                    "duration_seconds": duration_seconds,
                    "expires_at": expires_at,
                });
                api.post(Method::POST, "/networks", &body).await?
            }
            NetworkCommand::List(args) => api.get(&page("/networks", args)).await?,
            NetworkCommand::Links { id, limit } => {
                let args = PageArgs {
                    after: None,
                    limit: *limit,
                };
                api.get(&page(&format!("/networks/{id}/links"), &args))
                    .await?
            }
            NetworkCommand::Unblock { id } => api.delete(&format!("/networks/{id}")).await?,
        },
        StaffCommand::Audit {
            before,
            subject,
            limit,
        } => {
            api.get(&audit_path("/audit", *before, *subject, *limit))
                .await?
        }
        StaffCommand::Purge { command } => match command {
            PurgeCommand::Status { subject } => api.get(&format!("/purges/{subject}")).await?,
            PurgeCommand::Retry { subject } => {
                let path = format!("/purges/{subject}/retry");
                api.post(Method::POST, &path, &json!({})).await?
            }
        },
        StaffCommand::Status => api.get("/status").await?,
    };
    show(&value)
}

fn audit_path(
    path: &str,
    before: Option<i64>,
    subject: Option<Uuid>,
    limit: Option<u32>,
) -> String {
    let query: Vec<String> = [
        before.map(|before| format!("before={before}")),
        subject.map(|subject| format!("subject={subject}")),
        limit.map(|limit| format!("limit={limit}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", query.join("&"))
    }
}

fn token_may_exist(error: CliError) -> CliError {
    match error {
        CliError::Failed(message) => CliError::Failed(format!(
            "{message}; a token may exist: check `token list` and revoke any you do not hold"
        )),
        other => other,
    }
}

/// Issues a token and delivers it, or revokes it. A signal must not cancel this part way, or a live
/// token nobody holds would be left behind. Returns what became of the token.
async fn issue(api: &Api, name: &str, destination: Destination) -> Result<String, CliError> {
    let mut destination = destination;
    let body =
        serde_json::to_vec(&json!({ "name": name })).map_err(|_| failed("invalid request"))?;
    // Only an outright refusal proves that no token was created.
    let (status, headers, bytes) = api
        .exchange(Method::POST, "/tokens", Some(body), REQUEST_TIMEOUT)
        .await
        .map_err(token_may_exist)?;
    let mut issued =
        answer(status, &headers, &bytes).map_err(|error| match status.is_client_error() {
            true => error,
            false => token_may_exist(error),
        })?;
    let token = issued
        .as_object_mut()
        .and_then(|fields| fields.remove("token"));
    let id = issued["id"]
        .as_str()
        .and_then(|id| id.parse::<Uuid>().ok())
        .ok_or_else(|| token_may_exist(failed("invalid response")))?;
    let terminal = matches!(destination, Destination::Terminal);
    let delivered = token.as_ref().and_then(Value::as_str).is_some_and(|token| {
        // On a terminal the metadata comes first, then the token.
        (!terminal || show(&issued).is_ok()) && destination.write(token).is_ok()
    });
    if !delivered {
        return Err(match api.delete(&format!("/tokens/{id}")).await {
            Ok(_) => failed("could not deliver the token; it was revoked"),
            Err(_) => CliError::Failed(format!(
                "could not deliver or revoke the token; revoke it with: token revoke {id}"
            )),
        });
    }
    let kept = format!("the token {id} was delivered and kept");
    if !terminal && show(&issued).is_err() {
        return Err(CliError::Failed(format!(
            "cannot write to standard output; {kept}"
        )));
    }
    Ok(kept)
}

struct Interrupts {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl Interrupts {
    fn new() -> Result<Self, CliError> {
        let listen = |kind| signal(kind).map_err(|_| failed("cannot watch signals"));
        Ok(Self {
            interrupt: listen(SignalKind::interrupt())?,
            terminate: listen(SignalKind::terminate())?,
            hangup: listen(SignalKind::hangup())?,
        })
    }

    /// Fails if a signal has already arrived.
    async fn check(&mut self) -> Result<(), CliError> {
        self.guard(std::future::ready(Ok(()))).await
    }

    /// Runs `work` to completion even if a signal arrives, then reports the signal together with
    /// what the work did. A signal that arrived beforehand still prevents it.
    async fn finish(
        &mut self,
        work: impl Future<Output = Result<String, CliError>>,
    ) -> Result<(), CliError> {
        self.check().await?;
        let outcome = work.await;
        match self.check().await {
            Err(CliError::Interrupted(code)) => Err(CliError::InterruptedAfter(
                code,
                match outcome {
                    Ok(done) | Err(CliError::Failed(done) | CliError::Usage(done)) => done,
                    Err(error) => error.to_string(),
                },
            )),
            _ => outcome.map(drop),
        }
    }

    /// Runs `work` unless a signal arrives (or already arrived) first.
    async fn guard<T>(
        &mut self,
        work: impl Future<Output = Result<T, CliError>>,
    ) -> Result<T, CliError> {
        tokio::select! {
            biased;
            _ = self.interrupt.recv() => Err(CliError::Interrupted(130)),
            _ = self.terminate.recv() => Err(CliError::Interrupted(143)),
            _ = self.hangup.recv() => Err(CliError::Interrupted(129)),
            result = work => result,
        }
    }
}

pub async fn run(command: StaffCommand, endpoint: StaffEndpoint) -> Result<(), CliError> {
    let url = endpoint
        .url
        .ok_or_else(|| usage("set --endpoint or STAFF_ENDPOINT"))?;
    let name = endpoint
        .login
        .ok_or_else(|| usage("set --login or STAFF_LOGIN"))?;
    let mut api = Api::new(&url, endpoint.ca_cert.as_deref())?;
    let input = Input {
        stdin: endpoint.password_stdin,
    };
    let mut interrupts = Interrupts::new()?;
    let (password, prepared) = interrupts
        .guard(async {
            let password = input.password("Password: ").await?;
            Ok((password, prepare(&command, input).await?))
        })
        .await?;

    // Not cancellable: abandoning a sent login could leave a session nobody can end.
    api.login(&name, &password).await?;
    drop(password);
    let result = match (&command, prepared.destination) {
        (
            StaffCommand::Token {
                command: TokenCommand::Issue { name, .. },
            },
            Some(destination),
        ) => interrupts.finish(issue(&api, name, destination)).await,
        _ => {
            interrupts
                .guard(execute(&api, input, &command, prepared.new_password))
                .await
        }
    };
    let ended = api.delete("/sessions/current").await;
    match (result, ended) {
        (Ok(()), Err(error)) => Err(CliError::Failed(format!(
            "the command succeeded but its session was not ended and lasts until expiry ({error})"
        ))),
        (Err(error), Err(_)) => {
            let _ = writeln!(
                io::stderr(),
                "staff: the session was not ended and lasts until expiry"
            );
            Err(error)
        }
        (result, Ok(_)) => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restore_outlasts_the_scan_it_waits_for() {
        // A single release is answered before its 300 s confirmation ends; a bulk one scans
        // file after file and can outlast this limit too.
        assert!(apply_timeout(ActionType::Restore) > Duration::from_secs(300));
        assert_eq!(apply_timeout(ActionType::Purge), REQUEST_TIMEOUT);
    }
}
