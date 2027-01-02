//! Shared HTTPS staff client: endpoint configuration, terminal password input, signal guard and
//! session-scoped JSON requests.

use std::{
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::{Certificate, Client, Method, StatusCode, Url, header, redirect};
use serde_json::{Value, json};
use tokio::{
    signal::unix::{Signal, SignalKind, signal},
    sync::oneshot,
};
use zero_host::{
    names::{is_link_name, short_link},
    staff::{MAX_PASSWORD_BYTES, SESSION_COOKIE_NAME},
};
use zeroize::Zeroizing;

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Applying a restore reads the file twice and scans it. Longer than a confirmation lasts.
pub(crate) const RESTORE_TIMEOUT: Duration = Duration::from_secs(360);
pub(crate) const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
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

pub(crate) fn usage(message: &str) -> CliError {
    CliError::Usage(message.to_owned())
}

pub(crate) fn failed(message: &str) -> CliError {
    CliError::Failed(message.to_owned())
}

/// Escapes everything a terminal could act on: C0 (including ESC), DEL, C1, BiDi controls and the
/// Unicode line separators. Applied to serialized JSON the result is still the same JSON, because
/// those characters can only occur raw inside strings; the structural newlines are kept.
pub(crate) fn escape(text: &str, keep_newlines: bool) -> String {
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

pub(crate) fn show(value: &Value) -> Result<(), CliError> {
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
pub(crate) struct Input {
    pub stdin: bool,
}

impl Input {
    /// Protected standard input when asked for, the controlling terminal otherwise.
    pub(crate) async fn read(
        self,
        prompt: &str,
        secret: bool,
    ) -> Result<Zeroizing<String>, CliError> {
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

    pub(crate) async fn password(self, prompt: &str) -> Result<Zeroizing<String>, CliError> {
        let password = self.read(prompt, true).await?;
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES || password.contains('\0') {
            return Err(usage("password must be between 1 and 1024 bytes"));
        }
        Ok(password)
    }

    /// A password being set: typed twice on a terminal.
    pub(crate) async fn new_password(self) -> Result<Zeroizing<String>, CliError> {
        let password = self.password("New account password: ").await?;
        if !self.stdin && *self.password("Repeat new password: ").await? != *password {
            return Err(usage("passwords do not match"));
        }
        Ok(password)
    }
}

#[derive(Clone)]
pub(crate) struct Api {
    client: Client,
    origin: String,
    cookie: Option<header::HeaderValue>,
    csrf: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExchangeError {
    Connect,
    Timeout,
    TooLarge,
    Transport,
}

impl ExchangeError {
    pub(crate) fn into_cli(self) -> CliError {
        failed(match self {
            Self::Timeout => "request timed out",
            Self::Connect => "connection failed (check the endpoint and its TLS certificate)",
            Self::TooLarge => "response is too large",
            Self::Transport => "request failed",
        })
    }
}

impl Api {
    pub(crate) fn new(url: &str, ca_cert: Option<&Path>) -> Result<Self, CliError> {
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

    pub(crate) async fn send(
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
    pub(crate) async fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        limit: Duration,
    ) -> Result<(StatusCode, header::HeaderMap, Vec<u8>), CliError> {
        self.exchange_raw(method, path, body, limit, MAX_RESPONSE_BYTES)
            .await
            .map_err(ExchangeError::into_cli)
    }

    /// Sends one request with an explicit timeout and response size ceiling.
    pub(crate) async fn exchange_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        limit: Duration,
        max_bytes: usize,
    ) -> Result<(StatusCode, header::HeaderMap, Vec<u8>), ExchangeError> {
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
            if error.is_timeout() {
                ExchangeError::Timeout
            } else if error.is_connect() {
                ExchangeError::Connect
            } else {
                ExchangeError::Transport
            }
        };
        let mut response = request.send().await.map_err(transport)?;
        let status = response.status();
        let headers = response.headers().clone();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if bytes.len() + chunk.len() > max_bytes {
                return Err(ExchangeError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, headers, bytes))
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Value, CliError> {
        Ok(self.send(Method::GET, path, None).await?.1)
    }

    pub(crate) async fn post(
        &self,
        method: Method,
        path: &str,
        body: &Value,
    ) -> Result<Value, CliError> {
        let body = serde_json::to_vec(body).map_err(|_| failed("invalid request"))?;
        Ok(self.send(method, path, Some(body)).await?.1)
    }

    pub(crate) async fn delete(&self, path: &str) -> Result<Value, CliError> {
        Ok(self.send(Method::DELETE, path, None).await?.1)
    }

    pub(crate) fn set_session(&mut self, cookie: header::HeaderValue, csrf: String) {
        self.cookie = Some(cookie);
        self.csrf = csrf;
    }

    pub(crate) async fn login(&mut self, name: &str, password: &str) -> Result<(), CliError> {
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
pub(crate) fn answer(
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

/// The link name in a public URL, or bare as `<id><ext>` or `<type>/<code>`, read locally
/// and never fetched.
pub(crate) fn link_name(given: &str) -> Result<String, CliError> {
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
    name.filter(|name| is_link_name(name) || short_link(name).is_some())
        .ok_or_else(|| usage("give a file's public URL, its <id><ext> or its <type>/<code>"))
}

pub(crate) struct Interrupts {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl Interrupts {
    pub(crate) fn new() -> Result<Self, CliError> {
        let listen = |kind| signal(kind).map_err(|_| failed("cannot watch signals"));
        Ok(Self {
            interrupt: listen(SignalKind::interrupt())?,
            terminate: listen(SignalKind::terminate())?,
            hangup: listen(SignalKind::hangup())?,
        })
    }

    /// Fails if a signal has already arrived.
    pub(crate) async fn check(&mut self) -> Result<(), CliError> {
        self.guard(std::future::ready(Ok(()))).await
    }

    /// Runs `work` to completion even if a signal arrives, then reports the signal together with
    /// what the work did. A signal that arrived beforehand still prevents it.
    pub(crate) async fn finish(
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
    pub(crate) async fn guard<T>(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_name_accepts_an_imported_extension() {
        for extension in ["._abcdefg", ".ab_cd-e"] {
            let name = format!("{}{extension}", "f".repeat(64));
            for given in [name.clone(), format!("https://public.invalid/{name}")] {
                assert_eq!(link_name(&given).ok(), Some(name.clone()), "{given}");
            }
        }
    }
}
