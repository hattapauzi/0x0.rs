//! `0x0 staff`: a client of the private staff API. It needs no server configuration, holds one
//! session for one command and ends that session on every exit path.

use std::{
    fs,
    io::{self, IsTerminal, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::Method;
use serde_json::{Map, Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{
    AccountCommand, ActionArgs, ActionCommand, ActionType, FileCommand, NetworkCommand, PageArgs,
    PurgeCommand, StaffCommand, TokenCommand,
};
use crate::staff_client::{
    Api, Input, Interrupts, REQUEST_TIMEOUT, RESTORE_TIMEOUT, answer, escape, failed, link_name,
    show, usage,
};
pub use crate::staff_client::{CliError, StaffEndpoint};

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
        StaffCommand::Tui => return Err(usage("use the `tui` command directly")),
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
