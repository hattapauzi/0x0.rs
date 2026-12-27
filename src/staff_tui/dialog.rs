//! Pieces the other screens share: a page-by-page list, forms, confirmations and the view of a
//! new token. A dialog takes every key and paste while it is open.

use std::fmt;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::Line,
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
};
use reqwest::Method;
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;
use zero_host::staff::{MAX_PASSWORD_BYTES, impact::ActionKind};
use zeroize::Zeroizing;

use super::{
    action::{Flow, HoldValue},
    app::{App, Failure, Redacted, Request, RequestKind},
    draw::centered_rect,
    safe::{self, Safe},
};

/// Longest text a form field takes; the server has the real limits.
const MAX_TEXT_CHARS: usize = 256;

/// A list of which only the loaded pages are kept.
#[derive(Debug, Clone)]
pub struct Paged<T, C = Uuid> {
    pub rows: Vec<T>,
    pub next: Option<C>,
    pub cursor: usize,
    pub loaded: bool,
    pub loading_more: bool,
}

impl<T, C> Default for Paged<T, C> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            next: None,
            cursor: 0,
            loaded: false,
            loading_more: false,
        }
    }
}

impl<T, C: Copy> Paged<T, C> {
    pub fn page(&mut self, first: bool, rows: Vec<T>, next: Option<C>) {
        if first {
            self.rows = rows;
        } else {
            self.rows.extend(rows);
        }
        self.cursor = self.cursor.min(self.rows.len().saturating_sub(1));
        self.next = next;
        self.loaded = true;
        self.loading_more = false;
    }

    pub fn current(&self) -> Option<&T> {
        self.rows.get(self.cursor)
    }

    /// Moves the cursor; returns the page to ask for when the list wants more.
    pub fn key(&mut self, code: KeyCode) -> Option<C> {
        let last = self.rows.len().checked_sub(1)?;
        match code {
            KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down => self.cursor = (self.cursor + 1).min(last),
            KeyCode::PageUp => self.cursor = self.cursor.saturating_sub(20),
            KeyCode::PageDown => {
                self.cursor = (self.cursor + 20).min(last);
                if self.cursor == last && !self.loading_more && self.next.is_some() {
                    self.loading_more = true;
                    return self.next;
                }
            }
            _ => {}
        }
        None
    }

    pub fn draw(&self, area: Rect, frame: &mut Frame, line: impl Fn(&T) -> String) {
        if !self.loaded {
            frame.render_widget(Paragraph::new(" Loading..."), area);
            return;
        }
        if self.rows.is_empty() {
            frame.render_widget(Paragraph::new(" (empty)"), area);
            return;
        }
        let height = area.height as usize;
        let start = (self.cursor + 1).saturating_sub(height);
        let mut lines: Vec<Line<'static>> = self
            .rows
            .iter()
            .enumerate()
            .skip(start)
            .take(height)
            .map(|(index, row)| {
                if index == self.cursor {
                    Line::styled(
                        format!(" > {}", line(row)),
                        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED),
                    )
                } else {
                    Line::raw(format!("   {}", line(row)))
                }
            })
            .collect();
        if self.loading_more && lines.len() < height {
            lines.push(Line::raw(" Loading next page..."));
        }
        frame.render_widget(Paragraph::new(lines), area);
    }
}

/// A change the other screens send. The route is fixed when the dialog is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    BlockNetwork,
    UnblockNetwork(Uuid),
    CreateAccount,
    UpdateAccount(Uuid),
    IssueToken,
    RevokeToken(Uuid),
    RetryPurge(Uuid),
}

impl Op {
    pub fn route(self) -> (Method, String) {
        match self {
            Self::BlockNetwork => (Method::POST, "/networks".to_owned()),
            Self::UnblockNetwork(id) => (Method::DELETE, format!("/networks/{id}")),
            Self::CreateAccount => (Method::POST, "/accounts".to_owned()),
            Self::UpdateAccount(id) => (Method::PATCH, format!("/accounts/{id}")),
            Self::IssueToken => (Method::POST, "/tokens".to_owned()),
            Self::RevokeToken(id) => (Method::DELETE, format!("/tokens/{id}")),
            Self::RetryPurge(id) => (Method::POST, format!("/purges/{id}/retry")),
        }
    }
}

/// A change that was sent and whose result is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    Change(Op),
    Action(ActionKind),
}

impl Lost {
    /// Names what is unfinished, never a file, account or address: it also goes to stderr.
    pub fn lines(self) -> Vec<Safe> {
        let what = match self {
            Self::Change(Op::BlockNetwork) => "blocking a network".to_owned(),
            Self::Change(Op::UnblockNetwork(_)) => "removing a network block".to_owned(),
            Self::Change(Op::CreateAccount) => "creating an account".to_owned(),
            Self::Change(Op::UpdateAccount(_)) => "changing an account".to_owned(),
            Self::Change(Op::IssueToken) => "issuing a token".to_owned(),
            Self::Change(Op::RevokeToken(_)) => "revoking a token".to_owned(),
            Self::Change(Op::RetryPurge(_)) => "retrying a purge".to_owned(),
            Self::Action(kind) => format!("the {} action", kind.as_str()),
        };
        let check = match self {
            Self::Change(Op::IssueToken) => {
                "A token may exist: check the list and revoke any token whose secret you do not hold."
            }
            Self::Change(Op::CreateAccount) => {
                "The account may exist: check the list before creating it again."
            }
            Self::Change(Op::UpdateAccount(_)) => {
                "The account may have changed: check it before trying again."
            }
            Self::Change(_) => "Check what is shown before trying again.",
            Self::Action(_) => "Check the audit log before trying again.",
        };
        vec![
            safe::line(&format!(
                "Unknown result: {what}. Nothing is sent again by itself."
            )),
            safe::line(check),
        ]
    }
}

/// A request body. It may hold a password, so it is kept like one.
#[derive(Serialize, Default)]
pub struct Body<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<&'a str>,
}

pub fn mutation(op: Op, body: &impl Serialize) -> RequestKind {
    // Large enough for any body, so no unwiped copy is left behind by growing.
    let mut bytes = Zeroizing::new(Vec::with_capacity(8 * 1024));
    let body = serde_json::to_writer(&mut *bytes, body)
        .ok()
        .and_then(|()| std::str::from_utf8(&bytes).ok())
        .map(|text| Redacted::new(text.to_owned()));
    RequestKind::Mutate { op, body }
}

#[derive(Clone)]
pub enum Input {
    Text(String),
    Password(Zeroizing<String>),
    Choice(Vec<String>, usize),
}

impl Input {
    pub fn text(value: &str) -> Self {
        Self::Text(value.to_owned())
    }

    pub fn password() -> Self {
        Self::Password(Zeroizing::new(String::with_capacity(MAX_PASSWORD_BYTES)))
    }

    pub fn choice(options: &[&str]) -> Self {
        Self::Choice(options.iter().map(|o| (*o).to_owned()).collect(), 0)
    }

    pub fn value(&self) -> &str {
        match self {
            Self::Text(value) => value,
            Self::Password(value) => value,
            Self::Choice(options, index) => options.get(*index).map_or("", String::as_str),
        }
    }

    fn push(&mut self, c: char) {
        match self {
            Self::Text(value) if value.chars().count() < MAX_TEXT_CHARS => value.push(c),
            Self::Password(value) if value.len() + c.len_utf8() <= MAX_PASSWORD_BYTES => {
                value.push(c);
            }
            _ => {}
        }
    }
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("[REDACTED]"),
            _ => f.write_str(self.value()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum FormKind {
    Network,
    Account,
    Password { id: Uuid, name: Safe, own: bool },
    Token,
}

#[derive(Debug, Clone)]
pub struct Form {
    pub kind: FormKind,
    pub fields: Vec<(&'static str, Input)>,
    pub focus: usize,
    pub error: Option<Safe>,
}

enum Submit {
    Send(Op, RequestKind),
    Confirm(Confirm),
}

impl Form {
    pub fn new(kind: FormKind, fields: Vec<(&'static str, Input)>) -> Self {
        Self {
            kind,
            fields,
            focus: 0,
            error: None,
        }
    }

    fn title(&self) -> &'static str {
        match self.kind {
            FormKind::Network => "Block a network",
            FormKind::Account => "Create account",
            FormKind::Password { .. } => "Reset password",
            FormKind::Token => "Issue token",
        }
    }

    fn value(&self, index: usize) -> &str {
        self.fields
            .get(index)
            .map_or("", |(_, input)| input.value())
    }

    fn paste(&mut self, text: &str) {
        let first_line = text.split(['\r', '\n']).next().unwrap_or("");
        if let Some((_, input)) = self.fields.get_mut(self.focus) {
            for c in first_line.chars().filter(|c| !c.is_control()) {
                input.push(c);
            }
            self.error = None;
        }
    }

    fn new_password(&self, at: usize) -> Result<&str, &'static str> {
        match self.value(at) {
            "" => Err("enter a password"),
            password if password != self.value(at + 1) => Err("passwords do not match"),
            password => Ok(password),
        }
    }

    fn submit(&self) -> Result<Submit, &'static str> {
        match &self.kind {
            FormKind::Network => {
                let network = self.value(0).trim();
                if network.is_empty() {
                    return Err("enter an address or network");
                }
                let mut body = json!({ "network": network, "reason": self.value(1) });
                let duration = self.value(2).trim();
                if !duration.is_empty() {
                    match Flow::parse_hold(duration)? {
                        HoldValue::Seconds(secs) => body["duration_seconds"] = json!(secs),
                        HoldValue::Until(at) => body["expires_at"] = json!(at),
                    }
                }
                Ok(Submit::Send(
                    Op::BlockNetwork,
                    mutation(Op::BlockNetwork, &body),
                ))
            }
            FormKind::Account => {
                if self.value(0).is_empty() {
                    return Err("enter a name");
                }
                let body = Body {
                    name: Some(self.value(0)),
                    role: Some(self.value(1)),
                    password: Some(self.new_password(2)?),
                    ..Body::default()
                };
                Ok(Submit::Send(
                    Op::CreateAccount,
                    mutation(Op::CreateAccount, &body),
                ))
            }
            FormKind::Password { id, name, own } => {
                let body = Body {
                    password: Some(self.new_password(0)?),
                    ..Body::default()
                };
                let mut lines = vec![
                    safe::line(&format!("Set a new password for {name}")),
                    safe::line(&format!("Account {id}")),
                    safe::line("This ends the account's sessions."),
                ];
                if *own {
                    lines.push(safe::line("This is your account: you will sign in again."));
                }
                Ok(Submit::Confirm(Confirm {
                    lines,
                    op: Op::UpdateAccount(*id),
                    request: Box::new(mutation(Op::UpdateAccount(*id), &body)),
                }))
            }
            FormKind::Token => {
                if self.value(0).is_empty() {
                    return Err("enter a name");
                }
                let body = Body {
                    name: Some(self.value(0)),
                    ..Body::default()
                };
                Ok(Submit::Send(
                    Op::IssueToken,
                    mutation(Op::IssueToken, &body),
                ))
            }
        }
    }

    /// The form again after a refusal: passwords are typed anew.
    fn refused(mut self, reason: Safe) -> Self {
        for (_, input) in &mut self.fields {
            if matches!(input, Input::Password(_)) {
                *input = Input::password();
            }
        }
        self.focus = 0;
        self.error = Some(reason);
        self
    }
}

/// What will be done, shown before it is. The request cannot change while this is open.
#[derive(Debug, Clone)]
pub struct Confirm {
    pub lines: Vec<Safe>,
    pub op: Op,
    pub request: Box<RequestKind>,
}

#[derive(Clone)]
pub struct TokenShown {
    pub name: Safe,
    pub token: Zeroizing<String>,
    pub closing: bool,
}

impl fmt::Debug for TokenShown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenShown")
            .field("name", &self.name)
            .field("token", &"[REDACTED]")
            .field("closing", &self.closing)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub enum Dialog {
    Form(Form),
    Confirm(Confirm),
    /// Sent and not answered. Nothing else can be started meanwhile.
    Running {
        op: Op,
        form: Option<Form>,
    },
    Token(TokenShown),
    /// With the change whose result is unknown, so that signing in again or quitting says so.
    Message(Vec<Safe>, Option<Lost>),
}

impl Dialog {
    pub(super) fn retry_purge(op: Op, subject: Uuid) -> Self {
        Self::Confirm(Confirm {
            lines: vec![
                safe::line("Retry the purge: delete what storage still holds of this file"),
                safe::line(&format!("File {subject}")),
            ],
            op,
            request: Box::new(mutation(op, &json!({}))),
        })
    }
}

impl App {
    pub(super) fn dialog_paste(&mut self, text: &str) {
        if let Some(Dialog::Form(form)) = self.dialog.as_mut() {
            form.paste(text);
        }
    }

    pub(super) fn dialog_key(&mut self, key: KeyEvent) -> Vec<Request> {
        let plain = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        let Some(dialog) = self.dialog.take() else {
            return Vec::new();
        };
        match dialog {
            Dialog::Form(mut form) => {
                let last = form.fields.len().saturating_sub(1);
                match key.code {
                    KeyCode::Esc => return Vec::new(),
                    KeyCode::Tab | KeyCode::Down => form.focus = (form.focus + 1).min(last),
                    KeyCode::BackTab | KeyCode::Up => form.focus = form.focus.saturating_sub(1),
                    KeyCode::Enter if form.focus < last => form.focus += 1,
                    KeyCode::Enter => match form.submit() {
                        Ok(Submit::Send(op, kind)) => {
                            self.dialog = Some(Dialog::Running {
                                op,
                                form: Some(form),
                            });
                            return vec![self.issue(kind)];
                        }
                        Ok(Submit::Confirm(confirm)) => {
                            self.dialog = Some(Dialog::Confirm(confirm));
                            return Vec::new();
                        }
                        Err(message) => form.error = Some(safe::line(message)),
                    },
                    code => {
                        if let Some((_, input)) = form.fields.get_mut(form.focus) {
                            match (input, code) {
                                (Input::Choice(options, index), KeyCode::Right) => {
                                    *index = (*index + 1) % options.len().max(1);
                                }
                                (Input::Choice(options, index), KeyCode::Left) => {
                                    *index =
                                        (*index + options.len().max(1) - 1) % options.len().max(1);
                                }
                                (input, KeyCode::Char(c)) if plain && !c.is_control() => {
                                    input.push(c);
                                    form.error = None;
                                }
                                (Input::Text(value), KeyCode::Backspace) => {
                                    value.pop();
                                }
                                (Input::Password(value), KeyCode::Backspace) => {
                                    value.pop();
                                }
                                _ => {}
                            }
                        }
                    }
                }
                self.dialog = Some(Dialog::Form(form));
            }
            Dialog::Confirm(confirm) => match key.code {
                KeyCode::Char('y') if plain => {
                    self.dialog = Some(Dialog::Running {
                        op: confirm.op,
                        form: None,
                    });
                    return vec![self.issue(*confirm.request)];
                }
                KeyCode::Esc | KeyCode::Char('n') => {}
                _ => self.dialog = Some(Dialog::Confirm(confirm)),
            },
            running @ Dialog::Running { .. } => self.dialog = Some(running),
            Dialog::Token(mut shown) => {
                if shown.closing {
                    if !(plain && key.code == KeyCode::Char('y')) {
                        shown.closing = false;
                        self.dialog = Some(Dialog::Token(shown));
                    }
                } else {
                    shown.closing = matches!(key.code, KeyCode::Esc | KeyCode::Enter);
                    self.dialog = Some(Dialog::Token(shown));
                }
            }
            Dialog::Message(lines, lost) => {
                if !matches!(key.code, KeyCode::Esc | KeyCode::Enter) {
                    self.dialog = Some(Dialog::Message(lines, lost));
                }
            }
        }
        Vec::new()
    }

    pub(super) fn mutated(&mut self, op: Op, mut value: Value) -> Vec<Request> {
        self.dialog = None;
        let notice = match op {
            Op::BlockNetwork => "Network blocked".to_owned(),
            Op::UnblockNetwork(_) => "Block removed".to_owned(),
            Op::CreateAccount => "Account created".to_owned(),
            Op::UpdateAccount(id) => {
                if id.to_string() == self.me.account_id {
                    // The server ends this account's sessions with any change to it.
                    self.clear_for_reauth();
                    return Vec::new();
                }
                "Account updated".to_owned()
            }
            Op::IssueToken => {
                let name = safe::line(value["name"].as_str().unwrap_or(""));
                // Moved out of the answer, not copied.
                match value.get_mut("token").map(Value::take) {
                    Some(Value::String(token)) => {
                        self.dialog = Some(Dialog::Token(TokenShown {
                            name,
                            token: Zeroizing::new(token),
                            closing: false,
                        }));
                        "Token issued".to_owned()
                    }
                    _ => {
                        self.dialog = Some(Dialog::Message(
                            Lost::Change(op).lines(),
                            Some(Lost::Change(op)),
                        ));
                        "No token in the answer".to_owned()
                    }
                }
            }
            Op::RevokeToken(_) => "Token revoked".to_owned(),
            Op::RetryPurge(_) => {
                format!("Purge: {}", value["status"].as_str().unwrap_or("unknown"))
            }
        };
        self.notice = Some(safe::line(&notice));
        self.reload()
    }

    pub(super) fn mutation_failed(&mut self, op: Op, err: Failure) -> Vec<Request> {
        let form = match self.dialog.take() {
            Some(Dialog::Running { form, .. }) => form,
            _ => None,
        };
        let reason = match err {
            Failure::Unauthenticated => return Vec::new(),
            Failure::Forbidden => {
                self.notice = Some(safe::line("Your account may not do this"));
                return vec![self.issue(RequestKind::Me)];
            }
            Failure::Unknown => {
                self.dialog = Some(Dialog::Message(
                    Lost::Change(op).lines(),
                    Some(Lost::Change(op)),
                ));
                return self.reload();
            }
            Failure::NotFound => {
                self.dialog = Some(Dialog::Message(vec![safe::line("No longer there.")], None));
                return self.reload();
            }
            Failure::Wait(reason, secs, unavailable) => {
                let wait = secs.map_or_else(String::new, |s| format!(" (wait {s} s)"));
                if unavailable {
                    let mut lines = vec![safe::line(&format!("{reason}{wait}"))];
                    lines.extend(Lost::Change(op).lines());
                    self.dialog = Some(Dialog::Message(lines, Some(Lost::Change(op))));
                    return self.reload();
                }
                format!("{reason}{wait}")
            }
            Failure::Offline => "Server not reachable — nothing changed".to_owned(),
            Failure::Conflict(reason) | Failure::Other(reason) => reason,
        };
        match form {
            Some(form) => {
                self.dialog = Some(Dialog::Form(form.refused(safe::line(&reason))));
                Vec::new()
            }
            None => {
                self.dialog = Some(Dialog::Message(vec![safe::line(&reason)], None));
                self.reload()
            }
        }
    }
}

pub fn draw(dialog: &Dialog, area: Rect, frame: &mut Frame) {
    let bold = Style::default().add_modifier(Modifier::BOLD);
    // The drawn copy of a token is wiped too; the screen's own cells cannot be.
    let token = Zeroizing::new(match dialog {
        Dialog::Token(shown) => safe::line(&shown.token).into_string(),
        _ => String::new(),
    });
    let (title, mut lines): (&str, Vec<Line<'_>>) = match dialog {
        Dialog::Form(form) => {
            let mut lines = Vec::new();
            if let Some(error) = &form.error {
                lines.push(Line::styled(format!("Error: {error}"), bold));
            }
            for (index, (label, input)) in form.fields.iter().enumerate() {
                let focus = index == form.focus;
                let value = match input {
                    Input::Password(value) => "*".repeat(value.chars().count().min(40)),
                    Input::Choice(..) => format!("< {} >", safe::line(input.value())),
                    Input::Text(value) => safe::line(value).shorten(44).to_string(),
                };
                let mark = if focus { ">" } else { " " };
                let cursor = if focus && !matches!(input, Input::Choice(..)) {
                    "_"
                } else {
                    ""
                };
                lines.push(Line::raw(format!("{mark} {label:<18} {value}{cursor}")));
            }
            lines.push(Line::raw(""));
            if matches!(form.kind, FormKind::Network) {
                lines.push(Line::raw("Empty duration = permanent"));
            }
            lines.push(Line::raw(
                "Tab/Up/Down field  Left/Right choose  Enter next/send  Esc cancel",
            ));
            (form.title(), lines)
        }
        Dialog::Confirm(confirm) => {
            let mut lines: Vec<Line<'static>> = confirm
                .lines
                .iter()
                .map(|line| Line::raw(line.to_string()))
                .collect();
            lines.push(Line::raw(""));
            lines.push(Line::styled("Press y to apply, or Esc to cancel", bold));
            ("Confirm", lines)
        }
        Dialog::Running { .. } => ("Working", vec![Line::raw("Waiting for the server...")]),
        Dialog::Token(shown) => {
            let mut lines = vec![
                Line::raw(format!("Name: {}", shown.name.shorten(60))),
                Line::raw("This token is shown only once. Copy it now."),
                Line::raw(""),
                Line::styled(token.as_str(), bold),
                Line::raw(""),
                Line::raw("Ctrl-C quits and does not copy."),
            ];
            lines.push(Line::raw(if shown.closing {
                "Close? It cannot be shown again. y closes, any other key keeps it."
            } else {
                "Esc or Enter to close"
            }));
            ("New token", lines)
        }
        Dialog::Message(message, _) => {
            let mut lines: Vec<Line<'static>> = message
                .iter()
                .map(|line| Line::raw(line.to_string()))
                .collect();
            lines.push(Line::raw(""));
            lines.push(Line::raw("Enter or Esc to close"));
            ("Notice", lines)
        }
    };
    lines.truncate(18);
    // Long lines wrap, so leave room for two extra rows.
    let popup = centered_rect(76, lines.len() as u16 + 4, area);
    frame.render_widget(Clear, popup);
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}
