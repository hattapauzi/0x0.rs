//! Staff accounts (admin only): create, enable or disable, change role, reset password.

use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    widgets::Paragraph,
};
use serde_json::Value;
use uuid::Uuid;

use super::{
    app::{App, Request, RequestKind, Role},
    dialog::{Body, Confirm, Dialog, Form, FormKind, Input, Op, Paged, mutation},
    draw::pad_safe,
    safe::{self, Safe},
};

const ROLES: [&str; 2] = ["moderator", "admin"];

#[derive(Debug, Clone)]
pub struct AccountRow {
    pub id: Uuid,
    pub name: Safe,
    pub role: Role,
    pub enabled: bool,
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Admin => "admin",
        Role::Moderator => "moderator",
    }
}

impl App {
    pub(super) fn accounts_ok(&mut self, after: Option<Uuid>, value: &Value) {
        let rows = value["accounts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| {
                Some(AccountRow {
                    id: Uuid::parse_str(a["id"].as_str()?).ok()?,
                    name: safe::line(a["name"].as_str()?),
                    role: match a["role"].as_str()? {
                        "admin" => Role::Admin,
                        "moderator" => Role::Moderator,
                        _ => return None,
                    },
                    enabled: a["enabled"].as_bool()?,
                })
            })
            .collect();
        let next = value["next_after"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok());
        self.accounts.page(after.is_none(), rows, next);
    }

    fn confirm_account(&mut self, row: &AccountRow, what: String, body: &Body<'_>) {
        let op = Op::UpdateAccount(row.id);
        let mut lines = vec![
            safe::line(&what),
            safe::line(&format!("Account {}", row.id)),
            safe::line("This ends the account's sessions."),
        ];
        if row.id.to_string() == self.me.account_id {
            lines.push(safe::line("This is your account: you will sign in again."));
        }
        self.dialog = Some(Dialog::Confirm(Confirm {
            lines,
            op,
            request: Box::new(mutation(op, body)),
        }));
    }

    pub(super) fn accounts_key(&mut self, code: KeyCode) -> Vec<Request> {
        let row = self.accounts.current().cloned();
        match (code, row) {
            (KeyCode::Char('n'), _) => {
                self.dialog = Some(Dialog::Form(Form::new(
                    FormKind::Account,
                    vec![
                        ("Name", Input::text("")),
                        ("Role", Input::choice(&ROLES)),
                        ("Password", Input::password()),
                        ("Repeat password", Input::password()),
                    ],
                )));
            }
            (KeyCode::Char('e'), Some(row)) => {
                let verb = if row.enabled { "Disable" } else { "Enable" };
                let what = format!(
                    "{verb} account {} ({})",
                    row.name.shorten(40),
                    role_name(row.role)
                );
                let body = Body {
                    enabled: Some(!row.enabled),
                    ..Body::default()
                };
                self.confirm_account(&row, what, &body);
            }
            (KeyCode::Char('o'), Some(row)) => {
                let to = match row.role {
                    Role::Admin => Role::Moderator,
                    Role::Moderator => Role::Admin,
                };
                let what = format!(
                    "Change role of {} from {} to {}",
                    row.name.shorten(30),
                    role_name(row.role),
                    role_name(to)
                );
                let body = Body {
                    role: Some(role_name(to)),
                    ..Body::default()
                };
                self.confirm_account(&row, what, &body);
            }
            (KeyCode::Char('p'), Some(row)) => {
                let own = row.id.to_string() == self.me.account_id;
                self.dialog = Some(Dialog::Form(Form::new(
                    FormKind::Password {
                        id: row.id,
                        name: row.name.shorten(40),
                        own,
                    },
                    vec![
                        ("New password", Input::password()),
                        ("Repeat password", Input::password()),
                    ],
                )));
            }
            _ => {
                if let Some(after) = self.accounts.key(code) {
                    return vec![self.issue(RequestKind::Accounts { after: Some(after) })];
                }
            }
        }
        Vec::new()
    }
}

pub(super) fn draw(accounts: &Paged<AccountRow>, area: Rect, frame: &mut Frame) {
    let [header, body] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas::<2>(area);
    frame.render_widget(Paragraph::new(" Accounts"), header);
    accounts.draw(body, frame, |a| {
        format!(
            "{}  {}  {}",
            pad_safe(&a.name, 40),
            pad_safe(&safe::line(role_name(a.role)), 10),
            if a.enabled { "enabled" } else { "DISABLED" }
        )
    });
}
