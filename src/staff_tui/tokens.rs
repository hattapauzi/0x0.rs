//! Service tokens (admin only): issue, list, revoke. The secret is handled in `dialog`.

use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    widgets::Paragraph,
};
use serde_json::Value;
use uuid::Uuid;

use super::{
    app::{App, Request, RequestKind},
    dialog::{Confirm, Dialog, Form, FormKind, Input, Op, Paged, mutation},
    draw::pad_safe,
    safe::{self, Safe},
};

#[derive(Debug, Clone)]
pub struct TokenRow {
    pub id: Uuid,
    pub name: Safe,
    pub scope: Safe,
    pub created_at: Safe,
    pub revoked: bool,
}

impl App {
    pub(super) fn tokens_ok(&mut self, after: Option<Uuid>, value: &Value) {
        let rows = value["tokens"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| {
                Some(TokenRow {
                    id: Uuid::parse_str(t["id"].as_str()?).ok()?,
                    name: safe::line(t["name"].as_str()?),
                    scope: safe::line(t["scope"].as_str().unwrap_or("")),
                    created_at: safe::line(t["created_at"].as_str().unwrap_or("")),
                    revoked: !t["revoked_at"].is_null(),
                })
            })
            .collect();
        let next = value["next_after"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok());
        self.tokens.page(after.is_none(), rows, next);
    }

    pub(super) fn tokens_key(&mut self, code: KeyCode) -> Vec<Request> {
        match code {
            KeyCode::Char('n') => {
                self.dialog = Some(Dialog::Form(Form::new(
                    FormKind::Token,
                    vec![("Name", Input::text(""))],
                )));
            }
            KeyCode::Char('d') => {
                if let Some(row) = self.tokens.current().filter(|row| !row.revoked) {
                    let op = Op::RevokeToken(row.id);
                    self.dialog = Some(Dialog::Confirm(Confirm {
                        lines: vec![
                            safe::line(&format!("Revoke token {}", row.name.shorten(56))),
                            safe::line(&format!("Token {}", row.id)),
                            safe::line("It stops working at once and cannot be restored."),
                        ],
                        op,
                        request: Box::new(mutation(op, &serde_json::json!({}))),
                    }));
                }
            }
            _ => {
                if let Some(after) = self.tokens.key(code) {
                    return vec![self.issue(RequestKind::Tokens { after: Some(after) })];
                }
            }
        }
        Vec::new()
    }
}

pub(super) fn draw(tokens: &Paged<TokenRow>, area: Rect, frame: &mut Frame) {
    let [header, body] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas::<2>(area);
    frame.render_widget(Paragraph::new(" Service tokens"), header);
    tokens.draw(body, frame, |t| {
        format!(
            "{}  {}  {}  {}",
            pad_safe(&t.name, 36),
            pad_safe(&t.scope, 6),
            pad_safe(&t.created_at.minute(), 16),
            if t.revoked { "REVOKED" } else { "active" }
        )
    });
}
