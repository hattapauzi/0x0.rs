//! Blocked networks: the list, adding and removing, and the links one of them uploaded.

use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    widgets::Paragraph,
};
use serde_json::Value;
use uuid::Uuid;
use zero_host::staff::impact::ActionKind;

use super::{
    action::Flow,
    app::{App, Request, RequestKind},
    dialog::{Confirm, Dialog, Form, FormKind, Input, Op, Paged, mutation},
    draw::pad_safe,
    safe::{self, Safe},
};

/// The server answers at most this many links and has no next page.
const MAX_LINKS: usize = 100;

#[derive(Debug, Clone)]
pub struct NetworkRow {
    pub id: Uuid,
    pub network: Safe,
    pub reason: Safe,
    pub expires_at: Option<Safe>,
}

#[derive(Debug, Clone)]
pub struct LinkRow {
    pub name: Safe,
    pub link: Safe,
    pub state: Safe,
    pub created_at: Safe,
}

#[derive(Debug, Clone)]
pub struct LinksView {
    pub network: Uuid,
    pub label: Safe,
    pub rows: Paged<LinkRow>,
}

#[derive(Debug, Clone, Default)]
pub struct Networks {
    pub list: Paged<NetworkRow>,
    pub links: Option<LinksView>,
}

/// The form to block a network. More than one known address is offered as a choice.
pub(super) fn add_form(addresses: Vec<String>) -> Dialog {
    let address = if addresses.len() > 1 {
        Input::Choice(addresses, 0)
    } else {
        Input::text(addresses.first().map_or("", String::as_str))
    };
    Dialog::Form(Form::new(
        FormKind::Network,
        vec![
            ("Address or CIDR", address),
            ("Reason", Input::choice(&Flow::reasons_for(ActionKind::Ban))),
            ("Duration (empty = permanent)", Input::text("")),
        ],
    ))
}

impl App {
    pub(super) fn networks_request(&mut self) -> Request {
        match self.networks.links.as_ref().map(|links| links.network) {
            Some(network) => self.issue(RequestKind::NetworkLinks { network }),
            None => self.issue(RequestKind::Networks { after: None }),
        }
    }

    pub(super) fn networks_ok(&mut self, after: Option<Uuid>, value: &Value) {
        let rows = value["networks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|n| {
                Some(NetworkRow {
                    id: Uuid::parse_str(n["id"].as_str()?).ok()?,
                    network: safe::line(n["network"].as_str()?),
                    reason: safe::line(n["reason"].as_str().unwrap_or("")),
                    expires_at: n["expires_at"].as_str().map(safe::line),
                })
            })
            .collect();
        let next = value["next_after"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok());
        self.networks.list.page(after.is_none(), rows, next);
    }

    pub(super) fn network_links_ok(&mut self, network: Uuid, value: &Value) {
        let Some(view) = self.networks.links.as_mut() else {
            return;
        };
        if view.network != network {
            return;
        }
        let text = |v: &Value| safe::line(v.as_str().unwrap_or(""));
        let rows = value["links"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|l| LinkRow {
                name: text(&l["canonical_name"]),
                link: safe::line(&format!(
                    "{}{}",
                    l["id"].as_str().unwrap_or(""),
                    l["extension"].as_str().unwrap_or("")
                )),
                state: text(&l["state"]),
                created_at: text(&l["created_at"]),
            })
            .collect();
        view.rows.page(true, rows, None);
    }

    pub(super) fn networks_key(&mut self, code: KeyCode) -> Vec<Request> {
        if let Some(view) = self.networks.links.as_mut() {
            match code {
                KeyCode::Esc | KeyCode::Backspace => {
                    self.screen_epoch += 1;
                    self.networks.links = None;
                    self.notice = None;
                }
                KeyCode::Char('a') if !view.rows.rows.is_empty() => {
                    self.notice = None;
                    self.action = Some(Flow::for_network(view.network, view.label.clone()));
                }
                _ => {
                    view.rows.key(code);
                }
            }
            return Vec::new();
        }
        match code {
            KeyCode::Char('n') => self.dialog = Some(add_form(Vec::new())),
            KeyCode::Char('d') => {
                if let Some(row) = self.networks.list.current() {
                    let until = row
                        .expires_at
                        .as_ref()
                        .map_or_else(|| "permanent".to_owned(), |e| format!("until {e}"));
                    let op = Op::UnblockNetwork(row.id);
                    self.dialog = Some(Dialog::Confirm(Confirm {
                        lines: vec![
                            safe::line(&format!("Remove the block on {}", row.network)),
                            safe::line(&format!("Reason {}, {until}", row.reason)),
                            safe::line(&format!("Block {}", row.id)),
                        ],
                        op,
                        request: Box::new(mutation(op, &serde_json::json!({}))),
                    }));
                }
            }
            KeyCode::Enter => {
                if let Some(row) = self.networks.list.current() {
                    let (network, label) = (row.id, row.network.clone());
                    self.screen_epoch += 1;
                    self.networks.list.loading_more = false;
                    self.notice = None;
                    self.networks.links = Some(LinksView {
                        network,
                        label,
                        rows: Paged::default(),
                    });
                    return vec![self.networks_request()];
                }
            }
            _ => {
                if let Some(after) = self.networks.list.key(code) {
                    return vec![self.issue(RequestKind::Networks { after: Some(after) })];
                }
            }
        }
        Vec::new()
    }
}

pub(super) fn draw(networks: &Networks, area: Rect, frame: &mut Frame) {
    let [header, body] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas::<2>(area);
    match &networks.links {
        Some(view) => {
            let capped = if view.rows.rows.len() >= MAX_LINKS {
                " (first 100)"
            } else {
                ""
            };
            frame.render_widget(
                Paragraph::new(format!(" Links uploaded from {}{capped}", view.label)),
                header,
            );
            view.rows.draw(body, frame, |l| {
                format!(
                    "{}  {}  {}  {}",
                    pad_safe(&l.name, 24),
                    pad_safe(&l.link, 22),
                    pad_safe(&l.state, 8),
                    l.created_at.shorten(16)
                )
            });
        }
        None => {
            frame.render_widget(Paragraph::new(" Blocked networks"), header);
            networks.list.draw(body, frame, |n| {
                let until = n
                    .expires_at
                    .as_ref()
                    .map_or_else(|| "permanent".to_owned(), ToString::to_string);
                format!(
                    "{}  {}  {}",
                    pad_safe(&n.network, 30),
                    pad_safe(&n.reason, 17),
                    safe::line(&until).shorten(25)
                )
            });
        }
    }
}
