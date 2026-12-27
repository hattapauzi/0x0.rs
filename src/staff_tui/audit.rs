//! The audit log, newest first, and the purge state of a purged file.

use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    widgets::Paragraph,
};
use serde_json::Value;
use zero_host::staff::AuditAction;

use super::{
    app::{App, Request, RequestKind},
    dialog::Paged,
    draw::pad_safe,
    safe::{self, Safe},
};

#[derive(Debug, Clone)]
pub struct AuditRow {
    pub at: Safe,
    pub action: Safe,
    pub actor: Safe,
    pub reason: Safe,
    pub subject: Safe,
}

#[derive(Debug, Clone)]
pub struct PurgeInfo {
    pub status: Safe,
    pub initiated_at: Safe,
    pub completed_at: Option<Safe>,
}

fn label(action: AuditAction) -> &'static str {
    match action {
        AuditAction::StaffBootstrap => "first admin created",
        AuditAction::AccountCreate => "account created",
        AuditAction::AccountUpdate => "account changed",
        AuditAction::TokenIssue => "token issued",
        AuditAction::TokenRevoke => "token revoked",
        AuditAction::NetworkBlock => "network blocked",
        AuditAction::NetworkUnblock => "network unblocked",
        AuditAction::AttributionRead => "uploader address read",
        AuditAction::AttributionScrub => "uploader address erased",
        AuditAction::LinkRemove => "link removed",
        AuditAction::ContentQuarantine => "file quarantined",
        AuditAction::ContentBan => "file banned",
        AuditAction::HoldSet => "hold set",
        AuditAction::HoldRelease => "hold released",
        AuditAction::RestrictionRestore => "restriction lifted",
        AuditAction::ContentPurge => "file purged",
        AuditAction::MalwareBlock => "blocked as malware",
        AuditAction::NsfwBlock => "blocked as NSFW",
        AuditAction::NsfwAllow => "allowed despite score",
        AuditAction::MalwareRecheck => "malware block forgotten",
        AuditAction::ContentReview => "marked as reviewed",
        AuditAction::ContentPreview => "preview looked at",
    }
}

/// An action this program does not know keeps the server's name.
pub(super) fn readable(raw: &str) -> Safe {
    AuditAction::ALL
        .into_iter()
        .find(|action| action.as_str() == raw)
        .map_or_else(|| safe::line(raw), |action| safe::line(label(action)))
}

impl App {
    pub(super) fn audit_ok(&mut self, before: Option<i64>, value: &Value) {
        let text = |v: &Value| safe::line(v.as_str().unwrap_or(""));
        let rows = value["events"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|e| AuditRow {
                at: text(&e["occurred_at"]),
                action: readable(e["action"].as_str().unwrap_or("")),
                actor: match e["actor_name"].as_str() {
                    Some(name) => safe::line(name),
                    None => text(&e["actor_kind"]),
                },
                reason: text(&e["reason"]),
                subject: text(&e["subject_id"]),
            })
            .collect();
        self.audit
            .page(before.is_none(), rows, value["next_before"].as_i64());
    }

    pub(super) fn audit_key(&mut self, code: KeyCode) -> Vec<Request> {
        match self.audit.key(code) {
            Some(before) => vec![self.issue(RequestKind::Audit {
                before: Some(before),
            })],
            None => Vec::new(),
        }
    }
}

pub(super) fn draw(audit: &Paged<AuditRow, i64>, area: Rect, frame: &mut Frame) {
    let [header, body, detail] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .areas::<3>(area);
    frame.render_widget(Paragraph::new(" Audit log, newest first"), header);
    audit.draw(body, frame, |row| {
        let at: String = row.at.as_str().chars().take(19).collect();
        format!(
            "{at:<19}  {}  {}  {}",
            pad_safe(&row.action, 24),
            pad_safe(&row.actor, 14),
            row.reason.shorten(13)
        )
    });
    if let Some(row) = audit.current() {
        frame.render_widget(
            Paragraph::new(format!(
                " Subject {}\n {} by {}",
                row.subject,
                row.at,
                row.actor.shorten(40)
            )),
            detail,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn the_dashboard_names_actions_as_the_terminal_does() {
        let dashboard: BTreeMap<String, String> =
            serde_json::from_str(include_str!("../../dashboard/src/audit-names.json")).unwrap();
        let terminal = AuditAction::ALL
            .into_iter()
            .map(|action| {
                let raw = action.as_str();
                (raw.to_owned(), readable(raw).as_str().to_owned())
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(dashboard, terminal);
    }

    /// Whether an action's subject is always a file, from where the server writes it. The
    /// dashboard links only those: the others name an account, a token, a network or a link.
    fn names_a_file(action: AuditAction) -> bool {
        match action {
            AuditAction::ContentQuarantine
            | AuditAction::ContentBan
            | AuditAction::HoldSet
            | AuditAction::HoldRelease
            | AuditAction::ContentPurge
            | AuditAction::MalwareBlock
            | AuditAction::NsfwBlock
            | AuditAction::NsfwAllow
            | AuditAction::MalwareRecheck
            | AuditAction::ContentReview
            | AuditAction::ContentPreview => true,
            // A file or a network (`attribution_read`), a link or a file (`restriction_restore`).
            AuditAction::AttributionRead
            | AuditAction::RestrictionRestore
            | AuditAction::LinkRemove
            | AuditAction::StaffBootstrap
            | AuditAction::AccountCreate
            | AuditAction::AccountUpdate
            | AuditAction::TokenIssue
            | AuditAction::TokenRevoke
            | AuditAction::NetworkBlock
            | AuditAction::NetworkUnblock
            | AuditAction::AttributionScrub => false,
        }
    }

    #[test]
    fn the_dashboard_links_only_actions_on_files() {
        let mut dashboard: Vec<String> =
            serde_json::from_str(include_str!("../../dashboard/src/file-actions.json")).unwrap();
        let mut server: Vec<&str> = AuditAction::ALL
            .into_iter()
            .filter(|action| names_a_file(*action))
            .map(AuditAction::as_str)
            .collect();
        dashboard.sort();
        server.sort_unstable();
        assert_eq!(dashboard, server);
    }
}
