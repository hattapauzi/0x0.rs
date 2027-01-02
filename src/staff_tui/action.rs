//! Action workflow state machine for the staff terminal interface.

use std::collections::BTreeSet;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::{Map, Value, json};
use sqlx::types::chrono::DateTime;
use uuid::Uuid;
use zero_host::staff::impact::{ActionKind, MAX_SELECTION};

use super::{
    app::{FileViewState, Role},
    safe::{self, Safe},
};

/// File-level actions offered on file rows and file pages.
const FILE_ACTIONS: [ActionKind; 8] = [
    ActionKind::Quarantine,
    ActionKind::Ban,
    ActionKind::SetHold,
    ActionKind::ReleaseHold,
    ActionKind::Purge,
    ActionKind::Allow,
    ActionKind::Recheck,
    ActionKind::Review,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpactAlias {
    pub id_ext: Safe,
    pub canonical_name: Safe,
    pub state: Safe,
    pub restricted: bool,
    pub expires_at: Option<Safe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    pub confirmation: String,
    pub expires_at: Safe,
    pub targets: Vec<Uuid>,
    pub aliases: Vec<ImpactAlias>,
    pub alias_count: i64,
    pub more: bool,
    pub scope: Safe,
    pub reversible: bool,
    pub permanent: bool,
    pub rename_bypass: bool,
    pub irreversible: Vec<Safe>,
    pub hold_until: Option<Safe>,
    pub content_holds: Vec<(Uuid, Safe)>,
    pub future_uploads: Safe,
    pub requires_bulk_consent: bool,
}

impl Impact {
    pub fn from_value(v: &Value) -> Result<Self, Safe> {
        let confirmation = v["confirmation"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| safe::line("invalid preview response"))?
            .to_owned();
        let expires_at = safe::line(v["expires_at"].as_str().unwrap_or(""));
        let affected = &v["affected"];
        let targets: Vec<Uuid> = affected["targets"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                    .collect()
            })
            .unwrap_or_default();
        if targets.is_empty() {
            return Err(safe::line("invalid preview response"));
        }
        let aliases: Vec<ImpactAlias> = affected["aliases"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|a| ImpactAlias {
                        id_ext: safe::line(&format!(
                            "{}{}",
                            a["id"].as_str().unwrap_or(""),
                            a["extension"].as_str().unwrap_or("")
                        )),
                        canonical_name: safe::line(a["canonical_name"].as_str().unwrap_or("")),
                        state: safe::line(a["state"].as_str().unwrap_or("")),
                        restricted: a["restricted"].as_bool().unwrap_or(false),
                        expires_at: a["expires_at"].as_str().map(safe::line),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let alias_count = affected["alias_count"].as_i64().unwrap_or(0);
        let more = affected["more"].as_bool().unwrap_or(false);
        let scope = safe::line(v["scope"].as_str().unwrap_or(""));
        let reversible = v["reversible"].as_bool().unwrap_or(false);
        let permanent = v["permanent"].as_bool().unwrap_or(false);
        let rename_bypass = v["rename_bypass"].as_bool().unwrap_or(false);
        let irreversible = v["irreversible"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(safe::line))
                    .collect()
            })
            .unwrap_or_default();
        let deadlines = &v["deadlines"];
        let hold_until = deadlines["hold_until"].as_str().map(safe::line);
        let content_holds = deadlines["content"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| {
                        let subj = Uuid::parse_str(c["subject"].as_str()?).ok()?;
                        let h = c["hold_until"].as_str().map(safe::line)?;
                        Some((subj, h))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let future_uploads = safe::line(v["future_uploads"].as_str().unwrap_or(""));
        let requires_bulk_consent = v["requires_bulk_consent"].as_bool().unwrap_or(false);

        Ok(Self {
            confirmation,
            expires_at,
            targets,
            aliases,
            alias_count,
            more,
            scope,
            reversible,
            permanent,
            rename_bypass,
            irreversible,
            hold_until,
            content_holds,
            future_uploads,
            requires_bulk_consent,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Choose,
    Reason,
    Hold,
    Loading,
    Confirm {
        impact: Box<Impact>,
        phrase: Option<String>,
    },
    Running,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct TargetChoice {
    pub id: Uuid,
    pub label: Safe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldValue {
    Seconds(u64),
    Until(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Continue,
    Close,
    SendPreview(Value),
    SendApply { kind: ActionKind, body: Value },
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub state: State,
    pub offered: Vec<ActionKind>,
    pub kind_cursor: usize,
    pub kind: Option<ActionKind>,
    pub file_subjects: Vec<Uuid>,
    /// Acting on every link a blocked network uploaded, instead of on files.
    pub network: Option<(Uuid, Safe)>,
    pub link_choices: Vec<TargetChoice>,
    pub restriction_choices: Vec<TargetChoice>,
    pub picking_targets: bool,
    pub target_cursor: usize,
    pub selected_targets: BTreeSet<Uuid>,
    pub reasons: Vec<&'static str>,
    pub reason_cursor: usize,
    pub reason: Option<&'static str>,
    pub hold_input: String,
    pub hold: Option<HoldValue>,
    pub error: Option<Safe>,
    pub apply_sent: bool,
    pub elapsed_seconds: u64,
    pub request_id: Option<u64>,
    pub reload_ids: BTreeSet<u64>,
    pub reload_failed: bool,
}

fn offered_for_files(role: Role) -> Vec<ActionKind> {
    FILE_ACTIONS
        .into_iter()
        .filter(|kind| {
            role == Role::Admin
                || !matches!(
                    kind,
                    ActionKind::Purge | ActionKind::ReleaseHold | ActionKind::Recheck
                )
        })
        .collect()
}

pub fn needs_hold(kind: ActionKind) -> Option<bool> {
    match kind {
        ActionKind::Quarantine => Some(false),
        ActionKind::SetHold => Some(true),
        _ => None,
    }
}

impl Flow {
    pub fn for_files(role: Role, subjects: Vec<Uuid>) -> Self {
        Self {
            state: State::Choose,
            offered: offered_for_files(role),
            kind_cursor: 0,
            kind: None,
            file_subjects: subjects,
            network: None,
            link_choices: Vec::new(),
            restriction_choices: Vec::new(),
            picking_targets: false,
            target_cursor: 0,
            selected_targets: BTreeSet::new(),
            reasons: Vec::new(),
            reason_cursor: 0,
            reason: None,
            hold_input: String::new(),
            hold: None,
            error: None,
            apply_sent: false,
            elapsed_seconds: 0,
            request_id: None,
            reload_ids: BTreeSet::new(),
            reload_failed: false,
        }
    }

    pub fn for_network(id: Uuid, label: Safe) -> Self {
        let mut flow = Self::for_files(Role::Moderator, Vec::new());
        flow.offered = vec![
            ActionKind::RemoveLink,
            ActionKind::Quarantine,
            ActionKind::Ban,
        ];
        flow.network = Some((id, label));
        flow
    }

    pub fn for_file_view(role: Role, file: &FileViewState) -> Self {
        let mut offered = offered_for_files(role);
        if !file.links.is_empty() {
            offered.push(ActionKind::RemoveLink);
        }
        if !file.restrictions.is_empty() {
            offered.push(ActionKind::Restore);
        }
        let link_choices = file
            .links
            .iter()
            .map(|l| TargetChoice {
                id: l.subject,
                label: safe::line(&format!(
                    "{}{} ({}, {})",
                    l.id, l.extension, l.canonical_name, l.state
                )),
            })
            .collect();
        let restriction_choices = file
            .restrictions
            .iter()
            .map(|r| TargetChoice {
                id: r.id,
                label: safe::line(&format!(
                    "{} / {} / {}: {}",
                    r.scope, r.source, r.kind, r.reason
                )),
            })
            .collect();
        Self {
            state: State::Choose,
            offered,
            kind_cursor: 0,
            kind: None,
            file_subjects: vec![file.subject],
            network: None,
            link_choices,
            restriction_choices,
            picking_targets: false,
            target_cursor: 0,
            selected_targets: BTreeSet::new(),
            reasons: Vec::new(),
            reason_cursor: 0,
            reason: None,
            hold_input: String::new(),
            hold: None,
            error: None,
            apply_sent: false,
            elapsed_seconds: 0,
            request_id: None,
            reload_ids: BTreeSet::new(),
            reload_failed: false,
        }
    }

    pub fn reasons_for(kind: ActionKind) -> Vec<&'static str> {
        match kind {
            ActionKind::Review => vec![
                "investigation",
                "false_positive",
                "operator_request",
                "administration",
                "policy_violation",
                "abuse",
                "spam",
                "malware",
                "nsfw",
                "copyright",
            ],
            ActionKind::Allow | ActionKind::Restore | ActionKind::Recheck => vec![
                "false_positive",
                "operator_request",
                "administration",
                "investigation",
                "policy_violation",
                "abuse",
                "spam",
                "malware",
                "nsfw",
                "copyright",
            ],
            ActionKind::SetHold | ActionKind::ReleaseHold => vec![
                "investigation",
                "administration",
                "operator_request",
                "policy_violation",
                "abuse",
                "spam",
                "malware",
                "nsfw",
                "copyright",
                "false_positive",
            ],
            ActionKind::Quarantine
            | ActionKind::Ban
            | ActionKind::RemoveLink
            | ActionKind::Purge => {
                vec![
                    "abuse",
                    "spam",
                    "nsfw",
                    "malware",
                    "copyright",
                    "policy_violation",
                    "investigation",
                    "operator_request",
                    "administration",
                    "false_positive",
                ]
            }
        }
    }

    pub fn required_phrase(impact: &Impact) -> Option<String> {
        if impact.reversible && !impact.requires_bulk_consent && impact.targets.len() == 1 {
            None
        } else if impact.requires_bulk_consent {
            Some(format!("apply bulk {}", impact.alias_count))
        } else {
            Some("apply".to_owned())
        }
    }

    pub fn active_target_choices(&self) -> &[TargetChoice] {
        match self.kind {
            Some(ActionKind::RemoveLink) => &self.link_choices,
            Some(ActionKind::Restore) => &self.restriction_choices,
            _ => &[],
        }
    }

    pub fn effective_targets(&self) -> Vec<Uuid> {
        if !self.selected_targets.is_empty() {
            return self.selected_targets.iter().copied().collect();
        }
        self.active_target_choices()
            .get(self.target_cursor)
            .map(|c| vec![c.id])
            .unwrap_or_default()
    }

    pub fn preview_body(&self) -> Option<Value> {
        let kind = self.kind?;
        let reason = self.reason?;
        let mut action = Map::new();
        action.insert("type".into(), json!(kind.as_str()));
        match kind {
            _ if self.network.is_some() => {
                let (id, _) = self.network.as_ref()?;
                action.insert("network_id".into(), json!(id.to_string()));
            }
            ActionKind::Restore => {
                let ids = self.effective_targets();
                if ids.is_empty() {
                    return None;
                }
                action.insert(
                    "restriction_ids".into(),
                    ids.into_iter().map(|id| id.to_string()).collect::<Value>(),
                );
            }
            ActionKind::RemoveLink => {
                let ids = self.effective_targets();
                if ids.is_empty() {
                    return None;
                }
                action.insert(
                    "subjects".into(),
                    ids.into_iter().map(|id| id.to_string()).collect::<Value>(),
                );
            }
            _ => {
                if self.file_subjects.is_empty() {
                    return None;
                }
                action.insert(
                    "subjects".into(),
                    self.file_subjects
                        .iter()
                        .map(Uuid::to_string)
                        .collect::<Value>(),
                );
            }
        }
        match &self.hold {
            Some(HoldValue::Seconds(secs)) => {
                action.insert("hold_seconds".into(), json!(secs));
            }
            Some(HoldValue::Until(ts)) => {
                action.insert("hold_until".into(), json!(ts));
            }
            None => {}
        }
        Some(json!({ "action": action, "reason": reason }))
    }

    pub fn apply_body(&self, impact: &Impact) -> Option<Value> {
        let mut body = self.preview_body()?;
        body["confirmation"] = json!(impact.confirmation);
        body["confirm_bulk"] = json!(impact.requires_bulk_consent);
        Some(body)
    }

    pub fn parse_hold(raw: &str) -> Result<HoldValue, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("enter duration (e.g. 3600, 24h, 7d) or RFC3339 timestamp");
        }
        let unit = trimmed
            .strip_suffix('s')
            .map(|n| (n, 1u64))
            .or_else(|| trimmed.strip_suffix('m').map(|n| (n, 60u64)))
            .or_else(|| trimmed.strip_suffix('h').map(|n| (n, 3600u64)))
            .or_else(|| trimmed.strip_suffix('d').map(|n| (n, 86_400u64)));
        if let Some((num, mult)) = unit
            && let Ok(n) = num.parse::<u64>()
        {
            return match n.checked_mul(mult) {
                None => Err("duration is too long"),
                Some(0) => Err("duration must be greater than zero"),
                Some(secs) => Ok(HoldValue::Seconds(secs)),
            };
        }
        if let Ok(secs) = trimmed.parse::<u64>() {
            return if secs > 0 {
                Ok(HoldValue::Seconds(secs))
            } else {
                Err("duration must be greater than zero")
            };
        }
        if DateTime::parse_from_rfc3339(trimmed).is_ok() {
            return Ok(HoldValue::Until(trimmed.to_owned()));
        }
        Err("enter duration (e.g. 3600, 24h, 7d) or RFC3339 timestamp")
    }

    pub fn enter_confirm(&mut self, impact: Impact) {
        let phrase = Self::required_phrase(&impact).map(|_| String::new());
        self.apply_sent = false;
        self.state = State::Confirm {
            impact: Box::new(impact),
            phrase,
        };
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Step {
        let plain_char = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);

        match &mut self.state {
            State::Choose => {
                if self.picking_targets {
                    let count = self.active_target_choices().len();
                    match key.code {
                        KeyCode::Esc => {
                            self.picking_targets = false;
                            self.selected_targets.clear();
                            self.error = None;
                        }
                        KeyCode::Up => {
                            self.target_cursor = self.target_cursor.saturating_sub(1);
                        }
                        KeyCode::Down if count > 0 => {
                            self.target_cursor = (self.target_cursor + 1).min(count - 1);
                        }
                        KeyCode::Char(' ') if plain_char => {
                            if let Some(choice) = self
                                .active_target_choices()
                                .get(self.target_cursor)
                                .cloned()
                            {
                                if self.selected_targets.contains(&choice.id) {
                                    self.selected_targets.remove(&choice.id);
                                    self.error = None;
                                } else if self.selected_targets.len() >= MAX_SELECTION {
                                    self.error = Some(safe::line(
                                        "Cannot select more than 100 targets in one action",
                                    ));
                                } else {
                                    self.selected_targets.insert(choice.id);
                                    self.error = None;
                                }
                            }
                        }
                        KeyCode::Enter => {
                            if self.effective_targets().is_empty() {
                                self.error = Some(safe::line("No target selected"));
                            } else if let Some(kind) = self.kind {
                                self.reasons = Self::reasons_for(kind);
                                self.reason_cursor = 0;
                                self.error = None;
                                self.state = State::Reason;
                            }
                        }
                        _ => {}
                    }
                    return Step::Continue;
                }

                match key.code {
                    KeyCode::Esc => return Step::Close,
                    KeyCode::Up => {
                        self.kind_cursor = self.kind_cursor.saturating_sub(1);
                    }
                    KeyCode::Down if !self.offered.is_empty() => {
                        self.kind_cursor = (self.kind_cursor + 1).min(self.offered.len() - 1);
                    }
                    KeyCode::Enter => {
                        let Some(&kind) = self.offered.get(self.kind_cursor) else {
                            return Step::Close;
                        };
                        self.kind = Some(kind);
                        self.error = None;
                        if self.network.is_none()
                            && matches!(kind, ActionKind::RemoveLink | ActionKind::Restore)
                        {
                            self.picking_targets = true;
                            self.target_cursor = 0;
                            self.selected_targets.clear();
                        } else {
                            self.reasons = Self::reasons_for(kind);
                            self.reason_cursor = 0;
                            self.state = State::Reason;
                        }
                    }
                    _ => {}
                }
                Step::Continue
            }
            State::Reason => {
                match key.code {
                    KeyCode::Esc => {
                        self.state = State::Choose;
                        self.error = None;
                    }
                    KeyCode::Up => {
                        self.reason_cursor = self.reason_cursor.saturating_sub(1);
                    }
                    KeyCode::Down if !self.reasons.is_empty() => {
                        self.reason_cursor = (self.reason_cursor + 1).min(self.reasons.len() - 1);
                    }
                    KeyCode::Enter => {
                        let Some(&reason) = self.reasons.get(self.reason_cursor) else {
                            return Step::Continue;
                        };
                        self.reason = Some(reason);
                        self.error = None;
                        let Some(kind) = self.kind else {
                            return Step::Close;
                        };
                        if needs_hold(kind).is_some() {
                            self.hold_input.clear();
                            self.hold = None;
                            self.state = State::Hold;
                        } else {
                            self.hold = None;
                            if let Some(body) = self.preview_body() {
                                self.state = State::Loading;
                                return Step::SendPreview(body);
                            }
                        }
                    }
                    _ => {}
                }
                Step::Continue
            }
            State::Hold => {
                match key.code {
                    KeyCode::Esc => {
                        self.state = State::Reason;
                        self.error = None;
                    }
                    KeyCode::Char(c) if plain_char && !c.is_control() => {
                        self.hold_input.push(c);
                        self.error = None;
                    }
                    KeyCode::Backspace => {
                        self.hold_input.pop();
                        self.error = None;
                    }
                    KeyCode::Enter => {
                        let trimmed = self.hold_input.trim();
                        let required = self.kind.and_then(needs_hold) == Some(true);
                        if trimmed.is_empty() {
                            if required {
                                self.error =
                                    Some(safe::line("Hold deadline is required for set_hold"));
                                return Step::Continue;
                            }
                            self.hold = None;
                        } else {
                            match Self::parse_hold(trimmed) {
                                Ok(h) => self.hold = Some(h),
                                Err(msg) => {
                                    self.error = Some(safe::line(msg));
                                    return Step::Continue;
                                }
                            }
                        }
                        self.error = None;
                        if let Some(body) = self.preview_body() {
                            self.state = State::Loading;
                            return Step::SendPreview(body);
                        }
                    }
                    _ => {}
                }
                Step::Continue
            }
            State::Loading => {
                if key.code == KeyCode::Esc {
                    Step::Close
                } else {
                    Step::Continue
                }
            }
            State::Confirm { impact, phrase } => {
                if key.code == KeyCode::Esc {
                    return Step::Close;
                }
                if self.apply_sent {
                    return Step::Continue;
                }
                let confirmed = match phrase {
                    None => plain_char && key.code == KeyCode::Char('y'),
                    Some(buf) => match key.code {
                        KeyCode::Char(c) if plain_char && !c.is_control() => {
                            buf.push(c);
                            false
                        }
                        KeyCode::Backspace => {
                            buf.pop();
                            false
                        }
                        KeyCode::Enter => {
                            Self::required_phrase(impact).is_some_and(|req| *buf == req)
                        }
                        _ => false,
                    },
                };
                if confirmed {
                    let impact_clone = (**impact).clone();
                    if let (Some(kind), Some(body)) = (self.kind, self.apply_body(&impact_clone)) {
                        self.apply_sent = true;
                        self.elapsed_seconds = 0;
                        self.error = None;
                        self.state = State::Running;
                        return Step::SendApply { kind, body };
                    }
                }
                Step::Continue
            }
            State::Running => Step::Continue,
            State::Unknown => {
                if self.reload_ids.is_empty() && matches!(key.code, KeyCode::Esc | KeyCode::Enter) {
                    Step::Close
                } else {
                    Step::Continue
                }
            }
        }
    }
}

pub fn describe_kind(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Quarantine => "block all links, keep bytes",
        ActionKind::Ban => "block all links and bytes",
        ActionKind::SetHold => "protect bytes until deadline",
        ActionKind::ReleaseHold => "end active hold early",
        ActionKind::Purge => "permanently delete bytes and block",
        ActionKind::Allow => "allow regardless of NSFW score",
        ActionKind::Recheck => "forget malware block when bytes are gone",
        ActionKind::Review => "mark unchecked failures as reviewed",
        ActionKind::RemoveLink => "disable selected link(s)",
        ActionKind::Restore => "lift selected restriction(s)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staff_tui::app::{LinkInfo, PreviewState, RestrictionInfo};
    use zero_host::staff::AuditReason;

    fn sample_file_view() -> FileViewState {
        FileViewState {
            subject: Uuid::new_v4(),
            detail_loaded: true,
            file: None,
            links: vec![
                LinkInfo {
                    subject: Uuid::new_v4(),
                    id: safe::line(&"a".repeat(64)),
                    extension: safe::line(".jpg"),
                    canonical_name: safe::line("one.jpg"),
                    state: safe::line("active"),
                    restricted: false,
                    expires_at: None,
                    short: None,
                    attribution: None,
                },
                LinkInfo {
                    subject: Uuid::new_v4(),
                    id: safe::line(&"b".repeat(64)),
                    extension: safe::line(".jpg"),
                    canonical_name: safe::line("two.jpg"),
                    state: safe::line("active"),
                    restricted: false,
                    expires_at: None,
                    short: None,
                    attribution: None,
                },
            ],
            next_before: None,
            loading_links: false,
            loading_history: false,
            next_after: None,
            restrictions: vec![RestrictionInfo {
                id: Uuid::new_v4(),
                scope: safe::line("digest"),
                source: safe::line("manual"),
                kind: safe::line("quarantine"),
                reason: safe::line("abuse"),
                created_at: safe::line("2026-12-26T10:00:00Z"),
            }],
            malware: None,
            scan_failure: None,
            nsfw: None,
            history: Vec::new(),
            history_loaded: true,
            preview: PreviewState::Idle,
            scroll: 0,
            purge: None,
        }
    }

    #[test]
    fn offered_actions_respect_target_and_role() {
        let s = Uuid::new_v4();
        let admin_files = Flow::for_files(Role::Admin, vec![s]);
        assert_eq!(
            admin_files.offered,
            vec![
                ActionKind::Quarantine,
                ActionKind::Ban,
                ActionKind::SetHold,
                ActionKind::ReleaseHold,
                ActionKind::Purge,
                ActionKind::Allow,
                ActionKind::Recheck,
                ActionKind::Review,
            ]
        );

        let mod_files = Flow::for_files(Role::Moderator, vec![s]);
        assert!(!mod_files.offered.contains(&ActionKind::Purge));
        assert!(!mod_files.offered.contains(&ActionKind::ReleaseHold));
        assert!(!mod_files.offered.contains(&ActionKind::Recheck));
        assert_eq!(mod_files.offered.len(), 5);

        let fv = sample_file_view();
        let admin_fv = Flow::for_file_view(Role::Admin, &fv);
        assert!(admin_fv.offered.contains(&ActionKind::RemoveLink));
        assert!(admin_fv.offered.contains(&ActionKind::Restore));
        assert_eq!(admin_fv.offered.len(), 10);

        let mod_fv = Flow::for_file_view(Role::Moderator, &fv);
        assert!(mod_fv.offered.contains(&ActionKind::RemoveLink));
        assert!(mod_fv.offered.contains(&ActionKind::Restore));
        assert!(!mod_fv.offered.contains(&ActionKind::Purge));
        assert!(!mod_fv.offered.contains(&ActionKind::ReleaseHold));
        assert!(!mod_fv.offered.contains(&ActionKind::Recheck));
    }

    #[test]
    fn all_offered_reasons_are_accepted_by_api() {
        let all_kinds = [
            ActionKind::Quarantine,
            ActionKind::Ban,
            ActionKind::SetHold,
            ActionKind::ReleaseHold,
            ActionKind::Purge,
            ActionKind::Allow,
            ActionKind::Recheck,
            ActionKind::Review,
            ActionKind::RemoveLink,
            ActionKind::Restore,
        ];
        for kind in all_kinds {
            let reasons = Flow::reasons_for(kind);
            assert!(!reasons.is_empty());
            for r in reasons {
                assert!(
                    AuditReason::try_from(r).is_ok(),
                    "reason {r:?} for {:?} is not accepted by AuditReason",
                    kind
                );
            }
        }
    }

    #[test]
    fn confirmation_phrase_rules() {
        let base = Impact {
            confirmation: Uuid::new_v4().to_string(),
            expires_at: safe::line("2026-12-26T12:05:00Z"),
            targets: vec![Uuid::new_v4()],
            aliases: Vec::new(),
            alias_count: 3,
            more: false,
            scope: safe::line("digest"),
            reversible: true,
            permanent: true,
            rename_bypass: false,
            irreversible: Vec::new(),
            hold_until: None,
            content_holds: Vec::new(),
            future_uploads: safe::line("identical_bytes_blocked"),
            requires_bulk_consent: false,
        };
        assert_eq!(Flow::required_phrase(&base), None);

        let mut irrev = base.clone();
        irrev.reversible = false;
        assert_eq!(Flow::required_phrase(&irrev), Some("apply".to_owned()));

        let mut bulk = base.clone();
        bulk.targets.push(Uuid::new_v4());
        bulk.requires_bulk_consent = true;
        bulk.alias_count = 17;
        assert_eq!(
            Flow::required_phrase(&bulk),
            Some("apply bulk 17".to_owned())
        );

        let mut multi_non_bulk = base;
        multi_non_bulk.targets.push(Uuid::new_v4());
        assert_eq!(
            Flow::required_phrase(&multi_non_bulk),
            Some("apply".to_owned())
        );
    }

    #[test]
    fn hold_parsing_accepts_seconds_suffixes_and_rfc3339() {
        assert_eq!(Flow::parse_hold("3600"), Ok(HoldValue::Seconds(3600)));
        assert_eq!(Flow::parse_hold("24h"), Ok(HoldValue::Seconds(86_400)));
        assert_eq!(Flow::parse_hold("7d"), Ok(HoldValue::Seconds(7 * 86_400)));
        assert_eq!(
            Flow::parse_hold("2027-01-01T00:00:00Z"),
            Ok(HoldValue::Until("2027-01-01T00:00:00Z".to_owned()))
        );
        assert!(Flow::parse_hold("0").is_err());
        assert!(Flow::parse_hold("not-a-hold").is_err());
        assert_eq!(
            Flow::parse_hold("999999999999999999d"),
            Err("duration is too long")
        );
    }
}
