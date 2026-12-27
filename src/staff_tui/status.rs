//! Server status: what is wrong comes first and says so in words.

use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::Line,
    widgets::{Paragraph, Wrap},
};
use serde_json::Value;
use sqlx::types::chrono::DateTime;

use super::{
    app::{App, Request, RequestKind},
    safe::{self, Safe},
};

const DEFAULT_SECONDS: u64 = 60;

#[derive(Debug, Clone)]
pub struct StatusView {
    /// What is wrong; drawn before `lines`.
    pub problems: Vec<Safe>,
    pub lines: Vec<Safe>,
    pub scroll: usize,
    pub loaded: bool,
    /// The last reload failed; what is shown is older.
    pub old: bool,
    pub interval: u64,
    pub age: u64,
    pub pending: bool,
}

impl Default for StatusView {
    fn default() -> Self {
        Self {
            problems: Vec::new(),
            lines: Vec::new(),
            scroll: 0,
            loaded: false,
            old: false,
            interval: DEFAULT_SECONDS,
            age: 0,
            pending: false,
        }
    }
}

fn plain(value: &Value) -> String {
    match value {
        Value::Null => "unknown".to_owned(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn pairs(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .map(|key| format!("{key} {}", plain(&value[*key])))
        .collect::<Vec<_>>()
        .join(", ")
}

fn yes(value: &Value) -> bool {
    value.as_bool() == Some(true)
}

fn count(value: &Value) -> i64 {
    value.as_i64().unwrap_or(0)
}

/// A job is failing when its last failure is newer than its last success.
fn job_failing(job: &Value) -> bool {
    let at = |v: &Value| {
        v.as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
    };
    let failed = at(&job["last_failure"]["at"]);
    failed.is_some() && failed > at(&job["last_success"])
}

fn report(value: &Value) -> (Vec<Safe>, Vec<Safe>) {
    let mut bad = Vec::new();
    let mut fine = Vec::new();
    match value["healthy"].as_bool() {
        Some(true) => fine.push("Health: healthy".to_owned()),
        Some(false) => bad.push("UNHEALTHY  malware or NSFW checks".to_owned()),
        None => bad.push("UNKNOWN  health".to_owned()),
    }

    let components = value["components"].as_array();
    if components.is_none() {
        bad.push("UNKNOWN  components".to_owned());
    }
    for c in components.into_iter().flatten() {
        let detail = c["detail"]
            .as_str()
            .map_or_else(String::new, |d| format!(" ({d})"));
        let line = format!("{}{detail}", plain(&c["name"]));
        match c["state"].as_str() {
            Some("ok") => fine.push(format!("ok      {line}")),
            Some("off") => fine.push(format!("off     {line}")),
            Some("failed") => bad.insert(0, format!("FAILED  {line}")),
            _ => bad.push(format!("UNKNOWN  {line}")),
        }
    }

    // A missing part beside a verdict was read and is not set up; without one it was not read.
    let read = value["healthy"].is_boolean();
    let malware = &value["malware"];
    if malware.is_null() && read {
        bad.push("UNHEALTHY  malware: no scan policy stored (run `0x0 policy apply`)".to_owned());
    } else if malware.is_null() {
        bad.push("UNKNOWN  malware coverage".to_owned());
    } else {
        let line = format!(
            "malware: {}",
            pairs(
                malware,
                &[
                    "virus",
                    "clean",
                    "never_scanned",
                    "overdue",
                    "too_large",
                    "failing",
                    "infected",
                    "late",
                    "rescan_days",
                    "revision",
                ],
            )
        );
        if yes(&malware["virus"]) && (count(&malware["failing"]) > 0 || yes(&malware["late"])) {
            bad.push(format!("UNHEALTHY  {line}"));
        } else {
            fine.push(line);
        }
    }
    let nsfw = &value["nsfw"];
    if nsfw.is_null() && read {
        fine.push("nsfw: off".to_owned());
    } else if nsfw.is_null() {
        bad.push("UNKNOWN  NSFW coverage".to_owned());
    } else {
        let line = format!(
            "nsfw: {}",
            pairs(
                nsfw,
                &[
                    "mode",
                    "threshold",
                    "scored",
                    "flagged",
                    "allowed",
                    "never_scored",
                    "not_checkable",
                    "failing",
                    "failing_here",
                    "blocked",
                    "late",
                    "frame_seconds",
                    "max_frames",
                    "max_bytes",
                    "revision",
                ],
            )
        );
        if count(&nsfw["failing_here"]) > 0 || yes(&nsfw["late"]) {
            bad.push(format!("UNHEALTHY  {line}"));
        } else {
            fine.push(line);
        }
    }

    let jobs = value["jobs"].as_array();
    if jobs.is_none() {
        bad.push("UNKNOWN  background jobs".to_owned());
    }
    for job in jobs.into_iter().flatten() {
        let mut line = format!(
            "job {}: last success {}, running {}",
            plain(&job["kind"]),
            job["last_success"].as_str().unwrap_or("never"),
            if yes(&job["running"]) { "yes" } else { "no" },
        );
        if let Some(since) = job["waiting_since"].as_str() {
            line.push_str(&format!(", waiting since {since}"));
        }
        let failure = &job["last_failure"];
        if !failure.is_null() {
            line.push_str(&format!(
                ", last failure {} {}",
                plain(&failure["at"]),
                plain(&failure["failure"])
            ));
        }
        if job_failing(job) {
            bad.push(format!("FAILING  {line}"));
        } else {
            fine.push(line);
        }
    }

    let storage = &value["storage"];
    if storage.is_null() {
        bad.push("UNKNOWN  stored files".to_owned());
    } else {
        fine.push(format!(
            "stored: {} files, {} bytes",
            plain(&storage["files"]),
            plain(&storage["bytes"])
        ));
    }
    fine.push(format!(
        "review lists: {}",
        pairs(&value["lists"], &["flagged", "unchecked", "blocked"])
    ));
    fine.push(format!(
        "counted at {}, server version {}",
        plain(&value["counted_at"]),
        plain(&value["version"])
    ));
    fine.push(String::new());
    fine.push("Settings (change them in .env). Those only the worker or Compose knows,".to_owned());
    fine.push("such as MAINTENANCE_EXPIRED_LINK_DAYS and memory limits, are not shown.".to_owned());
    for setting in value["settings"].as_array().into_iter().flatten() {
        fine.push(format!(
            "  {} = {}",
            plain(&setting["name"]),
            plain(&setting["value"])
        ));
    }
    let safe = |lines: Vec<String>| lines.iter().map(|l| safe::line(l)).collect();
    (safe(bad), safe(fine))
}

impl App {
    pub(super) fn request_status(&mut self) -> Request {
        self.status.pending = true;
        self.status.age = 0;
        self.issue(RequestKind::Status)
    }

    pub(super) fn status_ok(&mut self, value: &Value) {
        let (problems, lines) = report(value);
        self.status.interval = value["settings"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["name"] == "ACCESS_STATUS_SECONDS")
            .and_then(|s| s["value"].as_str()?.parse().ok())
            .filter(|&secs| secs > 0)
            .unwrap_or(DEFAULT_SECONDS);
        let last = (problems.len() + lines.len()).saturating_sub(1);
        self.status.scroll = self.status.scroll.min(last);
        self.status.problems = problems;
        self.status.lines = lines;
        self.status.loaded = true;
        self.status.old = false;
    }

    /// Called once a second; reloads the open Status screen when its answer is old enough.
    pub fn poll(&mut self) -> Vec<Request> {
        if !self.watching_status() || self.status.pending {
            return Vec::new();
        }
        self.status.age += 1;
        if self.status.age < self.status.interval {
            return Vec::new();
        }
        vec![self.request_status()]
    }

    /// Not while signing in: a 401 then would wipe the password being typed.
    pub(super) fn watching_status(&self) -> bool {
        self.screen == super::app::Screen::Status && self.reauth.is_none()
    }

    pub(super) fn status_key(&mut self, code: KeyCode) -> Vec<Request> {
        let last = (self.status.problems.len() + self.status.lines.len()).saturating_sub(1);
        let scroll = &mut self.status.scroll;
        match code {
            KeyCode::Up => *scroll = scroll.saturating_sub(1),
            KeyCode::Down => *scroll = (*scroll + 1).min(last),
            KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
            KeyCode::PageDown => *scroll = (*scroll + 10).min(last),
            _ => {}
        }
        Vec::new()
    }
}

pub(super) fn draw(status: &StatusView, area: Rect, frame: &mut Frame) {
    if !status.loaded {
        frame.render_widget(Paragraph::new(" Loading..."), area);
        return;
    }
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let old = status
        .old
        .then(|| Line::styled("OLD: the last reload failed", bold));
    let lines: Vec<Line<'static>> = old
        .into_iter()
        .chain(
            status
                .problems
                .iter()
                .map(|p| Line::styled(p.to_string(), bold)),
        )
        .chain(status.lines.iter().map(|l| Line::raw(l.to_string())))
        .skip(status.scroll)
        .collect();
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}
