//! Pure terminal interface state machine: no I/O, no clock reading.

use std::{collections::HashMap, fmt};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
pub use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use image::{ImageFormat, RgbImage};
use serde_json::Value;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{
    picture::Colours,
    safe::{self, Safe},
};
use crate::staff_client::link_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Moderator,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Me {
    pub account_id: String,
    pub name: String,
    pub role: Role,
    pub version: Option<String>,
}

impl Me {
    pub fn from_value(value: &Value) -> Option<Self> {
        let account_id = value["account_id"].as_str()?.to_owned();
        let name = value["name"].as_str()?.to_owned();
        let role = match value["role"].as_str()? {
            "admin" => Role::Admin,
            "moderator" => Role::Moderator,
            _ => return None,
        };
        let version = value["version"].as_str().map(str::to_owned);
        Some(Self {
            account_id,
            name,
            role,
            version,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Redacted(String);

impl Redacted {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for Redacted {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFilter {
    Flagged,
    Unchecked,
    Blocked,
    Newest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestKind {
    ListFiles {
        filter: ListFilter,
        after: Option<Uuid>,
    },
    Status,
    FileDetail {
        subject: Uuid,
        after: Option<Uuid>,
    },
    FileHistory {
        subject: Uuid,
        before: Option<i64>,
    },
    FindLink {
        link_name: String,
    },
    Preview {
        subject: Uuid,
    },
    Me,
    Login {
        name: String,
        password: Redacted,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub kind: RequestKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict(String),
    Wait(String, Option<u64>),
    /// Sent to server, no answer received.
    Unknown,
    /// Not sent because the server could not be reached.
    Offline,
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Review,
    Files,
    Networks,
    Audit,
    Status,
    Accounts,
    Tokens,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewTab {
    Flagged,
    Unchecked,
    Blocked,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FileRow {
    pub subject: Uuid,
    pub name: Option<Safe>,
    pub stored_since: Option<Safe>,
    pub size: Option<i64>,
    pub kind: Option<Safe>,
    pub blocked: bool,
    pub stored: bool,
    pub hold_until: Option<Safe>,
    pub link_count: i64,
    pub restriction_count: i64,
    pub nsfw_score: Option<f32>,
    pub unchecked: Vec<UncheckedInfo>,
    pub block: Option<BlockInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncheckedInfo {
    pub check: Safe,
    pub failure: Safe,
    pub retry_at: Option<Safe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockInfo {
    pub kind: Safe,
    pub source: Safe,
    pub created_at: Safe,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ListState {
    pub rows: Vec<FileRow>,
    pub next_after: Option<Uuid>,
    pub cursor: usize,
    pub loaded: bool,
    pub loading_more: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ListCounts {
    pub flagged: Option<i64>,
    pub unchecked: Option<i64>,
    pub blocked: Option<i64>,
    pub old: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionInfo {
    pub client_ip: Safe,
    pub created_at: Safe,
    pub disclosure_until: Safe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub subject: Uuid,
    pub id: Safe,
    pub extension: Safe,
    pub canonical_name: Safe,
    pub state: Safe,
    pub restricted: bool,
    pub expires_at: Option<Safe>,
    pub attribution: Option<AttributionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictionInfo {
    pub id: Uuid,
    pub scope: Safe,
    pub source: Safe,
    pub kind: Safe,
    pub reason: Safe,
    pub created_at: Safe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalwareInfo {
    pub detection: Safe,
    pub detected_at: Safe,
    pub deletes_at: Option<Safe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureInfo {
    pub failure: Safe,
    pub retry_at: Option<Safe>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NsfwInfo {
    pub score: Option<f32>,
    pub threshold: Option<f32>,
    pub flagged_ms: Option<Vec<i64>>,
    pub model: Option<Safe>,
    pub allowed_at: Option<Safe>,
    pub failure: Option<Safe>,
    pub retry_at: Option<Safe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub seq: i64,
    pub occurred_at: Safe,
    pub actor_kind: Safe,
    pub actor_name: Option<Safe>,
    pub action: Safe,
    pub reason: Safe,
}

#[derive(Debug, Clone)]
pub struct PreviewFrame {
    pub at_ms: u64,
    pub background: Option<Safe>,
    pub width: u32,
    pub height: u32,
    pub rgb: RgbImage,
}

#[derive(Debug, Clone)]
pub enum PreviewState {
    Idle,
    Loading,
    Pictures {
        complete: bool,
        frames: Vec<PreviewFrame>,
        index: usize,
    },
    Text {
        truncated: bool,
        lines: Vec<Safe>,
        scroll: usize,
    },
    Refused {
        reason: Safe,
        sentence: &'static str,
    },
    Failed(Safe),
}

#[derive(Debug, Clone)]
pub struct FileViewState {
    pub subject: Uuid,
    pub detail_loaded: bool,
    pub file: Option<FileRow>,
    pub links: Vec<LinkInfo>,
    pub next_after: Option<Uuid>,
    pub restrictions: Vec<RestrictionInfo>,
    pub malware: Option<MalwareInfo>,
    pub scan_failure: Option<FailureInfo>,
    pub nsfw: Option<NsfwInfo>,
    pub history: Vec<HistoryEntry>,
    pub history_loaded: bool,
    pub preview: PreviewState,
    pub scroll: usize,
}

#[derive(Debug, Clone)]
pub struct SearchState {
    pub input: String,
    pub error: Option<Safe>,
    pub searching: bool,
}

#[derive(Clone)]
pub struct ReauthState {
    pub name: Safe,
    pub password: Zeroizing<String>,
    pub error: Option<Safe>,
    pub submitting: bool,
}

impl fmt::Debug for ReauthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReauthState")
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .field("error", &self.error)
            .field("submitting", &self.submitting)
            .finish()
    }
}

pub struct App {
    pub me: Me,
    pub screen: Screen,
    pub previous_screen: Screen,
    pub review_tab: ReviewTab,
    pub flagged: ListState,
    pub unchecked: ListState,
    pub blocked: ListState,
    pub newest: ListState,
    pub counts: ListCounts,
    pub file: Option<FileViewState>,
    pub search: Option<SearchState>,
    pub reauth: Option<ReauthState>,
    pub notice: Option<Safe>,
    pub old_data: bool,
    pub show_help: bool,
    pub quit: bool,
    pub fatal_error: Option<&'static str>,
    pub size: (u16, u16),
    pub colours: Colours,
    next_id: u64,
    screen_epoch: u64,
    in_flight: HashMap<u64, u64>,
    review_initial_pending: u8,
}

impl App {
    pub fn new(me: Me) -> (Self, Vec<Request>) {
        let mut app = Self {
            me,
            screen: Screen::Review,
            previous_screen: Screen::Review,
            review_tab: ReviewTab::Flagged,
            flagged: ListState::default(),
            unchecked: ListState::default(),
            blocked: ListState::default(),
            newest: ListState::default(),
            counts: ListCounts::default(),
            file: None,
            search: None,
            reauth: None,
            notice: None,
            old_data: false,
            show_help: false,
            quit: false,
            fatal_error: None,
            size: (80, 24),
            colours: Colours::detect(),
            next_id: 1,
            screen_epoch: 1,
            in_flight: HashMap::new(),
            review_initial_pending: 0,
        };
        if app.me.version.as_deref().is_none_or(str::is_empty) {
            app.fatal_error = Some("this server is older than v0.7");
            return (app, Vec::new());
        }
        let reqs = app.load_review();
        (app, reqs)
    }

    pub fn should_quit(&self) -> bool {
        self.quit || self.fatal_error.is_some()
    }

    pub fn active_list(&self) -> Option<&ListState> {
        match self.screen {
            Screen::Review => Some(match self.review_tab {
                ReviewTab::Flagged => &self.flagged,
                ReviewTab::Unchecked => &self.unchecked,
                ReviewTab::Blocked => &self.blocked,
            }),
            Screen::Files => Some(&self.newest),
            _ => None,
        }
    }

    fn active_list_mut(&mut self) -> Option<(&mut ListState, ListFilter)> {
        match self.screen {
            Screen::Review => Some(match self.review_tab {
                ReviewTab::Flagged => (&mut self.flagged, ListFilter::Flagged),
                ReviewTab::Unchecked => (&mut self.unchecked, ListFilter::Unchecked),
                ReviewTab::Blocked => (&mut self.blocked, ListFilter::Blocked),
            }),
            Screen::Files => Some((&mut self.newest, ListFilter::Newest)),
            _ => None,
        }
    }

    fn issue(&mut self, kind: RequestKind) -> Request {
        let id = self.next_id;
        self.next_id += 1;
        self.in_flight.insert(id, self.screen_epoch);
        Request { id, kind }
    }

    fn load_review(&mut self) -> Vec<Request> {
        self.review_initial_pending = 3;
        vec![
            self.issue(RequestKind::ListFiles {
                filter: ListFilter::Flagged,
                after: None,
            }),
            self.issue(RequestKind::ListFiles {
                filter: ListFilter::Unchecked,
                after: None,
            }),
            self.issue(RequestKind::ListFiles {
                filter: ListFilter::Blocked,
                after: None,
            }),
        ]
    }

    fn load_current_screen(&mut self) -> Vec<Request> {
        match self.screen {
            Screen::Review => self.load_review(),
            Screen::Files => vec![self.issue(RequestKind::ListFiles {
                filter: ListFilter::Newest,
                after: None,
            })],
            Screen::Status => vec![self.issue(RequestKind::Status)],
            Screen::File => {
                if let Some(subject) = self.file.as_ref().map(|f| f.subject) {
                    vec![
                        self.issue(RequestKind::FileDetail {
                            subject,
                            after: None,
                        }),
                        self.issue(RequestKind::FileHistory {
                            subject,
                            before: None,
                        }),
                    ]
                } else {
                    Vec::new()
                }
            }
            Screen::Networks | Screen::Audit | Screen::Accounts | Screen::Tokens => Vec::new(),
        }
    }

    fn switch_screen(&mut self, target: Screen) -> Vec<Request> {
        if matches!(target, Screen::Accounts | Screen::Tokens) && self.me.role != Role::Admin {
            return Vec::new();
        }
        self.show_help = false;
        self.notice = None;
        if self.screen != target {
            self.screen_epoch += 1;
            self.reset_list_loading();
            if self.screen == Screen::File {
                self.file = None;
            }
            self.screen = target;
        }
        self.load_current_screen()
    }

    fn reset_list_loading(&mut self) {
        self.flagged.loading_more = false;
        self.unchecked.loading_more = false;
        self.blocked.loading_more = false;
        self.newest.loading_more = false;
    }

    fn open_file(&mut self, subject: Uuid) -> Vec<Request> {
        if self.screen != Screen::File {
            self.previous_screen = self.screen;
        }
        self.screen_epoch += 1;
        self.reset_list_loading();
        self.screen = Screen::File;
        self.show_help = false;
        self.notice = None;
        self.file = Some(FileViewState {
            subject,
            detail_loaded: false,
            file: None,
            links: Vec::new(),
            next_after: None,
            restrictions: Vec::new(),
            malware: None,
            scan_failure: None,
            nsfw: None,
            history: Vec::new(),
            history_loaded: false,
            preview: PreviewState::Idle,
            scroll: 0,
        });
        vec![
            self.issue(RequestKind::FileDetail {
                subject,
                after: None,
            }),
            self.issue(RequestKind::FileHistory {
                subject,
                before: None,
            }),
        ]
    }

    pub fn event(&mut self, event: Event) -> Vec<Request> {
        if self.should_quit() {
            return Vec::new();
        }
        match event {
            Event::Resize(w, h) => {
                self.size = (w, h);
                Vec::new()
            }
            Event::Paste(text) => {
                if let Some(search) = self.search.as_mut()
                    && !search.searching
                {
                    let first_line = text.split(['\r', '\n']).next().unwrap_or("");
                    for c in first_line.chars().filter(|c| !c.is_control()) {
                        search.input.push(c);
                    }
                    search.error = None;
                }
                Vec::new()
            }
            Event::Key(key) => self.handle_key(key),
            _ => Vec::new(),
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> Vec<Request> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return Vec::new();
        }

        let plain_char = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);

        if let Some(reauth) = self.reauth.as_mut() {
            if reauth.submitting {
                return Vec::new();
            }
            match key.code {
                KeyCode::Char(c) if plain_char && !c.is_control() => {
                    reauth.password.push(c);
                    reauth.error = None;
                }
                KeyCode::Backspace => {
                    reauth.password.pop();
                    reauth.error = None;
                }
                KeyCode::Enter => {
                    if reauth.password.is_empty() {
                        reauth.error = Some(safe::line("enter password"));
                        return Vec::new();
                    }
                    reauth.submitting = true;
                    let name = reauth.name.as_str().to_owned();
                    let password = Redacted::new((*reauth.password).clone());
                    return vec![self.issue(RequestKind::Login { name, password })];
                }
                _ => {}
            }
            return Vec::new();
        }

        if let Some(search) = self.search.as_mut() {
            if search.searching {
                if key.code == KeyCode::Esc {
                    self.search = None;
                }
                return Vec::new();
            }
            match key.code {
                KeyCode::Esc => {
                    self.search = None;
                }
                KeyCode::Char(c) if plain_char && !c.is_control() => {
                    search.input.push(c);
                    search.error = None;
                }
                KeyCode::Backspace => {
                    search.input.pop();
                    search.error = None;
                }
                KeyCode::Enter => {
                    let raw = search.input.trim().to_owned();
                    match link_name(&raw) {
                        Ok(name) => {
                            search.searching = true;
                            search.error = None;
                            return vec![self.issue(RequestKind::FindLink { link_name: name })];
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            let msg = msg.strip_prefix("staff: ").unwrap_or(&msg);
                            search.error = Some(safe::line(msg));
                        }
                    }
                }
                _ => {}
            }
            return Vec::new();
        }

        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
            ) {
                if key.code == KeyCode::Char('q') {
                    self.quit = true;
                } else {
                    self.show_help = false;
                }
            }
            return Vec::new();
        }

        if !plain_char {
            return Vec::new();
        }

        match key.code {
            KeyCode::Char('q') => {
                self.quit = true;
                Vec::new()
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                Vec::new()
            }
            KeyCode::Char('/') => {
                self.search = Some(SearchState {
                    input: String::new(),
                    error: None,
                    searching: false,
                });
                Vec::new()
            }
            KeyCode::Char('1') => self.switch_screen(Screen::Review),
            KeyCode::Char('2') => self.switch_screen(Screen::Files),
            KeyCode::Char('3') => self.switch_screen(Screen::Networks),
            KeyCode::Char('4') => self.switch_screen(Screen::Audit),
            KeyCode::Char('5') => self.switch_screen(Screen::Status),
            KeyCode::Char('6') => self.switch_screen(Screen::Accounts),
            KeyCode::Char('7') => self.switch_screen(Screen::Tokens),
            KeyCode::Char('r') => {
                self.notice = None;
                self.screen_epoch += 1;
                if let Some(file) = self.file.as_mut() {
                    file.preview = PreviewState::Idle;
                }
                self.load_current_screen()
            }
            KeyCode::Tab if self.screen == Screen::Review => {
                self.review_tab = match self.review_tab {
                    ReviewTab::Flagged => ReviewTab::Unchecked,
                    ReviewTab::Unchecked => ReviewTab::Blocked,
                    ReviewTab::Blocked => ReviewTab::Flagged,
                };
                Vec::new()
            }
            KeyCode::BackTab if self.screen == Screen::Review => {
                self.review_tab = match self.review_tab {
                    ReviewTab::Flagged => ReviewTab::Blocked,
                    ReviewTab::Unchecked => ReviewTab::Flagged,
                    ReviewTab::Blocked => ReviewTab::Unchecked,
                };
                Vec::new()
            }
            KeyCode::Enter if matches!(self.screen, Screen::Review | Screen::Files) => {
                let subject = self
                    .active_list()
                    .and_then(|list| list.rows.get(list.cursor))
                    .map(|row| row.subject);
                match subject {
                    Some(subject) => self.open_file(subject),
                    None => Vec::new(),
                }
            }
            KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown
                if matches!(self.screen, Screen::Review | Screen::Files) =>
            {
                self.navigate_list(key.code)
            }
            KeyCode::Esc | KeyCode::Backspace if self.screen == Screen::File => {
                let back = if self.previous_screen == Screen::File {
                    Screen::Review
                } else {
                    self.previous_screen
                };
                self.screen_epoch += 1;
                self.file = None;
                self.screen = back;
                Vec::new()
            }
            KeyCode::Char('v') if self.screen == Screen::File => {
                let Some(file) = self.file.as_mut() else {
                    return Vec::new();
                };
                if matches!(file.preview, PreviewState::Loading) {
                    return Vec::new();
                }
                let subject = file.subject;
                file.preview = PreviewState::Loading;
                vec![self.issue(RequestKind::Preview { subject })]
            }
            KeyCode::Left if self.screen == Screen::File => {
                if let Some(file) = self.file.as_mut()
                    && let PreviewState::Pictures { index, .. } = &mut file.preview
                    && *index > 0
                {
                    *index -= 1;
                }
                Vec::new()
            }
            KeyCode::Right if self.screen == Screen::File => {
                if let Some(file) = self.file.as_mut()
                    && let PreviewState::Pictures { frames, index, .. } = &mut file.preview
                    && *index + 1 < frames.len()
                {
                    *index += 1;
                }
                Vec::new()
            }
            KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown
                if self.screen == Screen::File =>
            {
                if let Some(file) = self.file.as_mut() {
                    let step = if matches!(key.code, KeyCode::PageUp | KeyCode::PageDown) {
                        10
                    } else {
                        1
                    };
                    let target = match &mut file.preview {
                        PreviewState::Text { scroll, .. } => scroll,
                        _ => &mut file.scroll,
                    };
                    match key.code {
                        KeyCode::Up | KeyCode::PageUp => *target = target.saturating_sub(step),
                        KeyCode::Down | KeyCode::PageDown => *target = target.saturating_add(step),
                        _ => {}
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn navigate_list(&mut self, code: KeyCode) -> Vec<Request> {
        let Some((list, filter)) = self.active_list_mut() else {
            return Vec::new();
        };
        if list.rows.is_empty() {
            return Vec::new();
        }
        let last = list.rows.len() - 1;
        let was_at_end = list.cursor == last;
        match code {
            KeyCode::Up => list.cursor = list.cursor.saturating_sub(1),
            KeyCode::Down => list.cursor = (list.cursor + 1).min(last),
            KeyCode::PageUp => list.cursor = list.cursor.saturating_sub(20),
            KeyCode::PageDown => list.cursor = (list.cursor + 20).min(last),
            _ => {}
        }
        let at_end = list.cursor == last;
        if code == KeyCode::PageDown
            && (was_at_end || at_end)
            && !list.loading_more
            && let Some(after) = list.next_after
        {
            list.loading_more = true;
            return vec![self.issue(RequestKind::ListFiles {
                filter,
                after: Some(after),
            })];
        }
        Vec::new()
    }

    pub fn answer(&mut self, request: Request, result: Result<Value, Failure>) -> Vec<Request> {
        let Some(req_epoch) = self.in_flight.remove(&request.id) else {
            return Vec::new();
        };

        // Login answers are handled even while reauth is open (including HTTP 401 on wrong password).
        if let RequestKind::Login { .. } = request.kind {
            match result {
                Ok(value) => {
                    if let Some(role) = match value["role"].as_str() {
                        Some("admin") => Some(Role::Admin),
                        Some("moderator") => Some(Role::Moderator),
                        _ => None,
                    } {
                        self.me.role = role;
                    }
                    if self.me.role != Role::Admin
                        && matches!(self.screen, Screen::Accounts | Screen::Tokens)
                    {
                        self.screen = Screen::Review;
                    } else if self.screen == Screen::File {
                        self.screen = if self.previous_screen == Screen::File {
                            Screen::Review
                        } else {
                            self.previous_screen
                        };
                    }
                    self.reauth = None;
                    self.old_data = false;
                    self.notice = None;
                    self.screen_epoch += 1;
                    return self.load_current_screen();
                }
                Err(err) => {
                    if let Some(reauth) = self.reauth.as_mut() {
                        reauth.submitting = false;
                        reauth.password.zeroize();
                        reauth.error = Some(failure_message(&err));
                    }
                    return Vec::new();
                }
            }
        }

        if let Err(Failure::Unauthenticated) = &result {
            self.clear_for_reauth();
            return Vec::new();
        }

        let screen_scoped = matches!(
            request.kind,
            RequestKind::ListFiles { .. }
                | RequestKind::FileDetail { .. }
                | RequestKind::FileHistory { .. }
                | RequestKind::FindLink { .. }
                | RequestKind::Preview { .. }
        );
        if screen_scoped && req_epoch != self.screen_epoch {
            if let RequestKind::ListFiles { filter, .. } = request.kind {
                let list = match filter {
                    ListFilter::Flagged => &mut self.flagged,
                    ListFilter::Unchecked => &mut self.unchecked,
                    ListFilter::Blocked => &mut self.blocked,
                    ListFilter::Newest => &mut self.newest,
                };
                list.loading_more = false;
            }
            return Vec::new();
        }

        match result {
            Ok(value) => self.handle_ok(request.kind, value),
            Err(err) => self.handle_err(request.kind, err),
        }
    }

    fn clear_for_reauth(&mut self) {
        self.flagged = ListState::default();
        self.unchecked = ListState::default();
        self.blocked = ListState::default();
        self.newest = ListState::default();
        self.counts = ListCounts::default();
        self.file = None;
        if self.screen == Screen::File {
            self.screen = if self.previous_screen == Screen::File {
                Screen::Review
            } else {
                self.previous_screen
            };
        }
        self.search = None;
        self.show_help = false;
        self.notice = None;
        self.old_data = false;
        self.in_flight.clear();
        self.review_initial_pending = 0;
        self.screen_epoch += 1;
        self.reauth = Some(ReauthState {
            name: safe::line(&self.me.name),
            password: Zeroizing::new(String::new()),
            error: None,
            submitting: false,
        });
    }

    fn maybe_request_status(&mut self) -> Vec<Request> {
        if self.screen == Screen::Review && self.review_initial_pending > 0 {
            self.review_initial_pending -= 1;
            if self.review_initial_pending == 0 {
                return vec![self.issue(RequestKind::Status)];
            }
        }
        Vec::new()
    }

    fn handle_ok(&mut self, kind: RequestKind, value: Value) -> Vec<Request> {
        self.old_data = false;
        match kind {
            RequestKind::ListFiles { filter, after } => {
                let page_rows = parse_file_rows(&value["files"]);
                let next_after = value["next_after"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok());
                let list = match filter {
                    ListFilter::Flagged => &mut self.flagged,
                    ListFilter::Unchecked => &mut self.unchecked,
                    ListFilter::Blocked => &mut self.blocked,
                    ListFilter::Newest => &mut self.newest,
                };
                if after.is_none() {
                    list.rows = page_rows;
                    list.cursor = 0;
                } else {
                    list.rows.extend(page_rows);
                }
                list.next_after = next_after;
                list.loaded = true;
                list.loading_more = false;
                if after.is_none() {
                    self.maybe_request_status()
                } else {
                    Vec::new()
                }
            }
            RequestKind::Status => {
                let lists = &value["lists"];
                self.counts = ListCounts {
                    flagged: lists["flagged"].as_i64(),
                    unchecked: lists["unchecked"].as_i64(),
                    blocked: lists["blocked"].as_i64(),
                    old: false,
                };
                Vec::new()
            }
            RequestKind::FileDetail { subject, after } => {
                if let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    apply_file_detail(file, &value, after.is_none());
                }
                Vec::new()
            }
            RequestKind::FileHistory { subject, before } => {
                if let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    let entries = parse_history(&value["events"]);
                    if before.is_none() {
                        file.history = entries;
                    } else {
                        file.history.extend(entries);
                    }
                    file.history_loaded = true;
                }
                Vec::new()
            }
            RequestKind::FindLink { .. } => {
                self.search = None;
                if let Some(subject) = value["content_subject"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                {
                    self.open_file(subject)
                } else {
                    self.notice = Some(safe::line("invalid response"));
                    Vec::new()
                }
            }
            RequestKind::Preview { subject } => {
                if let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    file.preview = parse_preview(&value);
                }
                Vec::new()
            }
            RequestKind::Me => {
                if let Some(updated) = Me::from_value(&value) {
                    self.me.role = updated.role;
                    if self.me.role != Role::Admin
                        && matches!(self.screen, Screen::Accounts | Screen::Tokens)
                    {
                        return self.switch_screen(Screen::Review);
                    }
                }
                Vec::new()
            }
            RequestKind::Login { .. } => Vec::new(),
        }
    }

    fn handle_err(&mut self, kind: RequestKind, err: Failure) -> Vec<Request> {
        if let RequestKind::ListFiles { filter, after } = &kind {
            let list = match filter {
                ListFilter::Flagged => &mut self.flagged,
                ListFilter::Unchecked => &mut self.unchecked,
                ListFilter::Blocked => &mut self.blocked,
                ListFilter::Newest => &mut self.newest,
            };
            list.loading_more = false;
            if after.is_none() && self.screen == Screen::Review && self.review_initial_pending > 0 {
                self.review_initial_pending -= 1;
            }
        }
        self.apply_error(kind, err)
    }

    fn apply_error(&mut self, kind: RequestKind, err: Failure) -> Vec<Request> {
        match err {
            Failure::Unauthenticated => {
                self.clear_for_reauth();
                Vec::new()
            }
            Failure::Offline => {
                self.old_data = true;
                self.counts.old = true;
                self.notice = Some(safe::line("Server not reachable — press r to retry"));
                if let Some(search) = self.search.as_mut() {
                    search.searching = false;
                    search.error = self.notice.clone();
                }
                if let RequestKind::Preview { subject } = kind
                    && let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    file.preview = PreviewState::Failed(safe::line("Server not reachable"));
                }
                Vec::new()
            }
            Failure::Forbidden => {
                self.notice = Some(safe::line("Your account may not do this"));
                if let Some(search) = self.search.as_mut() {
                    search.searching = false;
                    search.error = self.notice.clone();
                }
                if let RequestKind::Preview { subject } = kind
                    && let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    file.preview = PreviewState::Failed(safe::line("Your account may not do this"));
                }
                vec![self.issue(RequestKind::Me)]
            }
            Failure::NotFound => {
                self.notice = Some(safe::line("No longer there"));
                if let Some(search) = self.search.as_mut() {
                    search.searching = false;
                    search.error = self.notice.clone();
                    return Vec::new();
                }
                if self.screen == Screen::File {
                    let back = if self.previous_screen == Screen::File {
                        Screen::Review
                    } else {
                        self.previous_screen
                    };
                    self.screen_epoch += 1;
                    self.file = None;
                    self.screen = back;
                }
                self.load_current_screen()
            }
            Failure::Conflict(reason) => {
                if let RequestKind::Preview { subject } = kind
                    && let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    let sentence = preview_refusal_sentence(&reason);
                    file.preview = PreviewState::Refused {
                        reason: safe::line(&reason),
                        sentence,
                    };
                } else {
                    self.notice = Some(safe::line(&reason));
                }
                Vec::new()
            }
            Failure::Wait(reason, secs) => {
                let msg = match secs {
                    Some(s) => format!("{reason} (wait {s} s)"),
                    None => reason,
                };
                let safe_msg = safe::line(&msg);
                self.notice = Some(safe_msg.clone());
                if let RequestKind::Preview { subject } = kind
                    && let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    file.preview = PreviewState::Failed(safe_msg);
                }
                Vec::new()
            }
            Failure::Unknown => {
                self.old_data = true;
                let safe_msg = safe::line("Request failed — result unknown");
                self.notice = Some(safe_msg.clone());
                if let RequestKind::Preview { subject } = kind
                    && let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    file.preview = PreviewState::Failed(safe_msg);
                }
                Vec::new()
            }
            Failure::Other(msg) => {
                let safe_msg = safe::line(&msg);
                self.notice = Some(safe_msg.clone());
                if let Some(search) = self.search.as_mut() {
                    search.searching = false;
                    search.error = Some(safe_msg.clone());
                }
                if let RequestKind::Preview { subject } = kind
                    && let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    file.preview = PreviewState::Failed(safe_msg);
                }
                Vec::new()
            }
        }
    }
}

fn failure_message(err: &Failure) -> Safe {
    match err {
        Failure::Offline => safe::line("Server not reachable"),
        Failure::Forbidden => safe::line("Your account may not do this"),
        Failure::NotFound => safe::line("No longer there"),
        Failure::Conflict(r) | Failure::Other(r) => safe::line(r),
        Failure::Wait(r, Some(s)) => safe::line(&format!("{r} (wait {s} s)")),
        Failure::Wait(r, None) => safe::line(r),
        Failure::Unknown => safe::line("Result unknown"),
        Failure::Unauthenticated => safe::line("Authentication failed"),
    }
}

fn preview_refusal_sentence(reason: &str) -> &'static str {
    match reason {
        "unsupported" => "This file format has no safe preview.",
        "too_large" => "This file is larger than the preview size limit.",
        "damaged" => "The decoder could not read this file.",
        "not_stored" => "No stored copy of this file remains.",
        "malware" => "Files flagged as malware are never previewed.",
        "purging" => "This file is being purged and cannot be previewed.",
        "disabled" => "Previews are turned off on this server.",
        _ => "Preview is unavailable for this file.",
    }
}

fn parse_file_rows(value: &Value) -> Vec<FileRow> {
    value
        .as_array()
        .map(|arr| arr.iter().filter_map(parse_file_row).collect())
        .unwrap_or_default()
}

fn parse_file_row(v: &Value) -> Option<FileRow> {
    let subject = Uuid::parse_str(v["subject"].as_str()?).ok()?;
    let unchecked = v["unchecked"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|u| {
                    Some(UncheckedInfo {
                        check: safe::line(u["check"].as_str()?),
                        failure: safe::line(u["failure"].as_str()?),
                        retry_at: u["retry_at"].as_str().map(safe::line),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let block = v["block"].as_object().and_then(|b| {
        Some(BlockInfo {
            kind: safe::line(b.get("kind")?.as_str()?),
            source: safe::line(b.get("source")?.as_str()?),
            created_at: safe::line(b.get("created_at")?.as_str()?),
        })
    });
    Some(FileRow {
        subject,
        name: v["name"].as_str().map(safe::line),
        stored_since: v["stored_since"].as_str().map(safe::line),
        size: v["size"].as_i64(),
        kind: v["kind"].as_str().map(safe::line),
        blocked: v["blocked"].as_bool().unwrap_or(false),
        stored: v["stored"].as_bool().unwrap_or(false),
        hold_until: v["hold_until"].as_str().map(safe::line),
        link_count: v["link_count"].as_i64().unwrap_or(0),
        restriction_count: v["restriction_count"].as_i64().unwrap_or(0),
        nsfw_score: v["nsfw_score"].as_f64().map(|x| x as f32),
        unchecked,
        block,
    })
}

fn apply_file_detail(state: &mut FileViewState, v: &Value, reset: bool) {
    state.file = parse_file_row(v);
    let links: Vec<LinkInfo> = v["links"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|l| {
                    let subject = Uuid::parse_str(l["subject"].as_str()?).ok()?;
                    let attribution = l["attribution"].as_object().and_then(|a| {
                        Some(AttributionInfo {
                            client_ip: safe::line(a.get("client_ip")?.as_str()?),
                            created_at: safe::line(a.get("created_at")?.as_str()?),
                            disclosure_until: safe::line(a.get("disclosure_until")?.as_str()?),
                        })
                    });
                    Some(LinkInfo {
                        subject,
                        id: safe::line(l["id"].as_str().unwrap_or("")),
                        extension: safe::line(l["extension"].as_str().unwrap_or("")),
                        canonical_name: safe::line(l["canonical_name"].as_str().unwrap_or("")),
                        state: safe::line(l["state"].as_str().unwrap_or("")),
                        restricted: l["restricted"].as_bool().unwrap_or(false),
                        expires_at: l["expires_at"].as_str().map(safe::line),
                        attribution,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if reset {
        state.links = links;
    } else {
        state.links.extend(links);
    }
    state.next_after = v["next_after"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok());
    state.restrictions = v["restrictions"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    let id = Uuid::parse_str(r["id"].as_str()?).ok()?;
                    Some(RestrictionInfo {
                        id,
                        scope: safe::line(r["scope"].as_str().unwrap_or("")),
                        source: safe::line(r["source"].as_str().unwrap_or("")),
                        kind: safe::line(r["kind"].as_str().unwrap_or("")),
                        reason: safe::line(r["reason"].as_str().unwrap_or("")),
                        created_at: safe::line(r["created_at"].as_str().unwrap_or("")),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    state.malware = v["malware"].as_object().and_then(|m| {
        Some(MalwareInfo {
            detection: safe::line(m.get("detection")?.as_str()?),
            detected_at: safe::line(m.get("detected_at")?.as_str()?),
            deletes_at: m.get("deletes_at").and_then(Value::as_str).map(safe::line),
        })
    });
    state.scan_failure = v["scan_failure"].as_object().and_then(|s| {
        Some(FailureInfo {
            failure: safe::line(s.get("failure")?.as_str()?),
            retry_at: s.get("retry_at").and_then(Value::as_str).map(safe::line),
        })
    });
    state.nsfw = v["nsfw"].as_object().map(|n| NsfwInfo {
        score: n.get("score").and_then(Value::as_f64).map(|x| x as f32),
        threshold: n.get("threshold").and_then(Value::as_f64).map(|x| x as f32),
        flagged_ms: n
            .get("over_threshold_when_scored_ms")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_i64).collect()),
        model: n.get("model").and_then(Value::as_str).map(safe::line),
        allowed_at: n.get("allowed_at").and_then(Value::as_str).map(safe::line),
        failure: n.get("failure").and_then(Value::as_str).map(safe::line),
        retry_at: n.get("retry_at").and_then(Value::as_str).map(safe::line),
    });
    state.detail_loaded = true;
}

fn parse_history(value: &Value) -> Vec<HistoryEntry> {
    value
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    Some(HistoryEntry {
                        seq: e["seq"].as_i64()?,
                        occurred_at: safe::line(e["occurred_at"].as_str().unwrap_or("")),
                        actor_kind: safe::line(e["actor_kind"].as_str().unwrap_or("")),
                        actor_name: e["actor_name"].as_str().map(safe::line),
                        action: safe::line(e["action"].as_str().unwrap_or("")),
                        reason: safe::line(e["reason"].as_str().unwrap_or("")),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_preview(v: &Value) -> PreviewState {
    match v["kind"].as_str() {
        Some("pictures") => {
            let complete = v["complete"].as_bool().unwrap_or(false);
            let mut frames = Vec::new();
            if let Some(arr) = v["pictures"].as_array() {
                for pic in arr {
                    let Some(at_ms) = pic["at_ms"].as_u64() else {
                        continue;
                    };
                    let width = pic["width"].as_u64().unwrap_or(0) as u32;
                    let height = pic["height"].as_u64().unwrap_or(0) as u32;
                    let background = pic["background"].as_str().map(safe::line);
                    let Some(b64) = pic["jpeg"].as_str() else {
                        return PreviewState::Failed(safe::line("invalid preview image"));
                    };
                    let Ok(bytes) = BASE64.decode(b64) else {
                        return PreviewState::Failed(safe::line("invalid preview image"));
                    };
                    let Ok(img) = image::load_from_memory_with_format(&bytes, ImageFormat::Jpeg)
                    else {
                        return PreviewState::Failed(safe::line("invalid preview image"));
                    };
                    frames.push(PreviewFrame {
                        at_ms,
                        background,
                        width,
                        height,
                        rgb: img.to_rgb8(),
                    });
                }
            }
            PreviewState::Pictures {
                complete,
                frames,
                index: 0,
            }
        }
        Some("text") => PreviewState::Text {
            truncated: v["truncated"].as_bool().unwrap_or(false),
            lines: safe::text(v["text"].as_str().unwrap_or("")),
            scroll: 0,
        },
        _ => PreviewState::Failed(safe::line("invalid preview response")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageEncoder, Rgb, codecs::jpeg::JpegEncoder};
    use serde_json::json;

    fn admin_me() -> Me {
        Me {
            account_id: Uuid::new_v4().to_string(),
            name: "alice".to_owned(),
            role: Role::Admin,
            version: Some("0.7.0".to_owned()),
        }
    }

    fn mod_me() -> Me {
        Me {
            account_id: Uuid::new_v4().to_string(),
            name: "bob".to_owned(),
            role: Role::Moderator,
            version: Some("0.7.0".to_owned()),
        }
    }

    fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn file_json(subject: Uuid, name: &str) -> Value {
        json!({
            "subject": subject.to_string(),
            "name": name,
            "stored_since": "2026-12-26T10:00:00Z",
            "size": 1024,
            "kind": "image/jpeg",
            "blocked": false,
            "stored": true,
            "hold_until": null,
            "link_count": 1,
            "restriction_count": 0,
            "nsfw_score": 0.91,
            "unchecked": [],
            "block": null
        })
    }

    fn tiny_jpeg_base64() -> String {
        let mut img = RgbImage::new(2, 2);
        img.put_pixel(0, 0, Rgb([255, 0, 0]));
        img.put_pixel(1, 1, Rgb([0, 0, 255]));
        let mut bytes = Vec::new();
        JpegEncoder::new_with_quality(&mut bytes, 85)
            .write_image(img.as_raw(), 2, 2, image::ColorType::Rgb8.into())
            .unwrap();
        BASE64.encode(bytes)
    }

    #[test]
    fn old_server_without_version_stops_before_any_request() {
        let mut me = admin_me();
        me.version = None;
        let (app, reqs) = App::new(me);
        assert!(reqs.is_empty());
        assert!(app.should_quit());
        assert_eq!(app.fatal_error, Some("this server is older than v0.7"));
    }

    #[test]
    fn review_asks_for_three_lists_then_status_afterwards() {
        let (mut app, reqs) = App::new(admin_me());
        assert_eq!(reqs.len(), 3);
        assert_eq!(
            reqs.iter().map(|r| &r.kind).collect::<Vec<_>>(),
            vec![
                &RequestKind::ListFiles {
                    filter: ListFilter::Flagged,
                    after: None
                },
                &RequestKind::ListFiles {
                    filter: ListFilter::Unchecked,
                    after: None
                },
                &RequestKind::ListFiles {
                    filter: ListFilter::Blocked,
                    after: None
                },
            ]
        );

        let empty_page = json!({ "files": [], "next_after": null });
        assert!(
            app.answer(reqs[0].clone(), Ok(empty_page.clone()))
                .is_empty()
        );
        assert!(
            app.answer(reqs[1].clone(), Ok(empty_page.clone()))
                .is_empty()
        );
        let after_third = app.answer(reqs[2].clone(), Ok(empty_page));
        assert_eq!(after_third.len(), 1);
        assert_eq!(after_third[0].kind, RequestKind::Status);

        let status = json!({
            "version": "0.7.0",
            "counted_at": "2026-12-26T12:00:00Z",
            "lists": { "flagged": 12, "unchecked": 40, "blocked": 7 }
        });
        let follow = app.answer(after_third[0].clone(), Ok(status));
        assert!(follow.is_empty());
        assert_eq!(app.counts.flagged, Some(12));
        assert_eq!(app.counts.unchecked, Some(40));
        assert_eq!(app.counts.blocked, Some(7));
    }

    #[test]
    fn tab_numbers_arrows_pagedown_once_reload_and_moderator_screens() {
        let (mut app, reqs) = App::new(mod_me());
        assert_eq!(app.review_tab, ReviewTab::Flagged);
        let _ = app.event(key(KeyCode::Tab));
        assert_eq!(app.review_tab, ReviewTab::Unchecked);
        let _ = app.event(key(KeyCode::Tab));
        assert_eq!(app.review_tab, ReviewTab::Blocked);
        let _ = app.event(key(KeyCode::Tab));
        assert_eq!(app.review_tab, ReviewTab::Flagged);

        // Moderator cannot open Accounts ('6') or Tokens ('7')
        let _ = app.event(key(KeyCode::Char('6')));
        assert_eq!(app.screen, Screen::Review);
        let _ = app.event(key(KeyCode::Char('7')));
        assert_eq!(app.screen, Screen::Review);

        // Populate flagged with 2 items and next_after
        let s1 = Uuid::new_v4();
        let s2 = Uuid::new_v4();
        let next = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({
                "files": [file_json(s1, "one.jpg"), file_json(s2, "two.jpg")],
                "next_after": next.to_string(),
            })),
        );

        let _ = app.event(key(KeyCode::Down));
        assert_eq!(app.flagged.cursor, 1);

        // PageDown at end loads next page once
        let p1 = app.event(key(KeyCode::PageDown));
        assert_eq!(p1.len(), 1);
        assert_eq!(
            p1[0].kind,
            RequestKind::ListFiles {
                filter: ListFilter::Flagged,
                after: Some(next)
            }
        );
        let p2 = app.event(key(KeyCode::PageDown));
        assert!(p2.is_empty(), "duplicate PageDown while loading");

        // Switch to Files ('2'); stale answer from Review is dropped
        let files_reqs = app.event(key(KeyCode::Char('2')));
        assert_eq!(app.screen, Screen::Files);
        assert_eq!(files_reqs.len(), 1);
        assert_eq!(
            files_reqs[0].kind,
            RequestKind::ListFiles {
                filter: ListFilter::Newest,
                after: None
            }
        );
        let s3 = Uuid::new_v4();
        let _ = app.answer(
            p1[0].clone(),
            Ok(json!({ "files": [file_json(s3, "stale.jpg")], "next_after": null })),
        );
        assert_eq!(app.flagged.rows.len(), 2, "stale response must be dropped");

        // Reload on Files
        let reload = app.event(key(KeyCode::Char('r')));
        assert_eq!(reload.len(), 1);
        assert_eq!(
            reload[0].kind,
            RequestKind::ListFiles {
                filter: ListFilter::Newest,
                after: None
            }
        );
    }

    #[test]
    fn enter_opens_file_without_preview_and_search_resolves_links() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(subject, "cat.jpg")], "next_after": null })),
        );

        let open_reqs = app.event(key(KeyCode::Enter));
        assert_eq!(app.screen, Screen::File);
        assert_eq!(open_reqs.len(), 2);
        assert!(open_reqs.iter().any(|r| r.kind
            == RequestKind::FileDetail {
                subject,
                after: None
            }));
        assert!(open_reqs.iter().any(|r| r.kind
            == RequestKind::FileHistory {
                subject,
                before: None
            }));
        assert!(
            !open_reqs
                .iter()
                .any(|r| matches!(r.kind, RequestKind::Preview { .. })),
            "opening file must not request preview"
        );

        // '/' opens search: full URL, bare <id><ext>, rubbish
        let _ = app.event(key(KeyCode::Char('/')));
        assert!(app.search.is_some());
        for c in "rubbish".chars() {
            assert!(app.event(key(KeyCode::Char(c))).is_empty());
        }
        let bad = app.event(key(KeyCode::Enter));
        assert!(bad.is_empty());
        assert!(app.search.as_ref().unwrap().error.is_some());

        let _ = app.event(key(KeyCode::Esc));
        assert!(app.search.is_none());

        let valid_link = format!("{}.jpg", "a".repeat(64));
        let full_url = format!("https://files.example/{valid_link}");

        let _ = app.event(key(KeyCode::Char('/')));
        for c in full_url.chars() {
            let _ = app.event(key(KeyCode::Char(c)));
        }
        let find = app.event(key(KeyCode::Enter));
        assert_eq!(find.len(), 1);
        assert_eq!(
            find[0].kind,
            RequestKind::FindLink {
                link_name: valid_link.clone()
            }
        );

        let found_subject = Uuid::new_v4();
        let next_reqs = app.answer(
            find[0].clone(),
            Ok(json!({ "content_subject": found_subject.to_string() })),
        );
        assert_eq!(app.file.as_ref().unwrap().subject, found_subject);
        assert_eq!(next_reqs.len(), 2);

        // Also test bare <id><ext>
        let _ = app.event(key(KeyCode::Char('/')));
        for c in valid_link.chars() {
            let _ = app.event(key(KeyCode::Char(c)));
        }
        let find_bare = app.event(key(KeyCode::Enter));
        assert_eq!(find_bare.len(), 1);
        assert_eq!(
            find_bare[0].kind,
            RequestKind::FindLink {
                link_name: valid_link
            }
        );
    }

    #[test]
    fn paste_goes_to_search_first_line_or_nowhere() {
        let (mut app, _) = App::new(admin_me());

        // Closed search: paste changes nothing and emits no requests
        let closed_reqs = app.event(Event::Paste("https://files.example/abc123.jpg\nqay".into()));
        assert!(closed_reqs.is_empty());
        assert!(!app.should_quit());
        assert!(app.search.is_none());

        // Open search: paste puts only first line into search field
        let _ = app.event(key(KeyCode::Char('/')));
        let open_reqs = app.event(Event::Paste("https://files.example/abc123.jpg\nqay".into()));
        assert!(open_reqs.is_empty());
        assert!(!app.should_quit());
        assert_eq!(
            app.search.as_ref().unwrap().input,
            "https://files.example/abc123.jpg"
        );
    }

    #[test]
    fn preview_flow_navigation_reasons_incomplete_and_drop_on_leave() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(subject, "vid.mp4")], "next_after": null })),
        );
        let open_reqs = app.event(key(KeyCode::Enter));
        let _ = app.answer(
            open_reqs[0].clone(),
            Ok(json!({
                "subject": subject.to_string(),
                "name": "vid.mp4",
                "stored_since": "2026-12-26T10:00:00Z",
                "size": 2048,
                "kind": "video/mp4",
                "blocked": false,
                "stored": true,
                "hold_until": null,
                "link_count": 1,
                "restriction_count": 0,
                "nsfw_score": 0.9,
                "unchecked": [{ "check": "nsfw", "failure": "decoder", "retry_at": null }],
                "block": null,
                "links": [],
                "restrictions": [],
                "malware": null,
                "scan_failure": null,
                "nsfw": null,
                "next_after": null
            })),
        );

        let pv = app.event(key(KeyCode::Char('v')));
        assert_eq!(pv.len(), 1);
        assert_eq!(pv[0].kind, RequestKind::Preview { subject });
        assert!(app.event(key(KeyCode::Char('v'))).is_empty());

        let jpg = tiny_jpeg_base64();
        let _ = app.answer(
            pv[0].clone(),
            Ok(json!({
                "kind": "pictures",
                "complete": false,
                "pictures": [
                    { "at_ms": 100, "background": "white", "width": 384, "height": 96, "jpeg": jpg },
                    { "at_ms": 500, "background": "black", "width": 384, "height": 96, "jpeg": jpg }
                ]
            })),
        );
        match &app.file.as_ref().unwrap().preview {
            PreviewState::Pictures {
                complete,
                frames,
                index,
            } => {
                assert!(!complete);
                assert_eq!(frames.len(), 2);
                assert_eq!(*index, 0);
                assert_eq!(frames[0].at_ms, 100);
                assert_eq!(frames[0].width, 384);
                assert_eq!(frames[0].height, 96);
            }
            other => panic!("unexpected preview state: {other:?}"),
        }

        let _ = app.event(key(KeyCode::Right));
        assert!(matches!(
            app.file.as_ref().unwrap().preview,
            PreviewState::Pictures { index: 1, .. }
        ));
        let _ = app.event(key(KeyCode::Left));
        assert!(matches!(
            app.file.as_ref().unwrap().preview,
            PreviewState::Pictures { index: 0, .. }
        ));

        // 409 reasons each map to a distinct sentence
        let reasons = [
            "unsupported",
            "too_large",
            "damaged",
            "not_stored",
            "malware",
            "purging",
            "disabled",
        ];
        let mut sentences = std::collections::HashSet::new();
        for reason in reasons {
            let r = app.event(key(KeyCode::Char('v')));
            assert_eq!(r.len(), 1);
            let _ = app.answer(r[0].clone(), Err(Failure::Conflict(reason.to_owned())));
            match &app.file.as_ref().unwrap().preview {
                PreviewState::Refused { sentence, .. } => {
                    assert!(
                        sentences.insert(*sentence),
                        "duplicate sentence for {reason}"
                    );
                }
                other => panic!("expected Refused for {reason}, got {other:?}"),
            }
        }

        // Leaving file drops picture data
        let _ = app.event(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Review);
        assert!(app.file.is_none());
    }

    #[test]
    fn session_and_error_handling() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "secret.jpg")], "next_after": null })),
        );

        // Offline keeps data marked as old
        let _ = app.answer(reqs[1].clone(), Err(Failure::Offline));
        assert!(app.old_data);
        assert_eq!(app.flagged.rows.len(), 1);

        // Forbidden says "Your account may not do this" and re-reads role
        let forb = app.answer(reqs[2].clone(), Err(Failure::Forbidden));
        assert_eq!(forb.len(), 1);
        assert_eq!(forb[0].kind, RequestKind::Me);
        assert!(
            app.notice
                .as_ref()
                .unwrap()
                .as_str()
                .contains("Your account may not do this")
        );

        // Wait shows reason and seconds without automatic retries
        let wait_reqs = app.answer(
            forb[0].clone(),
            Err(Failure::Wait("busy".to_owned(), Some(5))),
        );
        assert!(wait_reqs.is_empty());
        let notice = app.notice.as_ref().unwrap().as_str();
        assert!(notice.contains("busy") && notice.contains("5"));

        // Unauthenticated clears all file data and opens password prompt with fixed name
        let reload = app.event(key(KeyCode::Char('r')));
        assert!(!reload.is_empty());
        let _ = app.answer(reload[0].clone(), Err(Failure::Unauthenticated));
        assert!(app.flagged.rows.is_empty());
        assert!(app.file.is_none());
        let reauth = app.reauth.as_ref().unwrap();
        assert_eq!(reauth.name.as_str(), "alice");

        for c in "pw123".chars() {
            assert!(app.event(key(KeyCode::Char(c))).is_empty());
        }
        let login_reqs = app.event(key(KeyCode::Enter));
        assert_eq!(login_reqs.len(), 1);
        assert!(matches!(login_reqs[0].kind, RequestKind::Login { .. }));

        let reload_reqs = app.answer(login_reqs[0].clone(), Ok(json!({ "ok": true })));
        assert!(app.reauth.is_none());
        assert_eq!(reload_reqs.len(), 3);
    }

    #[test]
    fn reauth_wrong_password_shows_error_and_file_reauth_returns_to_list() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "secret.jpg")], "next_after": null })),
        );

        // Open a file, then hit 401 -> leaves Screen::File and drops file state.
        let open = app.event(key(KeyCode::Enter));
        let _ = app.answer(open[0].clone(), Err(Failure::Unauthenticated));
        assert!(app.file.is_none());
        assert_eq!(app.screen, Screen::Review);
        assert!(app.reauth.is_some());

        // Wrong password returns 401 (Failure::Unauthenticated) -> shows error, clears password.
        for c in "wrong".chars() {
            let _ = app.event(key(KeyCode::Char(c)));
        }
        let bad_login = app.event(key(KeyCode::Enter));
        assert!(matches!(bad_login[0].kind, RequestKind::Login { .. }));
        let _ = app.answer(bad_login[0].clone(), Err(Failure::Unauthenticated));
        let reauth = app.reauth.as_ref().unwrap();
        assert!(reauth.error.is_some());
        assert!(reauth.password.is_empty());
        assert!(!reauth.submitting);

        // Valid login updates role (e.g., demoted to moderator) and reloads the list.
        for c in "right".chars() {
            let _ = app.event(key(KeyCode::Char(c)));
        }
        let ok_login = app.event(key(KeyCode::Enter));
        let reload = app.answer(
            ok_login[0].clone(),
            Ok(json!({ "name": "alice", "role": "moderator" })),
        );
        assert!(app.reauth.is_none());
        assert_eq!(app.me.role, Role::Moderator);
        assert_eq!(app.screen, Screen::Review);
        assert_eq!(reload.len(), 3);
    }

    #[test]
    fn stale_page_drop_does_not_stick_loading_more() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let next = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "one.jpg")], "next_after": next.to_string() })),
        );

        // PageDown starts loading_more = true.
        let page_reqs = app.event(key(KeyCode::PageDown));
        assert_eq!(page_reqs.len(), 1);
        assert!(app.flagged.loading_more);

        // Enter opens file (bumps epoch) and Esc returns before page_reqs[0] arrives.
        let _ = app.event(key(KeyCode::Enter));
        assert!(!app.flagged.loading_more);
        let _ = app.event(key(KeyCode::Esc));
        let _ = app.answer(
            page_reqs[0].clone(),
            Ok(json!({ "files": [], "next_after": null })),
        );
        assert!(!app.flagged.loading_more);

        // Pressing PageDown again issues a new next-page request.
        let again = app.event(key(KeyCode::PageDown));
        assert_eq!(again.len(), 1);
    }

    #[test]
    fn not_found_says_no_longer_there_and_reloads_list() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "gone.jpg")], "next_after": null })),
        );
        let open = app.event(key(KeyCode::Enter));
        let reload = app.answer(open[0].clone(), Err(Failure::NotFound));
        assert_eq!(app.screen, Screen::Review);
        assert!(app.file.is_none());
        assert!(
            app.notice
                .as_ref()
                .unwrap()
                .as_str()
                .contains("No longer there")
        );
        assert!(!reload.is_empty());
    }
}
