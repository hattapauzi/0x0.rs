//! Pure terminal interface state machine: no I/O, no clock reading.

use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
pub use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use image::{ImageFormat, RgbImage};
use serde_json::Value;
use uuid::Uuid;
use zero_host::staff::{
    MAX_PASSWORD_BYTES,
    impact::{ActionKind, CONFIRMATION_USED, MAX_SELECTION},
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    accounts::AccountRow,
    action,
    audit::{self, AuditRow, PurgeInfo},
    dialog::{Dialog, Lost, Op, Paged},
    draw,
    networks::{self, Networks},
    picture::{Colours, Pixels},
    safe::{self, Safe},
    status::StatusView,
    tokens::TokenRow,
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
    Networks {
        after: Option<Uuid>,
    },
    NetworkLinks {
        network: Uuid,
    },
    Audit {
        before: Option<i64>,
    },
    Accounts {
        after: Option<Uuid>,
    },
    Tokens {
        after: Option<Uuid>,
    },
    PurgeStatus {
        subject: Uuid,
    },
    Mutate {
        op: Op,
        body: Option<Redacted>,
    },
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
    Search {
        text: String,
    },
    Preview {
        subject: Uuid,
    },
    ActionPreview {
        body: Value,
    },
    ActionApply {
        kind: ActionKind,
        body: Value,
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
    /// The reason, the wait asked for, and whether it was a 503: a change may then have happened.
    Wait(String, Option<u64>, bool),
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
    Search,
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
    /// Of the name; of the content from a server older than v0.11.
    pub kind: Option<Safe>,
    /// What the content is, when the name says something else.
    pub really: Option<Safe>,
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
    pub selected: BTreeSet<Uuid>,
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
    pub short: Option<Safe>,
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
    pub rgb: Arc<RgbImage>,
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
    pub loading_links: bool,
    pub restrictions: Vec<RestrictionInfo>,
    pub malware: Option<MalwareInfo>,
    pub scan_failure: Option<FailureInfo>,
    pub nsfw: Option<NsfwInfo>,
    pub history: Vec<HistoryEntry>,
    pub history_loaded: bool,
    pub next_before: Option<i64>,
    pub loading_history: bool,
    pub preview: PreviewState,
    pub scroll: usize,
    pub purge: Option<PurgeInfo>,
}

impl FileViewState {
    pub fn new(subject: Uuid) -> Self {
        Self {
            subject,
            detail_loaded: false,
            file: None,
            links: Vec::new(),
            next_after: None,
            loading_links: false,
            restrictions: Vec::new(),
            malware: None,
            scan_failure: None,
            nsfw: None,
            history: Vec::new(),
            history_loaded: false,
            next_before: None,
            loading_history: false,
            preview: PreviewState::Idle,
            scroll: 0,
            purge: None,
        }
    }
}

/// The line that is typed into.
#[derive(Debug, Clone, Default)]
pub struct SearchState {
    pub input: String,
    pub error: Option<Safe>,
    /// Looking for a pasted link, which ends the typing.
    pub searching: bool,
}

/// What a search by name found.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub text: String,
    pub list: ListState,
    pub more: bool,
    /// The text whose answer is on its way. One at a time: what is typed meanwhile goes next.
    asked: Option<String>,
}

impl Found {
    pub fn failed(&self) -> bool {
        !self.list.loaded && self.asked.is_none()
    }
}

#[derive(Clone)]
pub struct ReauthState {
    pub name: Safe,
    pub password: Zeroizing<String>,
    pub error: Option<Safe>,
    /// Stays while typing and after a refused password.
    pub hint: Option<&'static str>,
    pub submitting: bool,
}

impl ReauthState {
    fn push(&mut self, c: char) {
        // Never grows: that would leave an unwiped copy behind.
        if self.password.len() + c.len_utf8() <= MAX_PASSWORD_BYTES {
            self.password.push(c);
        }
        self.error = None;
    }
}

impl fmt::Debug for ReauthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReauthState")
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .field("error", &self.error)
            .field("hint", &self.hint)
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
    pub found: Found,
    /// Where a search was begun, to go back to.
    before_search: Screen,
    pub action: Option<action::Flow>,
    pub dialog: Option<Dialog>,
    pub networks: Networks,
    pub audit: Paged<AuditRow, i64>,
    pub status: StatusView,
    pub accounts: Paged<AccountRow>,
    pub tokens: Paged<TokenRow>,
    /// A change was unfinished when the session ended: said after signing in, or on quitting.
    lost_change: Option<Lost>,
    pub reauth: Option<ReauthState>,
    pub notice: Option<Safe>,
    pub old_data: bool,
    pub show_help: bool,
    pub quit: bool,
    pub fatal_error: Option<&'static str>,
    pub size: (u16, u16),
    pub colours: Colours,
    /// `None` where pictures are drawn in cells.
    pub pixels: Option<Pixels>,
    next_id: u64,
    pub(super) screen_epoch: u64,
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
            found: Found::default(),
            before_search: Screen::Review,
            action: None,
            dialog: None,
            networks: Networks::default(),
            audit: Paged::default(),
            status: StatusView::default(),
            accounts: Paged::default(),
            tokens: Paged::default(),
            lost_change: None,
            reauth: None,
            notice: None,
            old_data: false,
            show_help: false,
            quit: false,
            fatal_error: None,
            size: (80, 24),
            colours: Colours::detect(),
            pixels: None,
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

    fn lost_now(&self) -> Option<Lost> {
        match &self.dialog {
            Some(Dialog::Running { op, .. }) => return Some(Lost::Change(*op)),
            Some(Dialog::Message(_, Some(lost))) => return Some(*lost),
            _ => {}
        }
        self.action
            .as_ref()
            .filter(|flow| matches!(flow.state, action::State::Running | action::State::Unknown))
            .and_then(|flow| flow.kind)
            .map(Lost::Action)
    }

    /// What to say when quitting now would leave a change unreported.
    pub fn unfinished(&self) -> Option<String> {
        let mut said: Vec<String> = self
            .lost_now()
            .or(self.lost_change)
            .iter()
            .flat_map(|lost| lost.lines())
            .map(Safe::into_string)
            .collect();
        if self.reauth.as_ref().is_some_and(|r| r.submitting) {
            said.push(
                "A sign-in was still being sent: a session may last until expiry.".to_owned(),
            );
        }
        (!said.is_empty()).then(|| said.join(" "))
    }

    /// Whether the answer to `id` would be thrown away; if so it is forgotten now.
    pub fn abandoned(&mut self, id: u64) -> bool {
        if self.in_flight.get(&id) == Some(&self.screen_epoch) {
            return false;
        }
        self.in_flight.remove(&id);
        true
    }

    pub fn should_quit(&self) -> bool {
        self.quit || self.fatal_error.is_some()
    }

    pub fn needs_tick(&self) -> bool {
        self.watching_status()
            || matches!(
                self.action.as_ref().map(|f| &f.state),
                Some(action::State::Running)
            )
    }

    pub fn tick(&mut self) -> bool {
        if let Some(flow) = self.action.as_mut()
            && flow.state == action::State::Running
        {
            flow.elapsed_seconds = flow.elapsed_seconds.saturating_add(1);
            return true;
        }
        false
    }

    fn clear_selections(&mut self) {
        self.flagged.selected.clear();
        self.unchecked.selected.clear();
        self.blocked.selected.clear();
        self.newest.selected.clear();
        self.found.list.selected.clear();
    }

    pub fn active_list(&self) -> Option<&ListState> {
        match self.screen {
            Screen::Review => Some(match self.review_tab {
                ReviewTab::Flagged => &self.flagged,
                ReviewTab::Unchecked => &self.unchecked,
                ReviewTab::Blocked => &self.blocked,
            }),
            Screen::Files => Some(&self.newest),
            Screen::Search => Some(&self.found.list),
            _ => None,
        }
    }

    /// With what asks for its next page; a search has only one.
    fn active_list_mut(&mut self) -> Option<(&mut ListState, Option<ListFilter>)> {
        match self.screen {
            Screen::Review => Some(match self.review_tab {
                ReviewTab::Flagged => (&mut self.flagged, Some(ListFilter::Flagged)),
                ReviewTab::Unchecked => (&mut self.unchecked, Some(ListFilter::Unchecked)),
                ReviewTab::Blocked => (&mut self.blocked, Some(ListFilter::Blocked)),
            }),
            Screen::Files => Some((&mut self.newest, Some(ListFilter::Newest))),
            Screen::Search => Some((&mut self.found.list, None)),
            _ => None,
        }
    }

    pub(super) fn issue(&mut self, kind: RequestKind) -> Request {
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
            Screen::Status => vec![self.request_status()],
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
            Screen::Networks => vec![self.networks_request()],
            Screen::Audit => vec![self.issue(RequestKind::Audit { before: None })],
            Screen::Accounts => vec![self.issue(RequestKind::Accounts { after: None })],
            Screen::Tokens => vec![self.issue(RequestKind::Tokens { after: None })],
            Screen::Search if self.found.text.is_empty() => Vec::new(),
            Screen::Search => {
                let text = self.found.text.clone();
                self.found.asked = Some(text.clone());
                vec![self.issue(RequestKind::Search { text })]
            }
        }
    }

    fn shown_loaded(&self) -> bool {
        match self.screen {
            Screen::Review => self.flagged.loaded && self.unchecked.loaded && self.blocked.loaded,
            Screen::Files => self.newest.loaded,
            Screen::Search => self.found.list.loaded,
            Screen::Networks => match &self.networks.links {
                Some(links) => links.rows.loaded,
                None => self.networks.list.loaded,
            },
            Screen::Audit => self.audit.loaded,
            Screen::Accounts => self.accounts.loaded,
            Screen::Tokens => self.tokens.loaded,
            Screen::Status => self.status.loaded,
            Screen::File => true,
        }
    }

    /// Loads what is shown again; answers still on their way are dropped.
    pub(super) fn reload(&mut self) -> Vec<Request> {
        self.screen_epoch += 1;
        self.reset_list_loading();
        if let Some(file) = self.file.as_mut()
            && matches!(file.preview, PreviewState::Loading)
        {
            file.preview = PreviewState::Idle;
        }
        self.load_current_screen()
    }

    fn switch_screen(&mut self, target: Screen) -> Vec<Request> {
        if matches!(target, Screen::Accounts | Screen::Tokens) && self.me.role != Role::Admin {
            return Vec::new();
        }
        self.show_help = false;
        self.notice = None;
        self.clear_selections();
        self.networks.links = None;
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
        self.reset_file_loading();
        self.flagged.loading_more = false;
        self.unchecked.loading_more = false;
        self.blocked.loading_more = false;
        self.newest.loading_more = false;
        self.found.asked = None;
        self.networks.list.loading_more = false;
        self.audit.loading_more = false;
        self.accounts.loading_more = false;
        self.tokens.loading_more = false;
    }

    fn reset_file_loading(&mut self) {
        if let Some(file) = self.file.as_mut() {
            file.loading_links = false;
            file.loading_history = false;
        }
    }

    /// The review lists are loaded again when they are next shown.
    fn outdate_review(&mut self) {
        self.flagged.loaded = false;
        self.unchecked.loaded = false;
        self.blocked.loaded = false;
    }

    /// The next pages of a file page, once the line that says there are more is on screen.
    fn more_of_file(&mut self) -> Vec<Request> {
        let height = usize::from(self.size.1).saturating_sub(3);
        let width = usize::from(self.size.0).max(1);
        let Some(file) = self.file.as_mut() else {
            return Vec::new();
        };
        if matches!(file.preview, PreviewState::Text { .. }) {
            return Vec::new();
        }
        let page = draw::file_lines(file);
        let on_screen = |at: usize| {
            let above = page.lines.get(file.scroll..at).unwrap_or_default();
            above
                .iter()
                .map(|line| line.width().div_ceil(width).max(1))
                .sum::<usize>()
                < height
        };
        let links = page.more_links.is_some_and(on_screen) && !file.loading_links;
        let history = page.more_history.is_some_and(on_screen) && !file.loading_history;
        let subject = file.subject;
        let mut kinds = Vec::new();
        if let Some(after) = file.next_after.filter(|_| links) {
            file.loading_links = true;
            kinds.push(RequestKind::FileDetail {
                subject,
                after: Some(after),
            });
        }
        if let Some(before) = file.next_before.filter(|_| history) {
            file.loading_history = true;
            kinds.push(RequestKind::FileHistory {
                subject,
                before: Some(before),
            });
        }
        kinds.into_iter().map(|kind| self.issue(kind)).collect()
    }

    fn open_file(&mut self, subject: Uuid) -> Vec<Request> {
        if self.screen != Screen::File {
            self.previous_screen = self.screen;
        }
        self.screen_epoch += 1;
        self.reset_list_loading();
        self.clear_selections();
        self.screen = Screen::File;
        self.show_help = false;
        self.notice = None;
        self.file = Some(FileViewState::new(subject));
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
                // It may be a password.
                let text = Zeroizing::new(text);
                if let Some(reauth) = self.reauth.as_mut() {
                    if !reauth.submitting {
                        let first_line = text.split(['\r', '\n']).next().unwrap_or("");
                        for c in first_line.chars().filter(|c| !c.is_control()) {
                            reauth.push(c);
                        }
                    }
                } else if self.dialog.is_some() {
                    self.dialog_paste(&text);
                } else if let Some(search) = self.search.as_mut()
                    && !search.searching
                {
                    let first_line = text.split(['\r', '\n']).next().unwrap_or("");
                    for c in first_line.chars().filter(|c| !c.is_control()) {
                        search.input.push(c);
                    }
                    search.error = None;
                    return self.search_as_typed();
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
                KeyCode::Char(c) if plain_char && !c.is_control() => reauth.push(c),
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

        if self.dialog.is_some() {
            return self.dialog_key(key);
        }

        if let Some(flow) = self.action.as_mut() {
            let step = flow.handle_key(key);
            match step {
                action::Step::Continue => {}
                action::Step::Close => {
                    self.action = None;
                }
                action::Step::SendPreview(body) => {
                    let req = self.issue(RequestKind::ActionPreview { body });
                    if let Some(flow) = self.action.as_mut() {
                        flow.request_id = Some(req.id);
                    }
                    return vec![req];
                }
                action::Step::SendApply { kind, body } => {
                    let req = self.issue(RequestKind::ActionApply { kind, body });
                    if let Some(flow) = self.action.as_mut() {
                        flow.request_id = Some(req.id);
                    }
                    return vec![req];
                }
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
                    if self.screen == Screen::Search && self.found.text.is_empty() {
                        return self.switch_screen(self.before_search);
                    }
                }
                KeyCode::Char(c) if plain_char && !c.is_control() => {
                    search.input.push(c);
                    search.error = None;
                    return self.search_as_typed();
                }
                KeyCode::Backspace => {
                    search.input.pop();
                    search.error = None;
                    return self.search_as_typed();
                }
                KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown
                    if self.screen == Screen::Search =>
                {
                    return self.navigate_list(key.code);
                }
                KeyCode::Enter => {
                    let given = search.input.trim();
                    if let Ok(name) = link_name(given) {
                        search.searching = true;
                        search.error = None;
                        return vec![self.issue(RequestKind::FindLink { link_name: name })];
                    }
                    if given.contains("://") {
                        search.error = Some(safe::line("This is not a link to a file"));
                        return Vec::new();
                    }
                    let list = &self.found.list;
                    if self.screen == Screen::Search && given == self.found.text && list.loaded {
                        let subject = list.rows.get(list.cursor).map(|row| row.subject);
                        if let Some(subject) = subject {
                            self.search = None;
                            return self.open_file(subject);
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
                let input = match self.screen {
                    Screen::Search => self.found.text.clone(),
                    _ => String::new(),
                };
                self.search = Some(SearchState {
                    input,
                    ..SearchState::default()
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
                self.clear_selections();
                self.screen_epoch += 1;
                self.reset_list_loading();
                if let Some(file) = self.file.as_mut() {
                    file.preview = PreviewState::Idle;
                }
                self.load_current_screen()
            }
            KeyCode::Tab if self.screen == Screen::Review => {
                self.clear_selections();
                self.review_tab = match self.review_tab {
                    ReviewTab::Flagged => ReviewTab::Unchecked,
                    ReviewTab::Unchecked => ReviewTab::Blocked,
                    ReviewTab::Blocked => ReviewTab::Flagged,
                };
                Vec::new()
            }
            KeyCode::BackTab if self.screen == Screen::Review => {
                self.clear_selections();
                self.review_tab = match self.review_tab {
                    ReviewTab::Flagged => ReviewTab::Blocked,
                    ReviewTab::Unchecked => ReviewTab::Flagged,
                    ReviewTab::Blocked => ReviewTab::Unchecked,
                };
                Vec::new()
            }
            KeyCode::Char(' ')
                if matches!(self.screen, Screen::Review | Screen::Files | Screen::Search) =>
            {
                let mut limit_hit = false;
                if let Some((list, _)) = self.active_list_mut()
                    && let Some(row) = list.rows.get(list.cursor)
                {
                    let subject = row.subject;
                    if list.selected.contains(&subject) {
                        list.selected.remove(&subject);
                    } else if list.selected.len() >= MAX_SELECTION {
                        limit_hit = true;
                    } else {
                        list.selected.insert(subject);
                    }
                }
                if limit_hit {
                    self.notice = Some(safe::line(
                        "Cannot select more than 100 files in one action",
                    ));
                } else {
                    self.notice = None;
                }
                Vec::new()
            }
            KeyCode::Char('a')
                if matches!(self.screen, Screen::Review | Screen::Files | Screen::Search) =>
            {
                let subjects = self
                    .active_list()
                    .map(|list| {
                        if !list.selected.is_empty() {
                            list.selected.iter().copied().collect()
                        } else if let Some(row) = list.rows.get(list.cursor) {
                            vec![row.subject]
                        } else {
                            Vec::new()
                        }
                    })
                    .unwrap_or_default();
                if !subjects.is_empty() {
                    self.notice = None;
                    self.action = Some(action::Flow::for_files(self.me.role, subjects));
                }
                Vec::new()
            }
            KeyCode::Char('a') if self.screen == Screen::File => {
                if let Some(file) = self.file.as_ref() {
                    self.notice = None;
                    self.action = Some(action::Flow::for_file_view(self.me.role, file));
                }
                Vec::new()
            }
            KeyCode::Enter
                if matches!(self.screen, Screen::Review | Screen::Files | Screen::Search) =>
            {
                let subject = self
                    .active_list()
                    .and_then(|list| list.rows.get(list.cursor))
                    .map(|row| row.subject);
                match subject {
                    Some(subject) => self.open_file(subject),
                    None => Vec::new(),
                }
            }
            KeyCode::Char('b') if self.screen == Screen::File => {
                let addresses: Vec<String> = self
                    .file
                    .iter()
                    .flat_map(|file| &file.links)
                    .filter_map(|link| link.attribution.as_ref())
                    .map(|a| a.client_ip.to_string())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if addresses.is_empty() {
                    self.notice = Some(safe::line("No uploader address is shown for this file"));
                } else {
                    self.dialog = Some(networks::add_form(addresses));
                }
                Vec::new()
            }
            KeyCode::Char('p') if self.screen == Screen::File && self.me.role == Role::Admin => {
                if let Some(file) = self.file.as_ref()
                    && file.purge.is_some()
                {
                    let op = Op::RetryPurge(file.subject);
                    self.dialog = Some(Dialog::retry_purge(op, file.subject));
                }
                Vec::new()
            }
            code if self.screen == Screen::Networks => self.networks_key(code),
            code if self.screen == Screen::Audit => self.audit_key(code),
            code if self.screen == Screen::Status => self.status_key(code),
            code if self.screen == Screen::Accounts => self.accounts_key(code),
            code if self.screen == Screen::Tokens => self.tokens_key(code),
            KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown
                if matches!(self.screen, Screen::Review | Screen::Files | Screen::Search) =>
            {
                self.navigate_list(key.code)
            }
            KeyCode::Esc | KeyCode::Backspace if self.screen == Screen::Search => {
                self.switch_screen(self.before_search)
            }
            KeyCode::Esc | KeyCode::Backspace if self.screen == Screen::File => {
                let back = if self.previous_screen == Screen::File {
                    Screen::Review
                } else {
                    self.previous_screen
                };
                self.screen_epoch += 1;
                self.reset_list_loading();
                self.file = None;
                self.screen = back;
                // Its answer may have arrived while the file was open, and been dropped.
                if self.shown_loaded() {
                    Vec::new()
                } else {
                    self.load_current_screen()
                }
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
                if key.code == KeyCode::PageDown {
                    self.more_of_file()
                } else {
                    Vec::new()
                }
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
            && let Some(filter) = filter
        {
            list.loading_more = true;
            return vec![self.issue(RequestKind::ListFiles {
                filter,
                after: Some(after),
            })];
        }
        Vec::new()
    }

    /// Searches for what the line says, unless it is a link, which Enter opens.
    fn search_as_typed(&mut self) -> Vec<Request> {
        let Some(search) = &self.search else {
            return Vec::new();
        };
        let text = search.input.trim().to_owned();
        if text.contains("://") || link_name(&text).is_ok() {
            return Vec::new();
        }
        if self.screen != Screen::Search {
            if text.is_empty() {
                return Vec::new();
            }
            self.before_search = match self.screen {
                Screen::File if self.previous_screen != Screen::File => self.previous_screen,
                Screen::File => Screen::Review,
                other => other,
            };
            if self.before_search == Screen::Search {
                self.before_search = Screen::Files;
            }
            self.screen_epoch += 1;
            self.reset_list_loading();
            self.clear_selections();
            self.networks.links = None;
            self.file = None;
            self.found = Found::default();
            self.screen = Screen::Search;
        }
        self.notice = None;
        if text == self.found.text && self.found.asked.is_none() {
            return Vec::new();
        }
        self.found.text = text;
        // Its rows are still those of the text before.
        self.found.list.loaded = false;
        if self.found.text.is_empty() {
            self.found = Found::default();
            self.screen_epoch += 1;
            return Vec::new();
        }
        if self.found.asked.is_some() {
            return Vec::new();
        }
        self.load_current_screen()
    }

    pub fn answer(&mut self, request: Request, result: Result<Value, Failure>) -> Vec<Request> {
        let Some(req_epoch) = self.in_flight.remove(&request.id) else {
            // Nobody will see a token that arrives after sign-out: wipe it.
            if let Ok(mut value) = result
                && let Some(Value::String(token)) = value.get_mut("token").map(Value::take)
            {
                drop(Zeroizing::new(token));
            }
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
                    if let Some(op) = self.lost_change.take() {
                        self.dialog = Some(Dialog::Message(op.lines(), Some(op)));
                    }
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

        if let RequestKind::Status = request.kind {
            self.status.pending = false;
            self.status.age = 0;
            self.status.old = result.is_err();
        }

        if let Err(Failure::Unauthenticated) = &result {
            // A refused change did not happen; there is nothing to warn about.
            match request.kind {
                RequestKind::Mutate { .. } => self.dialog = None,
                RequestKind::ActionApply { .. }
                    if self.action.as_ref().and_then(|f| f.request_id) == Some(request.id) =>
                {
                    self.action = None;
                }
                _ => {}
            }
            self.clear_for_reauth();
            return Vec::new();
        }

        if let Some(flow) = self.action.as_mut()
            && flow.state == action::State::Unknown
            && flow.reload_ids.remove(&request.id)
            && result.is_err()
        {
            flow.reload_failed = true;
        }

        let screen_scoped = matches!(
            request.kind,
            RequestKind::ListFiles { .. }
                | RequestKind::FileDetail { .. }
                | RequestKind::FileHistory { .. }
                | RequestKind::FindLink { .. }
                | RequestKind::Search { .. }
                | RequestKind::Preview { .. }
                | RequestKind::Networks { .. }
                | RequestKind::NetworkLinks { .. }
                | RequestKind::Audit { .. }
                | RequestKind::Accounts { .. }
                | RequestKind::Tokens { .. }
                | RequestKind::PurgeStatus { .. }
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

        if matches!(
            request.kind,
            RequestKind::ActionPreview { .. } | RequestKind::ActionApply { .. }
        ) && self.action.as_ref().and_then(|f| f.request_id) != Some(request.id)
        {
            return Vec::new();
        }

        match result {
            Ok(value) => self.handle_ok(request.kind, value),
            Err(err) => self.handle_err(request.kind, err),
        }
    }

    pub(super) fn clear_for_reauth(&mut self) {
        // A token still on screen goes unseen: it exists and may not have been copied.
        let unseen =
            matches!(self.dialog, Some(Dialog::Token(_))).then_some(Lost::Change(Op::IssueToken));
        if let Some(lost) = self.lost_now().or(unseen) {
            self.lost_change = Some(lost);
        }
        self.dialog = None;
        self.networks = Networks::default();
        self.audit = Paged::default();
        self.status = StatusView::default();
        self.accounts = Paged::default();
        self.tokens = Paged::default();
        self.flagged = ListState::default();
        self.unchecked = ListState::default();
        self.blocked = ListState::default();
        self.newest = ListState::default();
        self.found = Found::default();
        if let Some(pixels) = &self.pixels {
            pixels.forget();
        }
        self.counts = ListCounts::default();
        self.file = None;
        self.action = None;
        if self.screen == Screen::File {
            self.screen = if self.previous_screen == Screen::File {
                Screen::Review
            } else {
                self.previous_screen
            };
        }
        if self.screen == Screen::Search {
            self.screen = self.before_search;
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
            password: Zeroizing::new(String::with_capacity(MAX_PASSWORD_BYTES)),
            error: None,
            hint: matches!(self.lost_change, Some(Lost::Change(Op::UpdateAccount(id)))
                if id.to_string() == self.me.account_id)
            .then_some("Your account may have changed: try the new password"),
            submitting: false,
        });
    }

    fn maybe_request_status(&mut self) -> Vec<Request> {
        if self.screen == Screen::Review && self.review_initial_pending > 0 {
            self.review_initial_pending -= 1;
            if self.review_initial_pending == 0 {
                return vec![self.request_status()];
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
                    // A list that was outdated, not one asked for again, keeps its place.
                    list.cursor = if list.loaded {
                        0
                    } else {
                        list.cursor.min(page_rows.len().saturating_sub(1))
                    };
                    list.rows = page_rows;
                    list.selected.clear();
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
                self.status_ok(&value);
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
                    if after.is_some() {
                        file.loading_links = false;
                    }
                    // Not a page that the file has since been read again without.
                    if after.is_none() || after == file.next_after {
                        apply_file_detail(file, &value, after.is_none());
                    }
                }
                Vec::new()
            }
            RequestKind::FileHistory { subject, before } => {
                if let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    if before.is_some() {
                        file.loading_history = false;
                        if before != file.next_before {
                            return Vec::new();
                        }
                    }
                    let entries = parse_history(&value["events"]);
                    if before.is_none() {
                        file.history = entries;
                    } else {
                        file.history.extend(entries);
                    }
                    file.history_loaded = true;
                    file.next_before = value["next_before"].as_i64();
                    // Only a purged file has a purge to ask about, and only admins may.
                    let purged = value["events"]
                        .as_array()
                        .is_some_and(|all| all.iter().any(|e| e["action"] == "content_purge"));
                    if self.me.role == Role::Admin && purged {
                        return vec![self.issue(RequestKind::PurgeStatus { subject })];
                    }
                }
                Vec::new()
            }
            RequestKind::Search { text } => {
                self.found.asked = None;
                let found = &mut self.found;
                let same = found.list.loaded && text == found.text;
                found.list = ListState {
                    rows: parse_file_rows(&value["files"]),
                    loaded: true,
                    // Another text has another best file.
                    cursor: if same { found.list.cursor } else { 0 },
                    ..ListState::default()
                };
                found.list.cursor = found
                    .list
                    .cursor
                    .min(found.list.rows.len().saturating_sub(1));
                found.more = value["more"].as_bool().unwrap_or(false);
                if text == found.text {
                    return Vec::new();
                }
                found.list.loaded = false;
                self.load_current_screen()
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
            RequestKind::Networks { after } => {
                self.networks_ok(after, &value);
                Vec::new()
            }
            RequestKind::NetworkLinks { network } => {
                self.network_links_ok(network, &value);
                Vec::new()
            }
            RequestKind::Audit { before } => {
                self.audit_ok(before, &value);
                Vec::new()
            }
            RequestKind::Accounts { after } => {
                self.accounts_ok(after, &value);
                Vec::new()
            }
            RequestKind::Tokens { after } => {
                self.tokens_ok(after, &value);
                Vec::new()
            }
            RequestKind::PurgeStatus { subject } => {
                if let Some(file) = self.file.as_mut()
                    && file.subject == subject
                {
                    let text = |key: &str| safe::line(value[key].as_str().unwrap_or("unknown"));
                    file.purge = Some(PurgeInfo {
                        status: text("status"),
                        initiated_at: text("initiated_at"),
                        completed_at: value["completed_at"].as_str().map(safe::line),
                    });
                }
                Vec::new()
            }
            RequestKind::Mutate { op, .. } => self.mutated(op, value),
            RequestKind::Me => {
                if let Some(updated) = Me::from_value(&value) {
                    let demoted = self.me.role == Role::Admin && updated.role != Role::Admin;
                    self.me.role = updated.role;
                    if demoted {
                        self.dialog = None;
                        self.accounts = Paged::default();
                        self.tokens = Paged::default();
                    }
                    if self.me.role != Role::Admin
                        && matches!(self.screen, Screen::Accounts | Screen::Tokens)
                    {
                        return self.switch_screen(Screen::Review);
                    }
                }
                Vec::new()
            }
            RequestKind::ActionPreview { .. } => {
                if let Some(flow) = self.action.as_mut() {
                    flow.request_id = None;
                    match action::Impact::from_value(&value) {
                        Ok(impact) => flow.enter_confirm(impact),
                        Err(msg) => {
                            flow.error = Some(msg);
                            flow.state = action::State::Choose;
                        }
                    }
                }
                Vec::new()
            }
            RequestKind::ActionApply { kind, .. } => self.apply_action_success(kind, &value),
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
        match &kind {
            RequestKind::FileDetail { after: Some(_), .. }
            | RequestKind::FileHistory {
                before: Some(_), ..
            } => self.reset_file_loading(),
            RequestKind::Mutate { op, .. } => return self.mutation_failed(*op, err),
            // The file was never purged.
            RequestKind::PurgeStatus { .. } if err == Failure::NotFound => return Vec::new(),
            // The block expired or a colleague removed it: asking again would not help.
            RequestKind::NetworkLinks { .. } if err == Failure::NotFound => {
                self.networks.links = None;
            }
            RequestKind::Search { text } => {
                self.found.asked = None;
                if *text != self.found.text && err != Failure::Unauthenticated {
                    return self.load_current_screen();
                }
                // Those of the text before.
                if !self.found.list.loaded {
                    self.found.list = ListState::default();
                }
            }
            RequestKind::Networks { .. } => self.networks.list.loading_more = false,
            RequestKind::Audit { .. } => self.audit.loading_more = false,
            RequestKind::Accounts { .. } => self.accounts.loading_more = false,
            RequestKind::Tokens { .. } => self.tokens.loading_more = false,
            _ => {}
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
                if matches!(
                    kind,
                    RequestKind::ActionPreview { .. } | RequestKind::ActionApply { .. }
                ) && let Some(flow) = self.action.as_mut()
                {
                    flow.request_id = None;
                    flow.apply_sent = false;
                    flow.error = Some(safe::line("Server not reachable — not applied"));
                    flow.state = action::State::Choose;
                    return Vec::new();
                }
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
                if matches!(
                    kind,
                    RequestKind::ActionPreview { .. } | RequestKind::ActionApply { .. }
                ) {
                    self.action = None;
                }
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
                self.action = None;
                self.clear_selections();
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
                    self.file = None;
                    self.screen = back;
                }
                // A page asked for before this reload must not land in the new list.
                self.screen_epoch += 1;
                self.reset_list_loading();
                self.load_current_screen()
            }
            // The first sending of it may have been applied.
            Failure::Conflict(reason)
                if reason == CONFIRMATION_USED
                    && matches!(kind, RequestKind::ActionApply { .. })
                    && self.action.is_some() =>
            {
                self.unknown_apply("Confirmation already used — result is unknown.")
            }
            Failure::Conflict(reason) => {
                if matches!(kind, RequestKind::ActionApply { .. })
                    && let Some(flow) = self.action.as_mut()
                {
                    flow.error = Some(safe::line(&reason));
                    flow.apply_sent = false;
                    flow.request_id = None;
                    if let Some(body) = flow.preview_body() {
                        flow.state = action::State::Loading;
                        let req = self.issue(RequestKind::ActionPreview { body });
                        if let Some(flow) = self.action.as_mut() {
                            flow.request_id = Some(req.id);
                        }
                        return vec![req];
                    }
                    flow.state = action::State::Choose;
                    return Vec::new();
                }
                if matches!(kind, RequestKind::ActionPreview { .. })
                    && let Some(flow) = self.action.as_mut()
                {
                    flow.request_id = None;
                    flow.error = Some(safe::line(&reason));
                    flow.state = action::State::Choose;
                    return Vec::new();
                }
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
            Failure::Wait(reason, secs, unavailable) => {
                let msg = match secs {
                    Some(s) => format!("{reason} (wait {s} s)"),
                    None => reason,
                };
                let safe_msg = safe::line(&msg);
                self.notice = Some(safe_msg.clone());
                // A 503 to a confirmed action does not say whether it was applied.
                if unavailable
                    && matches!(kind, RequestKind::ActionApply { .. })
                    && self.action.is_some()
                {
                    return self.unknown_apply(&format!("{msg} — result is unknown"));
                }
                if matches!(
                    kind,
                    RequestKind::ActionPreview { .. } | RequestKind::ActionApply { .. }
                ) && let Some(flow) = self.action.as_mut()
                {
                    flow.request_id = None;
                    flow.apply_sent = false;
                    flow.error = Some(safe_msg.clone());
                    flow.state = action::State::Choose;
                }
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
            Failure::Unknown => {
                self.old_data = true;
                if matches!(kind, RequestKind::ActionApply { .. }) && self.action.is_some() {
                    return self
                        .unknown_apply("Connection failed after confirming — result is unknown.");
                }
                if matches!(kind, RequestKind::ActionPreview { .. })
                    && let Some(flow) = self.action.as_mut()
                {
                    flow.request_id = None;
                    flow.error = Some(safe::line("Preview request failed — result unknown"));
                    flow.state = action::State::Choose;
                    return Vec::new();
                }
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
                if matches!(
                    kind,
                    RequestKind::ActionPreview { .. } | RequestKind::ActionApply { .. }
                ) && let Some(flow) = self.action.as_mut()
                {
                    flow.request_id = None;
                    flow.apply_sent = false;
                    flow.error = Some(safe_msg.clone());
                    flow.state = action::State::Choose;
                    return Vec::new();
                }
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

    /// A page that an action emptied is not the end of its list.
    fn refill_cleared_lists(&mut self) -> Vec<Request> {
        let lists = match self.screen {
            Screen::Review => vec![
                (ListFilter::Flagged, &mut self.flagged),
                (ListFilter::Unchecked, &mut self.unchecked),
                (ListFilter::Blocked, &mut self.blocked),
            ],
            Screen::Files => vec![(ListFilter::Newest, &mut self.newest)],
            _ => Vec::new(),
        };
        let mut cleared = Vec::new();
        for (filter, list) in lists {
            if list.rows.is_empty() && list.next_after.take().is_some() {
                list.loaded = false;
                cleared.push(filter);
            }
        }
        if !cleared.is_empty() {
            // A page still on its way must not be appended to the new first one.
            self.screen_epoch += 1;
            self.reset_list_loading();
        }
        cleared
            .into_iter()
            .map(|filter| {
                self.issue(RequestKind::ListFiles {
                    filter,
                    after: None,
                })
            })
            .collect()
    }

    /// The action may have happened: reload before anything else is offered.
    fn unknown_apply(&mut self, error: &str) -> Vec<Request> {
        self.old_data = true;
        self.counts.old = true;
        self.clear_selections();
        if let Some(flow) = self.action.as_mut() {
            flow.request_id = None;
            flow.apply_sent = false;
            flow.state = action::State::Unknown;
            flow.error = Some(safe::line(error));
        }
        if self.screen == Screen::File {
            self.outdate_review();
        }
        let reload = self.load_current_screen();
        if let Some(flow) = self.action.as_mut() {
            flow.reload_ids = reload.iter().map(|r| r.id).collect();
        }
        reload
    }

    fn apply_action_success(&mut self, kind: ActionKind, value: &Value) -> Vec<Request> {
        let acted_subjects: BTreeSet<Uuid> = self
            .action
            .as_ref()
            .map(|f| f.file_subjects.iter().copied().collect())
            .unwrap_or_default();
        self.action = None;
        self.clear_selections();
        self.counts.old = true;

        let purge_status = value["purge_status"].as_str();
        self.notice = Some(safe::line(&match purge_status {
            Some(status) => format!("Applied {} (status: {status})", kind.as_str()),
            None => format!("Applied {}", kind.as_str()),
        }));

        let mut outcomes: HashMap<Uuid, (bool, Option<Safe>)> = HashMap::new();
        let mut any_unblocked = false;
        if let Some(arr) = value["results"].as_array() {
            for r in arr {
                let blocked = r["digest_blocked"].as_bool().unwrap_or(false);
                if !blocked {
                    any_unblocked = true;
                }
                let hold = r["hold_until"].as_str().map(safe::line);
                if let Some(id) = r["subject_id"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                {
                    outcomes.insert(id, (blocked, hold));
                }
            }
        }

        let update_list = |list: &mut ListState, remove: bool, kind: ActionKind| {
            if remove {
                list.rows.retain(|r| !acted_subjects.contains(&r.subject));
            } else {
                for row in &mut list.rows {
                    if !acted_subjects.contains(&row.subject) {
                        continue;
                    }
                    match kind {
                        ActionKind::Quarantine | ActionKind::Ban => {
                            row.blocked = true;
                            row.block = Some(BlockInfo {
                                kind: safe::line(kind.as_str()),
                                source: safe::line("manual"),
                                created_at: safe::line("now"),
                            });
                            if let Some((_, Some(h))) = outcomes.get(&row.subject) {
                                row.hold_until = Some(h.clone());
                            }
                        }
                        ActionKind::SetHold => {
                            if let Some((_, h)) = outcomes.get(&row.subject) {
                                row.hold_until = h.clone();
                            }
                        }
                        ActionKind::ReleaseHold => {
                            row.hold_until = None;
                        }
                        ActionKind::Allow => {
                            let still_blocked = outcomes
                                .get(&row.subject)
                                .is_some_and(|(blocked, _)| *blocked);
                            row.blocked = still_blocked;
                            if !still_blocked {
                                row.block = None;
                            }
                        }
                        ActionKind::Restore => {
                            if any_unblocked {
                                row.blocked = false;
                                row.block = None;
                            }
                        }
                        ActionKind::Recheck => {
                            row.blocked = false;
                            row.block = None;
                        }
                        ActionKind::Review => {
                            row.unchecked.clear();
                        }
                        ActionKind::Purge | ActionKind::RemoveLink => {}
                    }
                }
            }
            if list.rows.is_empty() {
                list.cursor = 0;
            } else {
                list.cursor = list.cursor.min(list.rows.len() - 1);
            }
        };

        let remove_flagged = matches!(
            kind,
            ActionKind::Quarantine | ActionKind::Ban | ActionKind::Purge | ActionKind::Allow
        );
        update_list(&mut self.flagged, remove_flagged, kind);

        let remove_unchecked = matches!(
            kind,
            ActionKind::Quarantine | ActionKind::Ban | ActionKind::Purge | ActionKind::Review
        );
        update_list(&mut self.unchecked, remove_unchecked, kind);

        // `allow` answers per file, and another block can keep one of them blocked.
        if kind == ActionKind::Allow {
            self.blocked.rows.retain(|r| {
                !acted_subjects.contains(&r.subject)
                    || outcomes.get(&r.subject).is_none_or(|(blocked, _)| *blocked)
            });
        }
        let remove_blocked = match kind {
            ActionKind::Recheck => true,
            ActionKind::Restore => any_unblocked,
            _ => false,
        };
        update_list(&mut self.blocked, remove_blocked, kind);

        let remove_newest = kind == ActionKind::Purge;
        update_list(&mut self.newest, remove_newest, kind);
        // A purge takes the names away too.
        update_list(&mut self.found.list, remove_newest, kind);

        let mut reqs = vec![self.request_status()];
        if self.screen == Screen::File {
            self.outdate_review();
        }
        reqs.extend(self.refill_cleared_lists());
        if self.screen == Screen::Networks {
            reqs.push(self.networks_request());
        }
        if self.screen == Screen::File
            && let Some(subject) = self.file.as_ref().map(|f| f.subject)
        {
            reqs.push(self.issue(RequestKind::FileDetail {
                subject,
                after: None,
            }));
            reqs.push(self.issue(RequestKind::FileHistory {
                subject,
                before: None,
            }));
        }
        reqs
    }
}

fn failure_message(err: &Failure) -> Safe {
    match err {
        Failure::Offline => safe::line("Server not reachable"),
        Failure::Forbidden => safe::line("Your account may not do this"),
        Failure::NotFound => safe::line("No longer there"),
        Failure::Conflict(r) | Failure::Other(r) => safe::line(r),
        Failure::Wait(r, Some(s), _) => safe::line(&format!("{r} (wait {s} s)")),
        Failure::Wait(r, None, _) => safe::line(r),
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
        kind: v["type"]
            .as_str()
            .or_else(|| v["kind"].as_str())
            .map(safe::line),
        really: v["really"].as_str().map(safe::line),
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
                        short: l["short"].as_str().map(safe::line),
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
                        action: audit::readable(e["action"].as_str().unwrap_or("")),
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
                        rgb: Arc::new(img.to_rgb8()),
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

        // '/' opens search: full URL, bare <id><ext>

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

    fn asked(reqs: &[Request]) -> Vec<&str> {
        reqs.iter()
            .filter_map(|req| match &req.kind {
                RequestKind::Search { text } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn search_as_you_type_asks_once_at_a_time_and_goes_back() {
        let (mut app, _) = App::new(admin_me());
        let _ = app.event(key(KeyCode::Char('2')));
        let (cat, dog) = (Uuid::new_v4(), Uuid::new_v4());

        let _ = app.event(key(KeyCode::Char('/')));
        assert_eq!(app.screen, Screen::Files, "nothing typed yet");
        let first = app.event(key(KeyCode::Char('c')));
        assert_eq!(asked(&first), ["c"]);
        assert_eq!(app.screen, Screen::Search);
        assert!(app.event(key(KeyCode::Char('a'))).is_empty());
        assert!(app.event(key(KeyCode::Char('t'))).is_empty());
        let page = |rows: &[(Uuid, &str)]| {
            let files: Vec<Value> = rows.iter().map(|(id, name)| file_json(*id, name)).collect();
            Ok(json!({ "files": files, "more": false }))
        };
        let next = app.answer(first[0].clone(), page(&[(dog, "c.jpg")]));
        assert_eq!(asked(&next), ["cat"]);
        // Those rows are not what was asked for.
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        let rows = [(cat, "cat.jpg"), (dog, "cart.jpg")];
        assert!(app.answer(next[0].clone(), page(&rows)).is_empty());

        // The line keeps the letters and the list the arrows; Enter opens.
        let _ = app.event(key(KeyCode::Down));
        let _ = app.event(key(KeyCode::Enter));
        assert_eq!(app.file.as_ref().unwrap().subject, dog);
        assert!(app.search.is_none());
        assert!(app.event(key(KeyCode::Esc)).is_empty());
        assert_eq!(app.screen, Screen::Search);
        assert_eq!(app.found.list.cursor, 1);

        // `/` goes on with the same text, Esc leaves it for the keys of a list.
        let _ = app.event(key(KeyCode::Char('/')));
        assert_eq!(app.search.as_ref().unwrap().input, "cat");
        let _ = app.event(key(KeyCode::Esc));
        let _ = app.event(key(KeyCode::Char(' ')));
        assert_eq!(app.found.list.selected.len(), 1);
        let back = app.event(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Files);
        assert_eq!(back.len(), 1);

        // A link is not searched for, and an answer for what was deleted comes too late.
        let _ = app.event(key(KeyCode::Char('/')));
        let late = app.event(key(KeyCode::Char('x')));
        let _ = app.event(key(KeyCode::Backspace));
        assert!(app.answer(late[0].clone(), page(&rows)).is_empty());
        assert!(app.found.list.rows.is_empty());
        let link = format!("https://files.example/{}.jpg", "a".repeat(64));
        assert!(app.event(Event::Paste(link)).is_empty());
        let _ = app.event(key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Files);
    }

    #[test]
    fn a_failed_search_says_so_and_what_was_typed_meanwhile_is_still_asked() {
        let (mut app, _) = App::new(admin_me());
        let _ = app.event(key(KeyCode::Char('2')));
        let _ = app.event(key(KeyCode::Char('/')));
        let first = app.event(key(KeyCode::Char('c')));
        let rows = json!({ "files": [file_json(Uuid::new_v4(), "c.jpg")], "more": false });
        assert!(app.answer(first[0].clone(), Ok(rows)).is_empty());
        let second = app.event(key(KeyCode::Char('a')));
        let _ = app.event(key(KeyCode::Char('t')));
        let busy = || Err(Failure::Wait("busy".to_owned(), Some(1), true));
        let third = app.answer(second[0].clone(), busy());
        assert_eq!(asked(&third), ["cat"]);
        assert!(app.answer(third[0].clone(), busy()).is_empty());
        assert!(app.found.failed());
        let error = app.search.as_ref().unwrap().error.as_ref().unwrap();
        assert!(error.to_string().contains("busy"), "{error}");
        // Nothing of the text before is left to open.
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        assert_eq!(app.screen, Screen::Search);

        let _ = app.event(Event::Paste("://x".into()));
        let _ = app.event(key(KeyCode::Enter));
        assert!(app.search.as_ref().unwrap().error.is_some());

        // The end of the session leaves no empty search behind.
        app.clear_for_reauth();
        assert_eq!(app.screen, Screen::Files);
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
            Err(Failure::Wait("busy".to_owned(), Some(5), true)),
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

    fn impact_json(
        targets: &[Uuid],
        alias_names: &[&str],
        alias_count: i64,
        reversible: bool,
        requires_bulk_consent: bool,
    ) -> Value {
        let aliases: Vec<Value> = alias_names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                json!({
                    "subject": Uuid::new_v4().to_string(),
                    "content_subject": targets[0].to_string(),
                    "id": format!("{:064x}", i + 1),
                    "extension": ".jpg",
                    "canonical_name": name,
                    "state": "active",
                    "restricted": false,
                    "expires_at": null
                })
            })
            .collect();
        json!({
            "confirmation": Uuid::new_v4().to_string(),
            "expires_at": "2026-12-26T12:05:00Z",
            "affected": {
                "targets": targets.iter().map(Uuid::to_string).collect::<Vec<_>>(),
                "aliases": aliases,
                "alias_count": alias_count,
                "more": false
            },
            "scope": "digest",
            "reversible": reversible,
            "permanent": !reversible,
            "rename_bypass": false,
            "irreversible": if reversible { vec![] } else { vec!["bytes_and_derivatives_destroyed"] },
            "deadlines": {
                "hold_until": null,
                "content": []
            },
            "future_uploads": "identical_bytes_blocked",
            "requires_bulk_consent": requires_bulk_consent
        })
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            let reqs = app.event(key(KeyCode::Char(c)));
            assert!(reqs.is_empty());
        }
    }

    #[test]
    fn space_selects_up_to_100_across_pages_and_clears_on_tab_or_screen() {
        let (mut app, reqs) = App::new(admin_me());
        let page1_files: Vec<Value> = (0..60)
            .map(|i| file_json(Uuid::new_v4(), &format!("p1_{i}.jpg")))
            .collect();
        let next = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": page1_files, "next_after": next.to_string() })),
        );

        // Select all 60 on page 1
        for i in 0..60 {
            let _ = app.event(key(KeyCode::Char(' ')));
            assert_eq!(app.flagged.selected.len(), i + 1);
            let _ = app.event(key(KeyCode::Down));
        }

        // Load page 2 with 50 more files (110 total)
        let p2_req = app.event(key(KeyCode::PageDown));
        assert_eq!(p2_req.len(), 1);
        let page2_files: Vec<Value> = (0..50)
            .map(|i| file_json(Uuid::new_v4(), &format!("p2_{i}.jpg")))
            .collect();
        let _ = app.answer(
            p2_req[0].clone(),
            Ok(json!({ "files": page2_files, "next_after": null })),
        );
        // Selection preserved across PageDown
        assert_eq!(app.flagged.selected.len(), 60);

        // Move to first unselected row on page 2 and select 40 more (to reach 100)
        app.flagged.cursor = 60;
        for i in 0..40 {
            let _ = app.event(key(KeyCode::Char(' ')));
            assert_eq!(app.flagged.selected.len(), 61 + i);
            let _ = app.event(key(KeyCode::Down));
        }
        assert_eq!(app.flagged.selected.len(), MAX_SELECTION);

        // 101st selection is refused with a clear message
        let _ = app.event(key(KeyCode::Char(' ')));
        assert_eq!(app.flagged.selected.len(), MAX_SELECTION);
        let notice = app.notice.as_ref().unwrap().as_str();
        assert!(
            notice.contains("100"),
            "expected 100 limit message: {notice}"
        );

        // Tab clears selection
        let _ = app.event(key(KeyCode::Tab));
        assert!(app.flagged.selected.is_empty());

        // Select on Unchecked, then switch screen to Files ('2') clears selection
        let u1 = Uuid::new_v4();
        let _ = app.answer(
            reqs[1].clone(),
            Ok(json!({ "files": [file_json(u1, "u1.jpg")], "next_after": null })),
        );
        let _ = app.event(key(KeyCode::Char(' ')));
        assert_eq!(app.unchecked.selected.len(), 1);
        let _ = app.event(key(KeyCode::Char('2')));
        assert!(app.unchecked.selected.is_empty());
    }

    #[test]
    fn confirm_requires_exact_phrase_ignores_paste_and_sends_apply_once() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let s2 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "one.jpg"), file_json(s2, "two.jpg")], "next_after": null })),
        );

        // Single reversible (Quarantine): y confirms once; Enter/paste do nothing.
        let _ = app.event(key(KeyCode::Char('a')));
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Choose)
        ));
        let _ = app.event(key(KeyCode::Enter)); // Choose Quarantine
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Reason)
        ));
        let _ = app.event(key(KeyCode::Enter)); // Choose reason
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Hold)
        ));
        let prev = app.event(key(KeyCode::Enter)); // Empty hold -> preview
        assert_eq!(prev.len(), 1);
        assert!(matches!(prev[0].kind, RequestKind::ActionPreview { .. }));
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Loading)
        ));

        let _ = app.answer(
            prev[0].clone(),
            Ok(impact_json(&[s1], &["one.jpg"], 1, true, false)),
        );
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Confirm { phrase: None, .. })
        ));

        // Enter alone and paste do nothing
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        assert!(app.event(Event::Paste("y".into())).is_empty());
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Confirm { phrase: None, .. })
        ));

        // 'y' sends apply once; second 'y' or Enter does nothing
        let apply1 = app.event(key(KeyCode::Char('y')));
        assert_eq!(apply1.len(), 1);
        assert!(matches!(
            apply1[0].kind,
            RequestKind::ActionApply {
                kind: ActionKind::Quarantine,
                ..
            }
        ));
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Running)
        ));
        assert!(app.event(key(KeyCode::Char('y'))).is_empty());
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        assert!(app.tick());
        assert_eq!(app.action.as_ref().unwrap().elapsed_seconds, 1);

        // Finish apply
        let follow = app.answer(
            apply1[0].clone(),
            Ok(json!({ "results": [{ "subject_id": s1.to_string(), "digest_blocked": true }] })),
        );
        assert!(app.action.is_none());
        assert!(follow.iter().any(|r| r.kind == RequestKind::Status));

        // Irreversible single target (Purge): requires typing "apply"; y alone only types 'y'.
        let _ = app.event(key(KeyCode::Char('a')));
        for _ in 0..4 {
            let _ = app.event(key(KeyCode::Down)); // Quarantine -> Ban -> SetHold -> ReleaseHold -> Purge
        }
        let _ = app.event(key(KeyCode::Enter)); // Purge
        let prev_purge = app.event(key(KeyCode::Enter)); // Reason -> Loading (no Hold)
        assert_eq!(prev_purge.len(), 1);
        let _ = app.answer(
            prev_purge[0].clone(),
            Ok(impact_json(&[s2], &["two.jpg"], 1, false, false)),
        );
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Confirm {
                phrase: Some(_),
                ..
            })
        ));
        // Enter alone, paste "apply", wrong phrase "applyy" do nothing
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        assert!(app.event(Event::Paste("apply".into())).is_empty());
        type_text(&mut app, "y");
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        let _ = app.event(key(KeyCode::Backspace));
        type_text(&mut app, "apply");
        let apply_purge = app.event(key(KeyCode::Enter));
        assert_eq!(apply_purge.len(), 1);
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        let _ = app.answer(
            apply_purge[0].clone(),
            Ok(json!({ "results": [], "purge_status": "pending" })),
        );
        assert!(app.action.is_none());

        // Bulk reversible (2 files): requires "apply bulk <alias_count>"
        let s3 = Uuid::new_v4();
        let s4 = Uuid::new_v4();
        let reload = app.event(key(KeyCode::Char('r')));
        let _ = app.answer(
            reload[0].clone(),
            Ok(json!({ "files": [file_json(s3, "a.jpg"), file_json(s4, "b.jpg")], "next_after": null })),
        );
        let _ = app.event(key(KeyCode::Char(' ')));
        let _ = app.event(key(KeyCode::Down));
        let _ = app.event(key(KeyCode::Char(' ')));
        let _ = app.event(key(KeyCode::Char('a')));
        let _ = app.event(key(KeyCode::Enter)); // Quarantine
        let _ = app.event(key(KeyCode::Enter)); // Reason
        let prev_bulk = app.event(key(KeyCode::Enter)); // Hold -> Preview
        let _ = app.answer(
            prev_bulk[0].clone(),
            Ok(impact_json(&[s3, s4], &["a.jpg", "b.jpg"], 5, true, true)),
        );
        type_text(&mut app, "apply");
        assert!(app.event(key(KeyCode::Enter)).is_empty());
        type_text(&mut app, " bulk 5");
        let apply_bulk = app.event(key(KeyCode::Enter));
        assert_eq!(apply_bulk.len(), 1);
        assert!(app.event(key(KeyCode::Enter)).is_empty());
    }

    #[test]
    fn a_used_confirmation_is_an_unknown_result() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(subject, "one.jpg")], "next_after": null })),
        );
        let _ = app.event(key(KeyCode::Char('a')));
        let _ = app.event(key(KeyCode::Enter));
        let _ = app.event(key(KeyCode::Enter));
        let preview = app.event(key(KeyCode::Enter));
        let _ = app.answer(
            preview[0].clone(),
            Ok(impact_json(&[subject], &["one.jpg"], 1, true, false)),
        );
        let apply = app.event(key(KeyCode::Char('y')));
        let reload = app.answer(
            apply[0].clone(),
            Err(Failure::Conflict(CONFIRMATION_USED.to_owned())),
        );
        assert!(
            reload
                .iter()
                .all(|r| !matches!(r.kind, RequestKind::ActionPreview { .. }))
        );
        assert!(!reload.is_empty());
        assert_eq!(
            app.action.as_ref().map(|f| &f.state),
            Some(&action::State::Unknown)
        );
    }

    #[test]
    fn conflict_not_found_unauthenticated_and_unknown_recovery() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "one.jpg")], "next_after": null })),
        );

        // Start action and reach Confirm
        let _ = app.event(key(KeyCode::Char('a')));
        let _ = app.event(key(KeyCode::Enter)); // Quarantine
        let _ = app.event(key(KeyCode::Enter)); // Reason
        let prev = app.event(key(KeyCode::Enter)); // Hold -> Preview
        let _ = app.answer(
            prev[0].clone(),
            Ok(impact_json(&[s1], &["one.jpg"], 1, true, false)),
        );
        let apply = app.event(key(KeyCode::Char('y')));
        assert_eq!(apply.len(), 1);

        // 1. Conflict (409) on apply shows reason and loads a new impact, never auto-confirms
        let re_preview = app.answer(
            apply[0].clone(),
            Err(Failure::Conflict(
                "confirmation is stale; preview again".to_owned(),
            )),
        );
        assert_eq!(re_preview.len(), 1);
        assert!(matches!(
            re_preview[0].kind,
            RequestKind::ActionPreview { .. }
        ));
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Loading)
        ));
        assert!(
            app.action
                .as_ref()
                .unwrap()
                .error
                .as_ref()
                .unwrap()
                .as_str()
                .contains("stale")
        );

        let _ = app.answer(
            re_preview[0].clone(),
            Ok(impact_json(&[s1], &["one.jpg"], 2, true, false)),
        );
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Confirm { .. })
        ));

        // 2. Unauthenticated (401) while confirming drops flow completely; after sign-in no action is open
        let apply2 = app.event(key(KeyCode::Char('y')));
        let _ = app.answer(apply2[0].clone(), Err(Failure::Unauthenticated));
        assert!(app.action.is_none());
        assert!(app.reauth.is_some());
        type_text(&mut app, "pw123");
        let login = app.event(key(KeyCode::Enter));
        let post_login = app.answer(login[0].clone(), Ok(json!({ "role": "admin" })));
        assert!(app.reauth.is_none());
        assert!(app.action.is_none());
        let _ = app.answer(
            post_login[0].clone(),
            Ok(json!({ "files": [file_json(s1, "one.jpg")], "next_after": null })),
        );

        // 3. Unknown on apply enters Unknown state, reloads file/list before any action can be offered again
        let open = app.event(key(KeyCode::Enter));
        let _ = app.answer(
            open[0].clone(),
            Ok(json!({
                "subject": s1.to_string(),
                "name": "one.jpg",
                "stored_since": null,
                "size": 1024,
                "kind": "image/jpeg",
                "blocked": false,
                "stored": true,
                "hold_until": null,
                "link_count": 1,
                "restriction_count": 0,
                "nsfw_score": 0.9,
                "unchecked": [],
                "block": null,
                "links": [],
                "restrictions": [],
                "malware": null,
                "scan_failure": null,
                "nsfw": null,
                "next_after": null
            })),
        );
        let _ = app.answer(open[1].clone(), Ok(json!({ "events": [] })));

        let _ = app.event(key(KeyCode::Char('a')));
        let _ = app.event(key(KeyCode::Enter)); // Quarantine
        let _ = app.event(key(KeyCode::Enter)); // Reason
        let prev3 = app.event(key(KeyCode::Enter)); // Hold -> Preview
        let _ = app.answer(
            prev3[0].clone(),
            Ok(impact_json(&[s1], &["one.jpg"], 1, true, false)),
        );
        let apply3 = app.event(key(KeyCode::Char('y')));
        let reload_after_unknown = app.answer(apply3[0].clone(), Err(Failure::Unknown));
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Unknown)
        ));
        assert!(!reload_after_unknown.is_empty());
        // Cannot close or start another action while reload is pending
        assert!(app.event(key(KeyCode::Esc)).is_empty());
        assert!(app.event(key(KeyCode::Char('a'))).is_empty());
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Unknown)
        ));

        for r in reload_after_unknown {
            let _ = app.answer(r, Ok(json!({ "subject": s1.to_string(), "links": [], "restrictions": [], "events": [] })));
        }
        let _ = app.event(key(KeyCode::Esc));
        assert!(app.action.is_none());

        // 4. NotFound (404) closes flow, returns to list and reloads it
        let _ = app.event(key(KeyCode::Char('a')));
        let _ = app.event(key(KeyCode::Enter));
        let _ = app.event(key(KeyCode::Enter));
        let prev4 = app.event(key(KeyCode::Enter));
        let reload_after_404 = app.answer(prev4[0].clone(), Err(Failure::NotFound));
        assert!(app.action.is_none());
        assert_eq!(app.screen, Screen::Review);
        assert!(app.file.is_none());
        assert!(!reload_after_404.is_empty());
    }

    #[test]
    fn success_keeps_cursor_removes_or_updates_row_clears_selection_and_marks_status_old() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let s2 = Uuid::new_v4();
        let s3 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({
                "files": [
                    file_json(s1, "one.jpg"),
                    file_json(s2, "two.jpg"),
                    file_json(s3, "three.jpg"),
                ],
                "next_after": null
            })),
        );
        let _ = app.answer(
            reqs[1].clone(),
            Ok(json!({ "files": [], "next_after": null })),
        );
        let status_req = app.answer(
            reqs[2].clone(),
            Ok(json!({ "files": [], "next_after": null })),
        );
        let _ = app.answer(
            status_req[0].clone(),
            Ok(json!({ "lists": { "flagged": 3, "unchecked": 0, "blocked": 0 } })),
        );
        assert!(!app.counts.old);

        // Move cursor to index 1 (s2) and select s2
        let _ = app.event(key(KeyCode::Down));
        let _ = app.event(key(KeyCode::Char(' ')));
        assert_eq!(app.flagged.cursor, 1);
        assert_eq!(app.flagged.selected.len(), 1);

        let _ = app.event(key(KeyCode::Char('a')));
        let _ = app.event(key(KeyCode::Enter)); // Quarantine
        let _ = app.event(key(KeyCode::Enter)); // Reason
        let prev = app.event(key(KeyCode::Enter)); // Hold -> Preview
        let _ = app.answer(
            prev[0].clone(),
            Ok(impact_json(&[s2], &["two.jpg"], 1, true, false)),
        );
        let apply = app.event(key(KeyCode::Char('y')));
        let follow = app.answer(
            apply[0].clone(),
            Ok(json!({
                "results": [{
                    "subject_id": s2.to_string(),
                    "restriction_id": Uuid::new_v4().to_string(),
                    "link_restricted": null,
                    "digest_blocked": true,
                    "hold_until": null,
                    "visible_links_remaining": false
                }]
            })),
        );

        // Cursor kept at index 1 (now pointing to s3), s2 left flagged, selection cleared, counts marked old, Status requested
        assert_eq!(app.flagged.rows.len(), 2);
        assert_eq!(app.flagged.rows[0].subject, s1);
        assert_eq!(app.flagged.rows[1].subject, s3);
        assert_eq!(app.flagged.cursor, 1);
        assert!(app.flagged.selected.is_empty());
        assert!(app.counts.old);
        assert_eq!(follow.len(), 1);
        assert_eq!(follow[0].kind, RequestKind::Status);

        let _ = app.answer(
            follow[0].clone(),
            Ok(json!({ "lists": { "flagged": 2, "unchecked": 0, "blocked": 1 } })),
        );
        assert!(!app.counts.old);
        assert_eq!(app.counts.flagged, Some(2));
        assert_eq!(app.counts.blocked, Some(1));
    }

    #[test]
    fn file_screen_offers_remove_link_and_restore_with_target_selection() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let link1 = Uuid::new_v4();
        let link2 = Uuid::new_v4();
        let rest1 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(subject, "cat.jpg")], "next_after": null })),
        );
        let open = app.event(key(KeyCode::Enter));
        let _ = app.answer(
            open[0].clone(),
            Ok(json!({
                "subject": subject.to_string(),
                "name": "cat.jpg",
                "stored_since": null,
                "size": 1024,
                "kind": "image/jpeg",
                "blocked": true,
                "stored": true,
                "hold_until": null,
                "link_count": 2,
                "restriction_count": 1,
                "nsfw_score": null,
                "unchecked": [],
                "block": { "kind": "quarantine", "source": "manual", "created_at": "2026-12-26T10:00:00Z" },
                "links": [
                    {
                        "subject": link1.to_string(),
                        "content_subject": subject.to_string(),
                        "id": "a".repeat(64),
                        "extension": ".jpg",
                        "canonical_name": "one.jpg",
                        "state": "active",
                        "restricted": false,
                        "expires_at": null,
                        "attribution": null
                    },
                    {
                        "subject": link2.to_string(),
                        "content_subject": subject.to_string(),
                        "id": "b".repeat(64),
                        "extension": ".jpg",
                        "canonical_name": "two.jpg",
                        "state": "active",
                        "restricted": false,
                        "expires_at": null,
                        "attribution": null
                    }
                ],
                "restrictions": [{
                    "id": rest1.to_string(),
                    "scope": "digest",
                    "source": "manual",
                    "kind": "quarantine",
                    "link_subject": null,
                    "reason": "abuse",
                    "created_at": "2026-12-26T10:00:00Z"
                }],
                "malware": null,
                "scan_failure": null,
                "nsfw": null,
                "next_after": null
            })),
        );

        // Open action on File screen, select remove_link (index 8) -> target picker -> select both links -> preview
        let _ = app.event(key(KeyCode::Char('a')));
        for _ in 0..8 {
            let _ = app.event(key(KeyCode::Down));
        }
        let _ = app.event(key(KeyCode::Enter)); // Choose remove_link -> picks links
        assert!(app.action.as_ref().unwrap().picking_targets);
        let _ = app.event(key(KeyCode::Char(' '))); // select link1
        let _ = app.event(key(KeyCode::Down));
        let _ = app.event(key(KeyCode::Char(' '))); // select link2
        let _ = app.event(key(KeyCode::Enter)); // proceed to Reason
        assert!(matches!(
            app.action.as_ref().map(|f| &f.state),
            Some(action::State::Reason)
        ));
        let prev = app.event(key(KeyCode::Enter));
        assert_eq!(prev.len(), 1);
        if let RequestKind::ActionPreview { body } = &prev[0].kind {
            assert_eq!(body["action"]["type"], "remove_link");
            let subjects = body["action"]["subjects"].as_array().unwrap();
            assert_eq!(subjects.len(), 2);
        } else {
            panic!("expected ActionPreview");
        }

        // Cancel and pick Restore (index 9) -> restriction picker -> preview with restriction_ids
        let _ = app.event(key(KeyCode::Esc));
        let _ = app.event(key(KeyCode::Char('a')));
        for _ in 0..9 {
            let _ = app.event(key(KeyCode::Down));
        }
        let _ = app.event(key(KeyCode::Enter)); // Choose restore -> picks restrictions
        assert!(app.action.as_ref().unwrap().picking_targets);
        let _ = app.event(key(KeyCode::Enter)); // proceed with highlighted rest1
        let prev_r = app.event(key(KeyCode::Enter)); // Reason -> Loading
        if let RequestKind::ActionPreview { body } = &prev_r[0].kind {
            assert_eq!(body["action"]["type"], "restore");
            assert_eq!(body["action"]["restriction_ids"][0], rest1.to_string());
        } else {
            panic!("expected ActionPreview");
        }
    }

    #[test]
    fn allowing_several_keeps_blocked_rows_that_stay_blocked() {
        let (mut app, reqs) = App::new(admin_me());
        let (s1, s2) = (Uuid::new_v4(), Uuid::new_v4());
        let _ = app.answer(
            reqs[2].clone(),
            Ok(json!({ "files": [file_json(s1, "a.jpg"), file_json(s2, "b.jpg")], "next_after": null })),
        );
        app.review_tab = ReviewTab::Blocked;
        app.action = Some(action::Flow::for_files(Role::Admin, vec![s1, s2]));
        let _ = app.apply_action_success(
            ActionKind::Allow,
            &json!({ "results": [
                { "subject_id": s1.to_string(), "digest_blocked": false },
                { "subject_id": s2.to_string(), "digest_blocked": true },
            ] }),
        );
        let left: Vec<Uuid> = app.blocked.rows.iter().map(|r| r.subject).collect();
        assert_eq!(left, vec![s2]);
    }

    #[test]
    fn a_page_asked_before_a_not_found_reload_is_dropped() {
        let (mut app, reqs) = App::new(admin_me());
        let (s1, s2) = (Uuid::new_v4(), Uuid::new_v4());
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "a.jpg")], "next_after": s1.to_string() })),
        );
        let next = app.event(key(KeyCode::PageDown));
        app.action = Some(action::Flow::for_files(Role::Admin, vec![s1]));
        let preview = app.issue(RequestKind::ActionPreview { body: json!({}) });
        app.action.as_mut().unwrap().request_id = Some(preview.id);
        let reload = app.answer(preview, Err(Failure::NotFound));
        assert!(!reload.is_empty());
        let _ = app.answer(
            next[0].clone(),
            Ok(json!({ "files": [file_json(s2, "stale.jpg")], "next_after": null })),
        );
        assert_eq!(app.flagged.rows.len(), 1, "stale page must be dropped");
        assert!(!app.flagged.loading_more);
    }

    #[test]
    fn a_failed_reload_after_an_unknown_result_is_remembered() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(s1, "a.jpg")], "next_after": null })),
        );
        app.action = Some(action::Flow::for_files(Role::Admin, vec![s1]));
        let apply = app.issue(RequestKind::ActionApply {
            kind: ActionKind::Ban,
            body: json!({}),
        });
        app.action.as_mut().unwrap().request_id = Some(apply.id);
        let reload = app.answer(apply, Err(Failure::Unknown));
        for (i, request) in reload.into_iter().enumerate() {
            let result = if i == 0 {
                Err(Failure::Offline)
            } else {
                Ok(json!({ "files": [], "next_after": null }))
            };
            let _ = app.answer(request, result);
        }
        assert!(app.action.as_ref().unwrap().reload_failed);
    }

    fn files_of(request: &Request) -> (ListFilter, Option<Uuid>) {
        match request.kind {
            RequestKind::ListFiles { filter, after } => (filter, after),
            _ => panic!("not a list request: {request:?}"),
        }
    }

    #[test]
    fn a_cleared_page_loads_the_files_that_still_wait() {
        let (mut app, reqs) = App::new(admin_me());
        let (s1, s2) = (Uuid::new_v4(), Uuid::new_v4());
        for request in &reqs[..2] {
            let _ = app.answer(
                request.clone(),
                Ok(json!({ "files": [file_json(s1, "a.jpg")], "next_after": s1.to_string() })),
            );
        }
        // A page asked for before the action must not be appended to the new one.
        let more = app.event(key(KeyCode::PageDown));
        app.action = Some(action::Flow::for_files(Role::Admin, vec![s1]));
        let follow = app.apply_action_success(ActionKind::Ban, &json!({ "results": [] }));
        let lists: Vec<_> = follow
            .iter()
            .filter(|r| matches!(r.kind, RequestKind::ListFiles { .. }))
            .map(files_of)
            .collect();
        assert_eq!(
            lists,
            vec![(ListFilter::Flagged, None), (ListFilter::Unchecked, None)]
        );
        assert!(!app.flagged.loaded, "it must not say (empty)");
        let _ = app.answer(
            more[0].clone(),
            Ok(json!({ "files": [file_json(s2, "stale.jpg")], "next_after": null })),
        );
        assert!(app.flagged.rows.is_empty());
    }

    #[test]
    fn a_file_blocked_from_its_page_reaches_the_blocked_list_without_r() {
        let (mut app, reqs) = App::new(admin_me());
        let [s1, s2, s3] = [(); 3].map(|()| Uuid::new_v4());
        for request in reqs {
            let _ = app.answer(
                request,
                Ok(
                    json!({ "files": [file_json(s1, "a.jpg"), file_json(s2, "b.jpg"),
                    file_json(s3, "c.jpg")], "next_after": null }),
                ),
            );
        }
        let _ = app.event(key(KeyCode::Down));
        let _ = app.event(key(KeyCode::Enter));
        app.action = Some(action::Flow::for_files(Role::Admin, vec![s2]));
        let _ = app.apply_action_success(ActionKind::Ban, &json!({ "results": [] }));
        let reload = app.event(key(KeyCode::Esc));
        assert!(
            reload
                .iter()
                .any(|r| files_of(r) == (ListFilter::Blocked, None)),
            "{reload:?}"
        );
        for request in reload {
            let _ = app.answer(
                request,
                Ok(
                    json!({ "files": [file_json(s1, "a.jpg"), file_json(s3, "c.jpg")],
                    "next_after": null }),
                ),
            );
        }
        assert_eq!(app.flagged.cursor, 1, "the list keeps its place");
    }

    #[test]
    fn an_outdated_list_keeps_showing_its_rows_when_the_reload_fails() {
        let (mut app, reqs) = App::new(admin_me());
        let [s1, s2] = [(); 2].map(|()| Uuid::new_v4());
        for request in reqs {
            let _ = app.answer(
                request,
                Ok(
                    json!({ "files": [file_json(s1, "a.jpg"), file_json(s2, "stays.jpg")],
                    "next_after": null }),
                ),
            );
        }
        let _ = app.event(key(KeyCode::Enter));
        app.action = Some(action::Flow::for_files(Role::Admin, vec![s1]));
        let _ = app.apply_action_success(ActionKind::Ban, &json!({ "results": [] }));
        for request in app.event(key(KeyCode::Esc)) {
            let _ = app.answer(request, Err(Failure::Offline));
        }
        assert!(shown(&app).contains("stays.jpg"), "{}", shown(&app));
    }

    #[test]
    fn a_pasted_password_fills_the_sign_in_again_field() {
        let (mut app, reqs) = App::new(admin_me());
        let _ = app.answer(reqs[0].clone(), Err(Failure::Unauthenticated));
        let _ = app.event(Event::Paste("p\u{e4}ss\tword\r\nsecond".to_owned()));
        assert_eq!(
            app.reauth.as_ref().unwrap().password.as_str(),
            "p\u{e4}ssword"
        );
        let _ = app.event(Event::Paste("x".repeat(MAX_PASSWORD_BYTES)));
        assert_eq!(
            app.reauth.as_ref().unwrap().password.len(),
            MAX_PASSWORD_BYTES
        );
    }

    #[test]
    fn quitting_while_a_sign_in_is_in_flight_says_a_session_may_be_open() {
        let (mut app, reqs) = App::new(admin_me());
        let _ = app.answer(reqs[0].clone(), Err(Failure::Unauthenticated));
        let _ = app.event(Event::Paste("secret".to_owned()));
        assert_eq!(app.unfinished(), None);
        let _ = app.event(key(KeyCode::Enter));
        let said = app.unfinished().expect("a warning");
        assert!(said.contains("until expiry"), "{said}");
    }

    fn link_json(n: usize) -> Value {
        json!({ "subject": Uuid::new_v4().to_string(), "id": format!("{n:064x}"),
            "extension": ".txt", "canonical_name": format!("link{n}.txt"), "state": "active",
            "restricted": false, "expires_at": null, "attribution": null })
    }

    fn event_json(seq: i64, action: &str) -> Value {
        json!({ "seq": seq, "occurred_at": "2026-12-27T10:00:00Z", "actor_kind": "staff",
            "actor_name": "alice", "action": action, "reason": "abuse" })
    }

    fn shown(app: &App) -> String {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
        terminal
            .draw(|f| crate::staff_tui::draw::draw(app, f))
            .unwrap();
        let buffer = terminal.backend().buffer();
        buffer.content.iter().map(|c| c.symbol()).collect()
    }

    /// PageDown until `wanted` is asked for or the page has been gone through.
    fn page_down_to_request(app: &mut App) -> Vec<Request> {
        for _ in 0..40 {
            let requests = app.event(key(KeyCode::PageDown));
            if !requests.is_empty() {
                return requests;
            }
        }
        Vec::new()
    }

    #[test]
    fn a_file_page_loads_further_links_and_history_and_says_that_there_are_more() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let cursor = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(subject, "a.txt")], "next_after": null })),
        );
        let open = app.event(key(KeyCode::Enter));
        let mut detail = file_json(subject, "a.txt");
        detail["links"] = (0..30).map(link_json).collect::<Vec<_>>().into();
        detail["next_after"] = cursor.to_string().into();
        let _ = app.answer(open[0].clone(), Ok(detail.clone()));
        let _ = app.answer(
            open[1].clone(),
            Ok(
                json!({ "events": (9..69).rev().map(|seq| event_json(seq, "content_review"))
                .collect::<Vec<_>>(), "next_before": 9 }),
            ),
        );
        assert!(
            app.event(key(KeyCode::PageDown)).is_empty(),
            "not at the end yet"
        );
        let more = page_down_to_request(&mut app);
        assert_eq!(
            more.iter().map(|r| &r.kind).collect::<Vec<_>>(),
            vec![&RequestKind::FileDetail {
                subject,
                after: Some(cursor)
            }]
        );
        assert!(
            shown(&app).contains("more links not shown"),
            "{}",
            shown(&app)
        );
        assert!(app.event(key(KeyCode::PageDown)).is_empty(), "asked twice");

        // A page that fails can be asked for again.
        let _ = app.answer(more[0].clone(), Err(Failure::Offline));
        let more = page_down_to_request(&mut app);
        assert_eq!(more.len(), 1);
        detail["links"] = vec![link_json(30)].into();
        detail["next_after"] = Value::Null;
        let _ = app.answer(more[0].clone(), Ok(detail));
        assert_eq!(app.file.as_ref().unwrap().links.len(), 31);

        let older = page_down_to_request(&mut app);
        assert_eq!(
            older.iter().map(|r| &r.kind).collect::<Vec<_>>(),
            vec![&RequestKind::FileHistory {
                subject,
                before: Some(9)
            }]
        );
        assert!(
            shown(&app).contains("more history not shown"),
            "{}",
            shown(&app)
        );
        let purge = app.answer(
            older[0].clone(),
            Ok(json!({ "events": [event_json(2, "content_purge")], "next_before": null })),
        );
        assert_eq!(purge[0].kind, RequestKind::PurgeStatus { subject });
        assert_eq!(app.file.as_ref().unwrap().history.len(), 61);
        assert!(!shown(&app).contains("not shown"));
    }

    #[test]
    fn a_files_history_uses_the_readable_action_names() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({ "files": [file_json(subject, "a.txt")], "next_after": null })),
        );
        let open = app.event(key(KeyCode::Enter));
        let _ = app.answer(
            open[1].clone(),
            Ok(json!({ "events": [event_json(1, "content_quarantine")], "next_before": null })),
        );
        assert_eq!(
            app.file.as_ref().unwrap().history[0].action.as_str(),
            "file quarantined"
        );
    }
}
