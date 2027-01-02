//! Terminal interface rendering using Ratatui. Every server-supplied string enters only as
//! `Safe`.

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
};

use super::{
    accounts,
    action::{self, Flow},
    app::{App, FileRow, FileViewState, ListState, PreviewState, ReviewTab, Role, Screen},
    audit, dialog, networks, picture,
    safe::{self, Safe},
    status, tokens,
};

pub fn draw(app: &App, frame: &mut Frame) {
    let area = frame.area();
    if area.width < 80 || area.height < 24 {
        draw_too_small(area, frame);
        return;
    }

    let has_notice = app.notice.is_some() || app.search.is_some();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if has_notice {
            vec![
                Constraint::Length(1),
                Constraint::Min(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ]
        } else {
            vec![
                Constraint::Length(1),
                Constraint::Min(1),
                Constraint::Length(0),
                Constraint::Length(1),
            ]
        })
        .split(area);

    draw_top_bar(app, chunks[0], frame);

    match app.screen {
        Screen::Review => draw_review(app, chunks[1], frame),
        Screen::Files => draw_files(app, chunks[1], frame),
        Screen::File => draw_file(app, chunks[1], frame),
        Screen::Search => draw_found(app, chunks[1], frame),
        Screen::Networks => networks::draw(&app.networks, chunks[1], frame),
        Screen::Audit => audit::draw(&app.audit, chunks[1], frame),
        Screen::Status => status::draw(&app.status, chunks[1], frame),
        Screen::Accounts => accounts::draw(&app.accounts, chunks[1], frame),
        Screen::Tokens => tokens::draw(&app.tokens, chunks[1], frame),
    }

    if has_notice {
        draw_notice_or_search(app, chunks[2], frame);
    }
    draw_footer(app, chunks[3], frame);

    if app.show_help {
        draw_help(app.me.role, area, frame);
    }
    if let Some(flow) = &app.action {
        draw_action(flow, area, frame);
    }
    if let Some(open) = &app.dialog {
        dialog::draw(open, area, frame);
    }
    if let Some(reauth) = &app.reauth {
        draw_reauth(reauth, area, frame);
    }
}

fn draw_too_small(area: Rect, frame: &mut Frame) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let y = area.y + area.height / 2;
    let msg = format!(
        "Terminal too small ({}x{}, need at least 80x24)",
        area.width, area.height
    );
    let line_area = Rect {
        x: area.x,
        y,
        width: area.width,
        height: 1,
    };
    frame.render_widget(Paragraph::new(msg).alignment(Alignment::Center), line_area);
}

fn draw_top_bar(app: &App, area: Rect, frame: &mut Frame) {
    let mut tabs: Vec<(u8, &str, Screen)> = vec![
        (1, "Review", Screen::Review),
        (2, "Files", Screen::Files),
        (3, "Networks", Screen::Networks),
        (4, "Audit", Screen::Audit),
        (5, "Status", Screen::Status),
    ];
    if app.me.role == Role::Admin {
        tabs.push((6, "Accounts", Screen::Accounts));
        tabs.push((7, "Tokens", Screen::Tokens));
    }

    let mut spans = vec![Span::styled(
        " 0x0 staff ",
        Style::default().add_modifier(Modifier::BOLD),
    )];
    for (num, label, scr) in tabs {
        let active = app.screen == scr;
        let text = if active {
            format!(" [{num}]{label}")
        } else {
            format!(" {num} {label}")
        };
        let style = if active {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default()
        };
        spans.push(Span::styled(text, style));
    }
    if app.old_data {
        spans.push(Span::styled(
            " [OLD]",
            Style::default().add_modifier(Modifier::BOLD),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_review(app: &App, area: Rect, frame: &mut Frame) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);

    let count_str = |v: Option<i64>| v.map_or_else(|| "?".to_owned(), |n| n.to_string());
    let tab_label = |tab: ReviewTab, name: &str, count: Option<i64>| -> Span<'static> {
        let text = format!("{name} {}", count_str(count));
        if app.review_tab == tab {
            Span::styled(
                format!("[{text}]"),
                Style::default().add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw(text)
        }
    };

    let mut header_spans = vec![
        Span::raw(" "),
        tab_label(ReviewTab::Flagged, "Flagged", app.counts.flagged),
        Span::raw(" | "),
        tab_label(ReviewTab::Unchecked, "Not checked", app.counts.unchecked),
        Span::raw(" | "),
        tab_label(ReviewTab::Blocked, "Blocked", app.counts.blocked),
    ];
    let list = match app.review_tab {
        ReviewTab::Flagged => &app.flagged,
        ReviewTab::Unchecked => &app.unchecked,
        ReviewTab::Blocked => &app.blocked,
    };
    if app.counts.old {
        header_spans.push(Span::raw(" (old)"));
    }
    if !list.selected.is_empty() {
        header_spans.push(Span::styled(
            format!("  [{} selected]", list.selected.len()),
            Style::default().add_modifier(Modifier::BOLD),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(header_spans)), layout[0]);

    draw_file_list(list, layout[1], frame);
}

fn draw_files(app: &App, area: Rect, frame: &mut Frame) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);
    let mut header = " Files (newest stored first)".to_owned();
    if !app.newest.selected.is_empty() {
        header.push_str(&format!("  [{} selected]", app.newest.selected.len()));
    }
    frame.render_widget(Paragraph::new(header), layout[0]);
    draw_file_list(&app.newest, layout[1], frame);
}

fn draw_found(app: &App, area: Rect, frame: &mut Frame) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);
    let found = &app.found;
    let text = safe::line(&found.text);
    let mut header = match found.list.rows.len() {
        _ if found.text.is_empty() => " Search every file by name".to_owned(),
        _ if found.failed() => format!(" Files like \"{text}\": the search failed"),
        count if found.more => format!(" Files like \"{text}\": the best {count} of more"),
        count => format!(" Files like \"{text}\": {count}"),
    };
    if !found.list.selected.is_empty() {
        header.push_str(&format!("  [{} selected]", found.list.selected.len()));
    }
    frame.render_widget(Paragraph::new(header), layout[0]);
    if !found.text.is_empty() && !found.failed() {
        draw_file_list(&found.list, layout[1], frame);
    }
}

/// The type a file's name gives it, and what it really is where that is something else.
fn file_type(row: &FileRow) -> Safe {
    let kind = row.kind.clone().unwrap_or_else(|| safe::line("-"));
    match &row.really {
        Some(really) => safe::line(&format!("{kind} (really {really})")),
        None => kind,
    }
}

fn draw_file_list(list: &ListState, area: Rect, frame: &mut Frame) {
    // An outdated list keeps what it shows while it loads again: keys still act on its rows.
    if !list.loaded && list.rows.is_empty() {
        frame.render_widget(Paragraph::new(" Loading..."), area);
        return;
    }
    if list.rows.is_empty() {
        frame.render_widget(Paragraph::new(" (empty)"), area);
        return;
    }

    let height = area.height as usize;
    let start = if list.cursor >= height {
        list.cursor + 1 - height
    } else {
        0
    };
    let width = area.width as usize;
    let kind_col = 16usize; // "jpg (really zip)"
    let size_col = 8usize;
    let detail_col = 29usize; // "not checked: nsfw unsupported"
    // prefix(3) + name + sep(2) + kind(16) + sep(2) + size(8) + sep(2) + detail(29)
    let fixed = 3 + 2 + kind_col + 2 + size_col + 2 + detail_col;
    let name_col = width.saturating_sub(fixed).max(12);

    let mut lines = Vec::with_capacity(height);
    for (idx, row) in list.rows.iter().enumerate().skip(start).take(height) {
        let cursor = idx == list.cursor;
        let marked = list.selected.contains(&row.subject);
        let marker = match (cursor, marked) {
            (true, true) => ">* ",
            (true, false) => " > ",
            (false, true) => " * ",
            (false, false) => "   ",
        };
        let name = row
            .name
            .as_ref()
            .cloned()
            .unwrap_or_else(|| safe::line(&row.subject.to_string()));
        let name_cell = pad_safe(&name, name_col);
        let kind_cell = pad_safe(&file_type(row), kind_col);
        let size_text = format_size(row.size);
        let detail = row_summary(row).shorten(detail_col);
        let line_str =
            format!("{marker}{name_cell}  {kind_cell}  {size_text:>size_col$}  {detail}");
        let style = if cursor {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default()
        };
        lines.push(Line::styled(line_str, style));
    }
    if list.loading_more && lines.len() < height {
        lines.push(Line::raw(" Loading next page..."));
    }

    frame.render_widget(Paragraph::new(lines), area);
}

pub(super) fn pad_safe(text: &Safe, columns: usize) -> String {
    let short = text.shorten(columns);
    let pad = columns.saturating_sub(short.width());
    format!("{short}{}", " ".repeat(pad))
}

fn row_summary(row: &FileRow) -> Safe {
    if let Some(block) = &row.block {
        return safe::line(&format!("blocked: {} ({})", block.kind, block.source));
    }
    if let Some(first) = row.unchecked.first() {
        return safe::line(&format!("not checked: {} {}", first.check, first.failure));
    }
    if let Some(score) = row.nsfw_score {
        return safe::line(&format!("score {score:.2}"));
    }
    if let Some(hold) = &row.hold_until {
        return safe::line(&format!("hold {hold}"));
    }
    if row.blocked {
        return safe::line("blocked");
    }
    if row.stored {
        return safe::line("stored");
    }
    safe::line("not stored")
}

fn format_size(size: Option<i64>) -> String {
    let Some(bytes) = size else {
        return "-".to_owned();
    };
    if bytes < 0 {
        return "-".to_owned();
    }
    let b = bytes as f64;
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", b / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", b / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", b / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

fn draw_file(app: &App, area: Rect, frame: &mut Frame) {
    let Some(file_state) = &app.file else {
        frame.render_widget(Paragraph::new(" No file selected"), area);
        return;
    };

    let show_preview = !matches!(file_state.preview, PreviewState::Idle);
    if show_preview {
        let panes = Layout::default()
            .direction(if area.width >= 120 {
                Direction::Horizontal
            } else {
                Direction::Vertical
            })
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(area);
        draw_file_details(file_state, panes[0], frame);
        // Not under a window: Sixel and iTerm2 pictures would keep its remains.
        let covered =
            app.show_help || app.action.is_some() || app.dialog.is_some() || app.reauth.is_some();
        let pixels = app.pixels.as_ref().filter(|_| !covered);
        draw_preview_pane(file_state, app.colours, pixels, panes[1], frame);
    } else {
        draw_file_details(file_state, area, frame);
    }
}

/// The file page before scrolling, with where it says that there is more.
pub(super) struct FileLines {
    pub lines: Vec<Line<'static>>,
    pub more_links: Option<usize>,
    pub more_history: Option<usize>,
}

fn draw_file_details(state: &FileViewState, area: Rect, frame: &mut Frame) {
    let lines = file_lines(state).lines;
    let visible: Vec<Line<'static>> = lines.into_iter().skip(state.scroll).collect();
    // A link name alone is wider than 80 columns; its state must not be cut off.
    frame.render_widget(Paragraph::new(visible).wrap(Wrap { trim: false }), area);
}

pub(super) fn file_lines(state: &FileViewState) -> FileLines {
    let mut more_links = None;
    let mut more_history = None;
    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::styled(
        format!(" File {}", state.subject),
        Style::default().add_modifier(Modifier::BOLD),
    ));

    if let Some(purge) = &state.purge {
        let done = purge
            .completed_at
            .as_ref()
            .map_or_else(String::new, |at| format!(", completed {at}"));
        lines.push(Line::styled(
            format!(
                " Purge: {} (started {}{done})",
                purge.status, purge.initiated_at
            ),
            Style::default().add_modifier(Modifier::BOLD),
        ));
    }

    if !state.detail_loaded {
        lines.push(Line::raw(" Loading details..."));
    } else if let Some(row) = &state.file {
        let name = row
            .name
            .as_ref()
            .map_or_else(|| safe::line("(none)"), |n| n.clone());
        let kind = file_type(row);
        lines.push(Line::raw(format!(" Name: {name}")));
        lines.push(Line::raw(format!(
            " Type: {kind}   Size: {}   Stored: {}",
            format_size(row.size),
            if row.stored { "yes" } else { "no" }
        )));
        if let Some(since) = &row.stored_since {
            lines.push(Line::raw(format!(" Stored since: {since}")));
        }
        if let Some(hold) = &row.hold_until {
            lines.push(Line::raw(format!(" Hold until: {hold}")));
        }
        if !row.unchecked.is_empty() {
            for u in &row.unchecked {
                let retry = u
                    .retry_at
                    .as_ref()
                    .map_or_else(String::new, |r| format!(" (retry {r})"));
                lines.push(Line::raw(format!(
                    " Unchecked ({}): {}{retry}",
                    u.check, u.failure
                )));
            }
            lines.push(Line::raw(
                " Note: files that could not be checked rarely have a preview, because the same decoder refused them.",
            ));
        }
        if let Some(m) = &state.malware {
            lines.push(Line::raw(format!(
                " Malware: {} (detected {})",
                m.detection, m.detected_at
            )));
        }
        if let Some(sf) = &state.scan_failure {
            lines.push(Line::raw(format!(" Scan failure: {}", sf.failure)));
        }
        if let Some(n) = &state.nsfw {
            let score = n
                .score
                .map_or_else(|| "-".to_owned(), |s| format!("{s:.2}"));
            let thresh = n
                .threshold
                .map_or_else(|| "-".to_owned(), |t| format!("{t:.2}"));
            lines.push(Line::raw(format!(
                " NSFW score: {score} (threshold {thresh})"
            )));
            if let Some(failure) = &n.failure {
                lines.push(Line::raw(format!(" NSFW failure: {failure}")));
            }
        }
        if !state.restrictions.is_empty() {
            lines.push(Line::raw(" Restrictions:"));
            for r in &state.restrictions {
                lines.push(Line::raw(format!(
                    "   - {} / {} / {}: {}",
                    r.scope, r.source, r.kind, r.reason
                )));
            }
        }
        if !state.links.is_empty() {
            lines.push(Line::raw(" Links:"));
            for l in &state.links {
                let exp = l
                    .expires_at
                    .as_ref()
                    .map_or_else(|| "permanent".to_owned(), ToString::to_string);
                lines.push(Line::raw(format!(
                    "   - {}{} ({}, {}, {})",
                    l.id, l.extension, l.canonical_name, l.state, exp
                )));
                if let Some(short) = &l.short {
                    lines.push(Line::raw(format!("     short: /{short}")));
                }
                if let Some(attr) = &l.attribution {
                    lines.push(Line::raw(format!(
                        "     uploader: {} (until {})",
                        attr.client_ip, attr.disclosure_until
                    )));
                }
            }
        }
    }

    if state.next_after.is_some() {
        more_links = Some(lines.len());
        lines.push(Line::raw(
            "   ... more links not shown (PageDown loads them)",
        ));
    }

    if state.history_loaded && !state.history.is_empty() {
        lines.push(Line::raw(" History:"));
        for h in &state.history {
            let actor = h
                .actor_name
                .as_ref()
                .map_or_else(|| h.actor_kind.to_string(), ToString::to_string);
            lines.push(Line::raw(format!(
                "   - {}  {}  {}  {}",
                h.occurred_at, h.action, actor, h.reason
            )));
        }
    }

    if state.next_before.is_some() {
        more_history = Some(lines.len());
        lines.push(Line::raw(
            "   ... more history not shown (PageDown loads it)",
        ));
    }

    FileLines {
        lines,
        more_links,
        more_history,
    }
}

fn draw_preview_pane(
    state: &FileViewState,
    colours: picture::Colours,
    pixels: Option<&picture::Pixels>,
    area: Rect,
    frame: &mut Frame,
) {
    let block = Block::default().borders(Borders::ALL).title("Preview");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    match &state.preview {
        PreviewState::Idle => {}
        PreviewState::Loading => {
            frame.render_widget(Paragraph::new("Loading preview..."), inner);
        }
        PreviewState::Pictures {
            complete,
            frames,
            index,
        } => {
            let Some(pic) = frames.get(*index) else {
                let none = if *complete {
                    "No pictures returned."
                } else {
                    "No pictures: time ran out  [incomplete]"
                };
                frame.render_widget(Paragraph::new(none), inner);
                return;
            };
            let bg = pic
                .background
                .as_ref()
                .map_or_else(String::new, |b| format!("  bg:{b}"));
            let inc = if *complete { "" } else { "  [incomplete]" };
            let header = format!(
                "{}/{}  {} ms  {}x{}{}{}",
                index + 1,
                frames.len(),
                pic.at_ms,
                pic.width,
                pic.height,
                bg,
                inc
            );
            let header_area = Rect { height: 1, ..inner };
            frame.render_widget(Paragraph::new(header), header_area);

            let pic_rows = inner.height.saturating_sub(1);
            let pic_area = Rect {
                y: inner.y + 1,
                height: pic_rows,
                ..inner
            };
            if pic_rows > 0 && !pixels.is_some_and(|p| p.draw(&pic.rgb, pic_area, frame)) {
                let grid = picture::cells(&pic.rgb, inner.width, pic_rows, colours);
                let buf = frame.buffer_mut();
                for (dy, row) in grid.iter().enumerate() {
                    let y = inner.y + 1 + dy as u16;
                    if y >= inner.y + inner.height {
                        break;
                    }
                    for (dx, cell) in row.iter().enumerate() {
                        let x = inner.x + dx as u16;
                        if x >= inner.x + inner.width {
                            break;
                        }
                        let dst = &mut buf[(x, y)];
                        let mut tmp = [0u8; 4];
                        dst.set_symbol(cell.ch.encode_utf8(&mut tmp));
                        dst.set_fg(cell.fg);
                        dst.set_bg(cell.bg);
                    }
                }
            }
        }
        PreviewState::Text {
            truncated,
            lines,
            scroll,
        } => {
            let title = if *truncated {
                "Text preview [truncated]"
            } else {
                "Text preview"
            };
            let header_area = Rect { height: 1, ..inner };
            frame.render_widget(
                Paragraph::new(Span::styled(
                    title,
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                header_area,
            );
            if inner.height > 1 {
                let text_area = Rect {
                    y: inner.y + 1,
                    height: inner.height - 1,
                    ..inner
                };
                let visible: Vec<Line<'static>> = lines
                    .iter()
                    .flat_map(|l| l.rows(usize::from(text_area.width)))
                    .skip(*scroll)
                    .take(text_area.height as usize)
                    .map(|l| Line::raw(l.into_string()))
                    .collect();
                frame.render_widget(Paragraph::new(visible), text_area);
            }
        }
        PreviewState::Refused { reason, sentence } => {
            let lines = vec![Line::raw(*sentence), Line::raw(format!("Reason: {reason}"))];
            frame.render_widget(Paragraph::new(lines), inner);
        }
        PreviewState::Failed(msg) => {
            frame.render_widget(Paragraph::new(format!("Preview failed: {msg}")), inner);
        }
    }
}

fn draw_notice_or_search(app: &App, area: Rect, frame: &mut Frame) {
    if let Some(search) = &app.search {
        let safe_input = safe::line(&search.input);
        let msg = if let Some(err) = &search.error {
            format!(" / {safe_input}   [{err}]")
        } else if search.searching {
            format!(" / {safe_input}   (searching...)")
        } else {
            format!(" / {safe_input}_")
        };
        frame.render_widget(Paragraph::new(msg), area);
    } else if let Some(notice) = &app.notice {
        frame.render_widget(Paragraph::new(format!(" {notice}")), area);
    }
}

fn draw_footer(app: &App, area: Rect, frame: &mut Frame) {
    let purged = app.file.as_ref().is_some_and(|f| f.purge.is_some());
    let text = match app.screen {
        Screen::Review => {
            " Enter open   Space select   a action   Tab list   / find   ? help   q quit"
        }
        Screen::Files => {
            " Enter open   Space select   a action   / find   r reload   ? help   q quit"
        }
        Screen::Search if app.search.is_some() => {
            " Type to search   Up/Down move   Enter open   Esc use the list"
        }
        Screen::Search => {
            " Enter open   Space select   a action   / search   Esc back   ? help   q quit"
        }
        Screen::File if purged => {
            " a action  v preview  b block address  p retry purge  Esc back  q quit"
        }
        Screen::File => " a action  v preview  b block address  arrows  Esc back  q quit",
        Screen::Networks if app.networks.links.is_some() => {
            " a act on these links   Esc back   r reload   ? help   q quit"
        }
        Screen::Networks => " n add   d remove   Enter links   r reload   ? help   q quit",
        Screen::Accounts => " n new   e enable/disable   o role   p password   r reload   q quit",
        Screen::Tokens => " n issue   d revoke   r reload   ? help   q quit",
        Screen::Audit => " PageDown more   r reload   / find   ? help   q quit",
        Screen::Status => " Up/Down scroll   r reload   / find   ? help   q quit",
    };
    frame.render_widget(Paragraph::new(text), area);
}

fn draw_help(role: Role, area: Rect, frame: &mut Frame) {
    let admin = role == Role::Admin;
    let popup = centered_rect(64, 16, area);
    frame.render_widget(Clear, popup);
    let block = Block::default().borders(Borders::ALL).title("Help");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let lines = vec![
        Line::raw(if admin {
            "1..7     Switch screen (Accounts/Tokens: admin only)"
        } else {
            "1..5     Switch screen"
        }),
        Line::raw("Tab      Switch Review list (Flagged/Unchecked/Blocked)"),
        Line::raw("Up/Down  Move cursor or scroll"),
        Line::raw("PageDown Next page"),
        Line::raw("Space    Select/unselect file (up to 100)"),
        Line::raw("a        Act on selected file(s), link(s), or block(s)"),
        Line::raw("Enter    Open selected file"),
        Line::raw("v        Load safe preview of file"),
        Line::raw("Left/Right Next/previous preview picture"),
        Line::raw("/        Find a file by its name or public link"),
        Line::raw("r        Reload current screen"),
        Line::raw("Esc      Back / close"),
        Line::raw(if admin {
            "n/d add/remove  e/o/p accounts  b/p block/retry a file"
        } else {
            "n/d add/remove a network block  b block a file's uploader"
        }),
        Line::raw("q        Quit"),
    ];
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_action(flow: &Flow, area: Rect, frame: &mut Frame) {
    let (w, h) = match &flow.state {
        action::State::Confirm { .. } => (76, 22),
        action::State::Choose if flow.picking_targets => (76, 18),
        action::State::Choose | action::State::Reason => (68, 16),
        _ => (68, 11),
    };
    let popup = centered_rect(w, h, area);
    frame.render_widget(Clear, popup);

    let kind_label = flow.kind.map_or("action", |k| k.as_str());
    let title = match &flow.state {
        action::State::Choose if flow.picking_targets => format!(
            "Select targets for {kind_label} ({} selected)",
            flow.selected_targets.len()
        ),
        action::State::Choose => match &flow.network {
            Some((_, label)) => format!("Action on links from {label}"),
            None => format!("Action ({} file(s))", flow.file_subjects.len()),
        },
        action::State::Reason => format!("Reason for {kind_label}"),
        action::State::Hold => format!("Hold deadline for {kind_label}"),
        action::State::Loading => format!("Previewing {kind_label}"),
        action::State::Confirm { .. } => format!("Confirm {kind_label}"),
        action::State::Running => format!("Applying {kind_label}"),
        action::State::Unknown => "Action result unknown".to_owned(),
    };

    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let max_cols = inner.width as usize;

    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(err) = &flow.error {
        lines.push(Line::styled(
            format!("Error: {}", err.shorten(max_cols.saturating_sub(7))),
            Style::default().add_modifier(Modifier::BOLD),
        ));
    }

    match &flow.state {
        action::State::Choose if flow.picking_targets => {
            let choices = flow.active_target_choices();
            let avail = inner.height.saturating_sub(lines.len() as u16 + 2) as usize;
            let start = if flow.target_cursor >= avail && avail > 0 {
                flow.target_cursor + 1 - avail
            } else {
                0
            };
            for (idx, choice) in choices.iter().enumerate().skip(start).take(avail) {
                let cursor = idx == flow.target_cursor;
                let checked = flow.selected_targets.contains(&choice.id);
                let mark = if checked { "[x]" } else { "[ ]" };
                let prefix = if cursor { ">" } else { " " };
                let label = choice.label.shorten(max_cols.saturating_sub(6));
                let style = if cursor {
                    Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                };
                lines.push(Line::styled(format!("{prefix}{mark} {label}"), style));
            }
            lines.push(Line::raw("Space toggle (max 100)   Enter next   Esc back"));
        }
        action::State::Choose => {
            for (idx, &kind) in flow.offered.iter().enumerate() {
                let cursor = idx == flow.kind_cursor;
                let prefix = if cursor { "> " } else { "  " };
                let text = format!(
                    "{prefix}{:<12} {}",
                    kind.as_str(),
                    action::describe_kind(kind)
                );
                let style = if cursor {
                    Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                };
                lines.push(Line::styled(text, style));
            }
            lines.push(Line::raw("Up/Down move   Enter next   Esc cancel"));
        }
        action::State::Reason => {
            for (idx, &reason) in flow.reasons.iter().enumerate() {
                let cursor = idx == flow.reason_cursor;
                let prefix = if cursor { "> " } else { "  " };
                let style = if cursor {
                    Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                };
                lines.push(Line::styled(format!("{prefix}{reason}"), style));
            }
            lines.push(Line::raw("Up/Down move   Enter next   Esc back"));
        }
        action::State::Hold => {
            let required = flow.kind.and_then(action::needs_hold) == Some(true);
            lines.push(Line::raw(if required {
                "Hold deadline (required): seconds (3600), 24h, 7d, or RFC3339"
            } else {
                "Hold deadline (optional, empty = none): seconds, 24h, 7d, or RFC3339"
            }));
            lines.push(Line::raw(format!(
                "Deadline: {}_",
                safe::line(&flow.hold_input).shorten(max_cols.saturating_sub(11))
            )));
            lines.push(Line::raw("Enter continue   Esc back"));
        }
        action::State::Loading => {
            lines.push(Line::raw("Loading impact preview from server..."));
            lines.push(Line::raw("Esc cancel"));
        }
        action::State::Confirm { impact, phrase } => {
            let more_mark = if impact.more { "+" } else { "" };
            if let Some((_, label)) = &flow.network {
                lines.push(Line::raw(format!("Links uploaded from {label}")));
            }
            lines.push(Line::raw(format!(
                "Scope: {}   Targets: {}   Affected links: {}{}",
                impact.scope,
                impact.targets.len(),
                impact.alias_count,
                more_mark
            )));
            lines.push(Line::raw(format!(
                "Undoable (reversible): {}   Permanent: {}{}",
                if impact.reversible { "yes" } else { "no" },
                if impact.permanent { "yes" } else { "no" },
                if impact.rename_bypass {
                    "   Rename bypass: yes"
                } else {
                    ""
                }
            )));
            lines.push(Line::raw(format!(
                "Future uploads: {}",
                impact.future_uploads.shorten(max_cols.saturating_sub(16))
            )));
            if !impact.irreversible.is_empty() {
                let notes: Vec<&str> = impact.irreversible.iter().map(Safe::as_str).collect();
                lines.push(Line::raw(format!(
                    "Notes: {}",
                    safe::line(&notes.join(", ")).shorten(max_cols.saturating_sub(7))
                )));
            }
            if let Some(hold) = &impact.hold_until {
                lines.push(Line::raw(format!(
                    "Requested hold until: {}",
                    hold.shorten(max_cols.saturating_sub(22))
                )));
            }
            for (subj, hold) in impact.content_holds.iter().take(2) {
                lines.push(Line::raw(format!(
                    "Existing hold ({subj}): {}",
                    hold.shorten(max_cols.saturating_sub(54))
                )));
            }
            if !impact.aliases.is_empty() {
                lines.push(Line::raw("Affected names:"));
                let show_names = (inner.height as usize)
                    .saturating_sub(lines.len() + 3)
                    .min(4);
                for alias in impact.aliases.iter().take(show_names) {
                    let exp = alias
                        .expires_at
                        .as_ref()
                        .map_or_else(String::new, |e| format!(" exp {e}"));
                    let item = safe::line(&format!(
                        "  {} ({}, {}{})",
                        alias.canonical_name, alias.id_ext, alias.state, exp
                    ));
                    lines.push(Line::raw(item.shorten(max_cols).as_str().to_owned()));
                }
            }
            lines.push(Line::raw(format!("Expires: {}", impact.expires_at)));
            match phrase {
                None => {
                    lines.push(Line::styled(
                        "Press y to apply, or Esc to cancel",
                        Style::default().add_modifier(Modifier::BOLD),
                    ));
                }
                Some(buf) => {
                    let expected = Flow::required_phrase(impact).unwrap_or_else(|| "apply".into());
                    let typed = safe::line(buf);
                    lines.push(Line::styled(
                        format!("Type \"{expected}\" + Enter to apply: {typed}_"),
                        Style::default().add_modifier(Modifier::BOLD),
                    ));
                }
            }
        }
        action::State::Running => {
            lines.push(Line::raw(format!(
                "Applying action... ({}s)",
                flow.elapsed_seconds
            )));
            if matches!(
                flow.kind,
                Some(
                    zero_host::staff::impact::ActionKind::Restore
                        | zero_host::staff::impact::ActionKind::Allow
                )
            ) {
                lines.push(Line::raw(
                    "Malware-safe verification/scan may take up to 6 minutes.",
                ));
            }
        }
        action::State::Unknown => {
            lines.push(Line::raw(
                "The confirmation was sent; the result is unknown.",
            ));
            if flow.reload_ids.is_empty() && flow.reload_failed {
                lines.push(Line::raw("Reload failed: what is shown may be old."));
                lines.push(Line::raw(
                    "Press Enter or Esc, then r, before acting again.",
                ));
            } else if flow.reload_ids.is_empty() {
                lines.push(Line::raw(
                    "Reloaded current state. Press Enter or Esc to close and review before acting again.",
                ));
            } else {
                lines.push(Line::raw(
                    "Reloading current state before any further action...",
                ));
            }
        }
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_reauth(reauth: &super::app::ReauthState, area: Rect, frame: &mut Frame) {
    let popup = centered_rect(56, 9, area);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .title("Session expired — sign in again");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let stars = "*".repeat(reauth.password.chars().count());
    let mut lines = vec![
        Line::raw(format!("Account:  {}", reauth.name)),
        Line::raw(format!("Password: {stars}")),
        Line::raw(if reauth.submitting {
            "Signing in..."
        } else {
            "Press Enter to sign in (Ctrl+C to quit)"
        }),
    ];
    if let Some(hint) = reauth.hint {
        lines.push(Line::styled(
            hint,
            Style::default().add_modifier(Modifier::BOLD),
        ));
    }
    if let Some(err) = &reauth.error {
        lines.push(Line::raw(format!("Error: {err}")));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

pub(super) fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staff_tui::app::{Event, KeyCode, KeyEvent, KeyModifiers, Me, Role};
    use ratatui::{Terminal, backend::TestBackend};
    use serde_json::json;
    fn find_col(backend: &TestBackend, y: u16, needle: &str) -> Option<u16> {
        let buf = backend.buffer();
        let w = buf.area.width;
        let chars: Vec<char> = needle.chars().collect();
        'outer: for x in 0..w {
            if x as usize + chars.len() > w as usize {
                break;
            }
            for (i, ch) in chars.iter().enumerate() {
                if !buf[(x + i as u16, y)].symbol().starts_with(*ch) {
                    continue 'outer;
                }
            }
            return Some(x);
        }
        None
    }
    use uuid::Uuid;

    fn buffer_text(backend: &TestBackend) -> String {
        let buf = backend.buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn admin_me() -> Me {
        Me {
            account_id: Uuid::new_v4().to_string(),
            name: "alice".to_owned(),
            role: Role::Admin,
            version: Some("0.7.0".to_owned()),
        }
    }

    fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn draws_review_at_80x24_and_200x60() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({
                "files": [{
                    "subject": subject.to_string(),
                    "name": "holiday.jpg",
                    "stored_since": "2026-12-26T10:00:00Z",
                    "size": 2_200_000,
                    "kind": "image/jpeg",
                    "blocked": false,
                    "stored": true,
                    "hold_until": null,
                    "link_count": 1,
                    "restriction_count": 0,
                    "nsfw_score": 0.94,
                    "unchecked": [],
                    "block": null
                }],
                "next_after": null
            })),
        );
        let _ = app.answer(
            reqs[1].clone(),
            Ok(json!({ "files": [], "next_after": null })),
        );
        let status_reqs = app.answer(
            reqs[2].clone(),
            Ok(json!({ "files": [], "next_after": null })),
        );
        let _ = app.answer(
            status_reqs[0].clone(),
            Ok(json!({ "lists": { "flagged": 12, "unchecked": 40, "blocked": 7 } })),
        );

        for (w, h) in [(80, 24), (200, 60)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            terminal.draw(|f| draw(&app, f)).unwrap();
            let text = buffer_text(terminal.backend());
            assert!(text.contains("0x0 staff"), "{text}");
            assert!(text.contains("[1]Review"), "{text}");
            assert!(text.contains("Flagged 12"), "{text}");
            assert!(text.contains("Not checked 40"), "{text}");
            assert!(text.contains("Blocked 7"), "{text}");
            assert!(text.contains("holiday.jpg"), "{text}");
            assert!(text.contains("0.94"), "{text}");
            assert!(text.contains("q quit"), "{text}");
        }
    }

    #[test]
    fn hostile_names_leave_no_control_chars_and_keep_columns() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let hostile = format!(
            "\x1b[31m\u{202e}\u{e0001}evil\u{0085}{}name.jpg",
            "中".repeat(40)
        );
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({
                "files": [{
                    "subject": subject.to_string(),
                    "name": hostile,
                    "stored_since": "2026-12-26T10:00:00Z",
                    "size": 1024,
                    "kind": "image/jpeg\x1b[2J",
                    "blocked": false,
                    "stored": true,
                    "hold_until": null,
                    "link_count": 1,
                    "restriction_count": 0,
                    "nsfw_score": 0.91,
                    "unchecked": [],
                    "block": null
                }, {
                    "subject": Uuid::new_v4().to_string(),
                    "name": "plain.jpg",
                    "stored_since": "2026-12-26T10:00:00Z",
                    "size": 1024,
                    "kind": "image/jpeg",
                    "blocked": false,
                    "stored": true,
                    "hold_until": null,
                    "link_count": 1,
                    "restriction_count": 0,
                    "nsfw_score": 0.55,
                    "unchecked": [{ "check": "nsfw", "failure": "decoder\x1b[0m", "retry_at": null }],
                    "block": null
                }],
                "next_after": null
            })),
        );

        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|f| draw(&app, f)).unwrap();
        let text = buffer_text(terminal.backend());
        assert!(
            !text
                .chars()
                .any(|c| c != '\n' && (c.is_control() || matches!(c, '\u{202e}' | '\u{e0001}'))),
            "control/dangerous char in buffer: {text:?}"
        );
        let col_hostile = find_col(terminal.backend(), 2, "1.0 KB").expect("row 1 size");
        let col_plain = find_col(terminal.backend(), 3, "1.0 KB").expect("row 2 size");
        assert_eq!(col_hostile, col_plain, "columns shifted:\n{text}");
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[2].contains("score 0.91"), "{text}");
        assert!(lines[3].contains("not checked:"), "{text}");

        // Also check File screen + text preview with hostile text
        let open_reqs = app.event(key(KeyCode::Enter));
        let _ = app.answer(
            open_reqs[0].clone(),
            Ok(json!({
                "subject": subject.to_string(),
                "name": hostile,
                "stored_since": "2026-12-26T10:00:00Z",
                "size": 1024,
                "kind": "text/plain\x1b[31m",
                "blocked": false,
                "stored": true,
                "hold_until": null,
                "link_count": 1,
                "restriction_count": 1,
                "nsfw_score": null,
                "unchecked": [],
                "block": null,
                "links": [{
                    "subject": Uuid::new_v4().to_string(),
                    "content_subject": subject.to_string(),
                    "id": "a".repeat(64),
                    "extension": ".txt",
                    "canonical_name": hostile,
                    "state": "active",
                    "restricted": false,
                    "expires_at": null,
                    "attribution": null
                }],
                "restrictions": [{
                    "id": Uuid::new_v4().to_string(),
                    "scope": "digest",
                    "source": "staff",
                    "kind": "quarantine",
                    "link_subject": null,
                    "reason": "evil\x1b[2J\u{202e}reason",
                    "created_at": "2026-12-26T10:00:00Z"
                }],
                "malware": {
                    "detection": "Eicar\x1b[31mTest",
                    "detected_at": "2026-12-26T10:00:00Z",
                    "deletes_at": null
                },
                "scan_failure": null,
                "nsfw": null,
                "next_after": null
            })),
        );
        let pv = app.event(key(KeyCode::Char('v')));
        let _ = app.answer(
            pv[0].clone(),
            Ok(json!({
                "kind": "text",
                "truncated": true,
                "text": "line1\x1b[31m\tcol2\n\u{202e}line2\u{e0001}"
            })),
        );
        let mut wide = Terminal::new(TestBackend::new(140, 40)).unwrap();
        wide.draw(|f| draw(&app, f)).unwrap();
        let file_text = buffer_text(wide.backend());
        assert!(
            !file_text
                .chars()
                .any(|c| c != '\n' && (c.is_control() || matches!(c, '\u{202e}' | '\u{e0001}'))),
            "control/dangerous char in file view: {file_text:?}"
        );
        assert!(file_text.contains("truncated"), "{file_text}");
    }

    #[test]
    fn too_small_terminal_79x23_and_1x1_and_back_preserves_state() {
        let (mut app, reqs) = App::new(admin_me());
        let subject = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({
                "files": [{
                    "subject": subject.to_string(),
                    "name": "keepme.jpg",
                    "stored_since": null,
                    "size": 512,
                    "kind": "image/jpeg",
                    "blocked": false,
                    "stored": true,
                    "hold_until": null,
                    "link_count": 1,
                    "restriction_count": 0,
                    "nsfw_score": 0.88,
                    "unchecked": [],
                    "block": null
                }],
                "next_after": null
            })),
        );
        let open_reqs = app.event(key(KeyCode::Enter));
        let _ = app.answer(
            open_reqs[0].clone(),
            Ok(json!({
                "subject": subject.to_string(),
                "name": "keepme.jpg",
                "stored_since": null,
                "size": 512,
                "kind": "image/jpeg",
                "blocked": false,
                "stored": true,
                "hold_until": null,
                "link_count": 1,
                "restriction_count": 0,
                "nsfw_score": 0.88,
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

        // 79x23 shows too small
        let mut small = Terminal::new(TestBackend::new(79, 23)).unwrap();
        small.draw(|f| draw(&app, f)).unwrap();
        let text_small = buffer_text(small.backend());
        assert!(text_small.contains("too small"), "{text_small}");

        // 1x1 does not panic
        let mut tiny = Terminal::new(TestBackend::new(1, 1)).unwrap();
        tiny.draw(|f| draw(&app, f)).unwrap();

        // Back to 80x24 preserves open file
        let mut normal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        normal.draw(|f| draw(&app, f)).unwrap();
        let text_normal = buffer_text(normal.backend());
        assert!(text_normal.contains("keepme.jpg"), "{text_normal}");
        assert!(
            !text_normal.contains("rarely have a preview"),
            "checked file should not show unchecked preview note: {text_normal}"
        );

        // Unchecked file shows the preview note; incomplete picture preview shows [incomplete];
        // resizing down to 79x23 and 1x1 and back preserves the preview.
        if let Some(file) = app.file.as_mut() {
            if let Some(row) = file.file.as_mut() {
                row.unchecked.push(crate::staff_tui::app::UncheckedInfo {
                    check: crate::staff_tui::safe::line("nsfw"),
                    failure: crate::staff_tui::safe::line("decoder"),
                    retry_at: None,
                });
            }
            file.preview = PreviewState::Pictures {
                complete: false,
                frames: vec![crate::staff_tui::app::PreviewFrame {
                    at_ms: 1500,
                    background: None,
                    width: 4,
                    height: 4,
                    rgb: std::sync::Arc::new(image::RgbImage::from_pixel(
                        4,
                        4,
                        image::Rgb([255, 0, 0]),
                    )),
                }],
                index: 0,
            };
        }
        normal.draw(|f| draw(&app, f)).unwrap();
        let preview_text = buffer_text(normal.backend());
        assert!(preview_text.contains("incomplete"), "{preview_text}");
        assert!(
            preview_text.contains("rarely have a preview"),
            "{preview_text}"
        );

        small.draw(|f| draw(&app, f)).unwrap();
        assert!(buffer_text(small.backend()).contains("too small"));
        tiny.draw(|f| draw(&app, f)).unwrap();
        normal.draw(|f| draw(&app, f)).unwrap();
        let restored_preview = buffer_text(normal.backend());
        assert!(
            restored_preview.contains("incomplete"),
            "{restored_preview}"
        );
    }

    #[test]
    fn a_real_picture_is_sent_once_and_gives_way_to_cells_under_a_window() {
        let (mut app, _) = App::new(admin_me());
        app.colours = picture::Colours::True;
        #[allow(deprecated)] // the only way to a picker without a terminal
        let mut picker = ratatui_image::picker::Picker::from_fontsize((10, 20).into());
        picker.set_protocol_type(ratatui_image::picker::ProtocolType::Kitty);
        app.pixels = Some(picture::Pixels::new(picker));
        let mut file = FileViewState::new(Uuid::new_v4());
        let frame = |colour| crate::staff_tui::app::PreviewFrame {
            at_ms: 0,
            background: None,
            width: 400,
            height: 200,
            rgb: std::sync::Arc::new(image::RgbImage::from_pixel(400, 200, image::Rgb(colour))),
        };
        file.preview = PreviewState::Pictures {
            complete: true,
            frames: vec![frame([255, 0, 0]), frame([0, 0, 255])],
            index: 0,
        };
        app.file = Some(file);
        app.screen = Screen::File;

        let mut terminal = Terminal::new(TestBackend::new(100, 40)).unwrap();
        let mut shown = |app: &App| {
            terminal.draw(|f| draw(app, f)).unwrap();
            let text = buffer_text(terminal.backend());
            let count = |part: &str| text.matches(part).count();
            (count("\u{10EEEE}"), count("_Gq=2,i="), count("▀"))
        };
        // 400 x 200 pixels in cells of 10 x 20, sent with the first of them.
        assert_eq!(shown(&app), (400, 1, 0));
        assert_eq!(shown(&app), (400, 0, 0));
        app.show_help = true;
        let (real, sent, cells) = shown(&app);
        assert!(real == 0 && sent == 0 && cells > 0);
        app.show_help = false;
        assert_eq!(shown(&app), (400, 0, 0));
        if let Some(PreviewState::Pictures { index, .. }) =
            app.file.as_mut().map(|file| &mut file.preview)
        {
            *index = 1;
        }
        assert_eq!(shown(&app), (400, 1, 0));
    }

    #[test]
    fn list_header_shows_selected_count_when_non_zero() {
        let (mut app, reqs) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let s2 = Uuid::new_v4();
        let _ = app.answer(
            reqs[0].clone(),
            Ok(json!({
                "files": [
                    {
                        "subject": s1.to_string(),
                        "name": "a.jpg",
                        "stored_since": null,
                        "size": 100,
                        "kind": "image/jpeg",
                        "blocked": false,
                        "stored": true,
                        "hold_until": null,
                        "link_count": 1,
                        "restriction_count": 0,
                        "nsfw_score": 0.9,
                        "unchecked": [],
                        "block": null
                    },
                    {
                        "subject": s2.to_string(),
                        "name": "b.jpg",
                        "stored_since": null,
                        "size": 100,
                        "kind": "image/jpeg",
                        "blocked": false,
                        "stored": true,
                        "hold_until": null,
                        "link_count": 1,
                        "restriction_count": 0,
                        "nsfw_score": 0.8,
                        "unchecked": [],
                        "block": null
                    }
                ],
                "next_after": null
            })),
        );
        app.flagged.selected.insert(s1);
        app.flagged.selected.insert(s2);

        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        terminal.draw(|f| draw(&app, f)).unwrap();
        let text = buffer_text(terminal.backend());
        assert!(text.contains("2 selected"), "{text}");

        app.flagged.selected.clear();
        terminal.draw(|f| draw(&app, f)).unwrap();
        let text_zero = buffer_text(terminal.backend());
        assert!(!text_zero.contains("selected"), "{text_zero}");
    }

    #[test]
    fn draws_impact_confirmation_sanitized_and_running_elapsed() {
        use crate::staff_tui::action::{Flow, Impact, ImpactAlias, State};
        use zero_host::staff::impact::ActionKind;

        let (mut app, _) = App::new(admin_me());
        let s1 = Uuid::new_v4();
        let impact = Impact {
            confirmation: Uuid::new_v4().to_string(),
            expires_at: safe::line("2026-12-26T12:05:00Z"),
            targets: vec![s1],
            aliases: vec![ImpactAlias {
                id_ext: safe::line(&format!("{}.jpg", "a".repeat(64))),
                canonical_name: safe::line("evil\x1b[31m\u{202e}name.jpg"),
                state: safe::line("active"),
                restricted: false,
                expires_at: None,
            }],
            alias_count: 3,
            more: false,
            scope: safe::line("digest"),
            reversible: true,
            permanent: true,
            rename_bypass: false,
            irreversible: vec![safe::line("link_expiry_continues")],
            hold_until: Some(safe::line("2026-12-27T00:00:00Z")),
            content_holds: vec![(s1, safe::line("2026-12-28T00:00:00Z"))],
            future_uploads: safe::line("identical_bytes_blocked"),
            requires_bulk_consent: false,
        };
        let mut flow = Flow::for_files(Role::Admin, vec![s1]);
        flow.kind = Some(ActionKind::Quarantine);
        flow.reason = Some("abuse");
        flow.state = State::Confirm {
            impact: Box::new(impact),
            phrase: None,
        };
        app.action = Some(flow);

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| draw(&app, f)).unwrap();
        let text = buffer_text(terminal.backend());
        assert!(
            !text
                .chars()
                .any(|c| c != '\n' && (c.is_control() || matches!(c, '\u{202e}'))),
            "control char in impact view: {text:?}"
        );
        assert!(text.contains("digest"), "{text}");
        assert!(text.contains("3"), "{text}");
        assert!(text.contains("identical_bytes_blocked"), "{text}");
        assert!(text.contains("2026-12-27T00:00:00Z"), "{text}");
        assert!(text.contains("reversible"), "{text}");

        // Running state shows elapsed seconds
        let flow = app.action.as_mut().unwrap();
        flow.state = State::Running;
        flow.elapsed_seconds = 14;
        terminal.draw(|f| draw(&app, f)).unwrap();
        let running_text = buffer_text(terminal.backend());
        assert!(running_text.contains("14s"), "{running_text}");
    }

    #[test]
    fn unknown_result_says_when_the_reload_failed() {
        let (mut app, _) = App::new(admin_me());
        let mut flow = crate::staff_tui::action::Flow::for_files(Role::Admin, vec![Uuid::new_v4()]);
        flow.state = crate::staff_tui::action::State::Unknown;
        app.action = Some(flow);
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|f| draw(&app, f)).unwrap();
        assert!(buffer_text(terminal.backend()).contains("Reloaded current state"));
        app.action.as_mut().unwrap().reload_failed = true;
        terminal.draw(|f| draw(&app, f)).unwrap();
        let text = buffer_text(terminal.backend());
        assert!(!text.contains("Reloaded current state"), "{text}");
        assert!(text.contains("Reload failed"), "{text}");
    }

    #[test]
    fn a_long_text_line_is_wrapped_and_can_be_scrolled_to_its_end() {
        let state = PreviewState::Text {
            truncated: false,
            lines: safe::text(&format!("{}PHISHING\n\nlast", "a".repeat(38 * 80))),
            scroll: 0,
        };
        let mut file = FileViewState::new(uuid::Uuid::nil());
        file.preview = state;
        let shown = |file: &FileViewState| {
            let mut terminal = Terminal::new(TestBackend::new(40, 100)).unwrap();
            terminal
                .draw(|f| draw_preview_pane(file, picture::Colours::detect(), None, f.area(), f))
                .unwrap();
            let buffer = terminal.backend().buffer();
            buffer
                .content
                .iter()
                .map(|c| c.symbol())
                .collect::<String>()
        };
        let all = shown(&file);
        assert!(all.contains("PHISHING") && all.contains("last"), "{all}");
        if let PreviewState::Text { scroll, .. } = &mut file.preview {
            *scroll = 79;
        }
        let end = shown(&file);
        assert!(end.contains("PHISHING"), "{end}");
    }
}
