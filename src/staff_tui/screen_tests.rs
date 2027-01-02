//! Networks, audit, status, accounts and tokens, driven by keys and answers as `mod.rs` does.

use ratatui::{Terminal, backend::TestBackend};
use serde_json::{Value, json};
use uuid::Uuid;
use zero_host::staff::{AuditAction, impact::ActionKind};

use super::{
    action,
    app::{
        App, Event, Failure, KeyCode, KeyEvent, KeyModifiers, Me, Request, RequestKind, Role,
        Screen,
    },
    dialog::{Dialog, Op},
    draw::draw,
};

const HOSTILE: &str = "evil\x1b[31m\u{202e}\u{200b}name";
const SECRET: &str = "s3cretvalue";

fn me(role: Role) -> Me {
    Me {
        account_id: Uuid::new_v4().to_string(),
        name: "alice".to_owned(),
        role,
        version: Some("0.7.0".to_owned()),
    }
}

fn press(app: &mut App, code: KeyCode) -> Vec<Request> {
    app.event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

fn type_text(app: &mut App, text: &str) {
    for c in text.chars() {
        assert!(press(app, KeyCode::Char(c)).is_empty(), "typing sent");
    }
}

fn only(mut requests: Vec<Request>) -> Request {
    assert_eq!(requests.len(), 1, "{requests:?}");
    requests.remove(0)
}

/// Opens screen `number` as an admin and answers its first request.
fn open(number: char, answer: Value) -> App {
    let (mut app, _) = App::new(me(Role::Admin));
    let request = only(press(&mut app, KeyCode::Char(number)));
    assert!(app.answer(request, Ok(answer)).is_empty());
    app
}

fn screen(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal.draw(|f| draw(app, f)).unwrap();
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..24 {
        for x in 0..80 {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    assert!(
        !out.chars()
            .any(|c| c != '\n' && (c.is_control() || matches!(c, '\u{202e}' | '\u{200b}'))),
        "unsafe character drawn: {out:?}"
    );
    out
}

fn body(request: &Request) -> (Op, Value) {
    let RequestKind::Mutate { op, body } = &request.kind else {
        panic!("not a change: {request:?}");
    };
    (
        *op,
        serde_json::from_str(body.as_ref().unwrap().as_str()).unwrap(),
    )
}

fn networks(id: Uuid) -> Value {
    json!({ "networks": [{ "id": id.to_string(), "network": "203.0.113.0/24", "reason": HOSTILE,
        "created_at": "2026-12-27T10:00:00+00:00", "expires_at": null }], "next_after": null })
}

fn accounts(id: &str) -> Value {
    json!({ "accounts": [{ "id": id, "name": HOSTILE, "role": "admin", "enabled": true }],
        "next_after": null })
}

fn file_detail(subject: Uuid, addresses: &[Option<&str>]) -> Value {
    let links: Vec<Value> = addresses
        .iter()
        .map(|address| {
            json!({ "subject": Uuid::new_v4().to_string(), "id": "abc", "extension": ".jpg",
                "canonical_name": HOSTILE, "state": "active", "restricted": false,
                "expires_at": null,
                "attribution": address.map(|ip| json!({ "client_ip": ip,
                    "created_at": "2026-12-27T10:00:00Z",
                    "disclosure_until": "2027-01-03T10:00:00Z" })) })
        })
        .collect();
    json!({ "subject": subject.to_string(), "name": "a.jpg", "blocked": false, "stored": true,
        "links": links, "restrictions": [] })
}

fn open_file(app: &mut App, subject: Uuid) -> Vec<Request> {
    let mut find = press(app, KeyCode::Char('/'));
    let link = format!("{}.jpg", "a".repeat(64));
    assert!(app.event(Event::Paste(link)).is_empty());
    find.extend(press(app, KeyCode::Enter));
    app.answer(
        only(find),
        Ok(json!({ "content_subject": subject.to_string() })),
    )
}

#[test]
fn network_add_takes_an_optional_duration_and_removal_keeps_its_target() {
    let id = Uuid::new_v4();
    let mut app = open('3', networks(id));
    assert!(screen(&app).contains("203.0.113.0/24"));

    press(&mut app, KeyCode::Char('n'));
    // A paste lands in the field and neither acts as keys nor sends.
    assert!(
        app.event(Event::Paste("198.51.100.7\nq\n".to_owned()))
            .is_empty()
    );
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Right);
    press(&mut app, KeyCode::Enter);
    type_text(&mut app, "2d");
    let add = only(press(&mut app, KeyCode::Enter));
    assert_eq!(
        body(&add),
        (
            Op::BlockNetwork,
            json!({ "network": "198.51.100.7", "reason": "spam", "duration_seconds": 172_800 })
        )
    );
    // Sent once: keys, Esc included, do nothing until the answer.
    for code in [
        KeyCode::Enter,
        KeyCode::Esc,
        KeyCode::Char('n'),
        KeyCode::Char('1'),
    ] {
        assert!(press(&mut app, code).is_empty());
        assert!(
            matches!(app.dialog, Some(Dialog::Running { .. })),
            "{code:?}"
        );
    }
    assert!(!app.should_quit() && app.screen == Screen::Networks);
    let reload = only(app.answer(add, Ok(json!({}))));
    assert_eq!(reload.kind, RequestKind::Networks { after: None });

    press(&mut app, KeyCode::Char('d'));
    assert!(screen(&app).contains("Remove the block on 203.0.113.0/24"));
    // The list changes under the question; the question does not.
    app.answer(reload, Ok(networks(Uuid::new_v4())));
    let remove = only(press(&mut app, KeyCode::Char('y')));
    assert!(
        matches!(remove.kind, RequestKind::Mutate { op: Op::UnblockNetwork(t), .. } if t == id)
    );
}

#[test]
fn network_links_are_acted_on_through_the_action_flow() {
    let id = Uuid::new_v4();
    let mut app = open('3', networks(id));
    let links = only(press(&mut app, KeyCode::Enter));
    assert_eq!(links.kind, RequestKind::NetworkLinks { network: id });
    app.answer(
        links,
        Ok(
            json!({ "links": [{ "canonical_name": HOSTILE, "id": "abc", "extension": ".jpg",
            "state": "active", "created_at": "2026-12-27T10:00:00Z" }] }),
        ),
    );
    assert!(screen(&app).contains("abc.jpg"));

    press(&mut app, KeyCode::Char('a'));
    assert_eq!(
        app.action.as_ref().unwrap().offered,
        [
            ActionKind::RemoveLink,
            ActionKind::Quarantine,
            ActionKind::Ban
        ]
    );
    press(&mut app, KeyCode::Enter); // remove_link: no target picking
    let preview = only(press(&mut app, KeyCode::Enter));
    let RequestKind::ActionPreview { body } = &preview.kind else {
        panic!("{preview:?}");
    };
    assert_eq!(
        body,
        &json!({ "action": { "type": "remove_link", "network_id": id.to_string() }, "reason": "abuse" })
    );
    let target = Uuid::new_v4();
    app.answer(
        preview,
        Ok(
            json!({ "confirmation": "c", "affected": { "targets": [target.to_string()], "alias_count": 1 },
            "reversible": true, "requires_bulk_consent": true }),
        ),
    );
    assert!(screen(&app).contains("apply bulk 1"));
    assert!(press(&mut app, KeyCode::Char('y')).is_empty());
    press(&mut app, KeyCode::Backspace);
    type_text(&mut app, "apply bulk 1");
    let apply = only(press(&mut app, KeyCode::Enter));
    let after = app.answer(apply, Ok(json!({ "results": [] })));
    let again = after
        .iter()
        .find(|r| r.kind == RequestKind::NetworkLinks { network: id })
        .expect("links reloaded");

    // The block expired meanwhile: back to the list, without asking for the links again.
    let next = only(app.answer(again.clone(), Err(Failure::NotFound)));
    assert_eq!(next.kind, RequestKind::Networks { after: None });
}

#[test]
fn block_this_address_needs_a_disclosed_address_and_fills_the_form() {
    let (mut app, _) = App::new(me(Role::Moderator));
    let subject = Uuid::new_v4();
    let requests = open_file(&mut app, subject);
    app.answer(requests[0].clone(), Ok(file_detail(subject, &[None])));
    press(&mut app, KeyCode::Char('b'));
    assert!(app.dialog.is_none());

    let requests = press(&mut app, KeyCode::Char('r'));
    app.answer(
        requests[0].clone(),
        Ok(file_detail(subject, &[Some("192.0.2.9")])),
    );
    press(&mut app, KeyCode::Char('b'));
    assert!(screen(&app).contains("192.0.2.9"));
    for _ in 0..2 {
        press(&mut app, KeyCode::Enter);
    }
    let add = only(press(&mut app, KeyCode::Enter));
    assert_eq!(
        body(&add).1,
        json!({ "network": "192.0.2.9", "reason": "abuse" })
    );
}

#[test]
fn every_audit_action_has_a_readable_name_and_pages_load() {
    let events: Vec<Value> = AuditAction::ALL
        .iter()
        .enumerate()
        .map(|(seq, action)| {
            json!({ "seq": seq, "occurred_at": "2026-12-27T10:00:00.5+00:00",
                "actor_kind": "system", "actor_name": null, "action": action.as_str(),
                "reason": "abuse", "subject_id": Uuid::new_v4().to_string() })
        })
        .collect();
    let mut app = open('4', json!({ "events": events, "next_before": 7 }));
    for (action, row) in AuditAction::ALL.iter().zip(&app.audit.rows) {
        assert_ne!(row.action.as_str(), action.as_str());
        assert_eq!(row.actor.as_str(), "system");
    }
    assert!(screen(&app).contains("first admin created"));
    assert!(press(&mut app, KeyCode::PageDown).is_empty());
    let page = only(press(&mut app, KeyCode::PageDown));
    assert_eq!(page.kind, RequestKind::Audit { before: Some(7) });
    assert!(press(&mut app, KeyCode::PageDown).is_empty());
    app.answer(
        page,
        Ok(
            json!({ "events": [{ "actor_kind": "staff", "actor_name": HOSTILE,
            "action": HOSTILE }] }),
        ),
    );
    assert_eq!(app.audit.rows.len(), AuditAction::ALL.len() + 1);
    for _ in 0..2 {
        press(&mut app, KeyCode::PageDown);
    }
    screen(&app);
}

#[test]
fn a_purged_file_shows_its_purge_and_only_admins_retry() {
    for role in [Role::Admin, Role::Moderator] {
        let (mut app, _) = App::new(me(role));
        let subject = Uuid::new_v4();
        let requests = open_file(&mut app, subject);
        app.answer(requests[0].clone(), Ok(file_detail(subject, &[])));
        let follow = app.answer(
            requests[1].clone(),
            Ok(json!({ "events": [{ "seq": 1, "action": "content_purge" }] })),
        );
        if role == Role::Moderator {
            assert!(follow.is_empty());
            continue;
        }
        let status = only(follow);
        assert_eq!(status.kind, RequestKind::PurgeStatus { subject });
        app.answer(
            status,
            Ok(json!({ "status": "pending", "initiated_at": "2026-12-27T10:00:00Z" })),
        );
        assert!(screen(&app).contains("Purge: pending"));
        press(&mut app, KeyCode::Char('p'));
        let retry = only(press(&mut app, KeyCode::Char('y')));
        assert!(
            matches!(retry.kind, RequestKind::Mutate { op: Op::RetryPurge(t), .. } if t == subject)
        );
    }

    // Never purged: a 404 keeps the file page.
    let (mut app, _) = App::new(me(Role::Admin));
    let subject = Uuid::new_v4();
    let requests = open_file(&mut app, subject);
    let follow = app.answer(
        requests[1].clone(),
        Ok(json!({ "events": [{ "seq": 1, "action": "content_purge" }] })),
    );
    assert!(app.answer(only(follow), Err(Failure::NotFound)).is_empty());
    assert_eq!(app.screen, Screen::File);
    assert!(app.notice.is_none());
}

fn status_answer() -> Value {
    json!({
        "version": "0.7.0", "counted_at": "2026-12-27T10:00:00+00:00", "healthy": false,
        "malware": null,
        "nsfw": { "mode": "off", "failing_here": 0, "late": false },
        "lists": { "flagged": 1, "unchecked": null, "blocked": 0 },
        "storage": null,
        "jobs": [{ "kind": "scans", "last_success": "2026-12-27T09:00:00+00:00", "running": false,
            "waiting_since": null,
            "last_failure": { "at": "2026-12-27T09:00:00.5+00:00", "failure": HOSTILE } }],
        "components": [{ "name": "database", "state": "ok", "detail": null },
            { "name": "scorer", "state": "failed", "detail": HOSTILE }],
        "settings": [{ "name": "ACCESS_STATUS_SECONDS", "value": "10" }]
    })
}

#[test]
fn status_puts_problems_first_in_words_and_reloads_by_its_setting() {
    let mut app = open('5', status_answer());
    let text = screen(&app);
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle}\n{text}"))
    };
    for problem in [
        "FAILED  scorer",
        "UNHEALTHY  malware or NSFW",
        "UNHEALTHY  malware: no scan policy",
        "FAILING  job scans",
        "UNKNOWN  stored files",
    ] {
        assert!(at(problem) < at("ok      database"), "{problem}\n{text}");
    }
    assert!(at("unchecked unknown") > 0);
    assert!(at("counted at 2026-12-27T10:00:00") > 0);
    for _ in 0..40 {
        press(&mut app, KeyCode::Down);
    }
    for _ in 0..3 {
        press(&mut app, KeyCode::Up);
    }
    let text = screen(&app);
    assert!(text.contains("ACCESS_STATUS_SECONDS = 10"), "{text}");

    assert!(app.needs_tick());
    for _ in 0..9 {
        assert!(app.poll().is_empty());
    }
    let reload = only(app.poll());
    assert_eq!(reload.kind, RequestKind::Status);
    for _ in 0..30 {
        assert!(app.poll().is_empty(), "one at a time");
    }
    let scroll = app.status.scroll;
    app.answer(reload, Ok(status_answer()));
    assert_eq!(app.status.scroll, scroll);

    press(&mut app, KeyCode::Char('1'));
    assert!(!app.needs_tick());
    for _ in 0..30 {
        assert!(app.poll().is_empty(), "only on the Status screen");
    }
}

#[test]
fn creating_an_account_needs_the_password_twice_and_never_shows_it() {
    let mut app = open('6', accounts(&Uuid::new_v4().to_string()));
    screen(&app);
    press(&mut app, KeyCode::Char('n'));
    type_text(&mut app, "bob");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    type_text(&mut app, SECRET);
    press(&mut app, KeyCode::Enter);
    assert!(press(&mut app, KeyCode::Enter).is_empty());
    assert!(screen(&app).contains("passwords do not match"));
    // A pasted password fills the field and does not send it.
    assert!(app.event(Event::Paste(format!("{SECRET}\n"))).is_empty());
    let text = screen(&app);
    assert!(text.contains("*****") && !text.contains(SECRET), "{text}");
    assert!(!format!("{:?}", app.dialog).contains(SECRET));
    let create = only(press(&mut app, KeyCode::Enter));
    assert!(!format!("{create:?}").contains(SECRET));
    assert_eq!(
        body(&create),
        (
            Op::CreateAccount,
            json!({ "name": "bob", "role": "moderator", "password": SECRET })
        )
    );

    // A refusal returns to the form, with the passwords emptied.
    app.answer(
        create,
        Err(Failure::Conflict("account already exists".to_owned())),
    );
    let text = screen(&app);
    assert!(
        text.contains("account already exists") && !text.contains('*'),
        "{text}"
    );
    press(&mut app, KeyCode::Esc);
    assert!(app.dialog.is_none());
}

#[test]
fn account_changes_are_confirmed_and_a_refusal_is_shown() {
    let id = Uuid::new_v4();
    let mut app = open('6', accounts(&id.to_string()));
    press(&mut app, KeyCode::Char('e'));
    assert!(screen(&app).contains("Disable account evil"));
    assert!(press(&mut app, KeyCode::Enter).is_empty());
    let disable = only(press(&mut app, KeyCode::Char('y')));
    assert_eq!(
        body(&disable),
        (Op::UpdateAccount(id), json!({ "enabled": false }))
    );
    let reload = app.answer(
        disable,
        Err(Failure::Conflict(
            "cannot disable or demote the last enabled administrator".to_owned(),
        )),
    );
    assert_eq!(reload.len(), 1);
    assert!(screen(&app).contains("last enabled"));
    press(&mut app, KeyCode::Enter);

    press(&mut app, KeyCode::Char('o'));
    assert!(screen(&app).contains("from admin to moderator"));
    let role = only(press(&mut app, KeyCode::Char('y')));
    assert_eq!(body(&role).1, json!({ "role": "moderator" }));
    app.answer(role, Ok(json!({})));

    press(&mut app, KeyCode::Char('p'));
    type_text(&mut app, SECRET);
    press(&mut app, KeyCode::Enter);
    type_text(&mut app, SECRET);
    assert!(press(&mut app, KeyCode::Enter).is_empty());
    assert!(screen(&app).contains("Set a new password for evil"));
    assert!(!format!("{:?}", app.dialog).contains(SECRET));
    let reset = only(press(&mut app, KeyCode::Char('y')));
    assert_eq!(body(&reset).1, json!({ "password": SECRET }));
}

#[test]
fn changing_the_own_account_signs_in_again() {
    let (mut app, _) = App::new(me(Role::Admin));
    let own = app.me.account_id.clone();
    let list = only(press(&mut app, KeyCode::Char('6')));
    app.answer(list, Ok(accounts(&own)));
    press(&mut app, KeyCode::Char('o'));
    assert!(screen(&app).contains("sign in again"));
    let role = only(press(&mut app, KeyCode::Char('y')));
    assert!(app.answer(role, Ok(json!({}))).is_empty());
    assert!(app.reauth.is_some() && app.accounts.rows.is_empty());
}

#[test]
fn a_lost_answer_is_reported_and_nothing_is_repeated() {
    let mut app = open('7', json!({ "tokens": [], "next_after": null }));
    press(&mut app, KeyCode::Char('n'));
    type_text(&mut app, "ci");
    let issue = only(press(&mut app, KeyCode::Enter));
    let after = only(app.answer(issue, Err(Failure::Unknown)));
    assert_eq!(after.kind, RequestKind::Tokens { after: None });
    let text = screen(&app);
    assert!(text.contains("A token may exist"), "{text}");
    // Also when the reload fails, the warning stays.
    app.answer(after, Err(Failure::Offline));
    assert!(screen(&app).contains("A token may exist"));
    press(&mut app, KeyCode::Esc);
    assert!(app.dialog.is_none());

    // The session ends while the answer is outstanding: said after signing in again.
    press(&mut app, KeyCode::Char('n'));
    type_text(&mut app, "ci");
    let issue = only(press(&mut app, KeyCode::Enter));
    let list = only(press_reload_behind_dialog(&mut app));
    app.answer(list, Err(Failure::Unauthenticated));
    assert!(app.answer(issue, Ok(json!({ "token": SECRET }))).is_empty());
    assert!(app.dialog.is_none());
    type_text(&mut app, "pw");
    let login = only(press(&mut app, KeyCode::Enter));
    app.answer(login, Ok(json!({ "role": "admin" })));
    assert!(screen(&app).contains("A token may exist"));
}

/// A list load that is still on its way while a dialog is open.
fn press_reload_behind_dialog(app: &mut App) -> Vec<Request> {
    vec![app.issue(RequestKind::Tokens { after: None })]
}

#[test]
fn a_new_token_is_shown_once_hidden_from_debug_and_closing_asks() {
    let id = Uuid::new_v4();
    let mut app = open(
        '7',
        json!({ "tokens": [{ "id": id.to_string(), "name": HOSTILE, "scope": "fetch",
            "created_at": "2026-12-27T10:00:00Z", "revoked_at": null }], "next_after": null }),
    );
    screen(&app);
    press(&mut app, KeyCode::Char('n'));
    type_text(&mut app, "ci");
    let issue = only(press(&mut app, KeyCode::Enter));
    assert_eq!(body(&issue), (Op::IssueToken, json!({ "name": "ci" })));
    app.answer(
        issue,
        Ok(json!({ "id": Uuid::new_v4().to_string(), "name": "ci", "token": SECRET })),
    );
    assert!(screen(&app).contains(SECRET));
    assert!(!format!("{:?}", app.dialog).contains(SECRET));

    assert!(app.event(Event::Paste("y".to_owned())).is_empty());
    for code in [KeyCode::Char('q'), KeyCode::Char('y'), KeyCode::Esc] {
        press(&mut app, code);
        assert!(matches!(app.dialog, Some(Dialog::Token(_))));
    }
    assert!(!app.should_quit());
    assert!(screen(&app).contains("Close?"));
    press(&mut app, KeyCode::Char('n'));
    assert!(screen(&app).contains(SECRET));
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('y'));
    assert!(app.dialog.is_none());
    assert!(!screen(&app).contains(SECRET));

    press(&mut app, KeyCode::Char('d'));
    assert!(screen(&app).contains("Revoke token evil"));
    let revoke = only(press(&mut app, KeyCode::Char('y')));
    assert!(matches!(revoke.kind, RequestKind::Mutate { op: Op::RevokeToken(t), .. } if t == id));
}

fn sign_in_again(app: &mut App) {
    type_text(app, "pw");
    let login = only(press(app, KeyCode::Enter));
    app.answer(login, Ok(json!({ "role": "admin" })));
}

/// The change may have ended the session itself, so the reload after it is refused.
#[test]
fn an_unknown_result_survives_the_session_ending_on_the_reload() {
    let (mut app, _) = App::new(me(Role::Admin));
    let own = app.me.account_id.clone();
    let list = only(press(&mut app, KeyCode::Char('6')));
    app.answer(list, Ok(accounts(&own)));
    press(&mut app, KeyCode::Char('p'));
    type_text(&mut app, SECRET);
    press(&mut app, KeyCode::Enter);
    type_text(&mut app, SECRET);
    press(&mut app, KeyCode::Enter);
    let reset = only(press(&mut app, KeyCode::Char('y')));
    let reload = only(app.answer(reset, Err(Failure::Unknown)));
    app.answer(reload, Err(Failure::Unauthenticated));
    assert!(screen(&app).contains("try the new password"));
    // A wrong password does not take the hint away.
    type_text(&mut app, "old");
    let login = only(press(&mut app, KeyCode::Enter));
    app.answer(login, Err(Failure::Unauthenticated));
    assert!(screen(&app).contains("try the new password"));
    sign_in_again(&mut app);
    assert!(screen(&app).contains("The account may have changed"));

    let mut app = open('7', json!({ "tokens": [], "next_after": null }));
    press(&mut app, KeyCode::Char('n'));
    type_text(&mut app, "ci");
    let issue = only(press(&mut app, KeyCode::Enter));
    let reload = only(app.answer(issue, Err(Failure::Unknown)));
    app.answer(reload, Err(Failure::Unauthenticated));
    assert!(!screen(&app).contains("try the new password"));
    sign_in_again(&mut app);
    assert!(screen(&app).contains("A token may exist"));
}

fn ctrl_c(app: &mut App) {
    app.event(Event::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::CONTROL,
    )));
    assert!(app.should_quit(), "quitting stays immediate");
}

fn issue_token(app: &mut App) -> Request {
    press(app, KeyCode::Char('n'));
    type_text(app, "secretname");
    only(press(app, KeyCode::Enter))
}

fn no_tokens() -> Value {
    json!({ "tokens": [], "next_after": null })
}

/// An admin with a ban on one file sent and not answered.
fn ban_running() -> (App, Request) {
    let (mut app, requests) = App::new(me(Role::Admin));
    let subject = Uuid::new_v4().to_string();
    app.answer(
        requests[0].clone(),
        Ok(json!({ "files": [{ "subject": subject, "name": "private.jpg" }], "next_after": null })),
    );
    press(&mut app, KeyCode::Char('a'));
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    let preview = only(press(&mut app, KeyCode::Enter));
    app.answer(
        preview,
        Ok(
            json!({ "confirmation": "c", "affected": { "targets": [subject], "alias_count": 1 },
            "reversible": true, "requires_bulk_consent": false }),
        ),
    );
    let apply = only(press(&mut app, KeyCode::Char('y')));
    (app, apply)
}

#[test]
fn quitting_with_a_change_in_flight_names_it_without_private_data() {
    let mut app = open('7', no_tokens());
    assert!(app.unfinished().is_none());
    let issue = issue_token(&mut app);
    ctrl_c(&mut app);
    let said = app.unfinished().expect("warning");
    assert!(said.contains("A token may exist"), "{said}");
    assert!(
        !said.contains("secretname") && !said.contains("alice"),
        "{said}"
    );
    app.answer(issue, Err(Failure::Offline));
    assert!(app.unfinished().is_none(), "nothing was sent");

    // Unknown, and the notice not yet read.
    let mut app = open('7', no_tokens());
    let issue = issue_token(&mut app);
    app.answer(issue, Err(Failure::Unknown));
    assert!(app.unfinished().unwrap().contains("A token may exist"));
    press(&mut app, KeyCode::Esc);
    assert!(app.unfinished().is_none());

    let (mut app, apply) = ban_running();
    ctrl_c(&mut app);
    let said = app.unfinished().expect("warning");
    assert!(said.contains("ban") && !said.contains("private"), "{said}");
    app.answer(apply, Ok(json!({ "results": [] })));
    assert!(app.unfinished().is_none());
}

#[test]
fn an_unfinished_action_survives_signing_in_again() {
    // The session ends while the action runs, or on the reload after an unknown result.
    for unknown in [false, true] {
        let (mut app, apply) = ban_running();
        let next = if unknown {
            app.answer(apply, Err(Failure::Unknown)).remove(0)
        } else {
            app.issue(RequestKind::Me)
        };
        app.answer(next, Err(Failure::Unauthenticated));
        assert!(app.unfinished().expect("at the prompt").contains("ban"));
        sign_in_again(&mut app);
        assert!(screen(&app).contains("Unknown result: the ban action"));
        assert!(app.unfinished().is_some(), "until the notice is closed");
    }
    // A refused action did not happen.
    let (mut app, apply) = ban_running();
    app.answer(apply, Err(Failure::Unauthenticated));
    assert!(app.unfinished().is_none());
    sign_in_again(&mut app);
    assert!(app.dialog.is_none());
}

#[test]
fn a_503_to_a_confirmed_action_is_unknown_and_reloads() {
    let (mut app, apply) = ban_running();
    let busy = Failure::Wait("service unavailable".to_owned(), Some(4), true);
    let reload = app.answer(apply, Err(busy.clone()));
    assert!(!reload.is_empty());
    assert!(matches!(
        app.action.as_ref().map(|f| &f.state),
        Some(action::State::Unknown)
    ));
    let text = screen(&app);
    assert!(text.contains("service unavailable (wait 4 s)"), "{text}");
    assert!(!text.contains("connection dropped"), "{text}");

    // On the preview step nothing was asked to change: a plain refusal.
    let (mut app, apply) = ban_running();
    app.answer(apply, Err(Failure::Conflict("stale".to_owned())));
    let preview = app.action.as_ref().unwrap().request_id.unwrap();
    let request = Request {
        id: preview,
        kind: RequestKind::ActionPreview { body: json!({}) },
    };
    assert!(app.answer(request, Err(busy)).is_empty());
    assert!(matches!(
        app.action.as_ref().map(|f| &f.state),
        Some(action::State::Choose)
    ));
}

#[test]
fn a_refused_or_unavailable_change_is_worded_by_status() {
    let cases = [
        // 429 from a proxy with its own body: refused, the form stays.
        (
            Failure::Wait("slow down".to_owned(), Some(3), false),
            "slow down (wait 3 s)",
            true,
            false,
        ),
        // 503: it may have happened.
        (
            Failure::Wait("too many requests".to_owned(), None, true),
            "Unknown result",
            false,
            false,
        ),
        (
            Failure::Forbidden,
            "Your account may not do this",
            false,
            true,
        ),
    ];
    for (failure, shown, keeps_form, asks_role) in cases {
        let mut app = open('7', no_tokens());
        let issue = issue_token(&mut app);
        let follow = app.answer(issue, Err(failure.clone()));
        let text = screen(&app);
        assert!(text.contains(shown), "{failure:?}: {text}");
        let form = matches!(app.dialog, Some(Dialog::Form(_)));
        assert_eq!(form, keeps_form, "{failure:?}");
        // A kept form sends nothing; otherwise the list is reloaded or the role asked for.
        assert_eq!(follow.is_empty(), keeps_form, "{failure:?}");
        assert_eq!(follow.iter().any(|r| r.kind == RequestKind::Me), asks_role);
    }
}

#[test]
fn a_token_shown_when_the_session_ends_is_warned_about() {
    let mut app = open('7', no_tokens());
    let issue = issue_token(&mut app);
    let reload = only(app.answer(issue, Ok(json!({ "name": "ci", "token": SECRET }))));
    assert!(screen(&app).contains("Ctrl-C quits and does not copy"));
    app.answer(reload, Err(Failure::Unauthenticated));
    sign_in_again(&mut app);
    assert!(screen(&app).contains("A token may exist"));
}

#[test]
fn the_sign_in_password_does_not_grow_its_buffer() {
    let mut app = open('7', no_tokens());
    let request = app.issue(RequestKind::Me);
    app.answer(request, Err(Failure::Unauthenticated));
    let capacity = app.reauth.as_ref().unwrap().password.capacity();
    assert!(capacity >= 1024);
    type_text(&mut app, &"x".repeat(1100));
    let password = &app.reauth.as_ref().unwrap().password;
    assert_eq!((password.len(), password.capacity()), (1024, capacity));
}

#[test]
fn help_leaves_admin_keys_out_for_moderators() {
    for role in [Role::Admin, Role::Moderator] {
        let (mut app, _) = App::new(me(role));
        press(&mut app, KeyCode::Char('?'));
        let text = screen(&app);
        let admin = role == Role::Admin;
        for key in ["e/o/p accounts", "retry", "1..7"] {
            assert_eq!(text.contains(key), admin, "{key}: {text}");
        }
        assert!(text.contains("block"), "{text}");
    }
}

#[test]
fn a_list_dropped_by_opening_a_file_is_loaded_on_return() {
    let id = Uuid::new_v4();
    let mut app = open('3', networks(id));
    let links = only(press(&mut app, KeyCode::Enter));
    open_file(&mut app, Uuid::new_v4());
    app.answer(links, Ok(json!({ "links": [] })));
    let again = only(press(&mut app, KeyCode::Esc));
    assert_eq!(again.kind, RequestKind::NetworkLinks { network: id });
    // A loaded list is not asked for again.
    app.answer(again, Ok(json!({ "links": [] })));
    open_file(&mut app, Uuid::new_v4());
    assert!(press(&mut app, KeyCode::Esc).is_empty());
}

#[test]
fn the_network_form_lines_up() {
    let mut app = open('3', networks(Uuid::new_v4()));
    press(&mut app, KeyCode::Char('n'));
    for _ in 0..2 {
        press(&mut app, KeyCode::Enter);
    }
    type_text(&mut app, "30d");
    let text = screen(&app);
    let column = |needle: &str| {
        text.lines()
            .find_map(|l| l.find(needle).map(|at| l[..at].chars().count()))
            .unwrap_or_else(|| panic!("{needle}: {text}"))
    };
    assert_eq!(column("30d_"), column("< abuse >"));
    assert!(text.contains("Empty duration = permanent"), "{text}");
}

#[test]
fn a_role_check_that_changes_nothing_keeps_a_moderators_form() {
    let (mut app, _) = App::new(me(Role::Moderator));
    let subject = Uuid::new_v4();
    let requests = open_file(&mut app, subject);
    app.answer(
        requests[0].clone(),
        Ok(file_detail(subject, &[Some("192.0.2.9")])),
    );
    let check = app.issue(RequestKind::Me);
    press(&mut app, KeyCode::Char('b'));
    app.answer(
        check,
        Ok(
            json!({ "account_id": app.me.account_id.clone(), "name": "alice",
            "role": "moderator", "version": "0.7.0" }),
        ),
    );
    assert!(app.dialog.is_some());
}

#[test]
fn a_long_link_keeps_its_state_and_expiry_on_the_file_page_at_80_columns() {
    let subject = Uuid::new_v4();
    let (mut app, _) = App::new(me(Role::Admin));
    let requests = open_file(&mut app, subject);
    let mut detail = file_detail(subject, &[None]);
    detail["links"][0]["id"] = json!("a".repeat(64));
    detail["links"][0]["canonical_name"] = json!("holiday.jpg");
    detail["links"][0]["expires_at"] = json!("2027-12-27T03:02:13Z");
    assert!(app.answer(requests[0].clone(), Ok(detail)).is_empty());
    let shown = screen(&app);
    assert!(shown.contains("active"), "{shown}");
    assert!(shown.contains("2027-12-27"), "{shown}");
}

#[test]
fn the_list_says_why_a_file_is_listed_in_full_at_80_columns() {
    let (mut app, requests) = App::new(me(Role::Admin));
    let row = |name: &str, block: Value, unchecked: Value| {
        json!({ "subject": Uuid::new_v4().to_string(), "name": name, "blocked": false,
            "stored": true, "link_count": 1, "restriction_count": 0, "block": block,
            "unchecked": unchecked })
    };
    let page = json!({ "next_after": null, "files": [
        row("a.png", json!({ "kind": "quarantine", "source": "manual", "created_at": "x" }),
            json!([])),
        row("b.png", Value::Null, json!([{ "check": "nsfw", "failure": "unsupported" }])),
    ] });
    app.answer(requests[0].clone(), Ok(page));
    let shown = screen(&app);
    assert!(shown.contains("blocked: quarantine (manual)"), "{shown}");
    assert!(shown.contains("not checked: nsfw unsupported"), "{shown}");
}

#[test]
fn list_columns_show_the_date_of_a_server_time_not_its_tail() {
    let at = "2026-12-27T10:11:12.361091+00:00";
    let id = Uuid::new_v4();
    let tokens = open(
        '7',
        json!({ "tokens": [{ "id": id.to_string(), "name": "ci", "scope": "fetch",
            "created_at": at, "revoked_at": null }], "next_after": null }),
    );
    assert!(
        screen(&tokens).contains("2026-12-27T10:11"),
        "{}",
        screen(&tokens)
    );

    let mut app = open(
        '3',
        json!({ "networks": [{ "id": id.to_string(), "network": "203.0.113.0/24",
            "reason": "policy_violation", "created_at": at, "expires_at": at }],
            "next_after": null }),
    );
    assert!(
        screen(&app).contains("2026-12-27T10:11"),
        "{}",
        screen(&app)
    );
    let links = only(press(&mut app, KeyCode::Enter));
    app.answer(
        links,
        Ok(
            json!({ "links": [{ "id": "abc", "extension": ".txt", "canonical_name": "a.txt",
            "state": "active", "created_at": at }] }),
        ),
    );
    assert!(
        screen(&app).contains("2026-12-27T10:11"),
        "{}",
        screen(&app)
    );
}

#[test]
fn a_check_that_is_off_is_not_a_problem() {
    let status = |healthy: Value, malware: Value| {
        let app = open(
            '5',
            json!({ "healthy": healthy, "components": [], "malware": malware, "nsfw": null,
                "jobs": [], "storage": null, "lists": {}, "settings": [] }),
        );
        screen(&app)
    };
    let off = status(json!(true), json!({ "virus": false }));
    assert!(off.contains("nsfw: off"), "{off}");
    assert!(!off.contains("UNKNOWN  NSFW"), "{off}");
    // With no malware policy at all the server says unhealthy: say why.
    let none = status(json!(false), Value::Null);
    assert!(
        none.contains("UNHEALTHY  malware: no scan policy"),
        "{none}"
    );
    let unread = status(Value::Null, Value::Null);
    assert!(unread.contains("UNKNOWN  NSFW coverage"), "{unread}");
    assert!(unread.contains("UNKNOWN  malware coverage"), "{unread}");
}
