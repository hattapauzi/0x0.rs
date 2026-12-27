//! Networks, audit, status, accounts and tokens, driven by keys and answers as `mod.rs` does.

use ratatui::{Terminal, backend::TestBackend};
use serde_json::{Value, json};
use uuid::Uuid;
use zero_host::staff::{AuditAction, impact::ActionKind};

use super::{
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
    type_text(app, &format!("{}.jpg", "a".repeat(64)));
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
        "UNKNOWN  malware coverage",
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
