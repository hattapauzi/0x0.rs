mod support;

use support::replica::*;

use std::{net::SocketAddr, time::Duration};

use serde_json::json;
use sqlx::{Connection, PgPool};
use tokio::time::sleep;
use uuid::Uuid;

async fn ban_network(addr: SocketAddr, session: &Session) -> String {
    let (status, ban) = send(
        addr,
        session,
        "POST",
        "/api/v1/networks",
        &json!({ "network": "198.51.100.0/24" }),
    )
    .await;
    assert_eq!(status, 201, "{ban}");
    ban["id"].as_str().unwrap().to_owned()
}

#[sqlx::test]
async fn impact_changes(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    let mod_id = create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    // A new alias widens a digest action.
    let first = site.publish(b"impact-alias", "a.txt").await;
    let action = json!({ "type": "ban", "subjects": [site.content_subject(&first).await] });
    let impact = previewed(addr, &moderator, &action).await;
    assert_eq!(impact["affected"]["alias_count"], 1);
    site.publish(b"impact-alias", "b.txt").await;
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.blocked_payloads().await, 0);
    let fresh = previewed(addr, &moderator, &action).await;
    assert_eq!(fresh["affected"]["alias_count"], 2);
    assert_eq!(fresh["scope"], "digest");
    assert_eq!(fresh["future_uploads"], "identical_bytes_blocked");

    // A restriction added after preview changes the impact.
    let quarantine =
        json!({ "type": "quarantine", "subjects": [site.content_subject(&first).await] });
    let pending = previewed(addr, &moderator, &quarantine).await;
    let (status, body) = apply(addr, &moderator, &action, "abuse", &fresh, false).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = apply(addr, &moderator, &quarantine, "abuse", &pending, false).await;
    assert_eq!(status, 409, "{body}");

    // A link that expires after preview changes the impact.
    let expiring = site.publish(b"impact-expiry", "e.txt").await;
    let remove = json!({ "type": "remove_link", "subjects": [site.link_subject(&expiring).await] });
    let impact = previewed(addr, &moderator, &remove).await;
    assert_eq!(impact["rename_bypass"], true);
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(&expiring.id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(addr, &moderator, &remove, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.restricted_links().await, 0);

    // Attribution that expires, or arrives, changes a network selection: never widen or shrink.
    let one = site.publish(b"impact-net-one", "one.txt").await;
    let two = site.publish(b"impact-net-two", "two.txt").await;
    let three = site.publish(b"impact-net-three", "three.txt").await;
    site.attribute(&one.id, 0).await;
    site.attribute(&two.id, 0).await;
    let network = ban_network(addr, &moderator).await;
    let bulk = json!({ "type": "remove_link", "network_id": network });

    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["alias_count"], 2);
    assert_eq!(impact["requires_bulk_consent"], true);
    site.attribute(&two.id, 8).await;
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 409, "{body}");

    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["alias_count"], 1);
    site.attribute(&three.id, 0).await;
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.restricted_links().await, 0);

    // A disabled actor cannot apply what it previewed.
    let impact = previewed(addr, &moderator, &bulk).await;
    let (status, body) = send(
        addr,
        &admin,
        "PATCH",
        &format!("/api/v1/accounts/{mod_id}"),
        &json!({ "enabled": false }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(site.restricted_links().await, 0);
}

#[sqlx::test]
async fn confirmation_scope(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;
    let other_session = login(addr, "mod1").await;

    let first = site.publish(b"scope-one", "one.txt").await;
    let second = site.publish(b"scope-two", "two.txt").await;
    let third = site.publish(b"scope-three", "three.txt").await;
    let one = site.link_subject(&first).await;
    let two = site.link_subject(&second).await;
    let action = json!({ "type": "remove_link", "subjects": [one] });
    let impact = previewed(addr, &moderator, &action).await;
    assert_eq!(impact["requires_bulk_consent"], false);
    assert_eq!(impact["permanent"], true);
    assert_eq!(impact["reversible"], true);

    // Another account, another session of the same account, a changed reason and a changed
    // target are all rejected without consuming the confirmation.
    for (session, sent, reason) in [
        (&admin, action.clone(), "abuse"),
        (&other_session, action.clone(), "abuse"),
        (&moderator, action.clone(), "spam"),
        (
            &moderator,
            json!({ "type": "remove_link", "subjects": [two] }),
            "abuse",
        ),
        (
            &moderator,
            json!({ "type": "ban", "subjects": [one] }),
            "abuse",
        ),
    ] {
        let (status, body) = apply(addr, session, &sent, reason, &impact, false).await;
        assert_eq!(status, 409, "{sent} {reason}: {body}");
    }
    assert_eq!(site.restricted_links().await, 0);
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["link_restricted"], true);
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 409, "replay: {body}");
    // Clients read this as "may have been applied": the dashboard matches the words.
    assert_eq!(
        body["error"],
        "confirmation was already used or is not known any more"
    );

    // Multi-target selections need explicit consent.
    let bulk = json!({ "type": "ban", "subjects": [two, site.link_subject(&third).await] });
    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["requires_bulk_consent"], true);
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, false).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(site.blocked_payloads().await, 0);
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"].as_array().unwrap().len(), 2);
    assert_eq!(site.blocked_payloads().await, 2);

    // Expired confirmations are rejected.
    let action = json!({ "type": "remove_link", "subjects": [two] });
    let impact = previewed(addr, &moderator, &action).await;
    sqlx::query(
        "UPDATE fhost.action_confirmations
         SET created_at = created_at - interval '301 seconds',
             expires_at = expires_at - interval '301 seconds'
         WHERE consumed_at IS NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(addr, &moderator, &action, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"], "confirmation is stale; preview again");

    // Malformed, unknown and oversized requests.
    let many: Vec<String> = (0..101).map(|_| Uuid::new_v4().to_string()).collect();
    for (action, expected) in [
        (json!({ "type": "ban", "subjects": many }), 422),
        (json!({ "type": "ban", "subjects": [] }), 422),
        (
            json!({ "type": "ban", "subjects": [Uuid::new_v4().to_string()] }),
            404,
        ),
        (json!({ "type": "shred", "subjects": [two] }), 400),
        (
            json!({ "type": "ban", "subjects": [two], "extra": true }),
            400,
        ),
        (json!({ "type": "ban" }), 422),
        (
            json!({ "type": "ban", "subjects": [two], "hold_seconds": 60 }),
            422,
        ),
        (json!({ "type": "set_hold", "subjects": [two] }), 422),
        (
            json!({ "type": "set_hold", "network_id": Uuid::new_v4().to_string(), "hold_seconds": 60 }),
            422,
        ),
    ] {
        let (status, body) = preview(addr, &moderator, &action, "abuse").await;
        assert_eq!(status, expected, "{action}: {body}");
    }
    let (status, body) = preview(addr, &moderator, &action, "free text").await;
    assert_eq!(status, 422, "{body}");
    let body = json!({ "action": action, "reason": "abuse" }).to_string();
    let (status, _) = raw(
        addr,
        "POST",
        "/api/v1/actions/preview",
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &moderator.cookie),
        ],
        &body,
    )
    .await;
    assert_eq!(status, 403, "missing CSRF");

    // A network selection larger than one batch is bounded and says so.
    sqlx::query(
        "WITH p AS (
             INSERT INTO fhost.payloads (digest)
             SELECT sha256(convert_to('bulk' || i, 'UTF8')) FROM generate_series(1, 101) i
             RETURNING digest
         ), l AS (
             INSERT INTO fhost.links (id, digest, canonical_name, extension, state)
             SELECT 'bulk-' || row_number() OVER (), digest, 'bulk', '.txt', 'active' FROM p
             RETURNING id
         )
         INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
         SELECT id, '198.51.100.9'::inet, clock_timestamp(), clock_timestamp() + interval '7 days'
         FROM l",
    )
    .execute(&pool)
    .await
    .unwrap();
    let network = ban_network(addr, &moderator).await;
    let bulk = json!({ "type": "remove_link", "network_id": network });
    let before = site.restricted_links().await;
    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["targets"].as_array().unwrap().len(), 100);
    assert_eq!(impact["affected"]["more"], true);
    let (status, body) = apply(addr, &moderator, &bulk, "abuse", &impact, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(site.restricted_links().await, before + 100);
    let impact = previewed(addr, &moderator, &bulk).await;
    assert_eq!(impact["affected"]["targets"].as_array().unwrap().len(), 1);
    assert_eq!(impact["affected"]["more"], false);

    let stored: Vec<String> =
        sqlx::query_scalar("SELECT operation || reason FROM fhost.action_confirmations")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(!stored.is_empty());
    assert!(stored.iter().all(|s| !s.contains("198.51.100")));
}

#[sqlx::test]
async fn expiry_is_decided_after_locks(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    let link = site.publish(b"slow-lock", "slow.txt").await;
    let action = json!({ "type": "ban", "subjects": [site.content_subject(&link).await] });
    let impact = previewed(addr, &admin, &action).await;

    let mut blocker = support::session(&pool).await;
    let mut held = blocker.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM fhost.payloads FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE fhost.action_confirmations
         SET expires_at = clock_timestamp() + interval '3 seconds'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let expired = "SELECT expires_at <= clock_timestamp() FROM fhost.action_confirmations";

    let release = async {
        support::wait_for_blocker(&pool, pid).await;
        let early: bool = sqlx::query_scalar(expired).fetch_one(&pool).await.unwrap();
        assert!(!early, "apply must start waiting before the deadline");
        while !sqlx::query_scalar::<_, bool>(expired)
            .fetch_one(&pool)
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(50)).await;
        }
        held.rollback().await.unwrap();
    };
    let ((status, body), ()) = tokio::join!(
        apply(addr, &admin, &action, "abuse", &impact, false),
        release
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(site.blocked_payloads().await, 0);
    let consumed: bool =
        sqlx::query_scalar("SELECT consumed_at IS NOT NULL FROM fhost.action_confirmations")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!consumed);
}

#[sqlx::test]
async fn inspection_privacy(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    let fresh = site.publish(b"inspect-secret", "fresh.txt").await;
    let stale = site.publish(b"inspect-secret", "stale.txt").await;
    site.publish(b"inspect-other", "other.txt").await;
    site.attribute(&fresh.id, 0).await;
    site.attribute(&stale.id, 8).await;
    let content = site.content_subject(&fresh).await;
    let (digest, key, generation): (String, String, String) = sqlx::query_as(
        "SELECT encode(g.digest, 'hex'), g.storage_key, g.generation::text
         FROM fhost.payloads p JOIN fhost.generations g USING (digest, generation)
         WHERE p.subject_id = $1::uuid",
    )
    .bind(&content)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut seen = String::new();

    // Bounded keyset pagination.
    let (status, page) = get(addr, &moderator, "/api/v1/files?limit=1").await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["files"].as_array().unwrap().len(), 1);
    let next = page["next_after"].as_str().unwrap().to_owned();
    let (status, rest) = get(addr, &moderator, &format!("/api/v1/files?after={next}")).await;
    assert_eq!(status, 200);
    assert_eq!(rest["files"].as_array().unwrap().len(), 1);
    assert!(rest["next_after"].is_null());
    seen.push_str(&page.to_string());
    seen.push_str(&rest.to_string());

    // Expired attribution is masked, and disclosing the rest is audited.
    let (status, detail) = get(addr, &moderator, &format!("/api/v1/files/{content}")).await;
    assert_eq!(status, 200, "{detail}");
    let links = detail["links"].as_array().unwrap();
    assert_eq!(links.len(), 2);
    for link in links {
        if link["id"] == fresh.id.as_str() {
            assert_eq!(link["attribution"]["client_ip"], "198.51.100.7");
        } else {
            assert!(link["attribution"].is_null(), "{link}");
        }
    }
    seen.push_str(&detail.to_string());
    let reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit
         WHERE action = 'attribution_read' AND subject_id = $1::uuid",
    )
    .bind(&content)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reads, 1);
    // A link subject resolves to the same content, and links are paginated.
    let subject = site.link_subject(&stale).await;
    let (status, paged) = get(
        addr,
        &moderator,
        &format!("/api/v1/files/{subject}?limit=1"),
    )
    .await;
    assert_eq!(status, 200, "{paged}");
    assert_eq!(paged["subject"], content.as_str());
    assert_eq!(paged["links"].as_array().unwrap().len(), 1);
    assert!(paged["next_after"].is_string());

    // Audit is filtered by role.
    let (status, mine) = get(addr, &moderator, "/api/v1/audit").await;
    assert_eq!(status, 200, "{mine}");
    let actions: Vec<&str> = mine["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"attribution_read"));
    assert!(!actions.contains(&"account_create"), "{actions:?}");
    assert!(!actions.contains(&"staff_bootstrap"), "{actions:?}");
    let (status, all) = get(addr, &admin, "/api/v1/audit").await;
    assert_eq!(status, 200);
    assert!(all.to_string().contains("account_create"));
    let (status, one) = get(addr, &admin, "/api/v1/audit?limit=1").await;
    assert_eq!(status, 200);
    assert_eq!(one["events"].as_array().unwrap().len(), 1);
    let before = one["next_before"].as_i64().unwrap();
    let (status, older) = get(
        addr,
        &admin,
        &format!("/api/v1/audit?limit=1&before={before}"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(older["events"][0]["seq"].as_i64().unwrap() < before);
    let (status, only) = get(addr, &admin, &format!("/api/v1/audit?subject={content}")).await;
    assert_eq!(status, 200);
    assert!(!only["events"].as_array().unwrap().is_empty());
    assert!(
        only["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["subject_id"] == content.as_str())
    );
    seen.push_str(&all.to_string());

    for secret in [&digest, &key, &generation] {
        assert!(
            !seen.contains(secret.as_str()),
            "leaked internal identifier"
        );
    }
    assert!(!seen.contains("password"));

    for path in [
        "/api/v1/files?limit=101",
        "/api/v1/files?digest=00",
        "/api/v1/audit?limit=0",
        "/api/v1/audit?action=account_create",
    ] {
        let (status, _) = get(addr, &admin, path).await;
        assert_eq!(status, 400, "{path}");
    }
    let (status, _) = get(addr, &admin, &format!("/api/v1/files/{}", Uuid::new_v4())).await;
    assert_eq!(status, 404);
    for path in ["/api/v1/files", "/api/v1/audit"] {
        let (status, _) = raw(addr, "GET", path, &[("Host", HOST)], "").await;
        assert_eq!(status, 401, "{path}");
        let (status, _) = raw(replica.public, "GET", path, &[("Host", HOST)], "").await;
        assert_eq!(status, 404, "public {path}");
    }
}

#[sqlx::test]
async fn replicas_and_atomic_batches(pool: PgPool) {
    let site = Site::new(&pool).await;
    let a = site.replica().await;
    let b = site.replica().await;
    let admin = login(a.admin, "admin").await;

    let first = site.publish(b"atomic-one", "one.txt").await;
    let second = site.publish(b"atomic-two", "two.txt").await;
    let subjects = [
        site.content_subject(&first).await,
        site.content_subject(&second).await,
    ];
    let action = json!({ "type": "quarantine", "subjects": subjects, "hold_seconds": 3600 });
    let impact = previewed(a.admin, &admin, &action).await;
    let hold = impact["deadlines"]["hold_until"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        impact["irreversible"]
            .to_string()
            .contains("only_an_admin_can_end_the_hold_early")
    );

    // Fail the audit insert of whichever target the batch processes second.
    let last: Uuid =
        sqlx::query_scalar("SELECT subject_id FROM fhost.payloads ORDER BY digest DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.fail_audit() RETURNS trigger AS $$
         BEGIN
             IF NEW.subject_id = '{last}' THEN RAISE EXCEPTION 'injected'; END IF;
             RETURN NEW;
         END $$ LANGUAGE plpgsql;
         CREATE TRIGGER fail_audit BEFORE INSERT ON fhost.staff_audit
             FOR EACH ROW EXECUTE FUNCTION public.fail_audit();"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(b.admin, &admin, &action, "abuse", &impact, true).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(site.blocked_payloads().await, 0, "partial batch committed");
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.generations WHERE hold_until IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(held, 0);
    sqlx::raw_sql("DROP TRIGGER fail_audit ON fhost.staff_audit")
        .execute(&pool)
        .await
        .unwrap();

    // The confirmation survived the rollback and works on the other replica.
    let (status, body) = apply(b.admin, &admin, &action, "abuse", &impact, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(site.blocked_payloads().await, 2);
    for result in body["results"].as_array().unwrap() {
        assert_eq!(result["hold_until"].as_str().unwrap(), hold);
    }
    let (status, _) = apply(a.admin, &admin, &action, "abuse", &impact, true).await;
    assert_eq!(status, 409, "replay on another replica");

    // Restoring a batch verifies every generation outside SQL locks, then lifts atomically.
    let restrictions: Vec<String> =
        sqlx::query_scalar("SELECT id::text FROM fhost.restrictions WHERE lifted_at IS NULL")
            .fetch_all(&pool)
            .await
            .unwrap();
    let restore = json!({ "type": "restore", "restriction_ids": restrictions });
    let impact = previewed(b.admin, &admin, &restore).await;
    assert_eq!(impact["scope"], "restriction");
    assert_eq!(impact["affected"]["alias_count"], 2);
    // Concurrent applies on two replicas consume the confirmation exactly once.
    let (one, two) = tokio::join!(
        apply(a.admin, &admin, &restore, "abuse", &impact, true),
        apply(b.admin, &admin, &restore, "abuse", &impact, true),
    );
    let mut statuses = [one.0, two.0];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409], "{} {}", one.1, two.1);
    let (body, lost) = if one.0 == 200 {
        (one.1, two.1)
    } else {
        (two.1, one.1)
    };
    assert_eq!(
        lost["error"],
        "confirmation was already used or is not known any more"
    );
    assert_eq!(site.blocked_payloads().await, 0);
    assert!(
        body["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["visible_links_remaining"] == true)
    );
    let (status, body) = preview(a.admin, &admin, &restore, "abuse").await;
    assert_eq!(status, 409, "already lifted: {body}");
}

#[sqlx::test]
async fn find_by_link(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    let live = site.publish(b"find-live", "live.txt").await;
    let restricted = site.publish(b"find-restricted", "r.txt").await;
    let expired = site.publish(b"find-expired", "e.txt").await;
    let purged = site.publish(b"find-purged", "p.txt").await;
    site.attribute(&live.id, 0).await;
    for (link, kind) in [(&restricted, "quarantine"), (&purged, "purge")] {
        let action = json!({ "type": kind, "subjects": [site.content_subject(link).await] });
        let impact = previewed(addr, &admin, &action).await;
        let (status, body) = apply(addr, &admin, &action, "abuse", &impact, false).await;
        assert_eq!(status, 200, "{body}");
    }
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 day' WHERE id = $1",
    )
    .bind(&expired.id)
    .execute(&pool)
    .await
    .unwrap();

    let find = |name: String| format!("/api/v1/files?link={name}");
    for session in [&admin, &moderator] {
        for (link, restricted) in [
            (&live, false),
            (&restricted, true),
            (&expired, false),
            (&purged, true),
        ] {
            let (status, found) = get(addr, session, &find(format!("{}.txt", link.id))).await;
            assert_eq!(status, 200, "{found}");
            assert_eq!(
                found["subject"],
                site.link_subject(link).await.as_str(),
                "{found}"
            );
            assert_eq!(
                found["content_subject"],
                site.content_subject(link).await.as_str()
            );
            assert_eq!(found["id"], link.id.as_str());
            assert_eq!(found["extension"], ".txt");
            assert_eq!(found["restricted"], restricted);
            assert!(found["state"].is_string() && found["expires_at"].is_string());
            let shown = found.to_string();
            assert!(!shown.contains("attribution") && !shown.contains("198.51.100.7"));
            // The short link finds the same, under its own type only.
            assert_eq!(found["short"], link.short_name().as_str());
            let (status, same) = get(addr, session, &find(link.short_name())).await;
            assert_eq!((status, &same), (200, &found));
            let wrong = link.short_name().replace("txt/", "pdf/");
            assert_eq!(get(addr, session, &find(wrong)).await.0, 404);
        }
    }
    let reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit WHERE action = 'attribution_read'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reads, 0);

    // Exact match only: another extension, no extension or an unused ID is unknown.
    let unused = "0".repeat(64);
    for name in [
        format!("{}.bin", live.id),
        live.id.clone(),
        format!("{unused}.txt"),
    ] {
        let (status, body) = get(addr, &moderator, &find(name)).await;
        assert_eq!(status, 404, "{body}");
    }
    let id = &live.id;
    for query in [
        "link=".to_owned(),
        "link".to_owned(),
        format!("link={}", &id[..63]),
        format!("link={}.txt", id.to_uppercase()),
        format!("link={id}txt"),
        format!("link={id}%2Etxt"),
        format!("link={id}.t*t"),
        format!("link={id}.toolongext"),
        "link=%25".to_owned(),
        format!("link={id}.txt&limit=1"),
        format!("limit=1&link={id}.txt"),
        format!("link={id}.txt&link={id}.txt"),
    ] {
        let (status, body) = get(addr, &moderator, &format!("/api/v1/files?{query}")).await;
        assert_eq!(status, 400, "{query}: {body}");
    }
    let path = find(format!("{id}.txt"));
    let (status, _) = raw(addr, "GET", &path, &[("Host", HOST)], "").await;
    assert_eq!(status, 401);
    let (status, _) = raw(replica.public, "GET", &path, &[("Host", HOST)], "").await;
    assert_eq!(status, 404);

    // Network matches carry the subjects that actions take.
    let ban = ban_network(addr, &admin).await;
    let (status, matches) = get(addr, &moderator, &format!("/api/v1/networks/{ban}/links")).await;
    assert_eq!(status, 200, "{matches}");
    let links = matches["links"].as_array().unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["subject"], site.link_subject(&live).await.as_str());
    assert_eq!(
        links[0]["content_subject"],
        site.content_subject(&live).await.as_str()
    );
}

/// An imported link keeps an extension that no new upload gets.
#[sqlx::test]
async fn imported_extensions_are_found_removed_and_restored(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;

    let link = site
        .publish_ext(b"odd-extension", "odd._abcdefg", "._abcdefg")
        .await;
    let (status, found) = get(
        addr,
        &admin,
        &format!("/api/v1/files?link={}._abcdefg", link.id),
    )
    .await;
    assert_eq!(status, 200, "{found}");
    assert_eq!(found["extension"], "._abcdefg");

    let remove = json!({ "type": "remove_link", "subjects": [found["subject"]] });
    let impact = previewed(addr, &admin, &remove).await;
    let (status, body) = apply(addr, &admin, &remove, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
    let restrictions: Vec<String> =
        sqlx::query_scalar("SELECT id::text FROM fhost.restrictions WHERE lifted_at IS NULL")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(restrictions.len(), 1);

    let restore = json!({ "type": "restore", "restriction_ids": restrictions });
    let impact = previewed(addr, &admin, &restore).await;
    let (status, body) = apply(addr, &admin, &restore, "abuse", &impact, true).await;
    assert_eq!(status, 200, "{body}");
    let lifted: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM fhost.restrictions WHERE lifted_at IS NULL)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(lifted);
}

async fn end_session(addr: SocketAddr, session: &Session) -> u16 {
    send_empty(addr, session, "DELETE", "/api/v1/sessions/current").await
}

async fn send_empty(addr: SocketAddr, session: &Session, method: &str, path: &str) -> u16 {
    let headers = [
        ("Host", HOST),
        ("Origin", ORIGIN),
        ("Content-Type", "application/json"),
        ("Cookie", session.cookie.as_str()),
        ("x-csrf-token", session.csrf.as_str()),
    ];
    raw(addr, method, path, &headers, "").await.0
}

/// Waits until `count` backends of this database are queued behind a lock.
async fn wait_for_waiters(pool: &PgPool, count: i64) {
    tokio::time::timeout(WAIT, async {
        while sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
        )
        .fetch_one(pool)
        .await
        .unwrap()
            < count
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("requests never queued on the lock");
}

#[sqlx::test]
async fn simultaneous_logouts_do_not_deadlock(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let session = login(addr, "admin").await;

    // A shared lock lets both logouts past any shared session lock of their own.
    let mut blocker = support::session(&pool).await;
    let mut held = blocker.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM fhost.staff_sessions FOR SHARE")
        .execute(&mut *held)
        .await
        .unwrap();
    let release = async {
        wait_for_waiters(&pool, 2).await;
        held.rollback().await.unwrap();
    };
    let (first, second, ()) = tokio::join!(
        end_session(addr, &session),
        end_session(addr, &session),
        release
    );
    let mut statuses = [first, second];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 401]);
}

#[sqlx::test]
async fn session_expiry_is_decided_after_locks(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let session = login(addr, "admin").await;
    sqlx::query(
        "UPDATE fhost.staff_sessions SET expires_at = clock_timestamp() + interval '3 seconds'",
    )
    .execute(&pool)
    .await
    .unwrap();

    let mut blocker = support::session(&pool).await;
    let mut held = blocker.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM fhost.staff_sessions FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let expired = "SELECT expires_at <= clock_timestamp() FROM fhost.staff_sessions";
    let release = async {
        wait_for_waiters(&pool, 1).await;
        let early: bool = sqlx::query_scalar(expired).fetch_one(&pool).await.unwrap();
        assert!(!early, "the request must start waiting before the expiry");
        while !sqlx::query_scalar::<_, bool>(expired)
            .fetch_one(&pool)
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(50)).await;
        }
        held.rollback().await.unwrap();
    };
    let ((status, body), ()) = tokio::join!(get(addr, &session, "/api/v1/files"), release);
    assert_eq!(status, 401, "{body}");
}

#[test]
fn debug_output_redacts_links() {
    let id = "ab".repeat(32);
    let alias = zero_host::staff::impact::Alias {
        subject: Uuid::nil(),
        content_subject: Uuid::nil(),
        id: id.clone(),
        extension: ".secretx".into(),
        canonical_name: "secret-name".into(),
        state: "active".into(),
        restricted: false,
        expires_at: None,
        short: Some("secretx/secret-code".into()),
    };
    let link = zero_host::catalog::NetworkAssociatedLink {
        subject: Uuid::nil(),
        content_subject: Uuid::nil(),
        id: id.clone(),
        extension: ".secretx".into(),
        canonical_name: "secret-name".into(),
        state: "active".into(),
        restricted: false,
        expires_at: None,
        created_at: Default::default(),
    };
    for shown in [format!("{alias:?}"), format!("{link:?}")] {
        assert!(shown.contains("active"), "{shown}");
        for secret in [id.as_str(), "secretx", "secret-name"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}

async fn hold_of(pool: &PgPool, link_id: &str) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT (extract(epoch FROM g.hold_until) * 1000000)::bigint FROM fhost.links l
         JOIN fhost.payloads p USING (digest)
         JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
         WHERE l.id = $1",
    )
    .bind(link_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Everything a release must leave alone.
async fn untouched(pool: &PgPool, link_id: &str) -> String {
    sqlx::query_scalar(
        "SELECT concat_ws('|', p.blocked, p.purge_pending, g.state, g.operation_until,
                          l.state, l.restricted, l.expires_at,
                          (SELECT string_agg(r::text, ';') FROM fhost.restrictions r
                            WHERE r.digest = p.digest),
                          (SELECT count(*) FROM fhost.purges q WHERE q.digest = p.digest))
         FROM fhost.links l
         JOIN fhost.payloads p USING (digest)
         JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
         WHERE l.id = $1",
    )
    .bind(link_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test]
async fn release_hold(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;
    let (status, other) = send(
        addr,
        &admin,
        "POST",
        "/api/v1/accounts",
        &json!({ "name": "admin2", "role": "admin", "password": PASSWORD }),
    )
    .await;
    assert_eq!(status, 201, "{other}");
    let other_id = other["id"].as_str().unwrap().to_owned();
    let other = login(addr, "admin2").await;

    let held = site.publish(b"release-held", "a.txt").await;
    let free = site.publish(b"release-free", "b.txt").await;
    let subject = site.content_subject(&held).await;
    let free_subject = site.content_subject(&free).await;
    let release = json!({ "type": "release_hold", "subjects": [subject] });
    let purge = json!({ "type": "purge", "subjects": [subject] });

    // Nothing to release: refused, not reported as done.
    let (status, body) = preview(addr, &admin, &release, "abuse").await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"], "no active hold to release");

    // A quarantine with a mistyped hold: the link is denied and purge refused.
    let quarantine = json!({ "type": "quarantine", "subjects": [subject], "hold_seconds": 3600 });
    let impact = previewed(addr, &moderator, &quarantine).await;
    let (status, body) = apply(addr, &moderator, &quarantine, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
    sqlx::query(
        "UPDATE fhost.generations SET operation_until = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(preview(addr, &admin, &purge, "abuse").await.0, 409);

    // A batch is atomic: one target without a hold refuses all of it.
    let batch = json!({ "type": "release_hold", "subjects": [subject, free_subject] });
    let (status, body) = preview(addr, &admin, &batch, "abuse").await;
    assert_eq!(status, 409, "{body}");

    let (status, body) = preview(addr, &moderator, &release, "abuse").await;
    assert_eq!(status, 403, "{body}");
    let network = json!({ "type": "release_hold", "network_id": Uuid::new_v4().to_string() });
    assert_eq!(preview(addr, &admin, &network, "abuse").await.0, 422);
    let timed = json!({ "type": "release_hold", "subjects": [subject], "hold_seconds": 60 });
    assert_eq!(preview(addr, &admin, &timed, "abuse").await.0, 422);

    let impact = previewed(addr, &admin, &release).await;
    assert_eq!(impact["scope"], "digest");
    assert_eq!(impact["reversible"], false);
    assert_eq!(
        impact["irreversible"],
        json!(["bytes_lose_cleanup_and_purge_protection"])
    );
    assert_eq!(impact["deadlines"]["hold_until"], serde_json::Value::Null);
    let shown = impact["deadlines"]["content"][0]["hold_until"]
        .as_str()
        .expect("current deadline shown");
    let shown = sqlx::types::chrono::DateTime::parse_from_rfc3339(shown).unwrap();
    assert_eq!(
        Some(shown.timestamp_micros()),
        hold_of(&pool, &held.id).await
    );
    let (status, body) = apply(addr, &moderator, &release, "abuse", &impact, false).await;
    assert_eq!(status, 403, "{body}");

    // A hold changed after the preview makes the confirmation stale.
    let longer = json!({ "type": "set_hold", "subjects": [subject], "hold_seconds": 7200 });
    let extend = previewed(addr, &moderator, &longer).await;
    let (status, body) = apply(addr, &moderator, &longer, "abuse", &extend, false).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = apply(addr, &admin, &release, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");
    assert!(hold_of(&pool, &held.id).await.is_some());

    // So does one that lapsed by itself.
    let impact = previewed(addr, &admin, &release).await;
    let deadline = hold_of(&pool, &held.id).await.unwrap();
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp() WHERE hold_until IS NOT NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(addr, &admin, &release, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = to_timestamp($1::bigint / 1000000.0)
         WHERE hold_until IS NOT NULL",
    )
    .bind(deadline)
    .execute(&pool)
    .await
    .unwrap();

    // An Admin demoted between preview and apply is refused.
    let pending = previewed(addr, &other, &release).await;
    sqlx::query("UPDATE fhost.staff_accounts SET role = 'moderator' WHERE id = $1::uuid")
        .bind(&other_id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = apply(addr, &other, &release, "abuse", &pending, false).await;
    assert_eq!(status, 403, "{body}");
    assert!(hold_of(&pool, &held.id).await.is_some());

    let before = untouched(&pool, &held.id).await;
    let impact = previewed(addr, &admin, &release).await;
    let (status, body) = apply(addr, &admin, &release, "operator_request", &impact, false).await;
    assert_eq!(status, 409, "changed reason: {body}");
    let (status, body) = apply(addr, &admin, &release, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["hold_until"], serde_json::Value::Null);
    assert_eq!(hold_of(&pool, &held.id).await, None);
    assert_eq!(untouched(&pool, &held.id).await, before);
    let path = format!("/{}{}", held.id, held.extension);
    let (status, _) = raw(replica.public, "GET", &path, &[("Host", HOST)], "").await;
    assert_eq!(status, 451);

    // Audited as its own action, visible to moderators.
    let (status, audit) = get(addr, &moderator, "/api/v1/audit").await;
    assert_eq!(status, 200, "{audit}");
    let released: Vec<_> = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["action"] == "hold_release")
        .collect();
    assert_eq!(released.len(), 1, "{audit}");
    assert_eq!(released[0]["subject_id"], subject.as_str());
    assert_eq!(released[0]["reason"], "abuse");

    // The purge the hold refused now goes through.
    let impact = previewed(addr, &admin, &purge).await;
    let (status, body) = apply(addr, &admin, &purge, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
}

fn remove_files(dir: &std::path::Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            remove_files(&path);
        } else {
            std::fs::remove_file(path).unwrap();
        }
    }
}

/// A hold stays on a copy that a re-upload replaced, and still vetoes purge there.
#[sqlx::test]
async fn release_hold_covers_replaced_copies(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;

    let link = site.publish(b"release-replaced", "a.txt").await;
    let subject = site.content_subject(&link).await;
    let hold = json!({ "type": "set_hold", "subjects": [subject], "hold_seconds": 3600 });
    let impact = previewed(addr, &admin, &hold).await;
    let (status, body) = apply(addr, &admin, &hold, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
    remove_files(&site.dir.path().join("data"));
    site.publish(b"release-replaced", "a.txt").await;
    let copies: Vec<(String, bool)> = sqlx::query_as(
        "SELECT state, hold_until IS NOT NULL FROM fhost.generations ORDER BY hold_until",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        copies,
        [("deleting".into(), true), ("present".into(), false)]
    );

    let purge = json!({ "type": "purge", "subjects": [subject] });
    assert_eq!(preview(addr, &admin, &purge, "abuse").await.0, 409);
    let release = json!({ "type": "release_hold", "subjects": [subject] });
    let impact = previewed(addr, &admin, &release).await;
    assert!(impact["deadlines"]["content"][0]["hold_until"].is_string());

    // A change to the replaced copy's hold makes the confirmation stale too.
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = hold_until + interval '1 hour'
         WHERE state = 'deleting'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = apply(addr, &admin, &release, "abuse", &impact, false).await;
    assert_eq!(status, 409, "{body}");

    // With holds on both copies the preview shows the latest deadline, and both end.
    sqlx::query(
        "UPDATE fhost.generations SET hold_until = clock_timestamp() + interval '1 minute'
         WHERE state = 'present'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let latest: i64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM max(hold_until)) * 1000000)::bigint FROM fhost.generations",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let impact = previewed(addr, &admin, &release).await;
    let shown = impact["deadlines"]["content"][0]["hold_until"]
        .as_str()
        .unwrap();
    let shown = sqlx::types::chrono::DateTime::parse_from_rfc3339(shown).unwrap();
    assert_eq!(shown.timestamp_micros(), latest);
    let (status, body) = apply(addr, &admin, &release, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM fhost.generations WHERE hold_until IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(held, 0);
    let impact = previewed(addr, &admin, &purge).await;
    let (status, body) = apply(addr, &admin, &purge, "abuse", &impact, false).await;
    assert_eq!(status, 200, "{body}");
}
