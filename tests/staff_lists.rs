//! Staff file lists (`newest`, `unchecked`, `blocked`), reviewed mark and whole-file history.

mod support;

use std::collections::HashSet;

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{
    PgPool,
    types::chrono::{DateTime, Utc},
};
use support::replica::*;
use uuid::Uuid;
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Link, nsfw, scan as policies},
    media::Sampling,
    retention::Retention,
};

fn sha(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

async fn publish_ext(
    catalog: &Catalog,
    bytes: &'static [u8],
    basename: &str,
    extension: &str,
    retention: Retention,
) -> Link {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
        .await
        .unwrap();
    let kind = if extension == ".txt" {
        ByteKind::Text
    } else {
        ByteKind::Binary
    };
    catalog
        .publish(
            staged,
            CanonicalName::new(format!("{basename}{extension}"), extension),
            kind,
            retention,
        )
        .await
        .unwrap()
}

async fn policy(pool: &PgPool, virus: bool, mode: nsfw::Mode) {
    let rule = nsfw::Policy {
        revision: 0,
        mode,
        threshold: 0.8,
        sampling: Sampling {
            seconds: 5,
            max_frames: 120,
        },
        max_bytes: 4000,
    };
    policies::apply(pool, virus, 7, Some(&rule)).await.unwrap();
}

async fn all_pages(
    addr: std::net::SocketAddr,
    session: &Session,
    query: &str,
    limit: u32,
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let mut path = if query.is_empty() {
            format!("/api/v1/files?limit={limit}")
        } else {
            format!("/api/v1/files?{query}&limit={limit}")
        };
        if let Some(cursor) = &after {
            path.push_str(&format!("&after={cursor}"));
        }
        let (status, body) = get(addr, session, &path).await;
        assert_eq!(status, 200, "{path}: {body}");
        let files = body["files"].as_array().unwrap();
        out.extend(files.iter().cloned());
        match body["next_after"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => break,
        }
    }
    out
}

#[sqlx::test]
async fn newest_list_order_pagination_names_and_absent_copies(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    // Publish 4 files and also insert a refused upload (no links, no copy) and an absent-copy file.
    let l1 = publish_ext(
        &site.catalog,
        b"newest-1",
        "first",
        ".txt",
        Retention::Fixed { days: 1 },
    )
    .await;
    let l2 = publish_ext(
        &site.catalog,
        b"newest-2",
        "second",
        ".txt",
        Retention::Fixed { days: 7 },
    )
    .await;
    let l3 = publish_ext(
        &site.catalog,
        b"newest-3",
        "third",
        ".txt",
        Retention::Fixed { days: 7 },
    )
    .await;
    let l4 = publish_ext(
        &site.catalog,
        b"newest-4",
        "gone",
        ".txt",
        Retention::Fixed { days: 7 },
    )
    .await;

    let s1 = site.content_subject(&l1).await;
    let s2 = site.content_subject(&l2).await;
    let s3 = site.content_subject(&l3).await;
    let s4 = site.content_subject(&l4).await;

    // Name precedence on l1:
    // - expired link (even permanent-looking) loses to active
    // - active sooner (+2d) loses to active later (+10d)
    // - active permanent (expires_at IS NULL) wins over everything
    publish_ext(
        &site.catalog,
        b"newest-1",
        "first-later",
        ".txt",
        Retention::Fixed { days: 10 },
    )
    .await;
    let expired_perm = publish_ext(
        &site.catalog,
        b"newest-1",
        "first-expired-perm",
        ".txt",
        Retention::Permanent,
    )
    .await;
    sqlx::query("UPDATE fhost.links SET state = 'expired' WHERE id = $1")
        .bind(&expired_perm.id)
        .execute(&pool)
        .await
        .unwrap();

    // Give l2 only an expired link (so `name` falls back to any link's canonical_name).
    sqlx::query("UPDATE fhost.links SET state = 'expired' WHERE id = $1")
        .bind(&l2.id)
        .execute(&pool)
        .await
        .unwrap();

    // Give s4 no stored copy.
    sqlx::query("UPDATE fhost.payloads SET generation = NULL WHERE subject_id = $1::uuid")
        .bind(&s4)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE fhost.generations SET state = 'absent' WHERE digest = $1")
        .bind(sha(b"newest-4"))
        .execute(&pool)
        .await
        .unwrap();

    // Refused upload: payload row with no links and no copy.
    let refused_subject = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fhost.payloads (digest, subject_id, size, kind)
         VALUES ($1, $2, 12, 'text')",
    )
    .bind(sha(b"refused-only"))
    .bind(refused_subject)
    .execute(&pool)
    .await
    .unwrap();

    // Deterministic stored_since timestamps: s3 > s2 == s1 (two files share the exact same time).
    sqlx::query(
        "UPDATE fhost.generations g SET lease_until = '2026-06-01T12:00:00Z'::timestamptz
         FROM fhost.payloads p WHERE p.generation = g.generation AND p.subject_id IN ($1::uuid, $2::uuid)",
    )
    .bind(&s1)
    .bind(&s2)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE fhost.generations g SET lease_until = '2026-06-02T12:00:00Z'::timestamptz
         FROM fhost.payloads p WHERE p.generation = g.generation AND p.subject_id = $1::uuid",
    )
    .bind(&s3)
    .execute(&pool)
    .await
    .unwrap();

    // Paginate by 2 across the shared timestamp boundary.
    let rows = all_pages(addr, &moderator, "newest=true", 2).await;
    let subjects: Vec<&str> = rows
        .iter()
        .map(|f| f["subject"].as_str().unwrap())
        .collect();
    assert_eq!(subjects.len(), 3, "{rows:?}");
    assert_eq!(subjects[0], s3);
    assert_eq!(
        subjects[1..].iter().copied().collect::<HashSet<_>>(),
        HashSet::from([s1.as_str(), s2.as_str()])
    );

    // Check `name`, `stored_since`, `unchecked`, `block` fields.
    let row_s3 = &rows[0];
    assert_eq!(row_s3["name"], "third.txt");
    assert_eq!(
        DateTime::parse_from_rfc3339(row_s3["stored_since"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc),
        "2026-06-02T12:00:00Z".parse::<DateTime<Utc>>().unwrap()
    );
    assert_eq!(row_s3["unchecked"], json!([]));
    assert_eq!(row_s3["block"], Value::Null);

    let row_s1 = rows.iter().find(|r| r["subject"] == s1).unwrap();
    assert_eq!(row_s1["name"], "first-later.txt");
    let row_s2 = rows.iter().find(|r| r["subject"] == s2).unwrap();
    assert_eq!(row_s2["name"], "second.txt");

    // Adding an active permanent link to s1 makes it win over `first-later.txt`.
    publish_ext(
        &site.catalog,
        b"newest-1",
        "first-perm",
        ".txt",
        Retention::Permanent,
    )
    .await;
    let (status, detail_s1) = get(addr, &moderator, &format!("/api/v1/files/{s1}")).await;
    assert_eq!(status, 200, "{detail_s1}");
    assert_eq!(detail_s1["name"], "first-perm.txt");

    // Unfiltered list still keeps subject_id order and includes absent-copy + refused payloads with stored_since=null.
    let all = all_pages(addr, &moderator, "", 10).await;
    assert_eq!(all.len(), 5);
    let mut expected_all = [
        s1.clone(),
        s2.clone(),
        s3.clone(),
        s4.clone(),
        refused_subject.to_string(),
    ];
    expected_all.sort();
    let got_all: Vec<String> = all
        .iter()
        .map(|r| r["subject"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(got_all, expected_all);
    let refused_row = all
        .iter()
        .find(|r| r["subject"] == refused_subject.to_string())
        .unwrap();
    assert_eq!(refused_row["name"], Value::Null);
    assert_eq!(refused_row["stored_since"], Value::Null);
    let s4_row = all.iter().find(|r| r["subject"] == s4).unwrap();
    assert_eq!(s4_row["stored_since"], Value::Null);
    assert_eq!(s4_row["name"], "gone.txt");

    // Boundary checks on query parameters & auth.
    assert_eq!(
        get(addr, &moderator, "/api/v1/files?newest=true&flagged=true")
            .await
            .0,
        400
    );
    assert_eq!(
        get(addr, &moderator, "/api/v1/files?newest=false").await.0,
        400
    );
    assert_eq!(
        raw(
            addr,
            "GET",
            "/api/v1/files?newest=true",
            &[("Host", HOST)],
            ""
        )
        .await
        .0,
        401
    );
    assert_eq!(
        raw(
            addr,
            "GET",
            "/api/v1/files?newest=true",
            &[("Host", "other.example"), ("Cookie", &moderator.cookie)],
            "",
        )
        .await
        .0,
        403
    );
}

async fn make_media(site: &Site, tag: &'static [u8], name: &str) -> (Vec<u8>, String) {
    let link = publish_ext(
        &site.catalog,
        tag,
        name,
        ".png",
        Retention::Fixed { days: 7 },
    )
    .await;
    let subject = site.content_subject(&link).await;
    (sha(tag), subject)
}

#[sqlx::test]
async fn unchecked_list_reasons_exclusions_and_coverage_parity(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    // 1. Malware failures: limit, scanner, storage.
    let (d_mal_limit, s_mal_limit) = make_media(&site, b"mal-limit", "ml").await;
    let (d_mal_scanner, s_mal_scanner) = make_media(&site, b"mal-scanner", "ms").await;
    let (d_mal_storage, s_mal_storage) = make_media(&site, b"mal-storage", "mst").await;

    // 2. NSFW failures: unsupported, limit, decoder, scorer, storage.
    let (d_nsfw_unsup, s_nsfw_unsup) = make_media(&site, b"nsfw-unsup", "nu").await;
    let (d_nsfw_limit, s_nsfw_limit) = make_media(&site, b"nsfw-limit", "nl").await;
    let (d_nsfw_dec, s_nsfw_dec) = make_media(&site, b"nsfw-dec", "nd").await;
    let (d_nsfw_sco, s_nsfw_sco) = make_media(&site, b"nsfw-sco", "ns").await;
    let (d_nsfw_sto, s_nsfw_sto) = make_media(&site, b"nsfw-sto", "nst").await;

    // 3. Both failing: malware scanner + NSFW decoder.
    let (d_both, s_both) = make_media(&site, b"both-fail", "bf").await;

    // 4. Exclusions:
    // - never checked (clean/waiting)
    let (_d_never, s_never) = make_media(&site, b"never-checked", "nc").await;
    // - blocked (quarantined) with both failures
    let (d_blocked, s_blocked) = make_media(&site, b"blocked-fail", "blk").await;
    // - allowed (NSFW only) with NSFW failure -> absent
    let (d_allowed_nsfw, s_allowed_nsfw) = make_media(&site, b"allowed-nsfw", "an").await;
    // - allowed (NSFW) + malware failure -> present with malware entry ONLY
    let (d_allowed_both, s_allowed_both) = make_media(&site, b"allowed-both", "ab").await;
    // - scored with today's sampling AND also has failure -> absent
    let (d_scored_today, s_scored_today) = make_media(&site, b"scored-today", "st").await;
    // - no stored copy with both failures -> absent
    let (d_no_copy, s_no_copy) = make_media(&site, b"no-copy", "nocopy").await;

    // Turn on both malware and NSFW policies AFTER publishing (so publishing didn't gate them).
    policy(&pool, true, nsfw::Mode::Detect).await;

    // Insert scans rows.
    for (digest, failure, has_retry) in [
        (&d_mal_limit, "limit", false),
        (&d_mal_scanner, "scanner", true),
        (&d_mal_storage, "storage", true),
        (&d_both, "scanner", true),
        (&d_blocked, "scanner", true),
        (&d_allowed_both, "scanner", true),
        (&d_no_copy, "scanner", true),
    ] {
        sqlx::query(
            "INSERT INTO fhost.scans (digest, failure, failures, next_at)
             VALUES ($1, $2, 1, CASE WHEN $3 THEN '2026-06-10T00:00:00Z'::timestamptz END)",
        )
        .bind(digest)
        .bind(failure)
        .bind(has_retry)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Insert media_scores rows.
    for (digest, failure, has_retry) in [
        (&d_nsfw_unsup, "unsupported", false),
        (&d_nsfw_limit, "limit", false),
        (&d_nsfw_dec, "decoder", true),
        (&d_nsfw_sco, "scorer", true),
        (&d_nsfw_sto, "storage", true),
        (&d_both, "decoder", true),
        (&d_blocked, "decoder", true),
        (&d_allowed_nsfw, "decoder", true),
        (&d_allowed_both, "decoder", true),
        (&d_no_copy, "decoder", true),
    ] {
        sqlx::query(
            "INSERT INTO fhost.media_scores (digest, failure, failures, next_at)
             VALUES ($1, $2, 1, CASE WHEN $3 THEN '2026-06-11T00:00:00Z'::timestamptz END)
             ON CONFLICT (digest) DO UPDATE
             SET failure = excluded.failure, failures = excluded.failures, next_at = excluded.next_at",
        )
        .bind(digest)
        .bind(failure)
        .bind(has_retry)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Mark allowed_at on d_allowed_nsfw and d_allowed_both.
    sqlx::query(
        "UPDATE fhost.media_scores SET allowed_at = clock_timestamp()
         WHERE digest = ANY($1)",
    )
    .bind(vec![d_allowed_nsfw.clone(), d_allowed_both.clone()])
    .execute(&pool)
    .await
    .unwrap();

    // Mark scored with today's sampling (frame_seconds=5, max_frames=120) + failure on d_scored_today.
    sqlx::query(
        "INSERT INTO fhost.media_scores
             (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at,
              failure, failures, next_at)
         VALUES ($1, $2, 5, 120, 0.1, 1, '{}', clock_timestamp(), 'scorer', 1, clock_timestamp())",
    )
    .bind(&d_scored_today)
    .bind("0101010101010101010101010101010101010101010101010101010101010101")
    .execute(&pool)
    .await
    .unwrap();

    // Block d_blocked via API.
    let imp = previewed(
        addr,
        &moderator,
        &json!({ "type": "quarantine", "subjects": [s_blocked] }),
    )
    .await;
    let (st, _) = apply(
        addr,
        &moderator,
        &json!({ "type": "quarantine", "subjects": [s_blocked] }),
        "abuse",
        &imp,
        false,
    )
    .await;
    assert_eq!(st, 200);

    // Remove copy for d_no_copy.
    sqlx::query("UPDATE fhost.payloads SET generation = NULL WHERE digest = $1")
        .bind(&d_no_copy)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE fhost.generations SET state = 'absent' WHERE digest = $1")
        .bind(&d_no_copy)
        .execute(&pool)
        .await
        .unwrap();

    // Fetch all pages of unchecked=true (paginated by 3).
    let rows = all_pages(addr, &moderator, "unchecked=true", 3).await;
    let listed: HashSet<&str> = rows
        .iter()
        .map(|r| r["subject"].as_str().unwrap())
        .collect();
    let expected: HashSet<&str> = HashSet::from([
        s_mal_limit.as_str(),
        s_mal_scanner.as_str(),
        s_mal_storage.as_str(),
        s_nsfw_unsup.as_str(),
        s_nsfw_limit.as_str(),
        s_nsfw_dec.as_str(),
        s_nsfw_sco.as_str(),
        s_nsfw_sto.as_str(),
        s_both.as_str(),
        s_allowed_both.as_str(),
    ]);
    assert_eq!(listed, expected, "listed={listed:?}");

    // Excluded files must not appear.
    for excluded in [
        &s_never,
        &s_blocked,
        &s_allowed_nsfw,
        &s_scored_today,
        &s_no_copy,
    ] {
        assert!(!listed.contains(excluded.as_str()), "unexpected {excluded}");
    }

    // `both` appears once with two entries.
    let both_row = rows.iter().find(|r| r["subject"] == s_both).unwrap();
    let both_checks = both_row["unchecked"].as_array().unwrap();
    assert_eq!(both_checks.len(), 2, "{both_row}");
    assert_eq!(both_checks[0]["check"], "malware");
    assert_eq!(both_checks[0]["failure"], "scanner");
    assert!(both_checks[0]["retry_at"].is_string());
    assert_eq!(both_checks[1]["check"], "nsfw");
    assert_eq!(both_checks[1]["failure"], "decoder");
    assert!(both_checks[1]["retry_at"].is_string());

    // `allowed_both` has only the malware entry.
    let ab_row = rows
        .iter()
        .find(|r| r["subject"] == s_allowed_both)
        .unwrap();
    let ab_checks = ab_row["unchecked"].as_array().unwrap();
    assert_eq!(ab_checks.len(), 1, "{ab_row}");
    assert_eq!(ab_checks[0]["check"], "malware");
    assert_eq!(ab_checks[0]["failure"], "scanner");

    // `mal_limit` has retry_at: null.
    let ml_row = rows.iter().find(|r| r["subject"] == s_mal_limit).unwrap();
    assert_eq!(ml_row["unchecked"][0]["failure"], "limit");
    assert_eq!(ml_row["unchecked"][0]["retry_at"], Value::Null);

    // Parity with scan::coverage and nsfw::coverage!
    let malware_entries: i64 = rows
        .iter()
        .flat_map(|r| r["unchecked"].as_array().unwrap())
        .filter(|u| u["check"] == "malware")
        .count() as i64;
    let nsfw_entries: i64 = rows
        .iter()
        .flat_map(|r| r["unchecked"].as_array().unwrap())
        .filter(|u| u["check"] == "nsfw")
        .count() as i64;

    let scan_cov = zero_host::catalog::scan::coverage(&pool)
        .await
        .unwrap()
        .unwrap();
    let nsfw_cov = zero_host::catalog::nsfw::coverage(&pool)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(malware_entries, scan_cov.too_large + scan_cov.failing);
    assert_eq!(nsfw_entries, nsfw_cov.not_checkable + nsfw_cov.failing);

    // Switching NSFW off removes all NSFW entries (so `s_nsfw_*` leave; `s_both` keeps only malware).
    policy(&pool, true, nsfw::Mode::Off).await;
    let rows_no_nsfw = all_pages(addr, &moderator, "unchecked=true", 20).await;
    let listed_no_nsfw: HashSet<&str> = rows_no_nsfw
        .iter()
        .map(|r| r["subject"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed_no_nsfw,
        HashSet::from([
            s_mal_limit.as_str(),
            s_mal_scanner.as_str(),
            s_mal_storage.as_str(),
            s_both.as_str(),
            s_allowed_both.as_str(),
        ])
    );
    let both_no_nsfw = rows_no_nsfw
        .iter()
        .find(|r| r["subject"] == s_both)
        .unwrap();
    assert_eq!(both_no_nsfw["unchecked"].as_array().unwrap().len(), 1);
    assert_eq!(both_no_nsfw["unchecked"][0]["check"], "malware");

    // Switching malware off and NSFW back on removes all malware entries.
    policy(&pool, false, nsfw::Mode::Detect).await;
    let rows_no_mal = all_pages(addr, &moderator, "unchecked=true", 20).await;
    let listed_no_mal: HashSet<&str> = rows_no_mal
        .iter()
        .map(|r| r["subject"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed_no_mal,
        HashSet::from([
            s_nsfw_unsup.as_str(),
            s_nsfw_limit.as_str(),
            s_nsfw_dec.as_str(),
            s_nsfw_sco.as_str(),
            s_nsfw_sto.as_str(),
            s_both.as_str(),
        ])
    );
}

#[sqlx::test]
async fn blocked_list_order_dedup_and_exclusions(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    let act = |action: Value| {
        let moderator = moderator.clone();
        async move {
            let imp = previewed(addr, &moderator, &action).await;
            let (st, body) = apply(addr, &moderator, &action, "abuse", &imp, false).await;
            assert_eq!(st, 200, "{body}");
        }
    };

    let l_old = site.publish(b"blk-old", "old").await;
    let l_two = site.publish(b"blk-two", "two").await;
    let l_lifted = site.publish(b"blk-lifted", "lifted").await;
    let l_link_only = site.publish(b"blk-link", "linkonly").await;
    let l_new = site.publish(b"blk-new", "new").await;

    let s_old = site.content_subject(&l_old).await;
    let s_two = site.content_subject(&l_two).await;
    let s_lifted = site.content_subject(&l_lifted).await;
    let s_link_only = site.link_subject(&l_link_only).await;
    let s_new = site.content_subject(&l_new).await;

    // Apply blocks in order:
    act(json!({ "type": "quarantine", "subjects": [s_old] })).await;
    act(json!({ "type": "quarantine", "subjects": [s_two] })).await;
    act(json!({ "type": "quarantine", "subjects": [s_lifted] })).await;
    act(json!({ "type": "remove_link", "subjects": [s_link_only] })).await;
    act(json!({ "type": "ban", "subjects": [s_new] })).await;
    // Second active digest block on `s_two` (newest overall!).
    act(json!({ "type": "ban", "subjects": [s_two] })).await;

    // Lift `s_lifted`.
    let lifted_id: String = sqlx::query_scalar(
        "SELECT id::text FROM fhost.restrictions WHERE digest = $1 AND lifted_at IS NULL",
    )
    .bind(sha(b"blk-lifted"))
    .fetch_one(&pool)
    .await
    .unwrap();
    act(json!({ "type": "restore", "restriction_ids": [lifted_id] })).await;

    // Set exact timestamps so s_old and s_new share `created_at` to test tie-breaking pagination.
    sqlx::query(
        "UPDATE fhost.restrictions SET created_at = '2026-06-01T10:00:00Z'::timestamptz
         WHERE digest = ANY($1) AND scope = 'digest' AND lifted_at IS NULL",
    )
    .bind(vec![sha(b"blk-old"), sha(b"blk-new")])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE fhost.restrictions SET created_at = '2026-06-02T10:00:00Z'::timestamptz
         WHERE digest = $1 AND scope = 'digest' AND kind = 'ban' AND lifted_at IS NULL",
    )
    .bind(sha(b"blk-two"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE fhost.restrictions SET created_at = '2026-06-01T09:00:00Z'::timestamptz
         WHERE digest = $1 AND scope = 'digest' AND kind = 'quarantine' AND lifted_at IS NULL",
    )
    .bind(sha(b"blk-two"))
    .execute(&pool)
    .await
    .unwrap();

    // Paginate by 2: s_two must appear ONCE (first, with block kind="ban"), followed by s_old and s_new.
    let rows = all_pages(addr, &moderator, "blocked=true", 2).await;
    let subjects: Vec<&str> = rows
        .iter()
        .map(|r| r["subject"].as_str().unwrap())
        .collect();
    assert_eq!(subjects.len(), 3, "{rows:?}");
    assert_eq!(subjects[0], s_two);
    assert_eq!(rows[0]["block"]["kind"], "ban");
    assert_eq!(rows[0]["block"]["source"], "manual");
    assert!(rows[0]["block"]["created_at"].is_string());
    assert_eq!(
        subjects[1..].iter().copied().collect::<HashSet<_>>(),
        HashSet::from([s_old.as_str(), s_new.as_str()])
    );

    // Lifted block and link-only removal are absent.
    assert!(!subjects.contains(&s_lifted.as_str()));
    let link_content = site.content_subject(&l_link_only).await;
    assert!(!subjects.contains(&link_content.as_str()));
}

#[sqlx::test]
async fn review_action_marks_unchecked_files_and_relists_on_new_failure(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    let (d_scan, s_scan) = make_media(&site, b"rev-scan", "rscan").await;
    let (d_both, s_both) = make_media(&site, b"rev-both", "rboth").await;
    let (_d_clean, s_clean) = make_media(&site, b"rev-clean", "rclean").await;

    policy(&pool, true, nsfw::Mode::Detect).await;

    let retry_scan = "2026-06-15T00:00:00Z";
    let retry_nsfw = "2026-06-16T00:00:00Z";
    sqlx::query(
        "INSERT INTO fhost.scans (digest, failure, failures, next_at)
         VALUES ($1, 'scanner', 1, $3::timestamptz),
                ($2, 'scanner', 1, $3::timestamptz)",
    )
    .bind(&d_scan)
    .bind(&d_both)
    .bind(retry_scan)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.media_scores (digest, failure, failures, next_at)
         VALUES ($1, 'decoder', 1, $2::timestamptz)",
    )
    .bind(&d_both)
    .bind(retry_nsfw)
    .execute(&pool)
    .await
    .unwrap();

    // Non-unchecked file is refused at preview (409).
    let (st, _) = preview(
        addr,
        &moderator,
        &json!({ "type": "review", "subjects": [s_clean] }),
        "investigation",
    )
    .await;
    assert_eq!(st, 409);

    // Network target and hold are refused (422).
    assert_eq!(
        preview(
            addr,
            &moderator,
            &json!({ "type": "review", "network_id": Uuid::new_v4().to_string() }),
            "investigation",
        )
        .await
        .0,
        422
    );
    assert_eq!(
        preview(
            addr,
            &moderator,
            &json!({ "type": "review", "subjects": [s_scan], "hold_seconds": 60 }),
            "investigation",
        )
        .await
        .0,
        422
    );

    // Snapshot coverage before review.
    let scan_cov_before = zero_host::catalog::scan::coverage(&pool)
        .await
        .unwrap()
        .unwrap();
    let nsfw_cov_before = zero_host::catalog::nsfw::coverage(&pool)
        .await
        .unwrap()
        .unwrap();

    // Stale fingerprint: failure changes between preview and apply -> 409.
    let review_both = json!({ "type": "review", "subjects": [s_both] });
    let stale_impact = preview(addr, &moderator, &review_both, "investigation").await;
    assert_eq!(stale_impact.0, 200, "{}", stale_impact.1);
    let stale_impact = stale_impact.1;
    assert_eq!(stale_impact["reversible"], true);
    assert_eq!(stale_impact["permanent"], false);
    assert_eq!(stale_impact["scope"], "digest");
    assert_eq!(stale_impact["future_uploads"], "unchanged");
    assert_eq!(stale_impact["requires_bulk_consent"], false);

    sqlx::query("UPDATE fhost.scans SET failure = 'storage' WHERE digest = $1")
        .bind(&d_both)
        .execute(&pool)
        .await
        .unwrap();
    let (st, body) = apply(
        addr,
        &moderator,
        &review_both,
        "investigation",
        &stale_impact,
        false,
    )
    .await;
    assert_eq!(st, 409, "{body}");

    // Bulk review (moderator) on both files.
    let bulk_review = json!({ "type": "review", "subjects": [s_scan, s_both] });
    let (st, impact) = preview(addr, &moderator, &bulk_review, "investigation").await;
    assert_eq!(st, 200, "{impact}");
    assert_eq!(impact["requires_bulk_consent"], true);
    assert_eq!(impact["reversible"], true);
    assert_eq!(impact["permanent"], false);
    let (st, body) = apply(
        addr,
        &moderator,
        &bulk_review,
        "investigation",
        &impact,
        true,
    )
    .await;
    assert_eq!(st, 200, "{body}");

    // Both files leave the unchecked list.
    assert!(
        all_pages(addr, &moderator, "unchecked=true", 10)
            .await
            .is_empty()
    );

    // Replay / reviewing an already-reviewed file is refused with 409.
    assert_eq!(
        preview(
            addr,
            &admin,
            &json!({ "type": "review", "subjects": [s_scan] }),
            "investigation",
        )
        .await
        .0,
        409
    );

    // Nothing else changed: restrictions, scores, next_at, coverage.
    assert_eq!(site.blocked_payloads().await, 0);
    assert_eq!(
        zero_host::catalog::scan::coverage(&pool)
            .await
            .unwrap()
            .unwrap(),
        scan_cov_before
    );
    assert_eq!(
        zero_host::catalog::nsfw::coverage(&pool)
            .await
            .unwrap()
            .unwrap(),
        nsfw_cov_before
    );
    let (scan_next, nsfw_next): (DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "SELECT sc.next_at, ms.next_at FROM fhost.scans sc
         JOIN fhost.media_scores ms USING (digest) WHERE sc.digest = $1",
    )
    .bind(&d_both)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(scan_next, retry_scan.parse::<DateTime<Utc>>().unwrap());
    assert_eq!(nsfw_next, retry_nsfw.parse::<DateTime<Utc>>().unwrap());

    // Reviews table stores both failures.
    let (rev_scan, rev_nsfw): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT scan_failure, nsfw_failure FROM fhost.reviews WHERE digest = $1")
            .bind(&d_both)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rev_scan.as_deref(), Some("storage"));
    assert_eq!(rev_nsfw.as_deref(), Some("decoder"));

    // ContentReview audit records are visible to moderators.
    let (st, audit_resp) = get(addr, &moderator, "/api/v1/audit").await;
    assert_eq!(st, 200, "{audit_resp}");
    let review_events: Vec<&Value> = audit_resp["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "content_review")
        .collect();
    assert_eq!(review_events.len(), 2, "{audit_resp}");

    // Same failure again keeps it out; clearing failure keeps it out.
    sqlx::query(
        "UPDATE fhost.scans
         SET failure = NULL, clean_at = clock_timestamp(), clean_revision = 1,
             engine = '1.0', signatures = 1
         WHERE digest = $1",
    )
    .bind(&d_scan)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        all_pages(addr, &moderator, "unchecked=true", 10)
            .await
            .is_empty()
    );

    // Same reason again on d_scan (`scanner`) still keeps it out!
    sqlx::query("UPDATE fhost.scans SET failure = 'scanner', failures = 2 WHERE digest = $1")
        .bind(&d_scan)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        all_pages(addr, &moderator, "unchecked=true", 10)
            .await
            .is_empty()
    );

    // A DIFFERENT failure (`storage`) brings d_scan back!
    sqlx::query("UPDATE fhost.scans SET failure = 'storage', failures = 3 WHERE digest = $1")
        .bind(&d_scan)
        .execute(&pool)
        .await
        .unwrap();
    let relisted = all_pages(addr, &moderator, "unchecked=true", 10).await;
    assert_eq!(relisted.len(), 1);
    assert_eq!(relisted[0]["subject"], s_scan);

    // Admin can review a single file too.
    let single_review = json!({ "type": "review", "subjects": [s_scan] });
    let (st, impact) = preview(addr, &admin, &single_review, "operator_request").await;
    assert_eq!(st, 200, "{impact}");
    let (st, _) = apply(
        addr,
        &admin,
        &single_review,
        "operator_request",
        &impact,
        false,
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        all_pages(addr, &admin, "unchecked=true", 10)
            .await
            .is_empty()
    );

    // Quarantine/ban (`insert_digest_restriction_tx`) deletes the fhost.reviews row.
    let q_action = json!({ "type": "quarantine", "subjects": [s_both] });
    let q_imp = previewed(addr, &moderator, &q_action).await;
    let (st, _) = apply(addr, &moderator, &q_action, "abuse", &q_imp, false).await;
    assert_eq!(st, 200);
    let rev_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM fhost.reviews WHERE digest = $1)")
            .bind(&d_both)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!rev_exists, "blocking must delete fhost.reviews row");
}

#[sqlx::test]
async fn file_history_includes_links_restrictions_system_and_actor_names(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    let l1 = site.publish(b"history-bytes", "h1").await;
    let l2 = site.publish(b"history-bytes", "h2").await;
    let other = site.publish(b"other-history", "other").await;
    let content_subject = site.content_subject(&l1).await;
    let l1_subject = site.link_subject(&l1).await;
    let l2_subject = site.link_subject(&l2).await;
    let other_subject = site.content_subject(&other).await;

    // 1. System audit record on content_subject (`nsfw_block`).
    sqlx::query(
        "INSERT INTO fhost.staff_audit (actor_kind, actor_id, subject_id, action, reason)
         VALUES ('system', NULL, $1::uuid, 'nsfw_block', 'nsfw')",
    )
    .bind(&content_subject)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Moderator removes l1 (`link_remove` on l1_subject).
    let rm_action = json!({ "type": "remove_link", "subjects": [l1_subject] });
    let rm_imp = previewed(addr, &moderator, &rm_action).await;
    assert_eq!(
        apply(addr, &moderator, &rm_action, "abuse", &rm_imp, false)
            .await
            .0,
        200
    );

    // 3. Admin quarantines content (`content_quarantine` on content_subject).
    let q_action = json!({ "type": "quarantine", "subjects": [content_subject] });
    let q_imp = preview(addr, &admin, &q_action, "policy_violation").await.1;
    assert_eq!(
        apply(addr, &admin, &q_action, "policy_violation", &q_imp, false)
            .await
            .0,
        200
    );

    // Find the link restriction and digest restriction IDs.
    let link_restr_id: String = sqlx::query_scalar(
        "SELECT id::text FROM fhost.restrictions WHERE link_id = $1 AND lifted_at IS NULL",
    )
    .bind(&l1.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let digest_restr_id: String = sqlx::query_scalar(
        "SELECT id::text FROM fhost.restrictions
         WHERE digest = $1 AND scope = 'digest' AND lifted_at IS NULL",
    )
    .bind(sha(b"history-bytes"))
    .fetch_one(&pool)
    .await
    .unwrap();

    // 4. Audit record keyed directly on a restriction UUID.
    sqlx::query(
        "INSERT INTO fhost.staff_audit (actor_kind, actor_id, subject_id, action, reason)
         SELECT 'staff', id, $1::uuid, 'restriction_restore', 'false_positive'
         FROM fhost.staff_accounts WHERE name = 'mod1'",
    )
    .bind(&digest_restr_id)
    .execute(&pool)
    .await
    .unwrap();

    // 5. Moderator restores the link restriction (`restriction_restore` on l1_subject).
    let rst_action = json!({ "type": "restore", "restriction_ids": [link_restr_id] });
    let rst_imp = preview(addr, &moderator, &rst_action, "false_positive")
        .await
        .1;
    assert_eq!(
        apply(
            addr,
            &moderator,
            &rst_action,
            "false_positive",
            &rst_imp,
            false
        )
        .await
        .0,
        200
    );

    // 6. Admin-only action (`account_update`) keyed on content_subject to verify MODERATOR_ACTIONS filter,
    //    plus an unrelated action on `other_subject`.
    sqlx::query(
        "INSERT INTO fhost.staff_audit (actor_kind, actor_id, subject_id, action, reason)
         SELECT 'staff', id, $1::uuid, 'account_update', 'administration'
         FROM fhost.staff_accounts WHERE name = 'admin'",
    )
    .bind(&content_subject)
    .execute(&pool)
    .await
    .unwrap();
    let other_act = json!({ "type": "ban", "subjects": [other_subject] });
    let other_imp = preview(addr, &admin, &other_act, "spam").await.1;
    assert_eq!(
        apply(addr, &admin, &other_act, "spam", &other_imp, false)
            .await
            .0,
        200
    );

    // Helper to collect all pages of `/files/{subject}/audit`.
    let collect_history = |subj: &str, session: &Session, limit: u32| {
        let session = session.clone();
        let subj = subj.to_owned();
        async move {
            let mut events = Vec::new();
            let mut before: Option<i64> = None;
            loop {
                let mut path = format!("/api/v1/files/{subj}/audit?limit={limit}");
                if let Some(b) = before {
                    path.push_str(&format!("&before={b}"));
                }
                let (st, body) = get(addr, &session, &path).await;
                assert_eq!(st, 200, "{path}: {body}");
                let page = body["events"].as_array().unwrap();
                events.extend(page.iter().cloned());
                match body["next_before"].as_i64() {
                    Some(next) => before = Some(next),
                    None => break,
                }
            }
            events
        }
    };

    // Paginate by 2 as moderator via content_subject AND via l2_subject (another link of the same file).
    let mod_from_content = collect_history(&content_subject, &moderator, 2).await;
    let mod_from_link = collect_history(&l2_subject, &moderator, 2).await;
    assert_eq!(mod_from_content, mod_from_link);

    // Moderator sees: restriction_restore (l1_subject), restriction_restore (digest_restr_id),
    // content_quarantine (content_subject), link_remove (l1_subject), nsfw_block (system).
    // Moderator does NOT see `account_update` nor `other_subject`.
    let mod_actions: Vec<(&str, Option<&str>)> = mod_from_content
        .iter()
        .map(|e| (e["action"].as_str().unwrap(), e["actor_name"].as_str()))
        .collect();
    assert_eq!(
        mod_actions,
        vec![
            ("restriction_restore", Some("mod1")),
            ("restriction_restore", Some("mod1")),
            ("content_quarantine", Some("admin")),
            ("link_remove", Some("mod1")),
            ("nsfw_block", None),
        ],
        "{mod_from_content:?}"
    );
    // Strict descending seq order.
    let seqs: Vec<i64> = mod_from_content
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[0] > w[1]), "{seqs:?}");

    // Admin sees `account_update` as well.
    let admin_events = collect_history(&content_subject, &admin, 10).await;
    assert_eq!(admin_events.len(), 6, "{admin_events:?}");
    assert_eq!(admin_events[0]["action"], "account_update");
    assert_eq!(admin_events[0]["actor_name"], "admin");

    // GET /audit also carries `actor_name`.
    let (st, global_audit) = get(addr, &moderator, "/api/v1/audit?limit=10").await;
    assert_eq!(st, 200, "{global_audit}");
    let first_ban = global_audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "content_ban")
        .unwrap();
    assert_eq!(first_ban["actor_name"], "admin");

    // Error & boundary cases.
    assert_eq!(
        get(
            addr,
            &moderator,
            &format!("/api/v1/files/{}/audit", Uuid::new_v4())
        )
        .await
        .0,
        404
    );
    assert_eq!(
        get(
            addr,
            &moderator,
            &format!("/api/v1/files/{content_subject}/audit?subject={content_subject}")
        )
        .await
        .0,
        400
    );
    assert_eq!(
        get(
            addr,
            &moderator,
            &format!("/api/v1/files/{content_subject}/audit?limit=0")
        )
        .await
        .0,
        400
    );
    assert_eq!(
        raw(
            addr,
            "GET",
            &format!("/api/v1/files/{content_subject}/audit"),
            &[("Host", HOST)],
            ""
        )
        .await
        .0,
        401
    );
}

#[sqlx::test]
async fn file_answer_tells_when_the_content_last_scanned_clean(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    let link = site.publish(b"clean-at-bytes", "c").await;
    let path = format!("/api/v1/files/{}", site.content_subject(&link).await);
    let digest = sha(b"clean-at-bytes");
    let file = async || {
        let (status, file) = get(addr, &admin, &path).await;
        assert_eq!(status, 200, "{file}");
        file
    };

    let never = file().await;
    assert_eq!(never.get("clean_at"), Some(&serde_json::Value::Null));
    assert!(never["scan_failure"].is_null(), "{never}");

    sqlx::query(
        "INSERT INTO fhost.scans (digest, clean_at, clean_revision, engine, signatures)
         VALUES ($1, '2026-01-02T03:04:05Z', 1, 'test', 1)",
    )
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    let clean = file().await;
    assert_eq!(clean["clean_at"], "2026-01-02T03:04:05+00:00");
    assert!(clean["scan_failure"].is_null(), "{clean}");

    sqlx::query("UPDATE fhost.scans SET failure = 'scanner', failures = 1 WHERE digest = $1")
        .bind(&digest)
        .execute(&pool)
        .await
        .unwrap();
    let failing = file().await;
    assert_eq!(failing["clean_at"], clean["clean_at"]);
    assert_eq!(failing["scan_failure"]["failure"], "scanner");

    sqlx::query(
        "UPDATE fhost.scans SET infected_at = now(), detection = 'Test.Signature'
         WHERE digest = $1",
    )
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.restrictions
             (id, scope, digest, source, kind, reason, created_by_kind)
         VALUES (gen_random_uuid(), 'digest', $1, 'scanner', 'malware', 'malware', 'system')",
    )
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    let infected = file().await;
    assert_eq!(infected["clean_at"], clean["clean_at"]);
    assert_eq!(infected["malware"]["detection"], "Test.Signature");
}

#[sqlx::test]
async fn search_finds_names_and_lists_tell_types(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;
    let found = async |text: &str| {
        let (status, body) = send(
            addr,
            &moderator,
            "POST",
            "/api/v1/files/search",
            &json!({ "text": text }),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let names: Vec<String> = body["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["name"].as_str().unwrap().to_owned())
            .collect();
        (names, body)
    };

    let report = site
        .publish_ext(b"s-1", "Quarterly report 2027", ".pdf")
        .await;
    let old = site.publish_ext(b"s-2", "old-report", ".txt").await;
    site.publish_ext(b"s-3", "airport", ".txt").await;
    site.publish_ext(b"s-4", "re_a_port", ".txt").await;
    site.publish_ext(b"s-5", "\u{dc}bersicht 100%", ".txt")
        .await;
    // One content under two names, of which the newer is not the one looked for.
    site.publish_ext(b"s-6", "zebra", ".txt").await;
    site.publish_ext(b"s-6", "aardvark", ".txt").await;

    // Shorter names first, then its letters in order, then what is spelled alike.
    let (names, body) = found("REPORT").await;
    assert_eq!(
        names,
        [
            "old-report",
            "Quarterly report 2027",
            "re_a_port",
            "airport"
        ]
    );
    assert_eq!(body["more"], false);
    assert_eq!(
        found("2027 quart").await.0,
        ["Quarterly report 2027"],
        "in any order"
    );
    assert_eq!(found("qrtrprt").await.0, ["Quarterly report 2027"]);
    assert!(found("reprot").await.0.contains(&"old-report".to_owned()));
    assert_eq!(found("\u{fc}bersicht").await.0, ["\u{dc}bersicht 100%"]);
    // Nothing stands for anything else.
    assert_eq!(found("%").await.0, ["\u{dc}bersicht 100%"]);
    assert_eq!(found("_").await.0, ["re_a_port"]);
    assert_eq!(found("zzzz").await.0, [""; 0]);
    assert_eq!(found(r"\'(.*").await.0, [""; 0]);
    assert_eq!(found("zebra").await.0, ["zebra"]);
    assert_eq!(found("aardvark").await.0, ["aardvark"]);

    // Whatever became of them.
    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 day' WHERE id = $1",
    )
    .bind(&old.id)
    .execute(&pool)
    .await
    .unwrap();
    let action = json!({ "type": "quarantine", "subjects": [site.content_subject(&report).await] });
    let imp = previewed(addr, &moderator, &action).await;
    let (status, body) = apply(addr, &moderator, &action, "abuse", &imp, false).await;
    assert_eq!(status, 200, "{body}");
    let (names, body) = found("report").await;
    assert_eq!(names.len(), 4);
    assert_eq!(body["files"][1]["blocked"], true);

    // The type is that of the name, and says so when the content is something else.
    assert_eq!(body["files"][1]["type"], "pdf");
    assert_eq!(body["files"][1]["really"], Value::Null, "nobody looked");
    sqlx::query(
        "INSERT INTO fhost.generation_facts (generation, revision, byte_kind, byte_class)
         SELECT generation, 1, 'binary', 'zip' FROM fhost.payloads p JOIN fhost.links l USING (digest)
         WHERE l.id = $1",
    )
    .bind(&old.id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = found("old-report").await;
    assert_eq!(body["files"][0]["type"], "txt");
    assert_eq!(body["files"][0]["really"], "zip");

    let (_, body) = found(&"x".repeat(1000)).await;
    assert_eq!(body["files"], json!([]));
    for bad in ["", "  ", "a\u{0}b"] {
        let text = json!({ "text": bad });
        let (status, _) = send(addr, &moderator, "POST", "/api/v1/files/search", &text).await;
        assert_eq!(status, 400, "{bad:?}");
    }
    let headers = [
        ("Host", HOST),
        ("Origin", ORIGIN),
        ("Content-Type", "application/json"),
    ];
    let (status, _) = raw(
        addr,
        "POST",
        "/api/v1/files/search",
        &headers,
        r#"{"text":"a"}"#,
    )
    .await;
    assert_eq!(status, 401);
    // Only the quarantine above is on record.
    let (_, log) = get(addr, &admin, "/api/v1/audit?limit=100").await;
    assert!(!log.to_string().contains("search"), "{log}");
}
