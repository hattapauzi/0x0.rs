//! Server status endpoint (`GET /api/v1/status`), `GET /api/v1/me` version,
//! `status::healthy`, `sandbox::answers`, caching/coalescing, timeouts, locked tables,
//! secrets exclusion, and exhaustive settings classification.

#[allow(dead_code)]
#[path = "support/replica.rs"]
mod support;

use std::{
    collections::HashSet,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, types::chrono::Utc};
use support::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    task::JoinSet,
};
use zero_host::{
    catalog::{ByteKind, CanonicalName, Catalog, Link, nsfw, scan as policies},
    media::{Sampling, sandbox},
    retention::Retention,
    staff::status::{self, ALLOWED_SETTINGS, HIDDEN_SETTINGS},
};

fn sha(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

async fn publish_ext(
    catalog: &Catalog,
    bytes: &'static [u8],
    basename: &str,
    extension: &str,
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
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap()
}

fn spawn_sidecar_ping_server(socket: &Path, hang: bool) {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if hang {
                    let mut buf = [0u8; 64];
                    let _ = stream.read(&mut buf).await;
                    std::future::pending::<()>().await;
                } else {
                    let mut hdr = [0u8; 16];
                    if stream.read_exact(&mut hdr).await.is_ok() {
                        // STATUS_INVALID = 1, length = 0
                        let reply = [b'0', b'X', b'0', b'R', 1, 0, 0, 0, 0];
                        let _ = stream.write_all(&reply).await;
                    }
                }
            });
        }
    });
}

fn spawn_clamd_server(socket: &Path, signed_at_unix: i64, hang: bool) {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if hang {
                    let mut buf = [0u8; 64];
                    let _ = stream.read(&mut buf).await;
                    std::future::pending::<()>().await;
                } else {
                    let mut buf = [0u8; 16];
                    let _ = stream.read(&mut buf).await;
                    let ts = sqlx::types::chrono::DateTime::from_timestamp(signed_at_unix, 0)
                        .unwrap()
                        .format("%a %b %e %H:%M:%S %Y");
                    let reply = format!("ClamAV 1.4.2/27500/{ts}\0");
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
}

fn spawn_scorer_server(socket: &Path, hang: bool) {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if hang {
                    let mut buf = [0u8; 64];
                    let _ = stream.read(&mut buf).await;
                    std::future::pending::<()>().await;
                } else {
                    let mut hdr = [0u8; 10];
                    if stream.read_exact(&mut hdr).await.is_ok() {
                        let mut reply = vec![b'0', b'X', b'0', b'S', 1];
                        reply.extend_from_slice(&[0xab; 32]);
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.shutdown().await;
                    }
                }
            });
        }
    });
}

#[sqlx::test]
async fn access_control_and_version(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let addr = replica.admin;
    let admin = login(addr, "admin").await;
    create_moderator(addr, &admin, "mod1").await;
    let moderator = login(addr, "mod1").await;

    // Issue a fetch token and confirm it cannot access GET /status.
    let (tok_status, tok_body) = send(
        addr,
        &admin,
        "POST",
        "/api/v1/tokens",
        &json!({ "name": "fetch-only", "scope": "fetch" }),
    )
    .await;
    assert_eq!(tok_status, 201, "{tok_body}");
    let bearer = format!("Bearer {}", tok_body["token"].as_str().unwrap());

    // Unauthenticated -> 401
    let (status, _) = raw(addr, "GET", "/api/v1/status", &[("Host", HOST)], "").await;
    assert_eq!(status, 401);

    // Fetch token -> 401
    let (status, _) = raw(
        addr,
        "GET",
        "/api/v1/status",
        &[("Host", HOST), ("Authorization", &bearer)],
        "",
    )
    .await;
    assert_eq!(status, 401);

    // Wrong host -> 403
    let (status, _) = raw(
        addr,
        "GET",
        "/api/v1/status",
        &[("Host", "wrong.example"), ("Cookie", &admin.cookie)],
        "",
    )
    .await;
    assert_eq!(status, 403);

    // Wrong origin -> 403
    let (status, _) = raw(
        addr,
        "GET",
        "/api/v1/status",
        &[
            ("Host", HOST),
            ("Origin", "https://wrong.example"),
            ("Cookie", &admin.cookie),
        ],
        "",
    )
    .await;
    assert_eq!(status, 403);

    // Unexpected query -> 400
    let (status, _) = get(addr, &admin, "/api/v1/status?extra=1").await;
    assert_eq!(status, 400);

    // Moderator and admin -> 200, and version present in both /me and /status.
    for (role, session) in [("moderator", &moderator), ("admin", &admin)] {
        let (me_status, me) = get(addr, session, "/api/v1/me").await;
        assert_eq!(me_status, 200, "{role}: {me}");
        assert_eq!(me["version"], env!("CARGO_PKG_VERSION"), "{role}: {me}");

        let (st_status, body) = get(addr, session, "/api/v1/status").await;
        assert_eq!(st_status, 200, "{role}: {body}");
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"), "{role}: {body}");
    }
}

#[sqlx::test]
async fn counts_and_verdict_equal_policy_status(pool: PgPool) {
    let site = Site::new(&pool).await;
    let db_url = database_url(&pool).await;
    let run_policy_status = || {
        Command::new(env!("CARGO_BIN_EXE_0x0"))
            .args(["policy", "status"])
            .env_clear()
            .env("DATABASE_URL", &db_url)
            .output()
            .unwrap()
    };

    // 1) Never configured: policy status exits 1, status says healthy = false, malware = null.
    {
        let replica = site.replica().await;
        let admin = login(replica.admin, "admin").await;
        let ps = run_policy_status();
        assert_eq!(ps.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&ps.stdout),
            "scanning was never configured\n"
        );
        let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["healthy"], false, "{body}");
        assert!(body["malware"].is_null(), "{body}");
        assert!(body["nsfw"].is_null(), "{body}");
        assert!(!status::healthy(None, None));
    }

    // Publish files first (while scan policy is not yet requiring scans), then apply policy.
    let clean_link = publish_ext(&site.catalog, b"clean-bytes", "clean", ".txt").await;
    let scored_link = publish_ext(&site.catalog, b"scored-pic", "scored", ".jpg").await;
    let flagged_link = publish_ext(&site.catalog, b"flagged-pic", "flagged", ".jpg").await;
    let allowed_link = publish_ext(&site.catalog, b"allowed-pic", "allowed", ".jpg").await;
    let unsupported_link = publish_ext(&site.catalog, b"unsup-pic", "unsup", ".jpg").await;
    let blocked_link = publish_ext(&site.catalog, b"blocked-bytes", "blocked", ".txt").await;

    // Configure virus=required and nsfw=detect.
    let rule = nsfw::Policy {
        revision: 0,
        mode: nsfw::Mode::Detect,
        threshold: 0.8,
        sampling: Sampling {
            seconds: 5,
            max_frames: 120,
        },
        max_bytes: 1000,
    };
    policies::apply(&pool, true, 7, Some(&rule)).await.unwrap();

    for l in [
        &clean_link,
        &scored_link,
        &flagged_link,
        &allowed_link,
        &unsupported_link,
    ] {
        sqlx::query(
            "INSERT INTO fhost.scans (digest, clean_at, clean_revision, engine, signatures)
             SELECT digest, clock_timestamp(), 1, 'ClamAV-1', 100 FROM fhost.links WHERE id = $1",
        )
        .bind(&l.id)
        .execute(&pool)
        .await
        .unwrap();
    }
    // Blocked payload via manual digest restriction
    sqlx::query(
        "INSERT INTO fhost.restrictions (id, digest, scope, source, kind, reason, created_by_kind)
         SELECT gen_random_uuid(), digest, 'digest', 'manual', 'ban', 'abuse', 'system'
         FROM fhost.links WHERE id = $1",
    )
    .bind(&blocked_link.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE fhost.payloads p SET blocked = true FROM fhost.links l
         WHERE l.id = $1 AND l.digest = p.digest",
    )
    .bind(&blocked_link.id)
    .execute(&pool)
    .await
    .unwrap();

    // Scores
    sqlx::query(
        "INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
         SELECT digest, repeat('a', 64), 5, 120, 0.1, 1, '{}', clock_timestamp() FROM fhost.links WHERE id = $1",
    )
    .bind(&scored_link.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
         SELECT digest, repeat('a', 64), 5, 120, 0.95, 1, '{0}', clock_timestamp() FROM fhost.links WHERE id = $1",
    )
    .bind(&flagged_link.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at, allowed_at)
         SELECT digest, repeat('a', 64), 5, 120, 0.99, 1, '{0}', clock_timestamp(), clock_timestamp() FROM fhost.links WHERE id = $1",
    )
    .bind(&allowed_link.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.media_scores (digest, failure, failures, failed_revision)
         SELECT digest, 'unsupported', 1, 2 FROM fhost.links WHERE id = $1",
    )
    .bind(&unsupported_link.id)
    .execute(&pool)
    .await
    .unwrap();

    // 2) Healthy case (unsupported is not failing_here, so policy status is healthy = true).
    {
        let replica = site.replica().await;
        let admin = login(replica.admin, "admin").await;
        let ps = run_policy_status();
        assert_eq!(
            ps.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&ps.stdout)
        );
        let ps_out = String::from_utf8_lossy(&ps.stdout);
        let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
        assert_eq!(st, 200, "{body}");

        let mal_cov = policies::coverage(&pool).await.unwrap();
        let nsfw_cov = nsfw::coverage(&pool).await.unwrap();
        assert_eq!(
            body["healthy"],
            json!(status::healthy(mal_cov.as_ref(), nsfw_cov.as_ref()))
        );
        assert_eq!(body["healthy"], true, "{ps_out}\n{body}");

        let m = mal_cov.unwrap();
        assert_eq!(body["malware"]["clean"], m.clean);
        assert_eq!(body["malware"]["never_scanned"], m.never_scanned);
        assert_eq!(body["malware"]["overdue"], m.overdue);
        assert_eq!(body["malware"]["too_large"], m.too_large);
        assert_eq!(body["malware"]["failing"], m.failing);
        assert_eq!(body["malware"]["infected"], m.infected);
        assert!(ps_out.contains(&format!(
            "clean={} never_scanned={} overdue={} too_large={} failing={} infected={}",
            m.clean, m.never_scanned, m.overdue, m.too_large, m.failing, m.infected
        )));

        let n = nsfw_cov.unwrap();
        assert_eq!(body["nsfw"]["scored"], n.scored);
        assert_eq!(body["nsfw"]["flagged"], n.flagged);
        assert_eq!(body["nsfw"]["allowed"], n.allowed);
        assert_eq!(body["nsfw"]["never_scored"], n.never_scored);
        assert_eq!(body["nsfw"]["not_checkable"], n.not_checkable);
        assert_eq!(body["nsfw"]["failing"], n.failing);
        assert_eq!(body["nsfw"]["blocked"], n.blocked);
        assert!(ps_out.contains(&format!(
            "scored={} flagged={} allowed={} never_scored={} not_checkable={} failing={} blocked={}",
            n.scored, n.flagged, n.allowed, n.never_scored, n.not_checkable, n.failing, n.blocked
        )));

        assert_eq!(body["lists"]["flagged"], 1);
        assert_eq!(body["lists"]["unchecked"], 1);
        assert_eq!(body["lists"]["blocked"], 1);
        assert_eq!(body["storage"]["files"], 6);
        assert!(body["storage"]["bytes"].as_i64().unwrap() > 0);
    }

    // 3) Unhealthy via malware failing.
    sqlx::query(
        "UPDATE fhost.scans SET clean_at = NULL, clean_revision = NULL, engine = NULL, signatures = NULL,
         failure = 'scanner', failures = 1 FROM fhost.links l
         WHERE l.id = $1 AND fhost.scans.digest = l.digest",
    )
    .bind(&clean_link.id)
    .execute(&pool)
    .await
    .unwrap();
    {
        let replica = site.replica().await;
        let admin = login(replica.admin, "admin").await;
        let ps = run_policy_status();
        assert_eq!(ps.status.code(), Some(1));
        let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
        assert_eq!(st, 200);
        assert_eq!(body["healthy"], false, "{body}");
        let mal_cov = policies::coverage(&pool).await.unwrap();
        let nsfw_cov = nsfw::coverage(&pool).await.unwrap();
        assert!(!status::healthy(mal_cov.as_ref(), nsfw_cov.as_ref()));
        assert_eq!(body["malware"]["failing"], 1);
        assert_eq!(body["lists"]["unchecked"], 2);
    }

    // 4) Malware fixed, unhealthy via nsfw failing_here ('scorer').
    sqlx::query(
        "UPDATE fhost.scans SET clean_at = clock_timestamp(), clean_revision = 1, engine = 'ClamAV-1', signatures = 100,
         failure = NULL, failures = 0 FROM fhost.links l
         WHERE l.id = $1 AND fhost.scans.digest = l.digest",
    )
    .bind(&clean_link.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE fhost.media_scores SET failure = 'scorer', failures = 1 FROM fhost.links l
         WHERE l.id = $1 AND fhost.media_scores.digest = l.digest",
    )
    .bind(&unsupported_link.id)
    .execute(&pool)
    .await
    .unwrap();
    {
        let replica = site.replica().await;
        let admin = login(replica.admin, "admin").await;
        let ps = run_policy_status();
        assert_eq!(ps.status.code(), Some(1));
        let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
        assert_eq!(st, 200);
        assert_eq!(body["healthy"], false, "{body}");
        assert_eq!(body["nsfw"]["failing"], 1);
        assert_eq!(body["nsfw"]["failing_here"], 1);
    }
}

#[sqlx::test]
async fn twenty_concurrent_requests_run_only_one_count(pool: PgPool) {
    let site = Site::new(&pool).await;
    site.publish(b"one-file", "one").await;
    let replica = site.replica().await;
    let admin = login(replica.admin, "admin").await;

    let mut set = JoinSet::new();
    for _ in 0..20 {
        let addr = replica.admin;
        let session = admin.clone();
        set.spawn(async move { get(addr, &session, "/api/v1/status").await });
    }
    let mut counted_at = None;
    let mut count = 0;
    while let Some(res) = set.join_next().await {
        let (st, body) = res.unwrap();
        assert_eq!(st, 200, "{body}");
        let ts = body["counted_at"].as_str().unwrap().to_owned();
        if let Some(prev) = &counted_at {
            assert_eq!(prev, &ts);
        } else {
            counted_at = Some(ts);
        }
        count += 1;
    }
    assert_eq!(count, 20);
}

#[sqlx::test]
async fn cached_counts_with_fresh_component_states(pool: PgPool) {
    let site = Site::new(&pool).await;
    site.publish(b"first-file", "first").await;
    let sock_dir = tempfile::tempdir().unwrap();
    let media_sock = sock_dir.path().join("media.sock");
    spawn_sidecar_ping_server(&media_sock, false);

    let replica = site
        .replica_with(
            &site.dir.path().join("scratch"),
            ORIGIN,
            &[
                ("ACCESS_STATUS_SECONDS", "60"),
                ("MEDIA_SANDBOX_SOCKET", media_sock.to_str().unwrap()),
            ],
        )
        .await;
    let admin = login(replica.admin, "admin").await;

    let (st1, body1) = get(replica.admin, &admin, "/api/v1/status").await;
    assert_eq!(st1, 200, "{body1}");
    assert_eq!(body1["storage"]["files"], 1);
    let media1 = body1["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "media")
        .unwrap();
    assert_eq!(media1["state"], "ok");

    // Mutate DB and break the media socket; second request within TTL returns same counted_at
    // and cached storage count, but fresh failed component state.
    site.publish(b"second-file", "second").await;
    let _ = std::fs::remove_file(&media_sock);

    let (st2, body2) = get(replica.admin, &admin, "/api/v1/status").await;
    assert_eq!(st2, 200, "{body2}");
    assert_eq!(body2["counted_at"], body1["counted_at"]);
    assert_eq!(body2["storage"]["files"], 1);
    let media2 = body2["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "media")
        .unwrap();
    assert_eq!(media2["state"], "failed");
}

#[sqlx::test]
async fn hanging_component_fails_after_five_seconds_without_delaying_others(pool: PgPool) {
    let site = Site::new(&pool).await;
    let sock_dir = tempfile::tempdir().unwrap();
    let media_sock = sock_dir.path().join("media-hang.sock");
    let frames_sock = sock_dir.path().join("frames-ok.sock");
    let previews_sock = sock_dir.path().join("previews-ok.sock");
    let scorer_sock = sock_dir.path().join("scorer-ok.sock");
    let clamd_sock = sock_dir.path().join("clamd-ok.sock");

    spawn_sidecar_ping_server(&media_sock, true);
    spawn_sidecar_ping_server(&frames_sock, false);
    spawn_sidecar_ping_server(&previews_sock, false);
    spawn_scorer_server(&scorer_sock, false);
    spawn_clamd_server(&clamd_sock, Utc::now().timestamp() - 3600, false);

    assert!(sandbox::answers(&frames_sock).await);
    let started_ping = Instant::now();
    assert!(!sandbox::answers(&media_sock).await);
    let ping_elapsed = started_ping.elapsed();
    assert!(
        ping_elapsed >= Duration::from_secs(4) && ping_elapsed < Duration::from_secs(7),
        "sandbox::answers took {ping_elapsed:?}"
    );

    let replica = site
        .replica_with(
            &site.dir.path().join("scratch"),
            ORIGIN,
            &[
                ("MEDIA_SANDBOX_SOCKET", media_sock.to_str().unwrap()),
                ("SCAN_NSFW_FRAMES_SOCKET", frames_sock.to_str().unwrap()),
                ("ACCESS_PREVIEW_SOCKET", previews_sock.to_str().unwrap()),
                ("SCAN_NSFW_SCORER_SOCKET", scorer_sock.to_str().unwrap()),
                ("SCAN_CLAMD_SOCKET", clamd_sock.to_str().unwrap()),
            ],
        )
        .await;
    let admin = login(replica.admin, "admin").await;

    let started = Instant::now();
    let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
    let elapsed = started.elapsed();
    assert_eq!(st, 200, "{body}");
    assert!(
        elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(8),
        "status took {elapsed:?}"
    );

    let comps = body["components"].as_array().unwrap();
    let by_name = |name: &str| comps.iter().find(|c| c["name"] == name).unwrap();
    assert_eq!(by_name("database")["state"], "ok");
    assert_eq!(by_name("storage")["state"], "ok");
    assert_eq!(by_name("media")["state"], "failed");
    assert_eq!(by_name("frames")["state"], "ok");
    assert_eq!(by_name("previews")["state"], "ok");
    assert_eq!(by_name("scorer")["state"], "ok");
    assert_eq!(by_name("malware scanner")["state"], "ok");
    assert!(
        by_name("malware scanner")["detail"]
            .as_str()
            .unwrap()
            .contains("1h"),
        "{}",
        by_name("malware scanner")
    );
}

#[sqlx::test]
async fn locked_scan_tables_return_null_for_those_parts_and_keep_the_rest(pool: PgPool) {
    let site = Site::new(&pool).await;
    let f1 = publish_ext(&site.catalog, b"file-1", "f1", ".txt").await;
    let f2 = publish_ext(&site.catalog, b"file-2", "f2", ".txt").await;
    policies::apply(&pool, true, 7, None).await.unwrap();
    sqlx::query(
        "INSERT INTO fhost.restrictions (id, digest, scope, source, kind, reason, created_by_kind)
         SELECT gen_random_uuid(), digest, 'digest', 'manual', 'ban', 'abuse', 'system'
         FROM fhost.links WHERE id = $1",
    )
    .bind(&f2.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE fhost.payloads p SET blocked = true FROM fhost.links l
         WHERE l.id = $1 AND l.digest = p.digest",
    )
    .bind(&f2.id)
    .execute(&pool)
    .await
    .unwrap();
    let _ = f1;

    let replica = site.replica().await;
    let admin = login(replica.admin, "admin").await;

    let mut lock_tx = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE fhost.scans, fhost.media_scores IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock_tx)
        .await
        .unwrap();

    let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
    lock_tx.rollback().await.unwrap();

    assert_eq!(st, 200, "{body}");
    assert!(body["malware"].is_null(), "{body}");
    assert!(body["nsfw"].is_null(), "{body}");
    assert!(body["healthy"].is_null(), "{body}");
    assert!(body["lists"]["flagged"].is_null(), "{body}");
    assert!(body["lists"]["unchecked"].is_null(), "{body}");
    assert_eq!(body["lists"]["blocked"], 1, "{body}");
    assert_eq!(body["storage"]["files"], 2, "{body}");
    assert!(body["storage"]["bytes"].as_i64().unwrap() > 0, "{body}");
    assert_eq!(body["jobs"].as_array().unwrap().len(), 7, "{body}");
    assert_eq!(body["components"].as_array().unwrap().len(), 7, "{body}");
    assert!(!body["settings"].as_array().unwrap().is_empty(), "{body}");
}

#[sqlx::test]
async fn job_kinds_that_never_ran_are_listed(pool: PgPool) {
    let site = Site::new(&pool).await;
    {
        let replica = site.replica().await;
        let admin = login(replica.admin, "admin").await;
        let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
        assert_eq!(st, 200, "{body}");
        let jobs = body["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 7);
        for kind in [
            "reclaim",
            "attribution",
            "bans",
            "purges",
            "housekeeping",
            "scans",
            "nsfw",
        ] {
            let job = jobs.iter().find(|j| j["kind"] == kind).unwrap();
            assert!(job["last_success"].is_null(), "{job}");
            assert_eq!(job["running"], false, "{job}");
            assert!(job["waiting_since"].is_null(), "{job}");
            assert!(job["last_failure"].is_null(), "{job}");
        }
    }

    // Insert succeeded, running, pending, and failed jobs.
    sqlx::query(
        "INSERT INTO fhost.jobs (id, kind, state, finished_at)
         VALUES (gen_random_uuid(), 'reclaim', 'succeeded', clock_timestamp() - interval '10 minutes')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.jobs (id, kind, state, lease_token, lease_until)
         VALUES (gen_random_uuid(), 'bans', 'running', gen_random_uuid(), clock_timestamp() + interval '2 minutes')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.jobs (id, kind, state, created_at)
         VALUES (gen_random_uuid(), 'purges', 'pending', clock_timestamp() - interval '3 minutes')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.jobs (id, kind, state, failure, finished_at)
         VALUES (gen_random_uuid(), 'scans', 'failed', 'scanner', clock_timestamp() - interval '5 minutes')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let replica = site.replica().await;
    let admin = login(replica.admin, "admin").await;
    let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
    assert_eq!(st, 200, "{body}");
    let jobs = body["jobs"].as_array().unwrap();
    let find = |kind: &str| jobs.iter().find(|j| j["kind"] == kind).unwrap();
    assert!(!find("reclaim")["last_success"].is_null());
    assert_eq!(find("bans")["running"], true);
    assert!(!find("purges")["waiting_since"].is_null());
    assert_eq!(find("scans")["last_failure"]["failure"], "scanner");
    assert!(!find("scans")["last_failure"]["at"].is_null());
}

#[sqlx::test]
async fn secrets_never_appear_in_status(pool: PgPool) {
    let site = Site::new(&pool).await;
    let marker_dir = tempfile::tempdir().unwrap();
    let data_dir = marker_dir.path().join("MARKER_STORAGE_ROOT");
    let scratch_dir = marker_dir.path().join("MARKER_STORAGE_SCRATCH");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&scratch_dir).unwrap();

    // Ensure storage marker exists in data_dir for this replica.
    let db_url = database_url(&pool).await;
    let separator = if db_url.contains('?') { "&" } else { "?" };
    let marked_db_url = format!("{db_url}{separator}application_name=MARKER_DB_URL");
    let db_url_file = marker_dir.path().join("MARKER_DB_URL_FILE");
    std::fs::write(&db_url_file, &marked_db_url).unwrap();

    let (public_bind, admin_bind) = server_addrs();
    // Use unique ports in public/admin bind that don't collide with other settings.
    let public_bind = std::net::SocketAddr::new(public_bind.ip(), 19341);
    let admin_bind = std::net::SocketAddr::new(admin_bind.ip(), 19342);

    let media_sock = marker_dir.path().join("MARKER_MEDIA_SOCK");
    let clamd_sock = marker_dir.path().join("MARKER_CLAMD_SOCK");
    let scorer_sock = marker_dir.path().join("MARKER_SCORER_SOCK");
    let frames_sock = marker_dir.path().join("MARKER_FRAMES_SOCK");
    let preview_sock = marker_dir.path().join("MARKER_PREVIEW_SOCK");

    let mut child = Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(["serve"])
        .env_clear()
        .env("DATABASE_URL_FILE", &db_url_file)
        .env("PUBLIC_BIND", public_bind.to_string())
        .env("ADMIN_BIND", admin_bind.to_string())
        .env("PUBLIC_ORIGIN", "https://public.example")
        .env("STORAGE_BACKEND", "local")
        .env("STORAGE_ROOT", &data_dir)
        .env("STORAGE_SCRATCH", &scratch_dir)
        .env("ACCESS_TRUSTED_PROXIES", "198.51.100.77/32")
        .env("ACCESS_STAFF_ORIGIN", "https://marker-staff-origin.example")
        .env("MEDIA_SANDBOX_SOCKET", &media_sock)
        .env("SCAN_CLAMD_SOCKET", &clamd_sock)
        .env("SCAN_NSFW_SCORER_SOCKET", &scorer_sock)
        .env("SCAN_NSFW_FRAMES_SOCKET", &frames_sock)
        .env("ACCESS_PREVIEW_SOCKET", &preview_sock)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    wait_ready(&mut child, admin_bind).await;

    // Login against the custom staff origin using TcpStream to read the Set-Cookie header.
    let login_body = json!({ "name": "admin", "password": PASSWORD }).to_string();
    let mut stream = tokio::net::TcpStream::connect(admin_bind).await.unwrap();
    let req = format!(
        "POST /api/v1/sessions HTTP/1.1\r\nHost: marker-staff-origin.example\r\n\
         Origin: https://marker-staff-origin.example\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
        login_body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    let cookie = resp
        .split_once("__Host-0x0=")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap();
    let cookie = format!("__Host-0x0={cookie}");

    let (st, raw_body) = raw(
        admin_bind,
        "GET",
        "/api/v1/status",
        &[("Host", "marker-staff-origin.example"), ("Cookie", &cookie)],
        "",
    )
    .await;
    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(st, 200, "{raw_body}");
    let markers = [
        "MARKER_DB_URL",
        "MARKER_DB_URL_FILE",
        "19341",
        "19342",
        "MARKER_STORAGE_ROOT",
        "MARKER_STORAGE_SCRATCH",
        "198.51.100.77",
        "marker-staff-origin.example",
        "MARKER_MEDIA_SOCK",
        "MARKER_CLAMD_SOCK",
        "MARKER_SCORER_SOCK",
        "MARKER_FRAMES_SOCK",
        "MARKER_PREVIEW_SOCK",
    ];
    for marker in markers {
        assert!(
            !raw_body.contains(marker),
            "secret marker {marker:?} leaked in /status: {raw_body}"
        );
    }

    // Also test a real `0x0 serve` configured with S3 backend and markers in all S3 settings.
    let s3_ak = marker_dir.path().join("MARKER_S3_AK_FILE");
    let s3_sk = marker_dir.path().join("MARKER_S3_SK_FILE");
    std::fs::write(&s3_ak, "MARKER_S3_ACCESS_KEY").unwrap();
    std::fs::write(&s3_sk, "MARKER_S3_SECRET_KEY").unwrap();
    let (s3_pub, s3_adm) = server_addrs();
    let mut s3_child = Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(["serve"])
        .env_clear()
        .env("DATABASE_URL_FILE", &db_url_file)
        .env("PUBLIC_BIND", s3_pub.to_string())
        .env("ADMIN_BIND", s3_adm.to_string())
        .env("PUBLIC_ORIGIN", "https://public.example")
        .env("STORAGE_BACKEND", "s3")
        .env("STORAGE_BUCKET", "MARKER_S3_BUCKET")
        .env("STORAGE_ENDPOINT", "https://marker-s3-endpoint.example")
        .env("STORAGE_REGION", "MARKER_S3_REGION")
        .env("STORAGE_ACCESS_KEY_FILE", &s3_ak)
        .env("STORAGE_SECRET_KEY_FILE", &s3_sk)
        .env("STORAGE_SCRATCH", &scratch_dir)
        .env("ACCESS_STAFF_ORIGIN", "https://marker-staff-origin.example")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(&mut s3_child, s3_adm).await;
    let (_, status_json) = raw(
        s3_adm,
        "GET",
        "/api/v1/status",
        &[("Host", "marker-staff-origin.example"), ("Cookie", &cookie)],
        "",
    )
    .await;
    let _ = s3_child.kill();
    let _ = s3_child.wait();
    for marker in [
        "MARKER_S3_BUCKET",
        "marker-s3-endpoint.example",
        "MARKER_S3_REGION",
        "MARKER_S3_ACCESS_KEY",
        "MARKER_S3_SECRET_KEY",
        "MARKER_S3_AK_FILE",
        "MARKER_S3_SK_FILE",
    ] {
        assert!(
            !status_json.contains(marker),
            "S3 marker {marker:?} leaked in /status: {status_json}"
        );
    }
    let _ = site;
}

#[sqlx::test]
async fn exhaustive_settings_classification(pool: PgPool) {
    let site = Site::new(&pool).await;
    let rule = nsfw::Policy {
        revision: 0,
        mode: nsfw::Mode::Detect,
        threshold: 0.8,
        sampling: Sampling {
            seconds: 5,
            max_frames: 120,
        },
        max_bytes: 1000,
    };
    policies::apply(&pool, true, 7, Some(&rule)).await.unwrap();

    let replica = site.replica().await;
    let admin = login(replica.admin, "admin").await;
    let (st, body) = get(replica.admin, &admin, "/api/v1/status").await;
    assert_eq!(st, 200, "{body}");

    let allowed: HashSet<&str> = ALLOWED_SETTINGS.iter().copied().collect();
    let hidden: HashSet<&str> = HIDDEN_SETTINGS.iter().copied().collect();
    assert!(
        allowed.is_disjoint(&hidden),
        "allowed and hidden settings overlap"
    );

    // Every known setting in the codebase must be in ALLOWED_SETTINGS or HIDDEN_SETTINGS.
    let all_known = [
        "DATABASE_URL",
        "DATABASE_URL_FILE",
        "DATABASE_MAX_CONNECTIONS",
        "PUBLIC_BIND",
        "ADMIN_BIND",
        "SERVER_DRAIN_SECONDS",
        "PUBLIC_ORIGIN",
        "PUBLIC_UI",
        "PUBLIC_MAX_BYTES",
        "PUBLIC_RETENTION",
        "PUBLIC_FIXED_DAYS",
        "PUBLIC_MIN_DAYS",
        "PUBLIC_MAX_DAYS",
        "STORAGE_BACKEND",
        "STORAGE_ROOT",
        "STORAGE_SCRATCH",
        "STORAGE_BUCKET",
        "STORAGE_ENDPOINT",
        "STORAGE_REGION",
        "STORAGE_ACCESS_KEY",
        "STORAGE_ACCESS_KEY_FILE",
        "STORAGE_SECRET_KEY",
        "STORAGE_SECRET_KEY_FILE",
        "MEDIA_SANDBOX_SOCKET",
        "SCAN_CLAMD_SOCKET",
        "SCAN_MAX_BYTES",
        "SCAN_WAIT_SECONDS",
        "SCAN_UPLOADS",
        "SCAN_NSFW_SCORER_SOCKET",
        "SCAN_NSFW_FRAMES_SOCKET",
        "SCAN_NSFW_SCORE_SECONDS",
        "SCAN_NSFW_DECODE_SECONDS",
        "SCAN_NSFW_DECODERS",
        "MEDIA_MAX_INPUT_BYTES",
        "SCAN_NSFW_UPLOADS",
        "SCAN_VIRUS",
        "SCAN_RESCAN_DAYS",
        "SCAN_NSFW",
        "SCAN_NSFW_THRESHOLD",
        "SCAN_NSFW_FRAME_SECONDS",
        "SCAN_NSFW_MAX_FRAMES",
        "SCAN_NSFW_MAX_BYTES",
        "ACCESS_TRUSTED_PROXIES",
        "ACCESS_STAFF_ORIGIN",
        "METRICS_TOKEN",
        "METRICS_TOKEN_FILE",
        "ACCESS_DEVELOPMENT",
        "ACCESS_ATTRIBUTION_DAYS",
        "ACCESS_LOGIN_ATTEMPTS",
        "ACCESS_LOGIN_WINDOW_MINUTES",
        "ACCESS_ACCOUNT_LOGIN_ATTEMPTS",
        "ACCESS_UPLOAD_STARTS_PER_HOUR",
        "ACCESS_UPLOAD_BYTES_PER_HOUR",
        "ACCESS_UPLOADS_PER_CLIENT",
        "ACCESS_COSTLY_JOBS_PER_CLIENT",
        "ACCESS_UPLOADS_GLOBAL",
        "ACCESS_COSTLY_JOBS_GLOBAL",
        "ACCESS_UPLOAD_SECONDS",
        "ACCESS_UPLOAD_IDLE_SECONDS",
        "ACCESS_PREVIEWS",
        "ACCESS_PREVIEW_SECONDS",
        "ACCESS_PREVIEW_PICTURES",
        "ACCESS_PREVIEW_TEXT_BYTES",
        "ACCESS_PREVIEW_MAX_BYTES",
        "ACCESS_STATUS_SECONDS",
        "ACCESS_PREVIEW_SOCKET",
        "MAINTENANCE_EXPIRED_LINK_DAYS",
        "FETCH_ENABLED",
        "FETCH_MAX_BYTES",
        "FETCH_SECONDS",
        "FETCH_CONNECT_SECONDS",
        "FETCH_IDLE_SECONDS",
        "FETCH_REDIRECTS",
        "FETCH_PORTS",
        "FETCH_DENY_NETWORKS",
        "FETCH_STARTS_PER_HOUR",
        "FETCH_BYTES_PER_HOUR",
        "FETCHES_PER_TOKEN",
        "FETCHES_GLOBAL",
    ];
    for name in all_known {
        assert!(
            allowed.contains(name) || hidden.contains(name),
            "setting {name} is neither in ALLOWED_SETTINGS nor HIDDEN_SETTINGS"
        );
    }

    // Also parse every `lookup("...")` in src/config.rs, src/config/access.rs, src/config/public.rs.
    for src in [
        include_str!("../src/config.rs"),
        include_str!("../src/config/access.rs"),
        include_str!("../src/config/public.rs"),
    ] {
        for part in src.split("lookup(\"") {
            if let Some((name, _)) = part.split_once('"')
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
                && name.contains('_')
            {
                assert!(
                    allowed.contains(name) || hidden.contains(name),
                    "config lookup setting {name} is neither allowed nor hidden"
                );
            }
        }
    }

    let returned: Vec<&str> = body["settings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    for name in &returned {
        assert!(
            allowed.contains(name),
            "unexpected setting returned: {name}"
        );
        assert!(!hidden.contains(name), "hidden setting returned: {name}");
    }
    assert!(returned.contains(&"ACCESS_STATUS_SECONDS"));
    assert!(returned.contains(&"SCAN_VIRUS"));
    assert!(returned.contains(&"SCAN_NSFW"));
    let _ = sha(b"");
}

#[sqlx::test]
async fn disabled_previews_report_off_and_local_sandboxes_report_ok(pool: PgPool) {
    let site = Site::new(&pool).await;
    let sock_dir = tempfile::tempdir().unwrap();
    let preview_sock = sock_dir.path().join("preview.sock");
    spawn_sidecar_ping_server(&preview_sock, false);

    // ACCESS_PREVIEWS=0 must report "previews" as "off" even when a socket path is configured,
    // and unset MEDIA_SANDBOX_SOCKET reports "media" as "ok" ("local").
    let replica_off = site
        .replica_with(
            &site.dir.path().join("scratch-off"),
            ORIGIN,
            &[
                ("ACCESS_PREVIEWS", "0"),
                ("ACCESS_PREVIEW_SOCKET", preview_sock.to_str().unwrap()),
            ],
        )
        .await;
    let admin = login(replica_off.admin, "admin").await;
    let (st, body_off) = get(replica_off.admin, &admin, "/api/v1/status").await;
    assert_eq!(st, 200, "{body_off}");
    let comps = body_off["components"].as_array().unwrap();
    let by_name = |name: &str| comps.iter().find(|c| c["name"] == name).unwrap();
    assert_eq!(by_name("media")["state"], "ok");
    assert_eq!(by_name("media")["detail"], "local");
    assert_eq!(by_name("previews")["state"], "off");
    assert_eq!(by_name("frames")["state"], "off");

    // Native mode with previews enabled and no socket reports "previews" as "ok" ("local").
    let replica_local = site
        .replica_with(
            &site.dir.path().join("scratch-local"),
            ORIGIN,
            &[("ACCESS_PREVIEWS", "2")],
        )
        .await;
    let (st, body_local) = get(replica_local.admin, &admin, "/api/v1/status").await;
    assert_eq!(st, 200, "{body_local}");
    let comps_local = body_local["components"].as_array().unwrap();
    let previews_local = comps_local
        .iter()
        .find(|c| c["name"] == "previews")
        .unwrap();
    assert_eq!(previews_local["state"], "ok");
    assert_eq!(previews_local["detail"], "local");
}
