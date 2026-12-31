//! The catalog side of `0x0 import`: links with a given ID and expiry, blocks and aliases.

mod support;

use std::{
    path::PathBuf,
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::{
    PgPool,
    types::chrono::{DateTime, Utc},
};
use support::{WAIT, catalog};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    task::JoinHandle,
    time::{sleep, timeout},
};
use uuid::Uuid;
use zero_host::{
    catalog::{
        Action, BlockedLink, ByteClass, ByteKind, CanonicalName, Catalog, Error, FileFacts,
        ImportLink, Imported, Limits, Link, Staged, import_lock,
    },
    limits::{LimitConfig, Limiter},
    retention::Retention,
    scan::Scanner,
    staff::{
        AuditReason, Principal, Secret, Staff,
        impact::{self, ActionKind, Request, Selection},
    },
};

const FIXED: Retention = Retention::Fixed { days: 7 };
const DAY_MS: i64 = 86_400_000;

fn id(tag: char) -> String {
    tag.to_string().repeat(64)
}

fn facts() -> FileFacts {
    FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    }
}

fn name(basename: &str) -> CanonicalName {
    CanonicalName::new(basename, ".txt")
}

async fn stage(catalog: &Catalog, bytes: &'static [u8]) -> Staged {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
        .await
        .unwrap();
    catalog.save_staged_facts(&staged, &facts()).await.unwrap();
    staged
}

async fn upload(catalog: &Catalog, bytes: &'static [u8], basename: &str) -> Result<Link, Error> {
    let staged = stage(catalog, bytes).await;
    catalog
        .publish_inspected(staged, name(basename), facts(), FIXED)
        .await
}

async fn now_ms(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An old link with two short tokens, 100 days left.
async fn old(pool: &PgPool, tag: char) -> ImportLink {
    ImportLink {
        id: id(tag),
        expires_ms: now_ms(pool).await + 100 * DAY_MS,
        aliases: vec![format!("{tag}Ab3"), format!("{tag}x_Z-9")],
    }
}

async fn import(
    catalog: &Catalog,
    bytes: &'static [u8],
    basename: &str,
    link: &ImportLink,
) -> Result<Imported, Error> {
    let staged = stage(catalog, bytes).await;
    catalog
        .publish_import(&staged, name(basename), facts(), link)
        .await
}

async fn digest(catalog: &Catalog, bytes: &'static [u8]) -> [u8; 32] {
    stage(catalog, bytes).await.digest()
}

async fn blocked(
    catalog: &Catalog,
    tag: char,
    bytes: &'static [u8],
    basename: &str,
) -> BlockedLink {
    BlockedLink {
        id: id(tag),
        digest: digest(catalog, bytes).await,
        name: name(basename),
        aliases: vec![format!("{tag}Blk")],
    }
}

async fn sql(pool: &PgPool, statement: &str) {
    sqlx::raw_sql(statement).execute(pool).await.unwrap();
}

async fn truth(pool: &PgPool, condition: &str) -> bool {
    sqlx::query_scalar(&format!("SELECT {condition}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn aliases(pool: &PgPool) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT alias, extension, link_id FROM fhost.link_aliases ORDER BY alias, extension",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Everything about a link's row that an import could move.
async fn row(pool: &PgPool, id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT l::text FROM fhost.links l WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// The states of the stored copies of `digest`, a staged one among them.
async fn state_of(pool: &PgPool, digest: [u8; 32]) -> Vec<String> {
    sqlx::query_scalar("SELECT state FROM fhost.generations WHERE digest = $1 ORDER BY state")
        .bind(digest.as_slice())
        .fetch_all(pool)
        .await
        .unwrap()
}

/// A scan row needs its payload row, which an upload of the content would have made.
async fn scan_row(pool: &PgPool, digest: [u8; 32], columns: &str, values: &str) {
    sqlx::query("INSERT INTO fhost.payloads (digest) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(digest.as_slice())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(&format!(
        "INSERT INTO fhost.scans (digest, {columns}) VALUES ($1, {values})"
    ))
    .bind(digest.as_slice())
    .execute(pool)
    .await
    .unwrap();
}

async fn admin(pool: &PgPool) -> Principal {
    let staff = Staff::new(pool.clone());
    staff
        .bootstrap("admin", Secret::new("admin-secret-123".into()))
        .await
        .unwrap();
    staff
        .login(
            &Limiter::new(pool.clone(), LimitConfig::default()),
            "127.0.0.1".parse().unwrap(),
            "admin",
            Secret::new("admin-secret-123".into()),
        )
        .await
        .unwrap()
        .principal
}

async fn link_subject(pool: &PgPool, id: &str) -> Uuid {
    sqlx::query_scalar("SELECT subject_id FROM fhost.links WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn content_subject(pool: &PgPool, id: &str) -> Uuid {
    sqlx::query_scalar(
        "SELECT p.subject_id FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn remove(catalog: &Catalog, admin: &Principal, id: &str) -> Uuid {
    let subject_id = link_subject(catalog.pool(), id).await;
    let action = Action::RemoveLink {
        subject_id,
        reason: AuditReason::Abuse,
    };
    let outcome = catalog.apply_action(admin, action).await.unwrap();
    outcome.restriction_id.unwrap()
}

async fn quarantine(catalog: &Catalog, admin: &Principal, id: &str) {
    let action = Action::Quarantine {
        subject_id: content_subject(catalog.pool(), id).await,
        reason: AuditReason::Investigation,
        hold: None,
    };
    catalog.apply_action(admin, action).await.unwrap();
}

async fn ban(catalog: &Catalog, admin: &Principal, id: &str) {
    let action = Action::Ban {
        subject_id: content_subject(catalog.pool(), id).await,
        reason: AuditReason::Abuse,
    };
    catalog.apply_action(admin, action).await.unwrap();
}

async fn purge(catalog: &Catalog, admin: &Principal, id: &str) {
    let subject = content_subject(catalog.pool(), id).await;
    let request = Request::new(ActionKind::Purge, Selection::Ids(vec![subject]), None).unwrap();
    let reason = AuditReason::Abuse;
    let impact = impact::preview(catalog, admin, &request, reason, 7)
        .await
        .unwrap();
    let applied = impact::apply(
        catalog,
        admin,
        &request,
        reason,
        impact.confirmation,
        false,
        7,
    )
    .await
    .unwrap();
    catalog.purge(admin, applied.purge.unwrap()).await.unwrap();
}

#[sqlx::test]
async fn keeps_id_expiry_and_name(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let link = old(&pool, 'a').await;
    assert_eq!(
        import(&catalog, b"one", "report.txt", &link).await,
        Ok(Imported::Published)
    );
    let file = catalog.resolve(&format!("{}.txt", link.id)).await.unwrap();
    assert_eq!(file.canonical_name, "report.txt");
    assert_eq!(file.link.expires_ms, Some(link.expires_ms));
    assert!(truth(&pool, "NOT EXISTS (SELECT 1 FROM fhost.link_attribution)").await);
    assert_eq!(
        aliases(&pool).await,
        [
            ("aAb3".into(), ".txt".into(), link.id.clone()),
            ("ax_Z-9".into(), ".txt".into(), link.id.clone()),
        ]
    );
}

#[sqlx::test]
async fn present_is_left_alone(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    // Each state a row can be in, set outright; `never_back` reaches them as staff do.
    for (tag, bytes, state) in [
        ('a', &b"active"[..], None),
        ('b', b"expired", Some("state = 'expired'")),
        ('c', b"restricted", Some("restricted = true")),
        ('d', b"purged", Some("state = 'expired', purged = true")),
    ] {
        let mut link = old(&pool, tag).await;
        assert_eq!(
            import(&catalog, bytes, "report.txt", &link).await,
            Ok(Imported::Published)
        );
        if let Some(state) = state {
            sql(
                &pool,
                &format!("UPDATE fhost.links SET {state} WHERE id = '{}'", link.id),
            )
            .await;
        }
        let before = row(&pool, &link.id).await;
        link.expires_ms += DAY_MS;
        link.aliases.push(format!("{tag}More"));
        let aliases_before = aliases(&pool).await;
        let staged = stage(&catalog, bytes).await;
        assert_eq!(
            catalog
                .publish_import(&staged, name("renamed.txt"), facts(), &link)
                .await,
            Ok(Imported::Present),
            "{state:?}"
        );
        assert_eq!(row(&pool, &link.id).await, before);
        assert_eq!(aliases(&pool).await, aliases_before);
        assert_eq!(
            state_of(&pool, staged.digest()).await,
            ["deleting", "present"]
        );
        assert_eq!(
            catalog.staged_stream(&staged).await.err(),
            Some(Error::Stale)
        );
    }
    // Even content that is banned since: the row is what is there.
    let link = old(&pool, 'a').await;
    sql(&pool, "UPDATE fhost.payloads SET blocked = true").await;
    let staged = stage(&catalog, b"active").await;
    assert_eq!(
        catalog
            .publish_import(&staged, name("report.txt"), facts(), &link)
            .await,
        Ok(Imported::Present)
    );
    // Blocked bytes do not stay behind to wait for the cleanup.
    assert!(
        state_of(&pool, staged.digest())
            .await
            .contains(&"absent".into())
    );
}

#[sqlx::test]
async fn an_alias_of_the_same_address_is_present(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let uploaded = upload(&catalog, b"same", "report.txt").await.unwrap();
    let link = old(&pool, 'a').await;
    assert_eq!(
        import(&catalog, b"same", "report.txt", &link).await,
        Ok(Imported::Aliased)
    );
    // The next export has other bytes and another name under that address.
    assert_eq!(
        import(&catalog, b"changed", "other.txt", &link).await,
        Ok(Imported::Present)
    );
    assert_eq!(row(&pool, &link.id).await, None);
    assert!(aliases(&pool).await.iter().all(|a| a.2 == uploaded.id));
    // A block of that address writes nothing either, or it would shadow the alias.
    let block = blocked(&catalog, 'a', b"same", "report.txt").await;
    assert_eq!(catalog.import_block(&block).await, Ok(false));
    assert_eq!(row(&pool, &link.id).await, None);
    assert!(
        catalog
            .resolve(&format!("{}.txt", uploaded.id))
            .await
            .is_ok()
    );
}

#[sqlx::test]
async fn the_same_id_with_other_content_is_refused(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let link = old(&pool, 'a').await;
    assert_eq!(
        import(&catalog, b"one", "report.txt", &link).await,
        Ok(Imported::Published)
    );
    let before = row(&pool, &link.id).await;
    assert_eq!(
        import(&catalog, b"two", "report.txt", &link).await,
        Err(Error::Integrity)
    );
    assert_eq!(row(&pool, &link.id).await, before);
    assert_eq!(aliases(&pool).await.len(), 2);
}

#[sqlx::test]
async fn same_file_already_here(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let uploaded = upload(&catalog, b"same", "report.txt").await.unwrap();
    let before = row(&pool, &uploaded.id).await;
    let link = old(&pool, 'a').await;
    assert_eq!(
        import(&catalog, b"same", "report.txt", &link).await,
        Ok(Imported::Aliased)
    );
    assert_eq!(row(&pool, &uploaded.id).await, before);
    assert_eq!(row(&pool, &link.id).await, None);
    assert_eq!(
        aliases(&pool).await,
        [
            ("aAb3".into(), ".txt".into(), uploaded.id.clone()),
            (link.id.clone(), ".txt".into(), uploaded.id.clone()),
            ("ax_Z-9".into(), ".txt".into(), uploaded.id.clone()),
        ]
    );
    assert_eq!(
        catalog.alias_target(&format!("{}.txt", link.id)).await,
        Ok(format!("{}.txt", uploaded.id))
    );
    // Again: the old address is an alias now.
    assert_eq!(
        import(&catalog, b"same", "report.txt", &link).await,
        Ok(Imported::Present)
    );
}

#[sqlx::test]
async fn denied_content(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let admin = admin(&pool).await;
    let mut refused = Vec::new();
    for (tag, bytes) in [
        ('1', &b"quarantined"[..]),
        ('2', b"banned"),
        ('3', b"purged"),
        ('4', b"removed by name"),
    ] {
        let link = upload(&catalog, bytes, "report.txt").await.unwrap();
        match tag {
            '1' => quarantine(&catalog, &admin, &link.id).await,
            '2' => ban(&catalog, &admin, &link.id).await,
            '3' => purge(&catalog, &admin, &link.id).await,
            _ => {
                remove(&catalog, &admin, &link.id).await;
            }
        }
        refused.push((tag, bytes));
    }
    // Infected, found before it ever had a link.
    let infected = digest(&catalog, b"infected").await;
    sql(
        &pool,
        "INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES (true, 7)",
    )
    .await;
    scan_row(
        &pool,
        infected,
        "infected_at, detection",
        "clock_timestamp(), 'Eicar'",
    )
    .await;
    refused.push(('5', b"infected"));

    for (tag, bytes) in refused {
        let link = old(&pool, tag).await;
        assert_eq!(
            import(&catalog, bytes, "report.txt", &link).await,
            Err(Error::Restricted),
            "{tag}"
        );
        assert_eq!(row(&pool, &link.id).await, None);
    }
    assert_eq!(aliases(&pool).await, []);
}

#[sqlx::test]
async fn unscanned_waits_for_a_scan(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    sql(
        &pool,
        "INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES (true, 7)",
    )
    .await;
    let link = old(&pool, 'a').await;
    let staged = stage(&catalog, b"one").await;
    let publish = || catalog.publish_import(&staged, name("report.txt"), facts(), &link);
    assert_eq!(publish().await, Err(Error::Unscanned));
    assert_eq!(state_of(&pool, staged.digest()).await, ["verified"]);
    scan_row(
        &pool,
        staged.digest(),
        "clean_at, clean_revision, engine, signatures",
        "clock_timestamp(), (SELECT max(revision) FROM fhost.scan_policies), '1.5.5', 1",
    )
    .await;
    assert_eq!(publish().await, Ok(Imported::Published));
}

#[sqlx::test]
async fn expired_is_not_published(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    // The last is past what a date can hold.
    for expires_ms in [now_ms(&pool).await - 1, i64::MIN, i64::MAX] {
        let mut link = old(&pool, 'a').await;
        link.expires_ms = expires_ms;
        assert_eq!(
            import(&catalog, b"one", "report.txt", &link).await,
            Ok(Imported::Expired),
            "{expires_ms}"
        );
    }
    assert_eq!(
        state_of(&pool, digest(&catalog, b"one").await).await,
        ["deleting", "deleting", "deleting", "verified"]
    );
    assert!(truth(&pool, "NOT EXISTS (SELECT 1 FROM fhost.links)").await);
    assert!(
        truth(
            &pool,
            "NOT EXISTS (SELECT 1 FROM fhost.payloads WHERE generation IS NOT NULL)"
        )
        .await
    );
    assert_eq!(aliases(&pool).await, []);
}

#[sqlx::test]
async fn refused_extensions_stay_refused(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let link = old(&pool, 'a').await;
    let staged = stage(&catalog, b"one").await;
    let jar = CanonicalName::new("app.jar", ".jar");
    assert_eq!(
        catalog.publish_import(&staged, jar, facts(), &link).await,
        Err(Error::Input)
    );
}

#[sqlx::test]
async fn one_transaction(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    sql(
        &pool,
        "CREATE FUNCTION fhost.test_refuse() RETURNS trigger LANGUAGE plpgsql
             AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER test_refuse BEFORE INSERT ON fhost.link_aliases
             FOR EACH ROW EXECUTE FUNCTION fhost.test_refuse()",
    )
    .await;
    let link = old(&pool, 'a').await;
    assert_eq!(
        import(&catalog, b"one", "report.txt", &link).await,
        Err(Error::Unavailable)
    );
    assert_eq!(row(&pool, &link.id).await, None);
    assert!(
        truth(
            &pool,
            "(SELECT array_agg(state) = '{verified}' FROM fhost.generations)"
        )
        .await
    );

    let block = blocked(&catalog, 'b', b"two", "report.txt").await;
    assert_eq!(catalog.import_block(&block).await, Err(Error::Unavailable));
    assert!(truth(&pool, "NOT EXISTS (SELECT 1 FROM fhost.links)").await);
    assert!(truth(&pool, "NOT EXISTS (SELECT 1 FROM fhost.restrictions)").await);
}

#[sqlx::test]
async fn import_block(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    // A blocked link has no bytes: nothing was ever staged of this content.
    let block = BlockedLink {
        id: id('a'),
        digest: [7; 32],
        name: name("report.txt"),
        aliases: vec!["aBlk".into()],
    };
    assert_eq!(catalog.import_block(&block).await, Ok(true));
    let admin = admin(&pool).await;
    let path = format!("{}.txt", block.id);
    let found = impact::find_file(&pool, &admin, &path).await.unwrap();
    impact::get_file(&pool, &admin, found.subject, None, 10, 7)
        .await
        .unwrap();
    assert_eq!(catalog.resolve(&path).await.err(), Some(Error::Restricted));
    assert_eq!(
        catalog.alias_target("aBlk.txt").await,
        Err(Error::Restricted)
    );
    assert!(
        truth(
            &pool,
            "(SELECT count(*) = 1 AND bool_and(source = 'manual' AND scope = 'link'
                 AND kind = 'link_remove' AND reason = 'administration'
                 AND created_by_kind = 'system' AND lifted_at IS NULL)
              FROM fhost.restrictions)
             AND (SELECT state = 'expired' AND restricted AND expires_at IS NULL FROM fhost.links)"
        )
        .await
    );
    assert_eq!(catalog.import_block(&block).await, Ok(false));
    assert!(truth(&pool, "(SELECT count(*) = 1 FROM fhost.restrictions)").await);

    // The same bytes under the same name stay out, under another name they may come.
    let again = blocked(&catalog, 'b', b"bytes", "report.txt").await;
    assert_eq!(catalog.import_block(&again).await, Ok(true));
    assert_eq!(
        upload(&catalog, b"bytes", "report.txt").await,
        Err(Error::Restricted)
    );
    let link = old(&pool, 'c').await;
    assert_eq!(
        import(&catalog, b"bytes", "report.txt", &link).await,
        Err(Error::Restricted)
    );
    assert!(upload(&catalog, b"bytes", "other.txt").await.is_ok());

    // A live link with that address is not changed.
    let live = upload(&catalog, b"live", "report.txt").await.unwrap();
    let before = row(&pool, &live.id).await;
    let mut hit = blocked(&catalog, 'd', b"live", "report.txt").await;
    hit.id = live.id.clone();
    assert_eq!(catalog.import_block(&hit).await, Ok(false));
    assert_eq!(row(&pool, &live.id).await, before);
    assert!(catalog.resolve(&format!("{}.txt", live.id)).await.is_ok());
}

#[sqlx::test]
async fn restored_block_shows_nothing(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let admin = admin(&pool).await;
    // Also with the same bytes stored under another name, as staff could then find them.
    upload(&catalog, b"bytes", "other.txt").await.unwrap();
    let block = blocked(&catalog, 'a', b"bytes", "report.txt").await;
    assert_eq!(catalog.import_block(&block).await, Ok(true));
    let path = format!("{}.txt", block.id);
    // Staff can look it up and act, although it never had bytes of its own.
    let found = impact::find_file(&pool, &admin, &path).await.unwrap();
    impact::get_file(&pool, &admin, found.subject, None, 10, 7)
        .await
        .unwrap();
    let restriction_id = sqlx::query_scalar("SELECT id FROM fhost.restrictions")
        .fetch_one(&pool)
        .await
        .unwrap();
    let restore = Action::Restore {
        restriction_id,
        reason: AuditReason::FalsePositive,
    };
    catalog.apply_action(&admin, restore).await.unwrap();
    assert_eq!(catalog.resolve(&path).await.err(), Some(Error::NotFound));
    assert_eq!(catalog.alias_target("aBlk.txt").await, Err(Error::NotFound));

    let before = row(&pool, &block.id).await;
    assert_eq!(catalog.import_block(&block).await, Ok(false));
    let link = ImportLink {
        id: block.id.clone(),
        ..old(&pool, 'b').await
    };
    assert_eq!(
        import(&catalog, b"bytes", "report.txt", &link).await,
        Ok(Imported::Present)
    );
    assert_eq!(row(&pool, &block.id).await, before);
    assert_eq!(catalog.resolve(&path).await.err(), Some(Error::NotFound));
}

#[sqlx::test]
async fn forget_links(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let block = blocked(&catalog, 'a', b"blocked", "report.txt").await;
    assert_eq!(catalog.import_block(&block).await, Ok(true));
    let link = old(&pool, 'b').await;
    assert_eq!(
        import(&catalog, b"old", "report.txt", &link).await,
        Ok(Imported::Published)
    );
    sql(
        &pool,
        "UPDATE fhost.links SET state = 'expired',
             expires_at = clock_timestamp() - interval '100 days' WHERE NOT restricted",
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(catalog.forget_links(&mut tx, 30, 100).await, Ok(1));
    tx.commit().await.unwrap();
    assert!(row(&pool, &block.id).await.is_some());
    assert_eq!(
        aliases(&pool).await,
        [("aBlk".into(), ".txt".into(), block.id.clone())]
    );
}

#[sqlx::test]
async fn add_aliases(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let uploaded = upload(&catalog, b"one", "report.txt").await.unwrap();
    let other = upload(&catalog, b"two", "report.txt").await.unwrap();
    let tokens = ["one".to_owned(), "two".to_owned()];
    assert_eq!(
        catalog.add_aliases(&uploaded.id, ".txt", &tokens).await,
        Ok(2)
    );
    assert_eq!(
        catalog.add_aliases(&uploaded.id, ".txt", &tokens).await,
        Ok(0)
    );
    // A taken alias stays where it points.
    let more = ["one".to_owned(), "three".to_owned()];
    assert_eq!(catalog.add_aliases(&other.id, ".txt", &more).await, Ok(1));
    assert_eq!(
        catalog.alias_target("one.txt").await,
        Ok(format!("{}.txt", uploaded.id))
    );
    // No such link, or not under that extension: nothing to lead to.
    assert_eq!(catalog.add_aliases(&id('f'), ".txt", &tokens).await, Ok(0));
    assert_eq!(
        catalog.add_aliases(&uploaded.id, ".png", &tokens).await,
        Ok(0)
    );
    assert_eq!(aliases(&pool).await.len(), 3);
}

#[sqlx::test]
async fn alias_target(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let admin = admin(&pool).await;
    let longest = "a".repeat(64);
    let live = upload(&catalog, b"live", "report.txt").await.unwrap();
    let target = format!("{}.txt", live.id);
    let tokens = ["hit".to_owned(), longest.clone()];
    catalog
        .add_aliases(&live.id, ".txt", &tokens)
        .await
        .unwrap();
    assert_eq!(catalog.alias_target("hit.txt").await, Ok(target.clone()));
    assert_eq!(
        catalog.alias_target(&format!("{longest}.txt")).await,
        Ok(target.clone())
    );
    for miss in [
        "miss.txt",
        "hit",
        "hit.png",
        "hit.txt.txt",
        "",
        ".txt",
        "h%t.txt",
        "hit%.txt",
        "hit.t%t",
        "h\0t.txt",
        "hit.t\0t",
        &format!("{longest}a.txt"),
        &format!("{longest}.abcdefghi"),
    ] {
        assert_eq!(
            catalog.alias_target(miss).await,
            Err(Error::NotFound),
            "{miss:?}"
        );
    }

    // An alias never hides a link, whatever state the link is in.
    let hidden = upload(&catalog, b"hidden", "report.txt").await.unwrap();
    let shadow = [hidden.id.clone()];
    catalog
        .add_aliases(&live.id, ".txt", &shadow)
        .await
        .unwrap();
    let shadow = format!("{}.txt", hidden.id);
    assert_eq!(catalog.alias_target(&shadow).await, Err(Error::NotFound));
    remove(&catalog, &admin, &hidden.id).await;
    assert_eq!(catalog.alias_target(&shadow).await, Err(Error::NotFound));
    sql(
        &pool,
        &format!(
            "UPDATE fhost.links SET state = 'expired' WHERE id = '{}'",
            hidden.id
        ),
    )
    .await;
    assert_eq!(catalog.alias_target(&shadow).await, Err(Error::NotFound));

    for (tag, state) in [('b', "banned"), ('p', "purged"), ('q', "removed")] {
        let link = upload(&catalog, state.as_bytes(), "report.txt")
            .await
            .unwrap();
        let token = format!("{tag}tok");
        catalog
            .add_aliases(&link.id, ".txt", std::slice::from_ref(&token))
            .await
            .unwrap();
        match state {
            "banned" => ban(&catalog, &admin, &link.id).await,
            "purged" => purge(&catalog, &admin, &link.id).await,
            _ => {
                remove(&catalog, &admin, &link.id).await;
            }
        }
        assert_eq!(
            catalog.alias_target(&format!("{token}.txt")).await,
            Err(Error::Restricted),
            "{state}"
        );
    }

    sql(
        &pool,
        &format!(
            "UPDATE fhost.links SET expires_at = clock_timestamp() WHERE id = '{}'",
            live.id
        ),
    )
    .await;
    assert_eq!(catalog.alias_target("hit.txt").await, Err(Error::NotFound));
}

#[sqlx::test]
async fn known(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let admin = admin(&pool).await;
    let mut links = Vec::new();
    for bytes in [
        &b"live"[..],
        b"expired",
        b"removed",
        b"banned",
        b"purged",
        b"quarantined",
    ] {
        links.push(upload(&catalog, bytes, "report.txt").await.unwrap());
    }
    sql(
        &pool,
        &format!(
            "UPDATE fhost.links SET expires_at = clock_timestamp() WHERE id = '{}'",
            links[1].id
        ),
    )
    .await;
    remove(&catalog, &admin, &links[2].id).await;
    ban(&catalog, &admin, &links[3].id).await;
    purge(&catalog, &admin, &links[4].id).await;
    quarantine(&catalog, &admin, &links[5].id).await;
    let digests = [
        digest(&catalog, b"live").await,
        digest(&catalog, b"banned").await,
        digest(&catalog, b"purged").await,
        digest(&catalog, b"quarantined").await,
        digest(&catalog, b"never seen").await,
    ];
    let token = ["tok".to_owned()];
    catalog
        .add_aliases(&links[0].id, ".txt", &token)
        .await
        .unwrap();

    let ids: Vec<String> = links[1..]
        .iter()
        .map(|link| link.id.clone())
        .chain([id('f')])
        .collect();
    let asked = ["tok".to_owned(), "none".to_owned()];
    let known = catalog.known(&ids, &digests, &asked).await.unwrap();
    // The first link is there because the alias leads to it.
    assert_eq!(known.links.len(), 6);
    for (at, link) in links.iter().enumerate() {
        let there = &known.links[&link.id];
        assert_eq!(there.open, at == 0, "{at}");
        assert_eq!(there.extension, ".txt");
    }
    assert_eq!(known.links[&links[0].id].digest, digests[0]);
    assert_eq!(
        known.denied,
        [digests[1], digests[2], digests[3]].into_iter().collect()
    );
    assert_eq!(
        known.aliases,
        [(("tok".to_owned(), ".txt".to_owned()), links[0].id.clone())]
            .into_iter()
            .collect()
    );
}

#[sqlx::test]
async fn one_import_at_a_time(pool: PgPool) {
    const HELD: &str = "EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
        AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))";
    let other = PgPool::connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let first = import_lock(&pool).await.unwrap().expect("free");
    assert!(import_lock(&other).await.unwrap().is_none());
    assert!(truth(&pool, HELD).await);
    // The pool would keep a session of its own alive, and the lock with it.
    drop(first);
    timeout(WAIT, async {
        while truth(&pool, HELD).await {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the session ended");
    assert!(import_lock(&other).await.unwrap().is_some());
}

/// Answers `VERSION`, and nothing else, with signatures of `age_days`.
fn daemon(age_days: u64) -> (TempDir, Scanner, PathBuf, JoinHandle<()>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("clamd.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move {
        loop {
            let mut stream = listener.accept().await.unwrap().0;
            let mut command = [0; 9];
            stream.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"zVERSION\0");
            let age = Duration::from_secs(age_days * 86_400);
            let signed = DateTime::<Utc>::from(SystemTime::now() - age);
            let reply = format!(
                "ClamAV 1.5.5/28218/{}\0",
                signed.format("%a %b %e %H:%M:%S %Y")
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let scanner = Scanner::new(path.clone(), 1 << 20);
    (dir, scanner, path, task)
}

#[sqlx::test]
async fn still_checkable(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let staged = stage(&catalog, b"one").await;

    let (_dir, stale, _, _task) = daemon(3);
    assert!(!catalog.still_checkable(&stale, &staged).await);

    let (_dir, scanner, socket, task) = daemon(0);
    assert!(scanner.recent_engine().await.is_ok());
    assert!(catalog.still_checkable(&scanner, &staged).await);
    task.abort();
    let _ = task.await;
    std::fs::remove_file(socket).unwrap();
    assert!(scanner.recent_engine().await.is_ok(), "still remembered");
    assert!(!catalog.still_checkable(&scanner, &staged).await);

    let (_dir, scanner, _, _task) = daemon(0);
    let key: String = sqlx::query_scalar("SELECT storage_key FROM fhost.generations")
        .fetch_one(&pool)
        .await
        .unwrap();
    std::fs::remove_file(root.path().join(key)).unwrap();
    assert!(!catalog.still_checkable(&scanner, &staged).await);
}
