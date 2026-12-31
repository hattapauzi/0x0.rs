//! `0x0 import`: what a plan does with each link of an export. Synthetic data only.

mod support;

use std::{
    collections::BTreeSet,
    fs::{self, File},
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use support::catalog;
use tempfile::TempDir;
use zero_host::{
    catalog::{
        BlockedLink, ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, ImportLink, Imported,
        Limits, Staged,
    },
    import::{
        ImportError, Problem,
        plan::{self, AliasImport, Options, Plan, expiry_ms},
        source::{BadRow, Row},
    },
};

const DAY_MS: i64 = 86_400_000;
const SOURCE_MAX: u64 = 8192 << 20;
const LIMIT: u64 = 4096;

type Rows = Vec<Result<Row, BadRow>>;

fn id(tag: char) -> String {
    tag.to_string().repeat(64)
}

fn path(tag: char) -> String {
    format!("{}.txt", id(tag))
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// The `up/` directory of an export.
struct Up(TempDir);

impl Up {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn dir(&self) -> &Path {
        self.0.path()
    }

    fn file(&self, bytes: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(bytes).into();
        fs::write(self.dir().join(hex(&digest)), bytes).unwrap();
        digest
    }

    fn set_modified(&self, digest: [u8; 32], ms: i64) {
        File::options()
            .write(true)
            .open(self.dir().join(hex(&digest)))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_millis(ms as u64))
            .unwrap();
    }
}

fn options(up: &Up, exclude: &[&str]) -> Options {
    Options {
        files: up.dir().to_owned(),
        source_max_bytes: SOURCE_MAX,
        limit: LIMIT,
        exclude: exclude
            .iter()
            .map(|e| e.to_string())
            .collect::<BTreeSet<_>>(),
    }
}

/// A row of the link `tag`, named `<tag>.txt`.
fn row(row_id: i64, tag: char, digest: [u8; 32]) -> Row {
    Row {
        id: row_id,
        digest,
        token: None,
        link: id(tag),
        extension: ".txt".into(),
        removed: false,
        name: Some(format!("{tag}.txt").into_bytes()),
    }
}

fn token(row_id: i64, tag: char, digest: [u8; 32], token: &str) -> Row {
    Row {
        token: Some(token.into()),
        ..row(row_id, tag, digest)
    }
}

fn named(row: Row, name: &[u8]) -> Row {
    Row {
        name: Some(name.to_vec()),
        ..row
    }
}

fn removed(row: Row) -> Row {
    Row {
        removed: true,
        ..row
    }
}

fn ok(rows: impl IntoIterator<Item = Row>) -> Rows {
    rows.into_iter().map(Ok).collect()
}

fn bad(row_id: i64, path: Option<String>, removed: bool, problem: Problem) -> Result<Row, BadRow> {
    Err(BadRow {
        id: row_id,
        path,
        removed,
        problem,
    })
}

async fn try_plan(
    catalog: &Catalog,
    up: &Up,
    rows: Rows,
    exclude: &[&str],
) -> Result<Plan, ImportError> {
    plan::make(catalog, rows, &options(up, exclude), now()).await
}

async fn make(catalog: &Catalog, up: &Up, rows: Rows) -> Plan {
    try_plan(catalog, up, rows, &[]).await.unwrap()
}

fn problems(plan: &Plan) -> Vec<(String, Problem)> {
    let mut problems = plan.problems.clone();
    problems.sort_by(|a, b| a.0.cmp(&b.0));
    problems
}

/// `(link ID, aliases)` of the files to import.
fn files(plan: &Plan) -> Vec<(String, Vec<String>)> {
    plan.files
        .iter()
        .map(|file| (file.link.id.clone(), file.link.aliases.clone()))
        .collect()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

fn alias_import(target: char, aliases: &[&str]) -> AliasImport {
    AliasImport {
        link_id: id(target),
        extension: ".txt".into(),
        aliases: strings(aliases),
    }
}

/// Nothing is left of the plan to write.
fn writes_nothing(plan: &Plan) -> bool {
    plan.blocks.is_empty() && plan.files.is_empty() && plan.aliases.is_empty()
}

fn facts() -> FileFacts {
    FileFacts {
        kind: ByteKind::Text,
        class: ByteClass::Text,
        revision: Some(1),
        media: None,
    }
}

async fn stage(catalog: &Catalog, bytes: &'static [u8]) -> Staged {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(bytes))]).boxed())
        .await
        .unwrap();
    catalog.save_staged_facts(&staged, &facts()).await.unwrap();
    staged
}

/// Put the link `tag` on the new server, named `<name>.txt`.
async fn publish(
    catalog: &Catalog,
    tag: char,
    name: char,
    bytes: &'static [u8],
    aliases: &[&str],
) -> Imported {
    let staged = stage(catalog, bytes).await;
    let link = ImportLink {
        id: id(tag),
        expires_ms: now() + 100 * DAY_MS,
        aliases: strings(aliases),
    };
    catalog
        .publish_import(
            &staged,
            CanonicalName::new(format!("{name}.txt"), ".txt"),
            facts(),
            &link,
        )
        .await
        .unwrap()
}

/// Put a blocked link on the new server.
async fn block_here(catalog: &Catalog, tag: char, digest: [u8; 32], aliases: &[&str]) {
    let link = BlockedLink {
        id: id(tag),
        digest,
        name: CanonicalName::new(format!("{tag}.txt"), ".txt"),
        aliases: strings(aliases),
    };
    assert!(catalog.import_block(&link).await.unwrap());
}

async fn sql(pool: &PgPool, statement: &str) {
    sqlx::raw_sql(statement).execute(pool).await.unwrap();
}

// Grouping.

#[sqlx::test]
async fn four_rows_are_one_file_with_their_tokens_and_the_name_of_the_row_without_one(
    pool: PgPool,
) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"four rows");
    let rows = ok([
        named(token(1, 'a', digest, "t1"), b"first.txt"),
        named(token(4, 'a', digest, "t3"), b"last.txt"),
        named(row(3, 'a', digest), b"full.txt"),
        named(token(2, 'a', digest, "t2"), b"second.txt"),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert_eq!(files(&plan), [(id('a'), strings(&["t1", "t2", "t3"]))]);
    let file = &plan.files[0];
    assert_eq!(file.name, CanonicalName::new("full.txt", ".txt"));
    assert_eq!((file.digest, file.size), (digest, 9));
    assert!(plan.problems.is_empty());
    let counts = &plan.counts;
    assert_eq!(
        (counts.rows, counts.links, counts.files, counts.bytes),
        (4, 1, 1, 9)
    );
    assert_eq!((counts.to_import, counts.short_links), (1, 3));
    assert_eq!(counts.earliest_ms, Some(file.link.expires_ms));
    assert_eq!(counts.latest_ms, Some(file.link.expires_ms));
}

#[sqlx::test]
async fn without_a_row_without_a_token_the_lowest_id_gives_the_name(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"tokens only");
    let rows = ok([
        named(token(9, 'a', digest, "t9"), b"nine.txt"),
        named(token(5, 'a', digest, "t5"), b"five.txt"),
    ]);
    let plan = make(&catalog, &up, rows).await;
    assert_eq!(plan.files[0].name.basename(), "five.txt");
    assert_eq!(files(&plan), [(id('a'), strings(&["t5", "t9"]))]);
}

#[sqlx::test]
async fn a_link_without_a_name_is_named_after_itself(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"unnamed");
    let unnamed = Row {
        name: None,
        ..row(1, 'a', digest)
    };
    let plan = make(&catalog, &up, ok([unnamed])).await;
    assert_eq!(plan.files[0].name, CanonicalName::new(path('a'), ".txt"));
}

// Blocked links.

#[sqlx::test]
async fn one_removed_row_blocks_the_link_and_no_file_is_read(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    // there is no such file, which would be a problem of a link to import
    let rows = ok([row(1, 'a', [7; 32]), removed(token(2, 'a', [7; 32], "t1"))]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.files.is_empty() && plan.problems.is_empty());
    assert_eq!(
        plan.blocks,
        [BlockedLink {
            id: id('a'),
            digest: [7; 32],
            name: CanonicalName::new("a.txt", ".txt"),
            aliases: strings(&["t1"]),
        }]
    );
    assert_eq!((plan.counts.blocked, plan.counts.unknown_name), (1, 0));
}

#[sqlx::test]
async fn a_blocked_link_without_a_name_or_with_a_bad_one_is_an_unknown_name(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let jar = |row: Row| Row {
        extension: ".jar".into(),
        ..row
    };
    let rows = ok([
        removed(Row {
            name: None,
            ..row(1, 'a', [1; 32])
        }),
        removed(named(row(2, 'b', [2; 32]), b"\xff")),
        removed(named(row(3, 'c', [3; 32]), b"x.exe")),
        // neither its extension nor its missing file is a problem
        removed(jar(row(4, 'd', [4; 32]))),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.problems.is_empty(), "{:?}", plan.problems);
    let names: Vec<_> = plan
        .blocks
        .iter()
        .map(|block| block.name.basename().to_owned())
        .collect();
    assert_eq!(
        names,
        [path('a'), path('b'), path('c'), format!("{}.jar", id('d'))]
    );
    assert_eq!((plan.counts.blocked, plan.counts.unknown_name), (4, 4));
}

// Expired links.

#[sqlx::test]
async fn an_expired_file_over_the_limit_or_with_a_bad_name_is_no_problem(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let large = up.file(&vec![b'x'; LIMIT as usize + 1]);
    let odd = up.file(b"odd name");
    let empty = up.file(b"");
    for digest in [large, odd, empty] {
        up.set_modified(digest, now() - 400 * DAY_MS);
    }
    let rows = ok([
        row(1, 'a', large),
        named(row(2, 'b', odd), b"\xff.txt"),
        row(3, 'c', empty),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.problems.is_empty(), "{:?}", plan.problems);
    assert!(writes_nothing(&plan));
    assert_eq!((plan.counts.expired, plan.counts.to_import), (3, 0));
    assert_eq!(plan.counts.earliest_ms, None);
}

#[sqlx::test]
async fn a_file_is_expired_at_the_moment_of_its_expiry(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"boundary");
    let modified = now() - 10 * DAY_MS;
    up.set_modified(digest, modified);
    let expires = expiry_ms(modified, 8, SOURCE_MAX);
    let rows = || ok([row(1, 'a', digest)]);

    let plan = plan::make(&catalog, rows(), &options(&up, &[]), expires)
        .await
        .unwrap();
    assert_eq!((plan.counts.expired, plan.files.len()), (1, 0));

    let plan = plan::make(&catalog, rows(), &options(&up, &[]), expires - 1)
        .await
        .unwrap();
    assert_eq!((plan.counts.expired, plan.files.len()), (0, 1));
    assert_eq!(plan.files[0].link.expires_ms, expires);
}

#[sqlx::test]
async fn an_empty_file_expires_at_the_same_moment_as_any_other(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"");
    let modified = (now() / 1000 - 10 * 86_400) * 1000 + 500;
    up.set_modified(digest, modified);
    let expires = expiry_ms(modified, 0, SOURCE_MAX);
    let rows = || ok([row(1, 'a', digest)]);

    let plan = plan::make(&catalog, rows(), &options(&up, &[]), expires)
        .await
        .unwrap();
    assert!(plan.problems.is_empty(), "{:?}", plan.problems);
    assert_eq!(plan.counts.expired, 1);

    let plan = plan::make(&catalog, rows(), &options(&up, &[]), expires - 1)
        .await
        .unwrap();
    assert_eq!(problems(&plan), [(path('a'), Problem::Empty)]);
    assert_eq!(plan.counts.expired, 0);
}

#[sqlx::test]
async fn an_expiry_that_no_date_holds_is_expired(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"far from now");
    // the size is a million times the old limit
    let options = Options {
        source_max_bytes: 1,
        ..options(&up, &[])
    };
    let big = up.file(&vec![b'x'; 1_000_000]);
    let rows = ok([row(1, 'a', digest), row(2, 'b', big)]);
    let plan = plan::make(&catalog, rows, &options, now()).await.unwrap();
    assert_eq!(plan.counts.expired, 2);
}

// Problems of links to import.

#[sqlx::test]
async fn an_unreadable_row_is_a_problem_of_its_row(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let kinds = [
        Problem::BadLink,
        Problem::BadDigest,
        Problem::BadRemoved,
        Problem::BadToken,
        Problem::BadExtension,
    ];
    let rows = kinds
        .iter()
        .enumerate()
        .map(|(n, &problem)| bad(n as i64 + 1, None, false, problem))
        .collect();
    let plan = make(&catalog, &up, rows).await;
    let expected: Vec<_> = kinds
        .iter()
        .enumerate()
        .map(|(n, &problem)| (format!("row:{}", n + 1), problem))
        .collect();
    assert_eq!(problems(&plan), expected);
    assert_eq!((plan.counts.rows, plan.counts.links), (5, 0));
}

#[sqlx::test]
async fn a_name_that_is_not_utf8_is_a_problem_of_a_link_to_import(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"bad name");
    let plan = make(&catalog, &up, ok([named(row(1, 'a', digest), b"\xff.txt")])).await;
    assert_eq!(problems(&plan), [(path('a'), Problem::BadName)]);
    assert!(plan.files.is_empty());
}

#[sqlx::test]
async fn an_extension_or_content_that_the_server_refuses_is_prohibited(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let text = up.file(b"a text");
    let class = up.file(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52]);
    let rows = ok([
        Row {
            extension: ".jar".into(),
            ..row(1, 'a', text)
        },
        row(2, 'b', class),
    ]);
    let plan = make(&catalog, &up, rows).await;
    assert_eq!(
        problems(&plan),
        [
            (format!("{}.jar", id('a')), Problem::Prohibited),
            (path('b'), Problem::Prohibited),
        ]
    );
    assert!(plan.files.is_empty());
}

#[sqlx::test]
async fn content_that_cannot_be_inspected_is_a_problem(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let zip = up.file(b"PK\x03\x04 and nothing that a ZIP has");
    let plan = make(&catalog, &up, ok([row(1, 'a', zip)])).await;
    assert_eq!(problems(&plan), [(path('a'), Problem::NotInspectable)]);
    assert!(plan.files.is_empty());
}

#[sqlx::test]
async fn a_missing_irregular_empty_changed_or_oversized_file_is_a_problem(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let real = up.file(b"the real one");
    symlink(up.dir().join(hex(&real)), up.dir().join(hex(&[2; 32]))).unwrap();
    let empty = up.file(b"");
    fs::write(up.dir().join(hex(&[4; 32])), b"not what was uploaded").unwrap();
    let large = up.file(&vec![b'x'; LIMIT as usize + 1]);
    let fits = up.file(&vec![b'y'; LIMIT as usize]);
    let rows = ok([
        row(1, 'a', [1; 32]),
        row(2, 'b', [2; 32]),
        row(3, 'c', empty),
        row(4, 'd', [4; 32]),
        row(5, 'e', large),
        row(6, 'f', fits),
    ]);
    let plan = make(&catalog, &up, rows).await;
    assert_eq!(
        problems(&plan),
        [
            (path('a'), Problem::Missing),
            (path('b'), Problem::NotAFile),
            (path('c'), Problem::Empty),
            (path('d'), Problem::Changed),
            (path('e'), Problem::TooLarge),
        ]
    );
    assert_eq!(files(&plan), [(id('f'), vec![])]);
}

#[sqlx::test]
async fn one_link_with_two_digests_is_a_problem_even_if_blocked(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let rows = ok([removed(row(1, 'a', [1; 32])), token(2, 'a', [2; 32], "t1")]);
    let plan = make(&catalog, &up, rows).await;
    assert_eq!(problems(&plan), [(path('a'), Problem::TwoDigests)]);
    assert!(writes_nothing(&plan));
}

#[sqlx::test]
async fn two_extensions_give_a_line_each_and_excluding_all_but_one_solves_it(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"two extensions");
    up.set_modified(digest, now() - 400 * DAY_MS);
    let rows = || {
        ok([
            row(1, 'a', digest),
            Row {
                extension: ".md".into(),
                ..row(2, 'a', digest)
            },
        ])
    };
    let md = format!("{}.md", id('a'));
    // found before anything looks at the expired file
    let plan = make(&catalog, &up, rows()).await;
    assert_eq!(
        problems(&plan),
        [
            (md.clone(), Problem::TwoExtensions),
            (path('a'), Problem::TwoExtensions),
        ]
    );
    assert_eq!(plan.counts.links, 2);

    let plan = try_plan(&catalog, &up, rows(), &[&md]).await.unwrap();
    assert!(plan.problems.is_empty());
    assert_eq!((plan.counts.expired, plan.counts.excluded), (1, 1));
}

#[sqlx::test]
async fn one_token_for_two_links_is_a_problem_of_both(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let one = up.file(b"one");
    let rows = ok([
        token(1, 'a', one, "same"),
        removed(token(2, 'b', [2; 32], "same")),
    ]);
    let plan = make(&catalog, &up, rows).await;
    assert_eq!(
        problems(&plan),
        [
            (path('a'), Problem::TokenReused),
            (path('b'), Problem::TokenReused),
        ]
    );
    assert!(writes_nothing(&plan));
}

#[sqlx::test]
async fn a_link_here_with_other_content_or_another_extension_is_a_problem(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let here = up.file(b"here");
    let other = up.file(b"other");
    publish(&catalog, 'a', 'a', b"here", &[]).await;
    publish(&catalog, 'b', 'b', b"here", &[]).await;
    publish(&catalog, 'c', 'c', b"here", &[]).await;
    // `d` becomes an alias of `c`, which has the same file under the same name
    assert_eq!(
        publish(&catalog, 'd', 'c', b"here", &[]).await,
        Imported::Aliased
    );
    let rows = ok([
        row(1, 'a', other),
        Row {
            extension: ".md".into(),
            ..row(2, 'b', here)
        },
        removed(Row {
            name: None,
            ..row(3, 'c', other)
        }),
        row(4, 'd', other),
    ]);
    let plan = make(&catalog, &up, rows).await;
    assert_eq!(
        problems(&plan),
        [
            (path('a'), Problem::OtherContent),
            (format!("{}.md", id('b')), Problem::OtherContent),
            (path('c'), Problem::OtherContent),
            (path('d'), Problem::OtherContent),
        ]
    );
    assert!(writes_nothing(&plan) && plan.open_here.is_empty());
    assert_eq!((plan.counts.blocked, plan.counts.unknown_name), (0, 0));
}

// What is on the new server.

#[sqlx::test]
async fn a_known_link_is_already_there_and_gets_the_tokens_it_lacks(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"known");
    publish(&catalog, 'a', 'a', b"known", &["old"]).await;
    // no file is read for it: a changed one is no problem
    fs::write(up.dir().join(hex(&digest)), b"changed since").unwrap();
    let rows = || ok([token(1, 'a', digest, "old"), token(2, 'a', digest, "new")]);
    let plan = make(&catalog, &up, rows()).await;

    assert!(plan.files.is_empty() && plan.problems.is_empty());
    assert_eq!(plan.aliases, [alias_import('a', &["new"])]);
    assert_eq!(plan.counts.already_there, 1);

    catalog
        .add_aliases(&id('a'), ".txt", &strings(&["new"]))
        .await
        .unwrap();
    let plan = make(&catalog, &up, rows()).await;
    assert!(writes_nothing(&plan));
    assert_eq!(plan.counts.already_there, 1);
}

#[sqlx::test]
async fn an_old_link_that_is_an_alias_here_adds_its_tokens_to_the_target(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"aliased");
    publish(&catalog, 'a', 'x', b"aliased", &[]).await;
    assert_eq!(
        publish(&catalog, 'b', 'x', b"aliased", &[]).await,
        Imported::Aliased
    );
    let rows = ok([named(token(1, 'b', digest, "t1"), b"x.txt")]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.files.is_empty() && plan.problems.is_empty());
    assert_eq!(plan.aliases, [alias_import('a', &["t1"])]);
    assert_eq!(plan.counts.already_there, 1);
}

#[sqlx::test]
async fn a_link_blocked_in_the_export_and_open_here_is_listed_and_gets_no_alias(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"blocked there later");
    publish(&catalog, 'a', 'a', b"blocked there later", &[]).await;
    // `b` is here as an alias of `a`, so it opens too
    publish(&catalog, 'b', 'a', b"blocked there later", &[]).await;
    let rows = ok([
        removed(token(1, 'a', digest, "new")),
        removed(named(token(2, 'b', digest, "t2"), b"a.txt")),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(writes_nothing(&plan), "{:?}", plan.aliases);
    assert_eq!(plan.open_here, [path('a'), path('b')]);
    assert_eq!(plan.counts.blocked, 2);
}

#[sqlx::test]
async fn a_link_blocked_in_the_export_and_closed_here_gets_the_tokens_it_lacks(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    publish(&catalog, 'b', 'b', b"expired here", &[]).await;
    sql(
        &pool,
        "UPDATE fhost.links SET expires_at = now() - interval '1 day'",
    )
    .await;
    block_here(&catalog, 'a', [1; 32], &["old"]).await;
    let expired = up.file(b"expired here");
    let rows = ok([
        removed(token(1, 'a', [1; 32], "old")),
        removed(token(2, 'a', [1; 32], "new")),
        removed(token(3, 'b', expired, "t3")),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.open_here.is_empty() && plan.blocks.is_empty());
    assert_eq!(
        plan.aliases,
        [alias_import('a', &["new"]), alias_import('b', &["t3"])]
    );
}

#[sqlx::test]
async fn content_that_is_blocked_here_is_counted_and_no_file_is_read(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    publish(&catalog, 'a', 'a', b"banned", &[]).await;
    sql(&pool, "UPDATE fhost.payloads SET blocked = true").await;
    let banned: [u8; 32] = Sha256::digest(b"banned").into();
    // there is no such file
    let plan = make(&catalog, &up, ok([token(1, 'b', banned, "t1")])).await;

    assert!(writes_nothing(&plan) && plan.problems.is_empty());
    assert_eq!(plan.counts.blocked_here, 1);
}

// Links that share a file.

#[sqlx::test]
async fn of_two_links_with_the_same_file_and_name_the_lowest_row_is_imported(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"twice");
    let same = |row| named(row, b"same.txt");
    let rows = ok([
        same(token(7, 'a', digest, "ta")),
        same(token(2, 'b', digest, "tb")),
        // another name makes a link of its own
        named(row(9, 'c', digest), b"else.txt"),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert_eq!(
        files(&plan),
        [
            (id('b'), strings(&["tb", &id('a'), "ta"])),
            (id('c'), vec![])
        ]
    );
    assert_eq!((plan.counts.to_import, plan.counts.aliases), (2, 1));
    assert_eq!(plan.counts.links, 3);
}

#[sqlx::test]
async fn a_blocked_link_is_the_target_of_links_with_its_file_and_name(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let same = |row| named(row, b"same.txt");
    // the shared file is missing, and is not needed
    let rows = ok([
        same(token(1, 'a', [1; 32], "ta")),
        removed(same(token(2, 'b', [1; 32], "tb"))),
        removed(same(row(3, 'c', [1; 32]))),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.files.is_empty() && plan.problems.is_empty());
    let blocks: Vec<_> = plan
        .blocks
        .iter()
        .map(|block| (block.id.clone(), block.aliases.clone()))
        .collect();
    assert_eq!(
        blocks,
        [
            (id('b'), strings(&["tb", &id('a'), "ta"])),
            (id('c'), vec![]),
        ]
    );
    assert_eq!((plan.counts.blocked, plan.counts.aliases), (2, 1));
}

#[sqlx::test]
async fn a_link_that_shares_a_name_blocked_here_leads_to_it(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    block_here(&catalog, 'a', [1; 32], &[]).await;
    let shared = |row| named(row, b"a.txt");
    let rows = ok([
        removed(row(1, 'a', [1; 32])),
        shared(token(2, 'b', [1; 32], "tb")),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.files.is_empty() && plan.blocks.is_empty() && plan.problems.is_empty());
    assert_eq!(plan.aliases, [alias_import('a', &[&id('b'), "tb"])]);
    assert_eq!(plan.counts.aliases, 1);
}

#[sqlx::test]
async fn nothing_leads_to_a_link_that_is_blocked_in_the_export_and_open_here(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"open here");
    publish(&catalog, 'a', 'a', b"open here", &[]).await;
    publish(&catalog, 'c', 'a', b"open here", &[]).await;
    let shared = |row| named(row, b"a.txt");
    let rows = ok([
        removed(row(1, 'a', digest)),
        // new here: not written at all
        shared(token(2, 'b', digest, "tb")),
        // here already, as an alias of the open link
        shared(token(3, 'c', digest, "tc")),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(writes_nothing(&plan), "{:?}", plan.aliases);
    assert_eq!(plan.open_here, [path('a'), path('c')]);
    let counts = &plan.counts;
    assert_eq!((counts.blocked, counts.already_there), (2, 1));
}

#[sqlx::test]
async fn a_twin_of_a_link_that_is_here_is_left_to_the_publication(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"half here");
    publish(&catalog, 'a', 'x', b"half here", &[]).await;
    let rows = ok([
        named(row(1, 'a', digest), b"x.txt"),
        named(row(2, 'b', digest), b"x.txt"),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert_eq!(files(&plan), [(id('b'), vec![])]);
    assert!(plan.aliases.is_empty());
    assert_eq!((plan.counts.already_there, plan.counts.to_import), (1, 1));
}

#[sqlx::test]
async fn a_twin_of_a_link_with_a_problem_is_checked_itself(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let same = |row| named(row, b"same.txt");
    let rows = ok([same(row(1, 'a', [1; 32])), same(row(2, 'b', [1; 32]))]);
    let plan = make(&catalog, &up, rows).await;
    assert_eq!(
        problems(&plan),
        [(path('a'), Problem::Missing), (path('b'), Problem::Missing)]
    );
}

// The directory.

#[sqlx::test]
async fn files_without_a_row_are_counted(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"named");
    up.file(b"left over");
    let plan = make(&catalog, &up, ok([row(1, 'a', digest)])).await;
    let counts = &plan.counts;
    assert_eq!((counts.files, counts.bytes, counts.without_row), (1, 5, 1));
}

#[sqlx::test]
async fn a_directory_that_cannot_be_read_is_an_error(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"unreadable");
    let rows = || ok([row(1, 'a', digest)]);
    let mode = |m| fs::set_permissions(up.dir(), fs::Permissions::from_mode(m)).unwrap();
    for bits in [0o000, 0o600] {
        mode(bits);
        let result = try_plan(&catalog, &up, rows(), &[]).await;
        mode(0o700);
        assert!(matches!(result, Err(ImportError::Files)), "{bits:o}");
    }
    let options = Options {
        files: up.dir().join("no-such-directory"),
        ..options(&up, &[])
    };
    let result = plan::make(&catalog, rows(), &options, now()).await;
    assert!(matches!(result, Err(ImportError::Files)));
}

// Excluding.

#[sqlx::test]
async fn an_excluded_link_or_row_is_left_out(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"kept");
    let mut rows = ok([row(1, 'a', [1; 32]), token(2, 'b', digest, "tb")]);
    rows.push(bad(7, None, false, Problem::BadLink));
    let plan = try_plan(&catalog, &up, rows, &[&path('a'), "row:7"])
        .await
        .unwrap();

    assert!(plan.problems.is_empty() && plan.lost_blocks.is_empty());
    assert_eq!(files(&plan), [(id('b'), strings(&["tb"]))]);
    assert_eq!((plan.counts.excluded, plan.counts.links), (2, 2));
}

#[sqlx::test]
async fn an_excluded_removed_row_is_a_block_that_is_lost(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let mut rows = vec![bad(7, Some(path('a')), true, Problem::BadDigest)];
    rows.push(bad(8, None, true, Problem::BadLink));
    rows.push(bad(9, None, false, Problem::BadLink));
    let plan = try_plan(&catalog, &up, rows, &["row:7", "row:8", "row:9"])
        .await
        .unwrap();
    assert_eq!(plan.lost_blocks, ["row:7", "row:8"]);
    assert!(writes_nothing(&plan) && plan.problems.is_empty());
}

#[sqlx::test]
async fn a_removed_unreadable_row_blocks_the_readable_rows_of_its_link(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"half readable");
    let rows = || {
        let mut rows = ok([row(1, 'a', digest)]);
        rows.push(bad(7, Some(path('a')), true, Problem::BadToken));
        rows
    };
    let plan = try_plan(&catalog, &up, rows(), &["row:7"]).await.unwrap();
    assert!(plan.files.is_empty() && plan.lost_blocks.is_empty());
    assert_eq!(plan.blocks.len(), 1);

    let error = try_plan(&catalog, &up, rows(), &["row:7", &path('a')])
        .await
        .unwrap_err();
    assert!(matches!(error, ImportError::Exclude(named) if named == path('a')));
}

#[sqlx::test]
async fn excluding_what_cannot_be_left_out_is_an_error(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let digest = up.file(b"there");
    for exclude in [
        // a readable blocked link
        path('b'),
        // a readable row
        "row:1".into(),
        "row:07".into(),
        "row:99".into(),
        path('f'),
        id('a'),
        // only an unreadable row has it
        path('c'),
        "everything".into(),
    ] {
        let mut rows = ok([row(1, 'a', digest), removed(row(2, 'b', digest))]);
        rows.push(bad(7, Some(path('c')), false, Problem::BadToken));
        let result = try_plan(&catalog, &up, rows, &[&exclude]).await;
        assert!(
            matches!(&result, Err(ImportError::Exclude(named)) if *named == exclude),
            "{exclude}: {result:?}"
        );
    }
}

// The whole.

#[sqlx::test]
async fn every_link_is_counted_once(pool: PgPool) {
    let (_store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    let new = up.file(b"new");
    let old = up.file(b"old");
    up.set_modified(old, now() - 400 * DAY_MS);
    publish(&catalog, 'c', 'c', b"here already", &[]).await;
    publish(&catalog, 'e', 'e', b"banned", &[]).await;
    sql(
        &pool,
        "UPDATE fhost.payloads SET blocked = true
         WHERE digest = (SELECT digest FROM fhost.links WHERE canonical_name = 'e.txt')",
    )
    .await;
    let rows = ok([
        row(1, 'a', new),
        named(row(2, 'b', new), b"a.txt"),
        row(3, 'c', Sha256::digest(b"here already").into()),
        row(4, 'd', old),
        row(5, 'f', Sha256::digest(b"banned").into()),
        removed(row(6, '0', [6; 32])),
    ]);
    let plan = make(&catalog, &up, rows).await;

    assert!(plan.problems.is_empty(), "{:?}", plan.problems);
    let c = &plan.counts;
    assert_eq!(
        [
            c.to_import,
            c.aliases,
            c.already_there,
            c.expired,
            c.blocked_here,
            c.blocked,
        ],
        [1; 6]
    );
    assert_eq!(c.links, 6);
}

/// Each table of the catalog with its rows, and each file of the store.
async fn contents(pool: &PgPool, store: &Path) -> Vec<(String, String)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'fhost' ORDER BY tablename",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(tables.len() > 10);
    let mut all = Vec::new();
    for table in tables {
        let rows: String = sqlx::query_scalar(&format!(
            "SELECT count(*) || ' ' || md5(coalesce(string_agg(t::text, ',' ORDER BY t::text), ''))
             FROM fhost.{table} t"
        ))
        .fetch_one(pool)
        .await
        .unwrap();
        all.push((table, rows));
    }
    let mut dirs = vec![store.to_owned()];
    let mut objects = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                dirs.push(entry.path());
            } else {
                let size = entry.metadata().unwrap().len().to_string();
                objects.push((entry.path().display().to_string(), size));
            }
        }
    }
    objects.sort();
    all.extend(objects);
    all
}

#[sqlx::test]
async fn dry_run_writes_nothing(pool: PgPool) {
    let (store, catalog) = catalog(&pool, Limits::default());
    let up = Up::new();
    publish(&catalog, 'a', 'a', b"here", &["t1"]).await;
    let new = up.file(b"new");
    let rows = ok([
        token(1, 'a', Sha256::digest(b"here").into(), "t2"),
        row(2, 'b', new),
        removed(row(3, 'c', [3; 32])),
        row(4, 'd', [4; 32]),
    ]);
    let before = contents(&pool, store.path()).await;
    let plan = make(&catalog, &up, rows).await;

    let writes = (plan.files.len(), plan.blocks.len(), plan.aliases.len());
    assert_eq!(writes, (1, 1, 1));
    assert_eq!(plan.problems.len(), 1);
    assert_eq!(contents(&pool, store.path()).await, before);
}
