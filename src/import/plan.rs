//! Sorting the links of an export into what to do with each. Nothing is written.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};
use sqlx::types::chrono::DateTime;

use super::{
    ImportError, Problem,
    source::{BadRow, Row, SourceFile, count_other_files, open_file},
};
use crate::{
    catalog::{
        BlockedLink, CanonicalName, Catalog, ImportLink, InspectError, Known, KnownLink,
        inspect_file,
    },
    names::{self, NameError},
    staff::sessions::encode_lower_hex,
};

const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Clone)]
pub struct Options {
    /// The `up/` directory of the export.
    pub files: PathBuf,
    /// The old server's `MAX_SIZE`, on which every expiry depends.
    pub source_max_bytes: u64,
    /// The largest file that is imported.
    pub limit: u64,
    /// `<link><ext>`, or `row:<id>` for an unreadable row.
    pub exclude: BTreeSet<String>,
}

#[derive(Debug)]
pub struct Plan {
    /// Blocked links that are not here.
    pub blocks: Vec<BlockedLink>,
    pub files: Vec<FileImport>,
    /// Addresses that links which are here lack.
    pub aliases: Vec<AliasImport>,
    pub counts: Counts,
    /// `<link><ext>` or `row:<id>`.
    pub problems: Vec<(String, Problem)>,
    /// Links that the export blocks and that open here.
    pub open_here: Vec<String>,
    /// Excluded rows whose block is not carried over.
    pub lost_blocks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileImport {
    pub digest: [u8; 32],
    pub size: u64,
    pub name: CanonicalName,
    pub link: ImportLink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasImport {
    pub link_id: String,
    pub extension: String,
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub rows: u64,
    pub links: u64,
    /// The files of `up/` that rows name, and their size.
    pub files: u64,
    pub bytes: u64,
    pub to_import: u64,
    pub already_there: u64,
    pub expired: u64,
    pub blocked: u64,
    pub unknown_name: u64,
    pub blocked_here: u64,
    pub short_links: u64,
    /// Links that become an alias of another.
    pub aliases: u64,
    pub excluded: u64,
    pub without_row: u64,
    /// Of the files to import.
    pub earliest_ms: Option<i64>,
    pub latest_ms: Option<i64>,
}

/// When the old server would have removed the file: `cleanup.py` of 0x0-dockerized at `86d7738`
/// removes it once its age in whole days is at least `30 - 335 * (size / max - 1) ** 3`.
pub fn expiry_ms(modified_ms: i64, size: u64, max_bytes: u64) -> i64 {
    // `powf` rounds as Python's `**` does
    let days = 30.0 - 335.0 * (size as f64 / max_bytes as f64 - 1.0).powf(3.0);
    modified_ms.saturating_add((days.ceil() as i64).saturating_mul(DAY_MS))
}

fn is_expired(expires_ms: i64, now_ms: i64) -> bool {
    expires_ms <= now_ms || DateTime::from_timestamp_millis(expires_ms).is_none()
}

/// The readable rows of one `(link, ext)`, by ID.
struct Group {
    rows: Vec<Row>,
    blocked: bool,
}

impl Group {
    fn link(&self) -> &str {
        &self.rows[0].link
    }

    fn extension(&self) -> &str {
        &self.rows[0].extension
    }

    fn digest(&self) -> [u8; 32] {
        self.rows[0].digest
    }

    fn path(&self) -> String {
        format!("{}{}", self.link(), self.extension())
    }

    fn name(&self) -> Option<&[u8]> {
        let row = self.rows.iter().find(|row| row.token.is_none());
        row.unwrap_or(&self.rows[0]).name.as_deref()
    }

    fn tokens(&self) -> impl Iterator<Item = &str> {
        let tokens: BTreeSet<&str> = self
            .rows
            .iter()
            .filter_map(|r| r.token.as_deref())
            .collect();
        tokens.into_iter()
    }

    /// The link and its tokens, which become aliases of another.
    fn addresses(&self) -> Vec<String> {
        [self.link()]
            .into_iter()
            .chain(self.tokens())
            .map(str::to_owned)
            .collect()
    }
}

/// The link here that answers for `<link><ext>`: its own row, else where its alias leads.
fn here<'a>(known: &'a Known, group: &'a Group) -> Option<(&'a str, &'a KnownLink)> {
    if let Some(found) = known.links.get(group.link()) {
        return Some((group.link(), found));
    }
    let alias = (group.link().to_owned(), group.extension().to_owned());
    let target = known.aliases.get(&alias)?;
    Some((target, known.links.get(target)?))
}

fn is_other(group: &Group, found: &KnownLink) -> bool {
    found.digest != group.digest() || found.extension != group.extension()
}

/// Add to `target` those of `addresses` that are not aliases here.
fn add_aliases(
    plan: &mut Plan,
    known: &Known,
    target: &str,
    extension: &str,
    addresses: impl IntoIterator<Item = String>,
) {
    let missing: Vec<String> = addresses
        .into_iter()
        .filter(|a| {
            !known
                .aliases
                .contains_key(&(a.clone(), extension.to_owned()))
        })
        .collect();
    if !missing.is_empty() {
        plan.aliases.push(AliasImport {
            link_id: target.to_owned(),
            extension: extension.to_owned(),
            aliases: missing,
        });
    }
}

/// A link that is here is left as it is. It gets the tokens that it lacks, unless the export
/// blocks it and it opens: those would be new addresses of blocked content.
fn leave(
    plan: &mut Plan,
    known: &Known,
    group: &Group,
    (target, found): (&str, &KnownLink),
    blocked: bool,
) {
    if blocked && found.open {
        plan.open_here.push(group.path());
    } else {
        let tokens = group.tokens().map(str::to_owned);
        add_aliases(plan, known, target, group.extension(), tokens);
    }
}

/// Where the other links with a blocked file and name lead.
enum Blocker<'a> {
    /// An index into `Plan::blocks`.
    New(usize),
    Here(&'a str, bool),
}

enum Checked {
    Expired,
    Problem(Problem),
    Fits {
        file: File,
        name: CanonicalName,
        size: u64,
        expires_ms: i64,
    },
}

/// Everything about a file but its content type: that it is there, not expired, not too large,
/// under an allowed name, and what its digest says.
fn check(
    dir: &Path,
    source_max_bytes: u64,
    limit: u64,
    digest: [u8; 32],
    name: Result<CanonicalName, NameError>,
    now_ms: i64,
) -> io::Result<Checked> {
    let SourceFile {
        mut file,
        size,
        modified_ms,
    } = match open_file(dir, &digest)? {
        Ok(source) => source,
        Err(problem) => return Ok(Checked::Problem(problem)),
    };
    let expires_ms = expiry_ms(modified_ms, size, source_max_bytes);
    if is_expired(expires_ms, now_ms) {
        return Ok(Checked::Expired);
    }
    if size == 0 {
        return Ok(Checked::Problem(Problem::Empty));
    }
    if size > limit {
        return Ok(Checked::Problem(Problem::TooLarge));
    }
    let name = match name {
        Ok(name) => name,
        Err(NameError::Invalid) => return Ok(Checked::Problem(Problem::BadName)),
        Err(NameError::Prohibited) => return Ok(Checked::Problem(Problem::Prohibited)),
    };
    let mut hasher = Sha256::new();
    let mut chunk = vec![0; 64 * 1024];
    loop {
        match file.read(&mut chunk)? {
            0 => break,
            read => hasher.update(&chunk[..read]),
        }
    }
    Ok(if <[u8; 32]>::from(hasher.finalize()) != digest {
        Checked::Problem(Problem::Changed)
    } else {
        Checked::Fits {
            file,
            name,
            size,
            expires_ms,
        }
    })
}

/// How many of `digests` have a file, its size, and how many files have no row.
fn survey(dir: &Path, digests: &HashSet<[u8; 32]>) -> io::Result<(u64, u64, u64)> {
    // first, as it fails on a directory that is not there, where each file would be "missing"
    let without_row = count_other_files(dir, digests)?;
    let (mut files, mut bytes) = (0, 0);
    for digest in digests {
        match fs::symlink_metadata(dir.join(encode_lower_hex(digest))) {
            Ok(metadata) if metadata.is_file() => {
                files += 1;
                bytes += metadata.len();
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok((files, bytes, without_row))
}

/// Run file system work off the async threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, ImportError> {
    match tokio::task::spawn_blocking(work).await {
        Ok(Ok(done)) => Ok(done),
        _ => Err(ImportError::Files),
    }
}

/// Group the rows into links, drop the excluded ones and report the unreadable ones.
fn group(
    rows: Vec<Result<Row, BadRow>>,
    exclude: &BTreeSet<String>,
    plan: &mut Plan,
) -> Result<Vec<Group>, ImportError> {
    let mut readable = Vec::new();
    let mut unreadable = Vec::new();
    for row in rows {
        match row {
            Ok(row) => readable.push(row),
            Err(row) => unreadable.push(row),
        }
    }
    readable.sort_by_key(|row| row.id);
    let removed: HashSet<&str> = unreadable
        .iter()
        .filter(|row| row.removed)
        .filter_map(|row| row.path.as_deref())
        .collect();

    let mut groups: Vec<Group> = Vec::new();
    let mut at = HashMap::new();
    for row in readable {
        let index = *at
            .entry(format!("{}{}", row.link, row.extension))
            .or_insert(groups.len());
        if index == groups.len() {
            groups.push(Group {
                rows: Vec::new(),
                blocked: false,
            });
        }
        groups[index].blocked |= row.removed;
        groups[index].rows.push(row);
    }
    for (path, &index) in &at {
        groups[index].blocked |= removed.contains(path.as_str());
    }

    let may_exclude: HashSet<String> = unreadable
        .iter()
        .map(|row| format!("row:{}", row.id))
        .chain(groups.iter().filter(|g| !g.blocked).map(Group::path))
        .collect();
    if let Some(named) = exclude.iter().find(|named| !may_exclude.contains(*named)) {
        return Err(ImportError::Exclude(named.clone()));
    }

    let paths: HashSet<&str> = unreadable
        .iter()
        .filter_map(|row| row.path.as_deref())
        .chain(at.keys().map(String::as_str))
        .collect();
    plan.counts.links = paths.len() as u64;
    plan.counts.excluded = exclude.len() as u64;
    for row in &unreadable {
        let named = format!("row:{}", row.id);
        if !exclude.contains(&named) {
            plan.problems.push((named, row.problem));
        } else if row.removed && row.path.as_ref().is_none_or(|p| !at.contains_key(p)) {
            plan.lost_blocks.push(named);
        }
    }
    groups.retain(|group| !exclude.contains(&group.path()));
    Ok(groups)
}

/// Report the links whose rows contradict each other, and go no further with them.
fn drop_conflicts(groups: &mut Vec<Group>, problems: &mut Vec<(String, Problem)>) {
    let mut extensions: HashMap<String, u32> = HashMap::new();
    let mut tokens: HashMap<String, HashSet<String>> = HashMap::new();
    for group in groups.iter() {
        *extensions.entry(group.link().to_owned()).or_default() += 1;
        for token in group.tokens() {
            let links = tokens.entry(token.to_owned()).or_default();
            links.insert(group.link().to_owned());
        }
    }
    groups.retain(|group| {
        let problem = if extensions[group.link()] > 1 {
            Problem::TwoExtensions
        } else if group.rows.iter().any(|row| row.digest != group.digest()) {
            Problem::TwoDigests
        } else if group.tokens().any(|token| tokens[token].len() > 1) {
            Problem::TokenReused
        } else {
            return true;
        };
        problems.push((group.path(), problem));
        false
    });
}

/// Decide what to do with every link of `rows`. It reads the catalog and the files, and writes
/// nothing.
pub async fn make(
    catalog: &Catalog,
    rows: Vec<Result<Row, BadRow>>,
    options: &Options,
    now_ms: i64,
) -> Result<Plan, ImportError> {
    let mut plan = Plan {
        blocks: Vec::new(),
        files: Vec::new(),
        aliases: Vec::new(),
        counts: Counts::default(),
        problems: Vec::new(),
        open_here: Vec::new(),
        lost_blocks: Vec::new(),
    };
    plan.counts.rows = rows.len() as u64;
    let digests: HashSet<[u8; 32]> = rows.iter().flatten().map(|row| row.digest).collect();
    let tokens: HashSet<&str> = rows
        .iter()
        .flatten()
        .filter_map(|r| r.token.as_deref())
        .collect();
    plan.counts.short_links = tokens.len() as u64;
    let dir = options.files.clone();
    (
        plan.counts.files,
        plan.counts.bytes,
        plan.counts.without_row,
    ) = blocking(move || survey(&dir, &digests)).await?;

    let mut groups = group(rows, &options.exclude, &mut plan)?;
    drop_conflicts(&mut groups, &mut plan.problems);

    let ids: Vec<String> = groups.iter().map(|g| g.link().to_owned()).collect();
    let digests: Vec<[u8; 32]> = groups.iter().map(Group::digest).collect();
    let addresses: Vec<String> = groups.iter().flat_map(Group::addresses).collect();
    let known = catalog
        .known(&ids, &digests, &addresses)
        .await
        .map_err(|_| ImportError::Database)?;

    // blocked links first: others with their file and name lead to them
    let mut blockers = HashMap::new();
    for group in groups.iter().filter(|g| g.blocked) {
        let found = here(&known, group);
        if found.is_some_and(|(_, found)| is_other(group, found)) {
            plan.problems.push((group.path(), Problem::OtherContent));
            continue;
        }
        plan.counts.blocked += 1;
        let name = group
            .name()
            .and_then(|raw| names::imported(Some(raw), group.link(), group.extension()).ok());
        if name.is_none() {
            plan.counts.unknown_name += 1;
        }
        let blocker = match found {
            Some((target, found)) => {
                leave(&mut plan, &known, group, (target, found), true);
                Blocker::Here(target, found.open)
            }
            None => {
                plan.blocks.push(BlockedLink {
                    id: group.link().to_owned(),
                    digest: group.digest(),
                    name: name
                        .clone()
                        .unwrap_or_else(|| CanonicalName::new(group.path(), group.extension())),
                    aliases: group.tokens().map(str::to_owned).collect(),
                });
                Blocker::New(plan.blocks.len() - 1)
            }
        };
        if let Some(name) = name {
            let key = (
                group.digest(),
                name.extension().to_owned(),
                name.basename().to_owned(),
            );
            blockers.entry(key).or_insert(blocker);
        }
    }

    // files to import, by what only one active link may have
    let mut twins: HashMap<([u8; 32], String, String), usize> = HashMap::new();
    for group in groups.iter().filter(|g| !g.blocked) {
        let name = names::imported(group.name(), group.link(), group.extension());
        let key = name.as_ref().ok().map(|name| {
            (
                group.digest(),
                name.extension().to_owned(),
                name.basename().to_owned(),
            )
        });
        let blocker = key.as_ref().and_then(|key| blockers.get(key));
        if let Some((target, found)) = here(&known, group) {
            if is_other(group, found) {
                plan.problems.push((group.path(), Problem::OtherContent));
            } else {
                plan.counts.already_there += 1;
                leave(&mut plan, &known, group, (target, found), blocker.is_some());
            }
            continue;
        }
        match blocker {
            Some(&Blocker::New(index)) => {
                plan.blocks[index].aliases.extend(group.addresses());
                plan.counts.aliases += 1;
            }
            Some(&Blocker::Here(target, false)) => {
                add_aliases(
                    &mut plan,
                    &known,
                    target,
                    group.extension(),
                    group.addresses(),
                );
                plan.counts.aliases += 1;
            }
            // it would open the blocked content under one more address
            Some(Blocker::Here(_, true)) => plan.counts.blocked += 1,
            None if known.denied.contains(&group.digest()) => plan.counts.blocked_here += 1,
            None => {
                if let Some(&index) = key.as_ref().and_then(|key| twins.get(key)) {
                    plan.files[index].link.aliases.extend(group.addresses());
                    plan.counts.aliases += 1;
                    continue;
                }
                let (digest, dir) = (group.digest(), options.files.clone());
                let (source_max, limit) = (options.source_max_bytes, options.limit);
                let checked =
                    blocking(move || check(&dir, source_max, limit, digest, name, now_ms));
                match checked.await? {
                    Checked::Expired => plan.counts.expired += 1,
                    Checked::Problem(problem) => plan.problems.push((group.path(), problem)),
                    Checked::Fits {
                        file,
                        name,
                        size,
                        expires_ms,
                    } => match inspect_file(&mut tokio::fs::File::from_std(file), size).await {
                        Ok(_) => {
                            if let Some(key) = key {
                                twins.insert(key, plan.files.len());
                            }
                            plan.files.push(FileImport {
                                digest,
                                size,
                                name,
                                link: ImportLink {
                                    id: group.link().to_owned(),
                                    expires_ms,
                                    aliases: group.tokens().map(str::to_owned).collect(),
                                },
                            });
                        }
                        Err(InspectError::Prohibited) => {
                            plan.problems.push((group.path(), Problem::Prohibited));
                        }
                        Err(InspectError::Unavailable | InspectError::Integrity) => {
                            plan.problems.push((group.path(), Problem::NotInspectable));
                        }
                    },
                }
            }
        }
    }

    plan.counts.to_import = plan.files.len() as u64;
    plan.counts.earliest_ms = plan.files.iter().map(|f| f.link.expires_ms).min();
    plan.counts.latest_ms = plan.files.iter().map(|f| f.link.expires_ms).max();
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn expiry_is_that_of_the_old_cleanup() {
        let modified = 1_700_000_000_123;
        for (size, days) in [
            (1, 365),
            (512, 307),
            (998, 257),
            (1584, 206),
            (4249, 68),
            (8192, 30),
            (9000, 30),
        ] {
            assert_eq!(
                expiry_ms(modified, size * MIB, 8192 * MIB),
                modified + days * 86_400_000,
                "{size} MiB"
            );
        }
    }

    // as a unit test: only a file time past the year 262,000 leads there, which ext4 cannot store
    #[test]
    fn an_expiry_in_the_future_that_no_date_holds_is_expired() {
        let expires = expiry_ms(i64::MAX, 1, 8192 * MIB);
        assert!(expires > 1_700_000_000_000);
        assert!(is_expired(expires, 1_700_000_000_000));
    }

    #[test]
    fn a_size_far_over_the_old_limit_is_long_expired() {
        for (size, max) in [(1_000_000 * 8192 * MIB, 8192 * MIB), (u64::MAX, 1)] {
            assert!(expiry_ms(1_700_000_000_000, size, max) < 0);
        }
    }
}
