//! Carrying out a plan: blocks, then aliases, then one file after another, each through the
//! stages of an upload.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use tokio::{io::AsyncReadExt, time::timeout};

use super::{
    plan::{FileImport, Options, Plan},
    source::{SourceFile, open_file},
};
use crate::{
    catalog::{
        Catalog, Error, FileFacts, Imported, Limits, ScanGate, ScoreGate, Staged, nsfw,
        verified_lease_ms,
    },
    media::{self, sandbox::SandboxConfig},
    scan::Scanner,
    storage::{Scratch, StoreError},
};

/// The longest that the checks of one file may take together.
const WAIT: Duration = Duration::from_secs(3600);
const STAGE_IDLE: Duration = Duration::from_secs(30);
const STAGE_TOTAL: Duration = Duration::from_secs(6 * 3600);
/// Times that a file is checked again because the rules changed under it.
const RECHECKS: u32 = 2;
/// Files in a row without a verdict after which the scanner is not to be trusted.
const UNCHECKED_IN_A_ROW: u32 = 3;
/// How long an interrupted scan has to give up its lease, and the job to be queued.
const SCAN_RELEASE: Duration = Duration::from_secs(2);
const ENQUEUE: Duration = Duration::from_secs(1);

const INTERRUPTED: &str = "interrupted";
const CHANGED: &str = "the source changed since it was planned";
const DATABASE: &str = "the database is unavailable";

pub struct Tools {
    pub scanner: Option<Scanner>,
    pub media: SandboxConfig,
    pub scratch: PathBuf,
}

/// What an import did.
#[derive(Debug, Default)]
pub struct Outcome {
    pub published: u64,
    /// Links that now lead to one that has their file.
    pub aliased: u64,
    /// Links that were here when they were to be written.
    pub present: u64,
    pub expired: u64,
    pub blocks: u64,
    /// Addresses added to links that were here.
    pub aliases_added: u64,
    /// `<link><ext>`.
    pub refused: Vec<String>,
    pub unchecked: Vec<String>,
    pub stopped: Option<Stop>,
}

#[derive(Debug)]
pub struct Stop {
    pub reason: &'static str,
    /// `<link><ext>`.
    pub at: Option<String>,
}

/// What the scan and the score say about a staged file.
enum Checked {
    Passed,
    Refused,
    /// No verdict, though the scanner is well.
    Unchecked,
}

struct Run<'a> {
    catalog: &'a Catalog,
    options: &'a Options,
    tools: &'a Tools,
    outcome: Outcome,
    /// The link in hand.
    at: Option<String>,
    unchecked_in_a_row: u32,
    published_media: bool,
}

/// Carry out `plan`, until its end, the first thing that does not work, or the stop that the
/// catalog was given with [`Catalog::with_scan_stop`].
pub async fn apply(catalog: &Catalog, plan: &Plan, options: &Options, tools: &Tools) -> Outcome {
    let mut run = Run {
        catalog,
        options,
        tools,
        outcome: Outcome::default(),
        at: None,
        unchecked_in_a_row: 0,
        published_media: false,
    };
    let ended = tokio::select! {
        biased;
        () = catalog.stop_requested() => Err(INTERRUPTED),
        ended = run.all(plan) => ended,
    };
    if let Err(reason) = ended {
        // a scan that was told to stop may have answered before the stop was seen here
        let reason = if catalog.stopping() {
            INTERRUPTED
        } else {
            reason
        };
        run.outcome.stopped = Some(Stop { reason, at: run.at });
    }
    let _ = timeout(SCAN_RELEASE, catalog.wait_scans_idle()).await;
    if run.published_media {
        // the hourly schedule covers for a job that was not queued
        let _ = timeout(ENQUEUE, nsfw::queue_if_on(catalog.pool())).await;
    }
    let done = &run.outcome;
    tracing::info!(
        published = done.published,
        aliased = done.aliased,
        blocks = done.blocks,
        refused = done.refused.len(),
        unchecked = done.unchecked.len(),
        stopped = done.stopped.is_some(),
        "import ended"
    );
    run.outcome
}

impl Run<'_> {
    async fn all(&mut self, plan: &Plan) -> Result<(), &'static str> {
        for block in &plan.blocks {
            self.at = Some(format!("{}{}", block.id, block.name.extension()));
            let written = self.catalog.import_block(block).await;
            if written.map_err(|_| DATABASE)? {
                self.outcome.blocks += 1;
            } else {
                self.outcome.present += 1;
            }
        }
        for alias in &plan.aliases {
            self.at = Some(format!("{}{}", alias.link_id, alias.extension));
            let added = self
                .catalog
                .add_aliases(&alias.link_id, &alias.extension, &alias.aliases)
                .await;
            self.outcome.aliases_added += added.map_err(|_| DATABASE)?;
        }
        for file in &plan.files {
            self.file(file).await?;
        }
        Ok(())
    }

    async fn file(&mut self, file: &FileImport) -> Result<(), &'static str> {
        let extension = file.name.extension();
        let path = format!("{}{extension}", file.link.id);
        self.at = Some(path.clone());
        let staged = self.stage(file).await?;
        let mut facts = self.catalog.inspect(&staged).await.map_err(
            |_| "the file could not be inspected; check the storage and the scratch space",
        )?;
        // one wait for every check, which the verified lease of the staged copy outlasts
        let started = Instant::now();
        let mut rechecks = 0;
        loop {
            let checked = self.check(&staged, extension, started).await?;
            if !matches!(checked, Checked::Unchecked) {
                self.unchecked_in_a_row = 0;
            }
            match checked {
                Checked::Passed => {}
                Checked::Refused => {
                    self.outcome.refused.push(path);
                    return Ok(());
                }
                Checked::Unchecked => {
                    self.outcome.unchecked.push(path);
                    self.unchecked_in_a_row += 1;
                    return if self.unchecked_in_a_row < UNCHECKED_IN_A_ROW {
                        Ok(())
                    } else {
                        Err("three files in a row could not be checked")
                    };
                }
            }
            // before any decoder, the checks; as for an upload
            if rechecks == 0 && media::needs_validation(&facts, extension) {
                self.validate(&staged, &mut facts).await?;
            }
            let published = self
                .catalog
                .publish_import(&staged, file.name.clone(), facts.clone(), &file.link)
                .await;
            match published {
                Ok(Imported::Published) => {
                    self.outcome.published += 1;
                    self.published_media |= nsfw::is_media(&facts.class, extension);
                }
                Ok(Imported::Aliased) => self.outcome.aliased += 1,
                Ok(Imported::Present) => self.outcome.present += 1,
                Ok(Imported::Expired) => self.outcome.expired += 1,
                Err(Error::Restricted) => self.outcome.refused.push(path),
                Err(Error::Unscanned) if rechecks < RECHECKS => {
                    rechecks += 1;
                    continue;
                }
                Err(Error::Unscanned) => {
                    return Err("the checks that publishing requires are missing or keep changing");
                }
                Err(_) => return Err("the file could not be published"),
            }
            return Ok(());
        }
    }

    /// Open the file again and store a private copy, which has to be what was planned.
    async fn stage(&self, file: &FileImport) -> Result<Staged, &'static str> {
        const UNREADABLE: &str = "the files could not be read";
        let (dir, digest) = (self.options.files.clone(), file.digest);
        let SourceFile {
            file: source, size, ..
        } = tokio::task::spawn_blocking(move || open_file(&dir, &digest))
            .await
            .map_err(|_| UNREADABLE)?
            .map_err(|_| UNREADABLE)?
            .map_err(|_| CHANGED)?;
        if size != file.size {
            return Err(CHANGED);
        }
        let chunks = stream::try_unfold(tokio::fs::File::from_std(source), |mut source| async {
            let mut chunk = vec![0; 64 * 1024];
            let read = source
                .read(&mut chunk)
                .await
                .map_err(|_| StoreError::Unavailable)?;
            chunk.truncate(read);
            Ok((read > 0).then(|| (Bytes::from(chunk), source)))
        });
        let limits = Limits {
            bytes: self.options.limit,
            idle: STAGE_IDLE,
            total: STAGE_TOTAL,
        };
        let lease = verified_lease_ms(WAIT);
        match self.catalog.stage_with(chunks.boxed(), limits, lease).await {
            Ok(staged) if staged.digest() == file.digest && staged.size() == size => Ok(staged),
            Ok(_) | Err(Error::Empty | Error::TooLarge) => Err(CHANGED),
            Err(Error::Input) => Err(UNREADABLE),
            Err(_) => Err("the file could not be stored"),
        }
    }

    /// The scan first: no decoder sees infected bytes.
    async fn check(
        &self,
        staged: &Staged,
        extension: &str,
        started: Instant,
    ) -> Result<Checked, &'static str> {
        const SCANNER: &str = "the scanner or the storage is unavailable";
        let left = || WAIT.saturating_sub(started.elapsed());
        if let Some(scanner) = &self.tools.scanner {
            match self.catalog.ensure_scanned(scanner, staged, left()).await {
                Ok(()) => {}
                Err(ScanGate::Infected | ScanGate::TooLarge) => return Ok(Checked::Refused),
                Err(ScanGate::Unavailable) => {
                    return if !self.catalog.stopping()
                        && self.catalog.still_checkable(scanner, staged).await
                    {
                        Ok(Checked::Unchecked)
                    } else {
                        Err(SCANNER)
                    };
                }
            }
        }
        match self.catalog.ensure_scored(staged, extension, left()).await {
            Ok(()) => Ok(Checked::Passed),
            Err(ScoreGate::Refused) => Ok(Checked::Refused),
            Err(ScoreGate::Unavailable(_)) => Err("the NSFW scorer is unavailable"),
        }
    }

    /// Unlike an upload, a scratch space that cannot take the copy stops the import: the file
    /// would be published without its preview, and a second run would leave it so.
    async fn validate(&self, staged: &Staged, facts: &mut FileFacts) -> Result<(), &'static str> {
        const SCRATCH: &str = "the file could not be copied to the scratch space";
        let stored = self.catalog.staged_stream(staged).await;
        let stored = stored.map_err(|_| "the storage is unavailable")?;
        let mut copy = Scratch::materialize(&self.tools.scratch, stored, self.options.limit)
            .await
            .map_err(|_| SCRATCH)?;
        media::validate_copy(self.catalog, staged, facts, &mut copy, &self.tools.media)
            .await
            .map_err(|_| DATABASE)
    }
}
