pub mod attribution;
mod cleanup;
mod facts;
mod import;
mod ingest;
mod inspect;
mod links;
pub mod moderation;
pub mod nsfw;
mod publish;
pub mod purge;
mod read;
pub mod scan;

pub use attribution::{
    Attribution, MAX_NETWORK_LINKS_LIMIT, MAX_NETWORK_PAGE_LIMIT, NetworkAssociatedLink,
    NetworkBan, NetworkBanPage, NetworkError, NetworkExpiry, UploadContext,
};
pub(crate) use cleanup::{Deletion, Reclaimed};
pub use facts::{ByteClass, FileFacts, MediaFacts};
pub use import::{BlockedLink, ImportLink, ImportLock, Imported, Known, KnownLink, import_lock};
pub use inspect::{InspectError, inspect_file};
pub use moderation::{Action, HoldDeadline, MAX_HOLD_DURATION_SECONDS, ModerationError, Outcome};
pub use nsfw::ScoreGate;
pub(crate) use nsfw::ScorePhase;
pub use publish::{ByteKind, CanonicalName, Link};
pub use purge::{ConfirmedPurge, PurgeRecord, PurgeStatus};
pub(crate) use purge::{Pace, Stop};
pub use read::{Opened, Resolved};
pub(crate) use read::{PreviewDbFacts, decode_preview_facts};
pub(crate) use scan::{DuePhase, Rescan};
pub use scan::{Policy, ScanGate};

use std::{
    fmt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use sqlx::PgPool;
use tokio::sync::{Notify, Semaphore, watch};
use uuid::Uuid;

pub use ingest::verified_lease_ms;

use crate::{
    media::sandbox::SandboxConfig,
    nsfw::Scorer,
    scan::Scanner,
    storage::{Store, StoreError},
};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: u64,
    pub idle: Duration,
    pub total: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 536_870_912,
            idle: Duration::from_secs(30),
            total: Duration::from_secs(15 * 60),
        }
    }
}

#[derive(Clone)]
pub struct Catalog {
    // Clones share the capability to publish uploads staged in this catalog's store.
    origin: Arc<()>,
    pool: PgPool,
    store: Store,
    limits: Limits,
    stage_lease_ms: i64,
    scratch_dir: Option<PathBuf>,
    /// For releasing blocked content; uploads are handed theirs.
    scanner: Option<Scanner>,
    /// The NSFW scorer, and how to take the frames it is shown.
    scoring: Option<Arc<(Scorer, SandboxConfig)>>,
    // Clones share the server's upload scan slots.
    scan_slots: Arc<Semaphore>,
    /// Apart from the scan slots, so that an upload of anything else never waits for a
    /// picture to be scored.
    // shortcut: one client can fill every slot, and a video that waits for the frame sidecar
    // keeps its own, holding up pictures. Cap running scorings per client if it bites.
    score_slots: Arc<Semaphore>,
    /// Signals in-flight upload scans to abort and release their scan leases during shutdown.
    scan_stop: watch::Receiver<bool>,
    active_scans: Arc<AtomicUsize>,
    scans_idle: Arc<Notify>,
}

impl Catalog {
    pub fn new(pool: PgPool, store: Store, limits: Limits) -> Result<Self, Error> {
        let stage_lease_ms = ingest::validate_limits(limits)?;
        let (_tx, scan_stop) = watch::channel(false);
        Ok(Self {
            origin: Arc::new(()),
            pool,
            store,
            limits,
            stage_lease_ms,
            scratch_dir: None,
            scanner: None,
            scoring: None,
            scan_slots: Arc::new(Semaphore::new(scan::SCAN_SLOTS)),
            score_slots: Arc::new(Semaphore::new(scan::SCAN_SLOTS)),
            scan_stop,
            active_scans: Arc::new(AtomicUsize::new(0)),
            scans_idle: Arc::new(Notify::new()),
        })
    }

    pub fn with_scratch(mut self, root: PathBuf) -> Self {
        self.scratch_dir = Some(root);
        self
    }

    pub fn with_scanner(mut self, scanner: Scanner) -> Self {
        self.scanner = Some(scanner);
        self
    }

    /// How many uploads this server scans at once; four unless set.
    pub fn with_scan_slots(mut self, slots: usize) -> Self {
        self.scan_slots = Arc::new(Semaphore::new(slots.max(1)));
        self
    }

    /// How many uploads this server scores at once; four unless set.
    pub fn with_score_slots(mut self, slots: usize) -> Self {
        self.score_slots = Arc::new(Semaphore::new(slots));
        self
    }

    /// Watches a shutdown abort signal so cut-off upload scans release their scan leases.
    pub fn with_scan_stop(mut self, scan_stop: watch::Receiver<bool>) -> Self {
        self.scan_stop = scan_stop;
        self
    }

    /// Whether the stop of [`Catalog::with_scan_stop`] has been asked for.
    pub(crate) fn stopping(&self) -> bool {
        *self.scan_stop.borrow()
    }

    /// Returns at that stop; never, if the catalog was given none.
    pub(crate) async fn stop_requested(&self) {
        let mut stop = self.scan_stop.clone();
        if stop.wait_for(|&stopping| stopping).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    pub fn active_scans(&self) -> usize {
        self.active_scans.load(Ordering::Acquire)
    }

    pub async fn wait_scans_idle(&self) {
        while self.active_scans() > 0 {
            let notified = self.scans_idle.notified();
            if self.active_scans() == 0 {
                break;
            }
            notified.await;
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

pub struct Staged {
    origin: Arc<()>,
    generation: Uuid,
    owner_token: Uuid,
    digest: [u8; 32],
    size: u64,
}

impl Staged {
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Empty,
    TooLarge,
    Timeout,
    Input,
    Unavailable,
    Stale,
    Absent,
    Integrity,
    NotFound,
    Restricted,
    Unsatisfiable {
        size: u64,
    },
    InvalidPolicy,
    Conflict,
    /// The policy wants a check of these bytes that they have not passed: a malware scan,
    /// or an NSFW score.
    Unscanned,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty input",
            Self::TooLarge => "input exceeds size limit",
            Self::Timeout => "stage timed out",
            Self::Input => "input failed",
            Self::Unavailable => "catalog or storage unavailable",
            Self::Stale => "stage lease lost",
            Self::Absent => "object absent",
            Self::Integrity => "object integrity verification failed",
            Self::NotFound => "link not found",
            Self::Restricted => "access restricted",
            Self::Unsatisfiable { .. } => "unsatisfiable byte range",
            Self::InvalidPolicy => "invalid retention policy",
            Self::Conflict => "catalog transaction conflict",
            Self::Unscanned => "content has not passed a required check",
        })
    }
}

impl std::error::Error for Error {}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Absent => Self::Absent,
            StoreError::Integrity => Self::Integrity,
            _ => Self::Unavailable,
        }
    }
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        match error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref()
        {
            Some("23505" | "40001") => Self::Conflict,
            // fhost.require_scan and fhost.require_score, migrations 0017 and 0019.
            Some("ZS001" | "ZS002") => Self::Unscanned,
            _ => Self::Unavailable,
        }
    }
}
