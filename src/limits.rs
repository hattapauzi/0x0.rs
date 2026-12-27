use std::{fmt, net::IpAddr, sync::Arc, time::Duration};

use hmac::{Hmac, Mac};
use ipnet::{IpNet, Ipv6Net};
use sha2::{Digest, Sha256};
use sqlx::{
    PgPool, Postgres, Row, Transaction,
    types::chrono::{DateTime, Utc},
};
use subtle::ConstantTimeEq;
use tokio::{sync::Semaphore, time::Instant};
use uuid::Uuid;

use crate::metrics::{LimitKind, Metrics};

type HmacSha256 = Hmac<Sha256>;

const EPOCH_ADVISORY_LOCK_ID: i64 = 7_418_293_105_912_347;
const MAX_RETRY_ATTEMPTS: usize = 4;
const MAX_DROP_TASKS: usize = 256;
const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_MAX_KEYS_PER_SCOPE: usize = 65_536;
const DEFAULT_PRUNE_BATCH: usize = 64;
const DEFAULT_CHARGE_BLOCK_BYTES: u64 = 512 * 1024;
const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(60);
const DEFAULT_ROTATION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Canonicalizes IPv4-mapped IPv6 addresses, keeps IPv4 /32, and buckets IPv6 by /64.
pub fn rate_network(ip: IpAddr) -> IpNet {
    match ip.to_canonical() {
        IpAddr::V4(ip) => IpNet::from(IpAddr::V4(ip)),
        IpAddr::V6(ip) => IpNet::V6(Ipv6Net::new_assert(ip, 64).trunc()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Upload,
    Login,
    ExpensiveWork,
    Fetch,
}

impl Class {
    fn domain_byte(self) -> u8 {
        match self {
            Self::Upload => b'U',
            Self::Login => b'L',
            Self::ExpensiveWork => b'W',
            Self::Fetch => b'F',
        }
    }

    fn scope_id(self, kind: SubjectKind) -> i16 {
        match (self, kind) {
            (Self::Upload, _) => 1,
            (Self::Login, SubjectKind::Account) => 3,
            (Self::Login, _) => 2,
            (Self::ExpensiveWork, _) => 4,
            (Self::Fetch, _) => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubjectKind {
    Client,
    Account,
    Token,
}

impl SubjectKind {
    fn domain_byte(self) -> u8 {
        match self {
            Self::Client => b'C',
            Self::Account => b'A',
            Self::Token => b'T',
        }
    }
}

/// Opaque, normalized subject key for rate limiting.
/// Raw IP addresses and identifiers are hashed before construction and never stored.
#[derive(Clone, PartialEq, Eq)]
pub struct RateKey {
    kind: SubjectKind,
    digest: [u8; 32],
}

impl RateKey {
    /// Derives a rate key from a client IP address (IPv4 /32 or IPv6 /64).
    pub fn client(ip: IpAddr) -> Self {
        let net = rate_network(ip);
        let mut hasher = Sha256::new();
        hasher.update(b"0x0:rate-subject:client:v1:");
        match net {
            IpNet::V4(v4) => {
                hasher.update([4, v4.prefix_len()]);
                hasher.update(v4.network().octets());
            }
            IpNet::V6(v6) => {
                hasher.update([6, v6.prefix_len()]);
                hasher.update(v6.network().octets());
            }
        }
        Self {
            kind: SubjectKind::Client,
            digest: hasher.finalize().into(),
        }
    }

    /// Derives a rate key from an already-normalized account identifier.
    pub fn account(normalized_name: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"0x0:rate-subject:account:v1:");
        hasher.update((normalized_name.len() as u64).to_be_bytes());
        hasher.update(normalized_name.as_bytes());
        Self {
            kind: SubjectKind::Account,
            digest: hasher.finalize().into(),
        }
    }

    /// Derives a rate key from a scoped token UUID.
    pub fn token(id: Uuid) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"0x0:rate-subject:token:v1:");
        hasher.update(id.as_bytes());
        Self {
            kind: SubjectKind::Token,
            digest: hasher.finalize().into(),
        }
    }
}

impl fmt::Debug for RateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateKey")
            .field("kind", &self.kind)
            .field("subject", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitError {
    ClientRateLimited { retry_after_secs: u32 },
    GlobalSaturated { retry_after_secs: u32 },
    Unavailable,
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientRateLimited { .. } => f.write_str("client rate limit exceeded"),
            Self::GlobalSaturated { .. } => f.write_str("global capacity saturated"),
            Self::Unavailable => f.write_str("rate limiter unavailable"),
        }
    }
}

impl std::error::Error for LimitError {}

#[derive(Clone, Debug)]
pub struct LimitConfig {
    pub login_attempts: u32,
    pub login_window: Duration,
    pub account_login_attempts: u32,
    pub upload_starts_per_hour: u32,
    pub upload_bytes_per_hour: u64,
    pub uploads_per_client: u32,
    pub uploads_global: u32,
    pub costly_jobs_per_client: u32,
    pub costly_jobs_global: u32,
    pub fetch_starts_per_hour: u32,
    pub fetch_bytes_per_hour: u64,
    pub fetch_per_client: u32,
    pub fetch_global: u32,
    pub upload_window: Duration,
    pub fetch_window: Duration,
    pub upload_lease_ttl: Duration,
    pub costly_lease_ttl: Duration,
    pub fetch_lease_ttl: Duration,
    pub rotation_interval: Duration,
    pub max_keys_per_scope: usize,
    pub prune_batch: usize,
    pub charge_block_bytes: u64,
}

impl Default for LimitConfig {
    fn default() -> Self {
        Self {
            login_attempts: 10,
            login_window: Duration::from_secs(15 * 60),
            account_login_attempts: 10,
            upload_starts_per_hour: 60,
            upload_bytes_per_hour: 2 * 1024 * 1024 * 1024,
            uploads_per_client: 4,
            uploads_global: 64,
            costly_jobs_per_client: 2,
            costly_jobs_global: 8,
            fetch_starts_per_hour: 60,
            fetch_bytes_per_hour: 2 * 1024 * 1024 * 1024,
            fetch_per_client: 4,
            fetch_global: 16,
            upload_window: Duration::from_secs(3600),
            fetch_window: Duration::from_secs(3600),
            upload_lease_ttl: DEFAULT_LEASE_TTL,
            costly_lease_ttl: DEFAULT_LEASE_TTL,
            fetch_lease_ttl: DEFAULT_LEASE_TTL,
            rotation_interval: DEFAULT_ROTATION_INTERVAL,
            max_keys_per_scope: DEFAULT_MAX_KEYS_PER_SCOPE,
            prune_batch: DEFAULT_PRUNE_BATCH,
            charge_block_bytes: DEFAULT_CHARGE_BLOCK_BYTES,
        }
    }
}

#[derive(Clone, Copy)]
struct ClassPolicy {
    scope: i16,
    window: Option<Duration>,
    max_starts: u32,
    max_bytes: u64,
    lease_ttl: Option<Duration>,
    max_per_client: u32,
    max_global: u32,
}

impl LimitConfig {
    fn policy(&self, class: Class, kind: SubjectKind) -> ClassPolicy {
        let scope = class.scope_id(kind);
        match class {
            Class::Upload => ClassPolicy {
                scope,
                window: Some(self.upload_window),
                max_starts: self.upload_starts_per_hour,
                max_bytes: self.upload_bytes_per_hour,
                lease_ttl: Some(self.upload_lease_ttl),
                max_per_client: self.uploads_per_client,
                max_global: self.uploads_global,
            },
            Class::Login => {
                let max_starts = match kind {
                    SubjectKind::Account => self.account_login_attempts,
                    _ => self.login_attempts,
                };
                ClassPolicy {
                    scope,
                    window: Some(self.login_window),
                    max_starts,
                    max_bytes: 0,
                    lease_ttl: None,
                    max_per_client: 0,
                    max_global: 0,
                }
            }
            Class::ExpensiveWork => ClassPolicy {
                scope,
                window: None,
                max_starts: 0,
                max_bytes: 0,
                lease_ttl: Some(self.costly_lease_ttl),
                max_per_client: self.costly_jobs_per_client,
                max_global: self.costly_jobs_global,
            },
            Class::Fetch => ClassPolicy {
                scope,
                window: Some(self.fetch_window),
                max_starts: self.fetch_starts_per_hour,
                max_bytes: self.fetch_bytes_per_hour,
                lease_ttl: Some(self.fetch_lease_ttl),
                max_per_client: self.fetch_per_client,
                max_global: self.fetch_global,
            },
        }
    }

    /// Previous rotation material stays valid across the longest active window or lease TTL.
    fn overlap_duration(&self) -> Duration {
        self.upload_window
            .max(self.login_window)
            .max(self.fetch_window)
            .max(self.upload_lease_ttl)
            .max(self.costly_lease_ttl)
            .max(self.fetch_lease_ttl)
    }
}

#[derive(Clone)]
pub struct Limiter {
    pool: PgPool,
    config: Arc<LimitConfig>,
    drop_tasks: Arc<Semaphore>,
    metrics: Option<Arc<Metrics>>,
}

impl fmt::Debug for Limiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Limiter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Limiter {
    pub fn new(pool: PgPool, config: LimitConfig) -> Self {
        Self {
            pool,
            config: Arc::new(config),
            drop_tasks: Arc::new(Semaphore::new(MAX_DROP_TASKS)),
            metrics: None,
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn record_rejection(&self, kind: LimitKind) {
        if let Some(metrics) = &self.metrics {
            metrics.record_limit_rejection(kind);
        }
    }

    /// Reserves admission and optional concurrency lease for `(key, class)`.
    pub async fn reserve(&self, key: RateKey, class: Class) -> Result<Permit, LimitError> {
        let policy = self.config.policy(class, key.kind);
        for _ in 0..MAX_RETRY_ATTEMPTS {
            let (current_epoch, secrets) = self.ensure_epochs().await?;
            let hmacs: Vec<[u8; 32]> = secrets
                .iter()
                .map(|secret| compute_hmac(secret, class, &key))
                .collect();
            match self
                .try_reserve(current_epoch, &hmacs, &key, class, policy)
                .await
            {
                Ok(Some(permit)) => return Ok(permit),
                Ok(None) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(LimitError::Unavailable)
    }

    /// Forces key rotation immediately under PostgreSQL serialization while retaining
    /// active overlap material for in-flight windows and leases.
    pub async fn rotate(&self) -> Result<(), LimitError> {
        self.rotate_or_init(true).await.map(|_| ())
    }

    async fn ensure_epochs(&self) -> Result<(i64, Vec<[u8; 32]>), LimitError> {
        let rows = sqlx::query(
            "SELECT epoch, secret, rotate_after, retain_until, clock_timestamp() AS now
             FROM fhost.rate_epochs
             WHERE retain_until IS NULL OR retain_until > clock_timestamp()
             ORDER BY epoch DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|_| LimitError::Unavailable)?;

        let mut current: Option<(i64, DateTime<Utc>, DateTime<Utc>)> = None;
        let mut secrets = Vec::with_capacity(rows.len());
        for row in rows {
            let epoch: i64 = row.get("epoch");
            let secret_vec: Vec<u8> = row.get("secret");
            let Ok(secret) = <[u8; 32]>::try_from(secret_vec.as_slice()) else {
                return Err(LimitError::Unavailable);
            };
            let rotate_after: DateTime<Utc> = row.get("rotate_after");
            let retain_until: Option<DateTime<Utc>> = row.get("retain_until");
            let now: DateTime<Utc> = row.get("now");
            if retain_until.is_none() && current.is_none() {
                current = Some((epoch, rotate_after, now));
            }
            secrets.push(secret);
        }

        if let Some((epoch, rotate_after, now)) = current
            && rotate_after > now
            && !secrets.is_empty()
        {
            return Ok((epoch, secrets));
        }

        self.rotate_or_init(false).await
    }

    async fn rotate_or_init(&self, force: bool) -> Result<(i64, Vec<[u8; 32]>), LimitError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| LimitError::Unavailable)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(EPOCH_ADVISORY_LOCK_ID)
            .execute(&mut *tx)
            .await
            .map_err(|_| LimitError::Unavailable)?;

        let rows = sqlx::query(
            "SELECT epoch, secret, rotate_after, retain_until, clock_timestamp() AS now
             FROM fhost.rate_epochs
             ORDER BY epoch DESC
             FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| LimitError::Unavailable)?;

        let now: DateTime<Utc> = match rows.first() {
            Some(row) => row.get("now"),
            None => sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?,
        };

        let max_epoch = rows.first().map(|r| r.get::<i64, _>("epoch")).unwrap_or(0);
        let current = rows
            .iter()
            .find(|r| r.get::<Option<DateTime<Utc>>, _>("retain_until").is_none());

        let rotation_ms = to_millis(self.config.rotation_interval)?;
        let overlap_ms = to_millis(self.config.overlap_duration())?;

        match current {
            None => {
                // Initial boot or lazy recovery after UNLOGGED table truncation.
                sqlx::query("DELETE FROM fhost.rate_epochs")
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| LimitError::Unavailable)?;
                let secret = random_secret(None)?;
                let next_epoch = max_epoch + 1;
                sqlx::query(
                    "INSERT INTO fhost.rate_epochs (epoch, secret, created_at, rotate_after, retain_until)
                     VALUES ($1, $2, $3, $3 + $4::bigint * interval '1 millisecond', NULL)",
                )
                .bind(next_epoch)
                .bind(secret.as_slice())
                .bind(now)
                .bind(rotation_ms)
                .execute(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
            }
            Some(cur_row) => {
                let cur_epoch: i64 = cur_row.get("epoch");
                let cur_rotate_after: DateTime<Utc> = cur_row.get("rotate_after");
                let cur_secret_vec: Vec<u8> = cur_row.get("secret");
                let prev_secret = <[u8; 32]>::try_from(cur_secret_vec.as_slice()).ok();
                if force || cur_rotate_after <= now {
                    sqlx::query(
                        "UPDATE fhost.rate_epochs
                         SET retain_until = $1 + $2::bigint * interval '1 millisecond'
                         WHERE epoch = $3",
                    )
                    .bind(now)
                    .bind(overlap_ms)
                    .bind(cur_epoch)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| LimitError::Unavailable)?;

                    sqlx::query(
                        "DELETE FROM fhost.rate_epochs
                         WHERE retain_until IS NOT NULL AND retain_until <= $1",
                    )
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| LimitError::Unavailable)?;

                    let secret = random_secret(prev_secret.as_ref())?;
                    let next_epoch = cur_epoch + 1;
                    sqlx::query(
                        "INSERT INTO fhost.rate_epochs (epoch, secret, created_at, rotate_after, retain_until)
                         VALUES ($1, $2, $3, $3 + $4::bigint * interval '1 millisecond', NULL)",
                    )
                    .bind(next_epoch)
                    .bind(secret.as_slice())
                    .bind(now)
                    .bind(rotation_ms)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| LimitError::Unavailable)?;
                }
            }
        }

        let active_rows = sqlx::query(
            "SELECT epoch, secret, retain_until
             FROM fhost.rate_epochs
             WHERE retain_until IS NULL OR retain_until > $1
             ORDER BY epoch DESC",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| LimitError::Unavailable)?;

        let mut active_epoch = None;
        let mut secrets = Vec::with_capacity(active_rows.len());
        for row in active_rows {
            let epoch: i64 = row.get("epoch");
            let secret_vec: Vec<u8> = row.get("secret");
            let Ok(secret) = <[u8; 32]>::try_from(secret_vec.as_slice()) else {
                return Err(LimitError::Unavailable);
            };
            let retain_until: Option<DateTime<Utc>> = row.get("retain_until");
            if retain_until.is_none() && active_epoch.is_none() {
                active_epoch = Some(epoch);
            }
            secrets.push(secret);
        }

        tx.commit().await.map_err(|_| LimitError::Unavailable)?;
        let Some(epoch) = active_epoch else {
            return Err(LimitError::Unavailable);
        };
        Ok((epoch, secrets))
    }

    async fn try_reserve(
        &self,
        expected_epoch: i64,
        hmacs: &[[u8; 32]],
        key: &RateKey,
        class: Class,
        policy: ClassPolicy,
    ) -> Result<Option<Permit>, LimitError> {
        let h_curr = hmacs[0];
        let hmac_slices: Vec<&[u8]> = hmacs.iter().map(|h| h.as_slice()).collect();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| LimitError::Unavailable)?;

        let current_epoch: Option<i64> =
            sqlx::query_scalar("SELECT epoch FROM fhost.rate_epochs WHERE retain_until IS NULL")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
        if current_epoch != Some(expected_epoch) {
            let _ = tx.rollback().await;
            return Ok(None);
        }

        // Strict lock order: rate_scopes -> rate_windows (sorted key_hmac) -> rate_leases.
        let (mut key_count, now) = lock_scope(&mut tx, policy.scope).await?;
        prune_scope(
            &mut tx,
            policy.scope,
            now,
            self.config.prune_batch as i64,
            &mut key_count,
        )
        .await?;

        let mut curr_row_state: Option<bool> = None; // Some(true) = active, Some(false) = expired
        let mut starts_used: u64 = 0;
        let mut bytes_used: u64 = 0;
        let mut earliest_window_expiry: Option<DateTime<Utc>> = None;

        if policy.window.is_some() {
            let rows = sqlx::query(
                "SELECT key_hmac, starts, bytes, expires_at
                 FROM fhost.rate_windows
                 WHERE scope = $1 AND key_hmac = ANY($2)
                 ORDER BY key_hmac
                 FOR UPDATE",
            )
            .bind(policy.scope)
            .bind(&hmac_slices)
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| LimitError::Unavailable)?;

            for row in rows {
                let kh: Vec<u8> = row.get("key_hmac");
                let starts: i32 = row.get("starts");
                let bytes: i64 = row.get("bytes");
                let expires_at: DateTime<Utc> = row.get("expires_at");
                let active = expires_at > now;
                if kh.as_slice() == h_curr.as_slice() {
                    curr_row_state = Some(active);
                }
                if active {
                    starts_used = starts_used.saturating_add(u64::from(starts.max(0) as u32));
                    bytes_used = bytes_used.saturating_add(bytes.max(0) as u64);
                    earliest_window_expiry = Some(match earliest_window_expiry {
                        Some(prev) => prev.min(expires_at),
                        None => expires_at,
                    });
                }
            }

            if starts_used >= u64::from(policy.max_starts)
                || (policy.max_bytes > 0 && bytes_used >= policy.max_bytes)
            {
                let retry_after_secs = secs_until(earliest_window_expiry, now);
                let _ = tx.rollback().await;
                let kind = if starts_used >= u64::from(policy.max_starts) {
                    match class {
                        Class::Upload => LimitKind::UploadStarts,
                        Class::Fetch => LimitKind::FetchStarts,
                        Class::Login => LimitKind::LoginAttempts,
                        Class::ExpensiveWork => LimitKind::CostlyJobsPerClient,
                    }
                } else {
                    match class {
                        Class::Fetch => LimitKind::FetchBytes,
                        _ => LimitKind::UploadBytes,
                    }
                };
                self.record_rejection(kind);
                return Err(LimitError::ClientRateLimited { retry_after_secs });
            }
        }

        if let Some(lease_ttl) = policy.lease_ttl {
            let counts = sqlx::query(
                "SELECT
                    count(*)::bigint AS global_count,
                    min(expires_at) AS global_earliest,
                    count(*) FILTER (WHERE key_hmac = ANY($3))::bigint AS client_count,
                    min(expires_at) FILTER (WHERE key_hmac = ANY($3)) AS client_earliest
                 FROM fhost.rate_leases
                 WHERE scope = $1 AND expires_at > $2",
            )
            .bind(policy.scope)
            .bind(now)
            .bind(&hmac_slices)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| LimitError::Unavailable)?;

            let client_count: i64 = counts.get("client_count");
            if client_count >= i64::from(policy.max_per_client) {
                let earliest: Option<DateTime<Utc>> = counts.get("client_earliest");
                let _ = tx.rollback().await;
                self.record_rejection(match class {
                    Class::Upload => LimitKind::UploadsPerClient,
                    Class::Fetch => LimitKind::FetchesPerToken,
                    Class::ExpensiveWork => LimitKind::CostlyJobsPerClient,
                    Class::Login => LimitKind::LoginAttempts,
                });
                return Err(LimitError::ClientRateLimited {
                    retry_after_secs: secs_until(earliest, now),
                });
            }

            let global_count: i64 = counts.get("global_count");
            if global_count >= i64::from(policy.max_global) {
                let earliest: Option<DateTime<Utc>> = counts.get("global_earliest");
                let _ = tx.rollback().await;
                self.record_rejection(match class {
                    Class::Upload => LimitKind::UploadsGlobal,
                    Class::Fetch => LimitKind::FetchesGlobal,
                    Class::ExpensiveWork => LimitKind::CostlyJobsGlobal,
                    Class::Login => LimitKind::LoginAttempts,
                });
                return Err(LimitError::GlobalSaturated {
                    retry_after_secs: secs_until(earliest, now),
                });
            }

            if let Some(window_dur) = policy.window {
                let window_ms = to_millis(window_dur)?;
                if let Err(err) = record_window_start(
                    &mut tx,
                    policy.scope,
                    &h_curr,
                    curr_row_state,
                    key_count,
                    self.config.max_keys_per_scope,
                    now,
                    window_ms,
                )
                .await
                {
                    if matches!(err, LimitError::GlobalSaturated { .. }) {
                        self.record_rejection(LimitKind::GlobalKeys);
                    }
                    return Err(err);
                }
            }

            let slot_id = Uuid::new_v4();
            let lease_ms = to_millis(lease_ttl)?;
            sqlx::query(
                "INSERT INTO fhost.rate_leases (slot_id, scope, key_hmac, expires_at)
                 VALUES ($1, $2, $3, $4 + $5::bigint * interval '1 millisecond')",
            )
            .bind(slot_id)
            .bind(policy.scope)
            .bind(h_curr.as_slice())
            .bind(now)
            .bind(lease_ms)
            .execute(&mut *tx)
            .await
            .map_err(|_| LimitError::Unavailable)?;

            tx.commit().await.map_err(|_| LimitError::Unavailable)?;
            return Ok(Some(Permit {
                inner: Some(PermitInner {
                    limiter: self.clone(),
                    key: key.clone(),
                    class,
                    scope: policy.scope,
                    slot_id: Some(slot_id),
                    lease_ttl: Some(lease_ttl),
                    credit_remaining: 0,
                    credit_hmac: None,
                    charged_start: None,
                    last_renewed: Instant::now(),
                }),
            }));
        }

        // Window-only class (e.g. Login).
        let mut charged_start = None;
        if let Some(window_dur) = policy.window {
            let window_ms = to_millis(window_dur)?;
            let expires_at = match record_window_start(
                &mut tx,
                policy.scope,
                &h_curr,
                curr_row_state,
                key_count,
                self.config.max_keys_per_scope,
                now,
                window_ms,
            )
            .await
            {
                Ok(exp) => exp,
                Err(err) => {
                    if matches!(err, LimitError::GlobalSaturated { .. }) {
                        self.record_rejection(LimitKind::GlobalKeys);
                    }
                    return Err(err);
                }
            };
            charged_start = Some((h_curr, expires_at));
        }

        tx.commit().await.map_err(|_| LimitError::Unavailable)?;
        Ok(Some(Permit {
            inner: Some(PermitInner {
                limiter: self.clone(),
                key: key.clone(),
                class,
                scope: policy.scope,
                slot_id: None,
                lease_ttl: None,
                credit_remaining: 0,
                credit_hmac: None,
                charged_start,
                last_renewed: Instant::now(),
            }),
        }))
    }
}

pub struct PermitKeepAlive {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for PermitKeepAlive {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Permit {
    inner: Option<PermitInner>,
}

impl fmt::Debug for Permit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            Some(inner) => f
                .debug_struct("Permit")
                .field("class", &inner.class)
                .field("key", &inner.key)
                .field("has_slot", &inner.slot_id.is_some())
                .finish(),
            None => f.write_str("Permit(released)"),
        }
    }
}

struct PermitInner {
    limiter: Limiter,
    key: RateKey,
    class: Class,
    scope: i16,
    slot_id: Option<Uuid>,
    lease_ttl: Option<Duration>,
    credit_remaining: u64,
    credit_hmac: Option<[u8; 32]>,
    /// Window row (key and expiry) holding the start of a window-only class.
    charged_start: Option<([u8; 32], DateTime<Utc>)>,
    last_renewed: Instant,
}

impl Permit {
    /// Charges `bytes` against this permit's byte budget in bounded increments and
    /// renews the concurrency lease TTL so slow streaming uploads do not expire.
    pub async fn charge(&mut self, bytes: u64) -> Result<(), LimitError> {
        let Some(inner) = self.inner.as_mut() else {
            return Err(LimitError::Unavailable);
        };
        if bytes == 0 {
            return Ok(());
        }
        let policy = inner.limiter.config.policy(inner.class, inner.key.kind);
        if policy.max_bytes == 0 {
            return inner.maybe_renew_lease().await;
        }

        if bytes <= inner.credit_remaining {
            inner.credit_remaining -= bytes;
            return inner.maybe_renew_lease().await;
        }

        let needed = bytes - inner.credit_remaining;
        let desired = needed.max(inner.limiter.config.charge_block_bytes);
        let mut lock_scope_first = false;

        for _ in 0..MAX_RETRY_ATTEMPTS {
            let (current_epoch, secrets) = inner.limiter.ensure_epochs().await?;
            let hmacs: Vec<[u8; 32]> = secrets
                .iter()
                .map(|secret| compute_hmac(secret, inner.class, &inner.key))
                .collect();
            match inner
                .charge_db(
                    current_epoch,
                    &hmacs,
                    policy,
                    needed,
                    desired,
                    lock_scope_first,
                )
                .await?
            {
                ChargeOutcome::Granted { h_curr, grant } => {
                    inner.credit_remaining = inner.credit_remaining + grant - bytes;
                    inner.credit_hmac = Some(h_curr);
                    inner.last_renewed = Instant::now();
                    return Ok(());
                }
                ChargeOutcome::Retry => continue,
                ChargeOutcome::NeedScopeLock => {
                    lock_scope_first = true;
                    continue;
                }
            }
        }
        Err(LimitError::Unavailable)
    }

    /// Renews the concurrency lease of work that waits without charging bytes.
    pub async fn renew(&mut self) -> Result<(), LimitError> {
        match self.inner.as_mut() {
            Some(inner) => inner.maybe_renew_lease().await,
            None => Err(LimitError::Unavailable),
        }
    }

    /// Spawns a background timer that keeps this concurrency lease alive until dropped.
    pub fn keep_alive(&self) -> Option<PermitKeepAlive> {
        let inner = self.inner.as_ref()?;
        let (slot_id, lease_ttl) = (inner.slot_id?, inner.lease_ttl?);
        let pool = inner.limiter.pool.clone();
        let interval = (lease_ttl / 3)
            .min(Duration::from_secs(10))
            .max(Duration::from_millis(20));
        let task = tokio::spawn(async move {
            let Ok(lease_ms) = to_millis(lease_ttl) else {
                return;
            };
            loop {
                tokio::time::sleep(interval).await;
                let res = sqlx::query(
                    "UPDATE fhost.rate_leases
                     SET expires_at = clock_timestamp() + $2::bigint * interval '1 millisecond'
                     WHERE slot_id = $1 AND expires_at > clock_timestamp()",
                )
                .bind(slot_id)
                .bind(lease_ms)
                .execute(&pool)
                .await;
                if matches!(res, Ok(done) if done.rows_affected() == 0) {
                    break;
                }
            }
        });
        Some(PermitKeepAlive { task })
    }

    /// Settles unused pre-reserved credit and releases the concurrency slot.
    pub async fn release(mut self) -> Result<(), LimitError> {
        let Some(inner) = self.inner.take() else {
            return Ok(());
        };
        inner.release_async().await
    }

    /// Takes back the start charged by a window-only class, so that only attempts which are
    /// never refunded count. Dropping the permit keeps the charge; consuming it here makes
    /// the refund happen at most once.
    ///
    /// Only the charged window is touched: after expiry the same key gets a new one with a
    /// different expiry, and after key rotation a different row. A window left with nothing
    /// charged ends, so the next attempt opens a full one. It is dated in the past, not now:
    /// a reservation waiting on the row already read its clock and must see it as ended.
    pub async fn refund(mut self) -> Result<(), LimitError> {
        let Some(inner) = self.inner.take() else {
            return Ok(());
        };
        let Some((key_hmac, expires_at)) = inner.charged_start else {
            return Ok(());
        };
        let update = sqlx::query(
            "UPDATE fhost.rate_windows
             SET starts = starts - 1,
                 expires_at = CASE WHEN starts = 1 THEN to_timestamp(0) ELSE expires_at END
             WHERE scope = $1 AND key_hmac = $2 AND expires_at = $3 AND starts > 0",
        )
        .bind(inner.scope)
        .bind(key_hmac.as_slice())
        .bind(expires_at)
        .execute(&inner.limiter.pool);
        match tokio::time::timeout(RELEASE_TIMEOUT, update).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err(LimitError::Unavailable),
        }
    }

    /// Exposes the fenced slot UUID for lifetime tests.
    pub fn slot_id_for_test(&self) -> Option<Uuid> {
        self.inner.as_ref().and_then(|inner| inner.slot_id)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        if inner.slot_id.is_none() && inner.credit_remaining == 0 {
            return;
        }
        let Ok(task_permit) = Arc::clone(&inner.limiter.drop_tasks).try_acquire_owned() else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _task_permit = task_permit;
                let _ = tokio::time::timeout(RELEASE_TIMEOUT, inner.release_async()).await;
            });
        }
    }
}

enum ChargeOutcome {
    Granted { h_curr: [u8; 32], grant: u64 },
    Retry,
    NeedScopeLock,
}

impl PermitInner {
    async fn maybe_renew_lease(&mut self) -> Result<(), LimitError> {
        let (Some(slot_id), Some(lease_ttl)) = (self.slot_id, self.lease_ttl) else {
            return Ok(());
        };
        let renew_every = (lease_ttl / 3).max(Duration::from_millis(20));
        if self.last_renewed.elapsed() < renew_every {
            return Ok(());
        }
        let lease_ms = to_millis(lease_ttl)?;
        let res = sqlx::query(
            "UPDATE fhost.rate_leases
             SET expires_at = clock_timestamp() + $2::bigint * interval '1 millisecond'
             WHERE slot_id = $1 AND expires_at > clock_timestamp()",
        )
        .bind(slot_id)
        .bind(lease_ms)
        .execute(&self.limiter.pool)
        .await
        .map_err(|_| LimitError::Unavailable)?;

        if res.rows_affected() == 0 {
            return Err(LimitError::Unavailable);
        }
        self.last_renewed = Instant::now();
        Ok(())
    }

    async fn charge_db(
        &self,
        expected_epoch: i64,
        hmacs: &[[u8; 32]],
        policy: ClassPolicy,
        needed: u64,
        desired: u64,
        lock_scope_first: bool,
    ) -> Result<ChargeOutcome, LimitError> {
        let h_curr = hmacs[0];
        let hmac_slices: Vec<&[u8]> = hmacs.iter().map(|h| h.as_slice()).collect();

        let mut tx = self
            .limiter
            .pool
            .begin()
            .await
            .map_err(|_| LimitError::Unavailable)?;

        let current_epoch: Option<i64> =
            sqlx::query_scalar("SELECT epoch FROM fhost.rate_epochs WHERE retain_until IS NULL")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
        if current_epoch != Some(expected_epoch) {
            let _ = tx.rollback().await;
            return Ok(ChargeOutcome::Retry);
        }

        let scope_key_count = if lock_scope_first {
            let (mut kc, now_scope) = lock_scope(&mut tx, policy.scope).await?;
            prune_scope(
                &mut tx,
                policy.scope,
                now_scope,
                self.limiter.config.prune_batch as i64,
                &mut kc,
            )
            .await?;
            Some(kc)
        } else {
            None
        };

        let rows = sqlx::query(
            "SELECT key_hmac, bytes, expires_at, clock_timestamp() AS now
             FROM fhost.rate_windows
             WHERE scope = $1 AND key_hmac = ANY($2)
             ORDER BY key_hmac
             FOR UPDATE",
        )
        .bind(policy.scope)
        .bind(&hmac_slices)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| LimitError::Unavailable)?;

        let now: DateTime<Utc> = match rows.first() {
            Some(row) => row.get("now"),
            None => sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?,
        };

        let mut curr_row_state: Option<bool> = None;
        let mut any_active_window = false;
        let mut bytes_used: u64 = 0;
        let mut earliest_expiry: Option<DateTime<Utc>> = None;

        for row in rows {
            let kh: Vec<u8> = row.get("key_hmac");
            let bytes: i64 = row.get("bytes");
            let expires_at: DateTime<Utc> = row.get("expires_at");
            let active = expires_at > now;
            if kh.as_slice() == h_curr.as_slice() {
                curr_row_state = Some(active);
            }
            if active {
                any_active_window = true;
                bytes_used = bytes_used.saturating_add(bytes.max(0) as u64);
                earliest_expiry = Some(match earliest_expiry {
                    Some(prev) => prev.min(expires_at),
                    None => expires_at,
                });
            }
        }

        if curr_row_state.is_none() && !lock_scope_first {
            let _ = tx.rollback().await;
            return Ok(ChargeOutcome::NeedScopeLock);
        }

        let remaining = policy.max_bytes.saturating_sub(bytes_used);
        if remaining < needed {
            let _ = tx.rollback().await;
            self.limiter.record_rejection(match self.class {
                Class::Fetch => LimitKind::FetchBytes,
                _ => LimitKind::UploadBytes,
            });
            return Err(LimitError::ClientRateLimited {
                retry_after_secs: secs_until(earliest_expiry, now),
            });
        }

        let grant = desired.min(remaining);
        let grant_i64 = i64::try_from(grant).map_err(|_| LimitError::Unavailable)?;
        let window_dur = policy.window.ok_or(LimitError::Unavailable)?;
        let window_ms = to_millis(window_dur)?;
        let fresh_starts: i32 = if any_active_window { 0 } else { 1 };

        match curr_row_state {
            Some(true) => {
                sqlx::query(
                    "UPDATE fhost.rate_windows
                     SET bytes = bytes + $3
                     WHERE scope = $1 AND key_hmac = $2",
                )
                .bind(policy.scope)
                .bind(h_curr.as_slice())
                .bind(grant_i64)
                .execute(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
            }
            Some(false) => {
                sqlx::query(
                    "UPDATE fhost.rate_windows
                     SET starts = $6, bytes = $3, expires_at = $4 + $5::bigint * interval '1 millisecond'
                     WHERE scope = $1 AND key_hmac = $2",
                )
                .bind(policy.scope)
                .bind(h_curr.as_slice())
                .bind(grant_i64)
                .bind(now)
                .bind(window_ms)
                .bind(fresh_starts)
                .execute(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
            }
            None => {
                let key_count = scope_key_count.ok_or(LimitError::Unavailable)?;
                let max_keys =
                    i32::try_from(self.limiter.config.max_keys_per_scope).unwrap_or(i32::MAX);
                if key_count >= max_keys {
                    let _ = tx.rollback().await;
                    self.limiter.record_rejection(LimitKind::GlobalKeys);
                    return Err(LimitError::GlobalSaturated {
                        retry_after_secs: 1,
                    });
                }
                sqlx::query(
                    "UPDATE fhost.rate_scopes SET key_count = key_count + 1 WHERE scope = $1",
                )
                .bind(policy.scope)
                .execute(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
                sqlx::query(
                    "INSERT INTO fhost.rate_windows (scope, key_hmac, starts, bytes, expires_at)
                     VALUES ($1, $2, $6, $3, $4 + $5::bigint * interval '1 millisecond')",
                )
                .bind(policy.scope)
                .bind(h_curr.as_slice())
                .bind(grant_i64)
                .bind(now)
                .bind(window_ms)
                .bind(fresh_starts)
                .execute(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
            }
        }

        if let (Some(slot_id), Some(lease_ttl)) = (self.slot_id, self.lease_ttl) {
            let lease_ms = to_millis(lease_ttl)?;
            let res = sqlx::query(
                "UPDATE fhost.rate_leases
                 SET expires_at = $2 + $3::bigint * interval '1 millisecond'
                 WHERE slot_id = $1 AND expires_at > $2",
            )
            .bind(slot_id)
            .bind(now)
            .bind(lease_ms)
            .execute(&mut *tx)
            .await
            .map_err(|_| LimitError::Unavailable)?;

            if res.rows_affected() == 0 {
                let _ = tx.rollback().await;
                return Err(LimitError::Unavailable);
            }
        }

        tx.commit().await.map_err(|_| LimitError::Unavailable)?;
        Ok(ChargeOutcome::Granted { h_curr, grant })
    }

    async fn release_async(self) -> Result<(), LimitError> {
        if self.slot_id.is_none() && self.credit_remaining == 0 {
            return Ok(());
        }
        let mut tx = self
            .limiter
            .pool
            .begin()
            .await
            .map_err(|_| LimitError::Unavailable)?;

        if self.credit_remaining > 0
            && let Some(credit_hmac) = self.credit_hmac
        {
            let unused = i64::try_from(self.credit_remaining).unwrap_or(i64::MAX);
            sqlx::query(
                "UPDATE fhost.rate_windows
                 SET bytes = GREATEST(bytes - $3, 0)
                 WHERE scope = $1 AND key_hmac = $2 AND expires_at > clock_timestamp()",
            )
            .bind(self.scope)
            .bind(credit_hmac.as_slice())
            .bind(unused)
            .execute(&mut *tx)
            .await
            .map_err(|_| LimitError::Unavailable)?;
        }

        if let Some(slot_id) = self.slot_id {
            sqlx::query("DELETE FROM fhost.rate_leases WHERE slot_id = $1")
                .bind(slot_id)
                .execute(&mut *tx)
                .await
                .map_err(|_| LimitError::Unavailable)?;
        }

        tx.commit().await.map_err(|_| LimitError::Unavailable)?;
        Ok(())
    }
}

async fn lock_scope(
    tx: &mut Transaction<'_, Postgres>,
    scope: i16,
) -> Result<(i32, DateTime<Utc>), LimitError> {
    sqlx::query(
        "INSERT INTO fhost.rate_scopes (scope, key_count)
         VALUES ($1, 0)
         ON CONFLICT (scope) DO NOTHING",
    )
    .bind(scope)
    .execute(&mut **tx)
    .await
    .map_err(|_| LimitError::Unavailable)?;

    let row = sqlx::query(
        "SELECT key_count, clock_timestamp() AS now
         FROM fhost.rate_scopes
         WHERE scope = $1
         FOR UPDATE",
    )
    .bind(scope)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| LimitError::Unavailable)?;

    Ok((row.get("key_count"), row.get("now")))
}

async fn prune_scope(
    tx: &mut Transaction<'_, Postgres>,
    scope: i16,
    now: DateTime<Utc>,
    batch: i64,
    key_count: &mut i32,
) -> Result<(), LimitError> {
    let batch = batch.max(1);
    // Prune in the global lock order: rate_windows (sorted key_hmac) -> rate_leases,
    // using SKIP LOCKED so pruning never deadlocks with concurrent charge/release.
    let updated: i32 = sqlx::query_scalar(
        "WITH candidates AS (
             SELECT scope, key_hmac
             FROM fhost.rate_windows
             WHERE scope = $1 AND expires_at <= $2
             ORDER BY key_hmac
             LIMIT $3
             FOR UPDATE SKIP LOCKED
         ),
         deleted AS (
             DELETE FROM fhost.rate_windows w
             USING candidates c
             WHERE w.scope = c.scope AND w.key_hmac = c.key_hmac
             RETURNING 1
         )
         UPDATE fhost.rate_scopes
         SET key_count = GREATEST(key_count - (SELECT count(*)::integer FROM deleted), 0)
         WHERE scope = $1
         RETURNING key_count",
    )
    .bind(scope)
    .bind(now)
    .bind(batch)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| LimitError::Unavailable)?;

    sqlx::query(
        "WITH candidates AS (
             SELECT slot_id
             FROM fhost.rate_leases
             WHERE scope = $1 AND expires_at <= $2
             ORDER BY slot_id
             LIMIT $3
             FOR UPDATE SKIP LOCKED
         )
         DELETE FROM fhost.rate_leases l
         USING candidates c
         WHERE l.slot_id = c.slot_id",
    )
    .bind(scope)
    .bind(now)
    .bind(batch)
    .execute(&mut **tx)
    .await
    .map_err(|_| LimitError::Unavailable)?;

    *key_count = updated;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn record_window_start(
    tx: &mut Transaction<'_, Postgres>,
    scope: i16,
    h_curr: &[u8; 32],
    curr_row_state: Option<bool>,
    key_count: i32,
    max_keys_per_scope: usize,
    now: DateTime<Utc>,
    window_ms: i64,
) -> Result<DateTime<Utc>, LimitError> {
    let expires_at = match curr_row_state {
        Some(true) => sqlx::query_scalar(
            "UPDATE fhost.rate_windows
                 SET starts = starts + 1
                 WHERE scope = $1 AND key_hmac = $2
                 RETURNING expires_at",
        )
        .bind(scope)
        .bind(h_curr.as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| LimitError::Unavailable)?,
        Some(false) => sqlx::query_scalar(
            "UPDATE fhost.rate_windows
                 SET starts = 1, bytes = 0, expires_at = $3 + $4::bigint * interval '1 millisecond'
                 WHERE scope = $1 AND key_hmac = $2
                 RETURNING expires_at",
        )
        .bind(scope)
        .bind(h_curr.as_slice())
        .bind(now)
        .bind(window_ms)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| LimitError::Unavailable)?,
        None => {
            let max_keys = i32::try_from(max_keys_per_scope).unwrap_or(i32::MAX);
            if key_count >= max_keys {
                return Err(LimitError::GlobalSaturated {
                    retry_after_secs: 1,
                });
            }
            sqlx::query(
                "UPDATE fhost.rate_scopes
                 SET key_count = key_count + 1
                 WHERE scope = $1",
            )
            .bind(scope)
            .execute(&mut **tx)
            .await
            .map_err(|_| LimitError::Unavailable)?;

            sqlx::query_scalar(
                "INSERT INTO fhost.rate_windows (scope, key_hmac, starts, bytes, expires_at)
                 VALUES ($1, $2, 1, 0, $3 + $4::bigint * interval '1 millisecond')
                 RETURNING expires_at",
            )
            .bind(scope)
            .bind(h_curr.as_slice())
            .bind(now)
            .bind(window_ms)
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| LimitError::Unavailable)?
        }
    };
    Ok(expires_at)
}

fn compute_hmac(secret: &[u8; 32], class: Class, key: &RateKey) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(b"0x0:rate-hmac:v1:");
    mac.update(&[class.domain_byte(), key.kind.domain_byte()]);
    mac.update(&key.digest);
    mac.finalize().into_bytes().into()
}

fn random_secret(previous: Option<&[u8; 32]>) -> Result<[u8; 32], LimitError> {
    let mut secret = [0u8; 32];
    for _ in 0..4 {
        getrandom::fill(&mut secret).map_err(|_| LimitError::Unavailable)?;
        let matches_prev = previous.is_some_and(|prev| bool::from(secret.ct_eq(prev)));
        if !matches_prev {
            return Ok(secret);
        }
    }
    Err(LimitError::Unavailable)
}

fn to_millis(duration: Duration) -> Result<i64, LimitError> {
    let ms = duration.as_millis();
    i64::try_from(ms.max(1)).map_err(|_| LimitError::Unavailable)
}

fn secs_until(target: Option<DateTime<Utc>>, now: DateTime<Utc>) -> u32 {
    let Some(target) = target else {
        return 1;
    };
    let diff = target.signed_duration_since(now);
    let ms = diff.num_milliseconds();
    if ms <= 0 {
        return 1;
    }
    let secs = (ms + 999) / 1000;
    u32::try_from(secs).unwrap_or(u32::MAX).max(1)
}
