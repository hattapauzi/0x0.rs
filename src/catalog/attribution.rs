use std::{
    collections::HashMap,
    fmt,
    net::IpAddr,
    str::FromStr,
    time::{Duration, SystemTime},
};

use ipnet::{IpNet, Ipv4Net};
use sqlx::{
    PgPool, Postgres, Row, Transaction,
    types::chrono::{DateTime, Utc},
};
use uuid::Uuid;

use super::{Catalog, Error};
use crate::staff::{
    Permission, Principal, StaffError,
    audit::{self, AuditAction, AuditActor, AuditEvent, AuditReason},
    sessions,
};

/// Upper bound on attribution days supported by catalog storage queries to avoid timestamp overflow.
pub(crate) const MAX_CATALOG_ATTRIBUTION_DAYS: u32 = 36_500;
/// Maximum number of network bans returned in one page.
pub const MAX_NETWORK_PAGE_LIMIT: u32 = 100;
/// Maximum number of associated links returned for a network ban.
pub const MAX_NETWORK_LINKS_LIMIT: u32 = 100;
/// Maximum relative ban duration accepted via the staff API (10 years).
pub const MAX_BAN_DURATION_SECONDS: u64 = 3650 * 86_400;

/// Trusted server-derived upload context for attribution and network ban enforcement.
///
/// The client address is redacted in [`fmt::Debug`] and normalized to canonical IPv4/IPv6
/// (unwrapping IPv4-mapped IPv6 addresses) before persistence or ban matching.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadContext {
    pub client: IpAddr,
    pub attribution_days: u32,
}

impl UploadContext {
    pub fn new(client: IpAddr, attribution_days: u32) -> Self {
        Self {
            client: client.to_canonical(),
            attribution_days,
        }
    }

    pub fn normalized_client(self) -> IpAddr {
        self.client.to_canonical()
    }
}

impl fmt::Debug for UploadContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadContext")
            .field("client", &"[REDACTED]")
            .field("attribution_days", &self.attribution_days)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkError {
    InvalidNetwork,
    InvalidReason,
    InvalidExpiry,
    InvalidInput,
    Unauthenticated,
    Forbidden,
    NotFound,
    Unavailable,
}

impl From<StaffError> for NetworkError {
    fn from(err: StaffError) -> Self {
        match err {
            StaffError::Unauthenticated => Self::Unauthenticated,
            StaffError::Forbidden => Self::Forbidden,
            StaffError::NotFound => Self::NotFound,
            StaffError::InvalidInput => Self::InvalidInput,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkExpiry {
    Permanent,
    At(DateTime<Utc>),
    DurationSeconds(u64),
}

#[derive(Clone, PartialEq, Eq)]
pub struct NetworkBan {
    pub id: Uuid,
    pub network: IpNet,
    pub reason: AuditReason,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for NetworkBan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkBan")
            .field("id", &self.id)
            .field("network", &"[REDACTED]")
            .field("reason", &self.reason)
            .field("created_by", &self.created_by)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkBanPage {
    pub networks: Vec<NetworkBan>,
    pub next_after: Option<Uuid>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NetworkAssociatedLink {
    pub subject: Uuid,
    pub content_subject: Uuid,
    pub id: String,
    pub extension: String,
    pub canonical_name: String,
    pub state: String,
    pub restricted: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// The public ID and names are a capability and a filename: never in diagnostics.
impl fmt::Debug for NetworkAssociatedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkAssociatedLink")
            .field("subject", &self.subject)
            .field("content_subject", &self.content_subject)
            .field("id", &"[REDACTED]")
            .field("extension", &"[REDACTED]")
            .field("canonical_name", &"[REDACTED]")
            .field("state", &self.state)
            .field("restricted", &self.restricted)
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Parses and normalizes an IP address or CIDR string for network bans.
///
/// Bare IPv4 addresses become `/32`; bare IPv6 addresses become `/128`.
/// CIDR networks with non-zero host bits are rejected, and IPv4-mapped IPv6
/// addresses/CIDRs (`::ffff:0:0/96` and narrower) are normalized to IPv4 so
/// PostgreSQL family matching is consistent with [`UploadContext`].
pub fn normalize_network_cidr(raw: &str) -> Result<IpNet, NetworkError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(NetworkError::InvalidNetwork);
    }
    let net = if raw.contains('/') {
        IpNet::from_str(raw).map_err(|_| NetworkError::InvalidNetwork)?
    } else {
        let ip = IpAddr::from_str(raw)
            .map_err(|_| NetworkError::InvalidNetwork)?
            .to_canonical();
        IpNet::from(ip)
    };
    if net.trunc() != net {
        return Err(NetworkError::InvalidNetwork);
    }
    if let IpNet::V6(v6) = net
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.addr().to_ipv4_mapped()
    {
        return Ipv4Net::new(v4, v6.prefix_len() - 96)
            .map(IpNet::V4)
            .map_err(|_| NetworkError::InvalidNetwork);
    }
    Ok(net)
}

async fn is_client_banned<'e, E>(
    executor: E,
    canonical_ip: &str,
    at: Option<DateTime<Utc>>,
) -> Result<bool, Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let banned: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM fhost.network_bans
             WHERE $1::inet <<= network
               AND (expires_at IS NULL OR expires_at > COALESCE($2, clock_timestamp()))
         )",
    )
    .bind(canonical_ip)
    .bind(at)
    .fetch_one(executor)
    .await?;
    Ok(banned)
}

fn checked_attribution_days(days: u32) -> Result<i32, Error> {
    i32::try_from(days)
        .ok()
        .filter(|&d| (d as u32) <= MAX_CATALOG_ATTRIBUTION_DAYS)
        .ok_or(Error::InvalidPolicy)
}

pub(super) async fn check_ban_tx(
    tx: &mut Transaction<'_, Postgres>,
    client: IpAddr,
) -> Result<(), Error> {
    let canonical = client.to_canonical().to_string();
    // Serialize publication checks against concurrent network ban edits before lock_digest.
    sqlx::query("SELECT 1 FROM fhost.network_policy WHERE id = 1 FOR SHARE")
        .execute(&mut **tx)
        .await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    if is_client_banned(&mut **tx, &canonical, Some(now)).await? {
        return Err(Error::Restricted);
    }
    Ok(())
}

pub(super) async fn record_creator_tx(
    tx: &mut Transaction<'_, Postgres>,
    link_id: &str,
    client: IpAddr,
    attribution_days: u32,
    now: DateTime<Utc>,
) -> Result<(), Error> {
    if attribution_days == 0 {
        return Ok(());
    }
    let days = checked_attribution_days(attribution_days)?;
    let canonical = client.to_canonical().to_string();
    sqlx::query(
        "INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
         VALUES ($1, $2::inet, $3, $3 + make_interval(days => $4))",
    )
    .bind(link_id)
    .bind(&canonical)
    .bind(now)
    .bind(days)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The original creator of a link while still inside the disclosure window.
#[derive(Clone, PartialEq, Eq)]
pub struct Attribution {
    pub client_ip: String,
    pub created_at: DateTime<Utc>,
    pub disclosure_until: DateTime<Utc>,
}

impl fmt::Debug for Attribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attribution")
            .field("client_ip", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("disclosure_until", &self.disclosure_until)
            .finish()
    }
}

/// Unexpired attribution for `link_ids`; expired rows are omitted even before scrubbing.
/// Callers must audit any disclosure.
pub(crate) async fn link_attribution_tx(
    tx: &mut Transaction<'_, Postgres>,
    link_ids: &[String],
    attribution_days: u32,
    now: DateTime<Utc>,
) -> Result<HashMap<String, Attribution>, Error> {
    if attribution_days == 0 {
        return Ok(HashMap::new());
    }
    let days = checked_attribution_days(attribution_days)?;
    let rows = sqlx::query(
        "SELECT link_id, host(client_ip) AS client_ip, created_at, disclosure_until
         FROM fhost.link_attribution
         WHERE link_id = ANY($1)
           AND disclosure_until > $2
           AND created_at > $2 - make_interval(days => $3)",
    )
    .bind(link_ids)
    .bind(now)
    .bind(days)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.get("link_id"),
                Attribution {
                    client_ip: row.get("client_ip"),
                    created_at: row.get("created_at"),
                    disclosure_until: row.get("disclosure_until"),
                },
            )
        })
        .collect())
}

/// One link attributed to a banned network.
pub(crate) struct AttributedLink {
    pub link_id: String,
    pub link_subject: Uuid,
    pub content_subject: Uuid,
    pub digest: Vec<u8>,
}

/// Oldest-first links attributed to the network of ban `ban_id` that do not yet carry an active
/// restriction of `kind`, at most `limit` of them. `None` when the ban does not exist.
pub(crate) async fn network_selection_tx(
    tx: &mut Transaction<'_, Postgres>,
    ban_id: Uuid,
    kind: &str,
    attribution_days: u32,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Option<Vec<AttributedLink>>, Error> {
    let network: Option<String> =
        sqlx::query_scalar("SELECT network::text FROM fhost.network_bans WHERE id = $1 FOR SHARE")
            .bind(ban_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(network) = network else {
        return Ok(None);
    };
    if attribution_days == 0 {
        return Ok(Some(Vec::new()));
    }
    let days = checked_attribution_days(attribution_days)?;
    let rows = sqlx::query(
        "SELECT l.id, l.subject_id, l.digest, p.subject_id AS content_subject
         FROM fhost.link_attribution la
         JOIN fhost.links l ON l.id = la.link_id
         JOIN fhost.payloads p ON p.digest = l.digest
         WHERE la.client_ip <<= $1::cidr
           AND la.disclosure_until > $2
           AND la.created_at > $2 - make_interval(days => $3)
           AND NOT EXISTS (
               SELECT 1 FROM fhost.restrictions r
               WHERE r.lifted_at IS NULL AND r.kind = $4 AND r.digest = l.digest
                 AND (r.scope = 'digest' OR r.link_id = l.id)
           )
         ORDER BY la.created_at, l.id
         LIMIT $5",
    )
    .bind(&network)
    .bind(now)
    .bind(days)
    .bind(kind)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await?;
    Ok(Some(
        rows.into_iter()
            .map(|row| AttributedLink {
                link_id: row.get("id"),
                link_subject: row.get("subject_id"),
                content_subject: row.get("content_subject"),
                digest: row.get("digest"),
            })
            .collect(),
    ))
}

impl Catalog {
    /// Checks if `client` is currently banned without holding locks across upload body streaming.
    pub async fn check_network_ban(&self, client: IpAddr) -> Result<(), Error> {
        let canonical = client.to_canonical().to_string();
        if is_client_banned(&self.pool, &canonical, None).await? {
            return Err(Error::Restricted);
        }
        Ok(())
    }

    /// See [`scrub`].
    pub async fn scrub_attribution(&self, days: u32, batch: u32) -> Result<u64, Error> {
        scrub(&self.pool, days, batch).await
    }
}

/// Deletes up to `batch` attribution rows past their stored disclosure deadline or older than
/// `days` (or all rows when `days == 0`). Idempotent and never removes explicit network bans.
pub async fn scrub(pool: &PgPool, days: u32, batch: u32) -> Result<u64, Error> {
    let mut tx = pool.begin().await?;
    let deleted = scrub_tx(&mut tx, days, batch).await?;
    tx.commit().await?;
    Ok(deleted)
}

/// Deleting attribution rows, directly or by deleting their links, is serialized by this
/// advisory lock: the statements involved lock the same rows in different orders. Take it
/// before any other lock except the job row.
pub(super) async fn lock_attribution_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('fhost.link_attribution', 0))")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// [`scrub`] inside the caller's transaction. Waits for rows another writer holds, so
/// fewer than `batch` means nothing eligible was left.
pub async fn scrub_tx(
    tx: &mut Transaction<'_, Postgres>,
    days: u32,
    batch: u32,
) -> Result<u64, Error> {
    let days_i32 = checked_attribution_days(days)?;
    if batch == 0 {
        return Ok(0);
    }
    lock_attribution_tx(tx).await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;

    // One statement per cutoff, so each is an index scan.
    let mut deleted = sqlx::query(
        "WITH doomed AS MATERIALIZED (
             SELECT link_id FROM fhost.link_attribution
             WHERE disclosure_until <= CASE WHEN $2 = 0 THEN 'infinity' ELSE $1 END
             ORDER BY disclosure_until, created_at, link_id
             LIMIT $3
             FOR UPDATE
         )
         DELETE FROM fhost.link_attribution la
         USING doomed
         WHERE la.link_id = doomed.link_id",
    )
    .bind(now)
    .bind(days_i32)
    .bind(i64::from(batch))
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if days > 0 {
        deleted += sqlx::query(
            "WITH doomed AS MATERIALIZED (
                 SELECT link_id FROM fhost.link_attribution
                 WHERE created_at <= $1 - make_interval(days => $2)
                 ORDER BY created_at, link_id
                 LIMIT $3
                 FOR UPDATE
             )
             DELETE FROM fhost.link_attribution la
             USING doomed
             WHERE la.link_id = doomed.link_id",
        )
        .bind(now)
        .bind(days_i32)
        .bind(i64::from(batch) - deleted as i64)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    }

    if deleted > 0 {
        audit::append(
            tx,
            AuditEvent::new(
                AuditActor::System,
                Uuid::nil(),
                AuditAction::AttributionScrub,
                AuditReason::RetentionCutoff,
            ),
        )
        .await
        .map_err(|_| Error::Unavailable)?;
    }
    Ok(deleted)
}

pub async fn create_network_ban(
    pool: &PgPool,
    principal: &Principal,
    raw_network: &str,
    reason: AuditReason,
    expiry: NetworkExpiry,
) -> Result<NetworkBan, NetworkError> {
    principal.require(Permission::Moderate)?;
    let network = normalize_network_cidr(raw_network)?;

    if let NetworkExpiry::DurationSeconds(secs) = expiry
        && (secs == 0 || secs > MAX_BAN_DURATION_SECONDS)
    {
        return Err(NetworkError::InvalidExpiry);
    }

    let mut tx = pool.begin().await.map_err(|_| NetworkError::Unavailable)?;
    let (actor_role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !actor_role.allows(Permission::Moderate) {
        return Err(NetworkError::Forbidden);
    }

    // Take the exclusive IP policy lock before reading clock_timestamp() and inserting the ban.
    sqlx::query("SELECT 1 FROM fhost.network_policy WHERE id = 1 FOR UPDATE")
        .execute(&mut *tx)
        .await
        .map_err(|_| NetworkError::Unavailable)?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| NetworkError::Unavailable)?;

    let ban_id = Uuid::new_v4();
    let network_text = network.to_string();
    let expires_at: Option<DateTime<Utc>> = match expiry {
        NetworkExpiry::Permanent => {
            sqlx::query_scalar(
                "INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at, expires_at)
                 VALUES ($1, $2::cidr, $3, $4, $5, NULL)
                 RETURNING expires_at",
            )
            .bind(ban_id)
            .bind(&network_text)
            .bind(reason.as_str())
            .bind(principal.account_id())
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| NetworkError::Unavailable)?
        }
        NetworkExpiry::At(ts) => {
            let max_expires = SystemTime::from(now)
                .checked_add(Duration::from_secs(MAX_BAN_DURATION_SECONDS))
                .map(DateTime::<Utc>::from)
                .ok_or(NetworkError::InvalidExpiry)?;
            if ts <= now || ts > max_expires {
                return Err(NetworkError::InvalidExpiry);
            }
            sqlx::query_scalar(
                "INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at, expires_at)
                 VALUES ($1, $2::cidr, $3, $4, $5, $6)
                 RETURNING expires_at",
            )
            .bind(ban_id)
            .bind(&network_text)
            .bind(reason.as_str())
            .bind(principal.account_id())
            .bind(now)
            .bind(ts)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| NetworkError::Unavailable)?
        }
        NetworkExpiry::DurationSeconds(secs) => {
            let secs_i64 = i64::try_from(secs).map_err(|_| NetworkError::InvalidExpiry)?;
            sqlx::query_scalar(
                "INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at, expires_at)
                 VALUES ($1, $2::cidr, $3, $4, $5, $5 + $6::bigint * interval '1 second')
                 RETURNING expires_at",
            )
            .bind(ban_id)
            .bind(&network_text)
            .bind(reason.as_str())
            .bind(principal.account_id())
            .bind(now)
            .bind(secs_i64)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| NetworkError::Unavailable)?
        }
    };

    audit::append(
        &mut tx,
        AuditEvent::new(
            AuditActor::Staff(principal.account_id()),
            ban_id,
            AuditAction::NetworkBlock,
            reason,
        ),
    )
    .await?;

    tx.commit().await.map_err(|_| NetworkError::Unavailable)?;

    Ok(NetworkBan {
        id: ban_id,
        network,
        reason,
        created_by: principal.account_id(),
        created_at: now,
        expires_at,
    })
}

pub async fn delete_network_ban(
    pool: &PgPool,
    principal: &Principal,
    ban_id: Uuid,
) -> Result<(), NetworkError> {
    principal.require(Permission::Moderate)?;

    let mut tx = pool.begin().await.map_err(|_| NetworkError::Unavailable)?;
    let (actor_role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !actor_role.allows(Permission::Moderate) {
        return Err(NetworkError::Forbidden);
    }

    sqlx::query("SELECT 1 FROM fhost.network_policy WHERE id = 1 FOR UPDATE")
        .execute(&mut *tx)
        .await
        .map_err(|_| NetworkError::Unavailable)?;

    let removed_id: Option<Uuid> =
        sqlx::query_scalar("DELETE FROM fhost.network_bans WHERE id = $1 RETURNING id")
            .bind(ban_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| NetworkError::Unavailable)?;

    if removed_id.is_none() {
        return Err(NetworkError::NotFound);
    }

    audit::append(
        &mut tx,
        AuditEvent::new(
            AuditActor::Staff(principal.account_id()),
            ban_id,
            AuditAction::NetworkUnblock,
            AuditReason::Administration,
        ),
    )
    .await?;

    tx.commit().await.map_err(|_| NetworkError::Unavailable)?;
    Ok(())
}

pub async fn list_network_bans(
    pool: &PgPool,
    principal: &Principal,
    after: Option<Uuid>,
    limit: u32,
) -> Result<NetworkBanPage, NetworkError> {
    principal.require(Permission::Moderate)?;
    if limit == 0 || limit > MAX_NETWORK_PAGE_LIMIT {
        return Err(NetworkError::InvalidInput);
    }

    let mut tx = pool.begin().await.map_err(|_| NetworkError::Unavailable)?;
    let (actor_role, now) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !actor_role.allows(Permission::Moderate) {
        return Err(NetworkError::Forbidden);
    }

    let fetch_limit = i64::from(limit) + 1;
    let rows = sqlx::query(
        "SELECT id, network::text AS network, reason, created_by, created_at, expires_at
         FROM fhost.network_bans
         WHERE (expires_at IS NULL OR expires_at > $1)
           AND ($2::uuid IS NULL OR id > $2)
         ORDER BY id ASC
         LIMIT $3",
    )
    .bind(now)
    .bind(after)
    .bind(fetch_limit)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| NetworkError::Unavailable)?;

    tx.commit().await.map_err(|_| NetworkError::Unavailable)?;

    let mut networks = Vec::with_capacity(rows.len().min(limit as usize));
    let mut has_more = false;
    for (idx, row) in rows.into_iter().enumerate() {
        if idx == limit as usize {
            has_more = true;
            break;
        }
        let network_str: String = row.get("network");
        let network = IpNet::from_str(&network_str).map_err(|_| NetworkError::Unavailable)?;
        let reason_str: String = row.get("reason");
        let reason =
            AuditReason::try_from(reason_str.as_str()).map_err(|_| NetworkError::Unavailable)?;
        networks.push(NetworkBan {
            id: row.get("id"),
            network,
            reason,
            created_by: row.get("created_by"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
        });
    }
    let next_after = if has_more {
        networks.last().map(|b| b.id)
    } else {
        None
    };

    Ok(NetworkBanPage {
        networks,
        next_after,
    })
}

pub async fn list_network_links(
    pool: &PgPool,
    principal: &Principal,
    ban_id: Uuid,
    attribution_days: u32,
    limit: u32,
) -> Result<Vec<NetworkAssociatedLink>, NetworkError> {
    principal.require(Permission::Moderate)?;
    if limit == 0 || limit > MAX_NETWORK_LINKS_LIMIT {
        return Err(NetworkError::InvalidInput);
    }

    let mut tx = pool.begin().await.map_err(|_| NetworkError::Unavailable)?;
    let (actor_role, _) = sessions::revalidate_actor_tx(&mut tx, principal, false).await?;
    if !actor_role.allows(Permission::Moderate) {
        return Err(NetworkError::Forbidden);
    }

    sqlx::query("SELECT 1 FROM fhost.network_policy WHERE id = 1 FOR SHARE")
        .execute(&mut *tx)
        .await
        .map_err(|_| NetworkError::Unavailable)?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| NetworkError::Unavailable)?;

    let network: Option<String> =
        sqlx::query_scalar("SELECT network::text FROM fhost.network_bans WHERE id = $1 FOR SHARE")
            .bind(ban_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| NetworkError::Unavailable)?;

    let Some(network_text) = network else {
        return Err(NetworkError::NotFound);
    };

    let links = if attribution_days == 0 {
        Vec::new()
    } else {
        let days =
            checked_attribution_days(attribution_days).map_err(|_| NetworkError::InvalidInput)?;
        let rows = sqlx::query(
            "SELECT l.subject_id, p.subject_id AS content_subject, l.id, l.extension,
                    l.canonical_name, l.state, l.restricted, l.expires_at, la.created_at
             FROM fhost.link_attribution la
             JOIN fhost.links l ON l.id = la.link_id
             JOIN fhost.payloads p ON p.digest = l.digest
             WHERE la.client_ip <<= $1::cidr
               AND la.disclosure_until > $2
               AND la.created_at > $2 - make_interval(days => $3)
             ORDER BY la.created_at DESC, l.id ASC
             LIMIT $4",
        )
        .bind(&network_text)
        .bind(now)
        .bind(days)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| NetworkError::Unavailable)?;

        rows.into_iter()
            .map(|row| NetworkAssociatedLink {
                subject: row.get("subject_id"),
                content_subject: row.get("content_subject"),
                id: row.get("id"),
                extension: row.get("extension"),
                canonical_name: row.get("canonical_name"),
                state: row.get("state"),
                restricted: row.get("restricted"),
                expires_at: row.get("expires_at"),
                created_at: row.get("created_at"),
            })
            .collect()
    };

    audit::append(
        &mut tx,
        AuditEvent::new(
            AuditActor::Staff(principal.account_id()),
            ban_id,
            AuditAction::AttributionRead,
            AuditReason::Investigation,
        ),
    )
    .await?;

    tx.commit().await.map_err(|_| NetworkError::Unavailable)?;
    Ok(links)
}
