//! The database side of `0x0 import`: what is here already, blocks, aliases and the lock.
//! Files are published by [`Catalog::publish_import`], under the rules of an upload.

use std::collections::{HashMap, HashSet};

use sqlx::{Connection, PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{CanonicalName, Catalog, Error, publish::lock_digest};
use crate::names::is_imported_extension;

/// Held by the one import that may write, on a session of its own.
const IMPORT_LOCK: i64 = 7_418_293_105_912_351;

/// A link to publish under the ID and expiry that it has elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportLink {
    pub id: String,
    pub expires_ms: i64,
    pub aliases: Vec<String>,
}

/// What [`Catalog::publish_import`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Imported {
    Published,
    /// Another link has this file under this name: the ID and aliases lead to it.
    Aliased,
    /// The ID is a link or an alias already.
    Present,
    Expired,
}

/// A link that was blocked elsewhere. It has no bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedLink {
    pub id: String,
    pub digest: [u8; 32],
    pub name: CanonicalName,
    pub aliases: Vec<String>,
}

/// What the server has of an import's links, content and addresses.
#[derive(Debug)]
pub struct Known {
    /// By ID: the links asked for and those that the aliases lead to.
    pub links: HashMap<String, KnownLink>,
    /// Content that is blocked, whatever its link.
    pub denied: HashSet<[u8; 32]>,
    /// From `(alias, extension)` to the ID of the link.
    pub aliases: HashMap<(String, String), String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownLink {
    pub extension: String,
    pub digest: [u8; 32],
    /// [`Catalog::resolve`] would succeed.
    pub open: bool,
}

/// Dropping it ends its session, and PostgreSQL releases the lock.
pub struct ImportLock {
    _session: PgConnection,
}

/// `None` if another import holds the lock. The connection is never one of the pool's,
/// which would keep the session, and so the lock, alive.
pub async fn import_lock(pool: &PgPool) -> Result<Option<ImportLock>, Error> {
    let mut session = PgConnection::connect_with(&pool.connect_options()).await?;
    let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(IMPORT_LOCK)
        .fetch_one(&mut session)
        .await?;
    Ok(taken.then_some(ImportLock { _session: session }))
}

/// How many of `aliases` were new. A taken one stays where it points.
pub(super) async fn insert_aliases_tx(
    tx: &mut Transaction<'_, Postgres>,
    link_id: &str,
    extension: &str,
    aliases: &[String],
) -> Result<u64, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO fhost.link_aliases (alias, extension, link_id)
         SELECT unnest($1::text[]), $2, $3 ON CONFLICT DO NOTHING",
    )
    .bind(aliases)
    .bind(extension)
    .bind(link_id)
    .execute(&mut **tx)
    .await?;
    Ok(inserted.rows_affected())
}

impl Catalog {
    /// Blocks the address of `link` and, as of any removed link, uploads of its content
    /// under its name. `false`, and nothing written, if the ID is a link or an alias already.
    pub async fn import_block(&self, link: &BlockedLink) -> Result<bool, Error> {
        let extension = link.name.extension();
        let mut tx = self.pool.begin().await?;
        lock_digest(&mut tx, link.digest).await?;
        // Expired and never active, so that lifting the restriction shows nothing.
        let inserted = sqlx::query(
            "INSERT INTO fhost.links
                 (id, subject_id, digest, extension, canonical_name, state, restricted)
             SELECT $1, $2, $3, $4, $5, 'expired', true
             WHERE NOT EXISTS (
                 SELECT 1 FROM fhost.link_aliases WHERE alias = $1 AND extension = $4)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&link.id)
        .bind(Uuid::new_v4())
        .bind(link.digest.as_slice())
        .bind(extension)
        .bind(link.name.basename())
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO fhost.restrictions (
                 id, scope, source, kind, digest, link_id, canonical_name, extension,
                 reason, created_by_kind
             )
             VALUES ($1, 'link', 'manual', 'link_remove', $2, $3, $4, $5,
                 'administration', 'system')",
        )
        .bind(Uuid::new_v4())
        .bind(link.digest.as_slice())
        .bind(&link.id)
        .bind(link.name.basename())
        .bind(extension)
        .execute(&mut *tx)
        .await?;
        insert_aliases_tx(&mut tx, &link.id, extension, &link.aliases).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Adds addresses to a link, returning how many were new. None if the link is gone or
    /// has another extension.
    pub async fn add_aliases(
        &self,
        link_id: &str,
        extension: &str,
        aliases: &[String],
    ) -> Result<u64, Error> {
        const DIGEST: &str = "SELECT digest FROM fhost.links WHERE id = $1 AND extension = $2";
        let mut tx = self.pool.begin().await?;
        let digest: Option<[u8; 32]> = sqlx::query_scalar(DIGEST)
            .bind(link_id)
            .bind(extension)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(digest) = digest else {
            return Ok(0);
        };
        lock_digest(&mut tx, digest).await?;
        // Cleanup may have forgotten the link while the lock was awaited.
        let still: Option<[u8; 32]> = sqlx::query_scalar(DIGEST)
            .bind(link_id)
            .bind(extension)
            .fetch_optional(&mut *tx)
            .await?;
        if still.is_none() {
            return Ok(0);
        }
        let added = insert_aliases_tx(&mut tx, link_id, extension, aliases).await?;
        tx.commit().await?;
        Ok(added)
    }

    /// What is here of the links `ids`, the content `digests` and the addresses `aliases`.
    pub async fn known(
        &self,
        ids: &[String],
        digests: &[[u8; 32]],
        aliases: &[String],
    ) -> Result<Known, Error> {
        let aliases: HashMap<(String, String), String> =
            sqlx::query_as::<_, (String, String, String)>(
                "SELECT alias, extension, link_id FROM fhost.link_aliases WHERE alias = ANY($1)",
            )
            .bind(aliases)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(|(alias, extension, id)| ((alias, extension), id))
            .collect();
        let ids: Vec<&String> = ids.iter().chain(aliases.values()).collect();
        let rows: Vec<(String, String, [u8; 32])> =
            sqlx::query_as("SELECT id, extension, digest FROM fhost.links WHERE id = ANY($1)")
                .bind(&ids)
                .fetch_all(&self.pool)
                .await?;
        let mut links = HashMap::with_capacity(rows.len());
        // shortcut: one query per link that is here; batch it if an export brings so many
        // that a second run is slow.
        for (id, extension, digest) in rows {
            let open = match self.resolve(&format!("{id}{extension}")).await {
                Ok(_) => true,
                Err(Error::Unavailable) => return Err(Error::Unavailable),
                Err(_) => false,
            };
            let link = KnownLink {
                extension,
                digest,
                open,
            };
            links.insert(id, link);
        }
        let digests: Vec<&[u8]> = digests.iter().map(|digest| digest.as_slice()).collect();
        let denied: Vec<[u8; 32]> = sqlx::query_scalar(
            "SELECT digest FROM fhost.payloads p WHERE digest = ANY($1) AND (blocked
                 OR EXISTS (SELECT 1 FROM fhost.restrictions r WHERE r.digest = p.digest
                     AND r.scope = 'digest' AND r.lifted_at IS NULL))",
        )
        .bind(&digests)
        .fetch_all(&self.pool)
        .await?;
        Ok(Known {
            links,
            denied: denied.into_iter().collect(),
            aliases,
        })
    }

    /// The link name that the alias `name`, `<alias><extension>`, leads to, if that link may
    /// be shown. A name that any link row has is never an alias.
    pub async fn alias_target(&self, name: &str) -> Result<String, Error> {
        let (alias, extension) = name
            .find('.')
            .map(|dot| name.split_at(dot))
            .filter(|(alias, extension)| {
                (1..=64).contains(&alias.len())
                    && alias
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && is_imported_extension(extension)
            })
            .ok_or(Error::NotFound)?;
        let id: String = sqlx::query_scalar(
            "SELECT link_id FROM fhost.link_aliases WHERE alias = $1 AND extension = $2
             AND NOT EXISTS (SELECT 1 FROM fhost.links WHERE id = $1 AND extension = $2)",
        )
        .bind(alias)
        .bind(extension)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::NotFound)?;
        let path = format!("{id}{extension}");
        self.resolve(&path).await?;
        Ok(path)
    }
}
