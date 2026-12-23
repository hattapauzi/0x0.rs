use std::ops::Range;

use sqlx::types::chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{Catalog, Error, Link};
use crate::storage::{ByteStream, StoreError};

pub struct Opened {
    pub link: Link,
    pub size: u64,
    pub stream: ByteStream,
}

impl Catalog {
    pub async fn open(&self, path: &str, span: Option<Range<u64>>) -> Result<Opened, Error> {
        let id = path.get(..64).ok_or(Error::NotFound)?;
        if !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || path.contains(['/', '\0'])
        {
            return Err(Error::NotFound);
        }
        let extension = &path[64..];

        // One database snapshot authorizes the path and pins its generation.
        // The read does not persist expiry or hold locks across storage I/O.
        let row = sqlx::query_as::<_, (bool, bool, Option<DateTime<Utc>>, Option<Uuid>, Option<i64>)>(
            "SELECT l.restricted OR p.blocked,
                    l.state = 'active' AND (l.expires_at IS NULL OR l.expires_at > clock_timestamp()),
                    l.expires_at, g.generation, p.size
             FROM fhost.links l
             JOIN fhost.payloads p USING (digest)
             LEFT JOIN fhost.generations g ON g.digest = p.digest AND g.generation = p.generation
                  AND g.state = 'present' AND g.zone = 'ordinary'
             WHERE l.id = $1 AND l.extension = $2",
        )
        .bind(id)
        .bind(extension)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Error::NotFound)?;
        let (restricted, active, expires_at, generation, size) = row;
        if restricted {
            return Err(Error::Restricted);
        }
        if !active {
            return Err(Error::NotFound);
        }
        let generation = generation.ok_or(Error::NotFound)?;
        let size = size.ok_or(Error::Integrity)? as u64;
        let span = span.unwrap_or(0..size);
        if span.is_empty() || span.end > size {
            return Err(Error::Unsatisfiable { size });
        }
        let stream = self.store.range(generation, span).await.map_err(|error| {
            // The interval already fits catalog metadata. A backend range
            // rejection is an object inconsistency, not a client range error.
            match error {
                StoreError::InvalidRange => Error::Integrity,
                other => other.into(),
            }
        })?;
        Ok(Opened {
            link: Link {
                id: id.to_owned(),
                extension: extension.to_owned(),
                expires_ms: expires_at.map(|at| at.timestamp_millis()),
            },
            size,
            stream,
        })
    }
}
