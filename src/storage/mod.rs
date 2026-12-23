mod scratch;
#[cfg(test)]
mod tests;

use std::{fmt, ops::Range, path::Path, sync::Arc};

use bytes::{Bytes, BytesMut};
use futures_util::{TryStreamExt, stream::BoxStream};
use object_store::{
    GetOptions, GetRange, MultipartUpload, ObjectStore, ObjectStoreExt, aws::AmazonS3Builder,
    local::LocalFileSystem, path::Path as ObjectPath,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use scratch::Scratch;

const PART_SIZE: usize = 8 * 1024 * 1024;

pub type ByteStream = BoxStream<'static, Result<Bytes, StoreError>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    Absent,
    Unavailable,
    Integrity,
    InvalidRange,
    TooLarge,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "object absent",
            Self::Unavailable => "storage unavailable",
            Self::Integrity => "object integrity verification failed",
            Self::InvalidRange => "invalid byte range",
            Self::TooLarge => "scratch size limit exceeded",
        })
    }
}

impl std::error::Error for StoreError {}

impl From<object_store::Error> for StoreError {
    fn from(error: object_store::Error) -> Self {
        match error {
            object_store::Error::NotFound { .. } => Self::Absent,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Clone)]
pub struct Store(Arc<dyn ObjectStore>);

impl Store {
    /// The caller supplies an existing directory not accessible to untrusted users.
    pub fn local(root: &Path) -> Result<Self, StoreError> {
        let backend = LocalFileSystem::new_with_prefix(root)
            .map_err(|_| StoreError::Unavailable)?
            .with_fsync(true);
        Ok(Self(Arc::new(backend)))
    }

    /// The caller configures the builder for a private bucket.
    pub fn s3(builder: AmazonS3Builder) -> Result<Self, StoreError> {
        let backend = builder.build().map_err(|_| StoreError::Unavailable)?;
        Ok(Self(Arc::new(backend)))
    }

    /// Start writing to a fresh generation UUID reserved by the catalog. Never reuse it.
    pub async fn begin(&self, id: Uuid) -> Result<Writer, StoreError> {
        let path = ObjectPath::from(key(id));
        let upload = self.0.put_multipart(&path).await?;
        Ok(Writer {
            store: self.clone(),
            path,
            upload: Some(upload),
            part: BytesMut::new(),
            sent_part: false,
        })
    }

    pub async fn range(&self, id: Uuid, span: Range<u64>) -> Result<ByteStream, StoreError> {
        if span.is_empty() {
            return Err(StoreError::InvalidRange);
        }
        let options = GetOptions::new().with_range(Some(GetRange::Bounded(span.clone())));
        let result = self.0.get_opts(&ObjectPath::from(key(id)), options).await?;
        if result.range != span {
            return Err(StoreError::InvalidRange);
        }
        Ok(Box::pin(result.into_stream().map_err(StoreError::from)))
    }

    pub async fn delete(&self, id: Uuid) -> Result<(), StoreError> {
        match self.0.delete(&ObjectPath::from(key(id))).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

fn key(id: Uuid) -> String {
    format!("private/{id}")
}

pub struct Writer {
    store: Store,
    path: ObjectPath,
    upload: Option<Box<dyn MultipartUpload>>,
    part: BytesMut,
    sent_part: bool,
}

impl Writer {
    pub async fn push(&mut self, mut chunk: Bytes) -> Result<(), StoreError> {
        while !chunk.is_empty() {
            if self.part.capacity() == 0 {
                self.part = BytesMut::with_capacity(PART_SIZE);
            }
            let take = chunk.len().min(PART_SIZE - self.part.len());
            self.part.extend_from_slice(&chunk.split_to(take));
            if self.part.len() == PART_SIZE {
                self.send_part().await?;
            }
        }
        Ok(())
    }

    /// Complete the private object, then verify bytes read from storage, not from the input.
    /// The reserved generation remains the catalog's responsibility if verification fails.
    pub async fn finish(mut self, size: u64, digest: [u8; 32]) -> Result<(), StoreError> {
        if !self.part.is_empty() || !self.sent_part {
            self.send_part().await?;
        }
        self.upload.as_mut().unwrap().complete().await?;
        self.upload = None;

        let result = self.store.0.get(&self.path).await?;
        if result.meta.size != size {
            return Err(StoreError::Integrity);
        }
        let mut stream = result.into_stream();
        let mut hasher = Sha256::new();
        let mut left = size;
        while let Some(chunk) = stream.try_next().await? {
            left = left
                .checked_sub(chunk.len() as u64)
                .ok_or(StoreError::Integrity)?;
            hasher.update(&chunk);
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if left != 0 || actual != digest {
            return Err(StoreError::Integrity);
        }
        Ok(())
    }

    pub async fn abort(mut self) -> Result<(), StoreError> {
        self.upload.as_mut().unwrap().abort().await?;
        self.upload = None;
        Ok(())
    }

    async fn send_part(&mut self) -> Result<(), StoreError> {
        let part = std::mem::take(&mut self.part).freeze();
        self.upload.as_mut().unwrap().put_part(part.into()).await?;
        self.sent_part = true;
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let (Some(mut upload), Ok(runtime)) =
            (self.upload.take(), tokio::runtime::Handle::try_current())
        {
            // Drop can't await a remote abort; a bucket lifecycle rule is the fallback.
            runtime.spawn(async move {
                let _ = upload.abort().await;
            });
        }
    }
}
