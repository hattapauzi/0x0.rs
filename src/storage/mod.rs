mod scratch;
#[cfg(test)]
mod tests;

use std::{
    fmt,
    ops::Range,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use bytes::{Bytes, BytesMut};
use futures_util::{
    TryStreamExt,
    stream::{self, BoxStream},
};
use object_store::{
    GetOptions, GetRange, GetResult, MultipartUpload, ObjectStore, ObjectStoreExt,
    aws::AmazonS3Builder, local::LocalFileSystem, path::Path as ObjectPath,
};
use sha2::{Digest, Sha256};
use tokio::{fs::File, io::AsyncWriteExt, task::spawn_blocking};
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
pub struct Store {
    backend: Arc<dyn ObjectStore>,
    local_root: Option<PathBuf>,
}

impl Store {
    /// The caller supplies an existing directory not accessible to untrusted users.
    pub fn local(root: &Path) -> Result<Self, StoreError> {
        let root = root.canonicalize().map_err(|_| StoreError::Unavailable)?;
        let backend =
            LocalFileSystem::new_with_prefix(&root).map_err(|_| StoreError::Unavailable)?;
        Ok(Self {
            backend: Arc::new(backend),
            local_root: Some(root),
        })
    }

    /// The caller must use a private bucket that has never had versioning enabled
    /// (a versioning-suspended bucket is not supported), and must not enable it.
    /// Require a lifecycle rule to abort stale incomplete multipart uploads.
    /// On AWS, grant the storage principal `s3:ListBucket` on this bucket so
    /// `HeadObject` can distinguish a missing key (404) from denied access (403).
    /// Recovery does not list the bucket; it fails closed on denied access.
    /// Object metadata can reveal versioning but cannot prove the bucket is safe:
    /// a delete marker can hide an older version from a HEAD request.
    pub fn s3(builder: AmazonS3Builder) -> Result<Self, StoreError> {
        let backend = builder.build().map_err(|_| StoreError::Unavailable)?;
        Ok(Self {
            backend: Arc::new(backend),
            local_root: None,
        })
    }

    /// Start writing to a fresh generation UUID reserved by the catalog. Never reuse it.
    pub async fn begin(&self, id: Uuid) -> Result<Writer, StoreError> {
        let path = ObjectPath::from(key(id));
        let upload = match &self.local_root {
            Some(root) => Upload::Local(LocalUpload::begin(root.clone(), id).await?),
            None => Upload::Remote(self.backend.put_multipart(&path).await?),
        };
        Ok(Writer {
            store: self.clone(),
            id,
            upload: Some(upload),
            part: BytesMut::new(),
            sent_part: false,
            completion_attempted: false,
        })
    }

    pub(crate) async fn head_size(&self, id: Uuid) -> Result<u64, StoreError> {
        let meta = self.backend.head(&ObjectPath::from(key(id))).await?;
        if meta.version.is_some() {
            return Err(StoreError::Integrity);
        }
        Ok(meta.size)
    }

    pub async fn range(&self, id: Uuid, span: Range<u64>) -> Result<ByteStream, StoreError> {
        if span.is_empty() {
            return Err(StoreError::InvalidRange);
        }
        let path = ObjectPath::from(key(id));
        // Some backends reject an unsatisfiable range with an opaque service error.
        if span.end > self.backend.head(&path).await?.size {
            return Err(StoreError::InvalidRange);
        }
        let options = GetOptions::new().with_range(Some(GetRange::Bounded(span.clone())));
        let result = self.backend.get_opts(&path, options).await?;
        if result.range != span {
            return Err(StoreError::InvalidRange);
        }
        Ok(checked_stream(result, span.end - span.start))
    }

    pub(crate) async fn verify(
        &self,
        id: Uuid,
        size: u64,
        digest: [u8; 32],
    ) -> Result<(), StoreError> {
        let result = self.backend.get(&ObjectPath::from(key(id))).await?;
        if result.meta.version.is_some() || result.meta.size != size {
            return Err(StoreError::Integrity);
        }
        let mut stream = checked_stream(result, size);
        let mut hasher = Sha256::new();
        while let Some(chunk) = stream.try_next().await? {
            hasher.update(&chunk);
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != digest {
            return Err(StoreError::Integrity);
        }
        Ok(())
    }

    pub async fn delete(&self, id: Uuid) -> Result<(), StoreError> {
        if let Some(root) = self.local_root.clone() {
            return spawn_blocking(move || {
                remove_owned(&root.join(partial_key(id)))?;
                remove_owned(&root.join(key(id)))?;
                match std::fs::File::open(root.join("private")) {
                    Ok(dir) => dir.sync_all().map_err(|_| StoreError::Unavailable),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(_) => Err(StoreError::Unavailable),
                }
            })
            .await
            .map_err(|_| StoreError::Unavailable)?;
        }
        let path = ObjectPath::from(key(id));
        match self.backend.head(&path).await {
            Ok(meta) if meta.version.is_some() => return Err(StoreError::Integrity),
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        match self.backend.delete(&path).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

pub(crate) fn key(id: Uuid) -> String {
    format!("private/{id}")
}

fn partial_key(id: Uuid) -> String {
    format!("{}.partial", key(id))
}

fn remove_owned(path: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(StoreError::Unavailable),
    }
}

pub struct Writer {
    store: Store,
    id: Uuid,
    upload: Option<Upload>,
    part: BytesMut,
    sent_part: bool,
    completion_attempted: bool,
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
        self.finish_in_place(size, digest).await
    }

    // The catalog keeps the writer available for a bounded abort if completion fails.
    pub(crate) async fn finish_in_place(
        &mut self,
        size: u64,
        digest: [u8; 32],
    ) -> Result<(), StoreError> {
        if !self.part.is_empty() || !self.sent_part {
            self.send_part().await?;
        }
        self.completion_attempted = true;
        match self.upload.as_mut().unwrap() {
            Upload::Local(_) => {
                let Some(Upload::Local(local)) = self.upload.take() else {
                    unreachable!()
                };
                local.complete().await?;
            }
            Upload::Remote(remote) => {
                remote.complete().await?;
                self.upload = None;
            }
        }

        self.store.verify(self.id, size, digest).await
    }

    pub(crate) fn completion_attempted(&self) -> bool {
        self.completion_attempted
    }

    pub async fn abort(mut self) -> Result<(), StoreError> {
        let Some(upload) = self.upload.as_mut() else {
            return Ok(());
        };
        match upload {
            Upload::Local(_) => {
                let Some(Upload::Local(local)) = self.upload.take() else {
                    unreachable!()
                };
                local.abort().await?;
            }
            Upload::Remote(remote) => {
                remote.abort().await?;
                self.upload = None;
            }
        }
        Ok(())
    }

    async fn send_part(&mut self) -> Result<(), StoreError> {
        let part = std::mem::take(&mut self.part).freeze();
        match self.upload.as_mut().unwrap() {
            Upload::Local(local) => local.write(&part).await?,
            Upload::Remote(remote) => remote.put_part(part.into()).await?,
        }
        self.sent_part = true;
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let (Some(Upload::Remote(mut upload)), Ok(runtime)) =
            (self.upload.take(), tokio::runtime::Handle::try_current())
        {
            // Drop can't await a remote abort; a bucket lifecycle rule is the fallback.
            runtime.spawn(async move {
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(2), upload.abort()).await;
            });
        }
    }
}

fn checked_stream(result: GetResult, size: u64) -> ByteStream {
    let local_file = matches!(&result.payload, object_store::GetResultPayload::File(..));
    Box::pin(stream::try_unfold(
        (result.into_stream(), size),
        move |(mut stream, left)| async move {
            loop {
                match stream.try_next().await? {
                    // HTTP bodies can carry empty frames. For local files, an
                    // empty chunk means truncation and the backend can repeat it.
                    Some(chunk) if chunk.is_empty() && !local_file => continue,
                    Some(chunk) if !chunk.is_empty() && chunk.len() as u64 <= left => {
                        let left = left - chunk.len() as u64;
                        return Ok(Some((chunk, (stream, left))));
                    }
                    None if left == 0 => return Ok(None),
                    _ => return Err(StoreError::Integrity),
                }
            }
        },
    ))
}

enum Upload {
    Local(LocalUpload),
    Remote(Box<dyn MultipartUpload>),
}

struct LocalUpload {
    file: File,
    staging: tempfile::TempPath,
    root: PathBuf,
    destination: PathBuf,
}

impl LocalUpload {
    async fn begin(root: PathBuf, id: Uuid) -> Result<Self, StoreError> {
        spawn_blocking(move || {
            let parent = root.join("private");
            std::fs::create_dir_all(&parent).map_err(|_| StoreError::Unavailable)?;
            let partial = root.join(partial_key(id));
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&partial)
                .map_err(|_| StoreError::Unavailable)?;
            let staging =
                tempfile::TempPath::try_from_path(partial).map_err(|_| StoreError::Unavailable)?;
            let destination = root.join(key(id));
            Ok(Self {
                file: File::from_std(file),
                staging,
                root,
                destination,
            })
        })
        .await
        .map_err(|_| StoreError::Unavailable)?
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.file
            .write_all(bytes)
            .await
            .map_err(|_| StoreError::Unavailable)?;
        self.file.flush().await.map_err(|_| StoreError::Unavailable)
    }

    async fn complete(self) -> Result<(), StoreError> {
        self.file
            .sync_all()
            .await
            .map_err(|_| StoreError::Unavailable)?;
        drop(self.file);
        spawn_blocking(move || {
            // A failed persist returns the TempPath, which still owns cleanup.
            self.staging
                .persist_noclobber(&self.destination)
                .map_err(|_| StoreError::Unavailable)?;
            std::fs::File::open(self.root.join("private"))
                .and_then(|dir| dir.sync_all())
                .and_then(|()| std::fs::File::open(self.root)?.sync_all())
                .map_err(|_| StoreError::Unavailable)
        })
        .await
        .map_err(|_| StoreError::Unavailable)?
    }

    async fn abort(self) -> Result<(), StoreError> {
        drop(self.file);
        spawn_blocking(move || self.staging.close().map_err(|_| StoreError::Unavailable))
            .await
            .map_err(|_| StoreError::Unavailable)?
    }
}
