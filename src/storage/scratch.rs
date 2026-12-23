use std::{os::unix::fs::PermissionsExt, path::Path};

use futures_util::TryStreamExt;
use tempfile::TempDir;
use tokio::{
    fs::File,
    io::{AsyncSeekExt, AsyncWriteExt, SeekFrom},
};

use super::{ByteStream, StoreError};

pub struct Scratch {
    file: File,
    _dir: TempDir,
}

impl Scratch {
    pub async fn materialize(
        root: &Path,
        mut stream: ByteStream,
        limit: u64,
    ) -> Result<Self, StoreError> {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(root)
            .map_err(|_| StoreError::Unavailable)?;
        let file = tempfile::tempfile_in(dir.path()).map_err(|_| StoreError::Unavailable)?;
        let mut file = File::from_std(file);
        let mut left = limit;
        while let Some(chunk) = stream.try_next().await? {
            left = left
                .checked_sub(chunk.len() as u64)
                .ok_or(StoreError::TooLarge)?;
            file.write_all(&chunk)
                .await
                .map_err(|_| StoreError::Unavailable)?;
        }
        file.flush().await.map_err(|_| StoreError::Unavailable)?;
        file.seek(SeekFrom::Start(0))
            .await
            .map_err(|_| StoreError::Unavailable)?;
        Ok(Self { file, _dir: dir })
    }

    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}
