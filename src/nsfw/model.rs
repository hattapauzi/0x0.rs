//! Installs the model file: the pinned download or a verified local copy.

use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

pub const FILE_NAME: &str = "model.onnx";
const URL: &str = "https://huggingface.co/AdamCodd/vit-base-nsfw-detector/resolve/8587de998f441aac03fdd57a85d2e4cb808c7d64/onnx/model_quantized.onnx";
const SHA256: &str = "432763a6899ebc418c55f784b98f90565e5fc694c778d2ffcb0294b12f6a7404";
const SIZE: u64 = 88_500_985;
/// An ONNX file cannot be larger.
const CUSTOM_MAX: u64 = 2 * 1024 * 1024 * 1024;

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Download the pinned model into `dir`. `false` means it was already there.
pub async fn fetch(dir: &Path) -> Result<bool, String> {
    download(dir, URL, SHA256, SIZE, true).await
}

#[doc(hidden)]
pub async fn download(
    dir: &Path,
    url: &str,
    sha256: &str,
    size: u64,
    https_only: bool,
) -> Result<bool, String> {
    if present(dir, sha256) {
        return Ok(false);
    }
    let failed = |_| "model: download failed".to_owned();
    let client = reqwest::Client::builder()
        .https_only(https_only)
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .build()
        .map_err(failed)?;
    let mut response = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(failed)?;
    let mut staged = Staged::new(dir, size)?;
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        staged.write(&chunk)?;
    }
    if staged.length < size {
        return Err("model: the download was cut off".to_owned());
    }
    staged.activate(sha256)?;
    Ok(true)
}

/// Install a copy of `from`, which must be the pinned model unless `sha256` names another.
pub fn install(dir: &Path, from: &Path, sha256: Option<&str>) -> Result<bool, String> {
    let sha256 = match sha256 {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            hex.to_ascii_lowercase()
        }
        Some(_) => return Err("model: --sha256 takes 64 hexadecimal digits".to_owned()),
        None => SHA256.to_owned(),
    };
    if present(dir, &sha256) {
        return Ok(false);
    }
    let unreadable = |_| "model: cannot read the source file".to_owned();
    let mut source = File::open(from).map_err(unreadable)?;
    let mut staged = Staged::new(dir, CUSTOM_MAX)?;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match source.read(&mut buffer).map_err(unreadable)? {
            0 => break,
            read => staged.write(&buffer[..read])?,
        }
    }
    staged.activate(&sha256)?;
    Ok(true)
}

/// Whether the installed file already has this checksum.
fn present(dir: &Path, sha256: &str) -> bool {
    let Ok(mut file) = File::open(dir.join(FILE_NAME)) else {
        return false;
    };
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).is_ok() && hex(&hasher.finalize()) == sha256
}

/// A temporary file beside the target, removed unless activated.
struct Staged {
    dir: PathBuf,
    file: NamedTempFile,
    hasher: Sha256,
    length: u64,
    limit: u64,
}

fn unwritable(_: io::Error) -> String {
    "model: cannot write to the model directory".to_owned()
}

impl Staged {
    fn new(dir: &Path, limit: u64) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(unwritable)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            file: NamedTempFile::new_in(dir).map_err(unwritable)?,
            hasher: Sha256::new(),
            length: 0,
            limit,
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.length += bytes.len() as u64;
        if self.length > self.limit {
            return Err("model: the file is longer than expected".to_owned());
        }
        self.hasher.update(bytes);
        self.file.write_all(bytes).map_err(unwritable)
    }

    fn activate(self, sha256: &str) -> Result<(), String> {
        if hex(&self.hasher.finalize()) != sha256 {
            return Err("model: checksum does not match".to_owned());
        }
        // Readable by a scorer running as another user; the model is public.
        self.file
            .as_file()
            .set_permissions(Permissions::from_mode(0o644))
            .and_then(|()| self.file.as_file().sync_all())
            .map_err(unwritable)?;
        self.file
            .persist(self.dir.join(FILE_NAME))
            .map_err(|error| unwritable(error.error))?;
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(unwritable)
    }
}
