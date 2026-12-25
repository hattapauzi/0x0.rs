//! A `clamd` client over its private Unix socket. `Clean` means that the daemon
//! received the whole file, as the catalog knows it, and answered exactly `OK`.

use std::{
    io,
    os::fd::AsRawFd,
    path::PathBuf,
    str,
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use sqlx::types::chrono::{DateTime, NaiveDateTime, Utc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::Mutex,
    time::timeout,
};

use crate::storage::ByteStream;

const CONNECT_DEADLINE: Duration = Duration::from_secs(5);
const ENGINE_DEADLINE: Duration = Duration::from_secs(10);
const SCAN_DEADLINE: Duration = Duration::from_secs(280);
const MAX_REPLY: usize = 4096;
const CHUNK: usize = 64 * 1024;
/// How long an answer about the engine stands in for asking again.
const ENGINE_CACHE: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Scanner {
    socket: PathBuf,
    max_bytes: u64,
    engine_cache: Duration,
    /// The last question about the engine, locked while one is being asked.
    recent: Arc<Mutex<Option<Asked>>>,
}

struct Asked {
    at: Instant,
    answered: Instant,
    answer: Result<Engine, ScanError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engine {
    pub version: String,
    pub signatures: u32,
    pub signed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Infected(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanError {
    Unavailable,
    /// No connection was made: the daemon never saw the file.
    Unreachable,
    Limit,
    /// Our storage failed, or its bytes are not the file that was asked about.
    Source,
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable | Self::Unreachable => "scanner unavailable",
            Self::Limit => "file exceeds scan limits",
            Self::Source => "scan source failed verification",
        })
    }
}

impl std::error::Error for ScanError {}

impl Scanner {
    pub fn new(socket: PathBuf, max_bytes: u64) -> Self {
        Self {
            socket,
            max_bytes,
            engine_cache: ENGINE_CACHE,
            recent: Arc::default(),
        }
    }

    /// Only for tests, which need not race the clock: how long an engine answer stands.
    #[doc(hidden)]
    pub fn with_engine_cache(mut self, engine_cache: Duration) -> Self {
        self.engine_cache = engine_cache;
        self
    }

    /// [`Scanner::engine`], asked at most once at a time: whoever was waiting shares the
    /// answer, and an engine also stands for a few seconds. A failure is not kept.
    pub async fn recent_engine(&self) -> Result<Engine, ScanError> {
        let arrived = Instant::now();
        let mut recent = self.recent.lock().await;
        if let Some(last) = recent.as_ref()
            && (last.answered >= arrived
                || (last.answer.is_ok() && last.at.elapsed() < self.engine_cache))
        {
            return last.answer.clone();
        }
        let at = Instant::now();
        let answer = self.engine().await;
        *recent = Some(Asked {
            at,
            answered: Instant::now(),
            answer: answer.clone(),
        });
        answer
    }

    pub async fn engine(&self) -> Result<Engine, ScanError> {
        let ask = async {
            let mut daemon = self.connect().await?;
            daemon
                .write_all(b"zVERSION\0")
                .await
                .map_err(|_| ScanError::Unavailable)?;
            match read_reply(&mut daemon).await {
                (reply, true) => parse_engine(&reply).ok_or(ScanError::Unavailable),
                _ => Err(ScanError::Unavailable),
            }
        };
        timeout(ENGINE_DEADLINE, ask)
            .await
            .unwrap_or(Err(ScanError::Unavailable))
    }

    /// Scan a file of exactly `size` bytes whose SHA-256 is `digest`.
    pub async fn scan(
        &self,
        bytes: ByteStream,
        size: u64,
        digest: [u8; 32],
    ) -> Result<Verdict, ScanError> {
        // Stored files are never empty, and `clamd` calls an empty stream OK.
        if size == 0 {
            return Err(ScanError::Source);
        }
        if size > self.max_bytes {
            return Err(ScanError::Limit);
        }
        timeout(SCAN_DEADLINE, self.instream(bytes, size, digest))
            .await
            .unwrap_or(Err(ScanError::Unavailable))
    }

    async fn connect(&self) -> Result<UnixStream, ScanError> {
        match timeout(CONNECT_DEADLINE, UnixStream::connect(&self.socket)).await {
            Ok(Ok(daemon)) => Ok(daemon),
            _ => Err(ScanError::Unavailable),
        }
    }

    async fn instream(
        &self,
        mut bytes: ByteStream,
        size: u64,
        digest: [u8; 32],
    ) -> Result<Verdict, ScanError> {
        let mut daemon = self.connect().await.map_err(|_| ScanError::Unreachable)?;
        let mut open = daemon.write_all(b"zINSTREAM\0").await.is_ok();
        let mut hasher = Sha256::new();
        let mut count = 0u64;
        // The source is checked to its end even if the daemon stops listening,
        // so that no verdict is ever given for other bytes than `digest`.
        while let Some(chunk) = bytes.next().await {
            let chunk = chunk.map_err(|_| ScanError::Source)?;
            count = count
                .checked_add(chunk.len() as u64)
                .filter(|count| *count <= size)
                .ok_or(ScanError::Source)?;
            hasher.update(&chunk);
            // `chunks` yields no empty slice, which would end the stream.
            for part in chunk.chunks(CHUNK) {
                if !open {
                    break;
                }
                open = send(&mut daemon, part).await.is_ok();
            }
        }
        if count != size || <[u8; 32]>::from(hasher.finalize()) != digest {
            return Err(ScanError::Source);
        }
        // Anything to read before the terminator is an answer about part of the file.
        let sent = open && is_quiet(&daemon) && daemon.write_all(&[0; 4]).await.is_ok();

        let (reply, closed) = read_reply(&mut daemon).await;
        match verdict(&reply)? {
            // A reset instead of an end of stream means that bytes went unread.
            Verdict::Clean if !(sent && closed) => Err(ScanError::Unavailable),
            verdict => Ok(verdict),
        }
    }
}

async fn send(daemon: &mut UnixStream, part: &[u8]) -> io::Result<()> {
    daemon.write_u32(part.len() as u32).await?;
    daemon.write_all(part).await
}

/// Whether the daemon has neither written nor closed. Tokio's readiness can lag
/// behind the socket, so ask the kernel.
fn is_quiet(daemon: &UnixStream) -> bool {
    let mut byte = 0u8;
    // SAFETY: the descriptor is open while borrowed and the buffer holds one byte.
    let read = unsafe {
        libc::recv(
            daemon.as_raw_fd(),
            (&raw mut byte).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    read < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
}

/// Everything up to the end of the stream, and whether that end was orderly.
async fn read_reply(daemon: &mut UnixStream) -> (Vec<u8>, bool) {
    let mut reply = Vec::new();
    let closed = daemon
        .take(MAX_REPLY as u64 + 1)
        .read_to_end(&mut reply)
        .await
        .is_ok();
    (reply, closed)
}

/// The text of a reply that is exactly one NUL-terminated message.
fn message(reply: &[u8]) -> Option<&[u8]> {
    if reply.len() > MAX_REPLY {
        return None;
    }
    reply.strip_suffix(b"\0").filter(|body| !body.contains(&0))
}

fn verdict(reply: &[u8]) -> Result<Verdict, ScanError> {
    let body = message(reply).ok_or(ScanError::Unavailable)?;
    match body {
        b"stream: OK" => return Ok(Verdict::Clean),
        b"INSTREAM size limit exceeded. ERROR" => return Err(ScanError::Limit),
        _ => {}
    }
    let name = body
        .strip_prefix(b"stream: ")
        .and_then(|rest| rest.strip_suffix(b" FOUND"))
        .ok_or(ScanError::Unavailable)?;
    if name.starts_with(b"Heuristics.Limits.Exceeded") {
        return Err(ScanError::Limit);
    }
    let safe = (1..=128).contains(&name.len())
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/+-".contains(b));
    Ok(Verdict::Infected(match str::from_utf8(name) {
        Ok(name) if safe => name.to_owned(),
        _ => "unnamed".to_owned(),
    }))
}

/// `ClamAV 1.5.5/28218/Mon Dec 21 06:25:47 2026`, the date in the daemon's
/// time zone, which is UTC in the shipped container.
fn parse_engine(reply: &[u8]) -> Option<Engine> {
    let text = str::from_utf8(message(reply)?).ok()?;
    let mut fields = text.strip_prefix("ClamAV ")?.split('/');
    let (version, signatures, date) = (fields.next()?, fields.next()?, fields.next()?);
    let plain = |b: u8| b.is_ascii_alphanumeric() || b".+-_".contains(&b);
    if fields.next().is_some()
        || !(1..=64).contains(&version.len())
        || !version.bytes().all(plain)
        || !signatures.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(Engine {
        version: version.to_owned(),
        signatures: signatures.parse().ok()?,
        signed_at: NaiveDateTime::parse_from_str(date, "%a %b %e %H:%M:%S %Y")
            .ok()?
            .and_utc(),
    })
}
