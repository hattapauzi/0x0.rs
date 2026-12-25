//! The NSFW scorer's client and wire format. Only decoded frames cross the socket.
//!
//! A request is `0X0N`, the version, an operation, a big-endian frame count and the
//! frames; then the client closes its side. An answer is `0X0S`, the version and the
//! model's SHA-256 or one big-endian `f32` per frame. Anything else is no answer.

use std::{io, path::PathBuf, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

pub mod model;
pub mod scorer;

pub const FRAME_SIDE: usize = 384;
pub const FRAME_BYTES: usize = FRAME_SIDE * FRAME_SIDE * 3;
/// The most frames one request may hold.
pub const MAX_FRAMES: usize = 600;

const REQUEST_MAGIC: &[u8; 4] = b"0X0N";
const REPLY_MAGIC: &[u8; 4] = b"0X0S";
const VERSION: u8 = 1;
const OP_MODEL: u8 = 1;
const OP_SCORE: u8 = 2;

const CONNECT_DEADLINE: Duration = Duration::from_secs(5);
const MODEL_DEADLINE: Duration = Duration::from_secs(10);
// Room for other jobs' frames: the scorer runs one at a time.
const SCORE_DEADLINE: Duration = Duration::from_secs(60);

/// One decoded picture: 384 by 384 pixels of RGB.
#[derive(Clone)]
pub struct Frame(Vec<u8>);

impl Frame {
    pub fn new(rgb: Vec<u8>) -> Option<Self> {
        (rgb.len() == FRAME_BYTES).then_some(Self(rgb))
    }

    pub fn rgb(&self) -> &[u8] {
        &self.0
    }
}

/// The lowercase hex SHA-256 of the model file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelId(String);

impl ModelId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreError {
    /// No connection was made: the scorer never saw the frames.
    Unreachable,
    Unavailable,
}

impl std::fmt::Display for ScoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NSFW scorer unavailable")
    }
}

impl std::error::Error for ScoreError {}

fn valid(score: f32) -> bool {
    (0.0..=1.0).contains(&score)
}

#[derive(Clone)]
pub struct Scorer {
    socket: PathBuf,
    per_frame: Duration,
}

impl Scorer {
    /// `per_frame` is how long each frame may add to the wait for an answer.
    pub fn new(socket: PathBuf, per_frame: Duration) -> Self {
        Self { socket, per_frame }
    }

    pub async fn model(&self) -> Result<ModelId, ScoreError> {
        let digest = self.ask(OP_MODEL, &[], 32, MODEL_DEADLINE).await?;
        Ok(ModelId(model::hex(&digest)))
    }

    /// One score from 0 to 1 per frame, or no score at all.
    pub async fn score(&self, frames: &[Frame]) -> Result<Vec<f32>, ScoreError> {
        if frames.is_empty() {
            return Ok(Vec::new());
        }
        if frames.len() > MAX_FRAMES {
            return Err(ScoreError::Unavailable);
        }
        let deadline = SCORE_DEADLINE + self.per_frame * frames.len() as u32;
        let reply = self
            .ask(OP_SCORE, frames, frames.len() * 4, deadline)
            .await?;
        reply
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&bytes| Some(f32::from_be_bytes(bytes)).filter(|score| valid(*score)))
            .collect::<Option<_>>()
            .ok_or(ScoreError::Unavailable)
    }

    /// The body of an answer of exactly `length` bytes.
    async fn ask(
        &self,
        op: u8,
        frames: &[Frame],
        length: usize,
        deadline: Duration,
    ) -> Result<Vec<u8>, ScoreError> {
        let mut stream = match timeout(CONNECT_DEADLINE, UnixStream::connect(&self.socket)).await {
            Ok(Ok(stream)) => stream,
            _ => return Err(ScoreError::Unreachable),
        };
        let exchange = async {
            let mut header = [0u8; 10];
            header[..4].copy_from_slice(REQUEST_MAGIC);
            header[4] = VERSION;
            header[5] = op;
            header[6..].copy_from_slice(&(frames.len() as u32).to_be_bytes());
            stream.write_all(&header).await?;
            for frame in frames {
                stream.write_all(&frame.0).await?;
            }
            stream.shutdown().await?;
            let mut reply = Vec::new();
            (&mut stream)
                .take(5 + length as u64 + 1)
                .read_to_end(&mut reply)
                .await?;
            Ok::<_, io::Error>(reply)
        };
        let Ok(Ok(mut reply)) = timeout(deadline, exchange).await else {
            return Err(ScoreError::Unavailable);
        };
        if reply.len() != 5 + length || &reply[..4] != REPLY_MAGIC || reply[4] != VERSION {
            return Err(ScoreError::Unavailable);
        }
        Ok(reply.split_off(5))
    }
}
