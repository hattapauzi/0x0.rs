//! A clamd on a real socket, which answers each file as the test decides.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use sqlx::types::chrono::Utc;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Mutex, mpsc, oneshot},
    time::timeout,
};

pub const OK: &[u8] = b"stream: OK\0";
pub const FOUND: &[u8] = b"stream: Eicar-Signature FOUND\0";
pub const LIMIT: &[u8] = b"INSTREAM size limit exceeded. ERROR\0";

/// What becomes of a file that the daemon has read.
pub enum Answer {
    Reply(&'static [u8]),
    /// Hang up without a verdict.
    Close,
    /// Wait for the test, which gets the file from [`Clamd::next`].
    Hold,
    /// Go away altogether: no further question is answered.
    Die,
}

/// A file that waits for its verdict.
pub struct Held {
    pub body: Vec<u8>,
    pub reply: oneshot::Sender<&'static [u8]>,
}

type Rule = Arc<dyn Fn(&[u8]) -> Answer + Send + Sync>;

pub struct Clamd {
    _dir: TempDir,
    pub socket: PathBuf,
    held: Mutex<mpsc::UnboundedReceiver<Held>>,
    scans: Arc<AtomicUsize>,
}

impl Clamd {
    pub fn new(rule: impl Fn(&[u8]) -> Answer + Send + Sync + 'static) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (sender, held) = mpsc::unbounded_channel();
        let scans = Arc::new(AtomicUsize::new(0));
        let rule: Rule = Arc::new(rule);
        let (count, path) = (scans.clone(), socket.clone());
        tokio::spawn(async move {
            loop {
                let stream = listener.accept().await.unwrap().0;
                let (rule, sender) = (rule.clone(), sender.clone());
                let (count, path) = (count.clone(), path.clone());
                tokio::spawn(converse(stream, rule, sender, count, path));
            }
        });
        Self {
            _dir: dir,
            socket,
            held: Mutex::new(held),
            scans,
        }
    }

    pub fn clean() -> Self {
        Self::new(|_| Answer::Reply(OK))
    }

    /// How many files it has read in full.
    pub fn scans(&self) -> usize {
        self.scans.load(Ordering::SeqCst)
    }

    /// The next file that is held, waiting for one.
    pub async fn next(&self) -> Held {
        let next = async { self.held.lock().await.recv().await.unwrap() };
        timeout(super::WAIT, next).await.expect("no file was held")
    }
}

async fn converse(
    mut stream: UnixStream,
    rule: Rule,
    held: mpsc::UnboundedSender<Held>,
    scans: Arc<AtomicUsize>,
    socket: PathBuf,
) {
    // `zVERSION\0` or `zINSTREAM\0`
    let mut command = [0; 9];
    if stream.read_exact(&mut command).await.is_err() {
        return;
    }
    if &command == b"zVERSION\0" {
        let signed = Utc::now().format("%a %b %e %H:%M:%S %Y");
        let reply = format!("ClamAV 1.5.5/28218/{signed}\0");
        let _ = stream.write_all(reply.as_bytes()).await;
        return;
    }
    if stream.read_u8().await.is_err() {
        return;
    }
    let mut body = Vec::new();
    loop {
        match stream.read_u32().await {
            Ok(0) => break,
            Ok(length) => {
                let start = body.len();
                body.resize(start + length as usize, 0);
                if stream.read_exact(&mut body[start..]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    scans.fetch_add(1, Ordering::SeqCst);
    let verdict = match rule(&body) {
        Answer::Reply(verdict) => verdict,
        Answer::Close => return,
        Answer::Die => {
            // the question that follows finds no socket
            std::fs::remove_file(socket).unwrap();
            return;
        }
        Answer::Hold => {
            let (reply, answer) = oneshot::channel();
            let _ = held.send(Held { body, reply });
            match answer.await {
                Ok(verdict) => verdict,
                Err(_) => return,
            }
        }
    };
    let _ = stream.write_all(verdict).await;
}
