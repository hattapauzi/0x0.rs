//! The scorer client, service protocol and model installer, without ONNX Runtime.

use std::{fs, path::Path, path::PathBuf, process::Command, time::Duration};

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    time::timeout,
};
use zero_host::nsfw::{FRAME_BYTES, Frame, ScoreError, Scorer, model, scorer};

const PER_FRAME: Duration = Duration::from_secs(10);

fn frame(value: u8) -> Frame {
    Frame::new(vec![value; FRAME_BYTES]).unwrap()
}

#[test]
fn a_frame_has_exactly_one_size() {
    assert!(Frame::new(vec![0; FRAME_BYTES - 1]).is_none());
    assert!(Frame::new(vec![0; FRAME_BYTES + 1]).is_none());
}

fn reply(scores: &[f32]) -> Vec<u8> {
    let mut bytes = b"0X0S\x01".to_vec();
    for score in scores {
        bytes.extend_from_slice(&score.to_be_bytes());
    }
    bytes
}

/// A scorer that reads the request and answers with fixed bytes.
fn fake(answer: Vec<u8>) -> (TempDir, Scorer) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            stream.write_all(&answer).await.unwrap();
        }
    });
    (dir, Scorer::new(socket, PER_FRAME))
}

#[tokio::test]
async fn client_accepts_only_a_whole_answer_of_valid_scores() {
    let frames = [frame(0), frame(1)];
    let (_dir, scorer) = fake(reply(&[0.0, 1.0]));
    assert_eq!(scorer.score(&frames).await, Ok(vec![0.0, 1.0]));

    let mut long = reply(&[0.5, 0.5]);
    long.push(0);
    let mut wrong_magic = reply(&[0.5, 0.5]);
    wrong_magic[0] = b'x';
    let mut wrong_version = reply(&[0.5, 0.5]);
    wrong_version[4] = 2;
    let mut cut = reply(&[0.5, 0.5]);
    cut.pop();
    for bad in [
        reply(&[0.5, f32::NAN]),
        reply(&[0.5, f32::INFINITY]),
        reply(&[0.5, -0.001]),
        reply(&[0.5, 1.001]),
        reply(&[0.5]),
        reply(&[0.5, 0.5, 0.5]),
        long,
        wrong_magic,
        wrong_version,
        cut,
        Vec::new(),
    ] {
        let (_dir, scorer) = fake(bad.clone());
        assert_eq!(
            scorer.score(&frames).await,
            Err(ScoreError::Unavailable),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn a_scorer_that_dies_between_frames_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let died = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut read = vec![0; 10 + FRAME_BYTES];
        stream.read_exact(&mut read).await.unwrap();
    });
    let scorer = Scorer::new(socket, PER_FRAME);
    assert_eq!(
        scorer.score(&[frame(0), frame(1)]).await,
        Err(ScoreError::Unavailable)
    );
    died.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn each_frame_adds_its_time_to_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    // Accepted by the kernel, never answered.
    let socket = dir.path().join("s.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    let scorer = Scorer::new(socket, Duration::from_secs(100));
    let started = tokio::time::Instant::now();
    assert_eq!(
        scorer.score(&[frame(0), frame(0), frame(0)]).await,
        Err(ScoreError::Unavailable)
    );
    assert_eq!(started.elapsed().as_secs(), 60 + 3 * 100);
}

#[tokio::test]
async fn client_reads_the_model_id_strictly() {
    let mut answer = b"0X0S\x01".to_vec();
    answer.extend_from_slice(&[0xab; 32]);
    let (_dir, scorer) = fake(answer.clone());
    assert_eq!(scorer.model().await.unwrap().as_str(), "ab".repeat(32));

    answer.pop();
    let (_dir, scorer) = fake(answer);
    assert_eq!(scorer.model().await, Err(ScoreError::Unavailable));
}

#[tokio::test]
async fn a_missing_scorer_is_unreachable() {
    let scorer = Scorer::new(PathBuf::from("/nonexistent/s.sock"), PER_FRAME);
    assert_eq!(scorer.model().await, Err(ScoreError::Unreachable));
    assert_eq!(
        scorer.score(&[frame(0)]).await,
        Err(ScoreError::Unreachable)
    );
}

/// The real service around a fake model: the score is the first byte over 255,
/// and a first byte of 255 gives a score that is not a number.
fn service() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(scorer::serve(
        listener,
        [7; 32],
        |rgb: &[u8]| {
            assert_eq!(rgb.len(), FRAME_BYTES);
            Some(if rgb[0] == 255 {
                f32::NAN
            } else {
                f32::from(rgb[0]) / 255.0
            })
        },
        std::future::pending::<()>(),
    ));
    (dir, socket)
}

#[tokio::test]
async fn service_scores_each_frame_in_order() {
    let (_dir, socket) = service();
    let scorer = Scorer::new(socket, PER_FRAME);
    assert_eq!(scorer.model().await.unwrap().as_str(), "07".repeat(32));
    assert_eq!(
        scorer.score(&[frame(0), frame(51), frame(0)]).await,
        Ok(vec![0.0, 0.2, 0.0])
    );
    assert_eq!(scorer.score(&[]).await, Ok(Vec::new()));
    assert_eq!(
        scorer.score(&[frame(0), frame(255)]).await,
        Err(ScoreError::Unavailable)
    );
}

async fn send(socket: &Path, request: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    // The service may hang up before everything is written.
    let _ = stream.write_all(request).await;
    let _ = stream.shutdown().await;
    let mut answer = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut answer))
        .await
        .expect("no hang");
    answer
}

fn request(magic: &[u8; 4], version: u8, op: u8, count: u32, body: usize) -> Vec<u8> {
    let mut bytes = magic.to_vec();
    bytes.extend_from_slice(&[version, op]);
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.resize(bytes.len() + body, 0);
    bytes
}

#[tokio::test]
async fn service_answers_only_an_exact_request() {
    let (_dir, socket) = service();
    let good = request(b"0X0N", 1, 2, 1, FRAME_BYTES);
    assert_eq!(send(&socket, &good).await, reply(&[0.0]));
    for bad in [
        request(b"0X0X", 1, 2, 1, FRAME_BYTES),
        request(b"0X0N", 2, 2, 1, FRAME_BYTES),
        request(b"0X0N", 1, 3, 1, FRAME_BYTES),
        request(b"0X0N", 1, 1, 1, 0),
        request(b"0X0N", 1, 1, 0, 1),
        request(b"0X0N", 1, 2, 0, 0),
        request(b"0X0N", 1, 2, 601, FRAME_BYTES),
        request(b"0X0N", 1, 2, u32::MAX, FRAME_BYTES),
        // Too much and too little.
        request(b"0X0N", 1, 2, 1, FRAME_BYTES + 1),
        request(b"0X0N", 1, 2, 1, FRAME_BYTES - 1),
        request(b"0X0N", 1, 2, 2, FRAME_BYTES),
        b"0X0N".to_vec(),
    ] {
        assert_eq!(
            send(&socket, &bad).await,
            Vec::<u8>::new(),
            "{:?}",
            &bad[..bad.len().min(10)]
        );
    }
    assert_eq!(send(&socket, &good).await, reply(&[0.0]), "still serving");
}

/// One server's uploads and the job may all be asking at once.
#[tokio::test]
async fn service_takes_more_callers_than_one_server_has() {
    let (_dir, socket) = service();
    let mut idle = Vec::new();
    for _ in 0..40 {
        idle.push(UnixStream::connect(&socket).await.unwrap());
    }
    let good = request(b"0X0N", 1, 2, 1, FRAME_BYTES);
    let answered = timeout(Duration::from_secs(5), send(&socket, &good)).await;
    assert_eq!(answered.expect("no free connection"), reply(&[0.0]));
}

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_0x0"));
    command.env_clear();
    command
}

fn refused(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn scorer_refuses_secrets_and_a_missing_library() {
    let dir = tempfile::tempdir().unwrap();
    let model = dir.path().join("model.onnx");
    fs::write(&model, b"not a model").unwrap();
    let start = || {
        let mut command = command();
        command
            .args(["nsfw-scorer", "--socket"])
            .arg(dir.path().join("s.sock"))
            .arg("--model")
            .arg(&model);
        command
    };
    for name in ["DATABASE_URL", "DATABASE_URL_FILE", "STORAGE_ROOT"] {
        let message = refused(start().env(name, "secret-value"));
        assert!(message.contains("DATABASE_URL") && !message.contains("secret-value"));
    }
    assert_eq!(
        refused(&mut start()),
        "nsfw-scorer: ORT_DYLIB_PATH is not set\n"
    );
    for library in [dir.path().join("missing.so"), model.clone()] {
        assert_eq!(
            refused(start().env("ORT_DYLIB_PATH", library)),
            "nsfw-scorer: cannot load ONNX Runtime from ORT_DYLIB_PATH\n"
        );
    }
    assert!(!dir.path().join("s.sock").exists());
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An HTTP server with one fixed response to every request.
async fn web(response: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/model", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await;
            let _ = stream.write_all(&response).await;
        }
    });
    url
}

fn ok(body: &[u8], claimed: Option<usize>) -> Vec<u8> {
    let length = claimed.map_or(String::new(), |n| format!("content-length: {n}\r\n"));
    let mut response = format!("HTTP/1.1 200 OK\r\nconnection: close\r\n{length}\r\n").into_bytes();
    response.extend_from_slice(body);
    response
}

fn entries(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[tokio::test]
async fn download_installs_only_the_expected_file() {
    let body = b"a harmless stand-in for a model".repeat(100);
    let (sha, size) = (hex(&body), body.len() as u64);
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("model.onnx");

    for (response, expected) in [
        (ok(b"other bytes", Some(11)), "cut off"),
        (ok(&vec![b'x'; body.len()], None), "checksum"),
        (ok(&[&body[..], b"x"].concat(), None), "longer"),
        (ok(&body[..10], None), "cut off"),
        (ok(&body[..10], Some(body.len())), "failed"),
        (
            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(),
            "failed",
        ),
    ] {
        let url = web(response).await;
        let error = model::download(dir.path(), &url, &sha, size, false)
            .await
            .unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert!(entries(dir.path()).is_empty(), "{error}");
    }

    let url = web(ok(&body, Some(body.len()))).await;
    // Production accepts HTTPS only.
    assert!(
        model::download(dir.path(), &url, &sha, size, true)
            .await
            .is_err()
    );
    assert!(
        model::download(dir.path(), &url, &sha, size, false)
            .await
            .unwrap()
    );
    assert_eq!(fs::read(&target).unwrap(), body);
    assert_eq!(entries(dir.path()), ["model.onnx"]);

    // Already present: nothing is asked for.
    assert!(
        !model::download(dir.path(), "http://127.0.0.1:1/", &sha, size, false)
            .await
            .unwrap()
    );

    // A damaged file is replaced.
    fs::write(&target, b"damaged").unwrap();
    assert!(
        model::download(dir.path(), &url, &sha, size, false)
            .await
            .unwrap()
    );
    assert_eq!(fs::read(&target).unwrap(), body);
}

#[test]
fn a_local_copy_is_verified() {
    let source = tempfile::tempdir().unwrap();
    let from = source.path().join("custom.onnx");
    fs::write(&from, b"custom model").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("sub");
    let fetch = |extra: &[&str]| {
        command()
            .args(["model", "fetch", "--dir"])
            .arg(&target)
            .args(extra)
            .output()
            .unwrap()
    };
    let from = from.to_str().unwrap();
    let sha = hex(b"custom model");

    // Without --sha256 only the pinned model is accepted.
    for extra in [
        vec!["--from", from],
        vec!["--from", from, "--sha256", &"0".repeat(64)],
        vec!["--from", from, "--sha256", "zz"],
        vec!["--sha256", sha.as_str()],
    ] {
        assert!(!fetch(&extra).status.success(), "{extra:?}");
        assert!(!target.join("model.onnx").exists(), "{extra:?}");
    }
    let upper = sha.to_uppercase();
    assert!(
        fetch(&["--from", from, "--sha256", &upper])
            .status
            .success()
    );
    assert_eq!(
        fs::read(target.join("model.onnx")).unwrap(),
        b"custom model"
    );
    assert_eq!(entries(&target), ["model.onnx"]);
}
