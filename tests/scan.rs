use std::{future::Future, os::fd::AsRawFd, path::PathBuf, time::Duration};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::JoinHandle,
};
use zero_host::{
    scan::{ScanError, Scanner, Verdict},
    storage::{ByteStream, StoreError},
};

const MAX: u64 = 512 * 1024 * 1024;

/// A daemon on a real socket that serves one connection.
fn fake<F, Fut, T>(serve: F) -> (TempDir, Scanner, JoinHandle<T>)
where
    F: FnOnce(UnixStream) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send,
    T: Send + 'static,
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("clamd.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let task = tokio::spawn(async move { serve(listener.accept().await.unwrap().0).await });
    (dir, Scanner::new(path, MAX), task)
}

/// Read one `zINSTREAM` request up to its terminator, or as far as the client got.
async fn instream(stream: &mut UnixStream) -> (Vec<u8>, bool) {
    let mut command = [0; 10];
    let mut body = Vec::new();
    if stream.read_exact(&mut command).await.is_err() {
        return (body, false);
    }
    assert_eq!(&command, b"zINSTREAM\0");
    loop {
        let Ok(length) = stream.read_u32().await else {
            return (body, false);
        };
        if length == 0 {
            return (body, true);
        }
        let start = body.len();
        body.resize(start + length as usize, 0);
        if stream.read_exact(&mut body[start..]).await.is_err() {
            return (body, false);
        }
    }
}

fn answering(reply: &[u8]) -> (TempDir, Scanner, JoinHandle<(Vec<u8>, bool)>) {
    let reply = reply.to_vec();
    fake(|mut stream| async move {
        let got = instream(&mut stream).await;
        // The client may already have given up.
        let _ = stream.write_all(&reply).await;
        got
    })
}

fn source(chunks: &[&[u8]]) -> ByteStream {
    let chunks: Vec<_> = chunks
        .iter()
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    stream::iter(chunks).boxed()
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

async fn scan(scanner: &Scanner, bytes: &[u8]) -> Result<Verdict, ScanError> {
    scanner
        .scan(source(&[bytes]), bytes.len() as u64, sha(bytes))
        .await
}

async fn reply_to(reply: &[u8]) -> Result<Verdict, ScanError> {
    let (_dir, scanner, _daemon) = answering(reply);
    scan(&scanner, b"payload").await
}

#[tokio::test]
async fn clean() {
    let (_dir, scanner, daemon) = answering(b"stream: OK\0");
    let big = vec![7; 1 << 20];
    let whole = [b"ab".as_slice(), &big].concat();
    // An empty chunk must not reach the daemon as the terminator.
    let bytes = source(&[b"", b"ab", b"", &big, b""]);
    assert_eq!(
        scanner.scan(bytes, whole.len() as u64, sha(&whole)).await,
        Ok(Verdict::Clean)
    );
    assert_eq!(daemon.await.unwrap(), (whole, true));
}

#[tokio::test]
async fn infected() {
    assert_eq!(
        reply_to(b"stream: Eicar-Signature FOUND\0").await,
        Ok(Verdict::Infected("Eicar-Signature".into()))
    );
}

#[tokio::test]
async fn limit_replies_are_not_malware() {
    let replies: [&[u8]; 3] = [
        b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0",
        b"stream: Heuristics.Limits.Exceeded FOUND\0",
        b"INSTREAM size limit exceeded. ERROR\0",
    ];
    for reply in replies {
        assert_eq!(reply_to(reply).await, Err(ScanError::Limit));
    }

    // The daemon answers and closes while the client is still sending.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 1024]).await.unwrap();
        stream
            .write_all(b"INSTREAM size limit exceeded. ERROR\0")
            .await
            .unwrap();
    });
    assert_eq!(
        scan(&scanner, &vec![0; 4 << 20]).await,
        Err(ScanError::Limit)
    );

    // Too large for the configured cap: the daemon is not contacted.
    let scanner = Scanner::new(PathBuf::from("/nonexistent/clamd.sock"), 6);
    assert_eq!(scan(&scanner, b"payload").await, Err(ScanError::Limit));
}

#[tokio::test]
async fn early_answer_is_never_clean() {
    let cases: [(&[u8], Result<Verdict, ScanError>); 2] = [
        (b"stream: OK\0", Err(ScanError::Unavailable)),
        (b"stream: X FOUND\0", Ok(Verdict::Infected("X".into()))),
    ];
    for (reply, expected) in cases {
        // Answers first, then reads everything the client has to say.
        let (_dir, scanner, _daemon) = fake(move |mut stream| async move {
            stream.write_all(reply).await.unwrap();
            stream.shutdown().await.unwrap();
            instream(&mut stream).await;
        });
        assert_eq!(scan(&scanner, &vec![0; 4 << 20]).await, expected);

        // Closes early without reading the rest.
        let (_dir, scanner, _daemon) = fake(move |mut stream| async move {
            stream.read_exact(&mut [0; 1024]).await.unwrap();
            stream.write_all(reply).await.unwrap();
        });
        assert_eq!(scan(&scanner, &vec![0; 4 << 20]).await, expected);
    }
}

#[tokio::test]
async fn reset_after_ok_is_unavailable() {
    // Reads all but the terminator, waits for it, answers and drops it unread.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 10 + 4 + 7]).await.unwrap();
        let mut end = [0u8; 4];
        // SAFETY: the descriptor is open and the buffer holds four bytes.
        while unsafe {
            libc::recv(
                stream.as_raw_fd(),
                end.as_mut_ptr().cast(),
                4,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        } != 4
        {
            tokio::task::yield_now().await;
        }
        stream.write_all(b"stream: OK\0").await.unwrap();
    });
    assert_eq!(
        scan(&scanner, b"payload").await,
        Err(ScanError::Unavailable)
    );
}

#[tokio::test]
async fn cut_off_is_unavailable() {
    // No answer after part of the stream, or after all of it.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 1024]).await.unwrap();
    });
    assert_eq!(
        scan(&scanner, &vec![0; 4 << 20]).await,
        Err(ScanError::Unavailable)
    );
    assert_eq!(reply_to(b"").await, Err(ScanError::Unavailable));
    assert_eq!(reply_to(b"stream: OK").await, Err(ScanError::Unavailable));

    let scanner = Scanner::new(PathBuf::from("/nonexistent/clamd.sock"), MAX);
    assert_eq!(scan(&scanner, b"x").await, Err(ScanError::Unavailable));
    assert_eq!(scanner.engine().await.err(), Some(ScanError::Unavailable));
    assert_eq!(scan(&scanner, b"").await, Err(ScanError::Source));
}

#[tokio::test]
async fn unknown_and_extra_replies_are_unavailable() {
    let long = [b"stream: ".as_slice(), &[b'a'; 5000], b" FOUND\0"].concat();
    let replies: [&[u8]; 12] = [
        b"stream: OK\0\0",
        b"stream: OK\0x",
        b"stream: OK\0stream: X FOUND\0",
        b"stream: OK\n\0",
        b"stream: ok\0",
        b"OK\0",
        b"stream: OK \0",
        b"1: stream: OK\0",
        b"stream: Can't allocate memory ERROR\0",
        b"INSTREAM size limit exceeded. ERROR \0",
        b"stream: FOUND\0",
        &long,
    ];
    for reply in replies {
        assert_eq!(
            reply_to(reply).await,
            Err(ScanError::Unavailable),
            "{}",
            String::from_utf8_lossy(reply)
        );
    }
}

#[tokio::test]
async fn short_or_changed_source_is_never_clean() {
    let replies: [&[u8]; 3] = [
        b"stream: OK\0",
        b"stream: X FOUND\0",
        b"INSTREAM size limit exceeded. ERROR\0",
    ];
    let failing = || {
        stream::iter([
            Ok(Bytes::from_static(b"payload")),
            Err(StoreError::Unavailable),
        ])
        .boxed()
    };
    for reply in replies {
        for bytes in [
            source(&[b"payloa"]),
            source(&[b"payload", b"!"]),
            source(&[b"paylodd"]),
            source(&[]),
            failing(),
        ] {
            let (_dir, scanner, daemon) = answering(reply);
            assert_eq!(
                scanner.scan(bytes, 7, sha(b"payload")).await,
                Err(ScanError::Source)
            );
            // Nothing past the expected size is sent.
            assert!(daemon.await.unwrap().0.len() <= 7);
        }
    }

    // The daemon closes early, and the unsent rest turns out wrong.
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        stream.read_exact(&mut [0; 1024]).await.unwrap();
        stream.write_all(b"stream: X FOUND\0").await.unwrap();
    });
    let big = vec![0; 4 << 20];
    assert_eq!(
        scanner
            .scan(source(&[&big]), big.len() as u64, sha(b"other"))
            .await,
        Err(ScanError::Source)
    );
}

#[tokio::test(start_paused = true)]
async fn slow_daemon_times_out() {
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        instream(&mut stream).await;
        std::future::pending::<()>().await;
    });
    let start = tokio::time::Instant::now();
    assert_eq!(scan(&scanner, b"x").await, Err(ScanError::Unavailable));
    assert_eq!(start.elapsed().as_secs(), 280);

    let (_dir, scanner, _daemon) = fake(|stream| async move {
        // Named inside the block, so that the socket stays open.
        let _open = stream;
        std::future::pending::<()>().await;
    });
    let start = tokio::time::Instant::now();
    assert_eq!(scanner.engine().await.err(), Some(ScanError::Unavailable));
    assert_eq!(start.elapsed().as_secs(), 10);
}

#[tokio::test(start_paused = true)]
async fn daemon_that_stops_reading_times_out() {
    let (_dir, scanner, _daemon) = fake(|stream| async move {
        // Named inside the block, so that the socket stays open.
        let _open = stream;
        std::future::pending::<()>().await;
    });
    let start = tokio::time::Instant::now();
    assert_eq!(
        scan(&scanner, &vec![0; 4 << 20]).await,
        Err(ScanError::Unavailable)
    );
    assert_eq!(start.elapsed().as_secs(), 280);
}

#[tokio::test(start_paused = true)]
async fn trickled_reply_times_out() {
    let (_dir, scanner, _daemon) = fake(|mut stream| async move {
        instream(&mut stream).await;
        for byte in b"stream: OK\0" {
            tokio::time::sleep(Duration::from_secs(100)).await;
            let _ = stream.write_all(&[*byte]).await;
        }
    });
    let start = tokio::time::Instant::now();
    assert_eq!(scan(&scanner, b"x").await, Err(ScanError::Unavailable));
    assert_eq!(start.elapsed().as_secs(), 280);
}

#[tokio::test]
async fn odd_detection_names_are_unnamed() {
    let max = "a".repeat(128);
    let named = format!("stream: {max} FOUND\0");
    assert_eq!(
        reply_to(named.as_bytes()).await,
        Ok(Verdict::Infected(max.clone()))
    );
    assert_eq!(
        reply_to(b"stream: Win.Test_1:a/b+c-d FOUND\0").await,
        Ok(Verdict::Infected("Win.Test_1:a/b+c-d".into()))
    );
    let long = format!("stream: {max}a FOUND\0");
    let replies: [&[u8]; 5] = [
        long.as_bytes(),
        b"stream:  FOUND\0",
        b"stream: two words FOUND\0",
        b"stream: \xff\xfe FOUND\0",
        b"stream: OK\nstream: <x> FOUND\0",
    ];
    for reply in replies {
        assert_eq!(
            reply_to(reply).await,
            Ok(Verdict::Infected("unnamed".into()))
        );
    }
}

async fn engine_from(reply: &'static [u8]) -> Result<(String, u32, String), ScanError> {
    let (_dir, scanner, _daemon) = fake(move |mut stream| async move {
        let mut command = [0; 9];
        stream.read_exact(&mut command).await.unwrap();
        assert_eq!(&command, b"zVERSION\0");
        stream.write_all(reply).await.unwrap();
    });
    let engine = scanner.engine().await?;
    Ok((
        engine.version,
        engine.signatures,
        engine.signed_at.to_rfc3339(),
    ))
}

#[tokio::test]
async fn version_must_parse() {
    assert_eq!(
        engine_from(b"ClamAV 1.5.5/28218/Mon Dec 21 06:25:47 2026\0").await,
        Ok(("1.5.5".into(), 28218, "2026-12-21T06:25:47+00:00".into()))
    );
    // ctime pads single-digit days with a space.
    assert_eq!(
        engine_from(b"ClamAV 1.5.5/28218/Tue Dec  1 06:25:47 2026\0").await,
        Ok(("1.5.5".into(), 28218, "2026-12-01T06:25:47+00:00".into()))
    );
    let bad: [&[u8]; 9] = [
        // No signature database loaded.
        b"ClamAV 1.5.5\0",
        b"ClamAV 1.5.5/28218/Mon Dec 21 06:25:47 2026",
        b"ClamAV 1.5.5/28218/Mon Dec 21 06:25:47 2026\0x",
        b"ClamAV 1.5.5/x/Mon Dec 21 06:25:47 2026\0",
        b"ClamAV 1.5.5/+1/Mon Dec 21 06:25:47 2026\0",
        b"ClamAV 1.5.5/28218/yesterday\0",
        b"ClamAV /28218/Mon Dec 21 06:25:47 2026\0",
        b"PONG\0",
        b"",
    ];
    for reply in bad {
        assert_eq!(engine_from(reply).await, Err(ScanError::Unavailable));
    }
}

// The tests below need the pinned daemon: run `bash tests/clamd.sh`.

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).expect("run tests/clamd.sh"))
}

fn real() -> Scanner {
    // Above the daemon's limits, so that the daemon is the one to refuse.
    Scanner::new(env_path("CLAMD_TEST_SOCKET"), 2 * MAX)
}

fn zeros(size: u64) -> (impl Fn() -> ByteStream, [u8; 32]) {
    let block = Bytes::from(vec![0; 1 << 20]);
    let make = move || {
        let block = block.clone();
        let chunks = (0..size.div_ceil(1 << 20))
            .map(move |i| Ok(block.slice(..(size - (i << 20)).min(1 << 20) as usize)));
        stream::iter(chunks).boxed()
    };
    let mut hasher = Sha256::new();
    for i in 0..size.div_ceil(1 << 20) {
        hasher.update(vec![0; (size - (i << 20)).min(1 << 20) as usize]);
    }
    (make, hasher.finalize().into())
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_reports_its_engine() {
    let engine = real().engine().await.unwrap();
    assert_eq!(engine.version, "1.5.5");
    assert!(engine.signatures > 20_000);
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_finds_eicar() {
    // Split so that virus scanners flag neither this file nor the test binary.
    let eicar = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR",
        "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat();
    let zipped = std::fs::read(env_path("CLAMD_TEST_FIXTURES").join("eicar.zip")).unwrap();
    for bytes in [eicar.as_bytes(), &zipped] {
        let verdict = scan(&real(), bytes).await.unwrap();
        assert!(
            matches!(&verdict, Verdict::Infected(name) if name.contains("Eicar")),
            "{verdict:?}"
        );
    }
    assert_eq!(scan(&real(), b"hello").await, Ok(Verdict::Clean));
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_accepts_a_mismatched_link() {
    // A saved email whose link shows a bank's domain and leads elsewhere.
    let mail = concat!(
        "From: PayPal <service@paypal.com>\r\n",
        "To: someone@example.org\r\n",
        "Subject: Your account\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/html; charset=us-ascii\r\n",
        "\r\n",
        "<html><body><a href=\"http://login.example.net/verify\">",
        "https://www.paypal.com/signin</a></body></html>\r\n",
    );
    assert_eq!(scan(&real(), mail.as_bytes()).await, Ok(Verdict::Clean));
}

#[tokio::test]
#[ignore = "needs clamd"]
async fn real_clamd_limits() {
    let (bytes, digest) = zeros(MAX);
    assert_eq!(real().scan(bytes(), MAX, digest).await, Ok(Verdict::Clean));
    let (bytes, digest) = zeros(MAX + 1);
    assert_eq!(
        real().scan(bytes(), MAX + 1, digest).await,
        Err(ScanError::Limit)
    );
    let bomb = std::fs::read(env_path("CLAMD_TEST_FIXTURES").join("bomb.zip")).unwrap();
    assert_eq!(scan(&real(), &bomb).await, Err(ScanError::Limit));
}
