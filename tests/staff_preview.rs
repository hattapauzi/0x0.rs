//! Staff safe previews (`POST /api/v1/files/{subject}/preview`).

mod support;

use std::{
    collections::HashMap,
    io::{Cursor, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command as StdCommand,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use image::{
    ColorType, Delay, DynamicImage, Frame, ImageEncoder, ImageFormat, Rgba, RgbaImage,
    codecs::{
        gif::GifEncoder,
        png::{CompressionType, FilterType as PngFilter, PngEncoder},
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use support::replica::*;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{TcpStream, UnixListener},
    sync::Notify,
    time::{sleep, timeout},
};
use zero_host::{
    catalog::{
        ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, Link, nsfw, scan as policies,
    },
    media::{self, Sampling, sandbox::SandboxConfig},
    nsfw::scorer::serve as serve_scorer,
    retention::Retention,
};

const SLOW: Duration = Duration::from_secs(60);

fn sha(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

/// Sends an HTTP request and returns `(status, headers_lowercase, body)`.
async fn raw_response(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, HashMap<String, String>, String) {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Host")) {
        request.push_str("Host: internal\r\n");
    }
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .expect("http read timed out")
        .unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdrs = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (status, hdrs, body.to_owned())
}

async fn post_preview_raw(
    addr: SocketAddr,
    session: &Session,
    subject: &str,
) -> (u16, HashMap<String, String>, Value) {
    let (status, headers, body) = raw_response(
        addr,
        "POST",
        &format!("/api/v1/files/{subject}/preview"),
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &session.cookie),
            ("x-csrf-token", &session.csrf),
        ],
        "{}",
    )
    .await;
    (
        status,
        headers,
        serde_json::from_str(&body).unwrap_or(Value::Null),
    )
}

async fn post_preview(addr: SocketAddr, session: &Session, subject: &str) -> (u16, Value) {
    let (status, headers, body) = post_preview_raw(addr, session, subject).await;
    assert_eq!(
        headers.get("cache-control").map(String::as_str),
        Some("no-store"),
        "missing Cache-Control: no-store on {status} {body}"
    );
    (status, body)
}

async fn inspect_and_publish(
    catalog: &Catalog,
    bytes: &[u8],
    name: &str,
    extension: &str,
    sandbox: &SandboxConfig,
) -> Link {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::copy_from_slice(bytes))]).boxed())
        .await
        .unwrap();
    let mut facts = catalog.inspect(&staged).await.unwrap();
    if matches!(&facts.class, ByteClass::Format(t) if media::is_media_format_token(t)) {
        let stream = catalog.staged_stream(&staged).await.unwrap();
        let mut scratch =
            zero_host::storage::Scratch::materialize(&sandbox.scratch_dir, stream, staged.size())
                .await
                .unwrap();
        let m = media::validate_with(&mut scratch, &facts, sandbox)
            .await
            .unwrap();
        facts.media = Some(m);
        catalog.save_staged_facts(&staged, &facts).await.unwrap();
    }
    catalog
        .publish_inspected(
            staged,
            CanonicalName::new(name, extension),
            facts,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap()
}

fn png_rgba(image: RgbaImage) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    image.write_to(&mut buf, ImageFormat::Png).unwrap();
    buf.into_inner()
}

fn jpeg_rgba(image: RgbaImage) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(image)
        .to_rgb8()
        .write_to(&mut buf, ImageFormat::Jpeg)
        .unwrap();
    buf.into_inner()
}

/// Inserts a JPEG COM (0xFF 0xFE) and EXIF APP1 (0xFF 0xE1) segment with GPSInfo IFD.
fn jpeg_with_comment_and_gps(width: u32, height: u32) -> Vec<u8> {
    let img = RgbaImage::from_pixel(width, height, Rgba([200, 40, 20, 255]));
    let base = jpeg_rgba(img);
    let mut out = Vec::new();
    out.extend_from_slice(&base[..2]); // SOI
    // COM segment
    let comment = b"SECRET-UPLOADER-COMMENT";
    let com_len = (comment.len() + 2) as u16;
    out.extend_from_slice(&[0xff, 0xfe]);
    out.extend_from_slice(&com_len.to_be_bytes());
    out.extend_from_slice(comment);
    // APP1 EXIF with GPS tag marker bytes
    let exif =
        b"Exif\0\0II*\0\x08\0\0\0\x01\0\x25\x88\x04\0\x01\0\0\0\x1a\0\0\0\0\0\0\0GPS-SECRET-COORDS";
    let app1_len = (exif.len() + 2) as u16;
    out.extend_from_slice(&[0xff, 0xe1]);
    out.extend_from_slice(&app1_len.to_be_bytes());
    out.extend_from_slice(exif);
    out.extend_from_slice(&base[2..]);
    out
}

/// Generates an MP4 using ffmpeg with green frames and optional red/alpha/rotation.
fn make_mp4(dir: &Path, name: &str, args: &[&str]) -> Vec<u8> {
    let path = dir.join(name);
    let mut cmd = StdCommand::new("ffmpeg");
    cmd.args(["-v", "error", "-y"]);
    cmd.args(args);
    cmd.arg(&path);
    let status = cmd.status().expect("ffmpeg must be installed");
    assert!(status.success(), "ffmpeg failed for {name}");
    std::fs::read(&path).unwrap()
}

/// Minimal synthetic MP4 with green frames, 1s each, where `red_secs` are red.
fn multi_second_mp4(dir: &Path, name: &str, total_secs: usize, red_secs: &[usize]) -> Vec<u8> {
    // Use concat demuxer or complex filter; concat with 1-second colored clips is fast and exact.
    let green_clip = dir.join(format!("{name}-g.mp4"));
    let red_clip = dir.join(format!("{name}-r.mp4"));
    for (p, color) in [(&green_clip, "0x00ff00"), (&red_clip, "0xff0000")] {
        let st = StdCommand::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                &format!("color=c={color}:s=64x64:r=1:d=1"),
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
            ])
            .arg(p)
            .status()
            .unwrap();
        assert!(st.success());
    }
    let list_path = dir.join(format!("{name}-list.txt"));
    let mut list = String::new();
    for s in 0..total_secs {
        let clip = if red_secs.contains(&s) {
            &red_clip
        } else {
            &green_clip
        };
        list.push_str(&format!("file '{}'\n", clip.display()));
    }
    std::fs::write(&list_path, list).unwrap();
    let out = dir.join(name);
    let st = StdCommand::new("ffmpeg")
        .args(["-v", "error", "-y", "-f", "concat", "-safe", "0", "-i"])
        .arg(&list_path)
        .args(["-c", "copy", "-movflags", "+faststart"])
        .arg(&out)
        .status()
        .unwrap();
    assert!(st.success());
    std::fs::read(&out).unwrap()
}

/// Fake sidecar implementing OP_PICTURES (4) and OP_FRAMES (3), optionally pausing on a barrier.
struct FakeMediaSidecar {
    _dir: TempDir,
    socket: PathBuf,
    pause_notify: Arc<Notify>,
    calls: Arc<AtomicUsize>,
}

impl FakeMediaSidecar {
    fn new(paused_tx: mpsc::Sender<()>, wait_for_notify: bool, frame_rgb: [u8; 3]) -> Self {
        Self::with_final_status(paused_tx, wait_for_notify, frame_rgb, 0)
    }

    fn with_final_status(
        paused_tx: mpsc::Sender<()>,
        wait_for_notify: bool,
        frame_rgb: [u8; 3],
        final_status: u8,
    ) -> Self {
        Self::start(paused_tx, wait_for_notify, Some(frame_rgb), final_status)
    }

    fn without_pictures(paused_tx: mpsc::Sender<()>, final_status: u8) -> Self {
        Self::start(paused_tx, false, None, final_status)
    }

    fn start(
        paused_tx: mpsc::Sender<()>,
        wait_for_notify: bool,
        frame_rgb: Option<[u8; 3]>,
        final_status: u8,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sidecar.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let pause_notify = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));

        let notify_clone = Arc::clone(&pause_notify);
        let calls_clone = Arc::clone(&calls);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let notify = Arc::clone(&notify_clone);
                let paused = paused_tx.clone();
                let calls = Arc::clone(&calls_clone);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 16];
                    if stream.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let op = hdr[5];
                    let len = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
                    // Read op params
                    if op == 3 {
                        let mut p = [0u8; 12];
                        if stream.read_exact(&mut p).await.is_err() {
                            return;
                        }
                    } else if op == 4 {
                        let mut p = [0u8; 16];
                        if stream.read_exact(&mut p).await.is_err() {
                            return;
                        }
                        let mode = p[4];
                        if mode == 1 {
                            let count = u32::from_be_bytes(p[8..12].try_into().unwrap()) as usize;
                            let mut times = vec![0u8; count * 8];
                            if stream.read_exact(&mut times).await.is_err() {
                                return;
                            }
                        }
                    }
                    // Send STATUS_OK acceptance
                    let mut ok_hdr = [0u8; 9];
                    ok_hdr[0..4].copy_from_slice(b"0X0R");
                    ok_hdr[4] = 0; // STATUS_OK
                    if stream.write_all(&ok_hdr).await.is_err() {
                        return;
                    }
                    // Drain input
                    let mut remaining = len;
                    let mut buf = [0u8; 16384];
                    while remaining > 0 {
                        let want = (remaining as usize).min(buf.len());
                        match stream.read(&mut buf[..want]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => remaining -= n as u64,
                        }
                    }
                    calls.fetch_add(1, Ordering::SeqCst);
                    if wait_for_notify {
                        let _ = paused.send(());
                        tokio::select! {
                            _ = notify.notified() => {}
                            _ = async {
                                loop {
                                    match stream.ready(Interest::WRITABLE).await {
                                        Ok(r) if !r.is_write_closed() => {}
                                        _ => break,
                                    }
                                    sleep(Duration::from_millis(50)).await;
                                }
                            } => return,
                        }
                    }
                    // Emit 1 frame/picture record
                    if let Some(frame_rgb) = frame_rgb {
                        let pixels = vec![frame_rgb; 384 * 384]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<u8>>();
                        if op == 3 {
                            let mut rec = Vec::with_capacity(8 + pixels.len());
                            rec.extend_from_slice(&0u64.to_be_bytes());
                            rec.extend_from_slice(&pixels);
                            let mut rh = [0u8; 9];
                            rh[0..4].copy_from_slice(b"0X0R");
                            rh[4] = 0;
                            rh[5..9].copy_from_slice(&(rec.len() as u32).to_be_bytes());
                            let _ = stream.write_all(&rh).await;
                            let _ = stream.write_all(&rec).await;
                        } else if op == 4 {
                            let mut rec = Vec::with_capacity(9 + pixels.len());
                            rec.extend_from_slice(&0u64.to_be_bytes());
                            rec.push(0); // background None
                            rec.extend_from_slice(&pixels);
                            let mut rh = [0u8; 9];
                            rh[0..4].copy_from_slice(b"0X0R");
                            rh[4] = 0;
                            rh[5..9].copy_from_slice(&(rec.len() as u32).to_be_bytes());
                            let _ = stream.write_all(&rh).await;
                            let _ = stream.write_all(&rec).await;
                        }
                    }
                    // Final STATUS_OK / STATUS_TIMEOUT len=0
                    let mut end_hdr = ok_hdr;
                    end_hdr[4] = final_status;
                    let _ = stream.write_all(&end_hdr).await;
                    let _ = stream.flush().await;
                });
            }
        });
        Self {
            _dir: dir,
            socket,
            pause_notify,
            calls,
        }
    }
}

#[sqlx::test]
async fn preview_access_control_and_method_checks(pool: PgPool) {
    let site = Site::new(&pool).await;
    let replica = site.replica().await;
    let admin = login(replica.admin, "admin").await;
    create_moderator(replica.admin, &admin, "mod1").await;
    let moderator = login(replica.admin, "mod1").await;

    let link = site.publish(b"hello staff", "note.txt").await;
    let subject = site.content_subject(&link).await;
    let path = format!("/api/v1/files/{subject}/preview");

    // No session -> 401
    let (status, _, _) = raw_response(
        replica.admin,
        "POST",
        &path,
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, 401);

    // Fetch token (Authorization: Bearer ...) -> 401
    let (_, tok) = send(
        replica.admin,
        &admin,
        "POST",
        "/api/v1/tokens",
        &json!({ "name": "fetch", "scope": "fetch" }),
    )
    .await;
    let token_secret = tok["token"].as_str().unwrap();
    let (status, _, _) = raw_response(
        replica.admin,
        "POST",
        &path,
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {token_secret}")),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, 401);

    // Wrong host -> 403
    let (status, _, _) = raw_response(
        replica.admin,
        "POST",
        &path,
        &[
            ("Host", "wrong.example.test"),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin.cookie),
            ("x-csrf-token", &admin.csrf),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, 403);

    // Wrong origin -> 403
    let (status, _, _) = raw_response(
        replica.admin,
        "POST",
        &path,
        &[
            ("Host", HOST),
            ("Origin", "https://evil.example.test"),
            ("Content-Type", "application/json"),
            ("Cookie", &admin.cookie),
            ("x-csrf-token", &admin.csrf),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, 403);

    // Missing / wrong CSRF token -> 403
    let (status, _, _) = raw_response(
        replica.admin,
        "POST",
        &path,
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin.cookie),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = raw_response(
        replica.admin,
        "POST",
        &path,
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin.cookie),
            ("x-csrf-token", "wrong-csrf"),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, 403);

    // Non-empty JSON body -> 400
    let (status, _, _) = raw_response(
        replica.admin,
        "POST",
        &path,
        &[
            ("Host", HOST),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("Cookie", &admin.cookie),
            ("x-csrf-token", &admin.csrf),
        ],
        "{\"extra\":1}",
    )
    .await;
    assert_eq!(status, 400);

    // Unknown subject -> 404
    let (status, _) = post_preview(replica.admin, &admin, &uuid::Uuid::new_v4().to_string()).await;
    assert_eq!(status, 404);

    // Moderator -> 200
    let (status, body) = post_preview(replica.admin, &moderator, &subject).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["kind"], "text");
    assert_eq!(body["text"], "hello staff");

    // Admin -> 200
    let (status, body) = post_preview(replica.admin, &admin, &subject).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["kind"], "text");
}

fn test_sandbox(scratch: &Path) -> SandboxConfig {
    SandboxConfig {
        decode_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_0x0"))),
        ..SandboxConfig::with_socket_and_scratch(None, 96 * 1024 * 1024, scratch.to_path_buf())
    }
}

#[sqlx::test]
async fn preview_gate_restricted_unscanned_malware_and_purging(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let sandbox = test_sandbox(&scratch);
    let replica = site.replica().await;
    let admin = login(replica.admin, "admin").await;

    // 1. Quarantined, banned, NSFW-blocked, removed-link, and unscanned PNGs can be previewed while public gets 451.
    let img_q = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([255, 0, 0, 255])));
    let img_b = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([0, 255, 0, 255])));
    let img_n = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([0, 0, 255, 255])));
    let img_r = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([255, 255, 0, 255])));

    let lq = inspect_and_publish(&site.catalog, &img_q, "q", ".png", &sandbox).await;
    let lb = inspect_and_publish(&site.catalog, &img_b, "b", ".png", &sandbox).await;
    let ln = inspect_and_publish(&site.catalog, &img_n, "n", ".png", &sandbox).await;
    let lr = inspect_and_publish(&site.catalog, &img_r, "r", ".png", &sandbox).await;

    for (link, action_type) in [(&lq, "quarantine"), (&lb, "ban"), (&lr, "remove_link")] {
        let subj = site.link_subject(link).await;
        let action = json!({ "type": action_type, "subjects": [subj] });
        let imp = previewed(replica.admin, &admin, &action).await;
        let (st, res) = apply(replica.admin, &admin, &action, "abuse", &imp, false).await;
        assert_eq!(st, 200, "{res}");
    }
    // NSFW block via DB restriction
    sqlx::query(
        "INSERT INTO fhost.restrictions (id, scope, digest, kind, source, reason, created_by_kind)
         VALUES ($1, 'digest', $2, 'nsfw', 'scanner', 'nsfw', 'system')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(sha(&img_n))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET blocked = true WHERE digest = $1")
        .bind(sha(&img_n))
        .execute(&pool)
        .await
        .unwrap();

    // Unscanned (no scans row at all!) + restricted -> public 451, staff preview 200
    for link in [&lq, &lb, &ln, &lr] {
        let (pub_st, _, _) = raw_response(
            replica.public,
            "GET",
            &format!("/{}{}", link.id, link.extension),
            &[("Host", "127.0.0.1:8080")],
            "",
        )
        .await;
        assert_eq!(pub_st, 451);
        let subj = site.content_subject(link).await;
        let (st, body) = post_preview(replica.admin, &admin, &subj).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["kind"], "pictures");
    }

    // 2. Malware with a malware block -> 409 malware
    let img_m1 = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([10, 20, 30, 255])));
    let lm1 = inspect_and_publish(&site.catalog, &img_m1, "m1", ".png", &sandbox).await;
    sqlx::query(
        "INSERT INTO fhost.scans (digest, infected_at, detection) VALUES ($1, clock_timestamp(), 'Eicar')",
    )
    .bind(sha(&img_m1))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.restrictions (id, scope, digest, kind, source, reason, created_by_kind)
         VALUES ($2, 'digest', $1, 'malware', 'scanner', 'malware', 'system')",
    )
    .bind(sha(&img_m1))
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE fhost.payloads SET blocked = true WHERE digest = $1")
        .bind(sha(&img_m1))
        .execute(&pool)
        .await
        .unwrap();
    let sm1 = site.content_subject(&lm1).await;
    let (st, body) = post_preview(replica.admin, &admin, &sm1).await;
    assert_eq!(st, 409);
    assert_eq!(body, json!({ "error": "no preview", "reason": "malware" }));

    // 3. Malware WITHOUT a malware block -> 409 malware
    let img_m2 = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([40, 50, 60, 255])));
    let lm2 = inspect_and_publish(&site.catalog, &img_m2, "m2", ".png", &sandbox).await;
    sqlx::query(
        "INSERT INTO fhost.scans (digest, infected_at, detection) VALUES ($1, clock_timestamp(), 'Eicar');",
    )
    .bind(sha(&img_m2))
    .execute(&pool)
    .await
    .unwrap();
    let sm2 = site.content_subject(&lm2).await;
    let (st, body) = post_preview(replica.admin, &admin, &sm2).await;
    assert_eq!(st, 409);
    assert_eq!(body, json!({ "error": "no preview", "reason": "malware" }));

    // 4. Pending purge -> 409 purging
    let img_p = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([70, 80, 90, 255])));
    let lp = inspect_and_publish(&site.catalog, &img_p, "p", ".png", &sandbox).await;
    sqlx::query(
        "UPDATE fhost.payloads SET purge_pending = true, generation = NULL WHERE digest = $1",
    )
    .bind(sha(&img_p))
    .execute(&pool)
    .await
    .unwrap();
    let sp = site.content_subject(&lp).await;
    let (st, body) = post_preview(replica.admin, &admin, &sp).await;
    assert_eq!(st, 409);
    assert_eq!(body, json!({ "error": "no preview", "reason": "purging" }));

    // 5. Not stored -> 409 not_stored
    let img_ns = png_rgba(RgbaImage::from_pixel(32, 32, Rgba([91, 92, 93, 255])));
    let lns = inspect_and_publish(&site.catalog, &img_ns, "ns", ".png", &sandbox).await;
    sqlx::query("UPDATE fhost.payloads SET generation = NULL WHERE digest = $1")
        .bind(sha(&img_ns))
        .execute(&pool)
        .await
        .unwrap();
    let sns = site.content_subject(&lns).await;
    let (st, body) = post_preview(replica.admin, &admin, &sns).await;
    assert_eq!(st, 409);
    assert_eq!(
        body,
        json!({ "error": "no preview", "reason": "not_stored" })
    );

    // 6. Unsupported binary -> 409 unsupported
    let zip = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    let lzip = inspect_and_publish(&site.catalog, zip, "box", ".zip", &sandbox).await;
    let szip = site.content_subject(&lzip).await;
    let (st, body) = post_preview(replica.admin, &admin, &szip).await;
    assert_eq!(st, 409);
    assert_eq!(
        body,
        json!({ "error": "no preview", "reason": "unsupported" })
    );

    // 7. Damaged image -> 409 damaged
    let bad_jpg = jpeg_rgba(RgbaImage::from_pixel(16, 16, Rgba([1, 2, 3, 255])));
    let mut damaged_jpg = bad_jpg[..bad_jpg.len() / 2].to_vec();
    damaged_jpg.extend_from_slice(&[0xff, 0xd9]);
    let staged = site
        .catalog
        .stage(stream::iter([Ok(Bytes::from(damaged_jpg))]).boxed())
        .await
        .unwrap();
    let facts = site.catalog.inspect(&staged).await.unwrap();
    let ldmg = site
        .catalog
        .publish_inspected(
            staged,
            CanonicalName::new("damaged", ".jpg"),
            facts,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap();
    let sdmg = site.content_subject(&ldmg).await;
    let (st, body) = post_preview(replica.admin, &admin, &sdmg).await;
    assert_eq!(st, 409);
    assert_eq!(body, json!({ "error": "no preview", "reason": "damaged" }));

    // 8. Unscanned MP4 works via a real `0x0 media-sandbox` preview sidecar, and missing socket returns 503.
    let workdir = tempfile::tempdir().unwrap();
    let mp4 = make_mp4(
        workdir.path(),
        "unscanned.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=0x00ff00:s=64x64:r=1:d=1",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    );
    let lmp4 = inspect_and_publish(&site.catalog, &mp4, "unsc", ".mp4", &sandbox).await;
    let smp4 = site.content_subject(&lmp4).await;
    let sock_dir = tempfile::tempdir().unwrap();
    let sidecar_sock = sock_dir.path().join("previews.sock");
    let sidecar_listener = UnixListener::bind(&sidecar_sock).unwrap();
    tokio::spawn(zero_host::media::sandbox::serve_sidecar_listener(
        sidecar_listener,
        SandboxConfig::default(),
        std::future::pending(),
    ));
    let sidecar_replica = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[("ACCESS_PREVIEW_SOCKET", sidecar_sock.to_str().unwrap())],
        )
        .await;
    let sidecar_admin = login(sidecar_replica.admin, "admin").await;
    let (st_sc, body_sc) = post_preview(sidecar_replica.admin, &sidecar_admin, &smp4).await;
    assert_eq!(st_sc, 200, "{body_sc}");
    assert_eq!(body_sc["kind"], "pictures");

    let missing_sock = sock_dir.path().join("missing.sock");
    let missing_replica = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[("ACCESS_PREVIEW_SOCKET", missing_sock.to_str().unwrap())],
        )
        .await;
    let missing_admin = login(missing_replica.admin, "admin").await;
    let (st_miss, hdrs_miss, _) =
        post_preview_raw(missing_replica.admin, &missing_admin, &smp4).await;
    assert_eq!(st_miss, 503);
    assert!(hdrs_miss.contains_key("retry-after"));
}

#[sqlx::test]
async fn preview_refuses_when_malware_or_purge_arrives_mid_decode_and_checks_audit(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let media_sandbox = test_sandbox(&scratch);
    let (paused_tx, paused_rx) = mpsc::channel();
    let fake_preview = FakeMediaSidecar::new(paused_tx, true, [10, 200, 30]);

    let replica = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[(
                "ACCESS_PREVIEW_SOCKET",
                fake_preview.socket.to_str().unwrap(),
            )],
        )
        .await;
    let admin = login(replica.admin, "admin").await;
    create_moderator(replica.admin, &admin, "mod1").await;
    let moderator = login(replica.admin, "mod1").await;

    let workdir = tempfile::tempdir().unwrap();
    let mp4_a = make_mp4(
        workdir.path(),
        "a.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=0x00ff00:s=64x64:r=1:d=1",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    );
    let mp4_b = make_mp4(
        workdir.path(),
        "b.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=0x0000ff:s=64x64:r=1:d=1",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    );
    let la = inspect_and_publish(&site.catalog, &mp4_a, "a", ".mp4", &media_sandbox).await;
    let lb = inspect_and_publish(&site.catalog, &mp4_b, "b", ".mp4", &media_sandbox).await;
    let sa = site.content_subject(&la).await;
    let sb = site.content_subject(&lb).await;

    // A) Malware written while decoder waits -> 409 malware, and audit WAS committed before reading!
    let addr = replica.admin;
    let mod_sess = moderator.clone();
    let sa_clone = sa.clone();
    let fut_a = tokio::spawn(async move { post_preview(addr, &mod_sess, &sa_clone).await });
    tokio::task::spawn_blocking(move || paused_rx.recv_timeout(SLOW).unwrap())
        .await
        .unwrap();

    // Verify audit record was already committed BEFORE decoder finished / while paused.
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit
         WHERE subject_id = $1::uuid AND action = 'content_preview' AND reason = 'investigation'",
    )
    .bind(&sa)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    // Moderator can see content_preview in /audit and /files/{subject}/audit.
    let (ast, abody) = get(
        replica.admin,
        &moderator,
        &format!("/api/v1/files/{sa}/audit"),
    )
    .await;
    assert_eq!(ast, 200);
    assert!(
        abody["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "content_preview" && e["reason"] == "investigation")
    );

    // Write malware detection while decoder is running.
    sqlx::query("INSERT INTO fhost.scans (digest, infected_at, detection) VALUES ($1, clock_timestamp(), 'Trojan')")
        .bind(sha(&mp4_a))
        .execute(&pool)
        .await
        .unwrap();
    fake_preview.pause_notify.notify_one();
    let (st_a, body_a) = fut_a.await.unwrap();
    assert_eq!(st_a, 409, "{body_a}");
    assert_eq!(
        body_a,
        json!({ "error": "no preview", "reason": "malware" })
    );

    // B) Purge started while decoder waits -> 409 purging
    let (paused_tx2, paused_rx2) = mpsc::channel();
    let fake_preview2 = FakeMediaSidecar::new(paused_tx2, true, [10, 200, 30]);
    let replica2 = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[(
                "ACCESS_PREVIEW_SOCKET",
                fake_preview2.socket.to_str().unwrap(),
            )],
        )
        .await;
    let admin2 = login(replica2.admin, "admin").await;
    let sb_clone = sb.clone();
    let addr2 = replica2.admin;
    let fut_b = tokio::spawn(async move { post_preview(addr2, &admin2, &sb_clone).await });
    tokio::task::spawn_blocking(move || paused_rx2.recv_timeout(SLOW).unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE fhost.payloads SET purge_pending = true, generation = NULL WHERE digest = $1",
    )
    .bind(sha(&mp4_b))
    .execute(&pool)
    .await
    .unwrap();
    fake_preview2.pause_notify.notify_one();
    let (st_b, body_b) = fut_b.await.unwrap();
    assert_eq!(st_b, 409, "{body_b}");
    assert_eq!(
        body_b,
        json!({ "error": "no preview", "reason": "purging" })
    );

    // C) If audit insert fails -> 503 and no picture, and sidecar is never called.
    let img = png_rgba(RgbaImage::from_pixel(16, 16, Rgba([20, 40, 60, 255])));
    let limg = inspect_and_publish(&site.catalog, &img, "audfail", ".png", &media_sandbox).await;
    let simg = site.content_subject(&limg).await;
    sqlx::query(
        "CREATE OR REPLACE FUNCTION fhost.fail_preview_audit() RETURNS trigger AS $$
         BEGIN
             IF NEW.action = 'content_preview' THEN
                 RAISE EXCEPTION 'audit failure test';
             END IF;
             RETURN NEW;
         END;
         $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER fail_preview_audit_trg
         BEFORE INSERT ON fhost.staff_audit
         FOR EACH ROW EXECUTE FUNCTION fhost.fail_preview_audit()",
    )
    .execute(&pool)
    .await
    .unwrap();
    let calls_before = fake_preview2.calls.load(Ordering::SeqCst);
    let (st_fail, hdrs_fail, body_fail) = post_preview_raw(replica2.admin, &admin, &simg).await;
    assert_eq!(st_fail, 503, "{body_fail}");
    assert!(hdrs_fail.contains_key("retry-after"));
    assert!(body_fail["pictures"].is_null());
    assert_eq!(fake_preview2.calls.load(Ordering::SeqCst), calls_before);

    sqlx::query("DROP TRIGGER fail_preview_audit_trg ON fhost.staff_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION fhost.fail_preview_audit()")
        .execute(&pool)
        .await
        .unwrap();

    // D) No audit record for refusals before reading (disabled, 404, malware, purging, unsupported, not_stored, too_large).
    let prev_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit WHERE action = 'content_preview'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (st_404, _) = post_preview(replica2.admin, &admin, &uuid::Uuid::new_v4().to_string()).await;
    assert_eq!(st_404, 404);
    let (st_mal, _) = post_preview(replica2.admin, &admin, &sa).await;
    assert_eq!(st_mal, 409);
    let (st_prg, _) = post_preview(replica2.admin, &admin, &sb).await;
    assert_eq!(st_prg, 409);
    let after_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit WHERE action = 'content_preview'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_audits, prev_audits);
}

#[sqlx::test]
async fn preview_content_metadata_strip_proportions_rotation_alpha_moments_and_text(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let sandbox = test_sandbox(&scratch);
    // Use ACCESS_PREVIEW_PICTURES=6 and ACCESS_PREVIEW_TEXT_BYTES=1024 and ACCESS_PREVIEW_MAX_BYTES=2000000
    let replica = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[
                ("ACCESS_PREVIEW_PICTURES", "6"),
                ("ACCESS_PREVIEW_TEXT_BYTES", "1024"),
                ("ACCESS_PREVIEW_MAX_BYTES", "2000000"),
            ],
        )
        .await;
    let admin = login(replica.admin, "admin").await;
    let workdir = tempfile::tempdir().unwrap();

    // 1. JPEG 2000x500 with comment and GPS tag -> JPEG without both, dimensions 1024x256.
    let jpg = jpeg_with_comment_and_gps(2000, 500);
    let ljpg = inspect_and_publish(&site.catalog, &jpg, "wide", ".jpg", &sandbox).await;
    let sjpg = site.content_subject(&ljpg).await;
    let (st, body) = post_preview(replica.admin, &admin, &sjpg).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["kind"], "pictures");
    assert_eq!(body["complete"], true);
    let pics = body["pictures"].as_array().unwrap();
    assert_eq!(pics.len(), 1);
    assert_eq!(pics[0]["width"], 1024);
    assert_eq!(pics[0]["height"], 256);
    assert!(pics[0]["background"].is_null());
    let decoded_jpeg = BASE64.decode(pics[0]["jpeg"].as_str().unwrap()).unwrap();
    assert!(decoded_jpeg.starts_with(&[0xff, 0xd8, 0xff]));
    assert!(
        !decoded_jpeg
            .windows(2)
            .any(|w| w == [0xff, 0xfe] || w == [0xff, 0xe1])
    );
    assert!(!decoded_jpeg.windows(14).any(|w| w == b"SECRET-UPLOADER"));
    assert!(!decoded_jpeg.windows(10).any(|w| w == b"GPS-SECRET"));
    let img_out = image::load_from_memory_with_format(&decoded_jpeg, ImageFormat::Jpeg).unwrap();
    assert_eq!(img_out.width(), 1024);
    assert_eq!(img_out.height(), 256);

    // 2. Too large media (> ACCESS_PREVIEW_MAX_BYTES = 2_000_000) -> 409 too_large
    let big_media = vec![0xFFu8; 2_000_001];
    let staged_big = site
        .catalog
        .stage(stream::iter([Ok(Bytes::from(big_media))]).boxed())
        .await
        .unwrap();
    let big_facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("jpeg".into()),
        revision: Some(1),
        media: Some(zero_host::catalog::MediaFacts::Image {
            width: 10,
            height: 10,
        }),
    };
    site.catalog
        .save_staged_facts(&staged_big, &big_facts)
        .await
        .unwrap();
    let lbig = site
        .catalog
        .publish_inspected(
            staged_big,
            CanonicalName::new("big", ".jpg"),
            big_facts,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap();
    let sbig = site.content_subject(&lbig).await;
    let (st_big, body_big) = post_preview(replica.admin, &admin, &sbig).await;
    assert_eq!(st_big, 409);
    assert_eq!(
        body_big,
        json!({ "error": "no preview", "reason": "too_large" })
    );

    // 3. Video with rotation metadata (top RED, bottom BLUE, rotated 180 deg, 128x64 -> 384x192, top becomes BLUE, bottom RED).
    let raw_rot = workdir.path().join("rot_raw.mp4");
    let st_raw = StdCommand::new("ffmpeg")
        .args([
            "-v",
            "error",
            "-y",
            "-f",
            "lavfi",
            "-i",
            "color=c=0xff0000:s=128x32:r=1:d=1",
            "-f",
            "lavfi",
            "-i",
            "color=c=0x0000ff:s=128x32:r=1:d=1",
            "-filter_complex",
            "vstack=inputs=2",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ])
        .arg(&raw_rot)
        .status()
        .unwrap();
    assert!(st_raw.success());
    let rot_mp4 = make_mp4(
        workdir.path(),
        "rot.mp4",
        &[
            "-display_rotation",
            "180",
            "-i",
            raw_rot.to_str().unwrap(),
            "-c",
            "copy",
        ],
    );
    let lrot = inspect_and_publish(&site.catalog, &rot_mp4, "rot", ".mp4", &sandbox).await;
    let srot = site.content_subject(&lrot).await;
    let (st, body) = post_preview(replica.admin, &admin, &srot).await;
    assert_eq!(st, 200, "{body}");
    let rpics = body["pictures"].as_array().unwrap();
    assert_eq!(rpics.len(), 1);
    assert_eq!(rpics[0]["width"], 384);
    assert_eq!(rpics[0]["height"], 192);
    let rjpg = BASE64.decode(rpics[0]["jpeg"].as_str().unwrap()).unwrap();
    assert!(!rjpg.windows(2).any(|w| w == [0xff, 0xe1]));
    let rimg = image::load_from_memory_with_format(&rjpg, ImageFormat::Jpeg)
        .unwrap()
        .to_rgb8();
    // After 180-degree rotation, top (originally red) is now at bottom, and top is blue!
    let top = rimg.get_pixel(192, 20);
    let bottom = rimg.get_pixel(192, 172);
    assert!(
        top[2] > 200 && top[0] < 50,
        "expected blue top, got {top:?}"
    );
    assert!(
        bottom[0] > 200 && bottom[2] < 50,
        "expected red bottom, got {bottom:?}"
    );

    // 3b. Video with 90-degree rotation metadata: 128x64 coded -> 192x384 display proportions.
    let rot90_mp4 = make_mp4(
        workdir.path(),
        "rot90.mp4",
        &[
            "-display_rotation",
            "90",
            "-i",
            raw_rot.to_str().unwrap(),
            "-c",
            "copy",
        ],
    );
    let lrot90 = inspect_and_publish(&site.catalog, &rot90_mp4, "rot90", ".mp4", &sandbox).await;
    let srot90 = site.content_subject(&lrot90).await;
    let (st, body90) = post_preview(replica.admin, &admin, &srot90).await;
    assert_eq!(st, 200, "{body90}");
    let r90pics = body90["pictures"].as_array().unwrap();
    assert_eq!(r90pics.len(), 1);
    assert_eq!(r90pics[0]["width"], 192);
    assert_eq!(r90pics[0]["height"], 384);
    let r90jpg = BASE64.decode(r90pics[0]["jpeg"].as_str().unwrap()).unwrap();
    let r90img = image::load_from_memory_with_format(&r90jpg, ImageFormat::Jpeg)
        .unwrap()
        .to_rgb8();
    assert_eq!(r90img.dimensions(), (192, 384));
    // Verify the two halves remain distinct colors (not squashed or uniformly blended).
    let left_px = r90img.get_pixel(24, 192);
    let right_px = r90img.get_pixel(168, 192);
    assert_ne!(
        left_px[0] > 180,
        right_px[0] > 180,
        "expected distinct red and blue halves, got {left_px:?} vs {right_px:?}"
    );

    // 4. Transparent PNG -> white and black backgrounds.
    let half_clear = RgbaImage::from_fn(64, 64, |_, y| {
        if y < 32 {
            Rgba([255, 0, 0, 255])
        } else {
            Rgba([0, 0, 0, 0])
        }
    });
    let lalpha = inspect_and_publish(
        &site.catalog,
        &png_rgba(half_clear),
        "clear",
        ".png",
        &sandbox,
    )
    .await;
    let salpha = site.content_subject(&lalpha).await;
    let (st, body) = post_preview(replica.admin, &admin, &salpha).await;
    assert_eq!(st, 200, "{body}");
    let apics = body["pictures"].as_array().unwrap();
    assert_eq!(apics.len(), 2);
    assert_eq!(apics[0]["at_ms"], 0);
    assert_eq!(apics[0]["background"], "white");
    assert_eq!(apics[1]["at_ms"], 0);
    assert_eq!(apics[1]["background"], "black");
    let on_white =
        image::load_from_memory(&BASE64.decode(apics[0]["jpeg"].as_str().unwrap()).unwrap())
            .unwrap()
            .to_rgb8();
    let on_black =
        image::load_from_memory(&BASE64.decode(apics[1]["jpeg"].as_str().unwrap()).unwrap())
            .unwrap()
            .to_rgb8();
    assert!(on_white.get_pixel(192, 300)[0] > 230 && on_white.get_pixel(192, 300)[1] > 230);
    assert!(on_black.get_pixel(192, 300)[0] < 25 && on_black.get_pixel(192, 300)[1] < 25);

    // 5. Video with 3 flagged moments -> shows those 3.
    let vid40 = multi_second_mp4(workdir.path(), "vid40.mp4", 40, &[3, 17, 35]);
    let l3 = inspect_and_publish(&site.catalog, &vid40, "v3", ".mp4", &sandbox).await;
    sqlx::query(
        "INSERT INTO fhost.media_scores
             (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
         VALUES ($1, '0101010101010101010101010101010101010101010101010101010101010101',
                 5, 120, 0.95, 40, '{3000,17000,35000}', clock_timestamp())",
    )
    .bind(sha(&vid40))
    .execute(&pool)
    .await
    .unwrap();
    let s3 = site.content_subject(&l3).await;
    let (st, body) = post_preview(replica.admin, &admin, &s3).await;
    assert_eq!(st, 200, "{body}");
    let times3: Vec<u64> = body["pictures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["at_ms"].as_u64().unwrap())
        .collect();
    assert_eq!(times3, vec![3000, 17000, 35000]);

    // 6. Video with 40 flagged moments -> shows ACCESS_PREVIEW_PICTURES (6) spread over them.
    let flagged40: Vec<i64> = (0..40).map(|i| i * 1000).collect();
    sqlx::query("UPDATE fhost.media_scores SET flagged_ms = $2 WHERE digest = $1")
        .bind(sha(&vid40))
        .bind(&flagged40)
        .execute(&pool)
        .await
        .unwrap();
    let (st, body) = post_preview(replica.admin, &admin, &s3).await;
    assert_eq!(st, 200, "{body}");
    let times6: Vec<u64> = body["pictures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["at_ms"].as_u64().unwrap())
        .collect();
    assert_eq!(times6.len(), 6);
    assert_eq!(times6[0], 0);
    assert_eq!(times6[5], 39_000);
    assert!(times6.windows(2).all(|w| w[0] < w[1]));

    // 7. Transparent animation/video: ACCESS_PREVIEW_PICTURES counts moments (a white+black pair is 1).
    let replica2 = site
        .replica_with(&scratch, ORIGIN, &[("ACCESS_PREVIEW_PICTURES", "2")])
        .await;
    let admin2 = login(replica2.admin, "admin").await;
    let mut gif_bytes = Vec::new();
    {
        let mut enc = GifEncoder::new(&mut gif_bytes);
        for c in [0u8, 80, 160, 240] {
            let img = RgbaImage::from_fn(16, 16, |_, y| {
                if y < 8 {
                    Rgba([c, 0, 255 - c, 255])
                } else {
                    Rgba([0, 0, 0, 0])
                }
            });
            enc.encode_frame(Frame::from_parts(
                img,
                0,
                0,
                Delay::from_numer_denom_ms(1000, 1),
            ))
            .unwrap();
        }
    }
    let lgif = inspect_and_publish(&site.catalog, &gif_bytes, "tanim", ".gif", &sandbox).await;
    let sgif = site.content_subject(&lgif).await;
    let (st, body) = post_preview(replica2.admin, &admin2, &sgif).await;
    assert_eq!(st, 200, "{body}");
    let gpics = body["pictures"].as_array().unwrap();
    // 2 moments, each with white + black = 4 entries.
    assert_eq!(gpics.len(), 4, "{body}");
    assert_eq!(gpics[0]["background"], "white");
    assert_eq!(gpics[1]["background"], "black");
    assert_eq!(gpics[2]["background"], "white");
    assert_eq!(gpics[3]["background"], "black");
    assert_eq!(gpics[0]["at_ms"], gpics[1]["at_ms"]);
    assert_eq!(gpics[2]["at_ms"], gpics[3]["at_ms"]);
    assert!(gpics[0]["at_ms"].as_u64() < gpics[2]["at_ms"].as_u64());

    // 8. HTML and SVG come as text (unrendered).
    let html = b"<!doctype html><html><script>alert(1)</script></html>";
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(2)</script></svg>";
    let lhtml = inspect_and_publish(&site.catalog, html, "page", ".html", &sandbox).await;
    let lsvg = inspect_and_publish(&site.catalog, svg, "pic", ".svg", &sandbox).await;
    for (link, expected) in [(&lhtml, html.as_slice()), (&lsvg, svg.as_slice())] {
        let subj = site.content_subject(link).await;
        let (st, body) = post_preview(replica.admin, &admin, &subj).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["kind"], "text");
        assert_eq!(body["truncated"], false);
        assert_eq!(body["text"], std::str::from_utf8(expected).unwrap());
    }

    // 9. Text cut at limit (1024) on a char boundary with truncated=true, and invalid UTF-8 replaced.
    let mut utf8_text = vec![b'a'; 1022];
    utf8_text.extend_from_slice("🦀".as_bytes()); // 4 bytes starting at 1022, straddling 1024!
    utf8_text.extend_from_slice(b"tail");
    let lutf8 = inspect_and_publish(&site.catalog, &utf8_text, "utf8", ".txt", &sandbox).await;
    let sutf8 = site.content_subject(&lutf8).await;
    let (st, body) = post_preview(replica.admin, &admin, &sutf8).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["kind"], "text");
    assert_eq!(body["truncated"], true);
    let got_text = body["text"].as_str().unwrap();
    assert_eq!(got_text, "a".repeat(1022));
    assert!(!got_text.contains('\u{FFFD}'));

    let mut bad_html = b"<html>".to_vec();
    bad_html.push(0xff);
    bad_html.extend_from_slice(b"</html>");
    let lbad = inspect_and_publish(&site.catalog, &bad_html, "bad", ".html", &sandbox).await;
    let sbad = site.content_subject(&lbad).await;
    let (st, body) = post_preview(replica.admin, &admin, &sbad).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["kind"], "text");
    assert_eq!(body["text"], "<html>\u{FFFD}</html>");

    // 9b. Incomplete video preview when sidecar returns STATUS_TIMEOUT after partial frame.
    let (to_tx, _) = mpsc::channel();
    let timeout_sidecar = FakeMediaSidecar::with_final_status(to_tx, false, [0, 200, 0], 2);
    let replica_to = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[(
                "ACCESS_PREVIEW_SOCKET",
                timeout_sidecar.socket.to_str().unwrap(),
            )],
        )
        .await;
    let admin_to = login(replica_to.admin, "admin").await;
    let (st_to, body_to) = post_preview(replica_to.admin, &admin_to, &s3).await;
    assert_eq!(st_to, 200, "{body_to}");
    assert_eq!(body_to["kind"], "pictures");
    assert_eq!(body_to["complete"], false);
    assert_eq!(body_to["pictures"].as_array().unwrap().len(), 1);

    // 10. 2 GB text file reads only the limit from storage.
    let l2gb = site.publish(b"2gb-header\n", "huge.txt").await;
    let s2gb = site.content_subject(&l2gb).await;
    let gen_id: uuid::Uuid =
        sqlx::query_scalar("SELECT generation FROM fhost.payloads WHERE subject_id = $1::uuid")
            .bind(&s2gb)
            .fetch_one(&pool)
            .await
            .unwrap();
    let obj_path = site
        .dir
        .path()
        .join("data")
        .join("private")
        .join(gen_id.to_string());
    let two_gib: u64 = 2 * 1024 * 1024 * 1024;
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&obj_path)
            .unwrap();
        f.set_len(two_gib).unwrap();
        f.flush().unwrap();
    }
    sqlx::query("UPDATE fhost.payloads SET size = $2 WHERE subject_id = $1::uuid")
        .bind(&s2gb)
        .bind(two_gib as i64)
        .execute(&pool)
        .await
        .unwrap();
    let (st, body) = post_preview(replica.admin, &admin, &s2gb).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["kind"], "text");
    assert_eq!(body["truncated"], true);
    assert!(body["text"].as_str().unwrap().starts_with("2gb-header\n"));
    assert_eq!(body["text"].as_str().unwrap().len(), 1024);
}

#[sqlx::test]
async fn preview_limits_disabled_slot_drop_and_upload_isolation(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let sandbox = test_sandbox(&scratch);

    // 1. ACCESS_PREVIEWS=0 -> 409 disabled before reading anything.
    let disabled_replica = site
        .replica_with(&scratch, ORIGIN, &[("ACCESS_PREVIEWS", "0")])
        .await;
    let admin0 = login(disabled_replica.admin, "admin").await;
    let txt = site.publish(b"disabled-test", "d.txt").await;
    let stxt = site.content_subject(&txt).await;
    let (st, body) = post_preview(disabled_replica.admin, &admin0, &stxt).await;
    assert_eq!(st, 409);
    assert_eq!(body, json!({ "error": "no preview", "reason": "disabled" }));
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit WHERE action = 'content_preview'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 0);
    drop(disabled_replica);

    let workdir = tempfile::tempdir().unwrap();
    let vid = make_mp4(
        workdir.path(),
        "busy.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=0x00ff00:s=64x64:r=1:d=1",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    );
    let lvid = inspect_and_publish(&site.catalog, &vid, "busy", ".mp4", &sandbox).await;
    let svid = site.content_subject(&lvid).await;

    // Publish a large valid PNG BEFORE enabling nsfw::Mode::Reject so decoding it holds the preview slot.
    let mut slow_png = Vec::new();
    {
        let raw = vec![120u8; 3500 * 3500 * 4];
        PngEncoder::new_with_quality(&mut slow_png, CompressionType::Fast, PngFilter::NoFilter)
            .write_image(&raw, 3500, 3500, ColorType::Rgba8.into())
            .unwrap();
    }
    let lslow = inspect_and_publish(&site.catalog, &slow_png, "slow", ".png", &sandbox).await;
    let sslow = site.content_subject(&lslow).await;

    // 2. Set up NSFW reject policy with a separate fake scorer + fake frames sidecar.
    let rule = nsfw::Policy {
        revision: 0,
        mode: nsfw::Mode::Reject,
        threshold: 0.8,
        sampling: Sampling {
            seconds: 5,
            max_frames: 120,
        },
        max_bytes: 10 * 1024 * 1024,
    };
    policies::apply(&pool, false, 7, Some(&rule)).await.unwrap();

    let scorer_dir = tempfile::tempdir().unwrap();
    let scorer_sock = scorer_dir.path().join("scorer.sock");
    let scorer_listener = UnixListener::bind(&scorer_sock).unwrap();
    tokio::spawn(serve_scorer(
        scorer_listener,
        [2u8; 32],
        |_rgb| Some(0.1), // safe score
        std::future::pending(),
    ));
    let (frames_tx, _) = mpsc::channel();
    let fake_frames = FakeMediaSidecar::new(frames_tx, false, [0, 200, 0]);

    let (prev_tx, prev_rx) = mpsc::channel();
    let fake_preview = FakeMediaSidecar::new(prev_tx, true, [200, 0, 0]);

    // ACCESS_PREVIEWS=1 for clean slot saturation tests.
    let replica = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[
                ("ACCESS_PREVIEWS", "1"),
                (
                    "ACCESS_PREVIEW_SOCKET",
                    fake_preview.socket.to_str().unwrap(),
                ),
                ("SCAN_NSFW_SCORER_SOCKET", scorer_sock.to_str().unwrap()),
                (
                    "SCAN_NSFW_FRAMES_SOCKET",
                    fake_frames.socket.to_str().unwrap(),
                ),
                ("ACCESS_UPLOADS_PER_CLIENT", "16"),
                ("ACCESS_COSTLY_JOBS_PER_CLIENT", "8"),
            ],
        )
        .await;
    let admin = login(replica.admin, "admin").await;

    // A) Occupy preview slot with video preview, check 503 Retry-After, upload picture + video in reject, then drop request frees slot.
    let addr = replica.admin;
    let sess = admin.clone();
    let svid_clone = svid.clone();
    let holder = tokio::spawn(async move { post_preview(addr, &sess, &svid_clone).await });
    tokio::task::spawn_blocking(move || prev_rx.recv_timeout(SLOW).unwrap())
        .await
        .unwrap();

    // Next preview gets 503 with Retry-After.
    let (st503, hdrs503, _) = post_preview_raw(replica.admin, &admin, &stxt).await;
    assert_eq!(st503, 503);
    assert!(hdrs503.contains_key("retry-after"));
    assert_eq!(
        hdrs503.get("cache-control").map(String::as_str),
        Some("no-store")
    );

    // Upload a picture AND a video in `reject` while all preview slots are busy with video preview.
    let up_png = png_rgba(RgbaImage::from_pixel(16, 16, Rgba([0, 255, 0, 255])));
    for (fname, bytes) in [
        ("safe.png", up_png.as_slice()),
        ("safe.mp4", vid.as_slice()),
    ] {
        let mut body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n--b--\r\n");
        let mut stream = TcpStream::connect(replica.public).await.unwrap();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        let mut resp = String::new();
        timeout(WAIT, stream.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "upload {fname} failed: {resp}"
        );
    }

    // Drop/abort a new waiting request after letting holder finish; verify slot frees on drop.
    fake_preview.pause_notify.notify_one();
    let (st_done, _) = holder.await.unwrap();
    assert_eq!(st_done, 200);

    // Now test dropped request frees its slot: start a raw TCP request, wait for sidecar pause, drop socket!
    let (prev_tx2, prev_rx2) = mpsc::channel();
    let fake_preview2 = FakeMediaSidecar::new(prev_tx2, true, [200, 0, 0]);
    let replica_drop = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[
                ("ACCESS_PREVIEWS", "1"),
                (
                    "ACCESS_PREVIEW_SOCKET",
                    fake_preview2.socket.to_str().unwrap(),
                ),
                ("SCAN_NSFW_SCORER_SOCKET", scorer_sock.to_str().unwrap()),
                (
                    "SCAN_NSFW_FRAMES_SOCKET",
                    fake_frames.socket.to_str().unwrap(),
                ),
            ],
        )
        .await;
    let admin_drop = login(replica_drop.admin, "admin").await;
    let mut raw_conn = TcpStream::connect(replica_drop.admin).await.unwrap();
    let req_str = format!(
        "POST /api/v1/files/{svid}/preview HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\n\
         Content-Type: application/json\r\nCookie: {}\r\nx-csrf-token: {}\r\n\
         Content-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        admin_drop.cookie, admin_drop.csrf
    );
    raw_conn.write_all(req_str.as_bytes()).await.unwrap();
    tokio::task::spawn_blocking(move || prev_rx2.recv_timeout(SLOW).unwrap())
        .await
        .unwrap();
    drop(raw_conn);

    // Wait briefly until slot is freed and next text preview succeeds with 200.
    timeout(Duration::from_secs(5), async {
        loop {
            let (st, _) = post_preview(replica_drop.admin, &admin_drop, &stxt).await;
            if st == 200 {
                break;
            }
            assert_eq!(st, 503);
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("dropped preview request did not free slot");

    // B) Picture previews holding all slots while picture and video uploads in reject still publish.
    let addr_pic = replica_drop.admin;
    let sess_pic = admin_drop.clone();
    let sslow_clone = sslow.clone();
    let pic_holder =
        tokio::spawn(async move { post_preview(addr_pic, &sess_pic, &sslow_clone).await });

    // Wait until pic_holder commits its audit row (which happens after acquiring the preview slot).
    timeout(Duration::from_secs(5), async {
        loop {
            let started: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT 1 FROM fhost.staff_audit
                     WHERE subject_id = $1::uuid AND action = 'content_preview'
                 )",
            )
            .bind(&sslow)
            .fetch_one(&pool)
            .await
            .unwrap();
            if started {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("picture preview did not start");

    let (st_busy, hdrs_busy, _) = post_preview_raw(replica_drop.admin, &admin_drop, &stxt).await;
    if st_busy != 503 {
        let done = pic_holder.await.unwrap();
        panic!("expected 503 while picture preview held slot, got {st_busy}; pic_holder: {done:?}");
    }
    assert!(hdrs_busy.contains_key("retry-after"));

    // While picture preview holds the only slot, upload picture and video in reject.
    for (fname, bytes) in [
        ("pic2.png", up_png.as_slice()),
        ("vid2.mp4", vid.as_slice()),
    ] {
        let mut body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n--b--\r\n");
        let mut stream = TcpStream::connect(replica_drop.public).await.unwrap();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        let mut resp = String::new();
        timeout(WAIT, stream.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "upload {fname} failed during picture preview: {resp}"
        );
    }

    let (st_pic, body_pic) = pic_holder.await.unwrap();
    assert_eq!(st_pic, 200, "{body_pic}");
}

/// The first picture's size as the preview states it, checked against the JPEG itself.
async fn preview_size(addr: SocketAddr, session: &Session, subject: &str) -> (u64, u64) {
    let (status, body) = post_preview(addr, session, subject).await;
    assert_eq!(status, 200, "{body}");
    let picture = &body["pictures"][0];
    let jpeg = BASE64.decode(picture["jpeg"].as_str().unwrap()).unwrap();
    let decoded = image::load_from_memory_with_format(&jpeg, ImageFormat::Jpeg).unwrap();
    let size = (
        picture["width"].as_u64().unwrap(),
        picture["height"].as_u64().unwrap(),
    );
    assert_eq!(size, (decoded.width().into(), decoded.height().into()));
    size
}

/// A JPEG stored as `width` x `height`, shown as its Exif orientation says.
fn jpeg_with_orientation(width: u32, height: u32, orientation: u8) -> Vec<u8> {
    let jpeg = jpeg_rgba(RgbaImage::from_pixel(
        width,
        height,
        Rgba([200, 40, 20, 255]),
    ));
    let mut out = jpeg[..2].to_vec();
    out.extend_from_slice(b"\xff\xe1\x00\x22Exif\0\0II*\0\x08\0\0\0\x01\0");
    out.extend_from_slice(&[
        0x12,
        0x01,
        3,
        0,
        1,
        0,
        0,
        0,
        orientation,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    out.extend_from_slice(&jpeg[2..]);
    out
}

#[sqlx::test]
async fn preview_proportions_follow_the_picture_as_it_is_shown(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let sandbox = test_sandbox(&scratch);
    let replica = site.replica_with(&scratch, ORIGIN, &[]).await;
    let admin = login(replica.admin, "admin").await;
    let workdir = tempfile::tempdir().unwrap();

    for orientation in [5u8, 6, 7, 8] {
        let jpeg = jpeg_with_orientation(400, 100, orientation);
        let link = inspect_and_publish(&site.catalog, &jpeg, "turned", ".jpg", &sandbox).await;
        let subject = site.content_subject(&link).await;
        assert_eq!(
            preview_size(replica.admin, &admin, &subject).await,
            (100, 400),
            "Exif orientation {orientation}"
        );
    }

    let plain = make_mp4(
        workdir.path(),
        "plain.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=0xff0000:s=128x64:r=1:d=1",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    );
    let plain_path = workdir.path().join("plain.mp4");
    assert!(!plain.is_empty());
    for turn in ["90", "270"] {
        let video = make_mp4(
            workdir.path(),
            &format!("turn{turn}.mp4"),
            &[
                "-display_rotation",
                turn,
                "-i",
                plain_path.to_str().unwrap(),
                "-c",
                "copy",
            ],
        );
        let link = inspect_and_publish(&site.catalog, &video, "turned", ".mp4", &sandbox).await;
        // As v0.6.1 stored it: the size before the turn.
        let changed = sqlx::query(
            "UPDATE fhost.generation_facts SET media_width = 128, media_height = 64
             WHERE generation = (SELECT generation FROM fhost.payloads WHERE digest = $1)",
        )
        .bind(sha(&video))
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1);
        let subject = site.content_subject(&link).await;
        assert_eq!(
            preview_size(replica.admin, &admin, &subject).await,
            (192, 384),
            "video turned {turn}"
        );
    }
}

#[sqlx::test]
async fn preview_of_a_pdf_is_its_first_page(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let sandbox = test_sandbox(&scratch);
    let replica = site.replica_with(&scratch, ORIGIN, &[]).await;
    let admin = login(replica.admin, "admin").await;

    let pdf = support::pdf(3, [255, 0, 0]);
    let link = inspect_and_publish(&site.catalog, &pdf, "doc", ".pdf", &sandbox).await;
    let subject = site.content_subject(&link).await;
    let (status, body) = post_preview(replica.admin, &admin, &subject).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["complete"], true);
    let pictures = body["pictures"].as_array().unwrap();
    assert_eq!(pictures.len(), 1);
    assert_eq!(pictures[0]["width"], 1024);
    assert_eq!(pictures[0]["height"], 1024);
    let jpeg = BASE64
        .decode(pictures[0]["jpeg"].as_str().unwrap())
        .unwrap();
    let page = image::load_from_memory_with_format(&jpeg, ImageFormat::Jpeg)
        .unwrap()
        .to_rgb8();
    let middle = page.get_pixel(512, 512);
    assert!(middle[0] > 200 && middle[1] < 50, "{middle:?}");

    let broken = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n";
    let link = inspect_and_publish(&site.catalog, broken, "broken", ".pdf", &sandbox).await;
    let subject = site.content_subject(&link).await;
    let (status, body) = post_preview(replica.admin, &admin, &subject).await;
    assert_eq!(status, 409);
    assert_eq!(body["reason"], "damaged");
}

#[sqlx::test]
async fn preview_shows_the_flagged_moment_of_an_animation(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let sandbox = test_sandbox(&scratch);
    let replica = site.replica_with(&scratch, ORIGIN, &[]).await;
    let admin = login(replica.admin, "admin").await;
    let workdir = tempfile::tempdir().unwrap();

    let gif = make_mp4(
        workdir.path(),
        "flagged.gif",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=0x00ff00:s=64x64:r=1:d=5,drawbox=enable='eq(n,2)':color=red:t=fill",
        ],
    );
    let still = png_rgba(RgbaImage::from_pixel(64, 64, Rgba([200, 40, 20, 255])));
    for (bytes, extension, flagged) in [(&gif, ".gif", 2000_i64), (&still, ".png", 0)] {
        let link = inspect_and_publish(&site.catalog, bytes, "flagged", extension, &sandbox).await;
        sqlx::query(
            "INSERT INTO fhost.media_scores
                 (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
             VALUES ($1, repeat('a', 64), 5, 120, 0.95, 5, ARRAY[$2::bigint], clock_timestamp())",
        )
        .bind(sha(bytes))
        .bind(flagged)
        .execute(&pool)
        .await
        .unwrap();
        let subject = site.content_subject(&link).await;
        let (status, body) = post_preview(replica.admin, &admin, &subject).await;
        assert_eq!(status, 200, "{body}");
        let times: Vec<u64> = body["pictures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["at_ms"].as_u64().unwrap())
            .collect();
        assert_eq!(times, vec![flagged.unsigned_abs()], "{extension}");
    }
}

#[sqlx::test]
async fn preview_out_of_time_before_the_first_picture_is_incomplete_not_damaged(pool: PgPool) {
    let site = Site::new(&pool).await;
    let scratch = site.dir.path().join("scratch");
    let sandbox = test_sandbox(&scratch);
    let video = multi_second_mp4(site.dir.path(), "late.mp4", 3, &[1]);
    let link = inspect_and_publish(&site.catalog, &video, "late", ".mp4", &sandbox).await;
    let (paused_tx, _paused_rx) = mpsc::channel();
    // STATUS_TIMEOUT with no picture before it.
    let sidecar = FakeMediaSidecar::without_pictures(paused_tx, 2);
    let replica = site
        .replica_with(
            &scratch,
            ORIGIN,
            &[("ACCESS_PREVIEW_SOCKET", sidecar.socket.to_str().unwrap())],
        )
        .await;
    let admin = login(replica.admin, "admin").await;
    let subject = site.content_subject(&link).await;
    let (status, body) = post_preview(replica.admin, &admin, &subject).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["complete"], false);
    assert_eq!(body["pictures"].as_array().unwrap().len(), 0);
}
