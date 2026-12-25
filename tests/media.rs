use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    os::unix::io::AsRawFd,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use image::{Delay, DynamicImage, Frame, ImageFormat, Rgba, RgbaImage, codecs::gif::GifEncoder};
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::sleep,
};
use zero_host::{
    catalog::{ByteClass, ByteKind, CanonicalName, Catalog, FileFacts, Limits, Link, MediaFacts},
    media::{
        self, MediaError, PosterCache, Sampled, Sampling,
        sandbox::{self, SandboxConfig, VideoFormat},
    },
    retention::Retention,
    storage::{Scratch, Store},
};

mod support;

/// Raster decodes share process-wide slots, and one test takes them all.
static RASTER_SLOTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct ServerGuard {
    child: Child,
    addr: SocketAddr,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct RawResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

async fn try_send_raw(addr: SocketAddr, req: &[u8]) -> std::io::Result<RawResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(req).await?;
    stream.flush().await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("missing header end in {:?}", String::from_utf8_lossy(&buf)),
            )
        })?;
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing status"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing code"))?
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(RawResponse {
        status,
        headers,
        body: buf[header_end + 4..].to_vec(),
    })
}

async fn send_raw(addr: SocketAddr, req: &[u8]) -> RawResponse {
    try_send_raw(addr, req).await.unwrap()
}

fn db_url_for_pool(base_url: &str, db_name: &str) -> String {
    let (prefix, query) = match base_url.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base_url, None),
    };
    let (authority, _) = prefix
        .rsplit_once('/')
        .expect("DATABASE_URL must contain database path");
    match query {
        Some(q) => format!("{authority}/{db_name}?{q}"),
        None => format!("{authority}/{db_name}"),
    }
}

async fn spawn_server(
    pool: &PgPool,
    data_dir: &Path,
    scratch_dir: &Path,
    extra_env: &[(&str, &str)],
) -> ServerGuard {
    let (public_addr, admin_addr) = support::replica::server_addrs();
    let origin = format!("http://{public_addr}");
    let db_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    let base_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let db_url = db_url_for_pool(&base_url, &db_name);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_0x0"));
    cmd.args([
        "serve",
        "--public-bind",
        &public_addr.to_string(),
        "--admin-bind",
        &admin_addr.to_string(),
        "--public-origin",
        &origin,
        "--storage-backend",
        "local",
        "--storage-root",
        data_dir.to_str().unwrap(),
        "--storage-scratch",
        scratch_dir.to_str().unwrap(),
    ])
    .env_clear()
    .env("DATABASE_URL", db_url)
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
            }
            panic!("0x0 serve exited early with {status}: {err}");
        }
        if let Ok(resp) = try_send_raw(
            admin_addr,
            b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
            && resp.status == 200
        {
            return ServerGuard {
                child,
                addr: public_addr,
            };
        }
        sleep(Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    let mut err = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
    }
    panic!("server did not become ready in time: {err}");
}

async fn upload_multipart(
    addr: SocketAddr,
    filename: &str,
    content_type: &str,
    data: &[u8],
) -> String {
    let boundary = "----zero-media-boundary";
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let req_head = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut req = req_head.into_bytes();
    req.extend_from_slice(&body);
    let resp = send_raw(addr, &req).await;
    assert_eq!(
        resp.status,
        200,
        "upload {filename} failed: {:?}",
        String::from_utf8_lossy(&resp.body)
    );
    String::from_utf8(resp.body).unwrap().trim().to_owned()
}

fn path_of(url: &str) -> String {
    let after_scheme = url.split_once("://").unwrap().1;
    after_scheme[after_scheme.find('/').unwrap()..].to_owned()
}

fn make_raster_bytes(format: ImageFormat, width: u32, height: u32) -> Vec<u8> {
    let img = RgbaImage::from_fn(width, height, |x, y| {
        Rgba([(x * 13) as u8, (y * 17) as u8, 128, 255])
    });
    let dyn_img = DynamicImage::ImageRgba8(img);
    let mut buf = std::io::Cursor::new(Vec::new());
    dyn_img.write_to(&mut buf, format).unwrap();
    buf.into_inner()
}

fn make_video_bytes(ext: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join(format!("sample.{ext}"));
    let status = Command::new("/usr/bin/ffmpeg")
        .args([
            "-v",
            "error",
            "-y",
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=1:size=64x48:rate=10",
        ])
        .args(if ext == "mp4" {
            &[
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
            ][..]
        } else {
            &["-c:v", "libvpx", "-b:v", "120k"][..]
        })
        .arg(&out)
        .status()
        .expect("host ffmpeg required for media integration tests");
    assert!(status.success(), "ffmpeg failed generating {ext} fixture");
    fs::read(&out).unwrap()
}

fn make_oversized_png_header(width: u32, height: u32) -> Vec<u8> {
    // Minimal PNG signature + IHDR chunk declaring huge dimensions (not enough data to decode).
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    out.extend_from_slice(&(ihdr.len() as u32).to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&ihdr);
    // CRC isn't even needed to fail dimension check, or add real CRC via simple table.
    out.extend_from_slice(&crc32(b"IHDR", &ihdr).to_be_bytes());
    let idat: &[u8] = &[0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01];
    out.extend_from_slice(&(idat.len() as u32).to_be_bytes());
    out.extend_from_slice(b"IDAT");
    out.extend_from_slice(idat);
    out.extend_from_slice(&crc32(b"IDAT", idat).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&crc32(b"IEND", &[]).to_be_bytes());
    out
}

fn crc32(kind: &[u8], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in kind.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

async fn scratch_from(bytes: &[u8], root: &Path) -> Scratch {
    Scratch::materialize(
        root,
        stream::iter([Ok(Bytes::copy_from_slice(bytes))]).boxed(),
        sandbox::SIDECAR_DEFAULT_MAX_INPUT,
    )
    .await
    .unwrap()
}

fn format_facts(token: &str) -> FileFacts {
    FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format(token.to_owned()),
        revision: Some(1),
        media: None,
    }
}

#[sqlx::test]
async fn raw_matrix(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    let server = spawn_server(&pool, &data, &scratch, &[]).await;

    let jpeg = make_raster_bytes(ImageFormat::Jpeg, 32, 24);
    let png = make_raster_bytes(ImageFormat::Png, 32, 24);
    let gif = make_raster_bytes(ImageFormat::Gif, 16, 16);
    let webp = make_raster_bytes(ImageFormat::WebP, 20, 20);
    let mp4 = make_video_bytes("mp4");
    let webm = make_video_bytes("webm");

    // 1. Valid matching media matrix (including .jpg/.jpeg, .png/.apng, uppercase extensions).
    let valid_cases: Vec<(&str, &str, &[u8], &str, bool)> = vec![
        ("pic.jpg", "image/jpeg", &jpeg, "image/jpeg", false),
        ("pic.jpeg", "image/jpeg", &jpeg, "image/jpeg", false),
        ("PIC.JPG", "image/jpeg", &jpeg, "image/jpeg", false),
        ("pic.png", "image/png", &png, "image/png", false),
        ("anim.apng", "image/png", &png, "image/png", false),
        ("anim.gif", "image/gif", &gif, "image/gif", false),
        ("pic.webp", "image/webp", &webp, "image/webp", false),
        ("clip.mp4", "video/mp4", &mp4, "video/mp4", true),
        ("CLIP.MP4", "video/mp4", &mp4, "video/mp4", true),
        ("clip.webm", "video/webm", &webm, "video/webm", true),
    ];

    for (name, req_mime, bytes, expected_mime, is_video) in valid_cases {
        let url = upload_multipart(server.addr, name, req_mime, bytes).await;
        let path = path_of(&url);

        // /raw/ serves exact MIME with range support and ETag.
        let raw = send_raw(
            server.addr,
            format!("GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert_eq!(raw.status, 200, "raw GET failed for {name}");
        assert_eq!(raw.header("content-type"), Some(expected_mime), "{name}");
        assert_eq!(raw.header("accept-ranges"), Some("bytes"), "{name}");
        assert_eq!(raw.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(raw.header("referrer-policy"), Some("no-referrer"));
        assert_eq!(raw.header("x-robots-tag"), Some("noindex"));
        assert_eq!(raw.header("cache-control"), Some("no-cache"));
        assert_eq!(raw.body, bytes, "raw body mismatch for {name}");
        let etag = raw
            .header("etag")
            .expect("missing ETag on /raw/")
            .to_owned();

        // Single byte range -> 206.
        let r206 = send_raw(
            server.addr,
            format!(
                "GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(r206.status, 206, "range 206 failed for {name}");
        assert_eq!(r206.body, &bytes[..4]);
        assert_eq!(
            r206.header("content-range"),
            Some(format!("bytes 0-3/{}", bytes.len()).as_str())
        );

        // Unsatisfiable range -> 416.
        let r416 = send_raw(
            server.addr,
            format!(
                "GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes={}-9999999\r\nConnection: close\r\n\r\n",
                bytes.len()
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(r416.status, 416);

        // Multiple ranges -> 200 full body.
        let rmulti = send_raw(
            server.addr,
            format!(
                "GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-1, 2-3\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(rmulti.status, 200);
        assert_eq!(rmulti.body, bytes);

        // If-None-Match -> 304.
        let r304 = send_raw(
            server.addr,
            format!(
                "GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(r304.status, 304);

        // If-Range mismatch -> 200 full body.
        let rif = send_raw(
            server.addr,
            format!(
                "GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-3\r\nIf-Range: \"wrong\"\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(rif.status, 200);
        assert_eq!(rif.body, bytes);

        // Wrong case on lookup spelling stays 404 (case-insensitive matching is ONLY for eligibility).
        if name == "PIC.JPG" || name == "CLIP.MP4" {
            let lowered = path.to_ascii_lowercase();
            let r_wrong_case = send_raw(
                server.addr,
                format!(
                    "GET /raw{lowered} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(r_wrong_case.status, 404, "lookup must stay case-sensitive");
        }

        // Canonical view renders media HTML with strict nonce CSP and no ETag.
        let page = send_raw(
            server.addr,
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert_eq!(page.status, 200, "canonical view failed for {name}");
        assert!(
            page.header("content-type")
                .unwrap()
                .starts_with("text/html")
        );
        assert!(page.header("etag").is_none());
        let csp = page.header("content-security-policy").unwrap();
        assert!(csp.starts_with("default-src 'none'; "));
        assert!(csp.contains("img-src 'self'"));
        assert!(csp.contains("media-src 'self'"));
        let html = String::from_utf8(page.body).unwrap();
        assert!(html.contains(&format!("/raw{path}")));
        assert!(html.contains(&format!("/download{path}")));
        assert!(html.contains("og:title"));

        // Video poster routes work; raster poster routes return 404.
        for thumb_path in [format!("/thumb{path}"), format!("/thumb{path}/poster.jpg")] {
            let thumb = send_raw(
                server.addr,
                format!(
                    "GET {thumb_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            if is_video {
                assert_eq!(thumb.status, 200, "poster failed for {thumb_path}");
                assert_eq!(thumb.header("content-type"), Some("image/jpeg"));
                assert!(thumb.body.starts_with(&[0xFF, 0xD8, 0xFF]));
            } else {
                assert_eq!(
                    thumb.status, 404,
                    "poster should 404 for raster {thumb_path}"
                );
            }
        }
    }

    // 2. Wrong extension, wrong signature, truncated/invalid body, unsafe originals -> /raw/ 404 & attachment canonical!
    let denied_cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("wrong.png", "image/png", jpeg.clone()),
        ("wrong.jpg", "image/jpeg", png.clone()),
        ("wrong.gif", "image/gif", webp.clone()),
        ("wrong.webp", "image/webp", gif.clone()),
        ("wrong.txt", "text/plain", jpeg.clone()),
        ("wrong.webm", "video/webm", mp4.clone()),
        ("wrong.mp4", "video/mp4", webm.clone()),
        ("fake.jpg", "image/jpeg", b"not a jpeg".to_vec()),
        ("fake.png", "image/png", b"not a png".to_vec()),
        ("fake.gif", "image/gif", b"not a gif".to_vec()),
        ("fake.webp", "image/webp", b"not a webp".to_vec()),
        ("fake.mp4", "video/mp4", b"not an mp4".to_vec()),
        ("fake.webm", "video/webm", b"not a webm".to_vec()),
        ("trunc.jpg", "image/jpeg", jpeg[..jpeg.len() / 2].to_vec()),
        ("trunc.png", "image/png", png[..24].to_vec()),
        ("trunc.gif", "image/gif", gif[..12].to_vec()),
        ("trunc.webp", "image/webp", webp[..16].to_vec()),
        ("trunc.mp4", "video/mp4", mp4[..32].to_vec()),
        ("trunc.webm", "video/webm", webm[..32].to_vec()),
        (
            "xss.jpg",
            "image/jpeg",
            b"<html><script>alert(1)</script></html>".to_vec(),
        ),
        (
            "svg.png",
            "image/png",
            b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>".to_vec(),
        ),
        (
            "poly.html",
            "text/html",
            [jpeg.as_slice(), b"<script>alert(1)</script>".as_slice()].concat(),
        ),
    ];

    for (name, mime, bytes) in denied_cases {
        let url = upload_multipart(server.addr, name, mime, &bytes).await;
        let path = path_of(&url);
        let raw = send_raw(
            server.addr,
            format!("GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert_eq!(raw.status, 404, "/raw/ must deny {name}");

        let canon = send_raw(
            server.addr,
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert_eq!(canon.status, 200, "canonical must still serve {name}");
        assert_eq!(
            canon.header("content-type"),
            Some("application/octet-stream"),
            "canonical must fall back to attachment for {name}"
        );
        assert!(
            canon
                .header("content-disposition")
                .unwrap()
                .starts_with("attachment;"),
            "canonical must send attachment disposition for {name}"
        );
    }
}

#[tokio::test]
async fn huge_raster_frame_rejected_before_allocation() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    // 8000 x 6000 = 48_000_000 pixels > 40 MP limit!
    let huge_png = make_oversized_png_header(8000, 6000);
    let mut scratch = scratch_from(&huge_png, dir.path()).await;
    let cfg = SandboxConfig {
        scratch_dir: dir.path().to_path_buf(),
        decode_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_0x0"))),
        ..SandboxConfig::default()
    };
    let err = media::validate_with(&mut scratch, &format_facts("png"), &cfg)
        .await
        .expect_err("48 MP PNG must be rejected");
    assert_eq!(err, MediaError::TooLarge);
}

#[tokio::test]
async fn sandbox_denies_access() {
    let dir = tempfile::tempdir().unwrap();
    let secret_file = dir.path().join("host-secret.txt");
    fs::write(&secret_file, "TOP_SECRET_SENTINEL").unwrap();
    let input_file = dir.path().join("input.bin");
    fs::write(&input_file, b"single-input").unwrap();
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // Open an extra file descriptor > 2 to verify it is NOT inherited by the child.
    let leaked_fd_file = fs::File::open(&secret_file).unwrap();
    let leaked_fd = leaked_fd_file.as_raw_fd();
    assert!(leaked_fd > 2);

    // Clear CLOEXEC on the leaked fd to simulate an accidental parent FD leak.
    unsafe {
        let flags = libc::fcntl(leaked_fd, libc::F_GETFD);
        libc::fcntl(leaked_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }

    // Set a secret env var in the parent process.
    let env_key = "ZERO_HOST_TEST_SECRET_SENTINEL";
    unsafe {
        std::env::set_var(env_key, "MUST_NOT_LEAK");
    }

    let script = format!(
        "set -u; \
         echo \"ENV=$(printenv {env_key} 2>/dev/null || echo ABSENT)\"; \
         echo \"SECRET=$(test -e '{}' && echo VISIBLE || echo HIDDEN)\"; \
         echo \"IN=$(ls /in | tr '\\n' ' ')\"; \
         echo \"FD=$(test -e /proc/self/fd/{leaked_fd} && echo OPEN || echo CLOSED)\"; \
         echo \"NET=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((\"192.0.2.1\", 9)); print(\"OPEN\")' 2>/dev/null || echo DENIED)\"",
        secret_file.display()
    );
    let config = SandboxConfig::default();
    let out = sandbox::run_bwrap_command(
        &config,
        &input_file,
        &out_dir,
        Path::new("/usr/bin/sh"),
        &["-c", &script],
        64 * 1024,
        Duration::from_secs(5),
    )
    .await
    .expect("bwrap sandbox probe should execute");
    unsafe {
        std::env::remove_var(env_key);
    }
    drop(leaked_fd_file);

    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("ENV=ABSENT"), "env leaked: {text}");
    assert!(text.contains("SECRET=HIDDEN"), "host file visible: {text}");
    assert!(
        text.contains("IN=input "),
        "unexpected /in contents: {text}"
    );
    assert!(text.contains("FD=CLOSED"), "extra fd leaked: {text}");
    assert!(text.contains("NET=DENIED"), "network accessible: {text}");
}

#[tokio::test]
async fn timeout_kills_process_tree() {
    let dir = tempfile::tempdir().unwrap();
    let input_file = dir.path().join("input.bin");
    fs::write(&input_file, b"x").unwrap();
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let marker = out_dir.join("grandchild-survived");

    let config = SandboxConfig::default();
    let err = sandbox::run_bwrap_command(
        &config,
        &input_file,
        &out_dir,
        Path::new("/usr/bin/sh"),
        &[
            "-c",
            "(sleep 1; echo alive > /out/grandchild-survived) & wait",
        ],
        64 * 1024,
        Duration::from_millis(200),
    )
    .await
    .expect_err("sleeping process tree must time out");
    assert_eq!(err, MediaError::Timeout);

    sleep(Duration::from_millis(1400)).await;
    assert!(
        !marker.exists(),
        "grandchild survived process-group kill on timeout!"
    );
}

#[tokio::test]
async fn corrupt_probe_output_rejected() {
    let invalid_cases = [
        "not json at all",
        "",
        r#"{"streams":[],"format":{"duration":"1.0"}}"#,
        r#"{"streams":[{"codec_type":"audio","codec_name":"aac"}]}"#,
        r#"{"streams":[{"codec_type":"video","width":0,"height":48}]}"#,
        r#"{"streams":[{"codec_type":"video","width":64,"height":0}]}"#,
        r#"{"streams":[{"codec_type":"video","width":64,"height":48}],"format":{"duration":"-1"}}"#,
        r#"{"streams":[{"codec_type":"video","width":64,"height":48}],"format":{"duration":"NaN"}}"#,
        r#"{"streams":[{"codec_type":"video","width":64,"height":48}],"format":{"duration":"inf"}}"#,
        r#"{"streams":[{"codec_type":"video","width":64,"height":48}],"format":{"duration":"1e30"}}"#,
    ];
    for payload in invalid_cases {
        assert_eq!(
            sandbox::parse_probe_json(payload.as_bytes()),
            Err(MediaError::Invalid),
            "expected MediaError::Invalid for {payload:?}"
        );
    }

    assert_eq!(
        sandbox::parse_probe_json(
            br#"{"streams":[{"codec_type":"video","width":20000,"height":48}]}"#
        ),
        Err(MediaError::TooLarge)
    );
    assert_eq!(
        sandbox::parse_probe_json(
            br#"{"streams":[{"codec_type":"video","width":64,"height":20000}]}"#
        ),
        Err(MediaError::TooLarge)
    );

    let oversized = vec![b' '; media::MAX_PROBE_BYTES + 1];
    assert_eq!(
        sandbox::parse_probe_json(&oversized),
        Err(MediaError::Invalid)
    );

    // Confirm real bwrap sandbox rejects a corrupt probe executed from /in/input (not masked host /tmp).
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("bad-probe.sh");
    fs::write(&input, "#!/bin/sh\nprintf 'not-json'\n").unwrap();
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let res = sandbox::run_bwrap_command(
        &SandboxConfig::default(),
        &input,
        &out_dir,
        Path::new("/usr/bin/sh"),
        &["/in/input"],
        media::MAX_PROBE_BYTES,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(
        sandbox::parse_probe_json(&res.stdout),
        Err(MediaError::Invalid)
    );
}

#[tokio::test]
async fn stdout_overflow_kills_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let input_file = dir.path().join("input.bin");
    fs::write(&input_file, b"x").unwrap();
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let start = Instant::now();
    let err = sandbox::run_bwrap_command(
        &SandboxConfig::default(),
        &input_file,
        &out_dir,
        Path::new("/usr/bin/sh"),
        &["-c", "head -c 4096 /dev/zero; sleep 10"],
        1024,
        Duration::from_secs(10),
    )
    .await
    .expect_err("stdout overflow must fail closed");
    assert_eq!(err, MediaError::TooLarge);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "stdout overflow waited too long ({:?}); process was not killed promptly",
        start.elapsed()
    );
}

#[tokio::test]
async fn playlist_and_secondary_resources_denied() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret.txt");
    fs::write(&secret, "DO_NOT_READ").unwrap();
    let cfg = SandboxConfig::default();

    // HLS playlist / concat manifest / external reference payloads must never probe as video.
    let hls = format!(
        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXTINF:1.0,\nfile://{}\n#EXT-X-ENDLIST\n",
        secret.display()
    );
    let concat = format!("ffconcat version 1.0\nfile 'file://{}'\n", secret.display());

    for (token, format, payload) in [
        ("mp4", VideoFormat::Mp4, hls.as_bytes()),
        ("mp4", VideoFormat::Mp4, concat.as_bytes()),
        ("webm", VideoFormat::Webm, hls.as_bytes()),
        ("webm", VideoFormat::Webm, concat.as_bytes()),
    ] {
        let mut scratch = scratch_from(payload, dir.path()).await;
        let res = sandbox::probe_video(&mut scratch, format, &cfg).await;
        assert!(
            res.is_err(),
            "playlist/concat unexpectedly succeeded for {token}"
        );
    }
}

#[tokio::test]
async fn absent_sandbox_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mp4 = make_video_bytes("mp4");

    // 1. Missing bwrap binary must fail closed (NEVER run ffprobe directly).
    let no_bwrap = SandboxConfig {
        bwrap_bin: PathBuf::from("/nonexistent/bwrap"),
        ..SandboxConfig::default()
    };
    let mut scratch = scratch_from(&mp4, dir.path()).await;
    assert_eq!(
        media::validate_with(&mut scratch, &format_facts("mp4"), &no_bwrap).await,
        Err(MediaError::SandboxUnavailable)
    );

    // 2. Missing MEDIA_SANDBOX_SOCKET must fail closed (NEVER fall back to bwrap or direct ffprobe).
    let no_socket = SandboxConfig {
        socket: Some(dir.path().join("missing.sock")),
        ..SandboxConfig::default()
    };
    let mut scratch2 = scratch_from(&mp4, dir.path()).await;
    assert_eq!(
        media::validate_with(&mut scratch2, &format_facts("mp4"), &no_socket).await,
        Err(MediaError::SandboxUnavailable)
    );
}

#[sqlx::test]
async fn busy_poster_slots_and_stale_cache_revocation(pool: PgPool) {
    let (dir, catalog) = support::catalog(&pool, Limits::default());
    let scratch_root = dir.path().join("scratch");
    fs::create_dir_all(&scratch_root).unwrap();

    let mp4 = make_video_bytes("mp4");
    let mut scratch = scratch_from(&mp4, &scratch_root).await;
    let cfg = SandboxConfig::default();
    let facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("mp4".into()),
        revision: Some(1),
        media: Some(
            media::validate_with(&mut scratch, &format_facts("mp4"), &cfg)
                .await
                .unwrap(),
        ),
    };
    assert!(matches!(facts.media, Some(MediaFacts::Video { .. })));

    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from(mp4))]).boxed())
        .await
        .unwrap();
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    let link: Link = catalog
        .publish_inspected(
            staged,
            CanonicalName::new("clip.mp4", ".mp4"),
            facts,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    let resolved = catalog
        .resolve(&format!("{}{}", link.id, link.extension))
        .await
        .unwrap();

    // 1. Busy poster slots return MediaError::Busy.
    let busy_cache = PosterCache::new(1, 8, 8 * 1024 * 1024);
    let _held = busy_cache.acquire_test_permit().unwrap();
    assert_eq!(
        media::poster_with(&resolved, &catalog, &cfg, &busy_cache, &scratch_root).await,
        Err(MediaError::Busy)
    );
    drop(_held);

    // 2. Cache hit works while authorized, then fails closed when link is restricted or expired.
    let cache = PosterCache::new(2, 8, 8 * 1024 * 1024);
    let first = media::poster_with(&resolved, &catalog, &cfg, &cache, &scratch_root)
        .await
        .unwrap();
    assert!(first.starts_with(&[0xFF, 0xD8, 0xFF]));

    // Second hit with broken sandbox proves it hit cache.
    let broken_cfg = SandboxConfig {
        bwrap_bin: PathBuf::from("/nonexistent/bwrap"),
        ..SandboxConfig::default()
    };
    let hit = media::poster_with(&resolved, &catalog, &broken_cfg, &cache, &scratch_root)
        .await
        .unwrap();
    assert_eq!(hit, first);

    // Restrict the link in DB: cached poster MUST NOT be served!
    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&link.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        media::poster_with(&resolved, &catalog, &broken_cfg, &cache, &scratch_root).await,
        Err(MediaError::Restricted)
    );
}

#[sqlx::test]
async fn sidecar_socket_unavailable_fails_closed_on_upload(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&scratch).unwrap();
    let missing_sock = dir.path().join("no-sidecar.sock");

    let server = spawn_server(
        &pool,
        &data,
        &scratch,
        &[("MEDIA_SANDBOX_SOCKET", missing_sock.to_str().unwrap())],
    )
    .await;

    let mp4 = make_video_bytes("mp4");
    let url = upload_multipart(server.addr, "clip.mp4", "video/mp4", &mp4).await;
    let path = path_of(&url);

    // Must fail closed to attachment-only, NEVER fall back to local bwrap or unsandboxed ffmpeg.
    let raw = send_raw(
        server.addr,
        format!("GET /raw{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert_eq!(raw.status, 404);

    let canon = send_raw(
        server.addr,
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await;
    assert_eq!(canon.status, 200);
    assert_eq!(
        canon.header("content-type"),
        Some("application/octet-stream")
    );
}

#[test]
fn landlock_restricts_unrelated_paths_and_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let job_dir = dir.path().join("job");
    let input = job_dir.join("input");
    let out = job_dir.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(&input, b"job-input-ok").unwrap();

    let canary = dir.path().join("unrelated-canary");
    fs::write(&canary, b"DO_NOT_READ_CANARY").unwrap();

    let sock_path = dir.path().join("sibling.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args([
            "media-landlock-probe",
            "--input",
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--deny",
            canary.to_str().unwrap(),
            "--deny",
            "/etc/passwd",
            "--deny",
            "/tmp",
            "--deny",
            sock_path.to_str().unwrap(),
        ])
        .status()
        .expect("run 0x0 media-landlock-probe");
    assert!(
        status.success(),
        "0x0 media-landlock-probe failed: {status:?}"
    );
}

#[tokio::test]
async fn raster_decode_valid_formats_and_busy_limit() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let scratch_dir = dir.path().join("scratch");
    fs::create_dir_all(&scratch_dir).unwrap();
    let cfg = SandboxConfig {
        scratch_dir: scratch_dir.clone(),
        decode_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_0x0"))),
        ..SandboxConfig::default()
    };

    for (token, fmt, w, h) in [
        ("jpeg", ImageFormat::Jpeg, 32, 24),
        ("png", ImageFormat::Png, 32, 24),
        ("gif", ImageFormat::Gif, 16, 16),
        ("webp", ImageFormat::WebP, 20, 20),
    ] {
        let bytes = make_raster_bytes(fmt, w, h);
        let mut scratch = scratch_from(&bytes, &scratch_dir).await;
        let media = media::validate_with(&mut scratch, &format_facts(token), &cfg)
            .await
            .unwrap_or_else(|e| panic!("valid {token} failed via decode-raster: {e}"));
        assert_eq!(
            media,
            MediaFacts::Image {
                width: w,
                height: h
            }
        );
    }

    // 48 MP PNG rejected as TooLarge by the isolated decode-raster worker.
    let huge_png = make_oversized_png_header(8000, 6000);
    let mut huge_scratch = scratch_from(&huge_png, &scratch_dir).await;
    assert_eq!(
        media::validate_with(&mut huge_scratch, &format_facts("png"), &cfg).await,
        Err(MediaError::TooLarge)
    );

    // Bounded concurrency: 4 slow workers saturate slots, 5th returns MediaError::Busy.
    let worker = dir.path().join("slow-decode-worker.sh");
    fs::write(&worker, "#!/bin/sh\nsleep 0.5\nprintf '1x1\\n'\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let slow_cfg = SandboxConfig {
        scratch_dir: scratch_dir.clone(),
        decode_bin: Some(worker),
        raster_timeout: Duration::from_secs(3),
        ..SandboxConfig::default()
    };
    let png = make_raster_bytes(ImageFormat::Png, 4, 4);
    let mut tasks = Vec::new();
    for _ in 0..media::MAX_CONCURRENT_RASTER_DECODERS {
        let png_clone = png.clone();
        let sr = scratch_dir.clone();
        let c = slow_cfg.clone();
        tasks.push(tokio::spawn(async move {
            let mut s = scratch_from(&png_clone, &sr).await;
            media::validate_with(&mut s, &format_facts("png"), &c).await
        }));
    }
    sleep(Duration::from_millis(120)).await;
    let mut extra = scratch_from(&png, &scratch_dir).await;
    let busy_res = media::validate_with(&mut extra, &format_facts("png"), &slow_cfg).await;
    assert_eq!(busy_res, Err(MediaError::Busy));
    for t in tasks {
        let _ = t.await.unwrap();
    }
}

#[tokio::test]
async fn raster_decode_timeout_kills_worker() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let scratch_dir = dir.path().join("scratch");
    fs::create_dir_all(&scratch_dir).unwrap();
    let token = format!("0x0-raster-timeout-{}", uuid::Uuid::new_v4());
    let worker = dir.path().join(format!("{token}.sh"));
    fs::write(&worker, "#!/bin/sh\nsleep 30\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let cfg = SandboxConfig {
        scratch_dir: scratch_dir.clone(),
        decode_bin: Some(worker),
        raster_timeout: Duration::from_millis(300),
        ..SandboxConfig::default()
    };
    let png = make_raster_bytes(ImageFormat::Png, 8, 8);
    let mut scratch = scratch_from(&png, &scratch_dir).await;

    let validate_task = tokio::spawn(async move {
        media::validate_with(&mut scratch, &format_facts("png"), &cfg).await
    });

    // Find the real spawned worker PID by scanning /proc/<pid>/cmdline for our unique token.
    let mut found_pid: Option<i32> = None;
    let scan_deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < scan_deadline {
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(pid_str) = name.to_str() else {
                    continue;
                };
                let Ok(pid) = pid_str.parse::<i32>() else {
                    continue;
                };
                if let Ok(cmdline) = fs::read(entry.path().join("cmdline"))
                    && cmdline.windows(token.len()).any(|w| w == token.as_bytes())
                {
                    found_pid = Some(pid);
                    break;
                }
            }
        }
        if found_pid.is_some() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let worker_pid = found_pid.expect("did not observe spawned raster worker in /proc");

    let err = validate_task
        .await
        .unwrap()
        .expect_err("slow raster worker must time out");
    assert_eq!(err, MediaError::Timeout);

    // Worker PID must already be killed AND reaped (ESRCH, not a zombie).
    let rc = unsafe { libc::kill(worker_pid, 0) };
    assert_eq!(
        rc, -1,
        "raster worker PID {worker_pid} still alive after timeout"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH),
        "expected ESRCH for reaped raster worker PID {worker_pid}"
    );
}

#[tokio::test]
async fn crafted_mp4_valid_metadata_corrupt_mdat_rejected() {
    let mut mp4 = make_video_bytes("mp4");
    // Locate the `mdat` box and corrupt its video bitstream payload while preserving moov/trak/tkhd/stsd/stsz/stco.
    let mdat_pos = mp4
        .windows(4)
        .position(|w| w == b"mdat")
        .expect("sample MP4 must contain mdat box");
    let box_start = mdat_pos - 4;
    let box_size = u32::from_be_bytes([
        mp4[box_start],
        mp4[box_start + 1],
        mp4[box_start + 2],
        mp4[box_start + 3],
    ]) as usize;
    let payload_start = mdat_pos + 4;
    let payload_end = if box_size == 0 {
        mp4.len()
    } else {
        (box_start + box_size).min(mp4.len())
    };
    assert!(payload_end > payload_start + 16);
    for byte in &mut mp4[payload_start..payload_end] {
        *byte = 0xFF;
    }

    let dir = tempfile::tempdir().unwrap();
    let crafted_path = dir.path().join("crafted.mp4");
    fs::write(&crafted_path, &mp4).unwrap();

    // Prove ffprobe alone WOULD accept this crafted MP4 (valid metadata, corrupt mdat).
    let ffprobe_out = Command::new("/usr/bin/ffprobe")
        .args([
            "-v",
            "error",
            "-protocol_whitelist",
            "file,pipe",
            "-f",
            "mov,mp4,m4a,3gp,3g2,mj2",
            "-enable_drefs",
            "0",
            "-use_absolute_path",
            "0",
            "-show_entries",
            "format=duration:stream=codec_type,width,height,codec_name",
            "-of",
            "json",
            "-i",
            crafted_path.to_str().unwrap(),
        ])
        .output()
        .expect("host ffprobe required");
    assert!(
        ffprobe_out.status.success(),
        "expected ffprobe to exit 0 on crafted MP4"
    );
    assert!(
        sandbox::parse_probe_json(&ffprobe_out.stdout).is_ok(),
        "expected ffprobe JSON alone to look valid: {}",
        String::from_utf8_lossy(&ffprobe_out.stdout)
    );

    // Bounded single-frame decode validation MUST reject it as MediaError::Invalid.
    let mut scratch = scratch_from(&mp4, dir.path()).await;
    let cfg = SandboxConfig::default();
    assert_eq!(
        media::validate_with(&mut scratch, &format_facts("mp4"), &cfg).await,
        Err(MediaError::Invalid)
    );
}

#[tokio::test]
async fn native_bwrap_and_raster_use_config_scratch_dir() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let scratch_parent = dir.path().join("custom-scratch");
    fs::create_dir_all(&scratch_parent).unwrap();
    let missing_scratch = dir.path().join("does-not-exist-scratch");

    let mp4 = make_video_bytes("mp4");
    let png = make_raster_bytes(ImageFormat::Png, 16, 12);

    // 1. Missing config.scratch_dir MUST fail rather than falling back to std::env::temp_dir().
    let bad_cfg = SandboxConfig {
        scratch_dir: missing_scratch,
        decode_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_0x0"))),
        ..SandboxConfig::default()
    };
    let mut s_vid = scratch_from(&mp4, &scratch_parent).await;
    assert_eq!(
        sandbox::probe_video(&mut s_vid, VideoFormat::Mp4, &bad_cfg).await,
        Err(MediaError::Unavailable)
    );
    let mut s_post = scratch_from(&mp4, &scratch_parent).await;
    assert_eq!(
        sandbox::extract_poster(&mut s_post, VideoFormat::Mp4, &bad_cfg).await,
        Err(MediaError::Unavailable)
    );
    let mut s_img = scratch_from(&png, &scratch_parent).await;
    assert_eq!(
        media::validate_with(&mut s_img, &format_facts("png"), &bad_cfg).await,
        Err(MediaError::Unavailable)
    );

    // 2. Valid config.scratch_dir succeeds for probe, poster, and raster decode.
    let ok_cfg = SandboxConfig {
        scratch_dir: scratch_parent.clone(),
        decode_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_0x0"))),
        ..SandboxConfig::default()
    };
    let mut s_vid2 = scratch_from(&mp4, &scratch_parent).await;
    assert!(
        sandbox::probe_video(&mut s_vid2, VideoFormat::Mp4, &ok_cfg)
            .await
            .is_ok()
    );
    let mut s_post2 = scratch_from(&mp4, &scratch_parent).await;
    assert!(
        sandbox::extract_poster(&mut s_post2, VideoFormat::Mp4, &ok_cfg)
            .await
            .unwrap()
            .starts_with(&[0xFF, 0xD8, 0xFF])
    );
    let mut s_img2 = scratch_from(&png, &scratch_parent).await;
    assert_eq!(
        media::validate_with(&mut s_img2, &format_facts("png"), &ok_cfg).await,
        Ok(MediaFacts::Image {
            width: 16,
            height: 12
        })
    );
}

#[sqlx::test]
async fn denial_matrix_poster_and_raw(pool: PgPool) {
    Box::pin(denial_matrix_poster_and_raw_impl(pool)).await;
}

#[inline(never)]
async fn start_media_barrier_s3() -> (
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    zero_host::storage::Store,
    tokio::task::JoinHandle<()>,
) {
    use axum::{
        Router,
        body::Body,
        extract::State,
        http::{HeaderMap, Method, StatusCode},
        response::Response,
        routing::{any, get},
    };
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };
    use tokio::sync::Notify;

    #[derive(Clone, Default)]
    struct MockS3 {
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        head_armed: Arc<AtomicBool>,
        head_entered: Arc<Notify>,
        head_release: Arc<Notify>,
    }

    async fn handle_obj(
        State(mock): State<MockS3>,
        method: Method,
        headers: HeaderMap,
        axum::extract::Path(key): axum::extract::Path<String>,
        body: Bytes,
    ) -> Response {
        match method {
            Method::HEAD => {
                if mock.head_armed.swap(false, Ordering::SeqCst) {
                    mock.head_entered.notify_one();
                    mock.head_release.notified().await;
                }
                match mock.objects.lock().unwrap().get(&key) {
                    Some(d) => Response::builder()
                        .status(StatusCode::OK)
                        .header("content-length", d.len().to_string())
                        .header("etag", "\"mock-etag\"")
                        .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::empty())
                        .unwrap(),
                    None => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap(),
                }
            }
            Method::GET => {
                let objs = mock.objects.lock().unwrap();
                let Some(d) = objs.get(&key) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                if let Some(spec) = headers
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("bytes="))
                {
                    let (a, b) = spec.split_once('-').unwrap();
                    let start: usize = a.parse().unwrap();
                    let end: usize = if b.is_empty() {
                        d.len() - 1
                    } else {
                        b.parse::<usize>().unwrap().min(d.len() - 1)
                    };
                    let slice = d[start..=end].to_vec();
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header("content-range", format!("bytes {start}-{end}/{}", d.len()))
                        .header("content-length", slice.len().to_string())
                        .header("etag", "\"mock-etag\"")
                        .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(slice))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-length", d.len().to_string())
                        .header("etag", "\"mock-etag\"")
                        .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                        .body(Body::from(d.clone()))
                        .unwrap()
                }
            }
            Method::PUT => {
                mock.objects.lock().unwrap().insert(key, body.to_vec());
                Response::builder()
                    .status(StatusCode::OK)
                    .header("etag", "\"mock-etag\"")
                    .body(Body::empty())
                    .unwrap()
            }
            _ => Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Body::empty())
                .unwrap(),
        }
    }

    async fn handle_mp(
        State(mock): State<MockS3>,
        method: Method,
        axum::extract::Path(key): axum::extract::Path<String>,
        axum::extract::RawQuery(query): axum::extract::RawQuery,
        body: Bytes,
    ) -> Response {
        let q = query.unwrap_or_default();
        if method == Method::POST && q.contains("uploads") {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(format!(
                    "<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>{key}</Key><UploadId>u</UploadId></InitiateMultipartUploadResult>"
                )))
                .unwrap();
        }
        if method == Method::POST && q.contains("uploadId=") {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(format!(
                    "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>{key}</Key><ETag>\"mock-etag\"</ETag></CompleteMultipartUploadResult>"
                )))
                .unwrap();
        }
        if method == Method::PUT && q.contains("partNumber=") {
            mock.objects
                .lock()
                .unwrap()
                .entry(key)
                .or_default()
                .extend_from_slice(&body);
            return Response::builder()
                .status(StatusCode::OK)
                .header("etag", "\"mock-etag\"")
                .body(Body::empty())
                .unwrap();
        }
        handle_obj(
            State(mock),
            method,
            HeaderMap::new(),
            axum::extract::Path(key),
            body,
        )
        .await
    }

    let mock = MockS3::default();
    let router = Router::new()
        .route(
            "/{*key}",
            get(handle_obj)
                .head(handle_obj)
                .put(handle_mp)
                .post(handle_mp),
        )
        .fallback(any(|| async { StatusCode::NOT_FOUND }))
        .with_state(mock.clone());
    let (store, handle) = support::s3_endpoint(router).await;
    (
        mock.objects,
        mock.head_entered,
        mock.head_release,
        mock.head_armed,
        store,
        handle,
    )
}

async fn denial_matrix_poster_and_raw_impl(pool: PgPool) {
    use sqlx::postgres::PgPoolOptions;
    use std::sync::atomic::Ordering;
    use zero_host::catalog::Catalog;

    let (objects, head_entered, head_release, head_armed, store, s3_task) =
        Box::pin(start_media_barrier_s3()).await;
    let catalog = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let other_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let scratch_root = dir.path().join("scratch");
    fs::create_dir_all(&scratch_root).unwrap();

    let mp4 = make_video_bytes("mp4");
    let mut scratch = scratch_from(&mp4, &scratch_root).await;
    let cfg = SandboxConfig::default();
    let facts = FileFacts {
        kind: ByteKind::Binary,
        class: ByteClass::Format("mp4".into()),
        revision: Some(1),
        media: Some(
            Box::pin(media::validate_with(
                &mut scratch,
                &format_facts("mp4"),
                &cfg,
            ))
            .await
            .unwrap(),
        ),
    };
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from(mp4))]).boxed())
        .await
        .unwrap();
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    let link = catalog
        .publish_inspected(
            staged,
            CanonicalName::new("clip.mp4", ".mp4"),
            facts,
            Retention::Fixed { days: 7 },
        )
        .await
        .unwrap();
    let resolved = catalog
        .resolve(&format!("{}{}", link.id, link.extension))
        .await
        .unwrap();

    // Two independent poster caches (simulating two replicas).
    let cache_a = PosterCache::new(2, 8, 8 * 1024 * 1024);
    let cache_b = PosterCache::new(2, 8, 8 * 1024 * 1024);
    let p_a = Box::pin(media::poster_with(
        &resolved,
        &catalog,
        &cfg,
        &cache_a,
        &scratch_root,
    ))
    .await
    .unwrap();
    let p_b = Box::pin(media::poster_with(
        &resolved,
        &catalog,
        &cfg,
        &cache_b,
        &scratch_root,
    ))
    .await
    .unwrap();
    assert_eq!(p_a, p_b);

    // Pause HEAD inside verify_resolved during a warm PosterCache hit; restrict via other_pool.
    head_armed.store(true, Ordering::SeqCst);
    let res_clone = resolved.clone();
    let cat_clone = catalog.clone();
    let cfg_clone = cfg.clone();
    let cache_a_clone = cache_a.clone();
    let sr_clone = scratch_root.clone();
    let task = tokio::spawn(async move {
        media::poster_with(
            &res_clone,
            &cat_clone,
            &cfg_clone,
            &cache_a_clone,
            &sr_clone,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), head_entered.notified())
        .await
        .expect("poster verify_resolved HEAD never paused");

    sqlx::query("UPDATE fhost.links SET restricted = true WHERE id = $1")
        .bind(&link.id)
        .execute(&other_pool)
        .await
        .unwrap();
    head_release.notify_one();

    assert_eq!(task.await.unwrap(), Err(MediaError::Restricted));
    assert_eq!(
        media::poster_with(&resolved, &catalog, &cfg, &cache_b, &scratch_root).await,
        Err(MediaError::Restricted)
    );

    // Restore -> works again; expire -> NotFound; remove object -> NotFound.
    sqlx::query("UPDATE fhost.links SET restricted = false WHERE id = $1")
        .bind(&link.id)
        .execute(&other_pool)
        .await
        .unwrap();
    assert!(
        media::poster_with(&resolved, &catalog, &cfg, &cache_b, &scratch_root)
            .await
            .is_ok()
    );

    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(&link.id)
    .execute(&other_pool)
    .await
    .unwrap();
    assert_eq!(
        media::poster_with(&resolved, &catalog, &cfg, &cache_b, &scratch_root).await,
        Err(MediaError::NotFound)
    );

    sqlx::query(
        "UPDATE fhost.links SET expires_at = clock_timestamp() + interval '1 day' WHERE id = $1",
    )
    .bind(&link.id)
    .execute(&other_pool)
    .await
    .unwrap();
    assert!(
        media::poster_with(&resolved, &catalog, &cfg, &cache_b, &scratch_root)
            .await
            .is_ok()
    );
    objects.lock().unwrap().clear();
    assert_eq!(
        media::poster_with(&resolved, &catalog, &cfg, &cache_b, &scratch_root).await,
        Err(MediaError::NotFound)
    );

    s3_task.abort();
}

/// A source that stops sending must not keep a scratch copy alive indefinitely.
#[sqlx::test]
async fn stalled_poster_source_times_out_and_drops_its_copy(pool: PgPool) {
    use axum::{Router, body::Body, http::StatusCode, routing::get};

    let dir = tempfile::tempdir().unwrap();
    let scratch = dir.path().join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    let catalog = Catalog::new(
        pool.clone(),
        Store::local(dir.path()).unwrap(),
        Limits::default(),
    )
    .unwrap();
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from_static(b"video"))]).boxed())
        .await
        .unwrap();
    let link = catalog
        .publish(
            staged,
            CanonicalName::new("clip.mp4", ".mp4"),
            ByteKind::Binary,
            Retention::Fixed { days: 1 },
        )
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO fhost.generation_facts
         (generation, revision, byte_kind, byte_class, media_kind, media_width, media_height, media_duration_ms)
         SELECT generation, 1, 'binary', 'mp4', 'video', 640, 360, 1000 FROM fhost.payloads",
    )
    .execute(&pool)
    .await
    .unwrap();

    let headers = [
        ("content-length", "5"),
        ("content-range", "bytes 0-4/5"),
        ("etag", "\"stall\""),
        ("last-modified", "Wed, 23 Dec 2026 00:00:00 GMT"),
    ];
    let router = Router::new().route(
        "/test-bucket/private/{id}",
        get(move || async move {
            let body = stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"v"))])
                .chain(stream::pending());
            (
                StatusCode::PARTIAL_CONTENT,
                headers,
                Body::from_stream(body),
            )
        })
        .head(move || async move { (StatusCode::OK, [headers[0], headers[2], headers[3]]) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    // No client timeout: the poster path itself has to give up.
    let store = Store::s3(
        object_store::aws::AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name("test-bucket")
            .with_region("us-east-1")
            .with_client_options(object_store::ClientOptions::new().with_timeout_disabled())
            .with_allow_http(true)
            .with_skip_signature(true),
    )
    .unwrap();
    let stalled = Catalog::new(pool.clone(), store, Limits::default()).unwrap();
    let resolved = stalled.resolve(&format!("{}.mp4", link.id)).await.unwrap();

    let cache = PosterCache::new(1, 8, 1024).with_source_deadline(Duration::from_millis(200));
    let config = SandboxConfig::with_socket_and_scratch(None, 1024, scratch.clone());
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        media::poster_with(&resolved, &stalled, &config, &cache, &scratch),
    )
    .await
    .expect("stalled source was never abandoned");
    assert_eq!(result, Err(MediaError::Unavailable));
    assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0);
    assert!(cache.acquire_test_permit().is_ok(), "poster slot released");
    server.abort();
}

#[sqlx::test]
async fn deduplicated_upload_restores_the_media_preview(pool: PgPool) {
    let data_dir = tempfile::tempdir().unwrap();
    let scratch_dir = tempfile::tempdir().unwrap();
    let server = spawn_server(&pool, data_dir.path(), scratch_dir.path(), &[]).await;

    // Either order: the .txt name skips media validation, the .png name passes it.
    for (side, names) in [(1, ["a.txt", "a.png"]), (2, ["b.png", "b.txt"])] {
        let png = make_raster_bytes(ImageFormat::Png, side, side);
        let mut png_path = String::new();
        for name in names {
            let url = upload_multipart(server.addr, name, "image/png", &png).await;
            if name.ends_with(".png") {
                png_path = path_of(&url);
            }
        }
        let raw = send_raw(
            server.addr,
            format!("GET /raw{png_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert_eq!(raw.status, 200, "{names:?}");
        assert_eq!(raw.body, png);
    }
}

// --- Frames for the NSFW scorer ---

fn frames_config(root: &Path) -> SandboxConfig {
    SandboxConfig {
        scratch_dir: root.to_path_buf(),
        decode_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_0x0"))),
        ..SandboxConfig::default()
    }
}

/// Each frame's time and centre pixel.
async fn frames_of(
    token: &str,
    bytes: &[u8],
    (seconds, max_frames): (u32, u32),
    config: &SandboxConfig,
) -> Result<Vec<(u64, [u8; 3])>, MediaError> {
    let mut scratch = scratch_from(bytes, &config.scratch_dir).await;
    let sampling = Sampling {
        seconds,
        max_frames,
    };
    let frames = media::frames(&mut scratch, &format_facts(token), sampling, config).await?;
    Ok(frames
        .iter()
        .map(|sampled| (sampled.at_ms, pixel(sampled, 192, 192)))
        .collect())
}

fn pixel(sampled: &Sampled, x: usize, y: usize) -> [u8; 3] {
    let at = (y * 384 + x) * 3;
    sampled.frame.rgb()[at..at + 3].try_into().unwrap()
}

#[track_caller]
fn assert_colour(found: [u8; 3], wanted: [u8; 3]) {
    assert!(
        (0..3).all(|c| found[c].abs_diff(wanted[c]) <= 12),
        "{found:?} is not {wanted:?}"
    );
}

const RED: [u8; 3] = [255, 0, 0];
const BLUE: [u8; 3] = [0, 0, 255];

/// Blue for ten seconds at `rate`, red from `red_from`.
fn lavfi_media(name: &str, rate: &str, red_from: u32, codec: &[&str]) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join(name);
    let source = format!(
        "color=c=blue:s=64x48:r={rate}:d=10,drawbox=enable='gte(t,{red_from})':color=red:t=fill"
    );
    let status = Command::new("/usr/bin/ffmpeg")
        .args(["-v", "error", "-y", "-f", "lavfi", "-i", &source])
        .args(codec)
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success(), "ffmpeg failed generating {name}");
    fs::read(&out).unwrap()
}

const MP4: &[&str] = &[
    "-c:v",
    "libx264",
    "-pix_fmt",
    "yuv420p",
    "-movflags",
    "+faststart",
];
const WEBM: &[&str] = &["-c:v", "libvpx"];

/// Each frame's delay in milliseconds and its colour.
fn gif_of(side: u32, frames: &[(u32, [u8; 3])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = GifEncoder::new_with_speed(&mut out, 30);
    for &(delay, [r, g, b]) in frames {
        let image = RgbaImage::from_pixel(side, side, Rgba([r, g, b, 255]));
        let delay = Delay::from_numer_denom_ms(delay, 1);
        encoder
            .encode_frame(Frame::from_parts(image, 0, 0, delay))
            .unwrap();
    }
    drop(encoder);
    out
}

/// `delays` in milliseconds; the frames from `red_from` on are red.
fn gif_animation(side: u32, delays: &[u32], red_from: usize) -> Vec<u8> {
    let frames: Vec<_> = delays
        .iter()
        .enumerate()
        .map(|(index, &delay)| (delay, if index < red_from { BLUE } else { RED }))
        .collect();
    gif_of(side, &frames)
}

fn still(format: ImageFormat, image: RgbaImage) -> Vec<u8> {
    let image = DynamicImage::ImageRgba8(image);
    let image = if format == ImageFormat::Jpeg {
        DynamicImage::ImageRgb8(image.into_rgb8())
    } else {
        image
    };
    let mut out = std::io::Cursor::new(Vec::new());
    image.write_to(&mut out, format).unwrap();
    out.into_inner()
}

#[tokio::test]
async fn still_pictures_give_one_frame() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let red = RgbaImage::from_pixel(100, 50, Rgba([255, 0, 0, 255]));
    for (token, format) in [
        ("jpeg", ImageFormat::Jpeg),
        ("png", ImageFormat::Png),
        ("gif", ImageFormat::Gif),
        ("webp", ImageFormat::WebP),
    ] {
        let found = frames_of(token, &still(format, red.clone()), (5, 120), &config)
            .await
            .unwrap_or_else(|e| panic!("{token}: {e}"));
        assert_eq!(found.len(), 1, "{token}");
        assert_eq!(found[0].0, 0);
        assert_colour(found[0].1, RED);
    }

    // Stretched to the square, not cropped, and blended on white.
    let halves = RgbaImage::from_fn(1000, 100, |x, _| {
        Rgba([255, 0, 0, if x < 500 { 0 } else { 128 }])
    });
    let mut scratch = scratch_from(&still(ImageFormat::Png, halves), dir.path()).await;
    let sampling = Sampling {
        seconds: 5,
        max_frames: 1,
    };
    let frames = media::frames(&mut scratch, &format_facts("png"), sampling, &config)
        .await
        .unwrap();
    assert_colour(pixel(&frames[0], 2, 2), [255, 255, 255]);
    assert_colour(pixel(&frames[0], 381, 381), [255, 127, 127]);
}

#[tokio::test]
async fn jpeg_orientation_is_applied() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let image = RgbaImage::from_fn(64, 64, |_, y| {
        let [r, g, b] = if y < 32 { RED } else { BLUE };
        Rgba([r, g, b, 255])
    });
    let jpeg = still(ImageFormat::Jpeg, image);
    // An Exif block holding only orientation 3: upside down.
    let mut turned = jpeg[..2].to_vec();
    turned.extend_from_slice(b"\xff\xe1\x00\x22Exif\0\0II*\0\x08\0\0\0\x01\0");
    turned.extend_from_slice(b"\x12\x01\x03\0\x01\0\0\0\x03\0\0\0\0\0\0\0");
    turned.extend_from_slice(&jpeg[2..]);
    let mut scratch = scratch_from(&turned, dir.path()).await;
    let sampling = Sampling {
        seconds: 5,
        max_frames: 1,
    };
    let config = frames_config(dir.path());
    let frames = media::frames(&mut scratch, &format_facts("jpeg"), sampling, &config)
        .await
        .unwrap();
    assert_colour(pixel(&frames[0], 192, 10), BLUE);
    assert_colour(pixel(&frames[0], 192, 373), RED);
}

fn times(found: &[(u64, [u8; 3])]) -> Vec<u64> {
    found.iter().map(|(at, _)| *at).collect()
}

#[track_caller]
fn assert_sees_red(found: Result<Vec<(u64, [u8; 3])>, MediaError>) {
    let found = found.unwrap();
    assert!(
        found.iter().any(|(_, c)| c[0] > 200 && c[2] < 60),
        "the red part was not sampled: {found:?}"
    );
}

#[tokio::test]
async fn animations_are_sampled_from_their_pictures() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let animations = [
        ("gif", gif_animation(32, &[1000; 10], 8)),
        ("png", lavfi_media("a.apng", "1", 8, &["-f", "apng"])),
        (
            "webp",
            lavfi_media(
                "a.webp",
                "1",
                8,
                &["-c:v", "libwebp_anim", "-lossless", "1"],
            ),
        ),
    ];
    for (token, bytes) in &animations {
        let found = frames_of(token, bytes, (2, 5), &config)
            .await
            .unwrap_or_else(|e| panic!("{token}: {e}"));
        // libwebp joins equal frames, so two pictures are all it has.
        assert!((2..=5).contains(&found.len()), "{token}: {found:?}");
        assert_eq!(found[0].0, 0, "{token}");
        assert_colour(found[0].1, BLUE);
        assert_colour(found[found.len() - 1].1, RED);
    }
    // Every two seconds and the last, thinned evenly with both ends kept.
    let found = frames_of("gif", &animations[0].1, (2, 5), &config).await;
    assert_eq!(times(&found.unwrap()), [0, 2000, 4000, 6000, 9000]);
    let found = frames_of("gif", &animations[0].1, (1, 3), &config).await;
    assert_eq!(times(&found.unwrap()), [0, 4000, 9000]);

    // A long-held picture is given once.
    let held = gif_animation(32, &[60_000, 1000], 1);
    let found = frames_of("gif", &held, (5, 120), &config).await.unwrap();
    assert_eq!(times(&found), [0, 60_000]);

    // No delay is shown for 100 ms, as browsers do, so the last frames count.
    let hurried = gif_animation(8, &[0; 100], 90);
    let found = frames_of("gif", &hurried, (1, 120), &config).await.unwrap();
    assert_eq!(found.len(), 11);
    assert_colour(found[10].1, RED);

    // However short, a first, a middle and a last picture.
    let mut short = vec![(100, BLUE)];
    short.extend([(100, RED); 20]);
    let found = frames_of("gif", &gif_of(8, &short), (5, 120), &config)
        .await
        .unwrap();
    assert_eq!(times(&found), [0, 1000, 2000]);
    assert_colour(found[0].1, BLUE);
    assert_colour(found[1].1, RED);
}

#[tokio::test]
async fn long_held_pictures_do_not_crowd_out_an_animation() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    // One blue second, a minute of red, then hours of blue.
    let mut frames = vec![(1000, BLUE)];
    frames.extend([(1000, RED); 60]);
    frames.extend([(655_000, BLUE); 100]);
    let gif = gif_of(8, &frames);
    let found = frames_of("gif", &gif, (5, 120), &frames_config(dir.path())).await;
    let found = found.unwrap();
    let red = found.iter().filter(|f| f.1[0] > 200).count();
    assert!(red >= 11, "{red} of {}", found.len());
    // The times stay the true ones.
    assert!(found.last().unwrap().0 > 60_000_000);
}

/// A PNG's chunks as (kind, data).
fn png_chunks(png: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut rest = &png[8..];
    let mut chunks = Vec::new();
    while rest.len() >= 12 {
        let length = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        chunks.push((&rest[4..8], &rest[8..8 + length]));
        rest = &rest[12 + length..];
    }
    chunks
}

/// An APNG whose default picture is red and no part of its one-frame blue animation.
fn apng_with_a_hidden_default() -> Vec<u8> {
    let solid = |[r, g, b]: [u8; 3]| {
        still(
            ImageFormat::Png,
            RgbaImage::from_pixel(32, 32, Rgba([r, g, b, 255])),
        )
    };
    let (red, blue) = (solid(RED), solid(BLUE));
    let mut out = red[..8].to_vec();
    let mut push = |kind: &[u8], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32(kind, data).to_be_bytes());
    };
    for (kind, data) in png_chunks(&red) {
        if kind == b"IHDR" {
            push(kind, data);
            // One frame, played for ever.
            push(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]);
        } else if kind == b"IDAT" {
            push(kind, data);
        }
    }
    // Frame control: sequence 0, 32x32 at 0,0, one second.
    let mut control = [0u8; 26];
    control[7] = 32;
    control[11] = 32;
    control[21] = 1;
    control[23] = 1;
    push(b"fcTL", &control);
    let data: Vec<u8> = png_chunks(&blue)
        .into_iter()
        .filter(|(kind, _)| *kind == b"IDAT")
        .flat_map(|(_, data)| data.to_vec())
        .collect();
    push(b"fdAT", &[&1u32.to_be_bytes()[..], &data].concat());
    push(b"IEND", &[]);
    out
}

#[tokio::test]
async fn an_apngs_hidden_default_picture_is_scored_first() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let apng = apng_with_a_hidden_default();
    let found = frames_of("png", &apng, (5, 120), &config).await.unwrap();
    assert_eq!(times(&found), [0, 0]);
    assert_colour(found[0].1, RED);
    assert_colour(found[1].1, BLUE);
    // Within the limit, and ahead of the animation.
    let found = frames_of("png", &apng, (5, 1), &config).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_colour(found[0].1, RED);
}

#[tokio::test]
async fn videos_are_sampled_from_their_pictures() {
    let dir = tempfile::tempdir().unwrap();
    let _raster = RASTER_SLOTS.lock().await;
    let config = frames_config(dir.path());
    for (token, codec) in [("mp4", MP4), ("webm", WEBM)] {
        let video = lavfi_media(&format!("a.{token}"), "10", 6, codec);
        let found = frames_of(token, &video, (2, 10), &config)
            .await
            .unwrap_or_else(|e| panic!("{token}: {e}"));
        assert_eq!(times(&found), [0, 2000, 4000, 6000, 8000, 9900], "{token}");
        for (at, colour) in found {
            assert_colour(colour, if at < 6000 { BLUE } else { RED });
        }
        let found = frames_of(token, &video, (1, 3), &config).await.unwrap();
        assert_eq!(times(&found), [0, 5000, 9900], "{token}");
    }
}

/// Runs ffmpeg with `args` and returns the file `name` that they make.
fn encode(name: &str, args: &[&str]) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let status = Command::new("/usr/bin/ffmpeg")
        .current_dir(dir.path())
        .args(["-v", "error", "-y"])
        .args(args)
        .arg(name)
        .status()
        .unwrap();
    assert!(status.success(), "ffmpeg failed generating {name}");
    fs::read(dir.path().join(name)).unwrap()
}

/// Where `pattern` first is.
fn find(bytes: &[u8], pattern: &[u8]) -> usize {
    bytes
        .windows(pattern.len())
        .position(|w| w == pattern)
        .unwrap()
}

/// Overwrites the Duration of a WebM that ffmpeg wrote, in milliseconds.
fn declare_duration(mut webm: Vec<u8>, millis: f64) -> Vec<u8> {
    let at = find(&webm, &[0x44, 0x89, 0x88]);
    webm[at + 3..at + 11].copy_from_slice(&millis.to_be_bytes());
    webm
}

#[tokio::test]
async fn a_second_video_stream_cannot_hide_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let _raster = RASTER_SLOTS.lock().await;
    let config = frames_config(dir.path());
    let two = [
        "-f",
        "lavfi",
        "-i",
        "color=c=blue:s=64x48:r=10:d=2",
        "-f",
        "lavfi",
        "-i",
        "color=c=red:s=64x48:r=10:d=2",
        "-map",
        "0",
        "-map",
        "1",
    ];
    for (token, codecs) in [
        ("mp4", &["-c:v:0", "mpeg4", "-c:v:1", "libx264"][..]),
        ("webm", &["-c:v", "libvpx"][..]),
    ] {
        let video = encode(&format!("two.{token}"), &[&two[..], codecs].concat());
        assert_eq!(
            frames_of(token, &video, (5, 120), &config).await,
            Err(MediaError::Unsupported),
            "{token}"
        );
    }

    // A chapter reference makes ffmpeg call the second stream a thumbnail of the first.
    let mut video = encode("two.mp4", &[&two[..], &["-c:v", "libx264"]].concat());
    let moov = find(&video, b"moov") - 4;
    let trak = find(&video, b"trak") - 4;
    let reference = b"\0\0\0\x14tref\0\0\0\x0cchap\0\0\0\x02";
    video.splice(trak + 8..trak + 8, reference.iter().copied());
    for at in [trak, moov] {
        let size = u32::from_be_bytes(video[at..at + 4].try_into().unwrap());
        video[at..at + 4].copy_from_slice(&(size + 20).to_be_bytes());
    }
    assert_eq!(
        frames_of("mp4", &video, (5, 120), &config).await,
        Err(MediaError::Unsupported)
    );

    // Cover art is no video stream.
    let cover = dir.path().join("cover.png");
    fs::write(&cover, make_raster_bytes(ImageFormat::Png, 16, 16)).unwrap();
    let plain = dir.path().join("plain.mp4");
    fs::write(&plain, lavfi_media("p.mp4", "10", 8, MP4)).unwrap();
    let covered = encode(
        "covered.mp4",
        &[
            "-i",
            plain.to_str().unwrap(),
            "-i",
            cover.to_str().unwrap(),
            "-map",
            "0",
            "-map",
            "1",
            "-c",
            "copy",
            "-disposition:v:1",
            "attached_pic",
        ],
    );
    let found = frames_of("mp4", &covered, (2, 120), &config).await.unwrap();
    assert_eq!(times(&found), [0, 2000, 4000, 6000, 8000, 9900]);
}

/// Every index and length in a file is the uploader's word.
#[tokio::test]
async fn forged_lengths_and_indexes_hide_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let _raster = RASTER_SLOTS.lock().await;
    let config = frames_config(dir.path());
    let every = (2, 120);

    for millis in [1.0, 1000.0] {
        let webm = declare_duration(lavfi_media("d.webm", "10", 8, WEBM), millis);
        assert_sees_red(frames_of("webm", &webm, every, &config).await);
    }

    // An edit list that shows only the first second.
    let mut mp4 = lavfi_media("e.mp4", "10", 8, MP4);
    let elst = find(&mp4, b"elst");
    assert_eq!(mp4[elst + 4..elst + 12], [0, 0, 0, 0, 0, 0, 0, 1]);
    mp4[elst + 12..elst + 16].copy_from_slice(&1000u32.to_be_bytes());
    assert_sees_red(frames_of("mp4", &mp4, every, &config).await);

    // A segment index whose fourth entry swallows the rest of the file in no time.
    let mut mp4 = lavfi_media(
        "s.mp4",
        "10",
        8,
        &[
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-g",
            "10",
            "-movflags",
            "+frag_keyframe+empty_moov+default_base_moof+global_sidx",
        ],
    );
    let entries = find(&mp4, b"sidx") + 36;
    let count = usize::from(u16::from_be_bytes(
        mp4[entries - 2..entries].try_into().unwrap(),
    ));
    assert_eq!(count, 10);
    let size =
        |mp4: &[u8], k: usize| u32::from_be_bytes(mp4[entries + 12 * k..][..4].try_into().unwrap());
    let rest: u32 = (3..count).map(|k| size(&mp4, k)).sum();
    mp4[entries + 36..entries + 40].copy_from_slice(&rest.to_be_bytes());
    mp4[entries + 48..entries + 12 * count].fill(0);
    assert_sees_red(frames_of("mp4", &mp4, every, &config).await);

    // Cues that lead every later seek to the end of the file, with a length to match.
    let mut webm = lavfi_media(
        "c.webm",
        "10",
        8,
        &["-c:v", "libvpx", "-g", "10", "-cluster_time_limit", "900"],
    );
    let segment = find(&webm, &[0x18, 0x53, 0x80, 0x67]) + 12;
    let cues = webm
        .windows(4)
        .rposition(|w| w == [0x1c, 0x53, 0xbb, 0x6b])
        .unwrap();
    let past = (webm.len() - 2 - segment) as u64;
    let (mut seen, mut moved) = (0, 0);
    for at in cues..webm.len() - 6 {
        let width = usize::from(webm[at + 1] & 0x7f);
        if webm[at] != 0xf1 || !(1..=4).contains(&width) {
            continue;
        }
        let position = webm[at + 2..at + 2 + width]
            .iter()
            .fold(0, |n, &b| n << 8 | usize::from(b));
        if webm.get(segment + position..segment + position + 4) != Some(&[0x1f, 0x43, 0xb6, 0x75]) {
            continue;
        }
        seen += 1;
        if seen > 4 && width > 1 {
            webm[at + 2..at + 2 + width].copy_from_slice(&past.to_be_bytes()[8 - width..]);
            moved += 1;
        }
    }
    assert!(moved >= 4, "{moved} of {seen} cues");
    let webm = declare_duration(webm, 4000.0);
    assert_sees_red(frames_of("webm", &webm, every, &config).await);
}

/// H.264 may call any picture a point to start decoding from. A decoder that starts there
/// lacks what the picture refers to and shows grey; a player that came from the start does not.
#[tokio::test]
async fn forged_recovery_points_hide_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let _raster = RASTER_SLOTS.lock().await;
    let annex_b = lavfi_media(
        "r.h264",
        "10",
        8,
        &[
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-bf",
            "0",
            "-g",
            "1000",
            "-bsf:v",
            "h264_mp4toannexb",
        ],
    );
    // A recovery-point SEI ahead of every P slice.
    let mut forged = Vec::new();
    for (at, &byte) in annex_b.iter().enumerate() {
        if annex_b[at..].starts_with(&[0, 0, 1]) && annex_b[at + 3] & 0x1f == 1 {
            forged.extend_from_slice(&[0, 0, 1, 6, 6, 1, 0x84, 0x80]);
        }
        forged.push(byte);
    }
    let input = dir.path().join("forged.h264");
    fs::write(&input, forged).unwrap();
    let mp4 = encode(
        "forged.mp4",
        &["-r", "10", "-i", input.to_str().unwrap(), "-c", "copy"],
    );
    let found = frames_of("mp4", &mp4, (2, 120), &frames_config(dir.path())).await;
    for (at, colour) in found.unwrap() {
        assert_colour(colour, if at < 8000 { BLUE } else { RED });
    }
}

#[tokio::test]
async fn one_late_picture_does_not_stretch_a_video() {
    let dir = tempfile::tempdir().unwrap();
    let _raster = RASTER_SLOTS.lock().await;
    // A minute with red in its second half, then one picture at ten hours.
    let mp4 = encode(
        "late.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=64x48:r=10:d=60.1,drawbox=enable='between(t,30,59.9)':color=red:t=fill",
            "-vf",
            "setpts='if(eq(N,600),36000/TB,PTS)'",
            "-fps_mode",
            "passthrough",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    );
    let found = frames_of("mp4", &mp4, (5, 120), &frames_config(dir.path())).await;
    let found = found.unwrap();
    assert_eq!(found.len(), 13, "{found:?}");
    assert_eq!(found[12].0, 36_000_000);
    assert_colour(found[6].1, RED);
}

#[tokio::test]
async fn unusual_but_honest_videos_are_sampled() {
    let dir = tempfile::tempdir().unwrap();
    let _raster = RASTER_SLOTS.lock().await;
    let config = frames_config(dir.path());

    for (token, codec) in [("mp4", MP4), ("webm", WEBM)] {
        let one = lavfi_media(
            &format!("one.{token}"),
            "10",
            6,
            &[codec, &["-frames:v", "1"]].concat(),
        );
        let found = frames_of(token, &one, (5, 120), &config).await.unwrap();
        assert_eq!(times(&found), [0], "{token}");

        // A picture every ten seconds.
        let slides = lavfi_media(&format!("slow.{token}"), "1/10", 8, codec);
        let found = frames_of(token, &slides, (5, 120), &config).await;
        assert_eq!(times(&found.unwrap()), [0], "{token}: one picture");
        let slides = encode(
            &format!("slides.{token}"),
            &[
                &[
                    "-f",
                    "lavfi",
                    "-i",
                    "color=c=blue:s=64x48:r=1/10:d=60,drawbox=enable='gte(t,50)':color=red:t=fill",
                ],
                codec,
            ]
            .concat(),
        );
        let found = frames_of(token, &slides, (5, 120), &config).await;
        let found = found.unwrap();
        assert_eq!(
            times(&found),
            [0, 10_000, 20_000, 30_000, 40_000, 50_000],
            "{token}"
        );
        assert_colour(found[5].1, RED);
    }

    // Sound that outlasts the picture.
    let long_sound = encode(
        "sound.webm",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=64x48:r=10:d=4",
            "-f",
            "lavfi",
            "-i",
            "sine=duration=12",
            "-c:v",
            "libvpx",
            "-c:a",
            "libopus",
        ],
    );
    let found = frames_of("webm", &long_sound, (2, 120), &config).await;
    assert_eq!(times(&found.unwrap()), [0, 2000, 3900]);

    // No length at all, and more than ten minutes of it.
    let unknown = Command::new("/usr/bin/ffmpeg")
        .args(["-v", "error", "-f", "lavfi", "-i"])
        .arg("color=c=blue:s=64x48:r=1:d=700,drawbox=enable='gte(t,690)':color=red:t=fill")
        .args(["-c:v", "libvpx", "-f", "webm", "pipe:1"])
        .output()
        .unwrap();
    assert!(unknown.status.success());
    let found = frames_of("webm", &unknown.stdout, (5, 120), &config).await;
    let found = found.unwrap();
    assert_eq!(found.len(), 120);
    assert_eq!((found[0].0, found[119].0), (0, 699_000));
    assert_colour(found[119].1, RED);

    // Pictures that change size on the way, as screen recordings do.
    let mut list = String::new();
    for (name, size, colour) in [("a", "64x48", "blue"), ("b", "128x96", "red")] {
        let part = dir.path().join(format!("{name}.webm"));
        let source = format!("color=c={colour}:s={size}:r=10:d=2");
        fs::write(
            &part,
            encode(
                "part.webm",
                &["-f", "lavfi", "-i", &source, "-c:v", "libvpx"],
            ),
        )
        .unwrap();
        list += &format!("file '{}'\n", part.display());
    }
    let parts = dir.path().join("list.txt");
    fs::write(&parts, list).unwrap();
    let resized = encode(
        "resized.webm",
        &[
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            parts.to_str().unwrap(),
            "-c",
            "copy",
        ],
    );
    let found = frames_of("webm", &resized, (1, 120), &config)
        .await
        .unwrap();
    assert_eq!(times(&found), [0, 1000, 2000, 3000, 3900]);
    assert_colour(found[1].1, BLUE);
    assert_colour(found[4].1, RED);

    // However short, a first, a middle and a last picture.
    let short = encode(
        "short.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=64x48:r=10:d=2,drawbox=enable='gte(t,0.1)':color=red:t=fill",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
        ],
    );
    let found = frames_of("mp4", &short, (60, 120), &config).await.unwrap();
    assert_eq!(times(&found), [0, 1000, 1900]);
    assert_colour(found[1].1, RED);
}

#[tokio::test]
async fn frames_of_broken_or_oversized_media_are_refused() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let every = (2, 10);

    let animation = gif_animation(32, &[1000; 10], 8);
    let picture = make_raster_bytes(ImageFormat::Png, 64, 64);
    let mp4 = lavfi_media("t.mp4", "10", 6, MP4);
    let webm = lavfi_media("t.webm", "10", 6, WEBM);
    for (token, bytes) in [
        ("gif", &animation),
        ("png", &picture),
        ("mp4", &mp4),
        ("webm", &webm),
    ] {
        assert_eq!(
            frames_of(token, &bytes[..bytes.len() / 2], every, &config).await,
            Err(MediaError::Invalid),
            "truncated {token}"
        );
        assert_eq!(
            frames_of(token, b"not media at all", every, &config).await,
            Err(MediaError::Invalid),
            "{token}"
        );
        let small = SandboxConfig {
            max_input_bytes: 16,
            ..config.clone()
        };
        assert_eq!(
            frames_of(token, bytes, every, &small).await,
            Err(MediaError::TooLarge),
            "{token}"
        );
        let hurried = SandboxConfig {
            frames_timeout: Duration::from_millis(1),
            ..config.clone()
        };
        assert_eq!(
            frames_of(token, bytes, every, &hurried).await,
            Err(MediaError::Timeout),
            "{token}"
        );
    }

    assert_eq!(
        frames_of(
            "png",
            &make_oversized_png_header(8000, 6000),
            every,
            &config
        )
        .await,
        Err(MediaError::TooLarge)
    );
    // The time limit covers the whole animation, however many frames it has.
    let endless = lavfi_media("big.gif", "20", 8, &["-vf", "scale=1500:1500", "-f", "gif"]);
    let limited = SandboxConfig {
        frames_timeout: Duration::from_millis(500),
        ..config.clone()
    };
    assert_eq!(
        frames_of("gif", &endless, every, &limited).await,
        Err(MediaError::Timeout)
    );

    for sampling in [(0, 10), (5, 0), (5, 601)] {
        assert_eq!(
            frames_of("png", &picture, sampling, &config).await,
            Err(MediaError::Unsupported)
        );
    }
    assert_eq!(
        frames_of("pdf", &picture, every, &config).await,
        Err(MediaError::Unsupported)
    );
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[tokio::test]
async fn frame_jobs_leave_the_validation_slots_alone() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let png = make_raster_bytes(ImageFormat::Png, 4, 4);
    let with = |worker: PathBuf| SandboxConfig {
        decode_bin: Some(worker),
        ..frames_config(dir.path())
    };
    let framing = with(script(dir.path(), "frames.sh", "sleep 2"));
    let validating = with(script(
        dir.path(),
        "validate.sh",
        "sleep 0.5; printf '1x1\\n'",
    ));

    let job = {
        let (png, config) = (png.clone(), framing.clone());
        tokio::spawn(async move { frames_of("png", &png, (5, 1), &config).await })
    };
    sleep(Duration::from_millis(150)).await;
    // One frame job at a time by default.
    assert_eq!(
        frames_of("png", &png, (5, 1), &framing).await,
        Err(MediaError::Busy)
    );
    let mut uploads = Vec::new();
    for _ in 0..media::MAX_CONCURRENT_RASTER_DECODERS {
        let (png, config) = (png.clone(), validating.clone());
        uploads.push(tokio::spawn(async move {
            let mut scratch = scratch_from(&png, &config.scratch_dir).await;
            media::validate_with(&mut scratch, &format_facts("png"), &config).await
        }));
    }
    for upload in uploads {
        assert!(upload.await.unwrap().is_ok());
    }
    assert_eq!(job.await.unwrap(), Err(MediaError::Invalid));
}

/// `tests/media-sandbox.sh` runs this against the real container.
#[tokio::test]
#[ignore = "needs MEDIA_FRAMES_SOCKET"]
async fn frames_from_a_running_sidecar() {
    let socket = std::env::var_os("MEDIA_FRAMES_SOCKET").expect("MEDIA_FRAMES_SOCKET");
    let dir = tempfile::tempdir().unwrap();
    let config = SandboxConfig {
        socket: Some(socket.into()),
        ..frames_config(dir.path())
    };
    for (token, codec) in [("mp4", MP4), ("webm", WEBM)] {
        let video = lavfi_media(&format!("a.{token}"), "10", 6, codec);
        let found = frames_of(token, &video, (2, 10), &config).await.unwrap();
        assert_eq!(found.len(), 6, "{token}");
        assert_colour(found[5].1, RED);
        assert_eq!(
            frames_of(token, &video[..video.len() / 2], (2, 10), &config).await,
            Err(MediaError::Invalid)
        );
    }
    let slides = lavfi_media("slow.mp4", "1/2", 8, MP4);
    let found = frames_of("mp4", &slides, (3, 10), &config).await.unwrap();
    assert_eq!(times(&found), [0, 4000, 8000]);
    let understated = declare_duration(lavfi_media("s.webm", "10", 8, WEBM), 1.0);
    assert_sees_red(frames_of("webm", &understated, (2, 120), &config).await);

    // The largest answers: 120 and 600 frames of a 720p video.
    let dir = tempfile::tempdir().unwrap();
    let long = dir.path().join("long.mp4");
    let status = Command::new("/usr/bin/ffmpeg")
        .args([
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=s=1280x720:r=25:d=600",
        ])
        .args([
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-g",
            "250",
            "-b:v",
            "1200k",
        ])
        .args(["-pix_fmt", "yuv420p", "-movflags", "+faststart"])
        .arg(&long)
        .status()
        .unwrap();
    assert!(status.success());
    let long = fs::read(long).unwrap();
    let patient = SandboxConfig {
        frames_timeout: Duration::from_secs(600),
        ..config
    };
    for (seconds, max_frames) in [(5, 120), (1, 600)] {
        let started = Instant::now();
        let found = frames_of("mp4", &long, (seconds, max_frames), &patient)
            .await
            .unwrap();
        assert_eq!(found.len(), max_frames as usize);
        println!(
            "{max_frames} frames of {} bytes of 720p: {:?}",
            long.len(),
            started.elapsed()
        );
    }
}
