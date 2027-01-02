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
        self, Background, MediaError, Pick, Pictures, PosterCache, Sampled, Sampling,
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
    let valid_cases: Vec<(&str, &str, &[u8], &str)> = vec![
        ("pic.jpg", "image/jpeg", &jpeg, "image/jpeg"),
        ("pic.jpeg", "image/jpeg", &jpeg, "image/jpeg"),
        ("PIC.JPG", "image/jpeg", &jpeg, "image/jpeg"),
        ("pic.png", "image/png", &png, "image/png"),
        ("anim.apng", "image/png", &png, "image/png"),
        ("anim.gif", "image/gif", &gif, "image/gif"),
        ("pic.webp", "image/webp", &webp, "image/webp"),
        ("clip.mp4", "video/mp4", &mp4, "video/mp4"),
        ("CLIP.MP4", "video/mp4", &mp4, "video/mp4"),
        ("clip.webm", "video/webm", &webm, "video/webm"),
    ];

    for (name, req_mime, bytes, expected_mime) in valid_cases {
        let url = upload_multipart(server.addr, name, req_mime, bytes).await;
        let path = support::replica::long_path(server.addr, &url).await;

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

        // Poster routes work for videos and pictures.
        for thumb_path in [format!("/thumb{path}"), format!("/thumb{path}/poster.jpg")] {
            let thumb = send_raw(
                server.addr,
                format!(
                    "GET {thumb_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(thumb.status, 200, "poster failed for {thumb_path}");
            assert_eq!(thumb.header("content-type"), Some("image/jpeg"));
            assert!(thumb.body.starts_with(&[0xFF, 0xD8, 0xFF]));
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
        let path = support::replica::long_path(server.addr, &url).await;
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
    let path = support::replica::long_path(server.addr, &url).await;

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

    // The pictures mode reports the same refusal, not a damaged file.
    let pick = media::Pick::At(vec![0]);
    assert_eq!(
        media::pictures(&mut huge_scratch, &format_facts("png"), pick, &cfg)
            .await
            .err(),
        Some(MediaError::TooLarge)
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
                png_path = support::replica::long_path(server.addr, &url).await;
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

    // Stretched to the square, not cropped, and blended on white, then on black.
    let halves = RgbaImage::from_fn(1000, 100, |x, _| {
        Rgba([255, 0, 0, if x < 500 { 0 } else { 128 }])
    });
    let mut scratch = scratch_from(&still(ImageFormat::Png, halves), dir.path()).await;
    let sampling = Sampling {
        seconds: 5,
        max_frames: 4,
    };
    let frames = media::frames(&mut scratch, &format_facts("png"), sampling, &config)
        .await
        .unwrap();
    assert_eq!(frames.iter().map(|f| f.at_ms).collect::<Vec<_>>(), [0, 0]);
    assert_colour(pixel(&frames[0], 2, 2), [255, 255, 255]);
    assert_colour(pixel(&frames[0], 381, 381), [255, 127, 127]);
    assert_colour(pixel(&frames[1], 2, 2), [0, 0, 0]);
    assert_colour(pixel(&frames[1], 381, 381), [128, 0, 0]);
}

/// White above, clear below.
fn half_clear(format: ImageFormat) -> Vec<u8> {
    let image = RgbaImage::from_fn(64, 64, |_, y| {
        Rgba([255, 255, 255, if y < 32 { 255 } else { 0 }])
    });
    still(format, image)
}

#[tokio::test]
async fn transparent_pictures_are_taken_on_white_and_on_black() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    for (token, format) in [("png", ImageFormat::Png), ("webp", ImageFormat::WebP)] {
        let mut scratch = scratch_from(&half_clear(format), dir.path()).await;
        let sampling = Sampling {
            seconds: 5,
            max_frames: 4,
        };
        let frames = media::frames(&mut scratch, &format_facts(token), sampling, &config)
            .await
            .unwrap_or_else(|e| panic!("{token}: {e}"));
        assert_eq!(frames.len(), 2, "{token}");
        assert_colour(pixel(&frames[0], 192, 373), [255, 255, 255]);
        assert_colour(pixel(&frames[1], 192, 373), [0, 0, 0]);
    }

    // An animation with alpha gets half as many pictures, each twice.
    let clear = |_| RgbaImage::from_fn(8, 8, |x, _| Rgba([255, 0, 0, if x < 4 { 0 } else { 255 }]));
    let mut gif = Vec::new();
    let mut encoder = GifEncoder::new_with_speed(&mut gif, 30);
    for index in 0..10 {
        let delay = Delay::from_numer_denom_ms(1000, 1);
        encoder
            .encode_frame(Frame::from_parts(clear(index), 0, 0, delay))
            .unwrap();
    }
    drop(encoder);
    for max in [4, 5, 20] {
        let found = frames_of("gif", &gif, (1, max), &config).await.unwrap();
        let at = times(&found);
        assert_eq!(found.len(), (max as usize / 2).min(10) * 2, "{max}: {at:?}");
        assert!(at.chunks(2).all(|pair| pair[0] == pair[1]), "{max}: {at:?}");
    }
}

/// `junk` put `past` bytes into the data of each of the first `scans` scans of a JPEG.
fn with_junk(jpeg: &[u8], junk: &[u8], past: usize, scans: usize) -> Vec<u8> {
    let mut out = jpeg.to_vec();
    let mut from = 0;
    for _ in 0..scans {
        let scan = from + find(&out[from..], &[0xff, 0xda]);
        let header = usize::from(u16::from_be_bytes([out[scan + 2], out[scan + 3]]));
        let at = scan + 2 + header + past;
        out.splice(at..at, junk.iter().copied());
        from = at + junk.len();
    }
    out
}

#[tokio::test]
async fn a_jpeg_that_decodes_only_in_part_is_invalid() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let noise = RgbaImage::from_fn(64, 64, |x, y| {
        let v = ((x * 37 + y * 101) ^ (x * y)) as u8;
        Rgba([v, v.wrapping_mul(3), v.wrapping_add(91), 255])
    });
    let baseline = still(ImageFormat::Jpeg, noise);
    let progressive: &[u8] = include_bytes!("support/progressive.jpg");
    for (name, bytes) in [("baseline", &baseline[..]), ("progressive", progressive)] {
        // Phones write more after the end marker.
        let followed = [bytes, &b"\0\0more"[..], bytes].concat();
        for ordinary in [bytes, &followed] {
            let found = frames_of("jpeg", ordinary, (5, 120), &config).await;
            assert_eq!(found.map(|f| f.len()), Ok(1), "{name}");
        }
    }
    for (name, bytes) in [
        ("baseline", with_junk(&baseline, &[0xff, 0x01], 20, 1)),
        ("progressive", with_junk(progressive, &[0xff, 0x01], 2, 1)),
        ("every scan", with_junk(progressive, &[0xff, 0x01], 0, 6)),
    ] {
        let found = frames_of("jpeg", &bytes, (5, 120), &config).await;
        assert_eq!(found, Err(MediaError::Invalid), "{name}");
    }
}

#[tokio::test]
async fn restart_markers_in_a_jpeg_must_be_in_order() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let baseline: &[u8] = include_bytes!("support/baseline-restart.jpg");
    let restarts: &[u8] = include_bytes!("support/progressive-restart.jpg");
    for (name, bytes) in [("baseline", baseline), ("progressive", restarts)] {
        let found = frames_of("jpeg", bytes, (5, 120), &config).await;
        assert_eq!(found.map(|f| f.len()), Ok(1), "{name}");
    }
    let plain: &[u8] = include_bytes!("support/progressive.jpg");
    for (name, bytes) in [
        ("first scan", with_junk(restarts, &[0xff, 0xd0], 0, 1)),
        ("every scan", with_junk(restarts, &[0xff, 0xd0], 0, 10)),
        ("no interval", with_junk(plain, &[0xff, 0xd0], 0, 1)),
    ] {
        let found = frames_of("jpeg", &bytes, (5, 120), &config).await;
        assert_eq!(found, Err(MediaError::Invalid), "{name}");
    }
}

#[tokio::test]
async fn a_gif_frame_outside_the_screen_is_unsupported() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    for frames in [&[(1000, RED)][..], &[(1000, RED), (1000, BLUE)]] {
        let gif = gif_of(32, frames);
        // The screen's width, then its height.
        for at in [6, 8] {
            let mut cut = gif.clone();
            cut[at] = 31;
            let found = frames_of("gif", &cut, (5, 120), &config).await;
            assert_eq!(found, Err(MediaError::Unsupported), "{at}");
        }
        assert!(frames_of("gif", &gif, (5, 120), &config).await.is_ok());
    }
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

/// Both ends, and one picture from each of `windows` equal parts of what is between: no two
/// samples further than two parts apart. A picture on a boundary may answer for both.
#[track_caller]
fn assert_spread(found: &[(u64, [u8; 3])], last: u64, windows: u64) {
    let found = times(found);
    let count = found.len() as u64;
    assert!((windows + 1..=windows + 2).contains(&count), "{found:?}");
    assert_eq!((found[0], found[found.len() - 1]), (0, last), "{found:?}");
    let apart = 2 * last / windows + 200;
    assert!(
        found
            .windows(2)
            .all(|w| (1..=apart).contains(&(w[1] - w[0]))),
        "{found:?}"
    );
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
    // Three windows are all that fit between the ends, and one when three samples are the most.
    let found = frames_of("gif", &animations[0].1, (2, 5), &config).await;
    assert_spread(&found.unwrap(), 9000, 3);
    let found = frames_of("gif", &animations[0].1, (1, 3), &config).await;
    assert_spread(&found.unwrap(), 9000, 1);

    // A long-held picture is given once.
    let held = gif_animation(32, &[60_000, 1000], 1);
    let found = frames_of("gif", &held, (5, 120), &config).await.unwrap();
    assert_eq!(times(&found), [0, 60_000]);

    // No delay is shown for 100 ms, as browsers do, so the last frames count.
    let hurried = gif_animation(8, &[0; 100], 90);
    let found = frames_of("gif", &hurried, (1, 120), &config).await.unwrap();
    assert_spread(&found, 9900, 10);
    assert_colour(found.last().unwrap().1, RED);

    // However short, a first, a middle and a last picture.
    let mut short = vec![(100, BLUE)];
    short.extend([(100, RED); 20]);
    let found = frames_of("gif", &gif_of(8, &short), (5, 120), &config)
        .await
        .unwrap();
    assert_spread(&found, 2000, 1);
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
    // A hold counts for ten seconds at most, so the minute of red has at least five windows.
    assert!(red >= 5, "{red} of {}", found.len());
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

/// An APNG of 32x32 pictures whose default is `red` and no part of its one-frame animation
/// of `blue`.
fn apng_with_a_hidden_default_of(red: [u8; 4], blue: [u8; 4]) -> Vec<u8> {
    let solid = |colour| {
        still(
            ImageFormat::Png,
            RgbaImage::from_pixel(32, 32, Rgba(colour)),
        )
    };
    let (red, blue) = (solid(red), solid(blue));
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

fn apng_with_a_hidden_default() -> Vec<u8> {
    apng_with_a_hidden_default_of([255, 0, 0, 255], [0, 0, 255, 255])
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
    // The same as the animation's picture on white, not on black.
    let apng = apng_with_a_hidden_default_of([255, 255, 255, 0], [255, 255, 255, 255]);
    let found = frames_of("png", &apng, (5, 4), &config).await.unwrap();
    assert_eq!(times(&found), [0, 0, 0]);
    assert_colour(found[1].1, [0, 0, 0]);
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
        assert_spread(&found, 9900, 5);
        for (at, colour) in found {
            assert_colour(colour, if at < 6000 { BLUE } else { RED });
        }
        let found = frames_of(token, &video, (1, 3), &config).await.unwrap();
        assert_spread(&found, 9900, 1);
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
    assert_spread(&found, 9900, 5);
}

#[tokio::test]
async fn sound_alone_is_unsupported_not_damaged() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let sine = ["-f", "lavfi", "-i", "sine=duration=1"];
    let cover = dir.path().join("cover.png");
    fs::write(&cover, make_raster_bytes(ImageFormat::Png, 16, 16)).unwrap();
    let cover = [
        "-i",
        cover.to_str().unwrap(),
        "-map",
        "0",
        "-map",
        "1",
        "-c:v",
        "copy",
        "-disposition:v:0",
        "attached_pic",
    ];
    for (token, name, options) in [
        ("mp4", "plain.mp4", &["-c:a", "aac"][..]),
        (
            "mp4",
            "covered.mp4",
            &[&cover[..], &["-c:a", "aac"]].concat(),
        ),
        ("webm", "opus.webm", &["-c:a", "libopus"]),
    ] {
        let sound = encode(name, &[&sine[..], options].concat());
        assert_eq!(
            frames_of(token, &sound, (5, 120), &config).await,
            Err(MediaError::Unsupported),
            "{name}"
        );
    }

    // Anything besides sound and cover art could be something to look at.
    let words = dir.path().join("words.srt");
    fs::write(&words, "1\n00:00:00,000 --> 00:00:01,000\nwords\n").unwrap();
    let subtitled = encode(
        "subtitled.webm",
        &[
            &sine[..],
            &["-i", words.to_str().unwrap(), "-c:a", "libopus"],
        ]
        .concat(),
    );
    assert_eq!(
        frames_of("webm", &subtitled, (5, 120), &config).await,
        Err(MediaError::Invalid)
    );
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
            "color=c=blue:s=64x48:r=10:d=60.3,drawbox=enable='between(t,30,60.15)':color=red:t=fill",
            "-vf",
            "setpts='if(eq(N,602),36000/TB,PTS)'",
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
    // The one long wait counts for ten seconds: fourteen windows of five over seventy seconds,
    // whose edges fall between pictures, the last two inside the wait. So fifteen are certain.
    assert_eq!(found.len(), 15, "{found:?}");
    assert_eq!(found.last().unwrap().0, 36_000_000);
    let red = found.iter().filter(|f| f.1[0] > 200).count();
    assert!(red >= 7, "{found:?}");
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
    assert_spread(&found.unwrap(), 3900, 2);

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
    assert!((110..=120).contains(&found.len()), "{}", found.len());
    let last = found.last().unwrap();
    assert_eq!((found[0].0, last.0), (0, 699_000));
    assert_colour(last.1, RED);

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
    assert_spread(&found, 3900, 4);
    assert_colour(found[1].1, BLUE);
    assert_colour(found.last().unwrap().1, RED);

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
    assert_spread(&found, 1900, 1);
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

/// Where the `n`th `pattern` is, counting from zero.
fn find_nth(bytes: &[u8], pattern: &[u8], n: usize) -> usize {
    bytes
        .windows(pattern.len())
        .enumerate()
        .filter(|(_, w)| *w == pattern)
        .nth(n)
        .unwrap()
        .0
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn set_word(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// Blue pictures `seconds` long at `rate`, red where `red` holds, encoded by `codec`.
fn blue_but(name: &str, rate: &str, seconds: &str, red: &str, codec: &[&str]) -> Vec<u8> {
    let source = format!(
        "color=c=blue:s=64x48:r={rate}:d={seconds},drawbox=enable='{red}':color=red:t=fill"
    );
    encode(name, &[&["-f", "lavfi", "-i", &source], codec].concat())
}

/// A blue picture, a red one that stays for a minute, then two blue ones.
fn held_video(name: &str, codec: &[&str]) -> Vec<u8> {
    // The last one differs, so that no encoder joins it to the one before.
    let filter = "color=c=blue:s=64x48:r=10:d=0.4,drawbox=enable='eq(n,1)':color=red:t=fill,\
                  drawbox=enable='eq(n,3)':color=navy:t=fill,setpts='if(lt(N,2),N*0.1,60+(N-1)*0.1)/TB'";
    let args = ["-f", "lavfi", "-i", filter, "-fps_mode", "passthrough"];
    encode(name, &[&args[..], codec].concat())
}

#[tokio::test]
async fn held_pictures_and_flashes_are_sampled() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let webp = &["-c:v", "libwebp_anim", "-lossless", "1"][..];
    let held = gif_of(8, &[(100, BLUE), (600_000, RED), (100, BLUE), (100, BLUE)]);
    let mut repeated = Vec::new();
    for _ in 0..10 {
        repeated.extend([(100, BLUE), (4900, RED)]);
    }
    repeated.push((100, BLUE));
    let cases = [
        ("held gif", "gif", held),
        ("held webp", "webp", held_video("h.webp", webp)),
        ("held mp4", "mp4", held_video("h.mp4", MP4)),
        ("held webm", "webm", held_video("h.webm", WEBM)),
        ("repeated gif", "gif", gif_of(8, &repeated)),
        (
            "repeated webp",
            "webp",
            blue_but("r.webp", "10", "50.1", "gt(mod(n,50),0)", webp),
        ),
        // A blue picture at every five-second mark, the last one included.
        (
            "flash mp4",
            "mp4",
            blue_but("f.mp4", "30", "20.03", "gt(mod(n,150),0)", MP4),
        ),
    ];
    let mut missed = Vec::new();
    for (name, token, bytes) in &cases {
        let found = frames_of(token, bytes, (5, 120), &config).await;
        let found = found.unwrap_or_else(|e| panic!("{name}: {e}"));
        if !found.iter().any(|f| f.1[0] > 200) {
            missed.push((name, found));
        }
    }
    assert!(missed.is_empty(), "{missed:?}");
}

#[tokio::test]
async fn max_frames_bounds_the_samples() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let gif = gif_animation(8, &[1000; 700], 690);
    for (max, least) in [(1, 1), (2, 1), (3, 3), (600, 100)] {
        let found = frames_of("gif", &gif, (5, max), &config).await.unwrap();
        assert!(
            (least..=max as usize).contains(&found.len()),
            "{max}: {found:?}"
        );
        assert!(times(&found).is_sorted_by(|a, b| a < b), "{max}: {found:?}");
        if max >= 3 {
            assert_eq!((found[0].0, found.last().unwrap().0), (0, 699_000));
        }
    }
}

/// Too few samples for both ends: the moments are drawn from the whole file, not fixed.
#[tokio::test]
async fn one_sample_is_no_fixed_picture() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let gif = gif_animation(8, &[1000; 10], 5);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..40 {
        let found = frames_of("gif", &gif, (5, 1), &config).await.unwrap();
        assert_eq!(found.len(), 1);
        seen.insert(found[0].0);
    }
    assert!(seen.len() > 1, "{seen:?}");
}

/// Ten fragments of a second each, red in the seventh and eighth only.
fn fragmented(name: &str, sound: bool, movflags: &str) -> Vec<u8> {
    let mut args = vec![
        "-f",
        "lavfi",
        "-i",
        "color=c=blue:s=64x48:r=10:d=10,drawbox=enable='between(t,6,7.9)':color=red:t=fill",
    ];
    if sound {
        args.extend(["-f", "lavfi", "-i", "sine=duration=10", "-c:a", "aac"]);
    }
    args.extend([
        "-c:v", "libx264", "-g", "10", "-bf", "0", "-pix_fmt", "yuv420p",
    ]);
    args.extend(["-movflags", movflags]);
    encode(name, &args)
}

const FRAGMENTS: &str = "+frag_keyframe+empty_moov+default_base_moof";

#[tokio::test]
async fn damaged_fragments_do_not_shorten_a_video() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let plain = fragmented("p.mp4", false, FRAGMENTS);
    let sounded = fragmented("s.mp4", true, FRAGMENTS);
    let mut cases = Vec::new();

    // The fifth fragment claims two billion samples.
    let mut video = plain.clone();
    let trun = find_nth(&video, b"trun", 4);
    video[trun + 8] = 0x7f;
    cases.push(("sample count", video));

    // The fifth fragment's picture belongs to no track; its sound, if any, stays whole.
    for (name, source, nth) in [("track id", &plain, 4), ("sound intact", &sounded, 8)] {
        let mut video = source.clone();
        let tfhd = find_nth(&video, b"tfhd", nth);
        assert_eq!(word(&video, tfhd + 8), 1);
        set_word(&mut video, tfhd + 8, 255);
        cases.push((name, video));
    }

    // The sixth fragment's data swallows the seventh, which a segment index still leads to,
    // or ends the walk.
    let indexed = fragmented("w.mp4", false, &format!("{FRAGMENTS}+global_sidx"));
    let seventh = find_nth(&indexed, b"moof", 6) - 4;
    let next = find_nth(&indexed, b"moof", 7) - 4;
    let data = find_nth(&indexed, b"mdat", 5) - 4;
    let size = word(&indexed, data) + (next - seventh) as u32;
    let mut video = indexed;
    set_word(&mut video, data, size);
    cases.push(("swallowed", video));
    let mut video = plain.clone();
    set_word(&mut video, find_nth(&plain, b"mdat", 5) - 4, 4);
    cases.push(("unwalkable", video));

    // A segment index that leads into data, to a fragment with no `moof` to be found: a
    // browser goes there on a seek.
    let mut video = fragmented("g.mp4", false, &format!("{FRAGMENTS}+global_sidx"));
    let index = find(&video, b"sidx") - 4;
    let version = video[index + 8];
    let entries = index + 8 + if version == 0 { 24 } else { 32 };
    let start = find_nth(&video, b"moof", 6) - 4;
    let moof = word(&video, start) as usize;
    let length = moof + word(&video, start + moof) as usize;
    let traf = find_nth(&video, b"traf", 6) - 4;
    let traf = video[traf..traf + word(&video, traf) as usize].to_vec();
    let mut data = (length as u32).to_be_bytes().to_vec();
    data.extend(*b"mdat");
    data.extend(&traf);
    data.extend(&video[start + moof + 8..start + length]);
    data.resize(length, 0);
    video.splice(start..start + length, data);
    for (entry, by) in [(5, 8), (6, -8i32)] {
        let at = entries + 12 * entry;
        let size = word(&video, at).wrapping_add_signed(by);
        set_word(&mut video, at, size);
    }
    cases.push(("indexed", video));

    // The last fragment's picture is made nobody's, and samples of the sound in `moov` are
    // moved into the fragment to make its number right again.
    let mut video = encode(
        "t.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=blue:s=64x48:r=10:d=10,drawbox=enable='gte(t,9)':color=red:t=fill",
            "-f",
            "lavfi",
            "-i",
            "sine=duration=10",
            "-c:a",
            "aac",
            "-c:v",
            "libx264",
            "-g",
            "10",
            "-bf",
            "0",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+frag_keyframe",
        ],
    );
    // The first fragment is in `moov`, so nine are left, each with a part for both tracks.
    let tfhd = find_nth(&video, b"tfhd", 16);
    assert_eq!(word(&video, tfhd + 8), 1);
    set_word(&mut video, tfhd + 8, 255);
    // The sound's chunks, and how many samples each holds.
    let chunks = find_nth(&video, b"stco", 1) + 12;
    let table = find_nth(&video, b"stsc", 1);
    let runs: Vec<_> = (0..word(&video, table + 8) as usize)
        .map(|i| {
            (
                word(&video, table + 12 + 12 * i),
                word(&video, table + 16 + 12 * i),
            )
        })
        .collect();
    let last = find_nth(&video, b"moof", 8) - 4;
    let mut samples = 0;
    for chunk in 0..5 {
        set_word(&mut video, chunks + 4 * chunk, last as u32 + 8);
        samples += runs.iter().rfind(|r| r.0 as usize <= chunk + 1).unwrap().1;
    }
    for (run, count) in [(16, samples), (17, 0)] {
        let trun = find_nth(&video, b"trun", run);
        set_word(&mut video, trun + 8, count);
    }
    cases.push(("topped up", video));

    // The seventh and eighth fragments, the red ones, are dated back to the second: ffmpeg
    // then discards their pictures, and another player shows them.
    let mut video = plain.clone();
    // A version 1 `tfdt` holds its time in the eight bytes after the flags.
    let time = |video: &[u8], n| find_nth(video, b"tfdt", n) + 8;
    assert_eq!(video[time(&video, 1) - 4], 1);
    let early = video[time(&video, 1)..time(&video, 1) + 8].to_vec();
    for n in [6, 7] {
        let at = time(&video, n);
        video[at..at + 8].copy_from_slice(&early);
    }
    cases.push(("dated back", video));

    // One picture a fragment, every other one red and dated onto the blue one before it.
    // ffmpeg discards the red ones, and Chrome shows nothing else.
    let mut video = blue_but(
        "d.mp4",
        "10",
        "10",
        "mod(n,2)",
        &[
            "-c:v",
            "libx264",
            "-g",
            "1",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+frag_every_frame+empty_moov+default_base_moof",
        ],
    );
    let time = |video: &[u8], n| find_nth(video, b"tfdt", n) + 8;
    for n in (1..100).step_by(2) {
        let (from, to) = (time(&video, n - 1), time(&video, n));
        video.copy_within(from..from + 8, to);
    }
    cases.push(("dated onto the last", video));

    let mut passed = Vec::new();
    for (name, video) in &cases {
        let found = frames_of("mp4", video, (1, 120), &config).await;
        if found != Err(MediaError::Invalid) {
            passed.push((name, found.map(|found| found.len())));
        }
    }
    assert!(passed.is_empty(), "{passed:?}");
}

/// `video` with an empty event message ahead of each `before` box.
fn with_events(mut video: Vec<u8>, before: &[u8]) -> Vec<u8> {
    let event = b"\0\0\0\x1aemsg\0\0\0\0a\0\0\0\0\x01\0\0\0\0\0\0\0\0";
    let mut n = 0;
    while let Some(at) = video
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == before)
        .nth(n)
        .map(|(at, _)| at - 4)
    {
        video.splice(at..at, event.iter().copied());
        n += 1;
    }
    video
}

#[tokio::test]
async fn healthy_fragmented_videos_are_sampled() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let frag = |sound, flags: &str| fragmented("v.mp4", sound, flags);
    let mut cases = vec![
        ("video only", frag(false, FRAGMENTS)),
        ("sound in the same fragments", frag(true, FRAGMENTS)),
        ("no default base", frag(true, "+frag_keyframe+empty_moov")),
        (
            "sound apart",
            frag(true, "+frag_keyframe+empty_moov+separate_moof"),
        ),
        ("first part in moov", frag(true, "+frag_keyframe")),
        (
            "global index",
            frag(true, &format!("{FRAGMENTS}+global_sidx")),
        ),
        ("dash", frag(true, "+dash+frag_keyframe+empty_moov")),
        ("cmaf", frag(false, &format!("{FRAGMENTS}+cmaf"))),
        ("events", with_events(frag(true, FRAGMENTS), b"moof")),
    ];

    // Several runs of samples in each track's part.
    let source =
        "color=c=blue:s=64x48:r=10:d=10,drawbox=enable='between(t,6,7.9)':color=red:t=fill";
    let common = [
        "-f",
        "lavfi",
        "-i",
        source,
        "-f",
        "lavfi",
        "-i",
        "sine=duration=10",
        "-c:v",
        "libx264",
        "-g",
        "10",
        "-pix_fmt",
        "yuv420p",
        "-c:a",
        "aac",
    ];
    cases.push((
        "interleaved",
        encode(
            "i.mp4",
            &[
                &common[..],
                &["-movflags", FRAGMENTS, "-frag_interleave", "2"],
            ]
            .concat(),
        ),
    ));

    // Chapters, whose text is a track that ffmpeg would rather not list.
    let chapters = dir.path().join("ch.txt");
    fs::write(
        &chapters,
        ";FFMETADATA1\n[CHAPTER]\nTIMEBASE=1/1\nSTART=0\nEND=5\ntitle=a\n\
         [CHAPTER]\nTIMEBASE=1/1\nSTART=5\nEND=10\ntitle=b\n",
    )
    .unwrap();
    let chapters = chapters.to_str().unwrap();
    let with_chapters = [
        &common[..8],
        &["-i", chapters, "-map_chapters", "2"],
        &common[8..],
        &["-movflags", FRAGMENTS],
    ]
    .concat();
    cases.push(("chapters", encode("c.mp4", &with_chapters)));

    // Separate segments joined: a segment type and an index ahead of every fragment.
    let segments = tempfile::tempdir().unwrap();
    let status = Command::new("/usr/bin/ffmpeg")
        .current_dir(segments.path())
        .args(["-v", "error"])
        .args(common)
        .args(["-seg_duration", "1", "-f", "dash", "m.mpd"])
        .status()
        .unwrap();
    assert!(status.success());
    let mut joined = fs::read(segments.path().join("init-stream0.m4s")).unwrap();
    for number in 1.. {
        let name = format!("chunk-stream0-{number:05}.m4s");
        let Ok(chunk) = fs::read(segments.path().join(name)) else {
            break;
        };
        joined.extend(chunk);
    }
    find(&joined, b"styp");
    find(&joined, b"sidx");
    cases.push(("segments", with_events(joined, b"sidx")));

    for (name, video) in &cases {
        let found = frames_of("mp4", video, (1, 120), &config).await;
        let found = found.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(found.iter().any(|f| f.1[0] > 200), "{name}: {found:?}");
    }
}

/// Replaces the one edit of an MP4, whose index is at its end, with `edits` of
/// (length in ms, start in media units).
fn with_edits(mut mp4: Vec<u8>, edits: &[(u32, u32)]) -> Vec<u8> {
    let elst = find(&mp4, b"elst") - 4;
    let old = word(&mp4, elst) as usize;
    let mut new = Vec::new();
    new.extend((16 + 12 * edits.len() as u32).to_be_bytes());
    new.extend(*b"elst\0\0\0\0");
    new.extend((edits.len() as u32).to_be_bytes());
    for &(length, start) in edits {
        new.extend(length.to_be_bytes());
        new.extend(start.to_be_bytes());
        new.extend(0x0001_0000u32.to_be_bytes());
    }
    for kind in [b"moov", b"trak", b"edts"] {
        let at = find(&mp4, kind) - 4;
        let size = word(&mp4, at) as usize + new.len() - old;
        set_word(&mut mp4, at, size as u32);
    }
    mp4.splice(elst..elst + old, new);
    mp4
}

fn media_rate(mp4: &[u8]) -> u32 {
    word(mp4, find(mp4, b"mdhd") + 16)
}

/// Browsers that apply edit lists show what one says. One part is all that is read of it.
#[tokio::test]
async fn an_edit_list_cannot_hide_what_it_shows() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let codec = ["-c:v", "libx264", "-bf", "0", "-pix_fmt", "yuv420p"];

    let video = blue_but("e.mp4", "10", "10", "eq(n,53)", &codec);
    let at = 53 * media_rate(&video) / 10;
    let replayed = with_edits(video, &[(100, at); 500]);
    assert_eq!(
        frames_of("mp4", &replayed, (5, 120), &config).await,
        Err(MediaError::Invalid)
    );

    // A late start is an empty edit and then the pictures.
    let late = encode(
        "o.mp4",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=64x48:r=10:d=1",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-output_ts_offset",
            "2",
        ],
    );
    let elst = find(&late, b"elst");
    assert_eq!(
        (word(&late, elst + 8), word(&late, elst + 16)),
        (2, u32::MAX)
    );
    assert_sees_red(frames_of("mp4", &late, (5, 120), &config).await);

    // Two seconds of fifty minutes.
    let video = blue_but("t.mp4", "1", "3000", "between(n,1502,1503)", &codec);
    let at = 1502 * media_rate(&video);
    let trimmed = with_edits(video, &[(2000, at)]);
    let found = frames_of("mp4", &trimmed, (5, 120), &config).await.unwrap();
    assert!(found.iter().any(|f| f.1[0] > 200), "trimmed: {found:?}");
    assert!(found.len() <= 120);
    // Also with room for one frame only.
    let found = frames_of("mp4", &trimmed, (5, 1), &config).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_colour(found[0].1, RED);
}

/// ffmpeg indexes nothing past an impossible sample size and lists a shorter video, while a
/// player goes on: here to the red that follows, with sound beside it.
#[tokio::test]
async fn a_damaged_sample_table_does_not_shorten_a_video() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let source = "color=c=blue:s=64x48:r=10:d=20,drawbox=c=red:t=fill:enable='between(t,6,11.9)'";
    let mut args = vec![
        "-f",
        "lavfi",
        "-i",
        source,
        "-f",
        "lavfi",
        "-i",
        "sine=d=20",
    ];
    args.extend([
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-g", "20", "-bf", "0",
    ]);
    args.extend(["-sc_threshold", "0", "-c:a", "aac"]);
    let mut video = encode("s.mp4", &args);
    // The picture's table is first: its kind, flags, a shared size and a count, then the sizes.
    let sizes = find_nth(&video, b"stsz", 0) + 16;
    video[sizes + 4 * 30] = 0x7f;
    assert_eq!(
        frames_of("mp4", &video, (1, 120), &config).await,
        Err(MediaError::Invalid)
    );
}

/// A WebM plays in the order of the file. Clusters dated back would get almost no time on the
/// sorted clock, and a player still shows them.
#[tokio::test]
async fn a_webm_cannot_go_back_in_time() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let mut video = blue_but(
        "b.webm",
        "10",
        "10",
        "between(t,6,7.9)",
        &["-c:v", "libvpx", "-g", "10", "-cluster_time_limit", "900"],
    );
    // Each cluster starts with its time. The red ones go to a millisecond before old ones.
    let mut moved = 0;
    for at in 0..video.len() - 16 {
        if video[at..at + 4] != [0x1f, 0x43, 0xb6, 0x75] {
            continue;
        }
        let time = at + 6 + video[at + 4].leading_zeros() as usize;
        assert_eq!(video[time - 1], 0xe7);
        let width = usize::from(video[time] & 0x7f);
        let bytes = &mut video[time + 1..time + 1 + width];
        let millis = bytes.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
        if (6000..8000).contains(&millis) {
            bytes.copy_from_slice(&(millis - 4001).to_be_bytes()[8 - width..]);
            moved += 1;
        }
    }
    assert_eq!(moved, 2);
    assert_eq!(
        frames_of("webm", &video, (1, 120), &config).await,
        Err(MediaError::Invalid)
    );
}

/// Composition offsets alone can date pictures back, with nothing marked: decode times still
/// rise. The red ones would share a few milliseconds of the sorted clock.
#[tokio::test]
async fn an_mp4_cannot_go_back_in_time() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let plain = blue_but(
        "p.mp4",
        "10",
        "10",
        "between(t,6,7.9)",
        &[
            "-c:v", "libx264", "-g", "10", "-bf", "0", "-pix_fmt", "yuv420p",
        ],
    );
    let source = dir.path().join("p.mp4");
    fs::write(&source, plain).unwrap();
    let video = encode(
        "b.mp4",
        &[
            "-i",
            source.to_str().unwrap(),
            "-c",
            "copy",
            "-bsf:v",
            "setts=dts=DTS-5/TB:pts=PTS-if(between(N\\,60\\,79)\\,4.999/TB\\,0)",
            "-movflags",
            "+frag_keyframe+empty_moov+default_base_moof",
        ],
    );
    // Where the sample falls is random, and some moments used to pass.
    for _ in 0..20 {
        assert_eq!(
            frames_of("mp4", &video, (5, 3), &config).await,
            Err(MediaError::Invalid)
        );
    }
}

/// Browsers honour the alpha layer of a WebM; the check would see only what is under it.
#[tokio::test]
async fn webm_transparency_is_not_checked() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());
    let clear = |name: &str, codec: &[&str]| {
        let source = [
            "-f",
            "lavfi",
            "-i",
            "color=c=white:s=64x48:r=10:d=1,format=yuva420p",
        ];
        encode(
            name,
            &[&source[..], codec, &["-pix_fmt", "yuva420p"]].concat(),
        )
    };
    let vp9 = clear("a.webm", &["-c:v", "libvpx-vp9"]);
    let source = dir.path().join("a.webm");
    fs::write(&source, &vp9).unwrap();
    let source = source.to_str().unwrap();
    // A tag of the uploader's replaces the one that ffmpeg makes from the container's flag.
    let retagged = encode(
        "t.webm",
        &[
            "-i",
            source,
            "-c",
            "copy",
            "-metadata:s:v:0",
            "alpha_mode=0",
        ],
    );
    // The flag taken away, the layer left.
    let mut unflagged = vp9.clone();
    let flag = find(&unflagged, &[0x53, 0xc0, 0x81, 0x01]);
    unflagged[flag + 3] = 0;
    // Chrome's recorder sets the flag on every WebM, with a layer or without.
    let opaque = encode(
        "o.webm",
        &[
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=64x48:r=10:d=1",
            "-c:v",
            "libvpx",
            "-metadata:s:v:0",
            "alpha_mode=1",
        ],
    );
    find(&opaque, &[0x53, 0xc0, 0x81, 0x01]);
    assert_sees_red(frames_of("webm", &opaque, (5, 120), &config).await);

    for (name, video) in [
        ("vp9", &vp9),
        (
            "vp8",
            &clear("8.webm", &["-c:v", "libvpx", "-auto-alt-ref", "0"]),
        ),
        ("retagged", &retagged),
        ("unflagged", &unflagged),
    ] {
        assert_eq!(
            frames_of("webm", video, (5, 120), &config).await,
            Err(MediaError::Unsupported),
            "{name}"
        );
    }
}

/// What does not fit in the kept part of stderr could have been the sign of a cut file.
#[tokio::test]
async fn a_flood_of_complaints_is_not_read_past() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = SandboxConfig {
        bwrap_bin: script(
            dir.path(),
            "noisy.sh",
            "head -c 9000 /dev/zero >&2\necho 'partial file' >&2\nexec /usr/bin/bwrap \"$@\"",
        ),
        ..frames_config(dir.path())
    };
    let video = lavfi_media("n.mp4", "10", 8, MP4);
    assert_eq!(
        frames_of("mp4", &video, (5, 120), &config).await,
        Err(MediaError::Invalid)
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
        assert_spread(&found, 9900, 5);
        assert_colour(found.last().unwrap().1, RED);
        assert_eq!(
            frames_of(token, &video[..video.len() / 2], (2, 10), &config).await,
            Err(MediaError::Invalid)
        );
    }
    let slides = lavfi_media("slow.mp4", "1/2", 8, MP4);
    let found = frames_of("mp4", &slides, (3, 10), &config).await.unwrap();
    assert_spread(&found, 8000, 2);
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
        // A picture on the boundary of two windows answers for both.
        assert!(
            (max_frames - 5..=max_frames).contains(&(found.len() as u32)),
            "{}",
            found.len()
        );
        println!(
            "{max_frames} frames of {} bytes of 720p: {:?}",
            long.len(),
            started.elapsed()
        );
    }
}

// --- Pictures at given times ---

const GREEN: [u8; 3] = [0, 255, 0];

/// `x` and `y` of 384.
fn picture_pixel(got: &Pictures, index: usize, x: usize, y: usize) -> [u8; 3] {
    let (width, height) = media::picture_size(got.size);
    let (x, y) = (x * width as usize / 384, y * height as usize / 384);
    let at = (y * width as usize + x) * 3;
    got.frames[index].rgb[at..at + 3].try_into().unwrap()
}

async fn pictures_of(
    token: &str,
    bytes: &[u8],
    pick: Pick,
    config: &SandboxConfig,
) -> Result<Pictures, MediaError> {
    let mut scratch = scratch_from(bytes, &config.scratch_dir).await;
    media::pictures(&mut scratch, &format_facts(token), pick, config).await
}

fn green_with_red_middle(name: &str, rate: &str, codec: &[&str]) -> Vec<u8> {
    let source = format!(
        "color=c=0x00ff00:s=64x48:r={rate}:d=5,drawbox=enable='between(t,2,2.95)':color=red:t=fill"
    );
    encode(name, &[&["-f", "lavfi", "-i", &source], codec].concat())
}

fn long_slow_video(dir: &Path) -> Vec<u8> {
    let part = dir.join("part.mp4");
    let long = dir.join("long.mp4");
    let ffmpeg = |args: &[&str]| {
        let status = Command::new("/usr/bin/ffmpeg")
            .args(["-v", "error", "-y"])
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    };
    ffmpeg(&[
        "-f",
        "lavfi",
        "-i",
        "testsrc2=s=1920x1080:r=30:d=2",
        "-c:v",
        "libx264",
        "-preset",
        "ultrafast",
        "-crf",
        "42",
        "-pix_fmt",
        "yuv420p",
        part.to_str().unwrap(),
    ]);
    ffmpeg(&[
        "-stream_loop",
        "79",
        "-i",
        part.to_str().unwrap(),
        "-c",
        "copy",
        long.to_str().unwrap(),
    ]);
    fs::read(long).unwrap()
}

fn test_sidecar(dir: &Path, config: SandboxConfig) -> PathBuf {
    let socket = dir.join("sidecar.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        sandbox::serve_sidecar_listener(listener, config, std::future::pending()).await;
    });
    socket
}

#[tokio::test]
async fn pictures_at_given_times_for_videos_and_animations() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());

    // Green except for one red second in the middle (t = 2000..3000 ms).
    let gif = gif_of(
        16,
        &[
            (1000, GREEN),
            (1000, GREEN),
            (1000, RED),
            (1000, GREEN),
            (1000, GREEN),
        ],
    );
    let apng = green_with_red_middle("g.apng", "1", &["-f", "apng"]);
    // Distinct ends around the green/red frames so libwebp_anim keeps frames at 2000ms and 3000ms.
    let webp = green_with_red_middle("g.webp", "1", &["-c:v", "libwebp_anim", "-lossless", "1"]);
    let mp4 = green_with_red_middle("g.mp4", "10", MP4);
    let webm = green_with_red_middle("g.webm", "10", WEBM);

    for (token, bytes) in [
        ("gif", &gif),
        ("png", &apng),
        ("webp", &webp),
        ("mp4", &mp4),
        ("webm", &webm),
    ] {
        let got = pictures_of(token, bytes, Pick::At(vec![2000]), &config)
            .await
            .unwrap_or_else(|e| panic!("{token}: {e}"));
        assert!(got.complete, "{token}");
        assert_eq!(got.frames.len(), 1, "{token}");
        assert_eq!(got.frames[0].at_ms, 2000, "{token}");
        assert_eq!(got.frames[0].background, None, "{token}");
        assert_colour(picture_pixel(&got, 0, 192, 192), RED);

        // Multiple ascending times, including the first and middle.
        let both = pictures_of(token, bytes, Pick::At(vec![0, 2000]), &config)
            .await
            .unwrap_or_else(|e| panic!("{token} both: {e}"));
        assert!(both.complete, "{token}");
        assert_eq!(both.frames.len(), 2, "{token}");
        assert_eq!(both.frames[0].at_ms, 0, "{token}");
        assert_colour(picture_pixel(&both, 0, 192, 192), GREEN);
        assert_eq!(both.frames[1].at_ms, 2000, "{token}");
        assert_colour(picture_pixel(&both, 1, 192, 192), RED);

        // A time with no picture -> Invalid.
        assert_eq!(
            pictures_of(token, bytes, Pick::At(vec![2050]), &config)
                .await
                .err(),
            Some(MediaError::Invalid),
            "{token} missing middle time"
        );
        assert_eq!(
            pictures_of(token, bytes, Pick::At(vec![99_000]), &config)
                .await
                .err(),
            Some(MediaError::Invalid),
            "{token} past end"
        );
    }

    // Still image: 0 succeeds, any other time is Invalid.
    let still_png = still(
        ImageFormat::Png,
        RgbaImage::from_pixel(32, 32, Rgba([255, 0, 0, 255])),
    );
    let still_pic = pictures_of("png", &still_png, Pick::At(vec![0]), &config)
        .await
        .unwrap();
    assert!(still_pic.complete);
    assert_eq!(still_pic.frames.len(), 1);
    assert_eq!(still_pic.frames[0].at_ms, 0);
    assert_eq!(still_pic.frames[0].background, None);
    assert_colour(picture_pixel(&still_pic, 0, 192, 192), RED);
    assert_eq!(
        pictures_of("png", &still_png, Pick::At(vec![100]), &config)
            .await
            .err(),
        Some(MediaError::Invalid)
    );

    // Invalid Pick variants: 0 times, 13 times, duplicate, descending, invalid sampling.
    for bad in [
        Pick::At(vec![]),
        Pick::At((0..13).collect()),
        Pick::At(vec![1000, 1000]),
        Pick::At(vec![2000, 1000]),
        Pick::Sampled(Sampling {
            seconds: 0,
            max_frames: 1,
        }),
        Pick::Sampled(Sampling {
            seconds: 5,
            max_frames: 0,
        }),
        Pick::Sampled(Sampling {
            seconds: 5,
            max_frames: 601,
        }),
    ] {
        assert_eq!(
            pictures_of("mp4", &mp4, bad, &config).await.err(),
            Some(MediaError::Unsupported)
        );
    }
}

#[tokio::test]
async fn pictures_finds_real_flagged_ms_from_frames_including_non_round_fps() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());

    // 30 fps produces fractional millisecond pts (33, 66, 100, 133, ...); wide red span [1.5, 3.5]
    // guarantees every frame sampled in the 1s windows around t=2s is red regardless of random offset.
    let src30 =
        "color=c=0x00ff00:s=64x48:r=30:d=5,drawbox=enable='between(t,1.5,3.5)':color=red:t=fill";
    let mp4_30 = encode("g30.mp4", &[&["-f", "lavfi", "-i", src30], MP4].concat());
    let webm_30 = encode("g30.webm", &[&["-f", "lavfi", "-i", src30], WEBM].concat());
    let gif = gif_of(8, &[(100, GREEN), (100, GREEN), (2000, RED), (100, GREEN)]);
    let apng = green_with_red_middle("g30.apng", "10", &["-f", "apng"]);
    let webp = green_with_red_middle(
        "g30.webp",
        "10",
        &["-c:v", "libwebp_anim", "-lossless", "1"],
    );

    for (token, bytes) in [
        ("mp4", &mp4_30),
        ("webm", &webm_30),
        ("gif", &gif),
        ("png", &apng),
        ("webp", &webp),
    ] {
        let mut scratch = scratch_from(bytes, dir.path()).await;
        let sampling = Sampling {
            seconds: 1,
            max_frames: 120,
        };
        let sampled = media::frames(&mut scratch, &format_facts(token), sampling, &config)
            .await
            .unwrap_or_else(|e| panic!("{token} frames: {e}"));
        let flagged: Vec<u64> = sampled
            .iter()
            .filter(|s| pixel(s, 192, 192)[0] > 200)
            .map(|s| s.at_ms)
            .collect();
        assert!(!flagged.is_empty(), "{token}: no red frame flagged");
        let chosen = flagged[0];
        let got = pictures_of(token, bytes, Pick::At(vec![chosen]), &config)
            .await
            .unwrap_or_else(|e| panic!("{token} pictures at {chosen}: {e}"));
        assert!(got.complete, "{token}");
        assert_eq!(got.frames.len(), 1, "{token}");
        assert_eq!(got.frames[0].at_ms, chosen, "{token}");
        assert_eq!(got.frames[0].background, None, "{token}");
        assert_colour(picture_pixel(&got, 0, 192, 192), RED);
    }
}

#[tokio::test]
async fn pictures_apng_hidden_default_and_transparency_backgrounds() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config = frames_config(dir.path());

    // 1. Opaque hidden default (RED) + opaque animation frame (BLUE), both at 0 ms.
    let apng = apng_with_a_hidden_default();
    let got = pictures_of("png", &apng, Pick::At(vec![0]), &config)
        .await
        .unwrap();
    assert!(got.complete);
    assert_eq!(got.frames.len(), 2);
    assert_eq!(got.frames[0].at_ms, 0);
    assert_eq!(got.frames[0].background, None);
    assert_colour(picture_pixel(&got, 0, 192, 192), RED);
    assert_eq!(got.frames[1].at_ms, 0);
    assert_eq!(got.frames[1].background, None);
    assert_colour(picture_pixel(&got, 1, 192, 192), BLUE);

    // 2. Transparent hidden default + opaque animation frame -> 3 entries at 0 ms,
    // proving background comes from the decoder's record, not by comparing times.
    let apng_clear = apng_with_a_hidden_default_of([255, 255, 255, 0], [255, 255, 255, 255]);
    let got = pictures_of("png", &apng_clear, Pick::At(vec![0]), &config)
        .await
        .unwrap();
    assert!(got.complete);
    assert_eq!(got.frames.len(), 3);
    assert_eq!(got.frames[0].at_ms, 0);
    assert_eq!(got.frames[0].background, Some(Background::White));
    assert_colour(picture_pixel(&got, 0, 192, 192), [255, 255, 255]);
    assert_eq!(got.frames[1].at_ms, 0);
    assert_eq!(got.frames[1].background, Some(Background::Black));
    assert_colour(picture_pixel(&got, 1, 192, 192), [0, 0, 0]);
    assert_eq!(got.frames[2].at_ms, 0);
    assert_eq!(got.frames[2].background, None);
    assert_colour(picture_pixel(&got, 2, 192, 192), [255, 255, 255]);

    // 3. Transparent still PNG and WebP -> White then Black for one time, even with max_frames=1.
    for (token, format) in [("png", ImageFormat::Png), ("webp", ImageFormat::WebP)] {
        for pick in [
            Pick::At(vec![0]),
            Pick::Sampled(Sampling {
                seconds: 5,
                max_frames: 1,
            }),
        ] {
            let got = pictures_of(token, &half_clear(format), pick, &config)
                .await
                .unwrap_or_else(|e| panic!("{token}: {e}"));
            assert!(got.complete, "{token}");
            assert_eq!(got.frames.len(), 2, "{token}");
            assert_eq!(got.frames[0].at_ms, 0, "{token}");
            assert_eq!(got.frames[0].background, Some(Background::White), "{token}");
            assert_colour(picture_pixel(&got, 0, 192, 373), [255, 255, 255]);
            assert_eq!(got.frames[1].at_ms, 0, "{token}");
            assert_eq!(got.frames[1].background, Some(Background::Black), "{token}");
            assert_colour(picture_pixel(&got, 1, 192, 373), [0, 0, 0]);
        }
    }
}

#[tokio::test]
async fn pictures_returns_partial_on_timeout_or_timeout_when_empty() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let long = long_slow_video(dir.path());
    let local_base = frames_config(dir.path());
    let socket = test_sidecar(dir.path(), SandboxConfig::default());
    let sidecar_base = SandboxConfig {
        socket: Some(socket),
        ..local_base.clone()
    };

    for (kind, base) in [("local", &local_base), ("sidecar", &sidecar_base)] {
        // The first frames arrive well before 150s is reached, so a timeout in between yields
        // partial frames with complete: false. A busy machine needs a longer one.
        let mut partial_cfg = SandboxConfig {
            frames_timeout: Duration::from_millis(800),
            ..base.clone()
        };
        let partial = loop {
            let pick = Pick::At(vec![0, 1000, 150_000]);
            match pictures_of("mp4", &long, pick, &partial_cfg).await {
                Err(MediaError::Timeout) if partial_cfg.frames_timeout.as_secs() < 20 => {
                    partial_cfg.frames_timeout *= 2;
                }
                done => break done.unwrap_or_else(|e| panic!("{kind} partial: {e}")),
            }
        };
        assert!(!partial.complete, "{kind}");
        assert!(
            !partial.frames.is_empty() && partial.frames.len() < 3,
            "{kind}: {}",
            partial.frames.len()
        );
        assert_eq!(partial.frames[0].at_ms, 0, "{kind}");

        // Ask only for 150s with short timeout: 0 frames so far -> Timeout.
        let none_cfg = SandboxConfig {
            frames_timeout: Duration::from_millis(200),
            ..base.clone()
        };
        assert_eq!(
            pictures_of("mp4", &long, Pick::At(vec![150_000]), &none_cfg)
                .await
                .err(),
            Some(MediaError::Timeout),
            "{kind} none so far"
        );

        // `frames` still returns only Timeout, never partial results.
        assert_eq!(
            frames_of("mp4", &long, (60, 120), &partial_cfg).await.err(),
            Some(MediaError::Timeout),
            "{kind} frames"
        );
    }

    // Decoder stops after last wanted picture: At([0]) takes far less than reaching 150s.
    let mut took = Vec::new();
    for at in [0, 150_000] {
        let started = Instant::now();
        let found = pictures_of("mp4", &long, Pick::At(vec![at]), &sidecar_base)
            .await
            .unwrap();
        took.push(started.elapsed());
        assert!(found.complete);
        assert_eq!(found.frames.len(), 1);
    }
    assert!(
        took[0] * 2 < took[1],
        "decoder did not stop after last wanted picture ({took:?})"
    );
}

#[tokio::test]
async fn pictures_does_not_take_frame_permit_or_raster_slots() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let png = make_raster_bytes(ImageFormat::Png, 8, 8);
    let slow_frames = SandboxConfig {
        decode_bin: Some(script(dir.path(), "slow-frames.sh", "sleep 2")),
        ..frames_config(dir.path())
    };
    let slow_validate = SandboxConfig {
        decode_bin: Some(script(
            dir.path(),
            "slow-val.sh",
            "sleep 2; printf '8x8\\n'",
        )),
        ..frames_config(dir.path())
    };

    // Occupy the frame_permit and all MAX_CONCURRENT_RASTER_DECODERS slots.
    let frame_job = {
        let (png, cfg) = (png.clone(), slow_frames);
        tokio::spawn(async move { frames_of("png", &png, (5, 1), &cfg).await })
    };
    let mut val_jobs = Vec::new();
    for _ in 0..media::MAX_CONCURRENT_RASTER_DECODERS {
        let (png, cfg) = (png.clone(), slow_validate.clone());
        val_jobs.push(tokio::spawn(async move {
            let mut scratch = scratch_from(&png, &cfg.scratch_dir).await;
            media::validate_with(&mut scratch, &format_facts("png"), &cfg).await
        }));
    }
    sleep(Duration::from_millis(150)).await;

    // `pictures` uses the real binary and still succeeds immediately without waiting for either pool.
    let got = pictures_of("png", &png, Pick::At(vec![0]), &frames_config(dir.path()))
        .await
        .unwrap();
    assert!(got.complete);
    assert_eq!(got.frames.len(), 1);

    let _ = frame_job.await;
    for j in val_jobs {
        let _ = j.await;
    }
}

#[tokio::test]
async fn op_pictures_waits_within_limit_while_frames_and_poster_answer_busy() {
    let dir = tempfile::tempdir().unwrap();
    let long = long_slow_video(dir.path());
    let short_mp4 = green_with_red_middle("short.mp4", "10", MP4);
    let socket = test_sidecar(dir.path(), SandboxConfig::default());
    let base = SandboxConfig {
        socket: Some(socket.clone()),
        scratch_dir: dir.path().to_path_buf(),
        ..SandboxConfig::default()
    };

    // Job 1 holds the sidecar for ~1.8s (times out at 1800ms).
    let job1_cfg = SandboxConfig {
        frames_timeout: Duration::from_millis(1800),
        ..base.clone()
    };
    let job1 = {
        let (long, cfg) = (long.clone(), job1_cfg);
        tokio::spawn(async move {
            pictures_of("mp4", &long, Pick::At(vec![0, 1000, 150_000]), &cfg).await
        })
    };
    sleep(Duration::from_millis(200)).await;

    // OP_FRAMES answers Busy immediately.
    let t0 = Instant::now();
    assert_eq!(
        frames_of("mp4", &short_mp4, (1, 10), &base).await.err(),
        Some(MediaError::Busy)
    );
    assert!(t0.elapsed() < Duration::from_millis(400));

    // OP_POSTER answers Busy immediately.
    let t0 = Instant::now();
    let mut poster_scratch = scratch_from(&short_mp4, dir.path()).await;
    assert_eq!(
        sandbox::extract_poster(&mut poster_scratch, VideoFormat::Mp4, &base)
            .await
            .err(),
        Some(MediaError::Busy)
    );
    assert!(t0.elapsed() < Duration::from_millis(400));

    // Second OP_PICTURES job with short time limit (300ms < remaining ~2300ms) -> Busy.
    let short_wait = SandboxConfig {
        frames_timeout: Duration::from_millis(300),
        ..base.clone()
    };
    assert_eq!(
        pictures_of("mp4", &short_mp4, Pick::At(vec![2000]), &short_wait)
            .await
            .err(),
        Some(MediaError::Busy)
    );

    // Third OP_PICTURES job with enough time limit (10s) waits for Job 1 and succeeds.
    let long_wait = SandboxConfig {
        frames_timeout: Duration::from_secs(10),
        ..base.clone()
    };
    let waited = pictures_of("mp4", &short_mp4, Pick::At(vec![2000]), &long_wait)
        .await
        .unwrap();
    assert!(waited.complete);
    assert_eq!(waited.frames.len(), 1);
    assert_colour(picture_pixel(&waited, 0, 192, 192), RED);

    // Pick::Sampled on video over OP_PICTURES also succeeds via the sidecar.
    let sampled = pictures_of(
        "mp4",
        &short_mp4,
        Pick::Sampled(Sampling {
            seconds: 1,
            max_frames: 2,
        }),
        &base,
    )
    .await
    .unwrap();
    assert!(sampled.complete);
    assert!((1..=2).contains(&sampled.frames.len()));

    // It only had to hold the sidecar: how far it got depends on the machine.
    let _ = job1.await.unwrap();

    // Old sidecar answering STATUS_INVALID maps to SandboxUnavailable.
    let old_sock = dir.path().join("old.sock");
    let listener = tokio::net::UnixListener::bind(&old_sock).unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 16];
        let _ = stream.read_exact(&mut hdr).await;
        let _ = stream.write_all(b"0X0R\x01\0\0\0\0").await;
    });
    let old_cfg = SandboxConfig {
        socket: Some(old_sock),
        ..base
    };
    assert_eq!(
        pictures_of("mp4", &short_mp4, Pick::At(vec![0]), &old_cfg)
            .await
            .err(),
        Some(MediaError::SandboxUnavailable)
    );
}

#[tokio::test]
async fn abandoned_op_pictures_client_frees_sidecar_within_two_seconds() {
    let dir = tempfile::tempdir().unwrap();
    let long = long_slow_video(dir.path());
    let short_mp4 = green_with_red_middle("short.mp4", "10", MP4);
    let socket = test_sidecar(dir.path(), SandboxConfig::default());
    let cfg = SandboxConfig {
        socket: Some(socket),
        scratch_dir: dir.path().to_path_buf(),
        frames_timeout: Duration::from_secs(30),
        ..SandboxConfig::default()
    };

    let mut scratch = scratch_from(&long, dir.path()).await;
    let abandoned = tokio::time::timeout(
        Duration::from_millis(800),
        media::pictures(
            &mut scratch,
            &format_facts("mp4"),
            Pick::At(vec![90_000]),
            &cfg,
        ),
    )
    .await;
    assert!(abandoned.is_err(), "job finished too fast to abandon");

    // Within 2 seconds, a new job must succeed (proving sidecar freed the lock).
    let follow = SandboxConfig {
        frames_timeout: Duration::from_secs(2),
        ..cfg
    };
    let started = Instant::now();
    let got = pictures_of("mp4", &short_mp4, Pick::At(vec![2000]), &follow)
        .await
        .expect("sidecar was not freed within 2 seconds");
    assert!(got.complete);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn pictures_say_the_size_as_shown_natively_and_from_a_sidecar() {
    let _raster = RASTER_SLOTS.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let native = frames_config(dir.path());
    let sidecar = SandboxConfig {
        socket: Some(test_sidecar(dir.path(), frames_config(dir.path()))),
        ..frames_config(dir.path())
    };
    let plain = dir.path().join("plain.mp4");
    fs::write(&plain, green_with_red_middle("p.mp4", "10", MP4)).unwrap();
    let turned = encode(
        "turned.mp4",
        &[
            "-display_rotation",
            "90",
            "-i",
            plain.to_str().unwrap(),
            "-c",
            "copy",
        ],
    );
    for (name, config) in [("native", &native), ("sidecar", &sidecar)] {
        let got = pictures_of("mp4", &turned, Pick::At(vec![2000]), config)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got.size, Some((48, 64)), "{name}");
        assert_eq!(got.frames.len(), 1, "{name}");
    }
}

/// `tests/media-sandbox.sh` runs this against the real container.
#[tokio::test]
#[ignore = "needs MEDIA_FRAMES_SOCKET"]
async fn pictures_from_a_running_sidecar() {
    let socket = std::env::var_os("MEDIA_FRAMES_SOCKET").expect("MEDIA_FRAMES_SOCKET");
    let dir = tempfile::tempdir().unwrap();
    let config = SandboxConfig {
        socket: Some(socket.into()),
        ..frames_config(dir.path())
    };
    let video = green_with_red_middle("sidecar.mp4", "10", MP4);
    let got = pictures_of("mp4", &video, Pick::At(vec![2000]), &config)
        .await
        .unwrap();
    assert!(got.complete);
    assert_eq!(got.size, Some((64, 48)));
    assert_eq!(got.frames.len(), 1);
    assert_eq!(got.frames[0].at_ms, 2000);
    assert_eq!(got.frames[0].background, None);
    assert_colour(picture_pixel(&got, 0, 192, 192), RED);
}

#[sqlx::test]
async fn staged_media_gets_facts_only_when_it_validates(pool: PgPool) {
    let _raster = RASTER_SLOTS.lock().await;
    let (root, catalog) = support::catalog(&pool, Limits::default());
    let config = SandboxConfig {
        scratch_dir: root.path().to_path_buf(),
        decode_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_0x0"))),
        ..SandboxConfig::default()
    };
    let mut png = std::io::Cursor::new(Vec::new());
    DynamicImage::new_rgb8(2, 3)
        .write_to(&mut png, ImageFormat::Png)
        .unwrap();
    let broken = b"\x89PNG\r\n\x1a\nnot a picture".to_vec();

    for (bytes, expected) in [
        (
            png.into_inner(),
            Some(MediaFacts::Image {
                width: 2,
                height: 3,
            }),
        ),
        (broken, None),
    ] {
        let staged = catalog
            .stage(stream::iter([Ok(Bytes::from(bytes))]).boxed())
            .await
            .unwrap();
        let mut facts = catalog.inspect(&staged).await.unwrap();
        assert!(media::needs_validation(&facts, ".png"));
        assert!(!media::needs_validation(&facts, ".txt"));
        media::validate_staged(&catalog, &staged, &mut facts, root.path(), 4096, &config)
            .await
            .unwrap();
        assert_eq!(facts.media, expected);
    }
    let saved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.generation_facts WHERE media_kind IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(saved, 1);
}

// --- Pictures for chats ---

async fn publish_as(
    catalog: &Catalog,
    bytes: Vec<u8>,
    extension: &str,
    media: Option<MediaFacts>,
) -> zero_host::catalog::Resolved {
    let staged = catalog
        .stage(stream::iter([Ok(Bytes::from(bytes))]).boxed())
        .await
        .unwrap();
    let mut facts = catalog.inspect(&staged).await.unwrap();
    facts.media = media;
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    let name = CanonicalName::new(format!("a{extension}"), extension);
    let link = catalog
        .publish_inspected(staged, name, facts, Retention::Fixed { days: 1 })
        .await
        .unwrap();
    let path = format!("{}{}", link.id, link.extension);
    catalog.resolve(&path).await.unwrap()
}

async fn check_first_page(config: &SandboxConfig) {
    let mut input = scratch_from(&support::pdf(12, RED), &config.scratch_dir).await;
    let page = sandbox::first_page(&mut input, config).await.unwrap();
    assert_eq!(page.pages, 12);
    let picture = image::load_from_memory(&page.jpeg).unwrap().into_rgb8();
    assert_eq!(picture.dimensions(), (1024, 1024));
    assert_colour(picture.get_pixel(512, 512).0, RED);

    let mut broken = scratch_from(b"%PDF-1.4\nnothing else", &config.scratch_dir).await;
    assert_eq!(
        sandbox::first_page(&mut broken, config).await,
        Err(MediaError::Invalid)
    );
}

#[tokio::test]
async fn a_pdf_gives_its_first_page_natively_and_from_a_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let native = frames_config(dir.path());
    check_first_page(&native).await;
    let socket = Some(test_sidecar(dir.path(), native.clone()));
    check_first_page(&SandboxConfig { socket, ..native }).await;
}

/// `tests/media-sandbox.sh` runs this against the real container.
#[tokio::test]
#[ignore = "needs MEDIA_FRAMES_SOCKET"]
async fn a_first_page_from_a_running_sidecar() {
    let socket = std::env::var_os("MEDIA_FRAMES_SOCKET").expect("MEDIA_FRAMES_SOCKET");
    let dir = tempfile::tempdir().unwrap();
    let native = frames_config(dir.path());
    let socket = Some(socket.into());
    check_first_page(&SandboxConfig { socket, ..native }).await;
}

#[sqlx::test]
async fn images_and_pdfs_have_a_small_picture(pool: PgPool) {
    let _raster = RASTER_SLOTS.lock().await;
    let (root, catalog) = support::catalog(&pool, Limits::default());
    let config = frames_config(root.path());
    let cache = PosterCache::new(2, 8, 8 * 1024 * 1024);
    let draw = async |file: &_| {
        let jpeg = media::poster_with(file, &catalog, &config, &cache, root.path()).await?;
        Ok::<_, MediaError>(image::load_from_memory(&jpeg).unwrap().into_rgb8())
    };
    let size = |width, height| Some(MediaFacts::Image { width, height });

    // Made smaller, and what is clear becomes white.
    let wide = RgbaImage::from_fn(3000, 1500, |x, _| {
        Rgba([255, 0, 0, if x < 1500 { 0 } else { 255 }])
    });
    let png = publish_as(
        &catalog,
        still(ImageFormat::Png, wide),
        ".png",
        size(3000, 1500),
    )
    .await;
    let picture = draw(&png).await.unwrap();
    assert_eq!(picture.dimensions(), (1024, 512));
    assert_colour(picture.get_pixel(100, 256).0, [255, 255, 255]);
    assert_colour(picture.get_pixel(900, 256).0, RED);

    // Turned the way it is shown, and never made larger.
    let image = RgbaImage::from_fn(64, 32, |x, _| {
        let [r, g, b] = if x < 32 { RED } else { BLUE };
        Rgba([r, g, b, 255])
    });
    let jpeg = still(ImageFormat::Jpeg, image);
    let mut turned = jpeg[..2].to_vec();
    turned.extend_from_slice(b"\xff\xe1\x00\x22Exif\0\0II*\0\x08\0\0\0\x01\0");
    turned.extend_from_slice(b"\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0");
    turned.extend_from_slice(&jpeg[2..]);
    let photo = publish_as(&catalog, turned, ".jpg", size(64, 32)).await;
    let picture = draw(&photo).await.unwrap();
    assert_eq!(picture.dimensions(), (32, 64));
    assert_colour(picture.get_pixel(16, 8).0, RED);
    assert_colour(picture.get_pixel(16, 56).0, BLUE);

    // The page count is known from then on.
    let pdf = publish_as(&catalog, support::pdf(3, BLUE), ".PDF", None).await;
    assert_eq!(pdf.pages, None);
    assert_colour(draw(&pdf).await.unwrap().get_pixel(512, 512).0, BLUE);
    let path = format!("{}.PDF", pdf.link.id);
    assert_eq!(catalog.resolve(&path).await.unwrap().pages, Some(3));

    // That a page cannot be drawn is remembered: nobody is asked again.
    let broken = publish_as(&catalog, b"%PDF-1.4 broken".to_vec(), ".pdf", None).await;
    assert_eq!(draw(&broken).await, Err(MediaError::Invalid));
    let gone = SandboxConfig {
        socket: Some(root.path().join("gone.sock")),
        ..config.clone()
    };
    let again = media::poster_with(&broken, &catalog, &gone, &cache, root.path()).await;
    assert_eq!(again, Err(MediaError::Invalid));

    // Too large, before anything is copied.
    let small = SandboxConfig {
        picture_max_bytes: pdf.size - 1,
        ..config.clone()
    };
    let none = PosterCache::new(2, 8, 1024);
    let large = media::poster_with(&pdf, &catalog, &small, &none, root.path()).await;
    assert_eq!(large, Err(MediaError::TooLarge));

    // Only what is called a PDF, too.
    let other = publish_as(&catalog, support::pdf(1, BLUE), ".txt", None).await;
    assert!(!media::has_poster(&other));
    assert_eq!(draw(&other).await, Err(MediaError::Unsupported));
}

/// Noise does not fit at the first quality.
#[tokio::test]
async fn noisy_pictures_are_squeezed() {
    let dir = tempfile::tempdir().unwrap();
    let mut seed = 1u32;
    let noise = RgbaImage::from_fn(1024, 1024, |_, _| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let [_, r, g, b] = seed.to_le_bytes();
        Rgba([r, g, b, 255])
    });
    let png = dir.path().join("noise.png");
    fs::write(&png, still(ImageFormat::Png, noise)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_0x0"))
        .args(["decode-raster", "--format", "png", "--thumbnail", "--input"])
        .arg(&png)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        out.stdout.len() <= media::THUMBNAIL_BYTES,
        "{}",
        out.stdout.len()
    );
}

#[sqlx::test]
async fn pictures_for_chats_leave_uploads_alone(pool: PgPool) {
    let _raster = RASTER_SLOTS.lock().await;
    let (root, catalog) = support::catalog(&pool, Limits::default());
    let dir = root.path();
    let with = |worker: PathBuf| SandboxConfig {
        decode_bin: Some(worker),
        ..frames_config(dir)
    };

    // Thumbnails take none of the slots in which uploaded pictures are checked.
    let drawing = with(script(dir, "draw.sh", "sleep 2"));
    let checking = with(script(dir, "check.sh", "sleep 0.5; printf '1x1\\n'"));
    let png = make_raster_bytes(ImageFormat::Png, 4, 4);
    let facts = Some(MediaFacts::Image {
        width: 4,
        height: 4,
    });
    let file = publish_as(&catalog, png.clone(), ".png", facts).await;
    let drawn = tokio::spawn({
        let (catalog, dir) = (catalog.clone(), dir.to_path_buf());
        async move { media::poster_with(&file, &catalog, &drawing, &PosterCache::default(), &dir).await }
    });
    sleep(Duration::from_millis(300)).await;
    let uploads = (0..media::MAX_CONCURRENT_RASTER_DECODERS).map(|_| async {
        let mut scratch = scratch_from(&png, dir).await;
        media::validate_with(&mut scratch, &format_facts("png"), &checking).await
    });
    for checked in futures_util::future::join_all(uploads).await {
        assert!(checked.is_ok(), "{checked:?}");
    }
    assert!(!drawn.is_finished());
    assert!(drawn.await.unwrap().is_err());

    // A PDF that takes forever ends before a video has waited too long for its turn.
    let slow = SandboxConfig {
        // The sandbox runs programs of the system only, so the file is the script.
        pdfinfo_bin: "/usr/bin/bash".into(),
        ..frames_config(dir)
    };
    let config = SandboxConfig {
        socket: Some(test_sidecar(dir, slow)),
        ..frames_config(dir)
    };
    let mut pdf = scratch_from(b"sleep 60", dir).await;
    let mut other = scratch_from(b"sleep 60", dir).await;
    let mut video = scratch_from(&make_video_bytes("mp4"), dir).await;
    let (page, (second, probe)) = tokio::join!(sandbox::first_page(&mut pdf, &config), async {
        sleep(Duration::from_millis(300)).await;
        tokio::join!(
            sandbox::first_page(&mut other, &config),
            sandbox::probe_video(&mut video, VideoFormat::Mp4, &config)
        )
    });
    assert_eq!(page, Err(MediaError::Timeout));
    assert_eq!(second, Err(MediaError::Busy));
    assert!(probe.is_ok(), "{probe:?}");
}
