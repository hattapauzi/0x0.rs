use std::{
    env, fs,
    io::{self, ErrorKind},
    net::UdpSocket,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use serde::Deserialize;
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom},
    net::{UnixListener, UnixStream},
    process::Command,
    sync::Mutex,
    time::timeout,
};

use super::{MAX_MEDIA_DIMENSION, MAX_POSTER_BYTES, MAX_PROBE_BYTES, MediaError};
use crate::storage::Scratch;

const REQ_MAGIC: &[u8; 4] = b"0X0M";
const RESP_MAGIC: &[u8; 4] = b"0X0R";
const PROTO_VERSION: u8 = 1;
const OP_PROBE: u8 = 1;
const OP_POSTER: u8 = 2;

const STATUS_OK: u8 = 0;
const STATUS_INVALID: u8 = 1;
const STATUS_TIMEOUT: u8 = 2;
const STATUS_BUSY: u8 = 3;
const STATUS_UNAVAILABLE: u8 = 4;
const STATUS_TOO_LARGE: u8 = 5;

const MAX_STDERR_BYTES: usize = 8 * 1024;
const MAX_FSIZE_BYTES: u64 = 8 * 1024 * 1024;
// Calibrated on host ffmpeg n9.1 (shared vulkan/placebo/llvm libs) and Debian ffmpeg 5.1.9
// for 720p MP4/WebM probing and poster extraction.
const MAX_VIRTUAL_MEM_BYTES: u64 = 1024 * 1024 * 1024;
/// Default sidecar max input (96 MiB), leaving headroom inside Compose's 128 MiB `/tmp` tmpfs
/// and 512 MiB container `mem_limit`.
pub const SIDECAR_DEFAULT_MAX_INPUT: u64 = 96 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoFormat {
    Mp4,
    Webm,
}

impl VideoFormat {
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "mp4" => Some(Self::Mp4),
            "webm" => Some(Self::Webm),
            _ => None,
        }
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::Mp4 => 1,
            Self::Webm => 2,
        }
    }

    fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Mp4),
            2 => Some(Self::Webm),
            _ => None,
        }
    }

    pub fn demuxer(self) -> &'static str {
        match self {
            Self::Mp4 => "mov,mp4,m4a,3gp,3g2,mj2",
            Self::Webm => "matroska,webm",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// When set, ALL video probe/poster jobs are routed to this Unix domain socket
    /// sidecar. If missing or unavailable, callers fail closed and NEVER fall back
    /// to local `bwrap` or unsandboxed execution.
    pub socket: Option<PathBuf>,
    pub bwrap_bin: PathBuf,
    pub ffprobe_bin: PathBuf,
    pub ffmpeg_bin: PathBuf,
    pub timeout: Duration,
    pub max_input_bytes: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            socket: None,
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            ffprobe_bin: PathBuf::from("/usr/bin/ffprobe"),
            ffmpeg_bin: PathBuf::from("/usr/bin/ffmpeg"),
            timeout: Duration::from_secs(10),
            max_input_bytes: SIDECAR_DEFAULT_MAX_INPUT,
        }
    }
}

impl SandboxConfig {
    pub fn with_socket(socket: Option<PathBuf>, max_input_bytes: u64) -> Self {
        Self {
            socket,
            max_input_bytes,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeInfo {
    pub width: u32,
    pub height: u32,
    pub duration_ms: Option<u64>,
}

#[derive(Debug)]
pub struct CommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Deserialize)]
struct FfprobeJson {
    #[serde(default)]
    streams: Vec<FfprobeStream>,
    #[serde(default)]
    format: Option<FfprobeFormat>,
}

#[derive(Deserialize)]
struct FfprobeStream {
    #[serde(default)]
    codec_type: Option<String>,
    #[serde(default)]
    width: Option<u64>,
    #[serde(default)]
    height: Option<u64>,
}

#[derive(Deserialize)]
struct FfprobeFormat {
    #[serde(default)]
    duration: Option<String>,
}

pub async fn probe_video(
    input: &mut Scratch,
    format: VideoFormat,
    config: &SandboxConfig,
) -> Result<ProbeInfo, MediaError> {
    let raw = if let Some(socket) = &config.socket {
        call_sidecar(socket, OP_PROBE, format, input, config, MAX_PROBE_BYTES).await?
    } else {
        let (_dir, input_path, out_dir) =
            copy_to_job_paths(input, &env::temp_dir(), config.max_input_bytes).await?;
        let args = ffprobe_args(format, "/in/input");
        let output = run_bwrap_command(
            config,
            &input_path,
            &out_dir,
            &config.ffprobe_bin,
            &args,
            MAX_PROBE_BYTES,
            config.timeout,
        )
        .await?;
        Bytes::from(output.stdout)
    };
    parse_probe_json(&raw)
}

pub async fn extract_poster(
    input: &mut Scratch,
    format: VideoFormat,
    config: &SandboxConfig,
) -> Result<Bytes, MediaError> {
    let jpeg = if let Some(socket) = &config.socket {
        call_sidecar(socket, OP_POSTER, format, input, config, MAX_POSTER_BYTES).await?
    } else {
        let (_dir, input_path, out_dir) =
            copy_to_job_paths(input, &env::temp_dir(), config.max_input_bytes).await?;
        let args = ffmpeg_poster_args(format, "/in/input");
        let output = run_bwrap_command(
            config,
            &input_path,
            &out_dir,
            &config.ffmpeg_bin,
            &args,
            MAX_POSTER_BYTES,
            config.timeout,
        )
        .await?;
        Bytes::from(output.stdout)
    };
    validate_poster_jpeg(&jpeg)?;
    Ok(jpeg)
}

fn ffprobe_args(format: VideoFormat, input_path: &str) -> Vec<&str> {
    let mut args = vec![
        "-v",
        "error",
        "-protocol_whitelist",
        "file,pipe",
        "-f",
        format.demuxer(),
    ];
    if format == VideoFormat::Mp4 {
        args.extend(["-enable_drefs", "0", "-use_absolute_path", "0"]);
    }
    args.extend([
        "-show_entries",
        "format=duration:stream=codec_type,width,height,codec_name",
        "-of",
        "json",
        "-i",
        input_path,
    ]);
    args
}

fn ffmpeg_poster_args(format: VideoFormat, input_path: &str) -> Vec<&str> {
    let mut args = vec![
        "-v",
        "error",
        "-nostdin",
        "-protocol_whitelist",
        "file,pipe",
        "-f",
        format.demuxer(),
    ];
    if format == VideoFormat::Mp4 {
        args.extend(["-enable_drefs", "0", "-use_absolute_path", "0"]);
    }
    args.extend([
        "-threads",
        "1",
        "-i",
        input_path,
        "-map",
        "0:v:0",
        "-sn",
        "-dn",
        "-an",
        "-frames:v",
        "1",
        "-vf",
        "scale='min(640,iw)':-2",
        "-f",
        "image2pipe",
        "-vcodec",
        "mjpeg",
        "-q:v",
        "5",
        "pipe:1",
    ]);
    args
}

fn validate_poster_jpeg(bytes: &[u8]) -> Result<(), MediaError> {
    if bytes.len() > MAX_POSTER_BYTES {
        return Err(MediaError::TooLarge);
    }
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Err(MediaError::Invalid);
    }
    Ok(())
}

pub fn parse_probe_json(bytes: &[u8]) -> Result<ProbeInfo, MediaError> {
    if bytes.is_empty() || bytes.len() > MAX_PROBE_BYTES {
        return Err(MediaError::Invalid);
    }
    let parsed: FfprobeJson = serde_json::from_slice(bytes).map_err(|_| MediaError::Invalid)?;
    let video = parsed
        .streams
        .iter()
        .find(|s| s.codec_type.as_deref() == Some("video"))
        .ok_or(MediaError::Invalid)?;
    let width = video
        .width
        .and_then(|w| u32::try_from(w).ok())
        .filter(|&w| w > 0)
        .ok_or(MediaError::Invalid)?;
    let height = video
        .height
        .and_then(|h| u32::try_from(h).ok())
        .filter(|&h| h > 0)
        .ok_or(MediaError::Invalid)?;
    if width > MAX_MEDIA_DIMENSION || height > MAX_MEDIA_DIMENSION {
        return Err(MediaError::TooLarge);
    }
    let duration_ms = match parsed.format.and_then(|f| f.duration) {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("N/A") {
                None
            } else {
                let secs: f64 = trimmed.parse().map_err(|_| MediaError::Invalid)?;
                if !secs.is_finite() || secs < 0.0 {
                    return Err(MediaError::Invalid);
                }
                let ms = secs * 1000.0;
                if !ms.is_finite() || ms < 0.0 || ms > (i64::MAX as f64) {
                    return Err(MediaError::Invalid);
                }
                Some(ms.round() as u64)
            }
        }
    };
    Ok(ProbeInfo {
        width,
        height,
        duration_ms,
    })
}

async fn copy_to_job_paths(
    input: &mut Scratch,
    root: &Path,
    max_bytes: u64,
) -> Result<(TempDir, PathBuf, PathBuf), MediaError> {
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(root)
        .map_err(|_| MediaError::Unavailable)?;
    let input_path = dir.path().join("input");
    let out_dir = dir.path().join("out");
    fs::create_dir(&out_dir).map_err(|_| MediaError::Unavailable)?;
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| MediaError::Unavailable)?;

    let src = input.file_mut();
    src.seek(SeekFrom::Start(0))
        .await
        .map_err(|_| MediaError::Unavailable)?;
    let size = src
        .metadata()
        .await
        .map_err(|_| MediaError::Unavailable)?
        .len();
    if size == 0 {
        return Err(MediaError::Invalid);
    }
    if size > max_bytes {
        return Err(MediaError::TooLarge);
    }

    let mut dst = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&input_path)
        .await
        .map_err(|_| MediaError::Unavailable)?;
    let mut copied = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = src
            .read(&mut buf)
            .await
            .map_err(|_| MediaError::Unavailable)?;
        if n == 0 {
            break;
        }
        copied = copied
            .checked_add(n as u64)
            .filter(|&total| total <= max_bytes)
            .ok_or(MediaError::TooLarge)?;
        dst.write_all(&buf[..n])
            .await
            .map_err(|_| MediaError::Unavailable)?;
    }
    dst.flush().await.map_err(|_| MediaError::Unavailable)?;
    drop(dst);
    Ok((dir, input_path, out_dir))
}

/// Execute `program` with `args` inside a disposable unprivileged `bwrap` sandbox.
pub async fn run_bwrap_command(
    config: &SandboxConfig,
    input_file: &Path,
    out_dir: &Path,
    program: &Path,
    args: &[&str],
    max_stdout: usize,
    wall_timeout: Duration,
) -> Result<CommandOutput, MediaError> {
    let mut cmd = Command::new(&config.bwrap_bin);
    cmd.arg("--unshare-all")
        .arg("--die-with-parent")
        .arg("--new-session")
        .arg("--clearenv")
        .arg("--ro-bind")
        .arg("/usr")
        .arg("/usr")
        .arg("--ro-bind")
        .arg("/lib")
        .arg("/lib")
        .arg("--ro-bind-try")
        .arg("/lib64")
        .arg("/lib64")
        .arg("--ro-bind-try")
        .arg("/bin")
        .arg("/bin")
        .arg("--ro-bind-try")
        .arg("/etc/ld.so.cache")
        .arg("/etc/ld.so.cache")
        .arg("--dev")
        .arg("/dev")
        .arg("--proc")
        .arg("/proc")
        .arg("--size")
        .arg("67108864")
        .arg("--tmpfs")
        .arg("/tmp")
        .arg("--dir")
        .arg("/in")
        .arg("--dir")
        .arg("/out")
        .arg("--ro-bind")
        .arg(input_file)
        .arg("/in/input")
        .arg("--bind")
        .arg(out_dir)
        .arg("/out")
        .arg("--")
        .arg(program)
        .args(args);
    spawn_and_collect(cmd, max_stdout, wall_timeout, true).await
}

async fn spawn_and_collect(
    mut cmd: Command,
    max_stdout: usize,
    wall_timeout: Duration,
    is_bwrap: bool,
) -> Result<CommandOutput, MediaError> {
    let cpu_secs = wall_timeout.as_secs().saturating_add(2).max(2);
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // SAFETY: pre_exec only invokes async-signal-safe libc syscalls with no heap allocation.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            close_fds_above_stderr();
            set_rlimit(libc::RLIMIT_CPU, cpu_secs)?;
            set_rlimit(libc::RLIMIT_FSIZE, MAX_FSIZE_BYTES)?;
            set_rlimit(libc::RLIMIT_NOFILE, 128)?;
            set_rlimit(libc::RLIMIT_AS, MAX_VIRTUAL_MEM_BYTES)?;
            // RLIMIT_NPROC is accounted per real UID on Linux and would collide with sibling
            // host processes/threads under the same UID; Docker Compose enforces `pids_limit: 64`
            // on the dedicated `media` sidecar, and ffmpeg runs with `-threads 1`.
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|_| {
        if is_bwrap {
            MediaError::SandboxUnavailable
        } else {
            MediaError::Unavailable
        }
    })?;
    let pid = child.id();
    let stdout = child.stdout.take().ok_or(MediaError::Unavailable)?;
    let stderr = child.stderr.take().ok_or(MediaError::Unavailable)?;

    let job = async {
        let out_fut = read_bounded(stdout, max_stdout);
        let err_fut = read_bounded_truncate(stderr, MAX_STDERR_BYTES);
        tokio::pin!(out_fut);
        tokio::pin!(err_fut);

        let mut out_done: Option<Vec<u8>> = None;
        let mut err_done: Option<Vec<u8>> = None;

        // Abort immediately if stdout exceeds `max_stdout` rather than waiting for wall_timeout.
        while out_done.is_none() || err_done.is_none() {
            tokio::select! {
                res = &mut out_fut, if out_done.is_none() => {
                    out_done = Some(res?);
                }
                res = &mut err_fut, if err_done.is_none() => {
                    err_done = Some(res.map_err(|_| MediaError::Unavailable)?);
                }
            }
        }

        let status = child.wait().await.map_err(|_| MediaError::Unavailable)?;
        Ok::<_, MediaError>((
            status,
            out_done.unwrap_or_default(),
            err_done.unwrap_or_default(),
        ))
    };

    match timeout(wall_timeout, job).await {
        Ok(Ok((status, out, err))) => {
            if !status.success() {
                let err_text = String::from_utf8_lossy(&err);
                if is_bwrap && err_text.contains("bwrap:") {
                    return Err(MediaError::SandboxUnavailable);
                }
                return Err(MediaError::Invalid);
            }
            Ok(CommandOutput {
                stdout: out,
                stderr: err,
            })
        }
        Ok(Err(e)) => {
            kill_process_group(pid);
            let _ = child.wait().await;
            Err(e)
        }
        Err(_) => {
            kill_process_group(pid);
            let _ = child.wait().await;
            Err(MediaError::Timeout)
        }
    }
}

fn kill_process_group(pid: Option<u32>) {
    if let Some(pid) = pid
        && let Ok(pgid) = i32::try_from(pid)
        && pgid > 1
    {
        // SAFETY: pgid was placed in its own process group by setpgid(0, 0).
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

fn close_fds_above_stderr() {
    // CLOSE_RANGE_CLOEXEC ensures execve atomically closes every inherited FD > 2
    // without disturbing std::process::Command's internal exec-error status pipe.
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            u32::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    if rc != 0 {
        for fd in 3..1024 {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 {
                unsafe {
                    let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
        }
    }
}

fn set_rlimit(resource: libc::__rlimit_resource_t, value: u64) -> io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    let rc = unsafe { libc::setrlimit(resource, &lim) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|_| MediaError::Unavailable)?;
        if n == 0 {
            break;
        }
        let next_len = out.len().checked_add(n).ok_or(MediaError::TooLarge)?;
        if next_len > limit {
            return Err(MediaError::TooLarge);
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

async fn read_bounded_truncate<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < limit {
            let take = n.min(limit - out.len());
            out.extend_from_slice(&buf[..take]);
        }
    }
    Ok(out)
}

async fn call_sidecar(
    socket: &Path,
    op: u8,
    format: VideoFormat,
    input: &mut Scratch,
    config: &SandboxConfig,
    max_resp: usize,
) -> Result<Bytes, MediaError> {
    let deadline = config.timeout.saturating_add(Duration::from_secs(2));
    let work = async {
        let src = input.file_mut();
        src.seek(SeekFrom::Start(0))
            .await
            .map_err(|_| MediaError::Unavailable)?;
        let size = src
            .metadata()
            .await
            .map_err(|_| MediaError::Unavailable)?
            .len();
        if size == 0 {
            return Err(MediaError::Invalid);
        }
        if size > config.max_input_bytes {
            return Err(MediaError::TooLarge);
        }

        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;

        let mut header = [0u8; 16];
        header[0..4].copy_from_slice(REQ_MAGIC);
        header[4] = PROTO_VERSION;
        header[5] = op;
        header[6] = format.as_u8();
        header[7] = 0;
        header[8..16].copy_from_slice(&size.to_be_bytes());
        stream
            .write_all(&header)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;

        let mut sent = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = src
                .read(&mut buf)
                .await
                .map_err(|_| MediaError::Unavailable)?;
            if n == 0 {
                break;
            }
            sent = sent
                .checked_add(n as u64)
                .filter(|&v| v <= size)
                .ok_or(MediaError::Integrity)?;
            stream
                .write_all(&buf[..n])
                .await
                .map_err(|_| MediaError::SandboxUnavailable)?;
        }
        if sent != size {
            return Err(MediaError::Integrity);
        }
        stream
            .shutdown()
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;

        let mut resp_hdr = [0u8; 9];
        stream
            .read_exact(&mut resp_hdr)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;
        if &resp_hdr[0..4] != RESP_MAGIC {
            return Err(MediaError::SandboxUnavailable);
        }
        let status = resp_hdr[4];
        let payload_len =
            u32::from_be_bytes([resp_hdr[5], resp_hdr[6], resp_hdr[7], resp_hdr[8]]) as usize;
        if payload_len > max_resp {
            return Err(MediaError::TooLarge);
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|_| MediaError::SandboxUnavailable)?;
        }

        match status {
            STATUS_OK => Ok(Bytes::from(payload)),
            STATUS_INVALID => Err(MediaError::Invalid),
            STATUS_TIMEOUT => Err(MediaError::Timeout),
            STATUS_BUSY => Err(MediaError::Busy),
            STATUS_TOO_LARGE => Err(MediaError::TooLarge),
            STATUS_UNAVAILABLE => Err(MediaError::SandboxUnavailable),
            _ => Err(MediaError::SandboxUnavailable),
        }
    };

    timeout(deadline, work)
        .await
        .unwrap_or(Err(MediaError::Timeout))
}

/// Mandatory runtime containment self-check executed by `0x0 media-sandbox`
/// before binding its IPC socket. Refuses to start if any invariant fails.
pub fn verify_sidecar_containment() -> Result<(), String> {
    // 1. Root filesystem must be read-only.
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|_| "media-sandbox: cannot read /proc/self/mountinfo".to_owned())?;
    let root_ro = mountinfo.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let _id = fields.next();
        let _parent = fields.next();
        let _dev = fields.next();
        let _root = fields.next();
        let mount_point = fields.next();
        let opts = fields.next();
        mount_point == Some("/") && opts.is_some_and(|o| o.split(',').any(|opt| opt == "ro"))
    });
    if !root_ro {
        return Err("media-sandbox: root filesystem must be mounted read-only".to_owned());
    }
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open("/.0x0-rw-probe")
    {
        Ok(_) => {
            let _ = fs::remove_file("/.0x0-rw-probe");
            return Err("media-sandbox: root filesystem is writable".to_owned());
        }
        Err(err) if matches!(err.raw_os_error(), Some(libc::EROFS | libc::EACCES)) => {}
        Err(err) => {
            return Err(format!(
                "media-sandbox: unexpected error probing read-only rootfs: {}",
                err.kind()
            ));
        }
    }

    // 2. No outbound network (UDP connect sends zero packets; checks routing table only).
    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|_| "media-sandbox: failed to create probe UDP socket".to_owned())?;
    match sock.connect("192.0.2.1:9") {
        Ok(()) => {
            return Err(
                "media-sandbox: outbound network must be disabled (network_mode: none)".to_owned(),
            );
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENETUNREACH | libc::EACCES | libc::EHOSTUNREACH | libc::EADDRNOTAVAIL)
            ) => {}
        Err(err) => {
            return Err(format!(
                "media-sandbox: unexpected error verifying network isolation: {}",
                err.kind()
            ));
        }
    }

    // 3. No database/storage env vars and no /run/secrets mount.
    for (key, _) in env::vars_os() {
        let k = key.to_string_lossy();
        if k.starts_with("DATABASE_URL") || k.starts_with("STORAGE_") {
            return Err(format!(
                "media-sandbox: forbidden credential/storage env var present: {k}"
            ));
        }
    }
    if Path::new("/run/secrets").exists() {
        return Err("media-sandbox: /run/secrets must not be mounted in sidecar".to_owned());
    }

    Ok(())
}

/// Run the dedicated read-only, networkless, secretless media sidecar daemon.
pub async fn run_sidecar(socket_path: &Path, config: &SandboxConfig) -> Result<(), String> {
    verify_sidecar_containment()?;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Err("media-sandbox: socket parent directory does not exist".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        if meta.file_type().is_socket() {
            fs::remove_file(socket_path)
                .map_err(|_| "media-sandbox: failed to remove stale socket".to_owned())?;
        } else {
            return Err("media-sandbox: socket path exists and is not a socket".to_owned());
        }
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|_| "media-sandbox: failed to bind Unix domain socket".to_owned())?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|_| "media-sandbox: failed to set socket permissions".to_owned())?;

    let job_lock = Arc::new(Mutex::new(()));
    let cfg = Arc::new(config.clone());

    let shutdown = sidecar_shutdown_signal()?;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let lock = Arc::clone(&job_lock);
                let cfg = Arc::clone(&cfg);
                tokio::spawn(async move {
                    let _ = handle_sidecar_conn(stream, lock, cfg).await;
                });
            }
        }
    }

    let _ = fs::remove_file(socket_path);
    Ok(())
}

fn sidecar_shutdown_signal() -> Result<impl std::future::Future<Output = ()>, String> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt =
        signal(SignalKind::interrupt()).map_err(|_| "failed to register SIGINT".to_owned())?;
    let mut terminate =
        signal(SignalKind::terminate()).map_err(|_| "failed to register SIGTERM".to_owned())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

async fn write_sidecar_response(
    stream: &mut UnixStream,
    status: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = [0u8; 9];
    hdr[0..4].copy_from_slice(RESP_MAGIC);
    hdr[4] = status;
    hdr[5..9].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&hdr).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await
}

async fn handle_sidecar_conn(
    mut stream: UnixStream,
    job_lock: Arc<Mutex<()>>,
    config: Arc<SandboxConfig>,
) -> io::Result<()> {
    let mut hdr = [0u8; 16];
    if timeout(Duration::from_secs(5), stream.read_exact(&mut hdr))
        .await
        .is_err()
    {
        return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
    }
    if &hdr[0..4] != REQ_MAGIC || hdr[4] != PROTO_VERSION || hdr[7] != 0 {
        return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
    }
    let op = hdr[5];
    if !matches!(op, OP_PROBE | OP_POSTER) {
        return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
    }
    let Some(format) = VideoFormat::from_u8(hdr[6]) else {
        return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
    };
    let input_len = u64::from_be_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
    if input_len == 0 {
        return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
    }
    if input_len > config.max_input_bytes {
        return write_sidecar_response(&mut stream, STATUS_TOO_LARGE, &[]).await;
    }

    let _permit = if op == OP_POSTER {
        match job_lock.try_lock_owned() {
            Ok(guard) => guard,
            Err(_) => return write_sidecar_response(&mut stream, STATUS_BUSY, &[]).await,
        }
    } else {
        match timeout(Duration::from_secs(5), job_lock.lock_owned()).await {
            Ok(guard) => guard,
            Err(_) => return write_sidecar_response(&mut stream, STATUS_BUSY, &[]).await,
        }
    };

    // Single isolated 0o700 tempdir under /tmp removed immediately on drop.
    let job_dir = match tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
    {
        Ok(dir) => dir,
        Err(_) => return write_sidecar_response(&mut stream, STATUS_UNAVAILABLE, &[]).await,
    };
    let input_path = job_dir.path().join("input");
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&input_path)
        .await
    {
        Ok(f) => f,
        Err(_) => return write_sidecar_response(&mut stream, STATUS_UNAVAILABLE, &[]).await,
    };

    let receive = async {
        let mut remaining = input_len;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = stream.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(io::Error::from(ErrorKind::UnexpectedEof));
            }
            file.write_all(&buf[..n]).await?;
            remaining -= n as u64;
        }
        file.flush().await?;
        drop(file);
        fs::set_permissions(&input_path, fs::Permissions::from_mode(0o400))?;
        Ok::<_, io::Error>(())
    };
    match timeout(config.timeout, receive).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) if err.raw_os_error() == Some(libc::ENOSPC) => {
            return write_sidecar_response(&mut stream, STATUS_TOO_LARGE, &[]).await;
        }
        _ => {
            return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
        }
    }

    let input_str = match input_path.to_str() {
        Some(s) => s,
        None => return write_sidecar_response(&mut stream, STATUS_UNAVAILABLE, &[]).await,
    };

    let result = if op == OP_PROBE {
        let mut cmd = Command::new(&config.ffprobe_bin);
        cmd.args(ffprobe_args(format, input_str));
        spawn_and_collect(cmd, MAX_PROBE_BYTES, config.timeout, false).await
    } else {
        let mut cmd = Command::new(&config.ffmpeg_bin);
        cmd.args(ffmpeg_poster_args(format, input_str));
        spawn_and_collect(cmd, MAX_POSTER_BYTES, config.timeout, false).await
    };

    match result {
        Ok(out) => {
            if op == OP_PROBE {
                if parse_probe_json(&out.stdout).is_err() {
                    return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
                }
            } else if validate_poster_jpeg(&out.stdout).is_err() {
                return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
            }
            write_sidecar_response(&mut stream, STATUS_OK, &out.stdout).await
        }
        Err(MediaError::Invalid) => write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await,
        Err(MediaError::Timeout) => write_sidecar_response(&mut stream, STATUS_TIMEOUT, &[]).await,
        Err(MediaError::TooLarge) => {
            write_sidecar_response(&mut stream, STATUS_TOO_LARGE, &[]).await
        }
        Err(_) => write_sidecar_response(&mut stream, STATUS_UNAVAILABLE, &[]).await,
    }
}
