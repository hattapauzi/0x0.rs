use std::{
    env,
    ffi::CString,
    fs,
    io::{self, ErrorKind},
    net::UdpSocket,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, PermissionsExt},
            net::UnixStream as StdUnixStream,
        },
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use bytes::Bytes;
use serde::Deserialize;
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom},
    net::{UnixListener, UnixStream},
    process::{ChildStdout, Command},
    sync::{Mutex, mpsc},
    time::timeout,
};

use super::{
    Background, MAX_MEDIA_DIMENSION, MAX_PICTURES_AT, MAX_POSTER_BYTES, MAX_PROBE_BYTES,
    MediaError, Pick, Picture, Pictures, RASTER_DEADLINE, Sampled, Sampling, THUMBNAIL_BYTES,
    THUMBNAIL_QUALITIES, THUMBNAIL_SIDE, choose, mp4, picture_size, random,
};
use crate::{
    nsfw::{FRAME_BYTES, FRAME_SIDE, Frame},
    storage::Scratch,
};

const REQ_MAGIC: &[u8; 4] = b"0X0M";
const RESP_MAGIC: &[u8; 4] = b"0X0R";
const PROTO_VERSION: u8 = 1;
const OP_PROBE: u8 = 1;
const OP_POSTER: u8 = 2;
const OP_FRAMES: u8 = 3;
/// The format byte of this one is not looked at.
const OP_PDF: u8 = 5;
/// 4 was the same with pictures of 384 x 384 whatever their size, up to v0.10.
const OP_PICTURES: u8 = 6;
/// A frame on the wire: its time in ms, big-endian, and its pixels.
const FRAME_RECORD: usize = 8 + FRAME_BYTES;
/// The longest a frames job may ask the sidecar for, and its scratch space beyond the input.
const MAX_FRAMES_TIMEOUT: Duration = Duration::from_secs(600);
const SCRATCH_HEADROOM: u64 = 16 * 1024 * 1024;
/// Past this many pictures a video is refused: a small file can declare any number.
const MAX_PICTURES: usize = 2_000_000;
const MAX_PICTURE_LINE: u64 = 256;
/// The most that a codec of an MP4 shows pictures out of the order it stores them in.
const MAX_REORDER: usize = 16;
/// What ffprobe calls a WebM picture's extra layer, which is where transparency is.
const ALPHA_SIDE_DATA: &str = "BlockAdditional";
/// How often the sidecar looks for a client that has left.
const HANG_UP_POLL: Duration = Duration::from_millis(250);

const STATUS_OK: u8 = 0;
const STATUS_INVALID: u8 = 1;
const STATUS_TIMEOUT: u8 = 2;
const STATUS_BUSY: u8 = 3;
const STATUS_UNAVAILABLE: u8 = 4;
const STATUS_TOO_LARGE: u8 = 5;
/// Only frames jobs answer this.
const STATUS_UNSUPPORTED: u8 = 6;

/// A picture on the wire: its time in ms, background tag (0/1/2), and its pixels.
fn picture_record(size: Option<(u32, u32)>) -> usize {
    8 + 1 + picture_bytes(picture_size(size))
}

fn picture_bytes((width, height): (u32, u32)) -> usize {
    width as usize * height as usize * 3
}

const MAX_STDERR_BYTES: usize = 8 * 1024;
const MAX_FRAME_BYTES: usize = 16;
const MAX_RASTER_WORKER_STDOUT: usize = 64;
const MAX_FSIZE_BYTES: u64 = 8 * 1024 * 1024;
// Calibrated on host ffmpeg n9.1 (shared vulkan/placebo/llvm libs) and Debian ffmpeg 5.1.9
// for 720p MP4/WebM probing and poster extraction.
const MAX_VIRTUAL_MEM_BYTES: u64 = 1024 * 1024 * 1024;
// What each decoder thread after the first adds: about 250 MiB for 8K 10-bit HEVC.
const DECODE_THREAD_MEM_BYTES: u64 = 256 * 1024 * 1024;
/// Past this many threads, memory grows more than speed.
const MAX_DECODE_THREADS: usize = 4;
// Calibrated for 512 MiB image::Limits::max_alloc + single-threaded Rust runtime.
const RASTER_MAX_CPU_SECS: u64 = 6;
const RASTER_MAX_VIRTUAL_MEM_BYTES: u64 = 768 * 1024 * 1024;
const RASTER_MAX_NOFILE: u64 = 64;
/// Default sidecar max input (96 MiB), leaving headroom inside Compose's 128 MiB `/tmp` tmpfs
/// and 512 MiB container `mem_limit`.
pub const SIDECAR_DEFAULT_MAX_INPUT: u64 = 96 * 1024 * 1024;

// Linux Landlock LSM ABI constants (same syscall numbers on x86_64 and aarch64).
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_ABI_V1_MASK: u64 = 0x1fff;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
// ABI v9: restricts connect(2)/sendmsg(2) to pathname Unix sockets outside the domain with EACCES.
#[cfg(target_os = "linux")]
const LANDLOCK_ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;

// ABI v6: restricts abstract Unix sockets and signals outside the domain.
#[cfg(target_os = "linux")]
const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttrV6 {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(target_os = "linux")]
pub fn probe_landlock_abi() -> io::Result<u32> {
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc as u32)
}

#[cfg(not(target_os = "linux"))]
pub fn probe_landlock_abi() -> io::Result<u32> {
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "Landlock LSM requires Linux",
    ))
}

#[cfg(target_os = "linux")]
fn landlock_handled_fs(abi: u32) -> io::Result<u64> {
    if abi == 0 {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "Landlock LSM ABI >= 1 required",
        ));
    }
    let mut handled = LANDLOCK_ACCESS_FS_ABI_V1_MASK;
    if abi >= 2 {
        handled |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 9 {
        handled |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }
    Ok(handled)
}

#[cfg(target_os = "linux")]
fn open_path_fd(path: &Path) -> io::Result<OwnedFd> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by open(2) and is uniquely owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn landlock_allow_path(ruleset_fd: RawFd, path: &Path, allowed_access: u64) -> io::Result<()> {
    let parent = open_path_fd(path)?;
    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: parent.as_raw_fd(),
    };
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn landlock_allow_optional(ruleset_fd: RawFd, path: &Path, allowed_access: u64) -> io::Result<()> {
    match landlock_allow_path(ruleset_fd, path, allowed_access) {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Build a kernel-enforced Landlock ruleset BEFORE spawning a child so `pre_exec`
/// only executes async-signal-safe `prctl` + `landlock_restrict_self`.
#[cfg(target_os = "linux")]
pub fn build_job_ruleset(
    input_file: &Path,
    out_dir: Option<&Path>,
    exec_bin: Option<&Path>,
) -> io::Result<OwnedFd> {
    let abi = probe_landlock_abi()?;
    let handled = landlock_handled_fs(abi)?;
    let fd = if abi >= 6 {
        let attr = LandlockRulesetAttrV6 {
            handled_access_fs: handled,
            handled_access_net: 0,
            scoped: LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
        };
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttrV6,
                std::mem::size_of::<LandlockRulesetAttrV6>(),
                0u32,
            )
        }
    } else {
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled,
        };
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                std::mem::size_of::<LandlockRulesetAttr>(),
                0u32,
            )
        }
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by landlock_create_ruleset(2) and is uniquely owned here.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let rfd = ruleset.as_raw_fd();

    let ro_dir_access =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    // Poppler looks up fonts that a PDF names but does not hold.
    for dir in [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/proc/self",
        "/etc/fonts",
        "/var/cache/fontconfig",
    ] {
        landlock_allow_optional(rfd, Path::new(dir), ro_dir_access)?;
    }

    // Regular files must NOT receive READ_DIR (kernel rejects with EINVAL).
    for file in ["/etc/ld.so.cache", "/dev/zero", "/dev/urandom"] {
        landlock_allow_optional(rfd, Path::new(file), LANDLOCK_ACCESS_FS_READ_FILE)?;
    }
    let mut null_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
    if abi >= 3 {
        null_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    landlock_allow_optional(rfd, Path::new("/dev/null"), null_access)?;

    // Single per-job input file (read-only).
    landlock_allow_path(rfd, input_file, LANDLOCK_ACCESS_FS_READ_FILE)?;

    // Optional worker executable outside /usr (e.g., decode-raster binary path).
    if let Some(bin) = exec_bin {
        landlock_allow_path(
            rfd,
            bin,
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE,
        )?;
    }

    // Optional single per-job writable output directory (never /tmp or /run).
    // Never grant RESOLVE_UNIX so children cannot connect to parent-domain sockets.
    if let Some(out) = out_dir {
        landlock_allow_path(rfd, out, handled & !LANDLOCK_ACCESS_FS_RESOLVE_UNIX)?;
    }

    Ok(ruleset)
}

#[cfg(not(target_os = "linux"))]
pub fn build_job_ruleset(
    _input_file: &Path,
    _out_dir: Option<&Path>,
    _exec_bin: Option<&Path>,
) -> io::Result<OwnedFd> {
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "Landlock LSM requires Linux",
    ))
}

/// Apply a pre-built Landlock ruleset FD to the calling thread/process.
/// Strictly async-signal-safe when invoked inside `pre_exec`.
#[cfg(target_os = "linux")]
pub fn restrict_with_ruleset(ruleset_fd: RawFd) -> io::Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn restrict_with_ruleset(_ruleset_fd: RawFd) -> io::Result<()> {
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "Landlock LSM requires Linux",
    ))
}

/// Diagnostic self-check invoked by the hidden `0x0 media-landlock-probe` subcommand.
/// Applies the exact sidecar per-job Landlock ruleset to the calling process and verifies
/// `input` is readable, `out` is writable, and every `denied` path fails with `EACCES`.
pub fn run_landlock_probe(input: &Path, out: &Path, denied: &[PathBuf]) -> Result<(), String> {
    enum DenyKind {
        File,
        Dir,
        Socket,
    }

    let mut targets = Vec::with_capacity(denied.len());
    for path in denied {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            format!(
                "landlock-probe: deny target {} missing: {e}",
                path.display()
            )
        })?;
        let kind = if meta.file_type().is_socket() {
            DenyKind::Socket
        } else if meta.file_type().is_dir() {
            DenyKind::Dir
        } else {
            DenyKind::File
        };
        targets.push((path, kind));
    }

    let abi = probe_landlock_abi()
        .map_err(|e| format!("landlock-probe: probe_landlock_abi failed: {e}"))?;
    let ruleset = build_job_ruleset(input, Some(out), None)
        .map_err(|e| format!("landlock-probe: build_job_ruleset failed: {e}"))?;
    restrict_with_ruleset(ruleset.as_raw_fd())
        .map_err(|e| format!("landlock-probe: restrict_with_ruleset failed: {e}"))?;
    drop(ruleset);

    // Allowed: reading the single job input.
    let _ = fs::read(input)
        .map_err(|e| format!("landlock-probe: reading allowed input failed: {e}"))?;

    // Allowed: writing inside the single job output dir.
    let probe_file = out.join(".landlock-ok");
    fs::write(&probe_file, b"ok")
        .map_err(|e| format!("landlock-probe: writing allowed out dir failed: {e}"))?;
    fs::remove_file(&probe_file)
        .map_err(|e| format!("landlock-probe: removing probe file in out dir failed: {e}"))?;

    // Denied: every unrelated path must fail with EACCES.
    for (path, kind) in targets {
        let err = match kind {
            DenyKind::File => match fs::File::open(path) {
                Ok(_) => {
                    return Err(format!(
                        "landlock-probe: DENIED file {} was unexpectedly readable",
                        path.display()
                    ));
                }
                Err(e) => e,
            },
            DenyKind::Dir => match fs::read_dir(path) {
                Ok(_) => {
                    return Err(format!(
                        "landlock-probe: DENIED dir {} was unexpectedly listable",
                        path.display()
                    ));
                }
                Err(e) => e,
            },
            DenyKind::Socket => {
                // Always verify open(2) fails with EACCES.
                let open_err = match fs::File::open(path) {
                    Ok(_) => {
                        return Err(format!(
                            "landlock-probe: DENIED socket {} was unexpectedly openable",
                            path.display()
                        ));
                    }
                    Err(e) => e,
                };
                if open_err.raw_os_error() != Some(libc::EACCES) {
                    return Err(format!(
                        "landlock-probe: expected EACCES opening socket {}, got {open_err} (errno {:?})",
                        path.display(),
                        open_err.raw_os_error()
                    ));
                }
                // On Landlock ABI >= 9 (LANDLOCK_ACCESS_FS_RESOLVE_UNIX), connect(2) must also fail with EACCES.
                if abi >= 9 {
                    match StdUnixStream::connect(path) {
                        Ok(_) => {
                            return Err(format!(
                                "landlock-probe: DENIED socket {} was unexpectedly connectable",
                                path.display()
                            ));
                        }
                        Err(e) => e,
                    }
                } else {
                    open_err
                }
            }
        };
        if err.raw_os_error() != Some(libc::EACCES) {
            return Err(format!(
                "landlock-probe: expected EACCES for {}, got {err} (errno {:?})",
                path.display(),
                err.raw_os_error()
            ));
        }
    }

    Ok(())
}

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
    pub pdfinfo_bin: PathBuf,
    pub pdftoppm_bin: PathBuf,
    pub timeout: Duration,
    pub max_input_bytes: u64,
    /// The largest file that a picture for `/thumb/` is made from.
    pub picture_max_bytes: u64,
    /// Scratch directory for native `bwrap` and raster worker staging (wired from `STORAGE_SCRATCH`).
    pub scratch_dir: PathBuf,
    /// Optional override for the raster worker executable (defaults to `std::env::current_exe()`).
    pub decode_bin: Option<PathBuf>,
    /// Wall-clock deadline for each isolated raster decode worker.
    pub raster_timeout: Duration,
    /// Wall-clock deadline for taking all the frames of one file.
    pub frames_timeout: Duration,
    /// How many files this process takes frames from at once.
    pub frame_decoders: usize,
}

/// Default wall-clock deadline for one isolated probe or poster job.
pub const JOB_TIMEOUT: Duration = Duration::from_secs(10);
/// For a PDF's first page, and in the sidecar for its arrival too. Less than a probe waits for
/// its turn, so that no PDF costs the video of another upload its preview.
const PDF_TIMEOUT: Duration = Duration::from_secs(4);
/// Default wall-clock deadline for the frames of one file.
pub const FRAMES_TIMEOUT: Duration = Duration::from_secs(120);

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            socket: None,
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            ffprobe_bin: PathBuf::from("/usr/bin/ffprobe"),
            ffmpeg_bin: PathBuf::from("/usr/bin/ffmpeg"),
            pdfinfo_bin: PathBuf::from("/usr/bin/pdfinfo"),
            pdftoppm_bin: PathBuf::from("/usr/bin/pdftoppm"),
            timeout: JOB_TIMEOUT,
            max_input_bytes: SIDECAR_DEFAULT_MAX_INPUT,
            picture_max_bytes: SIDECAR_DEFAULT_MAX_INPUT,
            scratch_dir: env::temp_dir(),
            decode_bin: None,
            raster_timeout: RASTER_DEADLINE,
            frames_timeout: FRAMES_TIMEOUT,
            frame_decoders: 1,
        }
    }
}

impl SandboxConfig {
    pub fn with_socket(socket: Option<PathBuf>, max_input_bytes: u64) -> Self {
        Self::with_socket_and_scratch(socket, max_input_bytes, env::temp_dir())
    }

    pub fn with_socket_and_scratch(
        socket: Option<PathBuf>,
        max_input_bytes: u64,
        scratch_dir: PathBuf,
    ) -> Self {
        Self {
            socket,
            max_input_bytes,
            picture_max_bytes: max_input_bytes,
            scratch_dir,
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
pub struct CommandOutput<T = Vec<u8>> {
    pub stdout: T,
    pub stderr: Vec<u8>,
}

#[derive(Clone, Copy)]
struct SpawnLimits {
    cpu_secs: u64,
    fsize_bytes: u64,
    nofile: u64,
    as_bytes: u64,
}

impl SpawnLimits {
    fn media(wall_timeout: Duration) -> Self {
        Self {
            cpu_secs: wall_timeout.as_secs().saturating_add(2).max(2),
            fsize_bytes: MAX_FSIZE_BYTES,
            nofile: 128,
            as_bytes: MAX_VIRTUAL_MEM_BYTES,
        }
    }

    /// For a decoder with `threads` threads, each of which uses CPU time and memory.
    fn decode(wall_timeout: Duration, threads: usize) -> Self {
        let threads = threads as u64;
        let one = Self::media(wall_timeout);
        Self {
            cpu_secs: one.cpu_secs.saturating_mul(threads),
            as_bytes: one.as_bytes + (threads - 1) * DECODE_THREAD_MEM_BYTES,
            ..one
        }
    }

    fn raster() -> Self {
        Self {
            cpu_secs: RASTER_MAX_CPU_SECS,
            fsize_bytes: 0,
            nofile: RASTER_MAX_NOFILE,
            as_bytes: RASTER_MAX_VIRTUAL_MEM_BYTES,
        }
    }
}

struct KillGroupGuard {
    pid: Option<u32>,
    armed: bool,
}

impl KillGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self { pid, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for KillGroupGuard {
    fn drop(&mut self) {
        if self.armed {
            kill_process_group(self.pid);
        }
    }
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, MediaError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(MediaError::Timeout);
    }
    Ok(rem)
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
    #[serde(default)]
    disposition: FfprobeDisposition,
    #[serde(default)]
    side_data_list: Vec<FfprobeSideData>,
    #[serde(default)]
    tags: Option<FfprobeTags>,
}

#[derive(Default, Deserialize)]
struct FfprobeSideData {
    #[serde(default)]
    rotation: Option<f64>,
}

#[derive(Default, Deserialize)]
struct FfprobeTags {
    #[serde(default)]
    rotate: Option<String>,
}

impl FfprobeStream {
    /// Whether the display orientation swaps coded width and height (90 or 270 degrees).
    fn is_quarter_turn(&self) -> bool {
        let deg = self
            .side_data_list
            .iter()
            .find_map(|sd| sd.rotation)
            .or_else(|| {
                self.tags
                    .as_ref()
                    .and_then(|t| t.rotate.as_deref())
                    .and_then(|r| r.trim().parse::<f64>().ok())
            });
        let Some(deg) = deg.filter(|d| d.is_finite()) else {
            return false;
        };
        let quarter_turns = (deg / 90.0).round();
        (deg - quarter_turns * 90.0).abs() < 1.0 && (quarter_turns as i64).rem_euclid(2) == 1
    }

    /// A still picture kept beside the media, not a chapter's thumbnails.
    fn is_cover(&self) -> bool {
        self.codec_type.as_deref() == Some("video")
            && self.disposition.attached_pic == 1
            && self.disposition.timed_thumbnails == 0
    }
}

#[derive(Default, Deserialize)]
struct FfprobeDisposition {
    #[serde(default)]
    attached_pic: u8,
    #[serde(default)]
    timed_thumbnails: u8,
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
            copy_to_job_paths(input, &config.scratch_dir, config.max_input_bytes).await?;
        let deadline = Instant::now() + config.timeout;

        let probe_args = ffprobe_args(format, "/in/input");
        let probe_out = run_bwrap_command(
            config,
            &input_path,
            &out_dir,
            &config.ffprobe_bin,
            &probe_args,
            MAX_PROBE_BYTES,
            remaining_timeout(deadline)?,
        )
        .await?;
        let info = parse_probe_json(&probe_out.stdout)?;

        // Step 2: bounded single-frame decode in the same sandbox using remaining deadline.
        let frame_args = ffmpeg_single_frame_args(format, "/in/input");
        let frame_out = run_bwrap_command(
            config,
            &input_path,
            &out_dir,
            &config.ffmpeg_bin,
            &frame_args,
            MAX_FRAME_BYTES,
            remaining_timeout(deadline)?,
        )
        .await?;
        if frame_out.stdout.len() != 3 {
            return Err(MediaError::Invalid);
        }
        return Ok(info);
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
            copy_to_job_paths(input, &config.scratch_dir, config.max_input_bytes).await?;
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

/// A picture of a PDF's first page, and how many pages it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstPage {
    pub pages: u32,
    pub jpeg: Bytes,
}

pub async fn first_page(
    input: &mut Scratch,
    config: &SandboxConfig,
) -> Result<FirstPage, MediaError> {
    let answer = if let Some(socket) = &config.socket {
        let max = 4 + MAX_POSTER_BYTES;
        call_sidecar(socket, OP_PDF, VideoFormat::Mp4, input, config, max).await?
    } else {
        let (_dir, input_path, out_dir) =
            copy_to_job_paths(input, &config.scratch_dir, config.max_input_bytes).await?;
        let job = FrameJob {
            config,
            input: &input_path,
            out_dir: &out_dir,
            bwrap: true,
            format: VideoFormat::Mp4,
            deadline: Instant::now() + config.timeout.min(PDF_TIMEOUT),
        };
        job.first_page().await?.into()
    };
    let (pages, jpeg) = answer
        .split_first_chunk::<4>()
        .ok_or(MediaError::SandboxUnavailable)?;
    validate_poster_jpeg(jpeg)?;
    let pages = u32::from_be_bytes(*pages);
    if pages == 0 || i32::try_from(pages).is_err() {
        return Err(MediaError::SandboxUnavailable);
    }
    Ok(FirstPage {
        pages,
        jpeg: answer.slice(4..),
    })
}

/// From the `Pages:` line of `pdfinfo`. The lines before it hold the document's own text, each
/// on one line, so the last one that fits is meant.
fn parse_page_count(info: &[u8]) -> Option<u32> {
    String::from_utf8_lossy(info)
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("Pages:")?.trim().parse().ok())
        .filter(|&pages| pages > 0)
}

/// The raster worker's thumbnail mode: a JPEG no larger than [`THUMBNAIL_SIDE`] a side.
pub(super) async fn run_raster_thumbnail(
    input: &mut Scratch,
    format_token: &str,
    config: &SandboxConfig,
) -> Result<Bytes, MediaError> {
    let decode_bin = match &config.decode_bin {
        Some(path) => path.clone(),
        None => env::current_exe().map_err(|_| MediaError::SandboxUnavailable)?,
    };
    let (_dir, input_path) =
        copy_to_job_input(input, &config.scratch_dir, config.max_input_bytes).await?;
    let ruleset = build_job_ruleset(&input_path, None, Some(&decode_bin))
        .map_err(|_| MediaError::SandboxUnavailable)?;
    let mut cmd = Command::new(&decode_bin);
    cmd.arg("decode-raster")
        .arg("--format")
        .arg(format_token)
        .arg("--input")
        .arg(&input_path)
        .arg("--thumbnail");
    let output = spawn_and_collect_inner(
        cmd,
        |out| read_bounded(out, MAX_POSTER_BYTES),
        config.raster_timeout,
        SpawnLimits::raster(),
        false,
        Some(ruleset),
    )
    .await
    .map_err(raster_error)?;
    validate_poster_jpeg(&output.stdout)?;
    Ok(output.stdout.into())
}

enum SpawnError {
    Media(MediaError),
    ExitStatus(i32),
}

impl From<MediaError> for SpawnError {
    fn from(err: MediaError) -> Self {
        Self::Media(err)
    }
}

impl SpawnError {
    fn into_media_error(self) -> MediaError {
        match self {
            Self::Media(err) => err,
            Self::ExitStatus(_) => MediaError::Invalid,
        }
    }
}

/// Execute the isolated, Landlock-restricted, resource-limited `decode-raster` worker.
pub async fn run_raster_worker(
    input: &mut Scratch,
    format_token: &str,
    config: &SandboxConfig,
) -> Result<(u32, u32), MediaError> {
    let decode_bin = match &config.decode_bin {
        Some(path) => path.clone(),
        None => env::current_exe().map_err(|_| MediaError::Unavailable)?,
    };
    let (_dir, input_path) =
        copy_to_job_input(input, &config.scratch_dir, config.max_input_bytes).await?;
    let ruleset = build_job_ruleset(&input_path, None, Some(&decode_bin))
        .map_err(|_| MediaError::SandboxUnavailable)?;

    let mut cmd = Command::new(&decode_bin);
    cmd.arg("decode-raster")
        .arg("--format")
        .arg(format_token)
        .arg("--input")
        .arg(&input_path);

    let output = spawn_and_collect_inner(
        cmd,
        |out| read_bounded(out, MAX_RASTER_WORKER_STDOUT),
        config.raster_timeout,
        SpawnLimits::raster(),
        false,
        Some(ruleset),
    )
    .await
    .map_err(raster_error)?;

    let text = std::str::from_utf8(&output.stdout).map_err(|_| MediaError::Invalid)?;
    let (w_str, h_str) = text.trim().split_once('x').ok_or(MediaError::Invalid)?;
    let width: u32 = w_str
        .parse()
        .ok()
        .filter(|&w| w > 0)
        .ok_or(MediaError::Invalid)?;
    let height: u32 = h_str
        .parse()
        .ok()
        .filter(|&h| h > 0)
        .ok_or(MediaError::Invalid)?;
    Ok((width, height))
}

fn raster_error(err: SpawnError) -> MediaError {
    match err {
        SpawnError::ExitStatus(10) => MediaError::Invalid,
        SpawnError::ExitStatus(11) => MediaError::TooLarge,
        SpawnError::ExitStatus(12) => MediaError::Unsupported,
        SpawnError::ExitStatus(_) => MediaError::Unavailable,
        SpawnError::Media(e) => e,
    }
}

/// The raster worker's frames mode: the same isolation, with the frames' longer time limit.
pub(super) async fn run_raster_frames(
    input: &mut Scratch,
    format_token: &str,
    sampling: Sampling,
    config: &SandboxConfig,
) -> Result<Vec<Sampled>, MediaError> {
    let decode_bin = match &config.decode_bin {
        Some(path) => path.clone(),
        None => env::current_exe().map_err(|_| MediaError::SandboxUnavailable)?,
    };
    // A copy that cannot be made is a fault of this machine, not of the file.
    let (_dir, input_path) = copy_to_job_input(input, &config.scratch_dir, config.max_input_bytes)
        .await
        .map_err(|error| match error {
            MediaError::Unavailable => MediaError::SandboxUnavailable,
            error => error,
        })?;
    let ruleset = build_job_ruleset(&input_path, None, Some(&decode_bin))
        .map_err(|_| MediaError::SandboxUnavailable)?;

    let mut cmd = Command::new(&decode_bin);
    cmd.arg("decode-raster")
        .arg("--format")
        .arg(format_token)
        .arg("--input")
        .arg(&input_path)
        .arg("--frame-seconds")
        .arg(sampling.seconds.to_string())
        .arg("--max-frames")
        .arg(sampling.max_frames.to_string());

    let limits = SpawnLimits {
        cpu_secs: SpawnLimits::media(config.frames_timeout).cpu_secs,
        ..SpawnLimits::raster()
    };
    let output = spawn_and_collect_inner(
        cmd,
        |out| read_records(out, sampling.max_frames as usize),
        config.frames_timeout,
        limits,
        false,
        Some(ruleset),
    )
    .await
    .map_err(raster_error)?;
    if output.stdout.is_empty() {
        return Err(MediaError::Invalid);
    }
    Ok(output.stdout)
}

/// The raster worker's pictures mode: no validation or frame slots taken, partial output
/// kept on timeout.
pub(super) async fn run_raster_pictures(
    input: &mut Scratch,
    format_token: &str,
    pick: Pick,
    config: &SandboxConfig,
) -> Result<Pictures, MediaError> {
    let decode_bin = match &config.decode_bin {
        Some(path) => path.clone(),
        None => env::current_exe().map_err(|_| MediaError::SandboxUnavailable)?,
    };
    let (_dir, input_path) = copy_to_job_input(input, &config.scratch_dir, config.max_input_bytes)
        .await
        .map_err(|error| match error {
            MediaError::Unavailable => MediaError::SandboxUnavailable,
            error => error,
        })?;
    let ruleset = build_job_ruleset(&input_path, None, Some(&decode_bin))
        .map_err(|_| MediaError::SandboxUnavailable)?;

    let mut cmd = Command::new(&decode_bin);
    cmd.arg("decode-raster")
        .arg("--format")
        .arg(format_token)
        .arg("--input")
        .arg(&input_path)
        .arg("--pictures");
    match &pick {
        Pick::Sampled(sampling) => {
            cmd.arg("--frame-seconds")
                .arg(sampling.seconds.to_string())
                .arg("--max-frames")
                .arg(sampling.max_frames.to_string());
        }
        Pick::At(times) => {
            for at in times {
                cmd.arg("--at").arg(at.to_string());
            }
        }
    }

    let limits = SpawnLimits {
        cpu_secs: SpawnLimits::media(config.frames_timeout).cpu_secs,
        ..SpawnLimits::raster()
    };
    let collected = Arc::new(std::sync::Mutex::new(Vec::new()));
    let size = Arc::new(OnceLock::new());
    let max_records = pick.max_records();
    let res = spawn_and_collect_inner(
        cmd,
        |out| read_picture_records(out, max_records, Arc::clone(&size), Arc::clone(&collected)),
        config.frames_timeout,
        limits,
        false,
        Some(ruleset),
    )
    .await;
    let frames = std::mem::take(&mut *collected.lock().unwrap_or_else(|e| e.into_inner()));
    let size = size.get().copied();
    match res {
        Ok(_) if frames.is_empty() => Err(MediaError::Invalid),
        Ok(_) => Ok(Pictures {
            frames,
            complete: true,
            size,
        }),
        Err(SpawnError::Media(MediaError::Timeout)) if !frames.is_empty() => Ok(Pictures {
            frames,
            complete: false,
            size,
        }),
        Err(err) => Err(raster_error(err)),
    }
}

/// One frame record.
async fn read_record<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Sampled> {
    let mut at_ms = [0u8; 8];
    reader.read_exact(&mut at_ms).await?;
    let mut rgb = vec![0; FRAME_BYTES];
    reader.read_exact(&mut rgb).await?;
    Ok(Sampled {
        at_ms: u64::from_be_bytes(at_ms),
        frame: Frame::new(rgb).ok_or(ErrorKind::InvalidData)?,
    })
}

/// At most `max` frame records up to the end of the stream.
async fn read_records<R: AsyncRead + Unpin>(
    reader: R,
    max: usize,
) -> Result<Vec<Sampled>, MediaError> {
    let mut reader = tokio::io::BufReader::new(reader);
    let mut frames = Vec::new();
    while !reader
        .fill_buf()
        .await
        .map_err(|_| MediaError::Unavailable)?
        .is_empty()
    {
        if frames.len() == max {
            return Err(MediaError::TooLarge);
        }
        // A cut record means that the worker died on this file.
        let frame = read_record(&mut reader)
            .await
            .map_err(|_| MediaError::Invalid)?;
        frames.push(frame);
    }
    Ok(frames)
}

/// One picture record: timestamp, background tag, and pixels.
async fn read_picture_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    size: Option<(u32, u32)>,
) -> io::Result<Picture> {
    let mut header = [0u8; 9];
    reader.read_exact(&mut header).await?;
    let at_ms = u64::from_be_bytes(header[..8].try_into().unwrap());
    let background = Background::from_wire(header[8])
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid background"))?;
    let mut rgb = vec![0; picture_bytes(picture_size(size))];
    reader.read_exact(&mut rgb).await?;
    Ok(Picture {
        at_ms,
        background,
        rgb,
    })
}

fn decode_size(bytes: [u8; 8]) -> (u32, u32) {
    let [a, b, c, d, e, f, g, h] = bytes;
    (
        u32::from_be_bytes([a, b, c, d]),
        u32::from_be_bytes([e, f, g, h]),
    )
}

/// Reads picture records incrementally into `collected` so partial frames survive a timeout.
async fn read_picture_records<R: AsyncRead + Unpin>(
    reader: R,
    max: usize,
    size: Arc<OnceLock<(u32, u32)>>,
    collected: Arc<std::sync::Mutex<Vec<Picture>>>,
) -> Result<(), MediaError> {
    let mut reader = tokio::io::BufReader::new(reader);
    // A worker that refuses the file writes nothing: its exit status says why.
    if reader
        .fill_buf()
        .await
        .map_err(|_| MediaError::Unavailable)?
        .is_empty()
    {
        return Ok(());
    }
    let mut header = [0u8; 8];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|_| MediaError::Invalid)?;
    let _ = size.set(decode_size(header));
    loop {
        if reader
            .fill_buf()
            .await
            .map_err(|_| MediaError::Unavailable)?
            .is_empty()
        {
            return Ok(());
        }
        if collected.lock().unwrap_or_else(|e| e.into_inner()).len() >= max {
            return Err(MediaError::TooLarge);
        }
        let picture = read_picture_record(&mut reader, size.get().copied())
            .await
            .map_err(|_| MediaError::Invalid)?;
        collected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(picture);
    }
}

/// One job on a video or PDF, in whichever sandbox this process uses.
struct FrameJob<'a> {
    config: &'a SandboxConfig,
    input: &'a Path,
    out_dir: &'a Path,
    bwrap: bool,
    format: VideoFormat,
    deadline: Instant,
}

impl FrameJob<'_> {
    /// As many as the sidecar has CPUs, by its container's or unit's limit. Without one the
    /// job runs beside the server, and gets one.
    fn threads(&self) -> usize {
        if self.bwrap {
            return 1;
        }
        std::thread::available_parallelism().map_or(1, |cpus| cpus.get().min(MAX_DECODE_THREADS))
    }

    async fn run<T, F: Future<Output = Result<T, MediaError>>>(
        &self,
        program: &Path,
        args: &[&str],
        read_stdout: impl FnOnce(ChildStdout) -> F,
    ) -> Result<T, MediaError> {
        let wall = remaining_timeout(self.deadline)?;
        let (mut cmd, ruleset) = if self.bwrap {
            let cmd = bwrap_command(self.config, self.input, self.out_dir, program);
            (cmd, None)
        } else {
            let ruleset = build_job_ruleset(self.input, Some(self.out_dir), None)
                .map_err(|_| MediaError::SandboxUnavailable)?;
            (Command::new(program), Some(ruleset))
        };
        cmd.args(args);
        let output = spawn_and_collect_inner(
            cmd,
            read_stdout,
            wall,
            SpawnLimits::decode(wall, self.threads()),
            self.bwrap,
            ruleset,
        )
        .await
        .map_err(SpawnError::into_media_error)?;
        // More than is kept: the sign looked for below could be in what was dropped.
        if output.stderr.len() >= MAX_STDERR_BYTES {
            return Err(MediaError::Invalid);
        }
        // ffmpeg stops at the end of a cut file, or at an impossible sample size, with no more
        // than a remark.
        let said = |text: &[u8]| output.stderr.windows(text.len()).any(|at| at == text);
        if said(b"File ended prematurely") || said(b"partial file") || said(b" is too large") {
            return Err(MediaError::Invalid);
        }
        Ok(output.stdout)
    }

    fn input_arg(&self) -> Result<&str, MediaError> {
        if self.bwrap {
            Ok("/in/input")
        } else {
            self.input.to_str().ok_or(MediaError::Unavailable)
        }
    }

    /// For a PDF, whatever `format` says: its big-endian page count, then a JPEG of page 1.
    async fn first_page(&self) -> Result<Vec<u8>, MediaError> {
        let input = self.input_arg()?;
        let info = self
            .run(&self.config.pdfinfo_bin, &[input], |out| {
                read_bounded(out, MAX_PROBE_BYTES)
            })
            .await?;
        let pages = parse_page_count(&info).ok_or(MediaError::Invalid)?;
        let side = THUMBNAIL_SIDE.to_string();
        let mut jpeg = Vec::new();
        for quality in THUMBNAIL_QUALITIES {
            let quality = format!("quality={quality}");
            let args = [
                "-q",
                "-f",
                "1",
                "-l",
                "1",
                "-singlefile",
                "-scale-to",
                &side,
                "-jpeg",
                "-jpegopt",
                &quality,
                input,
            ];
            jpeg = self
                .run(&self.config.pdftoppm_bin, &args, |out| {
                    read_bounded(out, MAX_POSTER_BYTES)
                })
                .await?;
            if jpeg.len() <= THUMBNAIL_BYTES {
                break;
            }
        }
        validate_poster_jpeg(&jpeg)?;
        Ok([&pages.to_be_bytes()[..], &jpeg].concat())
    }

    /// The size the video is shown at. Read here, not from the stored facts: v0.6.1 stored
    /// no turn.
    async fn display_size(&self) -> Option<(u32, u32)> {
        let args = ffprobe_args(self.format, self.input_arg().ok()?);
        let out = self
            .run(&self.config.ffprobe_bin, &args, |out| {
                read_bounded(out, MAX_PROBE_BYTES)
            })
            .await
            .ok()?;
        let info = parse_probe_json(&out).ok()?;
        Some((info.width, info.height))
    }

    /// Every picture of the video stream, as the file holds them or, with `edits`, as its
    /// edit list shows them.
    async fn pictures(&self, edits: bool) -> Result<Vec<ListedPicture>, MediaError> {
        let mut args = vec!["-v", "error"];
        args.extend(frames_input_args(self.format, edits));
        args.extend([
            "-select_streams",
            "V:0",
            "-show_entries",
            "packet=pts_time,pos,flags:packet_side_data=side_data_type",
            "-of",
            "csv=p=0",
            "-i",
            self.input_arg()?,
        ]);
        // VP8, VP9 and AV1 in WebM are stored in the order they are shown.
        let reorder = match self.format {
            VideoFormat::Mp4 => MAX_REORDER,
            VideoFormat::Webm => 0,
        };
        self.run(&self.config.ffprobe_bin, &args, |out| {
            read_pictures(out, edits, reorder)
        })
        .await
    }

    /// A fragment that ffmpeg cannot read ends its list without a word, and a player goes on.
    /// So every fragment's own count of samples must come out, whatever the track.
    async fn check_fragments(&self) -> Result<(), MediaError> {
        let path = self.input.to_path_buf();
        let fragments = tokio::task::spawn_blocking(move || {
            let file = fs::File::open(path).map_err(|_| MediaError::Unavailable)?;
            mp4::fragments(&file)
        })
        .await
        .map_err(|_| MediaError::Unavailable)??;
        if fragments.is_empty() {
            return Ok(());
        }
        let mut args = vec!["-v", "error"];
        args.extend(frames_input_args(self.format, false));
        args.extend([
            // Else the text of chapters is left out of the list.
            "-ignore_chapters",
            "1",
            // A precaution, so that what is counted is the file's samples, never a parser's
            // own cut of them.
            "-fflags",
            "+ignidx+noparse+nofillin",
            "-show_entries",
            "packet=pos",
            "-of",
            "csv=p=0",
            "-i",
            self.input_arg()?,
        ]);
        self.run(&self.config.ffprobe_bin, &args, |out| {
            count_packets(out, fragments)
        })
        .await
    }

    /// Which of `pictures` to decode, ascending.
    async fn choose_pictures(
        &self,
        pictures: &[ListedPicture],
        sampling: Sampling,
    ) -> Result<Vec<usize>, MediaError> {
        let gap = u64::from(sampling.seconds) * 1_000_000;
        let max = sampling.max_frames as usize;
        if self.format == VideoFormat::Mp4 {
            // What an edit list leaves or repeats is what some players show, so where that
            // is not the file's own pictures, half the samples are drawn from it, or the
            // only one.
            let shown = self.pictures(true).await?;
            if !shown
                .iter()
                .map(|p| p.pos)
                .eq(pictures.iter().map(|p| p.pos))
            {
                let mut by_pos: Vec<(u64, usize)> =
                    pictures.iter().map(|p| p.pos).zip(0..).collect();
                by_pos.sort_unstable();
                let mut chosen = choose(&since_first(pictures), gap, max / 2, random)?;
                for index in choose(&since_first(&shown), gap, max - max / 2, random)? {
                    let at = by_pos
                        .binary_search_by_key(&shown[index].pos, |&(pos, _)| pos)
                        .map_err(|_| MediaError::Invalid)?;
                    chosen.push(by_pos[at].1);
                }
                chosen.sort_unstable();
                chosen.dedup();
                // With one frame and an edit list that shows nothing, nothing is left.
                if chosen.is_empty() {
                    return Err(MediaError::Invalid);
                }
                return Ok(chosen);
            }
        }
        choose(&since_first(pictures), gap, max, random)
    }

    async fn pick_indices(
        &self,
        pictures: &[ListedPicture],
        since_start: &[u64],
        pick: &Pick,
    ) -> Result<Vec<usize>, MediaError> {
        match pick {
            Pick::Sampled(sampling) => self.choose_pictures(pictures, *sampling).await,
            Pick::At(wanted_ms) => {
                if self.format == VideoFormat::Mp4 && self.pictures(true).await?.is_empty() {
                    return Err(MediaError::Invalid);
                }
                let mut chosen = Vec::with_capacity(wanted_ms.len());
                for &t in wanted_ms {
                    let idx = since_start.partition_point(|&us| us / 1000 < t);
                    if since_start.get(idx).is_none_or(|&us| us / 1000 != t) {
                        return Err(MediaError::Invalid);
                    }
                    chosen.push(idx);
                }
                Ok(chosen)
            }
        }
    }

    async fn prepare(&self) -> Result<(Vec<ListedPicture>, Vec<u64>), MediaError> {
        let input = self.input_arg()?;
        let mut args = vec!["-v", "error"];
        args.extend(frames_input_args(self.format, false));
        args.extend([
            "-show_entries",
            "stream=codec_type,width,height:stream_disposition=attached_pic,timed_thumbnails",
            "-of",
            "json",
            "-i",
            input,
        ]);
        let streams = self
            .run(&self.config.ffprobe_bin, &args, |out| {
                read_bounded(out, MAX_PROBE_BYTES)
            })
            .await?;
        check_video_stream(&streams)?;
        if self.format == VideoFormat::Mp4 {
            self.check_fragments().await?;
        }

        let pictures = self.pictures(false).await?;
        let since_start = since_first(&pictures);
        if since_start.is_empty() {
            return Err(MediaError::Invalid);
        }
        Ok((pictures, since_start))
    }

    async fn decode_chosen(
        &self,
        pictures: &[ListedPicture],
        since_start: &[u64],
        chosen: &[usize],
        stop_early: bool,
        sides: (u32, u32),
        to: mpsc::Sender<(u64, Vec<u8>)>,
    ) -> Result<(), MediaError> {
        let input = self.input_arg()?;
        // Each chosen picture is asked for by its own time, to within ffprobe's rounding.
        let terms: Vec<String> = chosen
            .iter()
            .map(|&index| {
                let seconds = |us: i64| us as f64 / 1e6;
                let at = pictures[index].at;
                format!("between(t,{:.6},{:.6})", seconds(at - 2), seconds(at + 2))
            })
            .collect();
        let filter = format!("select='{}',{}", any_of(&terms), scale_filter(sides));
        // `frames` allows one extra to catch two pictures answering one time; `pictures` stops
        // as soon as the last wanted picture has been decoded.
        let limit = if stop_early {
            chosen.len()
        } else {
            chosen.len() + 1
        }
        .to_string();
        let threads = self.threads().to_string();
        let args = decode_args(self.format, &threads, input, &filter, &limit);
        let wanted = chosen.len();
        let bytes = picture_bytes(sides);
        let found = self
            .run(&self.config.ffmpeg_bin, &args, |mut out| async move {
                let mut found = 0;
                loop {
                    let mut rgb = Vec::with_capacity(bytes);
                    (&mut out)
                        .take(bytes as u64)
                        .read_to_end(&mut rgb)
                        .await
                        .map_err(|_| MediaError::Unavailable)?;
                    if rgb.is_empty() {
                        return Ok(found);
                    }
                    if rgb.len() != bytes || found == wanted {
                        return Err(MediaError::Invalid);
                    }
                    send_frame(&to, since_start[chosen[found]] / 1000, rgb).await?;
                    found += 1;
                }
            })
            .await?;
        // A listed picture that does not decode was not looked at.
        if found != wanted {
            return Err(MediaError::Invalid);
        }
        Ok(())
    }

    /// Sends every frame that `sampling` asks for, or fails.
    ///
    /// Lengths, indexes and keyframe marks are the uploader's word, so nothing is seeked:
    /// the pictures are listed, and one pass from the start decodes the chosen ones.
    async fn frames(
        &self,
        sampling: Sampling,
        to: mpsc::Sender<(u64, Vec<u8>)>,
    ) -> Result<(), MediaError> {
        let (pictures, since_start) = self.prepare().await?;
        let chosen = self.choose_pictures(&pictures, sampling).await?;
        let square = (FRAME_SIDE as u32, FRAME_SIDE as u32);
        self.decode_chosen(&pictures, &since_start, &chosen, false, square, to)
            .await
    }

    /// Sends every picture that `pick` asks for, stopping after the last wanted picture.
    async fn run_pick(
        &self,
        pick: &Pick,
        size: Option<(u32, u32)>,
        to: mpsc::Sender<(u64, Vec<u8>)>,
    ) -> Result<(), MediaError> {
        let (pictures, since_start) = self.prepare().await?;
        let chosen = self.pick_indices(&pictures, &since_start, pick).await?;
        let sides = picture_size(size);
        self.decode_chosen(&pictures, &since_start, &chosen, true, sides, to)
            .await
    }
}

/// The receiver is gone only when nobody wants the answer.
async fn send_frame(
    to: &mpsc::Sender<(u64, Vec<u8>)>,
    at_ms: u64,
    rgb: Vec<u8>,
) -> Result<(), MediaError> {
    to.send((at_ms, rgb))
        .await
        .map_err(|_| MediaError::Unavailable)
}

/// Bilinear over the whole source area, as the model's own preprocessing shrinks.
fn scale_filter((width, height): (u32, u32)) -> String {
    format!("scale={width}:{height}:flags=bilinear+accurate_rnd+full_chroma_int")
}

/// How both ffprobe and ffmpeg read a video for frames: no index and, unless `edits` are
/// wanted, no edit list, either of which can leave pictures out.
fn frames_input_args(format: VideoFormat, edits: bool) -> Vec<&'static str> {
    let mut args = vec![
        "-protocol_whitelist",
        "file,pipe",
        "-f",
        format.demuxer(),
        "-fflags",
        "+ignidx",
    ];
    if format == VideoFormat::Mp4 {
        args.extend(["-enable_drefs", "0", "-use_absolute_path", "0"]);
        if !edits {
            args.extend(["-ignore_editlist", "1"]);
        }
    }
    args
}

fn decode_args<'a>(
    format: VideoFormat,
    threads: &'a str,
    input: &'a str,
    filter: &'a str,
    limit: &'a str,
) -> Vec<&'a str> {
    let mut args = vec!["-v", "error", "-nostdin"];
    args.extend(frames_input_args(format, false));
    args.extend([
        "-threads",
        threads,
        "-filter_threads",
        "1",
        "-copyts",
        "-i",
        input,
        "-map",
        "0:V:0",
        "-sn",
        "-dn",
        "-an",
        // The encoder's: else one for each CPU of the host, and 64 MiB of address space each.
        "-threads",
        "1",
        "-vf",
        filter,
        "-fps_mode",
        "passthrough",
        "-frames:v",
        limit,
        "-pix_fmt",
        "rgb24",
        "-f",
        "rawvideo",
        "pipe:1",
    ]);
    args
}

/// Exactly one video stream, cover art aside: players differ in which of several they show.
/// A chapter thumbnail counts, because any track can be declared to be one.
fn check_video_stream(probe: &[u8]) -> Result<(), MediaError> {
    let parsed: FfprobeJson = serde_json::from_slice(probe).map_err(|_| MediaError::Invalid)?;
    let mut videos = parsed
        .streams
        .iter()
        .filter(|stream| stream.codec_type.as_deref() == Some("video") && !stream.is_cover());
    let Some(video) = videos.next() else {
        // Sound alone, as in an `.m4a`, is no damaged video: there is nothing to look at.
        let sound = |stream: &FfprobeStream| stream.codec_type.as_deref() == Some("audio");
        let alone = parsed.streams.iter().any(sound)
            && parsed.streams.iter().all(|s| sound(s) || s.is_cover());
        return Err(if alone {
            MediaError::Unsupported
        } else {
            MediaError::Invalid
        });
    };
    if videos.next().is_some() {
        return Err(MediaError::Unsupported);
    }
    let limit = u64::from(MAX_MEDIA_DIMENSION);
    if video.width.unwrap_or(0) > limit || video.height.unwrap_or(0) > limit {
        return Err(MediaError::TooLarge);
    }
    Ok(())
}

/// The first field and the rest of each line of an ffprobe packet list.
async fn read_packets<R: AsyncRead + Unpin>(
    reader: R,
    mut packet: impl FnMut(&str, &str) -> Result<(), MediaError>,
) -> Result<(), MediaError> {
    let mut reader = tokio::io::BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut reader)
            .take(MAX_PICTURE_LINE)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| MediaError::Unavailable)?;
        if read == 0 {
            return Ok(());
        }
        if read as u64 == MAX_PICTURE_LINE {
            return Err(MediaError::Invalid);
        }
        // ffmpeg 5.1 adds a comma, and blank lines, for a packet with side data.
        let text = std::str::from_utf8(&line).map_err(|_| MediaError::Invalid)?;
        let (first, rest) = text.trim().split_once(',').unwrap_or((text.trim(), ""));
        if !first.is_empty() {
            packet(first, rest)?;
        }
    }
}

/// A listed picture: when it is shown, in µs, and where in the file it is.
struct ListedPicture {
    at: i64,
    pos: u64,
}

/// Every picture, in order, once for each time: a VP8 reference that is never shown shares
/// its time with the picture after it.
async fn read_pictures<R: AsyncRead + Unpin>(
    reader: R,
    edits: bool,
    reorder: usize,
) -> Result<Vec<ListedPicture>, MediaError> {
    let mut pictures: Vec<ListedPicture> = Vec::new();
    // The latest time among the pictures too far back to be out of order with the next.
    let mut settled = i64::MIN;
    read_packets(reader, |pts, rest| {
        // Browsers honour transparency, and what is scored is only what lies under it. The
        // container's flag says nothing: MediaRecorder sets it on every WebM.
        if rest.contains(ALPHA_SIDE_DATA) {
            return Err(MediaError::Unsupported);
        }
        let mut rest = rest.split(',');
        let pos = rest.next().and_then(|pos| pos.parse().ok());
        // A picture that ffmpeg will not give out. Before the start of an edit it is not
        // shown. Otherwise its time did not move on, and other players still show it.
        if rest.next().is_some_and(|flags| flags.contains('D')) {
            return if edits {
                Ok(())
            } else {
                Err(MediaError::Invalid)
            };
        }
        let seconds: f64 = pts.parse().map_err(|_| MediaError::Invalid)?;
        if !seconds.is_finite() || seconds.abs() > 1e9 {
            return Err(MediaError::Invalid);
        }
        if pictures.len() == MAX_PICTURES {
            return Err(MediaError::TooLarge);
        }
        let at = (seconds * 1e6).round() as i64;
        // A player may go by the order of the file, and the clock that is sampled by time.
        if let Some(index) = pictures.len().checked_sub(reorder + 1) {
            settled = settled.max(pictures[index].at);
        }
        if !edits && at < settled {
            return Err(MediaError::Invalid);
        }
        pictures.push(ListedPicture {
            at,
            pos: pos.unwrap_or(u64::MAX),
        });
        Ok(())
    })
    .await?;
    pictures.sort_by_key(|picture| picture.at);
    pictures.dedup_by_key(|picture| picture.at);
    Ok(pictures)
}

/// Each picture's time counted from the first.
fn since_first(pictures: &[ListedPicture]) -> Vec<u64> {
    let first = pictures.first().map_or(0, |picture| picture.at);
    pictures.iter().map(|p| p.at.abs_diff(first)).collect()
}

/// The packets listed between one fragment's start and the next must be the ones it declares.
async fn count_packets<R: AsyncRead + Unpin>(
    reader: R,
    fragments: Vec<mp4::Fragment>,
) -> Result<(), MediaError> {
    let mut listed = vec![0u64; fragments.len()];
    read_packets(reader, |pos, _| {
        // Cover art has none, and is in no fragment.
        if let Ok(pos) = pos.parse::<u64>() {
            let after = fragments.partition_point(|fragment| fragment.start <= pos);
            if let Some(index) = after.checked_sub(1) {
                listed[index] += 1;
            }
        }
        Ok(())
    })
    .await?;
    if !listed.iter().eq(fragments.iter().map(|f| &f.samples)) {
        return Err(MediaError::Invalid);
    }
    Ok(())
}

/// The sum of `terms` as a balanced tree: ffmpeg refuses a long flat one.
fn any_of(terms: &[String]) -> String {
    match terms {
        [] => "0".to_owned(),
        [term] => term.clone(),
        _ => {
            let (left, right) = terms.split_at(terms.len() / 2);
            format!("({}+{})", any_of(left), any_of(right))
        }
    }
}

pub(super) async fn video_frames(
    input: &mut Scratch,
    format: VideoFormat,
    sampling: Sampling,
    config: &SandboxConfig,
) -> Result<Vec<Sampled>, MediaError> {
    if let Some(socket) = &config.socket {
        return sidecar_frames(socket, format, sampling, input, config).await;
    }
    let (_dir, input_path, out_dir) =
        copy_to_job_paths(input, &config.scratch_dir, config.max_input_bytes).await?;
    let job = FrameJob {
        config,
        input: &input_path,
        out_dir: &out_dir,
        bwrap: true,
        format,
        deadline: Instant::now() + config.frames_timeout,
    };
    let (to, mut from) = mpsc::channel(1);
    let collect = async {
        let mut frames = Vec::new();
        while let Some((at_ms, rgb)) = from.recv().await {
            let frame = Frame::new(rgb).ok_or(MediaError::Unavailable)?;
            frames.push(Sampled { at_ms, frame });
        }
        Ok::<_, MediaError>(frames)
    };
    let (done, frames) = tokio::join!(job.frames(sampling, to), collect);
    done?;
    frames
}

pub(super) async fn video_pictures(
    input: &mut Scratch,
    format: VideoFormat,
    pick: Pick,
    config: &SandboxConfig,
) -> Result<Pictures, MediaError> {
    if let Some(socket) = &config.socket {
        return sidecar_pictures(socket, format, &pick, input, config).await;
    }
    let (_dir, input_path, out_dir) =
        copy_to_job_paths(input, &config.scratch_dir, config.max_input_bytes).await?;
    let job = FrameJob {
        config,
        input: &input_path,
        out_dir: &out_dir,
        bwrap: true,
        format,
        deadline: Instant::now() + config.frames_timeout,
    };
    let size = job.display_size().await;
    let (to, mut from) = mpsc::channel(1);
    let collect = async {
        let mut frames = Vec::new();
        while let Some((at_ms, rgb)) = from.recv().await {
            frames.push(Picture {
                at_ms,
                background: None,
                rgb,
            });
        }
        frames
    };
    let (done, frames) = tokio::join!(job.run_pick(&pick, size, to), collect);
    match done {
        Ok(()) => Ok(Pictures {
            frames,
            complete: true,
            size,
        }),
        Err(MediaError::Timeout) if !frames.is_empty() => Ok(Pictures {
            frames,
            complete: false,
            size,
        }),
        Err(err) => Err(err),
    }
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
        "format=duration:stream=codec_type,width,height,codec_name:stream_side_data=rotation:stream_tags=rotate",
        "-of",
        "json",
        "-i",
        input_path,
    ]);
    args
}

fn ffmpeg_single_frame_args(format: VideoFormat, input_path: &str) -> Vec<&str> {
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
        "-xerror",
        "-err_detect",
        "+explode",
        "-i",
        input_path,
        "-map",
        "0:v:0",
        "-sn",
        "-dn",
        "-an",
        "-frames:v",
        "1",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "rgb24",
        "-vf",
        "scale=1:1",
        "pipe:1",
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
    let (width, height) = if video.is_quarter_turn() {
        (height, width)
    } else {
        (width, height)
    };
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

async fn copy_to_job_input(
    input: &mut Scratch,
    root: &Path,
    max_bytes: u64,
) -> Result<(TempDir, PathBuf), MediaError> {
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(root)
        .map_err(|_| MediaError::Unavailable)?;
    let input_path = dir.path().join("input");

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
    let mut buf = vec![0u8; 64 * 1024];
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
    Ok((dir, input_path))
}

async fn copy_to_job_paths(
    input: &mut Scratch,
    root: &Path,
    max_bytes: u64,
) -> Result<(TempDir, PathBuf, PathBuf), MediaError> {
    let (dir, input_path) = copy_to_job_input(input, root, max_bytes).await?;
    let out_dir = dir.path().join("out");
    fs::create_dir(&out_dir).map_err(|_| MediaError::Unavailable)?;
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| MediaError::Unavailable)?;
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
    let mut cmd = bwrap_command(config, input_file, out_dir, program);
    cmd.args(args);
    spawn_and_collect_inner(
        cmd,
        |out| read_bounded(out, max_stdout),
        wall_timeout,
        SpawnLimits::media(wall_timeout),
        true,
        None,
    )
    .await
    .map_err(SpawnError::into_media_error)
}

/// `bwrap` ready for the program's arguments.
fn bwrap_command(
    config: &SandboxConfig,
    input_file: &Path,
    out_dir: &Path,
    program: &Path,
) -> Command {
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
        .arg("--ro-bind-try")
        .arg("/etc/fonts")
        .arg("/etc/fonts")
        .arg("--ro-bind-try")
        .arg("/var/cache/fontconfig")
        .arg("/var/cache/fontconfig")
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
        .arg(program);
    cmd
}

async fn spawn_and_collect_inner<T, F: Future<Output = Result<T, MediaError>>>(
    mut cmd: Command,
    read_stdout: impl FnOnce(ChildStdout) -> F,
    wall_timeout: Duration,
    limits: SpawnLimits,
    is_bwrap: bool,
    landlock_ruleset: Option<OwnedFd>,
) -> Result<CommandOutput<T>, SpawnError> {
    let landlock_fd = landlock_ruleset.as_ref().map(|fd| fd.as_raw_fd());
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
            set_rlimit(libc::RLIMIT_CPU, limits.cpu_secs)?;
            set_rlimit(libc::RLIMIT_FSIZE, limits.fsize_bytes)?;
            set_rlimit(libc::RLIMIT_NOFILE, limits.nofile)?;
            set_rlimit(libc::RLIMIT_AS, limits.as_bytes)?;
            // RLIMIT_NPROC is accounted per real UID on Linux and would collide with sibling
            // host processes/threads under the same UID; Docker Compose enforces `pids_limit: 64`
            // on the dedicated `media` sidecar, and ffmpeg runs with few threads.
            if let Some(rfd) = landlock_fd {
                restrict_with_ruleset(rfd)?;
            }
            Ok(())
        });
    }

    // A process that does not start is never the file's doing.
    let mut child = cmd
        .spawn()
        .map_err(|_| SpawnError::Media(MediaError::SandboxUnavailable))?;
    // Parent no longer needs the ruleset FD once the child has cloned it.
    drop(landlock_ruleset);

    let pid = child.id();
    let mut guard = KillGroupGuard::new(pid);
    let stdout = child.stdout.take().ok_or(MediaError::Unavailable)?;
    let stderr = child.stderr.take().ok_or(MediaError::Unavailable)?;

    let job = async {
        let out_fut = read_stdout(stdout);
        let err_fut = read_bounded_truncate(stderr, MAX_STDERR_BYTES);
        tokio::pin!(out_fut);
        tokio::pin!(err_fut);

        let mut out_done: Option<T> = None;
        let mut err_done: Option<Vec<u8>> = None;

        // Abort as soon as stdout is refused (too long) rather than waiting for wall_timeout.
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
        let out = out_done.ok_or(MediaError::Unavailable)?;
        Ok::<_, MediaError>((status, out, err_done.unwrap_or_default()))
    };

    match timeout(wall_timeout, job).await {
        Ok(Ok((status, out, err))) => {
            guard.disarm();
            if !status.success() {
                let err_text = String::from_utf8_lossy(&err);
                if is_bwrap && err_text.contains("bwrap:") {
                    return Err(SpawnError::Media(MediaError::SandboxUnavailable));
                }
                if let Some(code) = status.code()
                    && (10..=13).contains(&code)
                {
                    return Err(SpawnError::ExitStatus(code));
                }
                return Err(SpawnError::Media(MediaError::Invalid));
            }
            Ok(CommandOutput {
                stdout: out,
                stderr: err,
            })
        }
        Ok(Err(e)) => {
            kill_process_group(pid);
            let _ = child.wait().await;
            guard.disarm();
            Err(SpawnError::Media(e))
        }
        Err(_) => {
            kill_process_group(pid);
            let _ = child.wait().await;
            guard.disarm();
            Err(SpawnError::Media(MediaError::Timeout))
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
    // without disturbing std::process::Command's internal exec-error status pipe
    // or closing a pre-built Landlock ruleset FD before landlock_restrict_self.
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

/// Whether a media sidecar answers within 5 seconds. Sends an unknown operation, which
/// the sidecar rejects with `STATUS_INVALID` before taking its job lock.
pub async fn answers(socket: &Path) -> bool {
    const PING_TIMEOUT: Duration = Duration::from_secs(5);
    let work = async {
        let mut stream = UnixStream::connect(socket).await.ok()?;
        stream
            .write_all(&request_header(0, VideoFormat::Mp4, 0))
            .await
            .ok()?;
        let (status, _) = read_reply_header(&mut stream).await.ok()?;
        Some(status == STATUS_INVALID)
    };
    matches!(timeout(PING_TIMEOUT, work).await, Ok(Some(true)))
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
        let size = input_size(input, config.max_input_bytes).await?;
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;
        stream
            .write_all(&request_header(op, format, size))
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;
        if let Err(err) = send_input(&mut stream, input, size).await {
            if err == MediaError::SandboxUnavailable
                && let Ok((status, 0)) = read_reply_header(&mut stream).await
            {
                return Err(status_error(status));
            }
            return Err(err);
        }

        let (status, payload_len) = read_reply_header(&mut stream).await?;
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
            status => Err(status_error(status)),
        }
    };

    timeout(deadline, work)
        .await
        .unwrap_or(Err(MediaError::Timeout))
}

/// The frames request is the usual header, then the sampling and the time limit in ms. The
/// sidecar accepts it before the video is sent, then answers one record per frame and an
/// empty one at the end. A failure is an empty record with its status. Once the sidecar has
/// accepted, its going away or giving up is put down to the video.
async fn sidecar_frames(
    socket: &Path,
    format: VideoFormat,
    sampling: Sampling,
    input: &mut Scratch,
    config: &SandboxConfig,
) -> Result<Vec<Sampled>, MediaError> {
    let size = input_size(input, config.max_input_bytes).await?;
    let accepted = async {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;
        let millis = u32::try_from(config.frames_timeout.as_millis()).unwrap_or(u32::MAX);
        let mut request = request_header(OP_FRAMES, format, size).to_vec();
        for field in [sampling.seconds, sampling.max_frames, millis] {
            request.extend_from_slice(&field.to_be_bytes());
        }
        stream
            .write_all(&request)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;
        match read_reply_header(&mut stream).await? {
            (STATUS_OK, 0) => Ok(stream),
            // A sidecar from before this operation calls it invalid.
            (STATUS_INVALID, _) => Err(MediaError::SandboxUnavailable),
            (status, _) => Err(status_error(status)),
        }
    };
    let mut stream = timeout(config.timeout, accepted)
        .await
        .unwrap_or(Err(MediaError::SandboxUnavailable))?;

    // The job itself, after up to one job timeout to send the video.
    let deadline = config.frames_timeout.saturating_add(config.timeout);
    let work = async {
        send_input(&mut stream, input, size).await?;

        let mut frames = Vec::new();
        loop {
            match read_reply_header(&mut stream).await? {
                (STATUS_OK, 0) if !frames.is_empty() => return Ok(frames),
                (STATUS_OK, FRAME_RECORD) if frames.len() < sampling.max_frames as usize => {
                    let frame = read_record(&mut stream)
                        .await
                        .map_err(|_| MediaError::SandboxUnavailable)?;
                    frames.push(frame);
                }
                (STATUS_OK, _) => return Err(MediaError::SandboxUnavailable),
                (status, _) => return Err(status_error(status)),
            }
        }
    };

    match timeout(deadline, work).await {
        Ok(Err(MediaError::SandboxUnavailable)) => Err(MediaError::Invalid),
        Ok(done) => done,
        Err(_) => Err(MediaError::Timeout),
    }
}

/// Requests `OP_PICTURES` from the sidecar; returns partial frames with `complete: false`
/// on timeout when at least one picture has arrived.
async fn sidecar_pictures(
    socket: &Path,
    format: VideoFormat,
    pick: &Pick,
    input: &mut Scratch,
    config: &SandboxConfig,
) -> Result<Pictures, MediaError> {
    let size = input_size(input, config.max_input_bytes).await?;
    let asked_at = Instant::now();
    let accept_deadline = config.frames_timeout.saturating_add(config.timeout);
    let accepted = async {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;
        let millis = u32::try_from(config.frames_timeout.as_millis()).unwrap_or(u32::MAX);
        let mut request = request_header(OP_PICTURES, format, size).to_vec();
        request.extend_from_slice(&millis.to_be_bytes());
        match pick {
            Pick::Sampled(sampling) => {
                request.extend_from_slice(&[0, 0, 0, 0]);
                request.extend_from_slice(&sampling.seconds.to_be_bytes());
                request.extend_from_slice(&sampling.max_frames.to_be_bytes());
            }
            Pick::At(times) => {
                request.extend_from_slice(&[1, 0, 0, 0]);
                request.extend_from_slice(&(times.len() as u32).to_be_bytes());
                request.extend_from_slice(&0u32.to_be_bytes());
                for &at in times {
                    request.extend_from_slice(&at.to_be_bytes());
                }
            }
        }
        stream
            .write_all(&request)
            .await
            .map_err(|_| MediaError::SandboxUnavailable)?;
        match read_reply_header(&mut stream).await? {
            (STATUS_OK, 0) => Ok(stream),
            // A sidecar from before this operation calls it invalid.
            (STATUS_INVALID, _) => Err(MediaError::SandboxUnavailable),
            (status, _) => Err(status_error(status)),
        }
    };
    let mut stream = timeout(accept_deadline, accepted)
        .await
        .unwrap_or(Err(MediaError::SandboxUnavailable))?;

    let remaining = config
        .frames_timeout
        .saturating_sub(asked_at.elapsed())
        .saturating_add(config.timeout);
    let max_records = pick.max_records();
    let mut frames = Vec::new();
    let mut shown = None;
    let work = async {
        send_input(&mut stream, input, size).await?;

        loop {
            match read_reply_header(&mut stream).await? {
                (STATUS_OK, 0) if !frames.is_empty() => return Ok(true),
                (STATUS_TIMEOUT, 0) if !frames.is_empty() => return Ok(false),
                (STATUS_OK, 8) if shown.is_none() && frames.is_empty() => {
                    let mut header = [0u8; 8];
                    stream
                        .read_exact(&mut header)
                        .await
                        .map_err(|_| MediaError::SandboxUnavailable)?;
                    shown = Some(decode_size(header));
                }
                (STATUS_OK, length)
                    if length == picture_record(shown) && frames.len() < max_records =>
                {
                    let picture = read_picture_record(&mut stream, shown)
                        .await
                        .map_err(|_| MediaError::SandboxUnavailable)?;
                    frames.push(picture);
                }
                (STATUS_OK, _) => return Err(MediaError::SandboxUnavailable),
                (status, _) => return Err(status_error(status)),
            }
        }
    };

    match timeout(remaining, work).await {
        Ok(Ok(complete)) => Ok(Pictures {
            frames,
            complete,
            size: shown,
        }),
        Ok(Err(MediaError::SandboxUnavailable)) => Err(MediaError::Invalid),
        Ok(Err(err)) => Err(err),
        Err(_) if !frames.is_empty() => Ok(Pictures {
            frames,
            complete: false,
            size: shown,
        }),
        Err(_) => Err(MediaError::Timeout),
    }
}

async fn input_size(input: &mut Scratch, max_bytes: u64) -> Result<u64, MediaError> {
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
    Ok(size)
}

fn request_header(op: u8, format: VideoFormat, size: u64) -> [u8; 16] {
    let mut header = [0u8; 16];
    header[0..4].copy_from_slice(REQ_MAGIC);
    header[4] = PROTO_VERSION;
    header[5] = op;
    header[6] = format.as_u8();
    header[8..16].copy_from_slice(&size.to_be_bytes());
    header
}

async fn send_input(
    stream: &mut UnixStream,
    input: &mut Scratch,
    size: u64,
) -> Result<(), MediaError> {
    let src = input.file_mut();
    let mut sent = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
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
        .map_err(|_| MediaError::SandboxUnavailable)
}

/// The status and payload length that start every answer and every frame record.
async fn read_reply_header(stream: &mut UnixStream) -> Result<(u8, usize), MediaError> {
    let mut header = [0u8; 9];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| MediaError::SandboxUnavailable)?;
    if &header[0..4] != RESP_MAGIC {
        return Err(MediaError::SandboxUnavailable);
    }
    let length = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    Ok((header[4], length as usize))
}

fn status_error(status: u8) -> MediaError {
    match status {
        STATUS_INVALID => MediaError::Invalid,
        STATUS_TIMEOUT => MediaError::Timeout,
        STATUS_BUSY => MediaError::Busy,
        STATUS_TOO_LARGE => MediaError::TooLarge,
        STATUS_UNSUPPORTED => MediaError::Unsupported,
        _ => MediaError::SandboxUnavailable,
    }
}

fn error_status(error: MediaError) -> u8 {
    match error {
        MediaError::Invalid => STATUS_INVALID,
        MediaError::Timeout => STATUS_TIMEOUT,
        MediaError::TooLarge => STATUS_TOO_LARGE,
        MediaError::Unsupported => STATUS_UNSUPPORTED,
        _ => STATUS_UNAVAILABLE,
    }
}

/// Resolves once the client has closed the connection. Its end of input cannot tell: that
/// comes as soon as the request is sent.
async fn hung_up(client: RawFd) {
    loop {
        let mut poll = libc::pollfd {
            fd: client,
            events: 0,
            revents: 0,
        };
        // SAFETY: one pollfd that outlives the call, which does not block.
        let ready = unsafe { libc::poll(&mut poll, 1, 0) };
        if ready > 0 && poll.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            return;
        }
        tokio::time::sleep(HANG_UP_POLL).await;
    }
}

/// Streams decoded frames or pictures back to the client while watching for hang-up.
async fn answer_stream_job(
    stream: &mut UnixStream,
    deadline: Instant,
    io_timeout: Duration,
    with_bg: bool,
    run: impl Future<Output = Result<(), MediaError>>,
    mut from: mpsc::Receiver<(u64, Vec<u8>)>,
) -> io::Result<()> {
    // Writing has no limit of its own, so a client that stops reading is cut off here.
    let cutoff = deadline + io_timeout;
    let client = stream.as_raw_fd();
    let out = &mut *stream;
    // A failed write drops the receiver, which ends the job at its next frame.
    let write = async move {
        while let Some((at_ms, rgb)) = from.recv().await {
            let length = 8 + usize::from(with_bg) + rgb.len();
            write_reply_header(out, STATUS_OK, length).await?;
            out.write_all(&at_ms.to_be_bytes()).await?;
            if with_bg {
                out.write_all(&[0u8]).await?;
            }
            out.write_all(&rgb).await?;
        }
        Ok::<_, io::Error>(())
    };
    // Dropping the job kills its processes.
    let work = async {
        tokio::select! {
            done = async { tokio::join!(run, write) } => Some(done),
            () = hung_up(client) => None,
        }
    };
    let Ok(Some((done, written))) = tokio::time::timeout_at(cutoff.into(), work).await else {
        return Ok(());
    };
    written?;
    let status = done.map_or_else(error_status, |()| STATUS_OK);
    write_sidecar_response(stream, status, &[]).await
}

/// The sidecar's side of a frames job, with the video already in `input`.
async fn answer_frames(
    stream: &mut UnixStream,
    job: FrameJob<'_>,
    sampling: Sampling,
) -> io::Result<()> {
    let (to, from) = mpsc::channel::<(u64, Vec<u8>)>(1);
    answer_stream_job(
        stream,
        job.deadline,
        job.config.timeout,
        false,
        job.frames(sampling, to),
        from,
    )
    .await
}

/// The sidecar's side of a pictures job, with the video already in `input`.
async fn answer_pictures(
    stream: &mut UnixStream,
    job: FrameJob<'_>,
    pick: &Pick,
) -> io::Result<()> {
    let size = tokio::select! {
        size = job.display_size() => size,
        () = hung_up(stream.as_raw_fd()) => return Ok(()),
    };
    if let Some((width, height)) = size {
        let size = [width.to_be_bytes(), height.to_be_bytes()].concat();
        write_sidecar_response(stream, STATUS_OK, &size).await?;
    }
    let (to, from) = mpsc::channel::<(u64, Vec<u8>)>(1);
    answer_stream_job(
        stream,
        job.deadline,
        job.config.timeout,
        true,
        job.run_pick(pick, size, to),
        from,
    )
    .await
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

    // 4. Kernel Landlock LSM ABI >= 1 must be available for per-job filesystem boundaries.
    let abi = probe_landlock_abi()
        .map_err(|err| format!("media-sandbox: Landlock LSM unavailable: {err}"))?;
    if abi < 1 {
        return Err(format!(
            "media-sandbox: Landlock LSM ABI >= 1 required (got {abi})"
        ));
    }

    Ok(())
}

/// A scratch file system too small for the largest input would fail every large video.
fn check_scratch_size(dir: &Path, max_input_bytes: u64) -> Result<(), String> {
    let path = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| "media-sandbox: invalid scratch directory".to_owned())?;
    // SAFETY: statvfs(3) only writes into the zeroed struct that it is given.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return Err("media-sandbox: cannot measure the scratch directory".to_owned());
    }
    let size = stat.f_blocks.saturating_mul(stat.f_frsize);
    let needed = max_input_bytes.saturating_add(SCRATCH_HEADROOM);
    if size <= needed {
        return Err(format!(
            "media-sandbox: {} holds {size} bytes, but must hold more than {needed} \
             (--max-input-bytes plus 16 MiB)",
            dir.display()
        ));
    }
    Ok(())
}

/// Run the dedicated read-only, networkless, secretless media sidecar daemon.
pub async fn run_sidecar(socket_path: &Path, config: &SandboxConfig) -> Result<(), String> {
    verify_sidecar_containment()?;
    check_scratch_size(Path::new("/tmp"), config.max_input_bytes)?;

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

    let shutdown = sidecar_shutdown_signal()?;
    serve_sidecar_listener(listener, config.clone(), shutdown).await;

    let _ = fs::remove_file(socket_path);
    Ok(())
}

/// Serve an already-bound sidecar socket listener until `shutdown` resolves.
/// Production callers must enter via [`run_sidecar`] so containment and scratch checks run first.
pub async fn serve_sidecar_listener(
    listener: UnixListener,
    config: SandboxConfig,
    shutdown: impl Future<Output = ()>,
) {
    let job_lock = Arc::new(Mutex::new(()));
    let cfg = Arc::new(config);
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
                tokio::spawn(Box::pin(async move {
                    let _ = handle_sidecar_conn(stream, lock, cfg).await;
                }));
            }
        }
    }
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

async fn write_reply_header(stream: &mut UnixStream, status: u8, length: usize) -> io::Result<()> {
    let mut hdr = [0u8; 9];
    hdr[0..4].copy_from_slice(RESP_MAGIC);
    hdr[4] = status;
    hdr[5..9].copy_from_slice(&(length as u32).to_be_bytes());
    stream.write_all(&hdr).await
}

async fn write_sidecar_response(
    stream: &mut UnixStream,
    status: u8,
    payload: &[u8],
) -> io::Result<()> {
    write_reply_header(stream, status, payload.len()).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await
}

enum StreamJob {
    Frames(Sampling, Duration),
    Pictures(Pick, Instant),
}

async fn read_pictures_params(
    stream: &mut UnixStream,
    asked_at: Instant,
) -> Result<(Pick, Instant), u8> {
    let mut fields = [0u8; 16];
    if timeout(Duration::from_secs(5), stream.read_exact(&mut fields))
        .await
        .is_err()
    {
        return Err(STATUS_INVALID);
    }
    let millis = u32::from_be_bytes([fields[0], fields[1], fields[2], fields[3]]);
    let mode = fields[4];
    if fields[5..8] != [0, 0, 0] {
        return Err(STATUS_INVALID);
    }
    let a = u32::from_be_bytes([fields[8], fields[9], fields[10], fields[11]]);
    let b = u32::from_be_bytes([fields[12], fields[13], fields[14], fields[15]]);
    let limit = Duration::from_millis(millis.into());
    if limit > MAX_FRAMES_TIMEOUT {
        return Err(STATUS_INVALID);
    }
    let pick = match mode {
        0 => Pick::Sampled(Sampling {
            seconds: a,
            max_frames: b,
        }),
        1 => {
            let count = a as usize;
            if !(1..=MAX_PICTURES_AT).contains(&count) || b != 0 {
                return Err(STATUS_INVALID);
            }
            let mut raw = [0u8; MAX_PICTURES_AT * 8];
            let slice = &mut raw[..count * 8];
            if timeout(Duration::from_secs(5), stream.read_exact(slice))
                .await
                .is_err()
            {
                return Err(STATUS_INVALID);
            }
            let times: Vec<u64> = slice
                .chunks_exact(8)
                .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
                .collect();
            Pick::At(times)
        }
        _ => return Err(STATUS_INVALID),
    };
    if !pick.valid() {
        return Err(STATUS_INVALID);
    }
    Ok((pick, asked_at + limit))
}

async fn handle_sidecar_conn(
    mut stream: UnixStream,
    job_lock: Arc<Mutex<()>>,
    config: Arc<SandboxConfig>,
) -> io::Result<()> {
    let asked_at = Instant::now();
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
    if !matches!(op, OP_PROBE | OP_POSTER | OP_FRAMES | OP_PICTURES | OP_PDF) {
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

    // Frames / pictures: what to take and for how long, within this sidecar's own limits.
    let stream_job = match op {
        OP_FRAMES => {
            let mut fields = [0u8; 12];
            let read = timeout(Duration::from_secs(5), stream.read_exact(&mut fields)).await;
            if !matches!(read, Ok(Ok(_))) {
                return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
            }
            let [seconds, max_frames, millis] = [0, 4, 8].map(|at| {
                u32::from_be_bytes([fields[at], fields[at + 1], fields[at + 2], fields[at + 3]])
            });
            let sampling = Sampling {
                seconds,
                max_frames,
            };
            let limit = Duration::from_millis(millis.into());
            if !sampling.valid() || limit > MAX_FRAMES_TIMEOUT {
                return write_sidecar_response(&mut stream, STATUS_INVALID, &[]).await;
            }
            Some(StreamJob::Frames(sampling, limit))
        }
        OP_PICTURES => match read_pictures_params(&mut stream, asked_at).await {
            Ok((pick, deadline)) => Some(StreamJob::Pictures(pick, deadline)),
            Err(status) => return write_sidecar_response(&mut stream, status, &[]).await,
        },
        _ => None,
    };

    let _permit = match &stream_job {
        Some(StreamJob::Pictures(_, deadline)) => {
            let wait = deadline.saturating_duration_since(Instant::now());
            let client = stream.as_raw_fd();
            tokio::select! {
                res = timeout(wait, job_lock.lock_owned()) => match res {
                    Ok(guard) => guard,
                    Err(_) => return write_sidecar_response(&mut stream, STATUS_BUSY, &[]).await,
                },
                () = hung_up(client) => return Ok(()),
            }
        }
        _ if op != OP_PROBE => match job_lock.try_lock_owned() {
            Ok(guard) => guard,
            Err(_) => return write_sidecar_response(&mut stream, STATUS_BUSY, &[]).await,
        },
        _ => match timeout(Duration::from_secs(5), job_lock.lock_owned()).await {
            Ok(guard) => guard,
            Err(_) => return write_sidecar_response(&mut stream, STATUS_BUSY, &[]).await,
        },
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
    let out_dir = job_dir.path().join("out");
    if fs::create_dir(&out_dir).is_err()
        || fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700)).is_err()
    {
        return write_sidecar_response(&mut stream, STATUS_UNAVAILABLE, &[]).await;
    }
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

    // The client sends the video only once the request is accepted.
    if stream_job.is_some() {
        write_sidecar_response(&mut stream, STATUS_OK, &[]).await?;
    }

    let receive = async {
        let mut remaining = input_len;
        let mut buf = vec![0u8; 64 * 1024];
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
    let limit = match op {
        OP_PDF => config.timeout.min(PDF_TIMEOUT),
        _ => config.timeout,
    };
    match timeout(limit, receive).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) if err.raw_os_error() == Some(libc::ENOSPC) => {
            return write_sidecar_response(&mut stream, STATUS_TOO_LARGE, &[]).await;
        }
        _ => {
            // A video that does not arrive says nothing about the file, only about this job.
            let status = if stream_job.is_some() || op == OP_PDF {
                STATUS_UNAVAILABLE
            } else {
                STATUS_INVALID
            };
            return write_sidecar_response(&mut stream, status, &[]).await;
        }
    }

    if let Some(stream_job) = stream_job {
        let deadline = match &stream_job {
            StreamJob::Frames(_, limit) => Instant::now() + *limit,
            StreamJob::Pictures(_, deadline) => *deadline,
        };
        let job = FrameJob {
            config: &config,
            input: &input_path,
            out_dir: &out_dir,
            bwrap: false,
            format,
            deadline,
        };
        return match stream_job {
            StreamJob::Frames(sampling, _) => {
                Box::pin(answer_frames(&mut stream, job, sampling)).await
            }
            StreamJob::Pictures(pick, _) => {
                Box::pin(answer_pictures(&mut stream, job, &pick)).await
            }
        };
    }

    let input_str = match input_path.to_str() {
        Some(s) => s,
        None => return write_sidecar_response(&mut stream, STATUS_UNAVAILABLE, &[]).await,
    };

    if op == OP_PDF {
        let job = FrameJob {
            config: &config,
            input: &input_path,
            out_dir: &out_dir,
            bwrap: false,
            format,
            deadline: asked_at + limit,
        };
        let page = tokio::select! {
            page = job.first_page() => page,
            () = hung_up(stream.as_raw_fd()) => return Ok(()),
        };
        return match page {
            Ok(answer) => write_sidecar_response(&mut stream, STATUS_OK, &answer).await,
            Err(err) => write_sidecar_response(&mut stream, error_status(err), &[]).await,
        };
    }

    let result = if op == OP_PROBE {
        let deadline = Instant::now() + config.timeout;
        let probe_res = match (
            remaining_timeout(deadline),
            build_job_ruleset(&input_path, Some(&out_dir), None),
        ) {
            (Ok(rem), Ok(ruleset)) => {
                let mut cmd = Command::new(&config.ffprobe_bin);
                cmd.args(ffprobe_args(format, input_str));
                spawn_and_collect_inner(
                    cmd,
                    |out| read_bounded(out, MAX_PROBE_BYTES),
                    rem,
                    SpawnLimits::media(rem),
                    false,
                    Some(ruleset),
                )
                .await
                .map_err(SpawnError::into_media_error)
            }
            (Err(e), _) => Err(e),
            (_, Err(_)) => Err(MediaError::SandboxUnavailable),
        };
        match probe_res {
            Ok(probe_out) => {
                if parse_probe_json(&probe_out.stdout).is_err() {
                    Err(MediaError::Invalid)
                } else {
                    match (
                        remaining_timeout(deadline),
                        build_job_ruleset(&input_path, Some(&out_dir), None),
                    ) {
                        (Ok(rem), Ok(ruleset)) => {
                            let mut cmd = Command::new(&config.ffmpeg_bin);
                            cmd.args(ffmpeg_single_frame_args(format, input_str));
                            match spawn_and_collect_inner(
                                cmd,
                                |out| read_bounded(out, MAX_FRAME_BYTES),
                                rem,
                                SpawnLimits::media(rem),
                                false,
                                Some(ruleset),
                            )
                            .await
                            .map_err(SpawnError::into_media_error)
                            {
                                Ok(frame_out) if frame_out.stdout.len() == 3 => Ok(probe_out),
                                Ok(_) => Err(MediaError::Invalid),
                                Err(e) => Err(e),
                            }
                        }
                        (Err(e), _) => Err(e),
                        (_, Err(_)) => Err(MediaError::SandboxUnavailable),
                    }
                }
            }
            Err(e) => Err(e),
        }
    } else {
        match build_job_ruleset(&input_path, Some(&out_dir), None) {
            Ok(ruleset) => {
                let mut cmd = Command::new(&config.ffmpeg_bin);
                cmd.args(ffmpeg_poster_args(format, input_str));
                spawn_and_collect_inner(
                    cmd,
                    |out| read_bounded(out, MAX_POSTER_BYTES),
                    config.timeout,
                    SpawnLimits::media(config.timeout),
                    false,
                    Some(ruleset),
                )
                .await
                .map_err(SpawnError::into_media_error)
            }
            Err(_) => Err(MediaError::SandboxUnavailable),
        }
    };

    match result {
        Ok(out) => {
            if op == OP_POSTER && validate_poster_jpeg(&out.stdout).is_err() {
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

#[cfg(test)]
mod tests {
    use futures_util::{StreamExt, stream};

    use super::*;
    use crate::{
        catalog::{ByteClass, ByteKind, FileFacts},
        media::{Sampling, frames},
    };

    /// The sidecar's connection handler behind a socket, without the container checks.
    fn sidecar(dir: &Path, config: SandboxConfig) -> (PathBuf, Arc<Mutex<()>>) {
        let socket = dir.join("s.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let lock = Arc::new(Mutex::new(()));
        let jobs = Arc::clone(&lock);
        let config = Arc::new(config);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(handle_sidecar_conn(
                    stream,
                    Arc::clone(&jobs),
                    Arc::clone(&config),
                ));
            }
        });
        (socket, lock)
    }

    fn video(dir: &Path) -> Vec<u8> {
        let out = dir.join("v.mp4");
        let status = std::process::Command::new("/usr/bin/ffmpeg")
            .args([
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=s=64x48:r=10:d=10",
            ])
            .args(["-c:v", "libx264", "-pix_fmt", "yuv420p"])
            .arg(&out)
            .status()
            .unwrap();
        assert!(status.success());
        fs::read(out).unwrap()
    }

    async fn ask(
        bytes: &[u8],
        max_frames: u32,
        config: &SandboxConfig,
    ) -> Result<Vec<(u64, Vec<u8>)>, MediaError> {
        let mut scratch = Scratch::materialize(
            &config.scratch_dir,
            stream::iter([Ok(Bytes::copy_from_slice(bytes))]).boxed(),
            SIDECAR_DEFAULT_MAX_INPUT,
        )
        .await
        .unwrap();
        let facts = FileFacts {
            kind: ByteKind::Binary,
            class: ByteClass::Format("mp4".to_owned()),
            revision: Some(1),
            media: None,
        };
        let sampling = Sampling {
            seconds: 1,
            max_frames,
        };
        let found = frames(&mut scratch, &facts, sampling, config).await?;
        Ok(found
            .into_iter()
            .map(|sampled| (sampled.at_ms, sampled.frame.rgb().to_vec()))
            .collect())
    }

    #[test]
    fn decoder_threads_follow_the_cpus_and_the_encoder_gets_one() {
        for threads in ["1", "4"] {
            let args = decode_args(VideoFormat::Mp4, threads, "/in/input", "null", "3");
            let input = args.iter().position(|arg| *arg == "-i").unwrap();
            let given = |args: &[&str]| -> Vec<String> {
                args.windows(2)
                    .filter(|pair| pair[0] == "-threads")
                    .map(|pair| pair[1].to_owned())
                    .collect()
            };
            assert_eq!(given(&args[..input]), [threads]);
            assert_eq!(given(&args[input..]), ["1"]);
        }
    }

    #[test]
    fn limits_grow_with_the_decoder_threads() {
        let wall = Duration::from_secs(120);
        let media = SpawnLimits::media(wall);
        let one = SpawnLimits::decode(wall, 1);
        assert_eq!(
            (one.cpu_secs, one.as_bytes),
            (media.cpu_secs, media.as_bytes)
        );
        // Busy on every thread to the end, it is the clock that stops the job.
        let four = SpawnLimits::decode(wall, 4);
        assert!(four.cpu_secs > 4 * 120);
        // 8K 10-bit HEVC, measured with Debian's ffmpeg 5.1.
        assert!(SpawnLimits::decode(wall, 2).as_bytes > 1231 << 20);
        assert!(four.as_bytes > 1659 << 20);
    }

    /// The order of a packet list whose pictures are shown in the order `times`.
    async fn listed(times: impl IntoIterator<Item = u32>, reorder: usize) -> bool {
        let list: String = times
            .into_iter()
            .map(|at| format!("{at},0,___\n"))
            .collect();
        super::read_pictures(list.as_bytes(), false, reorder)
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn pictures_go_back_no_further_than_a_codec_reorders() {
        // The last picture is shown ahead of the 16, or 17, that are stored before it.
        assert!(listed((1..=16).chain([0]), 16).await);
        assert!(!listed((1..=17).chain([0]), 16).await);
        assert!(!listed([1, 0], 0).await);
        assert!(listed([0, 0, 1], 0).await);
    }

    #[tokio::test]
    async fn the_sidecar_answers_frames_like_the_local_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, jobs) = sidecar(dir.path(), SandboxConfig::default());
        let local = SandboxConfig {
            scratch_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };
        let remote = SandboxConfig {
            socket: Some(socket.clone()),
            ..local.clone()
        };
        let video = video(dir.path());

        // Ten windows and the two ends, which alone are the same twice.
        let found = ask(&video, 120, &remote).await.unwrap();
        let again = ask(&video, 120, &local).await.unwrap();
        assert!((11..=12).contains(&found.len()), "{}", found.len());
        assert!(found[0] == again[0] && found.last() == again.last());

        assert_eq!(
            ask(b"not a video", 120, &remote).await.err(),
            Some(MediaError::Invalid)
        );
        let hurried = SandboxConfig {
            frames_timeout: Duration::from_millis(1),
            ..remote.clone()
        };
        assert_eq!(
            ask(&video, 120, &hurried).await.err(),
            Some(MediaError::Timeout)
        );

        // A refusal of the file stays one across the socket.
        let two = dir.path().join("two.mp4");
        let status = std::process::Command::new("/usr/bin/ffmpeg")
            .args(["-v", "error", "-i"])
            .arg(dir.path().join("v.mp4"))
            .args(["-map", "0", "-map", "0", "-c", "copy"])
            .arg(&two)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            ask(&fs::read(two).unwrap(), 120, &remote).await.err(),
            Some(MediaError::Unsupported)
        );

        let held = jobs.lock().await;
        assert_eq!(
            ask(&video, 120, &remote).await.err(),
            Some(MediaError::Busy)
        );
        drop(held);

        // The sidecar holds its own limits, whatever a client asks for.
        for (seconds, max_frames, millis) in [
            (0u32, 1u32, 1000u32),
            (1, 0, 1000),
            (1, 601, 1000),
            (1, 1, 600_001),
        ] {
            let mut stream = UnixStream::connect(&socket).await.unwrap();
            let mut request = request_header(OP_FRAMES, VideoFormat::Mp4, 1).to_vec();
            for field in [seconds, max_frames, millis] {
                request.extend_from_slice(&field.to_be_bytes());
            }
            stream.write_all(&request).await.unwrap();
            let mut reply = [0u8; 9];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[4], STATUS_INVALID, "{seconds} {max_frames} {millis}");
        }
    }

    #[tokio::test]
    async fn a_video_that_does_not_arrive_is_not_the_files_fault() {
        let dir = tempfile::tempdir().unwrap();
        let config = SandboxConfig {
            timeout: Duration::from_millis(200),
            ..SandboxConfig::default()
        };
        let (socket, _) = sidecar(dir.path(), config);
        let mut stream = UnixStream::connect(&socket).await.unwrap();
        let mut request = request_header(OP_FRAMES, VideoFormat::Mp4, 1000).to_vec();
        for field in [5u32, 10, 1000] {
            request.extend_from_slice(&field.to_be_bytes());
        }
        stream.write_all(&request).await.unwrap();
        for wanted in [STATUS_OK, STATUS_UNAVAILABLE] {
            assert_eq!(read_reply_header(&mut stream).await.unwrap(), (wanted, 0));
        }
    }

    /// The job stops with its client, even while it has nothing to send.
    #[tokio::test]
    async fn an_abandoned_job_frees_the_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        // Two seconds of 1080p, a hundred times over: much to decode from a small file.
        let part = dir.path().join("part.mp4");
        let long = dir.path().join("long.mp4");
        let ffmpeg = |args: &[&str]| {
            let status = std::process::Command::new("/usr/bin/ffmpeg")
                .args(["-v", "error"])
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
        };
        let (part, long) = (part.to_str().unwrap(), long.to_str().unwrap());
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
            "35",
            "-pix_fmt",
            "yuv420p",
            part,
        ]);
        ffmpeg(&["-stream_loop", "49", "-i", part, "-c", "copy", long]);
        let video = fs::read(long).unwrap();

        let (socket, jobs) = sidecar(dir.path(), SandboxConfig::default());
        let config = SandboxConfig {
            socket: Some(socket),
            scratch_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };
        // Only the first, middle and last pictures are wanted: seconds pass between answers.
        let mut scratch = Scratch::materialize(
            dir.path(),
            stream::iter([Ok(Bytes::from(video))]).boxed(),
            SIDECAR_DEFAULT_MAX_INPUT,
        )
        .await
        .unwrap();
        let facts = FileFacts {
            kind: ByteKind::Binary,
            class: ByteClass::Format("mp4".to_owned()),
            revision: Some(1),
            media: None,
        };
        let sampling = Sampling {
            seconds: 600,
            max_frames: 3,
        };
        let abandoned = timeout(
            Duration::from_millis(1200),
            frames(&mut scratch, &facts, sampling, &config),
        )
        .await;
        assert!(abandoned.is_err(), "the job was too short to abandon");
        assert!(jobs.try_lock().is_err(), "the sidecar was not working");
        let freed = timeout(Duration::from_millis(1200), jobs.lock()).await;
        assert!(
            freed.is_ok(),
            "the sidecar still works for a client that left"
        );
    }

    /// A sidecar from before frames answers "invalid" to the operation it does not know.
    #[tokio::test]
    async fn an_old_or_absent_sidecar_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("old.sock");
        let config = SandboxConfig {
            socket: Some(socket.clone()),
            scratch_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };
        assert_eq!(
            ask(b"video", 1, &config).await.err(),
            Some(MediaError::SandboxUnavailable)
        );
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 16];
            stream.read_exact(&mut header).await.unwrap();
            write_sidecar_response(&mut stream, STATUS_INVALID, &[])
                .await
                .unwrap();
        });
        assert_eq!(
            ask(b"video", 1, &config).await.err(),
            Some(MediaError::SandboxUnavailable)
        );
    }

    /// What the client makes of a sidecar that reads the request, sends `replies` and, with
    /// `hangs`, holds the connection.
    async fn asked(replies: &'static [u8], hangs: bool) -> Option<MediaError> {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 28];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(replies).await.unwrap();
            if hangs {
                std::future::pending::<()>().await;
            }
        });
        let config = SandboxConfig {
            socket: Some(socket),
            scratch_dir: dir.path().to_path_buf(),
            timeout: Duration::from_millis(200),
            frames_timeout: Duration::from_secs(2),
            ..SandboxConfig::default()
        };
        ask(b"video", 1, &config).await.err()
    }

    #[tokio::test]
    async fn a_sidecar_answers_for_the_video_only_once_it_has_taken_it() {
        // Gone, or unable to go on, before it took the video: that says nothing about it.
        for replies in [b"".as_slice(), b"0X0R\x04\0\0\0\0"] {
            let before = asked(replies, false).await;
            assert_eq!(before, Some(MediaError::SandboxUnavailable));
        }
        assert_eq!(asked(b"", true).await, Some(MediaError::SandboxUnavailable));
        // Afterwards the video did it.
        for replies in [
            b"0X0R\0\0\0\0\0".as_slice(),
            b"0X0R\0\0\0\0\x000X0R\x04\0\0\0\0",
        ] {
            assert_eq!(asked(replies, false).await, Some(MediaError::Invalid));
        }
    }

    #[test]
    fn scratch_must_hold_the_largest_input() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(check_scratch_size(dir.path(), 0), Ok(()));
        let message = check_scratch_size(dir.path(), 1 << 60).unwrap_err();
        assert!(message.contains(&((1u64 << 60) + (16 << 20)).to_string()));
        assert!(message.contains("holds"), "{message}");
    }

    #[tokio::test]
    async fn frames_that_cannot_be_started_are_not_the_files_fault() {
        let root = tempfile::tempdir().unwrap();
        let chunk = stream::iter([Ok(bytes::Bytes::from_static(b"picture"))]).boxed();
        let mut input = Scratch::materialize(root.path(), chunk, 7).await.unwrap();
        let decoder = root.path().join("decoder");
        fs::write(&decoder, "#!/bin/sh\n").unwrap();
        let sampling = Sampling {
            seconds: 5,
            max_frames: 1,
        };
        let mut config = SandboxConfig {
            scratch_dir: root.path().join("missing"),
            decode_bin: Some(decoder),
            ..SandboxConfig::default()
        };
        // No scratch copy, then a decoder that cannot be run.
        for _ in 0..2 {
            let taken = run_raster_frames(&mut input, "png", sampling, &config).await;
            assert_eq!(taken.err(), Some(MediaError::SandboxUnavailable));
            config.scratch_dir = root.path().to_path_buf();
        }
    }
}
