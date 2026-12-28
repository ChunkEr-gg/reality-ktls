//! Small encoders and the process logger. Nothing here touches the network.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Where the programs of the system are, and nothing that a user could have
/// put in their way. The last place is that of NixOS.
pub const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin";

/// What a system call returned, or its error.
pub fn checked<T: Default + PartialOrd>(result: T) -> std::io::Result<T> {
    if result < T::default() {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// A panic elsewhere does not make what is behind a lock useless.
pub fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn read<T>(what: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    what.read().unwrap_or_else(PoisonError::into_inner)
}

pub fn write<T>(what: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    what.write().unwrap_or_else(PoisonError::into_inner)
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// A new directory in `parent` that nobody else can enter, whatever the
/// umask would let them do. It goes away with the returned value.
pub fn private_dir(parent: &Path, prefix: &str) -> std::io::Result<tempfile::TempDir> {
    let ours_alone = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    let mut dir = tempfile::Builder::new();
    dir.prefix(prefix).permissions(ours_alone).tempdir_in(parent)
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(2);
static HAS_LOG_FILE: AtomicBool = AtomicBool::new(false);

/// 0 = error, 1 = warn, 2 = info, 3 = debug.
pub fn set_log_level(level: u8) {
    LOG_LEVEL.store(level, Ordering::Relaxed);
}

pub fn log_enabled(level: u8) -> bool {
    level <= LOG_LEVEL.load(Ordering::Relaxed)
}

/// Where log lines go instead of stderr, and when the file is rotated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFile {
    pub path: PathBuf,
    /// Rotate once the file would grow past this.
    pub max_bytes: u64,
    /// Rotated files kept: `path.1` (newest) to `path.<keep>`.
    pub keep: u16,
    /// Recheck these paths when reopening after an external rotation.
    pub inputs: Vec<(&'static str, PathBuf)>,
}

impl LogFile {
    /// Validate the name during parsing and the actual file before writing
    /// or chmod. Symlinks and hard links can hide a name collision.
    pub fn check_inputs(&self, opened: Option<&std::fs::Metadata>) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let identity = |m: &std::fs::Metadata| (m.dev(), m.ino());
        for (label, input) in &self.inputs {
            let source = input.metadata().ok().as_ref().map(identity);
            let aliases = |meta: Option<&std::fs::Metadata>| source.is_some() && source == meta.map(identity);
            // Only a numeric suffix can collide with a rotation. Avoid a
            // filesystem walk proportional to log_file_keep.
            let backup = |path: &std::path::Path| {
                let n = path.extension()?.to_str()?.parse::<u16>().ok()?;
                (1..=self.keep)
                    .contains(&n)
                    .then(|| self.path.with_added_extension(n.to_string()))
            };
            let conflicts = |path: PathBuf| path == *input || aliases(path.metadata().ok().as_ref());
            if *input == self.path
                || aliases(opened)
                || backup(input).is_some_and(conflicts)
                || input
                    .canonicalize()
                    .ok()
                    .and_then(|p| backup(&p))
                    .is_some_and(conflicts)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("log or a rotated log would overwrite {label}"),
                ));
            }
        }
        Ok(())
    }
}

struct Sink {
    cfg: LogFile,
    file: std::fs::File,
    size: u64,
}

static SINK: Mutex<Option<Sink>> = Mutex::new(None);

fn open_log(cfg: &LogFile) -> std::io::Result<std::fs::File> {
    let path = &cfg.path;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    // systemd creates /var/log/reality-ktls (LogsDirectory=); run any other
    // way, the directory may not exist yet.
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::DirBuilder::new().recursive(true).mode(0o750).create(dir)?;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        // A log pipe without a reader must not stall reload or a worker.
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .mode(0o600)
        .open(path)?;
    // The mode only applies to a new file; an existing one (made by hand or
    // by logrotate's `create`) must not show client addresses to others.
    // Best effort: a file someone else owns cannot be changed.
    use std::os::unix::fs::PermissionsExt;
    // Only a regular file: a device such as /dev/null is shared.
    let meta = f.metadata()?;
    cfg.check_inputs(Some(&meta))?;
    if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    Ok(f)
}

/// Sends log lines to `file`, or back to stderr with `None`. Re-opening the
/// same path is how a reload picks up a file moved away by logrotate.
pub fn set_log_file(file: Option<&LogFile>) -> Result<(), String> {
    let sink = file.map(Sink::open).transpose()?;
    let mut g = lock(&SINK);
    HAS_LOG_FILE.store(sink.is_some(), Ordering::Release);
    *g = sink;
    Ok(())
}

impl Sink {
    fn open(cfg: &LogFile) -> Result<Self, String> {
        let file = open_log(cfg).map_err(|e| format!("log_file {}: {e}", cfg.path.display()))?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            cfg: cfg.clone(),
            file,
            size,
        })
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        use std::io::ErrorKind;
        use std::os::unix::fs::MetadataExt;

        let open = self.file.metadata()?;
        if !open.is_file() {
            // Devices and pipes have no bytes on disk to rotate.
            self.size = 0;
            return Ok(());
        }
        let still_ours = match self.cfg.path.symlink_metadata() {
            Ok(named) => (open.dev(), open.ino()) == (named.dev(), named.ino()),
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        if !still_ours {
            // A link, deletion or external rotation: re-open the configured
            // path without renaming someone else's file or shifting backups.
            self.file = open_log(&self.cfg)?;
            self.size = 0;
            return Ok(());
        }
        self.cfg.check_inputs(Some(&open))?;
        let name = |n: u16| self.cfg.path.with_added_extension(n.to_string());
        // Rename replaces the oldest file. Do not unlink it in advance or
        // move a directory that happens to have a rotation's name.
        for n in (1..self.cfg.keep).rev() {
            let from = name(n);
            match from.symlink_metadata() {
                Ok(m) if m.is_file() => std::fs::rename(from, name(n + 1))?,
                Ok(_) => return Err(std::io::Error::other("expected a regular log backup")),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        std::fs::rename(&self.cfg.path, name(1))?;
        self.file = open_log(&self.cfg)?;
        self.size = 0;
        Ok(())
    }

    fn write(&mut self, line: &str) -> std::io::Result<()> {
        let len = line.len() as u64;
        if self.size > 0 && self.size + len > self.cfg.max_bytes && self.rotate().is_err() {
            if !self.cfg.path.exists() {
                // Gone and cannot be recreated: the line goes to stderr, and
                // the next one tries to reopen again (which shifts nothing).
                return Err(std::io::ErrorKind::NotFound.into());
            }
            // Keep writing where we are, and try again only after another
            // `max_bytes`: retrying on every line would shift (and so delete)
            // one kept rotation per line while nothing is gained.
            self.size = 0;
        }
        self.file.write_all(line.as_bytes())?;
        self.size += len;
        Ok(())
    }
}

/// Writes one finished log line: to the log file with a UTC timestamp, or to
/// stderr without one (journald adds its own). If the file cannot be written
/// the line still reaches stderr.
pub fn emit(line: &str) {
    if HAS_LOG_FILE.load(Ordering::Acquire) {
        let mut g = lock(&SINK);
        if let Some(sink) = g.as_mut() {
            let mut stamped = String::with_capacity(26 + line.len());
            write_rfc3339(&mut stamped, std::time::SystemTime::now());
            stamped.push(' ');
            stamped.push_str(line);
            stamped.push('\n');
            if sink.write(&stamped).is_ok() {
                return;
            }
        }
    }
    diagnostic(line);
}

/// The log collector can close its pipe while the service is still running.
pub fn diagnostic(line: impl std::fmt::Display) {
    write_line(&mut std::io::stderr(), line);
}

/// In one write: stderr has no buffer, so the collector would wake up for the
/// text and once more for the line end.
fn write_line(out: &mut impl std::io::Write, line: impl std::fmt::Display) {
    let _ = out.write_all(format!("{line}\n").as_bytes());
}

fn write_rfc3339(out: &mut String, t: std::time::SystemTime) {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (y, m, day) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    let _ = write!(
        out,
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60,
        d.subsec_millis()
    );
}

/// `2026-11-21T16:12:42.225Z`.
pub fn rfc3339(t: std::time::SystemTime) -> String {
    let mut s = String::with_capacity(24);
    write_rfc3339(&mut s, t);
    s
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// algorithm).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// The inverse of [`civil_from_days`].
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// One log line: `level event key=value ...` on stderr (journald adds time),
/// or in the configured log file. Client IP addresses are never passed to
/// this macro.
#[macro_export]
macro_rules! log {
    ($level:expr, $event:expr $(, $key:ident = $value:expr)* $(,)?) => {
        if $crate::util::log_enabled($level) {
            #[allow(unused_mut)]
            let mut line = String::with_capacity(96);
            line.push_str(["error", "warn", "info", "debug"][$level as usize]);
            line.push(' ');
            line.push_str($event);
            $( {
                use std::fmt::Write as _;
                let _ = write!(line, " {}={}", stringify!($key), $value);
            } )*
            $crate::util::emit(&line);
        }
    };
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(B64URL[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// Accepts URL-safe or standard alphabet, with or without canonical `=` padding.
/// Rejects impossible lengths (`len % 4 == 1`), excess padding, and non-zero
/// trailing bits so mistyped keys fail validation cleanly.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let body = input.trim_end_matches('=');
    let pad = input.len() - body.len();
    if pad > 2 || (pad > 0 && !input.len().is_multiple_of(4)) || body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc = 0_u32;
    let mut bits = 0_u32;
    for c in body.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

fn push_hex(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push(char::from(DIGITS[usize::from(byte >> 4)]));
    out.push(char::from(DIGITS[usize::from(byte & 15)]));
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        push_hex(&mut s, byte);
    }
    s
}

/// Decode exactly two hexadecimal digits per output byte. No sign or
/// whitespace is accepted. Callers discard the output on error.
pub fn decode_hex(mut input: impl Iterator<Item = u8>, out: &mut [u8]) -> Option<()> {
    fn digit(b: u8) -> Option<u8> {
        char::from(b).to_digit(16).map(|n| n as u8)
    }
    for byte in out {
        *byte = (digit(input.next()?)? << 4) | digit(input.next()?)?;
    }
    input.next().is_none().then_some(())
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![0; s.len() / 2];
    decode_hex(s.bytes(), &mut out)?;
    Some(out)
}

pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let mut uuid = [0; 16];
    decode_hex(s.bytes().filter(|&b| b != b'-'), &mut uuid)?;
    Some(uuid)
}

pub fn format_uuid(u: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, &byte) in u.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        push_hex(&mut s, byte);
    }
    s
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0_u8; N];
    aws_lc_rs::rand::fill(&mut out).expect("system randomness");
    out
}

/// macOS starts programs with room for 256 open files, about 120 proxied
/// connections. Raises that as far as macOS allows without privileges.
#[cfg(target_os = "macos")]
pub fn raise_open_file_limit() {
    // The most setrlimit(2) accepts, whatever the hard limit (sys/syslimits.h).
    const OPEN_MAX: libc::rlim_t = 10_240;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return;
    }
    let most = limit.rlim_max.min(OPEN_MAX);
    if limit.rlim_cur < most {
        limit.rlim_cur = most;
        // SAFETY: setrlimit reads one rlimit. On failure the old limit stays.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
    }
}

/// Tells macOS that this thread does lasting work nobody watches: its scheduler
/// then weighs energy over speed. Not `BACKGROUND`, which would tie the thread
/// to the slow cores and hold back its network traffic.
#[cfg(feature = "client")]
pub fn utility_thread() {
    #[cfg(target_os = "macos")]
    // SAFETY: it takes two numbers and changes the calling thread only.
    let _ = unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0) };
    #[cfg(all(test, not(target_os = "macos")))]
    tests::UTILITY.set(true);
}

/// A random (version 4) UUID.
pub fn random_uuid() -> [u8; 16] {
    let mut u = random_bytes::<16>();
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    u
}

/// Uniform in `0..upper` (upper > 0), rejection sampled.
pub fn random_below(upper: u32) -> u32 {
    let zone = u32::MAX - (u32::MAX % upper);
    loop {
        let v = u32::from_le_bytes(random_bytes::<4>());
        if v < zone {
            return v % upper;
        }
    }
}

/// Small sessions can leave whole glibc arenas resident without ever growing
/// a stream buffer. Sample existing connection counts off the connection path.
#[cfg(target_env = "gnu")]
pub async fn trim_after_drains(live: impl Fn() -> usize) {
    let mut peak = 0;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if significant_drain(&mut peak, live()) {
            trim_heap_soon();
        }
    }
}

/// Require both a substantial drop and a halving of the live population.
/// Remember the high point across a slow drain, then rearm at the new level.
#[cfg(target_env = "gnu")]
fn significant_drain(peak: &mut usize, live: usize) -> bool {
    *peak = (*peak).max(live);
    if *peak - live >= 512 && live <= *peak / 2 {
        *peak = live;
        return true;
    }
    false
}

/// How long `trim_heap_soon` waits for more streams to go quiet.
#[cfg(target_env = "gnu")]
const TRIM_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

/// Gives freed memory back to the system a moment from now, once for all the
/// streams that go quiet together. glibc keeps what their buffers took: a
/// server stayed at 65 MiB after 400 downloads, and drops to 22 this way.
pub fn trim_heap_soon() {
    #[cfg(target_env = "gnu")]
    {
        static PENDING: AtomicBool = AtomicBool::new(false);
        /// Also clears the flag when the runtime drops the task early.
        struct Pending;
        impl Drop for Pending {
            fn drop(&mut self) {
                PENDING.store(false, Ordering::Release);
            }
        }
        if PENDING.swap(true, Ordering::AcqRel) {
            return;
        }
        let pending = Pending;
        tokio::spawn(async move {
            tokio::time::sleep(TRIM_DELAY).await;
            // What is freed from here on needs another trim.
            drop(pending);
            // It walks the whole heap, so it stays off the threads that relay.
            // SAFETY: `malloc_trim` may be called from any thread at any time.
            tokio::task::spawn_blocking(|| unsafe { libc::malloc_trim(0) });
        });
    }
}

/// What a connection may do in one turn, in units of tokio's task budget: a
/// task has 128 of them each time it runs. Waiting for a socket to be ready
/// and then trying does not use any, so a connection whose sockets are always
/// ready would keep the worker until its transfer ends.
pub mod turn {
    use std::future::poll_fn;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use tokio::net::TcpStream;
    use tokio::task::coop;

    /// Relayed bytes that make one unit: 256 KiB to a turn.
    pub const BYTES: usize = 2048;

    /// Lets the other connections run first if this one's turn is over. To be
    /// awaited before taking anything, so that nothing is lost if the caller
    /// is dropped here.
    pub async fn next() {
        coop::consume_budget().await;
    }

    /// Waits until `sock` may have something to read. For one task per socket:
    /// only the last one to wait is woken. That is what makes it cheaper than
    /// `TcpStream::readable`, which keeps a list.
    pub async fn readable(sock: &TcpStream) -> io::Result<()> {
        poll_fn(|cx| sock.poll_read_ready(cx)).await
    }

    /// Waits until `sock` may take more, once it took no more. For one task
    /// per socket, like `readable`.
    pub async fn writable(sock: &TcpStream) -> io::Result<()> {
        poll_fn(|cx| sock.poll_write_ready(cx)).await
    }

    /// What `op` returns if it does not have to wait: a chance to let go of
    /// memory and the like before it does.
    pub async fn at_once<T>(op: &mut (impl Future<Output = T> + Unpin)) -> Option<T> {
        poll_fn(|cx| match Pin::new(&mut *op).poll(cx) {
            Poll::Ready(v) => Poll::Ready(Some(v)),
            Poll::Pending => Poll::Ready(None),
        })
        .await
    }

    /// Counts work that is done. Never waits.
    pub fn spend(units: usize) {
        for _ in 0..units {
            match coop::poll_proceed(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(unit) => unit.made_progress(),
                Poll::Pending => break,
            }
        }
    }
}

/// Read buffers for the connections of a worker. One is taken when there is
/// something to read and given back before waiting for more, so that idle
/// connections hold none and busy ones share memory that is still in the cache.
pub mod spare {
    use std::cell::RefCell;
    use std::sync::Arc;

    use tokio::sync::{OwnedSemaphorePermit, Semaphore};

    use crate::tls::record::{MAX_OVERHEAD, MAX_PLAINTEXT};

    const INITIAL: usize = 4;
    pub const RECORDS: usize = 8;
    const RECORD: usize = MAX_PLAINTEXT + MAX_OVERHEAD;
    /// Slow readers can hold a send buffer across a blocked write. Limit
    /// the extra space for longer batches to about 512 KiB per worker.
    const LARGE: usize = 8;

    #[derive(Default)]
    pub struct Buffer {
        pub bytes: Box<[u8]>,
        large: Option<OwnedSemaphorePermit>,
    }

    impl Buffer {
        /// Only grow between writes, after filling the original buffer
        /// with more plaintext already queued. Never wait for a permit.
        pub fn grow(&mut self, read: usize) {
            if read >= INITIAL * MAX_PLAINTEXT
                && self.large.is_none()
                && let Ok(permit) = WIDE.with(|slots| Arc::clone(slots).try_acquire_owned())
            {
                self.large = Some(permit);
                self.bytes = vec![0; RECORDS * RECORD].into_boxed_slice();
            }
        }
    }

    /// Bytes of a small one: enough for what most streams receive at once.
    pub const SMALL: usize = 4096;
    /// Streams whose reader is slow keep theirs while they write, so a worker
    /// may need more than one; what exceeds this is freed.
    const KEEP: usize = 4;

    thread_local! {
        static WIDE: Arc<Semaphore> = Arc::new(Semaphore::new(LARGE));
        static FREE: RefCell<Vec<Buffer>> = const { RefCell::new(Vec::new()) };
        static FREE_SMALL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    }

    pub fn take() -> Buffer {
        FREE.with_borrow_mut(Vec::pop).unwrap_or_else(|| Buffer {
            bytes: vec![0; INITIAL * RECORD].into_boxed_slice(),
            large: None,
        })
    }

    pub fn give(buf: Buffer) {
        if !FREE.with_borrow_mut(|free| keep(free, buf)) {
            super::trim_heap_soon();
        }
    }

    fn keep<T>(free: &mut Vec<T>, buf: T) -> bool {
        let room = free.len() < KEEP;
        if room {
            free.push(buf);
        }
        room
    }

    pub fn take_small() -> Vec<u8> {
        FREE_SMALL.with_borrow_mut(Vec::pop).unwrap_or_else(|| vec![0; SMALL])
    }

    /// Takes any buffer, and keeps it if it is a small one.
    pub fn give_small(buf: Vec<u8>) {
        if (buf.len(), buf.capacity()) == (SMALL, SMALL) {
            FREE_SMALL.with_borrow_mut(|free| keep(free, buf));
        }
    }

    #[test]
    fn large_batches_are_bounded_reused_and_released_on_drop() {
        let full = INITIAL * MAX_PLAINTEXT;
        let mut first = take();
        first.grow(full - 1);
        assert_eq!(first.bytes.len(), INITIAL * RECORD);
        first.grow(full);
        let ptr = first.bytes.as_ptr();
        give(first);
        let mut held: Vec<_> = (0..LARGE).map(|_| take()).collect();
        assert_eq!(held[0].bytes.as_ptr(), ptr);
        for buf in &mut held {
            buf.grow(full);
            assert_eq!(buf.bytes.len(), RECORDS * RECORD);
        }
        let mut extra = take();
        extra.grow(full);
        assert_eq!(extra.bytes.len(), INITIAL * RECORD);
        drop(held.pop());
        extra.grow(full);
        assert_eq!(extra.bytes.len(), RECORDS * RECORD);
    }

    #[cfg(test)]
    pub fn count() -> usize {
        FREE.with_borrow(Vec::len)
    }

    #[cfg(test)]
    pub fn count_small() -> usize {
        FREE_SMALL.with_borrow(Vec::len)
    }
}

/// What a worker's connections see of each other.
#[cfg(test)]
pub mod fairness {
    use std::cell::Cell;
    use std::pin::pin;
    use std::rc::Rc;
    use std::task::Poll;

    use tokio::task::coop;

    /// Whether `op`, which could go on at once, first lets others run when the
    /// task has used up its turn.
    pub async fn ends_with_the_budget(op: impl Future) -> bool {
        while coop::has_budget_remaining() {
            coop::consume_budget().await;
        }
        let mut op = pin!(op);
        std::future::poll_fn(|cx| Poll::Ready(op.as_mut().poll(cx).is_pending())).await
    }

    /// Runs `work` next to a task that always wants to run. Returns how far
    /// `progress` got at most between two turns of that task.
    pub async fn longest(progress: Rc<Cell<usize>>, work: impl Future) -> usize {
        let seen = Rc::new(Cell::new((0, 0)));
        let look = {
            let seen = Rc::clone(&seen);
            move || {
                let (last, longest) = seen.get();
                let now = progress.get();
                seen.set((now, longest.max(now - last)));
            }
        };
        let other = look.clone();
        let local = tokio::task::LocalSet::new();
        local.spawn_local(async move {
            loop {
                other();
                tokio::task::yield_now().await;
            }
        });
        local.run_until(work).await;
        look();
        seen.get().1
    }
}

#[cfg(test)]
pub(crate) mod tests;
