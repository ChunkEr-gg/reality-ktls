//! Kernel TLS (SOL_TLS) and splice(2).

#[cfg(target_os = "linux")]
use std::cell::RefCell;
use std::io;
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(target_os = "linux")]
use std::pin::pin;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::arrivals::Arrivals;
use crate::session::ctx::Activity;
#[cfg(target_os = "linux")]
use crate::tls::record::MAX_PLAINTEXT;
#[cfg(any(target_os = "linux", test))]
use crate::tls::record::Version;
use crate::tls::record::{Aead, DirectionKeys};
#[cfg(target_os = "linux")]
use crate::util::turn;

#[cfg(target_os = "linux")]
pub const SOL_TLS: libc::c_int = 282;
#[cfg(target_os = "linux")]
pub const TCP_ULP: libc::c_int = 31;
#[cfg(target_os = "linux")]
pub const TLS_TX: libc::c_int = 1;
#[cfg(target_os = "linux")]
pub const TLS_RX: libc::c_int = 2;
/// Linux 6.0+: the peer does not pad TLS 1.3 records, so the kernel can
/// decrypt straight into the reader's buffer (a padded record is still
/// handled, by decrypting it again; /proc/net/tls_stat counts those as
/// TlsRxNoPadViolation).
#[cfg(target_os = "linux")]
pub const TLS_RX_EXPECT_NO_PAD: libc::c_int = 4;
#[cfg(target_os = "linux")]
pub const TLS_SET_RECORD_TYPE: libc::c_int = 1;
#[cfg(target_os = "linux")]
pub const TLS_GET_RECORD_TYPE: libc::c_int = 2;
#[cfg(any(target_os = "linux", test))]
pub const TLS_1_3_VERSION: u16 = 0x0304;
#[cfg(any(target_os = "linux", test))]
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
#[cfg(any(target_os = "linux", test))]
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
#[cfg(any(target_os = "linux", test))]
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[cfg(target_os = "linux")]
const CT_ALERT: u8 = 21;
#[cfg(target_os = "linux")]
const CT_HANDSHAKE: u8 = 22;
#[cfg(target_os = "linux")]
const CT_APPLICATION_DATA: u8 = 23;
#[cfg(target_os = "linux")]
const CLOSE_NOTIFY: [u8; 2] = [1, 0];

/// One or more TLS 1.3 NewSessionTicket handshake messages (type 4) packed
/// back-to-back in a single record.
pub fn is_session_tickets(mut message: &[u8]) -> bool {
    if message.is_empty() {
        return false;
    }
    while !message.is_empty() {
        let Some(&[4, hi, mid, lo]) = message.first_chunk() else {
            return false;
        };
        let len = u32::from_be_bytes([0, hi, mid, lo]) as usize;
        let Some(rest) = message.get(4 + len..) else {
            return false;
        };
        message = rest;
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Tx,
    Rx,
}

/// Per-AEAD kernel TLS support probed once at startup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelCaps {
    pub aes128: bool,
    pub aes256: bool,
    pub chacha20: bool,
}

impl KernelCaps {
    pub const NONE: Self = Self {
        aes128: false,
        aes256: false,
        chacha20: false,
    };

    pub fn any(self) -> bool {
        self.aes128 || self.aes256 || self.chacha20
    }

    pub fn supports(self, aead: Aead) -> bool {
        match aead {
            Aead::Aes128Gcm => self.aes128,
            Aead::Aes256Gcm => self.aes256,
            Aead::Chacha20Poly1305 => self.chacha20,
        }
    }
}

/// Serialises `keys` as the kernel's `struct tls12_crypto_info_*` (uapi
/// linux/tls.h). All variants are `{ u16 version; u16 cipher_type; }` followed
/// by `iv[]`, `key[]`, `salt[]`, `rec_seq[8]` in that order, host-endian
/// header fields and raw bytes elsewhere:
///   aes_gcm_128: iv 8, key 16, salt 4, rec_seq 8 (40 bytes)
///   aes_gcm_256: iv 8, key 32, salt 4, rec_seq 8 (56 bytes)
///   chacha20_poly1305: iv 12, key 32, salt 0, rec_seq 8 (56 bytes)
#[cfg(any(target_os = "linux", test))]
fn crypto_info(keys: &DirectionKeys) -> io::Result<([u8; 56], usize)> {
    if keys.version != Version::Tls13 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel TLS: only TLS 1.3 is supported",
        ));
    }
    let key = keys.key_bytes();
    let cipher = match keys.aead {
        Aead::Aes128Gcm => TLS_CIPHER_AES_GCM_128,
        Aead::Aes256Gcm => TLS_CIPHER_AES_GCM_256,
        Aead::Chacha20Poly1305 => TLS_CIPHER_CHACHA20_POLY1305,
    };
    let mut out = [0_u8; 56];
    let mut at = 0_usize;
    let mut put = |src: &[u8]| {
        out[at..at + src.len()].copy_from_slice(src);
        at += src.len();
    };
    put(&TLS_1_3_VERSION.to_ne_bytes());
    put(&cipher.to_ne_bytes());
    match keys.aead {
        Aead::Chacha20Poly1305 => {
            put(&keys.iv);
            put(key);
        }
        _ => {
            put(&keys.iv[4..12]);
            put(key);
            put(&keys.iv[..4]);
        }
    }
    put(&keys.seq.to_be_bytes());
    Ok((out, at))
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    fn setsockopt(fd: RawFd, level: libc::c_int, name: libc::c_int, val: &[u8]) -> io::Result<()> {
        // SAFETY: `val` is a valid readable slice for its length for the whole call;
        // the kernel copies it and keeps no reference.
        let r = unsafe { libc::setsockopt(fd, level, name, val.as_ptr().cast(), val.len() as libc::socklen_t) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(super) fn attach_ulp(fd: RawFd) -> io::Result<()> {
        match setsockopt(fd, libc::SOL_TCP, TCP_ULP, b"tls") {
            // Already attached by an earlier install on this socket.
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            other => other,
        }
    }

    /// Probes one cipher on a fresh loopback pair: ULP, then TX and RX.
    pub(super) fn probe_cipher(aead: Aead) -> io::Result<()> {
        use std::net::{TcpListener, TcpStream as StdStream};
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let client = StdStream::connect(listener.local_addr()?)?;
        let (_server, _) = listener.accept()?;
        let key = [0x42_u8; 32];
        let keys = DirectionKeys::from_bytes(Version::Tls13, aead, &key[..aead.key_len()], [0x24; 12], 0)
            .expect("matching key length");
        install(&client, Direction::Tx, &keys)?;
        install(&client, Direction::Rx, &keys)
    }

    /// Probes kernel TLS 1.3 support per AEAD (TX + RX) on loopback socket pairs.
    pub fn probe() -> KernelCaps {
        let mut caps = KernelCaps::NONE;
        for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::Chacha20Poly1305] {
            match probe_cipher(aead) {
                Ok(()) => match aead {
                    Aead::Aes128Gcm => caps.aes128 = true,
                    Aead::Aes256Gcm => caps.aes256 = true,
                    Aead::Chacha20Poly1305 => caps.chacha20 = true,
                },
                Err(e) => {
                    // Which cipher and why: "no tls module" (ENOENT on the ULP) and
                    // "the module lacks one AEAD" need different fixes.
                    crate::log!(3, "ktls_probe_failed", cipher = format!("{aead:?}"), error = e);
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOENT) | Some(libc::EOPNOTSUPP) | Some(libc::EPERM)
                    ) {
                        break;
                    }
                }
            }
        }
        caps
    }

    /// Cached flag so Linux < 6.0 kernels don't repeat a failing setsockopt on every RX install.
    static NO_PAD_SUPPORTED: AtomicBool = AtomicBool::new(true);

    /// Attaches the "tls" ULP if not yet attached, then installs one
    /// direction's TLS 1.3 keys at `keys.seq`. Only TLS 1.3 is supported.
    pub fn install(sock: &impl AsRawFd, dir: Direction, keys: &DirectionKeys) -> io::Result<()> {
        let (info, info_len) = crypto_info(keys)?;
        let fd = sock.as_raw_fd();
        attach_ulp(fd)?;
        let name = match dir {
            Direction::Tx => TLS_TX,
            Direction::Rx => TLS_RX,
        };
        setsockopt(fd, SOL_TLS, name, &info[..info_len])?;
        // Xray's clients (Go crypto/tls, uTLS) never pad records. Best effort:
        // older kernels refuse the option and decrypt as before.
        if dir == Direction::Rx
            && NO_PAD_SUPPORTED.load(Ordering::Relaxed)
            && let Err(e) = setsockopt(fd, SOL_TLS, TLS_RX_EXPECT_NO_PAD, &1u32.to_ne_bytes())
        {
            if matches!(e.raw_os_error(), Some(libc::ENOPROTOOPT) | Some(libc::EOPNOTSUPP)) {
                NO_PAD_SUPPORTED.store(false, Ordering::Relaxed);
            }
            static SAID: AtomicBool = AtomicBool::new(false);
            // Only spent once it is really written: a refusal while info lines
            // are filtered out must not silence the next one after a reload.
            if crate::util::log_enabled(2) && !SAID.swap(true, Ordering::Relaxed) {
                crate::log!(2, "ktls_rx_no_pad_unavailable", error = e);
            }
        }
        Ok(())
    }

    /// 8-byte-aligned control buffer sized generously for TLS_GET_RECORD_TYPE cmsg.
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 64]);

    fn recv_with_type(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<u8>, bool)> {
        let mut ctrl = CmsgBuf([0; 64]);
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: msghdr is plain data; all-zero is a valid initial value.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.0.as_mut_ptr().cast();
        msg.msg_controllen = ctrl.0.len() as _;
        // SAFETY: msg points at `iov` (valid writable buffer) and `ctrl` (aligned,
        // writable), both alive for the call.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kTLS control message truncated",
            ));
        }
        let eor = (msg.msg_flags & libc::MSG_EOR) != 0;
        let mut ty = None;
        // SAFETY: msg was filled in by the kernel; CMSG_* walk only within
        // msg_control/msg_controllen, and the data pointer is read for 1 byte
        // after checking cmsg_len covers it.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == SOL_TLS
                    && (*c).cmsg_type == TLS_GET_RECORD_TYPE
                    && (*c).cmsg_len as usize >= libc::CMSG_LEN(1) as usize
                {
                    ty = Some(*libc::CMSG_DATA(c));
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        Ok((n as usize, ty, eor))
    }

    /// Reads application data from a ready socket with TLS_RX installed, or fails
    /// with `WouldBlock`. Returns 0 at the end of the stream. Handles control
    /// records via recvmsg + TLS_GET_RECORD_TYPE: close_notify -> 0; any other
    /// alert -> error; post-handshake handshake records -> skipped when
    /// `allow_tickets` is true and the record contains only NewSessionTickets,
    /// otherwise error (KeyUpdate is not supported once in the kernel).
    pub async fn try_read_kernel(sock: &TcpStream, buf: &mut [u8], allow_tickets: bool) -> io::Result<usize> {
        // A control record is delivered into `buf`; an alert needs 2 bytes, and
        // anything shorter could not tell close_notify from truncation.
        if buf.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "kernel TLS read buffer too small",
            ));
        }
        let fd = sock.as_raw_fd();
        loop {
            let (n, ty, eor) = match sock.try_io(Interest::READABLE, || recv_with_type(fd, buf)) {
                Ok(v) => v,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if n == 0 && ty.is_none() {
                return Ok(0);
            }
            match ty {
                // Legal empty TLS 1.3 application data (e.g. padding-only record): skip.
                Some(CT_APPLICATION_DATA) if n == 0 => turn::next().await,
                Some(CT_APPLICATION_DATA) => return Ok(n),
                None => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "missing kTLS record type"));
                }
                Some(CT_ALERT) => {
                    return if n == CLOSE_NOTIFY.len() && buf[..n] == CLOSE_NOTIFY {
                        Ok(0)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "TLS alert received (or malformed alert)",
                        ))
                    };
                }
                Some(CT_HANDSHAKE) if allow_tickets && n > 0 => {
                    if eor && is_session_tickets(&buf[..n]) {
                        turn::next().await;
                        continue;
                    }
                    if !eor {
                        // A NewSessionTicket record larger than `buf` spans multiple
                        // recvmsg calls until MSG_EOR. Accumulate up to MAX_PLAINTEXT.
                        let mut acc = Vec::with_capacity(n.saturating_mul(2).min(MAX_PLAINTEXT));
                        acc.extend_from_slice(&buf[..n]);
                        let mut done = false;
                        while !done {
                            sock.readable().await?;
                            let (m, next_ty, next_eor) = match sock
                                .try_io(Interest::READABLE, || recv_with_type(fd, buf))
                            {
                                Ok(v) => v,
                                Err(e)
                                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) =>
                                {
                                    continue;
                                }
                                Err(e) => return Err(e),
                            };
                            if next_ty != Some(CT_HANDSHAKE) || m == 0 || acc.len().saturating_add(m) > MAX_PLAINTEXT {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "unsupported post-handshake TLS record",
                                ));
                            }
                            acc.extend_from_slice(&buf[..m]);
                            done = next_eor;
                        }
                        if is_session_tickets(&acc) {
                            turn::next().await;
                            continue;
                        }
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported post-handshake TLS record",
                    ));
                }
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported post-handshake TLS record",
                    ));
                }
            }
        }
    }

    fn send_alert(fd: RawFd, alert: &[u8; 2]) -> io::Result<usize> {
        let mut ctrl = CmsgBuf([0; 64]);
        let mut iov = libc::iovec {
            iov_base: alert.as_ptr() as *mut libc::c_void,
            iov_len: alert.len(),
        };
        // SAFETY: msghdr is plain data; all-zero is a valid initial value.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.0.as_mut_ptr().cast();
        // SAFETY: CMSG_SPACE is a pure size computation.
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(1) } as _;
        // SAFETY: msg_control points to `ctrl`, which is aligned and at least
        // CMSG_SPACE(1) bytes, so FIRSTHDR is non-null and the header plus one
        // data byte fit inside it.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = SOL_TLS;
            (*c).cmsg_type = TLS_SET_RECORD_TYPE;
            (*c).cmsg_len = libc::CMSG_LEN(1) as _;
            *libc::CMSG_DATA(c) = CT_ALERT;
        }
        // SAFETY: msg refers to `iov` (alert bytes, only read) and `ctrl`, both
        // alive for the call.
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Sends a close_notify alert through TLS_TX (sendmsg with a
    /// TLS_SET_RECORD_TYPE cmsg, MSG_NOSIGNAL), waiting for writability on
    /// EAGAIN rather than dropping it.
    pub async fn send_close_notify(sock: &TcpStream) -> io::Result<()> {
        let fd = sock.as_raw_fd();
        loop {
            sock.writable().await?;
            match sock.try_io(Interest::WRITABLE, || send_alert(fd, &CLOSE_NOTIFY)) {
                // The kernel emits the 2-byte alert as one record, whole or not at all.
                Ok(n) if n == CLOSE_NOTIFY.len() => return Ok(()),
                Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short close_notify write")),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    // ---------------------------------------------------------------- splice

    const PIPE_SIZE: usize = 256 * 1024;
    const POOL_MAX_PER_WORKER: usize = 16;
    pub(super) const POOL_MAX_GLOBAL: usize = 64;

    static POOLED_PIPES: AtomicUsize = AtomicUsize::new(0);

    pub(super) struct Pipe {
        r: RawFd,
        w: RawFd,
        cap: usize,
    }

    impl Pipe {
        fn new() -> io::Result<Pipe> {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: fds is a valid 2-element array for pipe2 to fill.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fds[1] is the pipe we just created.
            let sz = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, PIPE_SIZE as libc::c_int) };
            let cap = if sz > 0 {
                sz as usize
            } else {
                // SAFETY: as above; F_GETPIPE_SZ takes no argument.
                let cur = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
                if cur > 0 { cur as usize } else { 64 * 1024 }
            };
            Ok(Pipe {
                r: fds[0],
                w: fds[1],
                cap,
            })
        }
    }

    impl Drop for Pipe {
        fn drop(&mut self) {
            // SAFETY: we own both fds and close each exactly once.
            unsafe {
                libc::close(self.r);
                libc::close(self.w);
            }
        }
    }

    thread_local! {
        pub(super) static POOL: RefCell<Pool> = const { RefCell::new(Pool(Vec::new())) };
    }

    /// A worker's empty pipes, each counted in `POOLED_PIPES`.
    pub(super) struct Pool(pub(super) Vec<Pipe>);

    impl Drop for Pool {
        fn drop(&mut self) {
            POOLED_PIPES.fetch_sub(self.0.len(), Ordering::Relaxed);
        }
    }

    /// A pipe on loan from the pool; goes back only if it is known to be empty.
    pub(super) struct Lease {
        pipe: Option<Pipe>,
        /// Bytes may be sitting in the pipe.
        dirty: bool,
    }

    impl Lease {
        pub(super) fn get() -> io::Result<Lease> {
            let pooled = POOL.try_with(|p| p.borrow_mut().0.pop()).ok().flatten();
            let pipe = match pooled {
                Some(p) => {
                    POOLED_PIPES.fetch_sub(1, Ordering::Relaxed);
                    p
                }
                None => Pipe::new()?,
            };
            Ok(Lease {
                pipe: Some(pipe),
                dirty: false,
            })
        }
        fn pipe(&self) -> &Pipe {
            // The option is only emptied in Drop.
            self.pipe
                .as_ref()
                .unwrap_or_else(|| unreachable!("pipe taken before drop"))
        }
    }

    fn try_reserve_global_pipe() -> bool {
        let mut cur = POOLED_PIPES.load(Ordering::Relaxed);
        while cur < POOL_MAX_GLOBAL {
            match POOLED_PIPES.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
        false
    }

    impl Drop for Lease {
        fn drop(&mut self) {
            if let Some(pipe) = self.pipe.take()
                && !self.dirty
            {
                let _ = POOL.try_with(|p| {
                    let p = &mut p.borrow_mut().0;
                    if p.len() < POOL_MAX_PER_WORKER && try_reserve_global_pipe() {
                        p.push(pipe);
                    }
                });
                // else (or pool full / TLS gone): `pipe` drops and closes.
            }
        }
    }

    fn splice_raw(fd_in: RawFd, fd_out: RawFd, len: usize, flags: libc::c_uint) -> io::Result<usize> {
        loop {
            // SAFETY: both fds are valid for the call; null offsets are required
            // for sockets/pipes.
            let n = unsafe { libc::splice(fd_in, std::ptr::null_mut(), fd_out, std::ptr::null_mut(), len, flags) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// `splice`, reporting each write to `moved` as it lands, so a caller that is
    /// cut off mid-way (an error, a timeout) still knows what was carried.
    pub async fn splice_counted(
        from: &TcpStream,
        to: &TcpStream,
        activity: &Activity,
        moved: &dyn Fn(usize),
        arrivals: &mut Arrivals<'_>,
    ) -> io::Result<u64> {
        let mut held = None;
        let (from_fd, to_fd) = (from.as_raw_fd(), to.as_raw_fd());
        let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
        let mut total = 0_u64;
        loop {
            let mut look = false;
            match turn::at_once(&mut pin!(turn::readable(from))).await {
                Some(ready) => ready?,
                None => {
                    held = None;
                    look = arrivals.next(from).on(from).await?;
                }
            }
            let lease = match &mut held {
                Some(lease) => lease,
                None => held.insert(Lease::get()?),
            };
            let Pipe { r: pr, w: pw, cap } = *lease.pipe();
            let read = || splice_raw(from_fd, pw, cap, flags);
            let n = match if look {
                read()
            } else {
                from.try_io(Interest::READABLE, read)
            } {
                Ok(0) => return Ok(total),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            };
            arrivals.read(n);
            lease.dirty = true;
            let mut left = n;
            while left > 0 {
                to.writable().await?;
                match to.try_io(Interest::WRITABLE, || splice_raw(pr, to_fd, left, flags)) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "splice wrote 0 bytes")),
                    Ok(m) => {
                        left -= m;
                        total += m as u64;
                        moved(m);
                        activity.touch();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            lease.dirty = false;
            // Nothing is decrypted or copied here, so a byte is much cheaper.
            turn::spend(n / (4 * turn::BYTES));
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod fallback_impl {
    use std::cell::Cell;
    use std::pin::pin;

    use super::*;
    use crate::arrivals;
    use crate::util::turn;

    const COPY_BUF: usize = 64 * 1024;

    thread_local! {
        static SPARE_BUF: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
    }

    struct BufLease(Option<Vec<u8>>);

    impl BufLease {
        fn get() -> Self {
            // Closed while its thread ends: a late relay then allocates its own.
            let mut buf = SPARE_BUF.try_with(Cell::take).unwrap_or_default();
            if buf.len() < COPY_BUF {
                buf.resize(COPY_BUF, 0);
            }
            Self(Some(buf))
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            self.0.as_mut().expect("buffer taken before drop")
        }
    }

    impl Drop for BufLease {
        fn drop(&mut self) {
            if let Some(buf) = self.0.take() {
                let _ = SPARE_BUF.try_with(|spare| spare.set(buf));
            }
        }
    }

    pub fn probe() -> KernelCaps {
        KernelCaps::NONE
    }

    pub fn install(_sock: &impl AsRawFd, _dir: Direction, _keys: &DirectionKeys) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "kernel TLS requires Linux"))
    }

    pub async fn try_read_kernel(_sock: &TcpStream, _buf: &mut [u8], _allow_tickets: bool) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "kernel TLS requires Linux"))
    }

    pub async fn send_close_notify(_sock: &TcpStream) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "kernel TLS requires Linux"))
    }

    pub async fn splice_counted(
        from: &TcpStream,
        to: &TcpStream,
        activity: &Activity,
        moved: &dyn Fn(usize),
        arrivals: &mut Arrivals<'_>,
    ) -> io::Result<u64> {
        let mut held = None;
        let mut total = 0_u64;
        loop {
            let mut look = false;
            match turn::at_once(&mut pin!(turn::readable(from))).await {
                Some(ready) => ready?,
                None => {
                    held = None;
                    look = arrivals.next(from).on(from).await?;
                }
            }
            let lease = match &mut held {
                Some(lease) => lease,
                None => held.insert(BufLease::get()),
            };
            let buf = lease.as_mut_slice();
            let n = match arrivals::try_read(from, buf, look) {
                Ok(0) => return Ok(total),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            };
            arrivals.read(n);
            let mut off = 0;
            while off < n {
                to.writable().await?;
                match to.try_write(&buf[off..n]) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "relay wrote 0 bytes")),
                    Ok(m) => {
                        off += m;
                        total += m as u64;
                        moved(m);
                        activity.touch();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            turn::spend(n / (4 * turn::BYTES));
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub use fallback_impl::{install, probe, send_close_notify, splice_counted, try_read_kernel};
#[cfg(target_os = "linux")]
pub use linux_impl::{install, probe, send_close_notify, splice_counted, try_read_kernel};

/// Moves bytes from `from` to `to` (with splice(2) on Linux or a pooled
/// userspace copy loop elsewhere) until EOF on `from`, touching `activity` on
/// progress. Returns bytes moved. Does not shut down `to`.
pub async fn splice(from: &TcpStream, to: &TcpStream, activity: &Activity) -> io::Result<u64> {
    splice_counted(from, to, activity, &|_| {}, &mut Arrivals::prompt()).await
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;
    use crate::util::fairness;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn keys(aead: Aead) -> DirectionKeys {
        let iv: [u8; 12] = std::array::from_fn(|i| 0xa0 + i as u8);
        let key: Vec<u8> = (0..aead.key_len() as u8).collect();
        DirectionKeys::from_bytes(Version::Tls13, aead, &key, iv, 0x0102_0304_0506_0708).unwrap()
    }

    #[test]
    fn struct_layouts_match_uapi() {
        let k = keys(Aead::Aes128Gcm);
        let (buf, len) = crypto_info(&k).unwrap();
        let b = &buf[..len];
        assert_eq!(b.len(), 40);
        assert_eq!(&b[0..2], &0x0304_u16.to_ne_bytes());
        assert_eq!(&b[2..4], &51_u16.to_ne_bytes());
        assert_eq!(&b[4..12], &k.iv[4..12]); // iv
        assert_eq!(&b[12..28], k.key_bytes()); // key
        assert_eq!(&b[28..32], &k.iv[..4]); // salt
        assert_eq!(&b[32..40], &[1, 2, 3, 4, 5, 6, 7, 8]); // rec_seq

        let k = keys(Aead::Aes256Gcm);
        let (buf, len) = crypto_info(&k).unwrap();
        let b = &buf[..len];
        assert_eq!(b.len(), 56);
        assert_eq!(&b[2..4], &52_u16.to_ne_bytes());
        assert_eq!(&b[4..12], &k.iv[4..12]);
        assert_eq!(&b[12..44], k.key_bytes());
        assert_eq!(&b[44..48], &k.iv[..4]);
        assert_eq!(&b[48..56], &k.seq.to_be_bytes());

        let k = keys(Aead::Chacha20Poly1305);
        let (buf, len) = crypto_info(&k).unwrap();
        let b = &buf[..len];
        assert_eq!(b.len(), 56);
        assert_eq!(&b[2..4], &54_u16.to_ne_bytes());
        assert_eq!(&b[4..16], &k.iv[..]);
        assert_eq!(&b[16..48], k.key_bytes());
        assert_eq!(&b[48..56], &k.seq.to_be_bytes());
    }

    #[test]
    fn tls12_rejected() {
        let mut k = keys(Aead::Aes128Gcm);
        k.version = Version::Tls12;
        assert_eq!(crypto_info(&k).unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_returns_without_panicking() {
        let caps = probe();
        // This devbox kernel has no CONFIG_TLS: the ULP is refused.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let ulp = linux_impl::attach_ulp(c.as_raw_fd());
        assert_eq!(
            caps.aes128,
            ulp.is_ok() && linux_impl::probe_cipher(Aead::Aes128Gcm).is_ok()
        );
        assert_eq!(
            caps.aes256,
            ulp.is_ok() && linux_impl::probe_cipher(Aead::Aes256Gcm).is_ok()
        );
        assert_eq!(
            caps.chacha20,
            ulp.is_ok() && linux_impl::probe_cipher(Aead::Chacha20Poly1305).is_ok()
        );
        if let Err(e) = ulp {
            assert!(
                matches!(
                    e.raw_os_error(),
                    Some(libc::ENOENT) | Some(libc::EOPNOTSUPP) | Some(libc::EPERM) | Some(libc::EINVAL)
                ),
                "{e}"
            );
            assert!(!caps.any());
            let err = install(&c, Direction::Tx, &keys(Aead::Aes128Gcm)).unwrap_err();
            assert!(err.raw_os_error().is_some());
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_reports_no_ktls_and_refuses_install() {
        assert_eq!(probe(), KernelCaps::NONE);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let err = install(&c, Direction::Tx, &keys(Aead::Aes128Gcm)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (c, s)
    }

    #[tokio::test]
    async fn splice_moves_1mib_and_propagates_eof() {
        let (mut src_peer, src) = pair().await;
        let (dst, mut dst_peer) = pair().await;
        let data: Vec<u8> = (0..1024 * 1024)
            .map(|i: usize| (i.wrapping_mul(31) >> 3) as u8)
            .collect();
        let expect = data.clone();
        let writer = tokio::spawn(async move {
            src_peer.write_all(&data).await.unwrap();
            src_peer.shutdown().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            dst_peer.read_to_end(&mut got).await.unwrap();
            got
        });
        let activity = Activity::new();
        let n = splice(&src, &dst, &activity).await.unwrap();
        assert_eq!(n, 1024 * 1024);
        // splice does not shut down `to`; do it as the caller would.
        let mut dst = dst;
        dst.shutdown().await.unwrap();
        writer.await.unwrap();
        assert_eq!(reader.await.unwrap(), expect);
        // The pipe went back to the pool. Assert on the pool itself: a
        // `num_workers() > 0` disjunct is always true under #[tokio::test]
        // (current_thread reports a constant 1), so it silently disabled the
        // whole check.
        #[cfg(target_os = "linux")]
        assert!(
            linux_impl::POOL.with(|p| !p.borrow().0.is_empty()),
            "a fully drained pipe must be returned to the pool"
        );
    }

    /// Neither a long splice nor a read from a socket that has more keeps
    /// the worker to itself.
    #[tokio::test]
    async fn a_busy_connection_lets_others_run() {
        const TOTAL: usize = 512 * 1024 * 1024;
        let ((from, source), (to, sink)) = (pair().await, pair().await);
        let blocking = |sock: TcpStream| {
            let sock = sock.into_std().unwrap();
            sock.set_nonblocking(false).unwrap();
            sock
        };
        let (mut source, mut sink) = (blocking(source), blocking(sink));
        std::thread::spawn(move || {
            let block = vec![7; 1024 * 1024];
            for _ in 0..TOTAL / block.len() {
                std::io::Write::write_all(&mut source, &block).unwrap();
            }
        });
        std::thread::spawn(move || {
            let mut buf = vec![0; 1024 * 1024];
            while std::io::Read::read(&mut sink, &mut buf).unwrap() > 0 {}
        });
        let moved = Rc::new(Cell::new(0));
        let count = Rc::clone(&moved);
        let activity = Activity::new();
        let work = async {
            let add = |n| count.set(count.get() + n);
            splice_counted(&from, &to, &activity, &add, &mut Arrivals::prompt())
                .await
                .unwrap()
        };
        let longest = fairness::longest(Rc::clone(&moved), work).await;
        assert_eq!(moved.get(), TOTAL);
        assert!(longest <= 4 * 1024 * 1024, "{longest} bytes in one turn");
    }

    #[tokio::test]
    async fn a_splice_that_rests_passes_on_everything() {
        use crate::arrivals::tests::{rests, trickle};

        let ((mut source, from), (to, mut sink)) = (pair().await, pair().await);
        let data: Vec<u8> = (0..1_000_000_usize).map(|i| (i.wrapping_mul(31) >> 3) as u8).collect();
        let (sent, activity) = (Cell::new(0), Activity::new());
        let (moves, rested) = (Cell::new(0), Cell::new(false));
        let count = |_| {
            moves.set(moves.get() + 1);
            rested.set(rested.get() || rests(&from));
        };
        let mut arrivals = Arrivals::steady(&sent);
        let relay = splice_counted(&from, &to, &activity, &count, &mut arrivals);
        let feed = async {
            let mut got = vec![0; data.len()];
            tokio::join!(trickle(&mut source, &data), async {
                sink.read_exact(&mut got).await.unwrap();
            });
            assert!(got == data);
            // A stream that goes quiet is back to being handled at once.
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while rests(&from) {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            source.write_all(b"end").await.unwrap();
            sink.read_exact(&mut got[..3]).await.unwrap();
            assert_eq!(&got[..3], b"end");
            drop(source);
        };
        let (moved, ()) = tokio::join!(relay, feed);
        assert_eq!(moved.unwrap(), data.len() as u64 + 3);
        assert!(rested.get());
        assert!(moves.get() < data.len() / 1448 / 2, "{} moves", moves.get());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_worker_that_ends_gives_back_its_share_of_the_pool() {
        let lend_and_return = || drop(linux_impl::Lease::get().unwrap());
        for _ in 0..linux_impl::POOL_MAX_GLOBAL {
            std::thread::spawn(lend_and_return).join().unwrap();
        }
        lend_and_return();
        assert_eq!(linux_impl::POOL.with_borrow(|p| p.0.len()), 1);
    }

    /// Pipes are a scarce resource: past 16,384 pages the kernel gives a user
    /// tiny ones.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn waiting_splices_hold_no_pipe() {
        let spare = || linux_impl::POOL.with_borrow(|p| p.0.len());
        let ((mut in_a, from_a), (to_a, mut out_a)) = (pair().await, pair().await);
        let ((mut in_b, from_b), (to_b, mut out_b)) = (pair().await, pair().await);
        let activity = Activity::new();
        let both = async { tokio::join!(splice(&from_a, &to_a, &activity), splice(&from_b, &to_b, &activity)) };
        let mut both = std::pin::pin!(both);
        for round in 1..=2_u8 {
            // A splice goes back to waiting in the same poll that writes.
            let exchange = async {
                for (input, output) in [(&mut in_a, &mut out_a), (&mut in_b, &mut out_b)] {
                    let mut got = [0; 1000];
                    input.write_all(&[round; 1000]).await.unwrap();
                    output.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, [round; 1000]);
                }
            };
            tokio::select! {
                r = &mut both => panic!("ended early: {r:?}"),
                r = tokio::time::timeout(std::time::Duration::from_secs(5), exchange) => r.unwrap(),
            }
            assert_eq!(spare(), 1, "round {round}");
        }
        drop((in_a, in_b));
        let (a, b) = both.await;
        assert_eq!((a.unwrap(), b.unwrap()), (2000, 2000));
    }

    #[tokio::test]
    async fn splice_empty_stream_is_zero() {
        let (mut src_peer, src) = pair().await;
        let (dst, _dst_peer) = pair().await;
        src_peer.shutdown().await.unwrap();
        assert_eq!(splice(&src, &dst, &Activity::new()).await.unwrap(), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_kernel_read_rejects_a_tiny_buffer() {
        let (_c, s) = pair().await;
        let mut b = [0_u8; 4];
        assert_eq!(
            try_read_kernel(&s, &mut b, false).await.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    #[test]
    fn session_ticket_classifier_handles_single_and_coalesced_tickets() {
        let one = [4, 0, 0, 3, 0xaa, 0xbb, 0xcc];
        assert!(is_session_tickets(&one));
        let mut two = one.to_vec();
        two.extend_from_slice(&[4, 0, 0, 2, 0x11, 0x22]);
        assert!(is_session_tickets(&two));
        assert!(!is_session_tickets(&[]));
        assert!(!is_session_tickets(&one[..one.len() - 1]));
        let mut trailing = one.to_vec();
        trailing.push(0);
        assert!(!is_session_tickets(&trailing));
        // KeyUpdate (type 24) must never be treated as a session ticket.
        assert!(!is_session_tickets(&[24, 0, 0, 1, 0]));
    }
}
