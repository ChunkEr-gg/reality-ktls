//! The two directions of a client connection after its TLS
//! handshake. Each direction is independently in one of three modes:
//!
//! - `Soft`: our userspace record layer (`tls/record.rs`);
//! - `Kernel`: SOL_TLS installed for that direction, plain socket I/O;
//! - `Raw`: Vision Direct dropped the outer TLS, plain TCP.
//!
//! Vision padding sits on top while it lasts. A direction moves into the
//! kernel by itself as soon as that is safe: no Vision framing left, and (for
//! receive) nothing buffered past a record boundary.

use std::cell::{Cell, RefCell};
use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::AsRawFd;
use std::pin::pin;
use std::time::Duration;

use tokio::net::TcpStream;

use super::ctx::Activity;
use super::io::{PlainRead, PlainWrite};
use super::vision::{Mode as VisionMode, TrafficState, VisionDecoder, VisionEncoder};
use crate::arrivals::{self, Arrivals, Wait};
use crate::ktls::sol::{self, Direction};
use crate::tls::record::{self, CT_ALERT, CT_APPLICATION_DATA, DirectionKeys, MAX_PLAINTEXT, Opener, Sealer, Version};
use crate::util::{spare, turn};

/// Initial receive buffer size: fits VLESS headers and small requests without
/// zero-filling a full batch on short connections.
const RX_BUF_INIT: usize = spare::SMALL;
/// Even a single padded record must fit, including during kTLS handoff.
const MAX_RECORD: usize = record::HEADER_LEN + record::MAX_CIPHERTEXT;
/// Room for a batch of maximum-size records in kernel and raw mode.
const RX_BUF: usize = MAX_RX_BATCH * MAX_RECORD;
/// Maximum userspace TLS records opened in one vectored batch.
const MAX_RX_BATCH: usize = 16;
/// Stop a full read at a typical record boundary. Reading a little past it
/// leaves a prefix in every busy stream and can double the allocation.
const SOFT_BUF: usize = MAX_RX_BATCH * (MAX_PLAINTEXT + record::TLS13_OVERHEAD);

/// Silence after which a stream gives back buffers that grew during a transfer.
const IDLE: Duration = Duration::from_secs(1);

/// An Rx stays on its worker. Allow about 16 MiB per worker for read-ahead
/// tied up in unfinished reads or writes, plus 1 MiB of reusable batches.
const BULK_READERS: usize = 64;
const BULK_SPARES: usize = 4;
thread_local! {
    static BULK_IN_USE: Cell<usize> = const { Cell::new(0) };
    static FREE_BULK: RefCell<BulkPool> = const { RefCell::new(BulkPool { free: Vec::new(), cold: None }) };
}

struct BulkPool {
    free: Vec<Vec<u8>>,
    /// The bottom of this stack has been unused since the last tick.
    /// None while the worker has no timer.
    cold: Option<usize>,
}

impl BulkPool {
    fn take(&mut self) -> Option<Vec<u8>> {
        let buf = self.free.pop()?;
        if let Some(cold) = &mut self.cold {
            *cold = (*cold).min(self.free.len());
        }
        Some(buf)
    }

    fn give(&mut self, buf: Vec<u8>) {
        if self.free.len() >= BULK_SPARES || buf.capacity() != SOFT_BUF {
            crate::util::trim_heap_soon();
            return;
        }
        if self.cold.is_none() {
            // The proxy and each server worker own a current-thread runtime.
            // One timer for the whole pool, no clock reads per batch.
            self.cold = Some(0);
            tokio::spawn(async {
                loop {
                    tokio::time::sleep(IDLE).await;
                    if !FREE_BULK.with_borrow_mut(Self::expire) {
                        break;
                    }
                }
            });
        }
        self.free.push(buf);
    }

    fn expire(&mut self) -> bool {
        let cold = self.cold.unwrap_or_default();
        if cold > 0 {
            self.free.drain(..cold);
            crate::util::trim_heap_soon();
        }
        self.cold = (!self.free.is_empty()).then_some(self.free.len());
        self.cold.is_some()
    }
}

struct BulkRead;

impl BulkRead {
    fn acquire() -> Option<Self> {
        let used = BULK_IN_USE.get();
        if used == BULK_READERS {
            return None;
        }
        BULK_IN_USE.set(used + 1);
        Some(Self)
    }
}

impl Drop for BulkRead {
    fn drop(&mut self) {
        BULK_IN_USE.set(BULK_IN_USE.get() - 1);
    }
}

#[cfg(any(feature = "client", test))]
pub async fn read_some(sock: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        turn::readable(sock).await?;
        match sock.try_read(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
            Ok(n) => {
                turn::spend(n / turn::BYTES);
                return Ok(n);
            }
        }
    }
}

pub async fn write_all(sock: &TcpStream, data: &[u8]) -> io::Result<()> {
    write_all_counted(sock, data, |_| {}).await
}

/// `write_all`, reporting each write's bytes as they go, so a write that
/// fails part-way still accounts for what was sent.
pub async fn write_all_counted(sock: &TcpStream, data: &[u8], sent: impl FnMut(u64)) -> io::Result<()> {
    write_parts(sock, &mut [IoSlice::new(data)], false, sent).await
}

/// Send a header and its payload together without copying either.
pub async fn write_pair_counted(sock: &TcpStream, header: &[u8], data: &[u8], sent: impl FnMut(u64)) -> io::Result<()> {
    write_parts(sock, &mut [IoSlice::new(header), IoSlice::new(data)], false, sent).await
}

/// Writes all of `parts`. With `more`, which promises another write right
/// after this one, what does not fill a packet waits for that: a batch is a
/// little longer than the largest packet, and its end would go out alone.
async fn write_parts(
    sock: &TcpStream,
    mut parts: &mut [IoSlice<'_>],
    more: bool,
    mut sent: impl FnMut(u64),
) -> io::Result<()> {
    IoSlice::advance_slices(&mut parts, 0);
    while !parts.is_empty() {
        let written = match &*parts {
            parts if more => crate::net::try_write_more(sock, parts),
            [one] => sock.try_write(one),
            parts => sock.try_write_vectored(parts),
        };
        match written {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                sent(n as u64);
                IoSlice::advance_slices(&mut parts, n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => turn::writable(sock).await?,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Up to `MAX_RX_BATCH` decrypted plaintext slices borrowed directly from `Rx`.
pub struct RxBatch<'a> {
    slices: [IoSlice<'a>; MAX_RX_BATCH],
    len: usize,
}

impl<'a> RxBatch<'a> {
    pub fn as_slices(&self) -> &[IoSlice<'a>] {
        &self.slices[..self.len]
    }

    /// Pass the descriptors directly to writev. A partial write advances
    /// these descriptors, so a batch can only be forwarded once.
    pub async fn write_to(mut self, sock: &TcpStream, sent: impl FnMut(u64)) -> io::Result<()> {
        write_parts(sock, &mut self.slices[..self.len], false, sent).await
    }
}

pub fn shutdown_write(sock: &TcpStream) {
    let _ = try_shutdown_write(sock);
}

/// Mux uses the shutdown result to choose the End frame's error flag.
pub(super) fn try_shutdown_write(sock: &TcpStream) -> io::Result<()> {
    // SAFETY: shutdown(2) on a descriptor we borrow; it only changes socket
    // state and never invalidates the fd.
    let rc = unsafe { libc::shutdown(sock.as_raw_fd(), libc::SHUT_WR) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

enum RxMode {
    /// Keys ready, userspace `Opener` not yet constructed (avoids AES key
    /// schedule expansion if `TLS_RX` takes over before the first record).
    Pending(DirectionKeys),
    Soft(Opener),
    Kernel,
    Raw,
}

pub struct Rx<'a> {
    sock: &'a TcpStream,
    mode: RxMode,
    /// Raw bytes from the socket; `[start..end)` is unconsumed.
    buf: Vec<u8>,
    /// Permission to read ahead beyond a single record in userspace.
    bulk: Option<BulkRead>,
    start: usize,
    end: usize,
    /// Plaintext handed out by the last `read_chunk`, or queued by `unread`,
    /// when it had to be rebuilt (Vision unpadding).
    plain: Vec<u8>,
    /// Where the last chunk lies in `buf` when it could be handed out in
    /// place (kernel, raw, and userspace records without Vision): no copy.
    /// `None`: the chunk is `plain`.
    chunk: Option<std::ops::Range<usize>>,
    pending: bool,
    vision: Option<VisionDecoder>,
    traffic: &'a RefCell<TrafficState>,
    activity: Option<&'a Activity>,
    /// The kernel may take over this direction; read record-exact until it does.
    kernel_ok: bool,
    /// While set, RX stays in userspace even if the kernel could take over
    /// (the flow, and so whether Vision frames follow, is not known yet).
    kernel_hold: bool,
    allow_server_tickets: bool,
    eof: bool,
    /// Not used while the kernel may still take over.
    pub arrivals: Arrivals<'a>,
}

impl<'a> Rx<'a> {
    pub fn new(
        sock: &'a TcpStream,
        keys: DirectionKeys,
        leftover: Vec<u8>,
        kernel_ok: bool,
        traffic: &'a RefCell<TrafficState>,
        activity: &'a Activity,
    ) -> io::Result<Self> {
        let kernel_ok = kernel_ok && keys.version == Version::Tls13;
        let end = leftover.len();
        Ok(Rx {
            sock,
            mode: RxMode::Pending(keys),
            buf: leftover,
            bulk: None,
            start: 0,
            end,
            plain: Vec::new(),
            chunk: None,
            pending: false,
            vision: None,
            traffic,
            activity: Some(activity),
            kernel_ok,
            kernel_hold: false,
            allow_server_tickets: false,
            eof: false,
            arrivals: Arrivals::prompt(),
        })
    }

    fn touch(&self) {
        if let Some(a) = self.activity {
            a.touch();
        }
    }

    /// Stops touching the transport `Activity` when a higher-level handler
    /// (`serve_mux`/`serve_udp`) tracks activity itself.
    pub fn clear_activity(&mut self) {
        self.activity = None;
    }

    fn opener_mut(&mut self) -> io::Result<&mut Opener> {
        if let RxMode::Pending(keys) = self.mode {
            let opener = Opener::new(keys).ok_or_else(|| io::Error::other("bad receive keys"))?;
            self.mode = RxMode::Soft(opener);
        }
        match &mut self.mode {
            RxMode::Soft(opener) => Ok(opener),
            _ => unreachable!("opener_mut called outside soft mode"),
        }
    }

    pub fn set_vision(&mut self, uuid: [u8; 16]) {
        self.vision = Some(VisionDecoder::new(uuid));
    }

    #[cfg(feature = "client")]
    pub fn allow_server_tickets(&mut self) {
        self.allow_server_tickets = true;
    }

    /// Keeps RX in userspace until `release_kernel`, so a Vision decoder that
    /// is configured after the first records are read still sees every frame.
    pub fn hold_kernel(&mut self) {
        self.kernel_hold = true;
    }

    pub fn release_kernel(&mut self) {
        self.kernel_hold = false;
    }

    /// Queues plaintext to be returned by the next `read_chunk` (the payload
    /// that followed the VLESS header in the same record). Under Vision the
    /// bytes are still padded and get unpadded here.
    pub fn unread(&mut self, data: &[u8]) -> io::Result<()> {
        self.plain.clear();
        self.decode_into_plain(data)?;
        self.pending = !self.plain.is_empty();
        Ok(())
    }

    pub fn is_kernel(&self) -> bool {
        matches!(self.mode, RxMode::Kernel)
    }

    /// Vision Direct reached and every buffered byte handed out: the caller
    /// may splice the socket from here on.
    pub fn raw_drained(&self) -> bool {
        matches!(self.mode, RxMode::Raw) && self.start == self.end && !self.pending
    }

    /// The TCP relay has drained the record buffer and will read via splice.
    pub fn release_splice_buffers(&mut self) {
        debug_assert!(self.raw_drained());
        self.buf = Vec::new();
        self.bulk = None;
        self.start = 0;
        self.end = 0;
        self.plain = Vec::new();
    }

    fn vision_framed(&self) -> bool {
        self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed)
    }

    fn decode_into_plain(&mut self, data: &[u8]) -> io::Result<()> {
        let before = self.plain.len();
        let mut vision_done = false;
        match &mut self.vision {
            Some(v) if v.mode() != VisionMode::Direct || !self.plain.is_empty() || !data.is_empty() => {
                let was_framed = v.mode() == VisionMode::Framed;
                if was_framed {
                    let mode = v
                        .decode(data, &mut self.plain)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("vision: {e:?}")))?;
                    if mode == VisionMode::Direct {
                        self.mode = RxMode::Raw;
                    } else if mode == VisionMode::Plain {
                        vision_done = true;
                    }
                } else {
                    self.plain.extend_from_slice(data);
                    vision_done = v.mode() == VisionMode::Plain;
                }
            }
            _ => self.plain.extend_from_slice(data),
        }
        if self.vision.is_some() && self.plain.len() > before {
            self.traffic.borrow_mut().observe(&self.plain[before..]);
        }
        // Once Vision has ended in Plain mode and inner-TLS sniffing is done,
        // drop the decoder so subsequent records take the zero-copy batch path.
        if vision_done && self.traffic.borrow().filter_remaining() == 0 {
            self.vision = None;
        }
        Ok(())
    }

    fn try_kernel(&mut self) {
        if !self.kernel_ok || self.kernel_hold || self.start != self.end || self.vision_framed() {
            return;
        }
        let keys = match &self.mode {
            RxMode::Pending(keys) => *keys,
            RxMode::Soft(opener) => *opener.keys(),
            RxMode::Kernel | RxMode::Raw => return,
        };
        match sol::install(self.sock, Direction::Rx, &keys) {
            Ok(()) => {
                crate::log!(3, "ktls_rx_installed", seq = keys.seq);
                self.mode = RxMode::Kernel;
                self.vision = None;
                self.plain = Vec::new();
            }
            Err(e) => {
                crate::log!(1, "ktls_rx_install_failed", error = e);
                self.kernel_ok = false;
            }
        }
    }

    /// Waits until there may be something to read. Lend drained userspace
    /// batches immediately. Other grown buffers shrink after an idle period.
    /// Whether to `look`, as in [`arrivals::try_read`].
    async fn wait(&mut self, keep: usize) -> io::Result<bool> {
        if let Some(ready) = turn::at_once(&mut pin!(turn::readable(self.sock))).await {
            return ready.map(|()| false);
        }
        let wait = if self.kernel_ok {
            Wait::Report
        } else {
            self.arrivals.next(self.sock)
        };
        let mut waiting = pin!(wait.on(self.sock));
        if self.start == self.end && self.buf.len() == SOFT_BUF && matches!(self.mode, RxMode::Soft(_)) {
            // A read batch can borrow the buffer across a write. Only here,
            // between records, can another stream use it. Cancellation must
            // leave the offsets valid even if we never get this buffer back.
            self.start = 0;
            self.end = 0;
            self.bulk = None;
            FREE_BULK.with_borrow_mut(|pool| pool.give(std::mem::take(&mut self.buf)));
            let look = waiting.await?;
            self.bulk = BulkRead::acquire();
            if self.bulk.is_some() {
                self.buf = FREE_BULK
                    .with_borrow_mut(BulkPool::take)
                    .unwrap_or_else(|| vec![0; SOFT_BUF]);
            }
            return Ok(look);
        }
        if self.buf.capacity() > keep {
            if let Ok(ready) = tokio::time::timeout(IDLE, &mut waiting).await {
                return ready;
            }
            self.shrink(keep);
        }
        if self.start == self.end {
            spare::give_small(std::mem::take(&mut self.buf));
            // The caller may be dropped here, and the next one starts over.
            self.start = 0;
            self.end = 0;
        }
        waiting.await
    }

    /// Reads more ciphertext. Record-exact while the kernel may still take
    /// over, so the kernel's queue starts at a record boundary.
    async fn fill(&mut self, needed: usize) -> io::Result<usize> {
        let have = self.end - self.start;
        debug_assert!(needed > have);
        loop {
            let look = self.wait(RX_BUF_INIT.max(needed)).await?;
            if have == 0 {
                self.start = 0;
                self.end = 0;
            } else if self.start > 0 && self.buf.len() - self.end < MAX_RECORD.max(needed) {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            if self.buf.is_empty() {
                self.buf = spare::take_small();
            }
            let target = self.start + needed;
            if target > self.buf.len() {
                let len = target.max(RX_BUF_INIT).max((self.buf.len() * 2).min(MAX_RECORD));
                // Finishing one padded record must not allocate two when the
                // worker is already at the limit for reading ahead.
                self.buf.reserve_exact(len - self.buf.len());
                self.buf.resize(len, 0);
            }
            let limit = if self.kernel_ok {
                needed - have
            } else {
                self.buf.len() - self.end
            };
            match arrivals::try_read(self.sock, &mut self.buf[self.end..][..limit], look) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                read => {
                    let n = read?;
                    turn::spend(n / turn::BYTES);
                    return Ok(self.filled(n));
                }
            }
        }
    }

    /// A quiet stream may still hold a prefix of the next record. Keep it
    /// at the front of the smaller buffer with space to finish that record.
    fn shrink(&mut self, size: usize) {
        let pending = &self.buf[self.start..self.end];
        let mut buf = Vec::new();
        if !pending.is_empty() {
            buf.resize(size, 0);
            buf[..pending.len()].copy_from_slice(pending);
        }
        self.end = pending.len();
        self.start = 0;
        self.buf = buf;
        self.bulk = None;
        crate::util::trim_heap_soon();
    }

    /// Accounts for `n` bytes just read behind `end`.
    fn filled(&mut self, n: usize) -> usize {
        self.arrivals.read(n);
        self.end += n;
        if n > 0 {
            self.touch();
            if self.end == self.buf.len() && !self.kernel_ok && self.buf.len() < SOFT_BUF {
                let next = (self.buf.len() * 2).min(SOFT_BUF);
                if next > MAX_RECORD && self.bulk.is_none() {
                    self.bulk = BulkRead::acquire();
                    if self.bulk.is_none() {
                        // `fill` can still finish any record. Try again on a later read.
                        return n;
                    }
                }
                self.buf.reserve_exact(next - self.buf.len());
                self.buf.resize(next, 0);
            }
        }
        n
    }

    async fn next_chunk(&mut self) -> io::Result<bool> {
        self.chunk = None;
        if self.pending {
            self.pending = false;
            return Ok(true);
        }
        if self.vision.is_none() && self.plain.capacity() > 0 {
            self.plain = Vec::new();
        } else {
            self.plain.clear();
        }
        if self.eof {
            return Ok(false);
        }
        loop {
            match self.mode {
                RxMode::Raw if self.start < self.end => {
                    self.chunk = Some(self.start..self.end);
                    self.start = self.end;
                    return Ok(true);
                }
                RxMode::Raw | RxMode::Kernel => {
                    let look = self.wait(RX_BUF_INIT).await?;
                    if self.buf.is_empty() {
                        self.buf = spare::take_small();
                    }
                    let read = if matches!(self.mode, RxMode::Raw) {
                        arrivals::try_read(self.sock, &mut self.buf, look)
                    } else {
                        sol::try_read_kernel(self.sock, &mut self.buf, self.allow_server_tickets).await
                    };
                    let n = match read {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        read => read?,
                    };
                    turn::spend(n / turn::BYTES);
                    if n == 0 {
                        self.eof = true;
                        return Ok(false);
                    }
                    self.touch();
                    self.arrivals.read(n);
                    self.start = 0;
                    self.end = 0;
                    if n == self.buf.len() && self.buf.len() < RX_BUF {
                        // Next read gets a bigger buffer without moving `0..n`.
                        let next = (self.buf.len() * 2).min(RX_BUF);
                        self.buf.resize(next, 0);
                    }
                    self.chunk = Some(0..n);
                    return Ok(true);
                }
                RxMode::Pending(_) | RxMode::Soft(_) => {
                    let avail = &self.buf[self.start..self.end];
                    let total = match record::record_len(avail) {
                        Ok(Some(total)) if total <= avail.len() => total,
                        Ok(needed) => {
                            self.try_kernel();
                            if matches!(self.mode, RxMode::Kernel) {
                                continue;
                            }
                            if self.fill(needed.unwrap_or(record::HEADER_LEN)).await? == 0 {
                                if self.start == self.end {
                                    // FIN without close_notify: treat as end of stream.
                                    self.eof = true;
                                    return Ok(false);
                                }
                                return Err(io::ErrorKind::UnexpectedEof.into());
                            }
                            continue;
                        }
                        Err(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record")),
                    };
                    let range = self.start..self.start + total;
                    self.start += total;
                    let (ct, plain) = {
                        let _ = self.opener_mut()?;
                        let RxMode::Soft(opener) = &mut self.mode else {
                            unreachable!();
                        };
                        opener
                            .open(&mut self.buf[range.clone()])
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("record: {e:?}")))?
                    };
                    let plain = range.start + plain.start..range.start + plain.end;
                    match ct {
                        CT_APPLICATION_DATA if self.vision.is_none() => {
                            if !plain.is_empty() {
                                self.chunk = Some(plain);
                                return Ok(true);
                            }
                        }
                        CT_APPLICATION_DATA => {
                            // Decode straight out of `buf`; it is moved aside
                            // (not copied) for the borrow.
                            let buf = std::mem::take(&mut self.buf);
                            let r = self.decode_into_plain(&buf[plain]);
                            self.buf = buf;
                            r?;
                            if !self.plain.is_empty() {
                                return Ok(true);
                            }
                        }
                        CT_ALERT => {
                            let alert = &self.buf[plain];
                            if alert.len() == 2 && alert[1] == 0 {
                                self.eof = true;
                                return Ok(false);
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                format!("peer alert {alert:?}"),
                            ));
                        }
                        record::CT_HANDSHAKE
                            if self.allow_server_tickets && sol::is_session_tickets(&self.buf[plain.clone()]) => {}
                        // Other post-handshake messages would require a change
                        // to the record layer (for example, KeyUpdate).
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected record type {other}"),
                            ));
                        }
                    }
                }
            }
        }
    }
    /// Reads the next chunk, and in userspace non-Vision mode opens up to
    /// `MAX_RX_BATCH` already-buffered records in place so the caller can send
    /// them with one `writev(2)` syscall.
    pub async fn read_batch(&mut self) -> io::Result<Option<RxBatch<'_>>> {
        if !self.next_chunk().await? {
            return Ok(None);
        }
        let mut ranges: [_; MAX_RX_BATCH] = std::array::from_fn(|_| 0..0);
        let Some(first) = self.chunk.clone() else {
            let mut slices = [IoSlice::new(&[]); MAX_RX_BATCH];
            slices[0] = IoSlice::new(&self.plain);
            return Ok(Some(RxBatch { slices, len: 1 }));
        };
        ranges[0] = first;
        let mut count = 1;
        if self.vision.is_none()
            && !self.eof
            && let RxMode::Soft(opener) = &mut self.mode
        {
            while count < MAX_RX_BATCH {
                let avail = &self.buf[self.start..self.end];
                let total = match record::record_len(avail) {
                    Ok(Some(total)) if total <= avail.len() => total,
                    _ => break,
                };
                let range = self.start..self.start + total;
                self.start += total;
                let (ct, plain) = opener
                    .open(&mut self.buf[range.clone()])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("record: {e:?}")))?;
                let plain = range.start + plain.start..range.start + plain.end;
                match ct {
                    CT_APPLICATION_DATA => {
                        if !plain.is_empty() {
                            ranges[count] = plain;
                            count += 1;
                        }
                    }
                    CT_ALERT => {
                        let alert = &self.buf[plain];
                        if alert.len() == 2 && alert[1] == 0 {
                            self.eof = true;
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("peer alert {alert:?}"),
                        ));
                    }
                    record::CT_HANDSHAKE
                        if self.allow_server_tickets && sol::is_session_tickets(&self.buf[plain.clone()]) => {}
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected record type {other}"),
                        ));
                    }
                }
            }
        }
        let mut slices = [IoSlice::new(&[]); MAX_RX_BATCH];
        for (dst, range) in slices.iter_mut().zip(ranges.iter()).take(count) {
            *dst = IoSlice::new(&self.buf[range.clone()]);
        }
        Ok(Some(RxBatch { slices, len: count }))
    }
}

impl PlainRead for Rx<'_> {
    async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        if self.next_chunk().await? {
            Ok(Some(match &self.chunk {
                Some(r) => &self.buf[r.clone()],
                None => &self.plain,
            }))
        } else {
            Ok(None)
        }
    }
}

thread_local! {
    // The writer owns the vector until all its records are on the socket.
    // Keep one empty allocation per worker between bursts, including when
    // many Mux or UDP sessions stay open after the burst.
    static SPARE_RECORDS: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

enum TxMode {
    /// Keys ready, userspace `Sealer` not yet constructed (avoids AES key
    /// expansion if `TLS_TX` takes over before the first write).
    Pending(DirectionKeys),
    Soft(Sealer),
    Kernel,
    Raw,
}

pub struct Tx<'a> {
    sock: &'a TcpStream,
    mode: TxMode,
    out: Vec<u8>,
    vision: Option<VisionEncoder>,
    /// VLESS response header, sent in front of the first downlink bytes.
    prefix: Option<[u8; 2]>,
    traffic: &'a RefCell<TrafficState>,
    activity: Option<&'a Activity>,
    kernel_ok: bool,
    /// While set, TX stays in userspace even if the kernel could take over
    /// (the unframed VLESS request header is written before Vision is attached).
    kernel_hold: bool,
    closed: bool,
}

impl<'a> Tx<'a> {
    pub fn new(
        sock: &'a TcpStream,
        keys: DirectionKeys,
        kernel_ok: bool,
        traffic: &'a RefCell<TrafficState>,
        activity: &'a Activity,
    ) -> io::Result<Self> {
        let kernel_ok = kernel_ok && keys.version == Version::Tls13;
        Ok(Tx {
            sock,
            mode: TxMode::Pending(keys),
            out: Vec::new(),
            vision: None,
            prefix: None,
            traffic,
            activity: Some(activity),
            kernel_ok,
            kernel_hold: false,
            closed: false,
        })
    }

    pub fn clear_activity(&mut self) {
        self.activity = None;
    }

    fn ensure_sealer(&mut self) -> io::Result<()> {
        if let TxMode::Pending(keys) = self.mode {
            let sealer = Sealer::new(keys).ok_or_else(|| io::Error::other("bad send keys"))?;
            self.mode = TxMode::Soft(sealer);
        }
        Ok(())
    }

    pub fn set_vision(&mut self, uuid: [u8; 16]) {
        self.vision = Some(VisionEncoder::new(uuid));
    }

    /// Keeps TX in userspace until `release_kernel`, so a VLESS request header
    /// sent before `set_vision` does not hand the socket to `TLS_TX` prematurely.
    #[cfg(feature = "client")]
    pub fn hold_kernel(&mut self) {
        self.kernel_hold = true;
    }

    #[cfg(feature = "client")]
    pub fn release_kernel(&mut self) {
        self.kernel_hold = false;
    }

    pub fn set_prefix(&mut self, prefix: [u8; 2]) {
        self.prefix = Some(prefix);
    }

    /// Splice-able: the outer TLS is gone (Raw) or in the kernel.
    pub fn bypasses_userspace(&self) -> bool {
        matches!(self.mode, TxMode::Raw | TxMode::Kernel)
            && self.prefix.is_none()
            && !self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed)
    }

    /// Splice and shutdown no longer need a userspace record buffer.
    pub fn release_splice_buffers(&mut self) {
        debug_assert!(self.bypasses_userspace() && self.out.is_empty());
        self.out = Vec::new();
    }

    /// Largest plaintext chunk `write_chunk` takes: Vision reshapes chunks
    /// the size of one Xray buffer (8192) at most.
    pub fn max_chunk(&self) -> usize {
        if self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed) {
            8192
        } else {
            16 * 1024
        }
    }

    /// Optimal read buffer chunk for TCP relays feeding `write_chunk`: 8 KiB
    /// while Vision is framing, 16 KiB for the single record before kernel
    /// takeover, and up to eight records in one write once userspace TLS
    /// has a full batch with more queued behind it.
    pub fn max_read_chunk(&self) -> usize {
        if self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed) {
            8192
        } else if matches!(self.mode, TxMode::Raw | TxMode::Kernel) {
            64 * 1024
        } else if self.kernel_ok {
            MAX_PLAINTEXT
        } else {
            spare::RECORDS * MAX_PLAINTEXT
        }
    }

    /// Sends what arrives on `from`, reporting to `sent` how much went out,
    /// until it ends or the caller may splice the rest. Whether it ended; the
    /// stream is closed then.
    pub async fn send_from(&mut self, from: &TcpStream, sent: impl Fn(usize)) -> io::Result<bool> {
        if self.bypasses_userspace() {
            return Ok(false);
        }
        // Empty while there is nothing to send.
        let mut buf = spare::Buffer::default();
        let mut records = 1;
        while !self.bypasses_userspace() {
            let mut waiting = pin!(turn::readable(from));
            match turn::at_once(&mut waiting).await {
                Some(ready) => ready?,
                None => {
                    if !buf.bytes.is_empty() {
                        spare::give(std::mem::take(&mut buf));
                    }
                    self.out = Vec::new();
                    waiting.await?;
                }
            }
            if buf.bytes.is_empty() {
                buf = spare::take();
            }
            let framed = self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed);
            let read = if framed || matches!(self.mode, TxMode::Kernel | TxMode::Raw) {
                from.try_read(&mut buf.bytes[..self.max_read_chunk()])
                    .map(|n| (n, 0, false))
            } else {
                self.read_records(from, &mut buf.bytes, records)
            };
            let (n, wire, more) = match read {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                read => read?,
            };
            turn::spend(n / turn::BYTES);
            // Reading into several places costs small messages more.
            records = if n < MAX_PLAINTEXT { 1 } else { spare::RECORDS };
            if n == 0 {
                spare::give(buf);
                self.close().await?;
                return Ok(true);
            }
            if wire > 0 {
                // As it goes, not at the end: the caller may be dropped with
                // several records on their way.
                let mut left = n;
                self.write_wire(&buf.bytes[..wire], more, |written| {
                    let part = left.min(written);
                    left -= part;
                    sent(part);
                })
                .await?;
                if more {
                    buf.grow(n);
                }
                self.try_kernel();
            } else {
                self.write_chunk(&buf.bytes[..n]).await?;
                sent(n);
            }
        }
        if !buf.bytes.is_empty() {
            spare::give(buf);
        }
        Ok(false)
    }

    /// Reads into the places the plaintext has in a row of up to `records`
    /// records, and seals them there: nothing is copied. Returns the bytes read,
    /// the length of the records, and whether more is already there to be read.
    fn read_records(&mut self, from: &TcpStream, buf: &mut [u8], records: usize) -> io::Result<(usize, usize, bool)> {
        self.ensure_sealer()?;
        let records = records.min(self.max_read_chunk() / MAX_PLAINTEXT);
        let TxMode::Soft(sealer) = &mut self.mode else {
            unreachable!();
        };
        let lead = sealer.lead();
        let size = sealer.overhead() + MAX_PLAINTEXT;
        let prefix = self.prefix.as_ref().map_or(&[][..], |p| p);
        buf[lead..][..prefix.len()].copy_from_slice(prefix);
        let n = if records == 1 {
            from.try_read(&mut buf[lead..][prefix.len()..MAX_PLAINTEXT])?
        } else {
            let mut taken = prefix.len();
            let records = records.min(buf.len() / size);
            let mut places: [_; spare::RECORDS] = std::array::from_fn(|_| IoSliceMut::new(&mut []));
            for (place, record) in places.iter_mut().zip(buf.chunks_exact_mut(size)).take(records) {
                *place = IoSliceMut::new(&mut record[lead..][..MAX_PLAINTEXT][std::mem::take(&mut taken)..]);
            }
            from.try_read_vectored(&mut places[..records])?
        };
        if n == 0 {
            return Ok((0, 0, false));
        }
        let mut left = self.prefix.take().map_or(0, |p| p.len()) + n;
        let mut wire = 0;
        for record in buf.chunks_exact_mut(size) {
            if left == 0 {
                break;
            }
            let len = left.min(MAX_PLAINTEXT);
            wire += sealer
                .seal_in_place(CT_APPLICATION_DATA, record, len)
                .map_err(|e| io::Error::other(format!("seal: {e:?}")))?;
            left -= len;
        }
        Ok((n, wire, n >= MAX_PLAINTEXT && crate::net::queued(from) > 0))
    }

    pub fn is_kernel(&self) -> bool {
        matches!(self.mode, TxMode::Kernel)
    }

    fn try_kernel(&mut self) {
        if !self.kernel_ok || self.kernel_hold || self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed) {
            return;
        }
        let keys = match &self.mode {
            TxMode::Pending(keys) => *keys,
            TxMode::Soft(sealer) => *sealer.keys(),
            TxMode::Kernel | TxMode::Raw => return,
        };
        match sol::install(self.sock, Direction::Tx, &keys) {
            Ok(()) => {
                crate::log!(3, "ktls_tx_installed", seq = keys.seq);
                self.mode = TxMode::Kernel;
                self.out = Vec::new();
                self.vision = None;
            }
            Err(e) => {
                crate::log!(1, "ktls_tx_install_failed", error = e);
                self.kernel_ok = false;
            }
        }
    }

    /// Moves into the kernel now if allowed (for sessions that start
    /// unframed). Returns whether this direction is in the kernel.
    pub fn kernel_now(&mut self) -> bool {
        self.try_kernel();
        self.is_kernel()
    }

    fn seal_records(&mut self, prefix: &[u8], data: &[u8]) -> io::Result<()> {
        self.ensure_sealer()?;
        let TxMode::Soft(sealer) = &mut self.mode else {
            self.out.extend_from_slice(prefix);
            self.out.extend_from_slice(data);
            return Ok(());
        };
        let total = prefix.len() + data.len();
        let records = total.div_ceil(MAX_PLAINTEXT).max(1);
        if self.out.capacity() == 0 {
            self.out = SPARE_RECORDS.take();
        }
        self.out.reserve(total + records * 32);
        let rest = if !prefix.is_empty() {
            let take = data.len().min(MAX_PLAINTEXT - prefix.len());
            sealer
                .seal_prefixed(CT_APPLICATION_DATA, prefix, &data[..take], 0, &mut self.out)
                .map_err(|e| io::Error::other(format!("seal: {e:?}")))?;
            &data[take..]
        } else {
            data
        };
        for piece in rest.chunks(MAX_PLAINTEXT) {
            sealer
                .seal(CT_APPLICATION_DATA, piece, 0, &mut self.out)
                .map_err(|e| io::Error::other(format!("seal: {e:?}")))?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            self.write_wire(&self.out, false, |_| {}).await?;
            self.out.clear();
            // Vision framing appends directly into its own output.
            if self.vision.is_none() && self.out.capacity() <= 4 * MAX_PLAINTEXT {
                SPARE_RECORDS.set(std::mem::take(&mut self.out));
            }
        }
        Ok(())
    }

    async fn write_wire(&self, data: &[u8], more: bool, mut sent: impl FnMut(usize)) -> io::Result<()> {
        write_parts(self.sock, &mut [IoSlice::new(data)], more, |n| {
            sent(n as usize);
            if let Some(a) = self.activity {
                a.touch();
            }
        })
        .await
    }

    /// Writes the pending response header alone (Mux/UDP sessions whose
    /// destination may stay silent while the client waits for it).
    pub async fn flush_prefix(&mut self) -> io::Result<()> {
        let Some(prefix) = self.prefix.take() else {
            return Ok(());
        };
        if self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed) {
            self.ensure_sealer()?;
            let TxMode::Soft(sealer) = &mut self.mode else {
                return Err(io::Error::other("vision framing outside userspace TLS"));
            };
            let out = &mut self.out;
            let enc = self.vision.as_mut().expect("checked above");
            enc.encode_empty_frame(false, Some(&prefix[..]), |payload| {
                sealer
                    .seal(CT_APPLICATION_DATA, payload, 0, out)
                    .map_err(|e| io::Error::other(format!("seal: {e:?}")))
            })?;
            return self.flush().await;
        }
        if matches!(self.mode, TxMode::Kernel | TxMode::Raw) {
            let activity = self.activity;
            write_all_counted(self.sock, &prefix, |_| {
                if let Some(a) = activity {
                    a.touch();
                }
            })
            .await?;
        } else {
            self.seal_records(&prefix, &[])?;
            self.flush().await?;
        }
        Ok(())
    }

    /// Writes bytes the destination produced while this direction is still
    /// handled in userspace.
    async fn write_inner(&mut self, data: &[u8]) -> io::Result<()> {
        if self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed) {
            let prefix = self.prefix.take();
            self.ensure_sealer()?;
            let TxMode::Soft(sealer) = &mut self.mode else {
                return Err(io::Error::other("vision framing outside userspace TLS"));
            };
            let out = &mut self.out;
            let enc = self.vision.as_mut().expect("checked above");
            let mode = enc
                .encode_chunk_with(
                    data,
                    &mut self.traffic.borrow_mut(),
                    prefix.as_ref().map(|p| &p[..]),
                    |payload| {
                        sealer
                            .seal(CT_APPLICATION_DATA, payload, 0, out)
                            .map_err(|e| io::Error::other(format!("seal: {e:?}")))
                    },
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("vision: {e:?}")))??;
            self.flush().await?;
            match mode {
                VisionMode::Direct => {
                    self.mode = TxMode::Raw;
                    self.out = Vec::new();
                    self.vision = None;
                }
                VisionMode::Plain => {
                    self.vision = None;
                    self.try_kernel();
                }
                VisionMode::Framed => {}
            }
            return Ok(());
        }
        if matches!(self.mode, TxMode::Kernel | TxMode::Raw) {
            let activity = self.activity;
            if let Some(prefix) = self.prefix.take() {
                write_pair_counted(self.sock, &prefix, data, |_| {
                    if let Some(a) = activity {
                        a.touch();
                    }
                })
                .await?;
            } else {
                write_all_counted(self.sock, data, |_| {
                    if let Some(a) = activity {
                        a.touch();
                    }
                })
                .await?;
            }
            return Ok(());
        }
        if let Some(prefix) = self.prefix.take() {
            self.seal_records(&prefix, data)?;
        } else {
            self.seal_records(&[], data)?;
        }
        self.flush().await?;
        // Unframed from here on (no Vision, or Vision ended): the kernel can
        // take over the next record. A no-op once it already has.
        self.try_kernel();
        Ok(())
    }

    /// Writes `prefix || data` in one record (or vectored write when in kernel/raw
    /// mode), avoiding an extra packet when initial payload is already buffered.
    #[cfg(feature = "client")]
    pub async fn write_prefixed(&mut self, prefix: &[u8], data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return self.write_chunk(prefix).await;
        }
        if self.vision.is_some() || self.prefix.is_some() {
            self.write_chunk(prefix).await?;
            return self.write_chunk(data).await;
        }
        if matches!(self.mode, TxMode::Kernel | TxMode::Raw) {
            let activity = self.activity;
            write_pair_counted(self.sock, prefix, data, |_| {
                if let Some(a) = activity {
                    a.touch();
                }
            })
            .await?;
            return Ok(());
        }
        self.seal_records(prefix, data)?;
        self.flush().await?;
        self.try_kernel();
        Ok(())
    }
}

impl PlainWrite for Tx<'_> {
    fn max_chunk(&self) -> usize {
        Tx::max_chunk(self)
    }

    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.write_inner(data).await
    }

    async fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // Flush any unsent VLESS response header (e.g., destination closed
        // after 0 bytes, or Vision+Mux ended before sending downlink data).
        if let Some(prefix) = self.prefix.take() {
            if self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed) {
                self.ensure_sealer()?;
                let TxMode::Soft(sealer) = &mut self.mode else {
                    return Err(io::Error::other("vision framing outside userspace TLS"));
                };
                let out = &mut self.out;
                let enc = self.vision.as_mut().expect("checked above");
                enc.encode_empty_frame(true, Some(&prefix[..]), |payload| {
                    sealer
                        .seal(CT_APPLICATION_DATA, payload, 0, out)
                        .map_err(|e| io::Error::other(format!("seal: {e:?}")))
                })?;
            } else if matches!(self.mode, TxMode::Kernel | TxMode::Raw) {
                let activity = self.activity;
                write_all_counted(self.sock, &prefix, |_| {
                    if let Some(a) = activity {
                        a.touch();
                    }
                })
                .await?;
            } else {
                self.seal_records(&prefix, &[])?;
            }
        }
        match self.mode {
            TxMode::Pending(_) | TxMode::Soft(_) => {
                self.ensure_sealer()?;
                let TxMode::Soft(sealer) = &mut self.mode else {
                    unreachable!();
                };
                sealer
                    .seal(CT_ALERT, &[1, 0], 0, &mut self.out)
                    .map_err(|e| io::Error::other(format!("seal: {e:?}")))?;
                // The FIN below follows at once and takes the alert along.
                self.write_wire(&self.out, true, |_| {}).await?;
                self.out.clear();
            }
            TxMode::Kernel => sol::send_close_notify(self.sock).await?,
            TxMode::Raw => {}
        }
        shutdown_write(self.sock);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;
    use crate::crypto::Hash;
    use crate::tls::record::Aead;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpSocket};
    use tokio::time::timeout;

    use crate::util::fairness;

    fn keys() -> DirectionKeys {
        DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[7u8; 32])
    }

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (a, b) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        (a, b.0)
    }

    async fn read_soon(sock: &TcpStream, buf: &mut [u8]) -> usize {
        timeout(Duration::from_secs(5), read_some(sock, buf))
            .await
            .expect("no wakeup")
            .unwrap()
    }

    #[tokio::test]
    async fn normal_data_after_an_urgent_byte_is_still_readable() {
        let (a, mut b) = socket_pair().await;
        b.write_all(b"one").await.unwrap();
        // SAFETY: b is a live socket and the urgent byte is valid for one read.
        let n = unsafe { libc::send(b.as_raw_fd(), b"!".as_ptr().cast(), 1, libc::MSG_OOB) };
        assert_eq!(n, 1);
        b.write_all(b"two").await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut buf = [0; 64];
        let n = read_soon(&a, &mut buf).await;
        assert_eq!(&buf[..n], b"one");
        let n = timeout(Duration::from_secs(1), read_some(&a, &mut buf))
            .await
            .expect("ordinary data beyond the urgent byte is already queued")
            .unwrap();
        assert_eq!(&buf[..n], b"two");
    }

    fn records(count: usize, len: usize) -> Vec<u8> {
        let mut sealer = Sealer::new(keys()).unwrap();
        let mut wire = Vec::new();
        for i in 0..count {
            sealer
                .seal(CT_APPLICATION_DATA, &vec![i as u8; len], 0, &mut wire)
                .unwrap();
        }
        wire
    }

    #[tokio::test]
    async fn read_batch_opens_every_buffered_record_up_to_the_limit() {
        let (sock, _peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), records(40, 10), false, &traffic, &activity).unwrap();
        let mut seen = Vec::new();
        for expected in [16, 16, 8] {
            let batch = rx.read_batch().await.unwrap().unwrap();
            assert_eq!(batch.as_slices().len(), expected);
            for s in batch.as_slices() {
                assert!(s.len() == 10 && s.iter().all(|b| *b == s[0]));
                seen.push(s[0]);
            }
        }
        assert_eq!(seen, (0..40).collect::<Vec<u8>>());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_closing_alert_and_the_fin_share_a_packet() {
        let sent = |sock: &TcpStream| crate::net::tests::tcp_info(sock, 136);
        // A thread held up for 200 ms between the two would send them apart.
        let mut packets = Vec::new();
        for _ in 0..3 {
            let (out, mut peer) = socket_pair().await;
            out.set_nodelay(true).unwrap();
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut tx = Tx::new(&out, keys(), false, &traffic, &activity).unwrap();
            let before = sent(&out);
            tx.close().await.unwrap();
            let mut wire = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire)
                .await
                .unwrap();
            assert_eq!(wire.len(), record::HEADER_LEN + 2 + 1 + 16);
            packets.push(sent(&out) - before);
        }
        assert!(packets.contains(&1), "{packets:?}");
    }

    #[tokio::test]
    async fn a_batch_keeps_the_partial_record_and_stops_at_close_notify() {
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut sealer = Sealer::new(keys()).unwrap();
        let mut wire = Vec::new();
        sealer.seal(CT_APPLICATION_DATA, b"first", 0, &mut wire).unwrap();
        let split = wire.len() + record::HEADER_LEN + 1;
        sealer.seal(CT_APPLICATION_DATA, b"next", 3, &mut wire).unwrap();
        sealer.seal(CT_APPLICATION_DATA, b"", 0, &mut wire).unwrap();
        sealer.seal(CT_APPLICATION_DATA, b"last", 0, &mut wire).unwrap();
        sealer.seal(CT_ALERT, &[1, 0], 0, &mut wire).unwrap();
        sealer.seal(CT_APPLICATION_DATA, b"ignored", 0, &mut wire).unwrap();
        let tail = wire.split_off(split);
        let mut rx = Rx::new(&sock, keys(), wire, false, &traffic, &activity).unwrap();
        let first = rx.read_batch().await.unwrap().unwrap();
        assert_eq!(first.as_slices().len(), 1);
        assert_eq!(&first.as_slices()[0][..], b"first");
        peer.write_all(&tail).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut got = Vec::new();
        while let Some(batch) = rx.read_batch().await.unwrap() {
            got.extend(batch.as_slices().iter().map(|part| part.to_vec()));
        }
        assert_eq!(got, [b"next".to_vec(), b"last".to_vec()]);
    }

    #[tokio::test]
    async fn a_bulk_stream_arrives_intact_in_large_batches() {
        let (sock, mut peer) = socket_pair().await;
        let (count, len) = (256, MAX_PLAINTEXT);
        let wire = records(count, len);
        let send = tokio::spawn(async move {
            peer.write_all(&wire).await.unwrap();
            peer
        });
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
        // Reads what `writev` with one entry per record passes on.
        let (out, mut sink) = socket_pair().await;
        let forward = async {
            let (mut done, mut largest) = (0, 0);
            while done < count * len {
                let batch = rx.read_batch().await.unwrap().unwrap();
                largest = largest.max(batch.as_slices().len());
                done += batch.as_slices().iter().map(|s| s.len()).sum::<usize>();
                batch.write_to(&out, |_| {}).await.unwrap();
            }
            largest
        };
        let mut got = vec![0; count * len];
        let (largest, _) = tokio::join!(forward, async {
            tokio::io::AsyncReadExt::read_exact(&mut sink, &mut got).await.unwrap()
        });
        assert!(
            got.chunks(len)
                .enumerate()
                .all(|(i, c)| c.iter().all(|b| *b == i as u8))
        );
        assert!(largest > 4, "largest batch: {largest}");
        drop(send.await.unwrap());
    }

    /// Threads that keep both ends of a relay busy: one sends `wire`, one
    /// takes whatever comes.
    fn busy_ends(source: TcpStream, wire: Vec<u8>, sink: TcpStream) {
        let blocking = |sock: TcpStream| {
            let sock = sock.into_std().unwrap();
            sock.set_nonblocking(false).unwrap();
            sock
        };
        let (mut source, mut sink) = (blocking(source), blocking(sink));
        std::thread::spawn(move || std::io::Write::write_all(&mut source, &wire));
        std::thread::spawn(move || std::io::copy(&mut sink, &mut std::io::sink()));
    }

    const BUSY: usize = 64 * 1024 * 1024;
    /// Most a connection may move before the others get their turn.
    const TURN: usize = 1024 * 1024;

    #[tokio::test]
    async fn a_busy_download_lets_others_run() {
        let ((from, source), (sock, sink)) = (socket_pair().await, socket_pair().await);
        busy_ends(source, vec![7; BUSY], sink);
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
        let sent = Rc::new(Cell::new(0));
        let count = Rc::clone(&sent);
        let work = async { tx.send_from(&from, |n| count.set(count.get() + n)).await.unwrap() };
        let longest = fairness::longest(Rc::clone(&sent), work).await;
        assert_eq!(sent.get(), BUSY);
        assert!(longest <= TURN, "{longest} bytes in one turn");
    }

    #[tokio::test]
    async fn only_an_empty_flushed_record_buffer_can_be_reused() {
        let ((sock, _peer), (other, _other_peer)) = (socket_pair().await, socket_pair().await);
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut first = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
        let mut second = Tx::new(&other, keys(), false, &traffic, &activity).unwrap();
        first.seal_records(b"", &[19; 8192]).unwrap();
        let ptr = first.out.as_ptr();
        let original = first.out.clone();
        second.seal_records(b"", b"second").unwrap();
        assert_ne!(ptr, second.out.as_ptr());
        assert_eq!(first.out, original);
        drop(second);
        assert!(SPARE_RECORDS.take().is_empty());
        first.flush().await.unwrap();
        assert_eq!(first.out.capacity(), 0);
        first.seal_records(b"", b"third").unwrap();
        assert_eq!(ptr, first.out.as_ptr());
        assert!(first.out.len() < 128);
        first.out.reserve(4 * MAX_PLAINTEXT + 1);
        first.flush().await.unwrap();
        assert_eq!(SPARE_RECORDS.take().capacity(), 0);
    }

    #[tokio::test]
    async fn a_busy_upload_lets_others_run() {
        let ((sock, source), (out, sink)) = (socket_pair().await, socket_pair().await);
        let total = BUSY / MAX_PLAINTEXT * MAX_PLAINTEXT;
        busy_ends(source, records(BUSY / MAX_PLAINTEXT, MAX_PLAINTEXT), sink);
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
        let sent = Rc::new(Cell::new(0));
        let count = Rc::clone(&sent);
        let work = async {
            while count.get() < total {
                let batch = rx.read_batch().await.unwrap().unwrap();
                let add = |n| count.set(count.get() + n as usize);
                batch.write_to(&out, add).await.unwrap();
            }
        };
        let longest = fairness::longest(Rc::clone(&sent), work).await;
        assert!(longest <= TURN, "{longest} bytes in one turn");
    }

    /// Runs `idle` with the clock paused for two seconds of silence.
    async fn two_quiet_seconds(idle: impl Future) {
        tokio::time::pause();
        assert!(timeout(Duration::from_secs(2), idle).await.is_err());
        tokio::time::resume();
    }

    #[tokio::test(start_paused = true)]
    async fn bulk_pool_expires_only_unused_batches_and_rearms() {
        let tick = || tokio::time::sleep(IDLE + Duration::from_millis(10));
        FREE_BULK.with_borrow_mut(|pool| {
            for _ in 0..BULK_SPARES {
                pool.give(vec![0; SOFT_BUF]);
            }
        });
        tick().await;
        let used = FREE_BULK.with_borrow_mut(|pool| {
            assert_eq!(pool.free.len(), BULK_SPARES);
            let buf = pool.take().unwrap();
            let ptr = buf.as_ptr();
            pool.give(buf);
            ptr
        });
        tick().await;
        FREE_BULK.with_borrow(|pool| {
            assert_eq!(pool.free.len(), 1);
            assert_eq!(pool.free[0].as_ptr(), used);
        });
        tick().await;
        FREE_BULK.with_borrow_mut(|pool| {
            assert!(pool.free.is_empty() && pool.cold.is_none());
            pool.give(vec![0; SOFT_BUF]);
        });
        tick().await;
        tick().await;
        FREE_BULK.with_borrow(|pool| assert!(pool.free.is_empty() && pool.cold.is_none()));
    }

    #[tokio::test]
    async fn records_of_a_stream_that_rests_all_arrive() {
        use crate::arrivals::tests::{rests, trickle};

        for kernel_ok in [false, true] {
            let wire = records(64, MAX_PLAINTEXT);
            let (sock, mut peer) = socket_pair().await;
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut rx = Rx::new(&sock, keys(), Vec::new(), kernel_ok, &traffic, &activity).unwrap();
            rx.hold_kernel();
            let sent = Cell::new(0);
            rx.arrivals = Arrivals::steady(&sent);
            let mut rested = false;
            tokio::join!(trickle(&mut peer, &wire), async {
                for i in 0..64 {
                    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![i; MAX_PLAINTEXT]);
                    rested |= rests(&sock);
                }
            });
            // A read for the kernel ends where the record does.
            assert_eq!(rested, !kernel_ok);
            drop(peer);
            assert!(rx.read_chunk().await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn drained_bulk_buffers_leave_early_and_cancel_safely() {
        // Start at a record boundary without any prior readiness in Tokio.
        let wire = records(4, MAX_PLAINTEXT);
        let len = wire.len() / 4;
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), wire[..len].to_vec(), false, &traffic, &activity).unwrap();
        rx.bulk = BulkRead::acquire();
        rx.buf.reserve_exact(SOFT_BUF - rx.buf.len());
        rx.buf.resize(SOFT_BUF, 0);
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![0; MAX_PLAINTEXT]);

        let batch = rx.buf.as_ptr();
        let (read, ()) = tokio::join!(biased; rx.read_chunk(), async {
            assert_eq!(BULK_IN_USE.get(), 0);
            assert_eq!(FREE_BULK.with_borrow(|pool| pool.free.last().unwrap().as_ptr()), batch);
            peer.write_all(&wire[len..2 * len]).await.unwrap();
        });
        assert_eq!(read.unwrap().unwrap(), vec![1; MAX_PLAINTEXT]);
        assert_eq!(rx.buf.as_ptr(), batch);
        assert_eq!(BULK_IN_USE.get(), 1);

        tokio::time::pause();
        assert!(timeout(Duration::from_millis(250), rx.read_batch()).await.is_err());
        assert_eq!((rx.start, rx.end, rx.buf.capacity()), (0, 0, 0));
        assert_eq!(BULK_IN_USE.get(), 0);
        assert_eq!(FREE_BULK.with_borrow(|pool| pool.free.len()), 1);
        tokio::time::resume();

        // A new reader can take over after cancellation. Incomplete records
        // must remain private even when there are other bulk streams.
        peer.write_all(&wire[2 * len..3 * len + 3]).await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![2; MAX_PLAINTEXT]);
        tokio::time::pause();
        assert!(timeout(Duration::from_millis(250), rx.read_chunk()).await.is_err());
        tokio::time::resume();
        assert_eq!(&rx.buf[rx.start..rx.end], &wire[3 * len..3 * len + 3]);
        peer.write_all(&wire[3 * len + 3..]).await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![3; MAX_PLAINTEXT]);
    }

    #[tokio::test]
    async fn bulk_reads_grow_without_reserving_past_the_batch_limit() {
        let (sock, _peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
        rx.buf.resize(RX_BUF_INIT, 0);
        while rx.buf.len() < SOFT_BUF {
            let remaining = rx.buf.len() - rx.end;
            assert!(remaining > 0);
            rx.filled(remaining);
            assert!(rx.buf.capacity() <= SOFT_BUF);
        }
        assert_eq!(rx.buf.len(), SOFT_BUF);
    }

    #[tokio::test]
    async fn a_full_worker_still_finishes_padded_records() {
        let mut busy: Vec<_> = (0..BULK_READERS).map(|_| BulkRead::acquire().unwrap()).collect();
        assert!(BulkRead::acquire().is_none());
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
        rx.buf = vec![0; MAX_PLAINTEXT];
        let mut sealer = Sealer::new(keys()).unwrap();
        let mut wire = Vec::new();
        for i in 0..3 {
            let pad = MAX_RECORD - MAX_PLAINTEXT - sealer.overhead();
            sealer
                .seal(CT_APPLICATION_DATA, &vec![i; MAX_PLAINTEXT], pad, &mut wire)
                .unwrap();
        }
        for (i, record) in wire.as_chunks::<MAX_RECORD>().0.iter().take(2).enumerate() {
            peer.write_all(record).await.unwrap();
            assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![i as u8; MAX_PLAINTEXT]);
            assert!(rx.bulk.is_none());
            assert_eq!(rx.buf.len(), MAX_RECORD);
            assert_eq!(rx.buf.capacity(), MAX_RECORD);
        }
        drop(busy.pop());
        peer.write_all(&wire[2 * MAX_RECORD..]).await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![2; MAX_PLAINTEXT]);
        assert!(rx.bulk.is_some());
        assert!(BulkRead::acquire().is_none());
        drop(rx);
        assert!(BulkRead::acquire().is_some());
    }

    #[tokio::test]
    async fn a_long_record_header_is_checked_by_the_opener() {
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        // The generic record parser also accepts the larger TLS 1.2 bound.
        let len = record::MAX_CIPHERTEXT + 1;
        let mut header = vec![CT_APPLICATION_DATA, 3, 3];
        header.extend_from_slice(&(len as u16).to_be_bytes());
        let mut rx = Rx::new(&sock, keys(), header, false, &traffic, &activity).unwrap();
        peer.write_all(&vec![0; len]).await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn large_reads_keep_record_boundaries_with_padding_and_short_tails() {
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
        let mut sealer = Sealer::new(keys()).unwrap();
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        let max_pad = record::HEADER_LEN + record::MAX_CIPHERTEXT - sealer.overhead() - MAX_PLAINTEXT;
        for i in 0..96_u8 {
            let n = if i % 19 == 0 { 27 } else { MAX_PLAINTEXT };
            let pad = if i % 3 == 0 { max_pad } else { 0 };
            let data = vec![i; n];
            sealer.seal(CT_APPLICATION_DATA, &data, pad, &mut wire).unwrap();
            expected.push(data);
        }
        let send = tokio::spawn(async move {
            for part in wire.chunks(97 * 1024) {
                peer.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let mut left = expected.iter();
        while let Some(batch) = rx.read_batch().await.unwrap() {
            for data in batch.as_slices() {
                assert_eq!(&data[..], left.next().unwrap().as_slice());
            }
        }
        assert!(left.next().is_none());
        send.await.unwrap();
    }

    #[tokio::test]
    async fn an_idle_partial_record_keeps_only_its_own_bytes() {
        let wire = records(2, MAX_PLAINTEXT);
        let first = wire.len() / 2;
        for kernel_ok in [false, true] {
            for fragment in [1, 4, 5, 5000, first - 1] {
                let (sock, mut peer) = socket_pair().await;
                let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
                let split = first + fragment;
                let mut rx = Rx::new(&sock, keys(), wire[..split].to_vec(), kernel_ok, &traffic, &activity).unwrap();
                rx.hold_kernel();
                rx.buf.resize(RX_BUF, 0);
                assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![0; MAX_PLAINTEXT]);
                two_quiet_seconds(rx.read_chunk()).await;
                assert!(
                    rx.buf.capacity() <= record::HEADER_LEN + record::MAX_CIPHERTEXT,
                    "fragment {fragment} held {} bytes",
                    rx.buf.capacity()
                );
                assert_eq!(&rx.buf[rx.start..rx.end], &wire[first..split]);
                peer.write_all(&wire[split..]).await.unwrap();
                assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![1; MAX_PLAINTEXT]);
            }
        }
    }

    #[tokio::test]
    async fn a_waiting_receiver_holds_no_buffer() {
        async fn waits(rx: &mut Rx<'_>) {
            assert!(timeout(Duration::from_millis(20), rx.read_chunk()).await.is_err());
            assert_eq!(rx.buf.capacity(), 0);
        }
        let wire = records(2, 1000);
        for mode in [None, Some(RxMode::Raw), Some(RxMode::Kernel)] {
            let (sock, mut peer) = socket_pair().await;
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
            let (soft, kernel) = (mode.is_none(), matches!(mode, Some(RxMode::Kernel)));
            if let Some(mode) = mode {
                rx.mode = mode;
            }
            waits(&mut rx).await;
            // Without TLS_RX on the socket there is nothing to read this way.
            if kernel {
                continue;
            }
            for (i, record) in wire.chunks(wire.len() / 2).enumerate() {
                peer.write_all(record).await.unwrap();
                let expected = if soft { vec![i as u8; 1000] } else { record.to_vec() };
                let mut got = Vec::new();
                while got.len() < expected.len() {
                    got.extend_from_slice(rx.read_chunk().await.unwrap().unwrap());
                }
                assert_eq!(got, expected);
                waits(&mut rx).await;
            }
        }
    }

    #[tokio::test]
    async fn waiting_receivers_leave_their_small_buffer_to_others() {
        for mode in [None, Some(RxMode::Raw)] {
            let ((a, mut to_a), (b, mut to_b)) = (socket_pair().await, socket_pair().await);
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let new = |sock| Rx::new(sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
            let (mut a, mut b) = (new(&a), new(&b));
            if mode.is_some() {
                (a.mode, b.mode) = (RxMode::Raw, RxMode::Raw);
            }
            for round in 0..2 {
                for (rx, peer) in [(&mut a, &mut to_a), (&mut b, &mut to_b)] {
                    peer.write_all(&records(round + 1, 100)[round * 122..]).await.unwrap();
                    assert!(rx.read_chunk().await.unwrap().is_some());
                    assert_eq!(spare::count_small(), 0);
                    assert!(timeout(Duration::from_millis(5), rx.read_chunk()).await.is_err());
                    assert_eq!(spare::count_small(), 1);
                }
            }
            drop(spare::take_small());
        }
    }

    #[test]
    fn only_small_buffers_are_kept_as_such() {
        spare::give_small(vec![0; 2 * spare::SMALL]);
        spare::give_small(Vec::with_capacity(spare::SMALL));
        assert_eq!(spare::count_small(), 0);
    }

    /// The first record comes with the handshake, so that the socket was never
    /// found readable when the wait is cancelled.
    #[tokio::test]
    async fn a_cancelled_wait_leaves_the_receiver_usable() {
        let wire = records(2, 1000);
        let (first, second) = wire.split_at(wire.len() / 2);
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), first.to_vec(), false, &traffic, &activity).unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), [0; 1000]);
        for _ in 0..2 {
            assert!(timeout(Duration::from_millis(20), rx.read_batch()).await.is_err());
        }
        peer.write_all(second).await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), [1; 1000]);
    }

    #[tokio::test]
    async fn a_receiver_takes_its_turn_in_every_mode() {
        for mode in [None, Some(RxMode::Raw), Some(RxMode::Kernel)] {
            let (sock, mut peer) = socket_pair().await;
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
            if let Some(mode) = mode {
                rx.mode = mode;
            }
            peer.write_all(&records(1, 1000)).await.unwrap();
            sock.readable().await.unwrap();
            assert!(fairness::ends_with_the_budget(rx.read_chunk()).await);
        }
    }

    #[tokio::test]
    async fn an_idle_receiver_gives_its_grown_buffer_back() {
        let (sock, mut peer) = socket_pair().await;
        let len = MAX_PLAINTEXT;
        let wire = records(128, len);
        let send = tokio::spawn(async move {
            peer.write_all(&wire).await.unwrap();
            peer
        });
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity).unwrap();
        for _ in 0..127 {
            rx.read_chunk().await.unwrap().unwrap();
        }
        assert!(rx.buf.len() > RX_BUF_INIT);
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![127; len]);
        two_quiet_seconds(rx.read_chunk()).await;
        assert_eq!(rx.buf.capacity(), 0);
        // The next transfer finds a working stream.
        let mut peer = send.await.unwrap();
        let mut next = keys();
        next.seq = 128;
        let mut sealer = Sealer::new(next).unwrap();
        let mut wire = Vec::new();
        for i in 0..64 {
            sealer.seal(CT_APPLICATION_DATA, &vec![i; len], 0, &mut wire).unwrap();
        }
        let send = tokio::spawn(async move { peer.write_all(&wire).await });
        for i in 0..64 {
            assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![i; len]);
        }
        send.await.unwrap().unwrap();
    }

    /// Everything `wire` carries, and the plaintext length of each record.
    fn opened(mut wire: Vec<u8>) -> (Vec<u8>, Vec<usize>) {
        let (mut opener, mut data, mut lens) = (Opener::new(keys()).unwrap(), Vec::new(), Vec::new());
        let mut rest = &mut wire[..];
        while let Some(len) = record::record_len(rest).unwrap() {
            let (record, next) = rest.split_at_mut(len);
            let (ct, plain) = opener.open(record).unwrap();
            if ct == CT_APPLICATION_DATA {
                data.extend_from_slice(&record[plain.clone()]);
                lens.push(plain.len());
            }
            rest = next;
        }
        (data, lens)
    }

    #[tokio::test]
    async fn a_download_arrives_whole() {
        let data: Vec<u8> = (0..1_000_003_u32).map(|i| (i % 251) as u8).collect();
        for prefix in [&[][..], &[0; 2]] {
            let ((from, mut origin), (sock, mut peer)) = (socket_pair().await, socket_pair().await);
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
            if let Ok(prefix) = prefix.try_into() {
                tx.set_prefix(prefix);
            }
            let sent = Cell::new(0);
            let mut wire = Vec::new();
            let transfer = async {
                tokio::join!(
                    tx.send_from(&from, |n| sent.set(sent.get() + n)),
                    async {
                        origin.write_all(&data).await.unwrap();
                        drop(origin);
                    },
                    tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire),
                )
            };
            let (ended, ..) = timeout(Duration::from_secs(10), transfer).await.unwrap();
            assert!(ended.unwrap());
            assert_eq!(sent.get(), data.len());
            assert!(opened(wire).0 == [prefix, &data].concat());
        }
    }

    /// A connection whose buffer sizes do not depend on the system's defaults.
    async fn tuned_pair(ours: impl Fn(&TcpSocket), theirs: impl Fn(&TcpSocket)) -> (TcpStream, TcpStream) {
        let (sock, listener) = (TcpSocket::new_v4().unwrap(), TcpSocket::new_v4().unwrap());
        ours(&sock);
        theirs(&listener);
        listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listener.listen(1).unwrap();
        let sock = sock.connect(listener.local_addr().unwrap()).await.unwrap();
        (sock, listener.accept().await.unwrap().0)
    }

    /// A socket with all of `data` in its receive buffer, and its peer.
    async fn holding(data: &[u8]) -> (TcpStream, TcpStream) {
        let room = 2 * data.len() as u32;
        let (sock, mut peer) = tuned_pair(|s| s.set_recv_buffer_size(room).unwrap(), |_| {}).await;
        peer.write_all(data).await.unwrap();
        let mut buf = vec![0; data.len()];
        let all_there = async {
            while sock.peek(&mut buf).await.unwrap() < data.len() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(Duration::from_secs(5), all_there).await.unwrap();
        (sock, peer)
    }

    /// What `sock` still keeps back of what was written to it.
    #[cfg(target_os = "linux")]
    fn unsent(sock: &TcpStream) -> usize {
        let mut n = 0_i32;
        // SAFETY: `SIOCOUTQNSD` writes one int.
        assert_eq!(unsafe { libc::ioctl(sock.as_raw_fd(), 0x894B, &raw mut n) }, 0);
        n as usize
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_full_read_waits_for_what_is_queued_behind_it() {
        for (queued, kept) in [(0, &[false][..]), (10, &[true, false])] {
            let (from, _origin) = holding(&vec![1; MAX_PLAINTEXT + queued]).await;
            let (sock, _peer) = socket_pair().await;
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
            let keeps = RefCell::new(Vec::new());
            let sending = tx.send_from(&from, |_| keeps.borrow_mut().push(unsent(&sock) > 0));
            assert!(timeout(Duration::from_millis(50), sending).await.is_err());
            assert_eq!(*keeps.borrow(), kept, "{queued}");
        }
    }

    #[tokio::test]
    async fn one_read_fills_records_from_the_first_on() {
        let data: Vec<u8> = (0..MAX_PLAINTEXT + 100).map(|i| (i % 251) as u8).collect();
        for prefix in [&[][..], &[0; 2]] {
            let ((sock, _peer), (from, _origin)) = (socket_pair().await, holding(&data).await);
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
            if let Ok(prefix) = prefix.try_into() {
                tx.set_prefix(prefix);
            }
            let mut buf = spare::take();
            let (n, wire, _) = tx.read_records(&from, &mut buf.bytes, spare::RECORDS).unwrap();
            assert_eq!(n, data.len());
            let (got, lens) = opened(buf.bytes[..wire].to_vec());
            assert!(got == [prefix, &data].concat());
            assert_eq!(lens, [MAX_PLAINTEXT, 100 + prefix.len()]);
        }
    }

    #[tokio::test]
    async fn the_record_count_respects_both_buffer_sizes_and_the_response_prefix() {
        let data: Vec<_> = (0..spare::RECORDS * MAX_PLAINTEXT).map(|i| (i % 251) as u8).collect();
        for large in [false, true] {
            let ((sock, _peer), (from, _origin)) = (socket_pair().await, holding(&data).await);
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
            let prefix = [1, 0];
            tx.set_prefix(prefix);
            let mut buf = spare::take();
            if large {
                buf.grow(data.len());
            }
            let records = if large { spare::RECORDS } else { 4 };
            let (n, wire, more) = tx.read_records(&from, &mut buf.bytes, spare::RECORDS).unwrap();
            assert_eq!(n + prefix.len(), records * MAX_PLAINTEXT);
            assert!(more);
            let (got, sizes) = opened(buf.bytes[..wire].to_vec());
            assert_eq!(sizes, vec![MAX_PLAINTEXT; records]);
            assert_eq!(got[..2], prefix);
            assert_eq!(got[2..], data[..n]);
        }
    }

    #[tokio::test]
    async fn reads_go_past_one_record_once_one_is_filled() {
        let data = vec![1; 3 * MAX_PLAINTEXT];
        let (from, mut origin) = holding(&data).await;
        // What is read at once is also written at once.
        let room = 2 * data.len() as u32;
        let (sock, peer) = tuned_pair(|s| s.set_send_buffer_size(room).unwrap(), |_| {}).await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
        let reads = RefCell::new(Vec::new());
        let mut sending = pin!(tx.send_from(&from, |n| reads.borrow_mut().push(n)));
        let drain = tokio::spawn(async move { tokio::io::copy(&mut { peer }, &mut tokio::io::sink()).await });
        let short = async {
            while reads.borrow().iter().sum::<usize>() < data.len() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            origin.write_all(&[1; 10]).await.unwrap();
            while reads.borrow().last() != Some(&10) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            r = &mut sending => panic!("ended early: {r:?}"),
            r = timeout(Duration::from_secs(5), short) => r.unwrap(),
        }
        assert_eq!(*reads.borrow(), [MAX_PLAINTEXT, 2 * MAX_PLAINTEXT, 10]);
        drain.abort();
    }

    #[tokio::test]
    async fn cancelling_a_forwarded_batch_counts_every_byte_accepted_by_the_socket() {
        use tokio::io::AsyncReadExt;

        // Far more than the buffers in between: macOS loopback keeps larger
        // ones than asked for, and took a batch of single records whole.
        const PART: usize = 16 * MAX_PLAINTEXT;
        let (out, mut sink) = tuned_pair(
            |s| s.set_send_buffer_size(4096).unwrap(),
            |s| s.set_recv_buffer_size(4096).unwrap(),
        )
        .await;
        let data: Vec<_> = (0..MAX_RX_BATCH * PART).map(|i| (i % 251) as u8).collect();
        let batch = RxBatch {
            slices: std::array::from_fn(|i| IoSlice::new(&data[i * PART..(i + 1) * PART])),
            len: MAX_RX_BATCH,
        };
        let sent = Cell::new(0);
        // Cross the first descriptor, then cancel with more bytes in flight.
        let mut got = vec![0; PART + 1];
        tokio::select! {
            r = batch.write_to(&out, |n| sent.set(sent.get() + n)) => panic!("ended early: {r:?}"),
            r = timeout(Duration::from_secs(5), sink.read_exact(&mut got)) => r.unwrap().unwrap(),
        };
        shutdown_write(&out);
        timeout(Duration::from_secs(5), sink.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(got.len() < data.len());
        assert_eq!(got.len() as u64, sent.get());
        assert_eq!(got, data[..got.len()]);
    }

    #[tokio::test]
    async fn a_cancelled_batch_counts_what_arrived() {
        // Too much for the buffers in between: the sender is still busy with a
        // batch when the peer has read some of its records. A Mac takes far more
        // at times than it was told to, so only Linux is sure to be busy then.
        const LINUX: bool = cfg!(target_os = "linux");
        const RECORDS: usize = if LINUX { 6 } else { 64 };
        let data = vec![7; RECORDS * MAX_PLAINTEXT - 2];
        let (from, _origin) = holding(&data).await;
        let small = 4096;
        let (sock, mut peer) = tuned_pair(
            |s| s.set_send_buffer_size(small).unwrap(),
            |s| s.set_recv_buffer_size(small).unwrap(),
        )
        .await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
        tx.set_prefix([0; 2]);
        let sent = Cell::new(0);
        let mut wire = vec![0; 3 * (MAX_PLAINTEXT + 22)];
        let receive = tokio::io::AsyncReadExt::read_exact(&mut peer, &mut wire);
        tokio::select! {
            r = tx.send_from(&from, |n| sent.set(sent.get() + n)) => panic!("ended early: {r:?}"),
            r = timeout(Duration::from_secs(5), receive) => r.unwrap().unwrap(),
        };
        let arrived = opened(wire).0.len() - 2;
        assert_eq!(arrived, 3 * MAX_PLAINTEXT - 2);
        let sent = sent.get();
        assert!(arrived <= sent, "{arrived} bytes arrived, {sent} counted");
        assert!(sent < data.len() || !LINUX, "nothing was left to cancel");
    }

    #[tokio::test]
    async fn waiting_senders_hold_no_read_buffer() {
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut ends = [
            (socket_pair().await, socket_pair().await),
            (socket_pair().await, socket_pair().await),
        ];
        let [
            ((from_a, origin_a), (sock_a, peer_a)),
            ((from_b, origin_b), (sock_b, peer_b)),
        ] = &mut ends;
        let [mut a, mut b] = [sock_a, sock_b].map(|s| Tx::new(s, keys(), false, &traffic, &activity).unwrap());
        let mut sending = pin!(async { tokio::join!(a.send_from(from_a, |_| {}), b.send_from(from_b, |_| {})) });
        let (mut wire_a, mut wire_b) = (Vec::new(), Vec::new());
        for round in 1..=2_u8 {
            // A sender goes back to waiting in the same poll that writes.
            let exchange = async {
                for (origin, peer, wire) in [
                    (&mut *origin_a, &mut *peer_a, &mut wire_a),
                    (&mut *origin_b, &mut *peer_b, &mut wire_b),
                ] {
                    origin.write_all(&[round; 1000]).await.unwrap();
                    let mut record = vec![0; 1000 + 22];
                    tokio::io::AsyncReadExt::read_exact(peer, &mut record).await.unwrap();
                    wire.extend(record);
                }
            };
            tokio::select! {
                r = &mut sending => panic!("ended early: {r:?}"),
                r = timeout(Duration::from_secs(5), exchange) => r.unwrap(),
            }
            assert_eq!(spare::count(), 1, "round {round}");
        }
        for wire in [wire_a, wire_b] {
            assert_eq!(opened(wire).0, [[1; 1000], [2; 1000]].concat());
        }
    }

    #[tokio::test]
    async fn an_idle_sender_gives_its_buffers_back() {
        let (from, mut origin) = socket_pair().await;
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity).unwrap();
        let drain = tokio::spawn(async move {
            let mut wire = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire)
                .await
                .unwrap();
            wire.len()
        });
        let sent = std::cell::Cell::new(0);
        let count = |n| sent.set(sent.get() + n);
        {
            let send = tx.send_from(&from, count);
            tokio::pin!(send);
            let total = 4 << 20;
            let data = vec![1; total];
            tokio::select! {
                r = &mut send => panic!("ended early: {r:?}"),
                r = origin.write_all(&data) => r.unwrap(),
            }
            while sent.get() < total {
                let _ = timeout(Duration::from_millis(10), &mut send).await;
            }
            two_quiet_seconds(&mut send).await;
        }
        assert_eq!(tx.out.capacity(), 0);
        origin.write_all(b"more").await.unwrap();
        drop(origin);
        assert!(tx.send_from(&from, count).await.unwrap());
        assert!(drain.await.unwrap() > sent.get());
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn tx_hold_kernel_keeps_userspace_for_vision_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, _server) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        let keys = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[7u8; 32]);
        let traffic = RefCell::new(TrafficState::new());
        let activity = Activity::new();
        let mut tx = Tx::new(&client, keys, true, &traffic, &activity).unwrap();
        tx.hold_kernel();
        tx.write_chunk(b"vless-request-header").await.unwrap();
        // Holding prevents try_kernel() from running (neither installing TLS_TX
        // nor clearing kernel_ok on hosts without kTLS).
        assert!(!tx.is_kernel());
        assert!(tx.kernel_ok);
        tx.set_vision([0x11; 16]);
        tx.release_kernel();
        assert!(!tx.bypasses_userspace());
    }
}
