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
use crate::arrivals::{self, Arrivals, Room, Wait};
use crate::ktls::sol::{self, Direction, KernelCaps};
use crate::tls::record::{
    self, CT_ALERT, CT_APPLICATION_DATA, DirectionKeys, MAX_PLAINTEXT, Opener, RecordError, Sealer, Version,
};
use crate::util::{checked, spare, turn};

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
    checked(unsafe { libc::shutdown(sock.as_raw_fd(), libc::SHUT_WR) }).map(drop)
}

enum RxMode {
    /// Keys ready, userspace `Opener` not yet constructed (avoids AES key
    /// schedule expansion if `TLS_RX` takes over before the first record).
    Pending(DirectionKeys),
    Soft(Opener),
    Kernel,
    Raw,
}

impl RxMode {
    /// The userspace record layer, set up at its first use.
    fn opener(&mut self) -> io::Result<&mut Opener> {
        if let RxMode::Pending(keys) = *self {
            *self = RxMode::Soft(Opener::new(keys).ok_or_else(|| io::Error::other("bad receive keys"))?);
        }
        match self {
            RxMode::Soft(opener) => Ok(opener),
            _ => Err(io::Error::other("opening a record outside userspace TLS")),
        }
    }
}

/// What a record held.
enum Opened {
    /// Where the plaintext lies in the buffer.
    Data(std::ops::Range<usize>),
    /// Nothing for the reader.
    Skip,
    /// close_notify.
    End,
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
    ) -> Self {
        let kernel_ok = kernel_ok && keys.version == Version::Tls13;
        let end = leftover.len();
        Rx {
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
        }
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
                    let mode = v.decode(data, &mut self.plain)?;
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

    /// Opens the record of `total` bytes at `start` in place.
    fn open_record(&mut self, total: usize) -> io::Result<Opened> {
        let at = self.start;
        self.start += total;
        let (ct, plain) = self
            .mode
            .opener()?
            .open(&mut self.buf[at..self.start])
            .map_err(|e| invalid(format!("record: {e:?}")))?;
        let plain = at + plain.start..at + plain.end;
        match ct {
            CT_APPLICATION_DATA => Ok(Opened::Data(plain)),
            CT_ALERT => match &self.buf[plain] {
                [_, 0] => {
                    self.eof = true;
                    Ok(Opened::End)
                }
                alert => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("peer alert {alert:?}"),
                )),
            },
            record::CT_HANDSHAKE if self.allow_server_tickets && sol::is_session_tickets(&self.buf[plain]) => {
                Ok(Opened::Skip)
            }
            // Other post-handshake messages would require a change to the
            // record layer (for example, KeyUpdate).
            other => Err(invalid(format!("unexpected record type {other}"))),
        }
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
                        Err(_) => return Err(invalid("bad record")),
                    };
                    match self.open_record(total)? {
                        Opened::Data(plain) if self.vision.is_none() => {
                            if !plain.is_empty() {
                                self.chunk = Some(plain);
                                return Ok(true);
                            }
                        }
                        Opened::Data(plain) => {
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
                        Opened::Skip => {}
                        Opened::End => return Ok(false),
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
        if self.vision.is_none() && matches!(self.mode, RxMode::Soft(_)) {
            while count < MAX_RX_BATCH && !self.eof {
                let avail = &self.buf[self.start..self.end];
                let total = match record::record_len(avail) {
                    Ok(Some(total)) if total <= avail.len() => total,
                    _ => break,
                };
                if let Opened::Data(plain) = self.open_record(total)?
                    && !plain.is_empty()
                {
                    ranges[count] = plain;
                    count += 1;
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

/// Both directions of a connection, from the keys to receive and to send with.
/// `leftover` was read past the end of the handshake.
pub fn pair<'a>(
    sock: &'a TcpStream,
    (rx, tx): (DirectionKeys, DirectionKeys),
    leftover: Vec<u8>,
    kernel: KernelCaps,
    traffic: &'a RefCell<TrafficState>,
    activity: &'a Activity,
) -> (Rx<'a>, Tx<'a>) {
    let (rx_kernel, tx_kernel) = (kernel.supports(rx.aead), kernel.supports(tx.aead));
    (
        Rx::new(sock, rx, leftover, rx_kernel, traffic, activity),
        Tx::new(sock, tx, tx_kernel, traffic, activity),
    )
}

fn unsealed(e: RecordError) -> io::Error {
    io::Error::other(format!("seal: {e:?}"))
}

fn invalid(why: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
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

impl TxMode {
    /// The userspace record layer, set up at its first use.
    fn sealer(&mut self) -> io::Result<&mut Sealer> {
        if let TxMode::Pending(keys) = *self {
            *self = TxMode::Soft(Sealer::new(keys).ok_or_else(|| io::Error::other("bad send keys"))?);
        }
        match self {
            TxMode::Soft(sealer) => Ok(sealer),
            _ => Err(io::Error::other("sealing a record outside userspace TLS")),
        }
    }

    /// Whether the socket takes plaintext: the outer TLS is gone or in the
    /// kernel.
    fn is_bypass(&self) -> bool {
        matches!(self, TxMode::Raw | TxMode::Kernel)
    }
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
    ) -> Self {
        let kernel_ok = kernel_ok && keys.version == Version::Tls13;
        Tx {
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
        }
    }

    pub fn clear_activity(&mut self) {
        self.activity = None;
    }

    fn touch(&self) {
        if let Some(a) = self.activity {
            a.touch();
        }
    }

    fn vision_framed(&self) -> bool {
        self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed)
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
        self.mode.is_bypass() && self.prefix.is_none() && !self.vision_framed()
    }

    /// Splice and shutdown no longer need a userspace record buffer.
    pub fn release_splice_buffers(&mut self) {
        debug_assert!(self.bypasses_userspace() && self.out.is_empty());
        self.out = Vec::new();
    }

    /// Largest plaintext chunk `write_chunk` takes: Vision reshapes chunks
    /// the size of one Xray buffer (8192) at most.
    pub fn max_chunk(&self) -> usize {
        if self.vision_framed() { 8192 } else { 16 * 1024 }
    }

    /// Optimal read buffer chunk for TCP relays feeding `write_chunk`: 8 KiB
    /// while Vision is framing, 16 KiB for the single record before kernel
    /// takeover, and up to eight records in one write once userspace TLS
    /// has a full batch with more queued behind it.
    pub fn max_read_chunk(&self) -> usize {
        if self.vision_framed() {
            8192
        } else if self.mode.is_bypass() {
            64 * 1024
        } else if self.kernel_ok {
            MAX_PLAINTEXT
        } else {
            spare::RECORDS * MAX_PLAINTEXT
        }
    }

    /// Sends what arrives on `from`, reporting to `sent` how much went out,
    /// until it ends or the caller may splice the rest. Whether it ended; the
    /// stream is closed then. `room` is that of `from`.
    pub async fn send_from(&mut self, from: &TcpStream, room: &mut Room<'_>, sent: impl Fn(usize)) -> io::Result<bool> {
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
                    room.ran_dry();
                    waiting.await?;
                }
            }
            if buf.bytes.is_empty() {
                buf = spare::take();
            }
            let read = if self.vision_framed() || self.mode.is_bypass() {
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
            room.read(n, 1);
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
        let records = records.min(self.max_read_chunk() / MAX_PLAINTEXT);
        let sealer = self.mode.sealer()?;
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
                .map_err(unsealed)?;
            left -= len;
        }
        Ok((n, wire, n >= MAX_PLAINTEXT && crate::net::queued(from) > 0))
    }

    pub fn is_kernel(&self) -> bool {
        matches!(self.mode, TxMode::Kernel)
    }

    fn try_kernel(&mut self) {
        if !self.kernel_ok || self.kernel_hold || self.vision_framed() {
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
        let sealer = self.mode.sealer()?;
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
                .map_err(unsealed)?;
            &data[take..]
        } else {
            data
        };
        for piece in rest.chunks(MAX_PLAINTEXT) {
            sealer
                .seal(CT_APPLICATION_DATA, piece, 0, &mut self.out)
                .map_err(unsealed)?;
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
            self.touch();
        })
        .await
    }

    /// Writes `prefix || data` to a socket that takes plaintext.
    async fn write_plain(&self, prefix: &[u8], data: &[u8]) -> io::Result<()> {
        write_pair_counted(self.sock, prefix, data, |_| self.touch()).await
    }

    /// Prepares the response header, unless it has been sent, for the next
    /// `flush`. With `end` the peer learns that nothing will follow.
    async fn stage_prefix(&mut self, end: bool) -> io::Result<()> {
        let Some(prefix) = self.prefix.take() else {
            return Ok(());
        };
        if self.vision_framed() {
            let sealer = self.mode.sealer()?;
            let out = &mut self.out;
            let enc = self.vision.as_mut().expect("checked above");
            enc.encode_empty_frame(end, Some(&prefix[..]), |payload| {
                sealer.seal(CT_APPLICATION_DATA, payload, 0, out).map_err(unsealed)
            })?;
        } else if self.mode.is_bypass() {
            self.write_plain(&prefix, &[]).await?;
        } else {
            self.seal_records(&prefix, &[])?;
        }
        Ok(())
    }

    /// Writes the pending response header alone (Mux/UDP sessions whose
    /// destination may stay silent while the client waits for it).
    pub async fn flush_prefix(&mut self) -> io::Result<()> {
        self.stage_prefix(false).await?;
        self.flush().await
    }

    /// Writes bytes the destination produced while this direction is still
    /// handled in userspace.
    async fn write_inner(&mut self, data: &[u8]) -> io::Result<()> {
        let prefix = self.prefix.take();
        let prefix = prefix.as_ref().map(|p| &p[..]);
        if self.vision_framed() {
            let sealer = self.mode.sealer()?;
            let out = &mut self.out;
            let enc = self.vision.as_mut().expect("checked above");
            let mode = enc.encode_chunk_with(data, &mut self.traffic.borrow_mut(), prefix, |payload| {
                sealer.seal(CT_APPLICATION_DATA, payload, 0, out).map_err(unsealed)
            })?;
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
        self.write_unframed(prefix.unwrap_or_default(), data).await
    }

    async fn write_unframed(&mut self, prefix: &[u8], data: &[u8]) -> io::Result<()> {
        if self.mode.is_bypass() {
            return self.write_plain(prefix, data).await;
        }
        self.seal_records(prefix, data)?;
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
        self.write_unframed(prefix, data).await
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
        self.stage_prefix(true).await?;
        match self.mode {
            TxMode::Pending(_) | TxMode::Soft(_) => {
                let sealer = self.mode.sealer()?;
                sealer.seal(CT_ALERT, &[1, 0], 0, &mut self.out).map_err(unsealed)?;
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
pub mod tests;
