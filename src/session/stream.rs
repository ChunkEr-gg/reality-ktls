//! OWNER: lead. The two directions of a client connection after its TLS
//! handshake. Each direction is independently in one of three modes:
//!
//! - `Soft`: our userspace record layer (`tls/record.rs`);
//! - `Kernel`: SOL_TLS installed for that direction, plain socket I/O;
//! - `Raw`: Vision Direct dropped the outer TLS, plain TCP.
//!
//! Vision padding sits on top while it lasts. A direction moves into the
//! kernel by itself as soon as that is safe: no Vision framing left, and (for
//! receive) nothing buffered past a record boundary.

use std::cell::RefCell;
use std::io;
use std::os::fd::AsRawFd;

use tokio::net::TcpStream;

use super::ctx::Activity;
use super::io::{PlainRead, PlainWrite};
use super::vision::{Mode as VisionMode, TrafficState, VisionDecoder, VisionEncoder};
use crate::ktls::sol::{self, Direction, KernelRead};
use crate::tls::record::{self, CT_ALERT, CT_APPLICATION_DATA, DirectionKeys, MAX_PLAINTEXT, Opener, Sealer, Version};

const RX_BUF: usize = 2 * (record::HEADER_LEN + record::MAX_CIPHERTEXT);

pub async fn read_some(sock: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        sock.readable().await?;
        match sock.try_read(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            other => return other,
        }
    }
}

pub async fn write_all(sock: &TcpStream, data: &[u8]) -> io::Result<()> {
    write_all_counted(sock, data, |_| {}).await
}

/// `write_all`, reporting each write's bytes as they go, so a write that
/// fails part-way still accounts for what was sent.
pub async fn write_all_counted(sock: &TcpStream, mut data: &[u8], sent: impl Fn(u64)) -> io::Result<()> {
    while !data.is_empty() {
        sock.writable().await?;
        match sock.try_write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                sent(n as u64);
                data = &data[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn shutdown_write(sock: &TcpStream) {
    // SAFETY: shutdown(2) on a descriptor we borrow; it only changes socket
    // state and never invalidates the fd.
    unsafe {
        libc::shutdown(sock.as_raw_fd(), libc::SHUT_WR);
    }
}

enum RxMode {
    Soft(Opener),
    Kernel,
    Raw,
}

pub struct Rx<'a> {
    sock: &'a TcpStream,
    mode: RxMode,
    /// Raw bytes from the socket; `[start..end)` is unconsumed.
    buf: Vec<u8>,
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
    activity: &'a Activity,
    /// The kernel may take over this direction; read record-exact until it does.
    kernel_ok: bool,
    /// While set, RX stays in userspace even if the kernel could take over
    /// (the flow, and so whether Vision frames follow, is not known yet).
    kernel_hold: bool,
    allow_server_tickets: bool,
    eof: bool,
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
        let opener = Opener::new(keys).ok_or_else(|| io::Error::other("bad receive keys"))?;
        let mut buf = leftover;
        let end = buf.len();
        buf.resize(RX_BUF.max(end), 0);
        Ok(Rx {
            sock,
            mode: RxMode::Soft(opener),
            buf,
            start: 0,
            end,
            plain: Vec::new(),
            chunk: None,
            pending: false,
            vision: None,
            traffic,
            activity,
            kernel_ok,
            kernel_hold: false,
            allow_server_tickets: false,
            eof: false,
        })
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
        self.start = 0;
        self.end = 0;
        self.plain = Vec::new();
    }

    fn vision_framed(&self) -> bool {
        self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed)
    }

    fn decode_into_plain(&mut self, data: &[u8]) -> io::Result<()> {
        let before = self.plain.len();
        match &mut self.vision {
            Some(v) if v.mode() != VisionMode::Direct || !self.plain.is_empty() || !data.is_empty() => {
                let was_framed = v.mode() == VisionMode::Framed;
                if was_framed {
                    let mode = v
                        .decode(data, &mut self.plain)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("vision: {e:?}")))?;
                    if mode == VisionMode::Direct {
                        self.mode = RxMode::Raw;
                    }
                } else {
                    self.plain.extend_from_slice(data);
                }
            }
            _ => self.plain.extend_from_slice(data),
        }
        if self.vision.is_some() && self.plain.len() > before {
            self.traffic.borrow_mut().observe(&self.plain[before..]);
        }
        Ok(())
    }

    fn try_kernel(&mut self) {
        if !self.kernel_ok || self.kernel_hold || self.start != self.end || self.vision_framed() {
            return;
        }
        if let RxMode::Soft(opener) = &self.mode {
            match sol::install(self.sock, Direction::Rx, opener.keys()) {
                Ok(()) => {
                    crate::log!(3, "ktls_rx_installed", seq = opener.keys().seq);
                    self.mode = RxMode::Kernel;
                }
                Err(e) => {
                    crate::log!(1, "ktls_rx_install_failed", error = e);
                    self.kernel_ok = false;
                }
            }
        }
    }

    /// Reads more ciphertext. Record-exact while the kernel may still take
    /// over, so the kernel's queue starts at a record boundary.
    async fn fill(&mut self) -> io::Result<usize> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.start > 0 && self.buf.len() - self.end < record::HEADER_LEN + record::MAX_CIPHERTEXT {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let limit = if self.kernel_ok && matches!(self.mode, RxMode::Soft(_)) {
            let have = self.end - self.start;
            match record::record_len(&self.buf[self.start..self.end]) {
                Ok(Some(total)) => total - have,
                Ok(None) => record::HEADER_LEN - have,
                Err(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record header")),
            }
        } else {
            self.buf.len() - self.end
        };
        let end = self.end;
        let n = read_some(self.sock, &mut self.buf[end..end + limit]).await?;
        self.end += n;
        if n > 0 {
            self.activity.touch();
        }
        Ok(n)
    }

    async fn next_chunk(&mut self) -> io::Result<bool> {
        self.chunk = None;
        if self.pending {
            self.pending = false;
            return Ok(true);
        }
        self.plain.clear();
        if self.eof {
            return Ok(false);
        }
        loop {
            match &mut self.mode {
                RxMode::Raw => {
                    if self.start < self.end {
                        self.chunk = Some(self.start..self.end);
                        self.start = self.end;
                        return Ok(true);
                    }
                    let n = read_some(self.sock, &mut self.buf).await?;
                    if n == 0 {
                        self.eof = true;
                        return Ok(false);
                    }
                    self.activity.touch();
                    self.start = 0;
                    self.end = 0;
                    self.chunk = Some(0..n);
                    return Ok(true);
                }
                RxMode::Kernel => match sol::read_kernel(self.sock, &mut self.buf).await? {
                    KernelRead::Eof => {
                        self.eof = true;
                        return Ok(false);
                    }
                    KernelRead::Data(n) => {
                        self.activity.touch();
                        self.chunk = Some(0..n);
                        return Ok(true);
                    }
                },
                RxMode::Soft(opener) => {
                    let avail = &self.buf[self.start..self.end];
                    let total = match record::record_len(avail) {
                        Ok(Some(total)) if total <= avail.len() => total,
                        Ok(_) => {
                            self.try_kernel();
                            if matches!(self.mode, RxMode::Kernel) {
                                continue;
                            }
                            if self.fill().await? == 0 {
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
                    let (ct, plain) = opener
                        .open(&mut self.buf[range.clone()])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("record: {e:?}")))?;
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
                            if self.allow_server_tickets && is_session_ticket(&self.buf[plain.clone()]) => {}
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
}

/// The REALITY server puts each NewSessionTicket in its own TLS record.
fn is_session_ticket(message: &[u8]) -> bool {
    let Some(&[4, hi, mid, lo]) = message.first_chunk() else {
        return false;
    };
    u32::from_be_bytes([0, hi, mid, lo]) as usize == message.len() - 4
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

enum TxMode {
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
    activity: &'a Activity,
    kernel_ok: bool,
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
        let sealer = Sealer::new(keys).ok_or_else(|| io::Error::other("bad send keys"))?;
        Ok(Tx {
            sock,
            mode: TxMode::Soft(sealer),
            out: Vec::new(),
            vision: None,
            prefix: None,
            traffic,
            activity,
            kernel_ok,
            closed: false,
        })
    }

    pub fn set_vision(&mut self, uuid: [u8; 16]) {
        self.vision = Some(VisionEncoder::new(uuid));
    }

    pub fn set_prefix(&mut self, prefix: [u8; 2]) {
        self.prefix = Some(prefix);
    }

    /// Splice-able: the outer TLS is gone (Raw) or in the kernel.
    pub fn bypasses_userspace(&self) -> bool {
        matches!(self.mode, TxMode::Raw | TxMode::Kernel) && self.prefix.is_none()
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

    pub fn is_kernel(&self) -> bool {
        matches!(self.mode, TxMode::Kernel)
    }

    fn try_kernel(&mut self) {
        if !self.kernel_ok || self.vision.as_ref().is_some_and(|v| v.mode() == VisionMode::Framed) {
            return;
        }
        if let TxMode::Soft(sealer) = &self.mode {
            match sol::install(self.sock, Direction::Tx, sealer.keys()) {
                Ok(()) => {
                    crate::log!(3, "ktls_tx_installed", seq = sealer.keys().seq);
                    self.mode = TxMode::Kernel;
                }
                Err(e) => {
                    crate::log!(1, "ktls_tx_install_failed", error = e);
                    self.kernel_ok = false;
                }
            }
        }
    }

    /// Moves into the kernel now if allowed (for sessions that start
    /// unframed). Returns whether this direction is in the kernel.
    pub fn kernel_now(&mut self) -> bool {
        self.try_kernel();
        self.is_kernel()
    }

    fn seal_records(&mut self, data: &[u8]) -> io::Result<()> {
        let TxMode::Soft(sealer) = &mut self.mode else {
            self.out.extend_from_slice(data);
            return Ok(());
        };
        for piece in data.chunks(MAX_PLAINTEXT) {
            sealer
                .seal(CT_APPLICATION_DATA, piece, 0, &mut self.out)
                .map_err(|e| io::Error::other(format!("seal: {e:?}")))?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            write_all(self.sock, &self.out).await?;
            self.out.clear();
            self.activity.touch();
        }
        Ok(())
    }

    /// Writes the pending response header alone (Mux/UDP sessions whose
    /// destination may stay silent while the client waits for it).
    pub async fn flush_prefix(&mut self) -> io::Result<()> {
        if self.vision.is_none()
            && let Some(prefix) = self.prefix.take()
        {
            self.seal_records(&prefix)?;
            self.flush().await?;
        }
        Ok(())
    }

    /// Writes bytes the destination produced while this direction is still
    /// handled in userspace.
    async fn write_inner(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(enc) = &mut self.vision
            && enc.mode() == VisionMode::Framed
        {
            let prefix = self.prefix.take();
            let (records, mode) = enc
                .encode_chunk(data, &mut self.traffic.borrow_mut(), prefix.as_ref().map(|p| &p[..]))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("vision: {e:?}")))?;
            let TxMode::Soft(sealer) = &mut self.mode else {
                return Err(io::Error::other("vision framing outside userspace TLS"));
            };
            for payload in &records {
                sealer
                    .seal(CT_APPLICATION_DATA, payload, 0, &mut self.out)
                    .map_err(|e| io::Error::other(format!("seal: {e:?}")))?;
            }
            self.flush().await?;
            match mode {
                VisionMode::Direct => self.mode = TxMode::Raw,
                VisionMode::Plain => self.try_kernel(),
                VisionMode::Framed => {}
            }
            return Ok(());
        }
        if let Some(prefix) = self.prefix.take() {
            let mut joined = Vec::with_capacity(prefix.len() + data.len());
            joined.extend_from_slice(&prefix);
            joined.extend_from_slice(data);
            self.seal_records(&joined)?;
        } else {
            self.seal_records(data)?;
        }
        self.flush().await?;
        // Unframed from here on (no Vision, or Vision ended): the kernel can
        // take over the next record. A no-op once it already has.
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
        match &mut self.mode {
            TxMode::Soft(sealer) => {
                sealer
                    .seal(CT_ALERT, &[1, 0], 0, &mut self.out)
                    .map_err(|e| io::Error::other(format!("seal: {e:?}")))?;
                self.flush().await?;
            }
            TxMode::Kernel => sol::send_close_notify(self.sock).await?,
            TxMode::Raw => {}
        }
        shutdown_write(self.sock);
        Ok(())
    }
}
