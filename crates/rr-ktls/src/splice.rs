//! Phase 2: zero-copy relay with splice(2) for kTLS connections.
//!
//! Pipes, readiness handling and the per-direction state machine come from
//! the `tokio-splice2` crate. This module adds adapters for the kTLS socket
//! that handle what plain TCP splicing cannot:
//!
//! * kTLS RX refuses to splice a non-application-data record (alert,
//!   KeyUpdate, ...) and returns EINVAL (plain read returns EIO), leaving the
//!   record queued. The adapters then read that one record with recvmsg(2)
//!   (same parsing as the vendored ktls `KtlsStream::poll_read`):
//!   close_notify becomes EOF, anything else ends the connection with an error.
//! * Shutting down the write side must send a TLS close_notify first.
//!
//! Two strategies:
//! * [`Strategy::Down`] (default): splice upstream -> client (kTLS TX), and a
//!   64 KiB buffered copy client -> upstream. kTLS `splice_read` hands over at
//!   most one TLS record per call, which measured several times more CPU per
//!   byte than plain reads (see REPORT.md), while splicing into kTLS TX halves
//!   CPU versus copying.
//! * [`Strategy::Both`]: splice in both directions.

use std::cell::Cell;
use std::io::{self, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, TlsGetRecordType, recvmsg};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Interest, ReadBuf};
use tokio::net::TcpStream;
use tokio_splice2::{AsyncReadFd, AsyncWriteFd, IsNotFile, SpliceIoCtx};

use crate::relay::{Activity, RELAY_BUF, RelayEnd};
use crate::vendor_ktls::{KtlsStream, send_close_notify};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    /// splice upstream -> client, copy client -> upstream.
    Down,
    /// splice both directions.
    Both,
}

/// Relay between a kTLS client connection and the upstream socket.
pub async fn copy(
    client: KtlsStream<TcpStream>,
    mut upstream: TcpStream,
    idle_timeout: Duration,
    strategy: Strategy,
) -> io::Result<RelayEnd> {
    // Plaintext rustls had already decrypted before the switch to kTLS (and
    // that the VLESS header reader did not consume) must go first.
    let (drained, tcp) = client.into_raw();
    let mut pre = 0u64;
    if let Some(d) = drained {
        upstream.write_all(&d).await?;
        pre = d.len() as u64;
    }

    let act = Activity::new();
    let mut side = KtlsSide {
        tcp: &tcp,
        act: &act,
        force_ready: Cell::new(false),
        closed_write: false,
    };

    let relay = async {
        match strategy {
            Strategy::Both => {
                let t = tokio_splice2::copy_bidirectional(&mut side, &mut upstream).await?;
                match t.error {
                    None => Ok((t.tx as u64, t.rx as u64)),
                    Some(e) => Err(e),
                }
            }
            Strategy::Down => {
                let (up_rd, mut up_wr) = upstream.split();
                let mut up_src = UpstreamFd(up_rd.as_ref());
                let down = async {
                    let t = SpliceIoCtx::prepare()?
                        .into_io()
                        .execute(&mut up_src, &mut side)
                        .await;
                    match t.error {
                        None => Ok(t.tx as u64),
                        Some(e) => Err(e),
                    }
                };
                let up = async {
                    let reader = KtlsReader {
                        tcp: &tcp,
                        act: &act,
                        eof: false,
                    };
                    let mut reader = BufReader::with_capacity(RELAY_BUF, reader);
                    let n = tokio::io::copy_buf(&mut reader, &mut up_wr).await?;
                    up_wr.shutdown().await?; // propagate the client's half-close
                    Ok::<_, io::Error>(n)
                };
                let (u, d) = tokio::try_join!(up, down)?;
                Ok((u, d))
            }
        }
    };

    tokio::select! {
        r = relay => r.map(|(up, down)| RelayEnd::Done(up + pre, down)),
        _ = act.idle(idle_timeout) => Ok(RelayEnd::Idle),
    }
}

/// Upstream socket as a splice source.
struct UpstreamFd<'a>(&'a TcpStream);

impl AsFd for UpstreamFd<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
impl IsNotFile for UpstreamFd<'_> {}
impl AsyncReadFd for UpstreamFd<'_> {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_read_ready(cx)
    }
    fn try_io_read<R>(&self, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
        self.0.try_io(Interest::READABLE, f)
    }
}
impl AsyncRead for UpstreamFd<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use splice",
        )))
    }
}

/// Plain-read side of the kTLS socket (client -> upstream direction).
struct KtlsReader<'a> {
    tcp: &'a TcpStream,
    act: &'a Activity,
    eof: bool,
}

impl AsyncRead for KtlsReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            ready!(self.tcp.poll_read_ready(cx))?;
            // try_read clears tokio's readiness only on WouldBlock.
            match self.tcp.try_read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    if n == 0 {
                        self.eof = true;
                    } else {
                        self.act.touch();
                    }
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                // EIO: a control record is at the head of the queue.
                Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                    match read_control_record(self.tcp.as_raw_fd())? {
                        Control::Eof => {
                            self.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        Control::Skip => continue,
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

/// The client socket with kTLS TX/RX configured.
struct KtlsSide<'a> {
    tcp: &'a TcpStream,
    act: &'a Activity,
    /// Report read readiness without waiting for an epoll event. Set after we
    /// consumed a control record (or turned close_notify into EOF), because
    /// data behind it may already be queued and no new edge will arrive.
    force_ready: Cell<bool>,
    closed_write: bool,
}

enum Control {
    /// close_notify: the peer will send no more data.
    Eof,
    /// Record consumed, nothing to do (e.g. a NewSessionTicket).
    Skip,
}

/// Read exactly one queued non-data record. Adapted from the vendored
/// `KtlsStream::poll_read` (ktls v6.0.2, MIT OR Apache-2.0).
fn read_control_record(fd: RawFd) -> io::Result<Control> {
    let mut buf = [0u8; 16 * 1024 + 256];
    let mut cmsgspace = nix::cmsg_space!(u8);
    let mut iov = [IoSliceMut::new(&mut buf)];
    let r = match recvmsg::<SockaddrIn>(fd, &mut iov, Some(&mut cmsgspace), MsgFlags::empty()) {
        Ok(r) => r,
        Err(nix::errno::Errno::EAGAIN) => return Ok(Control::Skip),
        Err(e) => return Err(e.into()),
    };
    let bytes = r.bytes;
    let Some(cmsg) = r.cmsgs()?.next() else {
        return if bytes == 0 {
            Ok(Control::Eof)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kTLS: record without type cmsg",
            ))
        };
    };
    let data = r
        .iovs()
        .next()
        .map(|d| &d[..bytes.min(d.len())])
        .unwrap_or(&[]);
    match cmsg {
        ControlMessageOwned::TlsGetRecordType(TlsGetRecordType::Alert) => match data {
            [_, 0] | [_] => Ok(Control::Eof), // close_notify
            [1, 90] => Ok(Control::Skip),     // warning user_canceled; close_notify follows
            [level, desc] => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("peer sent TLS alert level={level} description={desc}"),
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kTLS: malformed alert",
            )),
        },
        ControlMessageOwned::TlsGetRecordType(TlsGetRecordType::Handshake) => match data.first() {
            Some(4) => Ok(Control::Skip), // NewSessionTicket
            Some(24) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "peer sent TLS KeyUpdate; rekeying is not supported with kTLS",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected post-handshake message",
            )),
        },
        ControlMessageOwned::TlsGetRecordType(t) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected TLS record type {t:?}"),
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kTLS: unexpected cmsg",
        )),
    }
}

impl AsFd for KtlsSide<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.tcp.as_fd()
    }
}

impl IsNotFile for KtlsSide<'_> {}

impl AsyncReadFd for KtlsSide<'_> {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.force_ready.get() {
            return Poll::Ready(Ok(()));
        }
        self.tcp.poll_read_ready(cx)
    }

    fn try_io_read<R>(&self, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
        let res = if self.force_ready.replace(false) {
            // Not driven by an epoll event: call directly; tokio's try_io
            // would refuse while its readiness flag is clear.
            f()
        } else {
            self.tcp.try_io(Interest::READABLE, f)
        };
        match res {
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                // A control record is at the head of the receive queue.
                let fd = self.tcp.as_raw_fd();
                let ctl = read_control_record(fd);
                if let Control::Eof = ctl? {
                    // Make the TLS layer report EOF so the next splice
                    // returns 0; writing in the other direction continues.
                    unsafe { libc::shutdown(fd, libc::SHUT_RD) };
                }
                self.force_ready.set(true);
                Err(io::ErrorKind::WouldBlock.into())
            }
            Ok(v) => {
                self.act.touch();
                Ok(v)
            }
            Err(e) => Err(e),
        }
    }
}

impl AsyncWriteFd for KtlsSide<'_> {
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tcp.poll_write_ready(cx)
    }

    fn try_io_write<R>(&self, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
        let r = self.tcp.try_io(Interest::WRITABLE, f);
        if r.is_ok() {
            self.act.touch();
        }
        r
    }
}

// tokio-splice2 only uses the fd-level methods above for data; it calls
// poll_flush/poll_shutdown on the writer. These AsyncRead/AsyncWrite impls
// exist to satisfy the trait bounds.
impl AsyncRead for KtlsSide<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use splice",
        )))
    }
}

impl AsyncWrite for KtlsSide<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use splice",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Send close_notify, then half-close TCP (upstream reached EOF).
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed_write {
            loop {
                ready!(self.tcp.poll_write_ready(cx))?;
                let fd = self.tcp.as_raw_fd();
                match self
                    .tcp
                    .try_io(Interest::WRITABLE, || send_close_notify(fd))
                {
                    Ok(()) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    // Peer already gone: nothing more to deliver.
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            self.closed_write = true;
        }
        let fd = self.tcp.as_raw_fd();
        if unsafe { libc::shutdown(fd, libc::SHUT_WR) } < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOTCONN) {
                return Poll::Ready(Err(e));
            }
        }
        Poll::Ready(Ok(()))
    }
}
