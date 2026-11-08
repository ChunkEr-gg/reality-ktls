// Vendored from the `ktls` crate v6.0.2 (src/ktls_stream.rs),
// https://github.com/rustls/ktls, licensed MIT OR Apache-2.0.
//
// Local changes (marked "vless-ktls:"):
// - every panic!/unreachable!/expect on peer-controlled input is replaced by an
//   io::Error, because this binary is built with panic = "abort" and a client
//   that sends e.g. an encrypted ChangeCipherSpec record must not be able to
//   kill the whole server;
// - a peer close_notify only closes our read side (TLS 1.3 half-close), so
//   pending downstream data is still delivered; our close_notify is sent from
//   poll_shutdown;
// - fatal alerts surface as ConnectionAborted errors.
#![allow(dead_code)]
use nix::{
    errno::Errno,
    sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, TlsGetRecordType, recvmsg},
};
use num_enum::FromPrimitive;
use std::{
    io::{self, IoSliceMut},
    os::unix::prelude::AsRawFd,
    pin::Pin,
    task,
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use ktls::AsyncReadReady;

// vless-ktls: helper for the error paths below.
fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// A wrapper around `IO` that sends a `close_notify` when shut down or dropped.
pin_project_lite::pin_project! {
    pub struct KtlsStream<IO>
    where
        IO: AsRawFd
    {
        #[pin]
        inner: IO,
        write_closed: bool,
        read_closed: bool,
        drained: Option<(usize, Vec<u8>)>,
    }
}

impl<IO> KtlsStream<IO>
where
    IO: AsRawFd,
{
    pub fn new(inner: IO, drained: Option<Vec<u8>>) -> Self {
        Self {
            inner,
            write_closed: false,
            read_closed: false,
            drained: drained.map(|drained| (0, drained)),
        }
    }

    /// Return the drained data + the original I/O
    pub fn into_raw(self) -> (Option<Vec<u8>>, IO) {
        (self.drained.map(|(_, drained)| drained), self.inner)
    }

    /// Returns a reference to the original I/O
    pub fn get_ref(&self) -> &IO {
        &self.inner
    }

    /// Returns a mut reference to the original I/O
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.inner
    }
}

#[derive(Debug, PartialEq, Clone, Copy, num_enum::FromPrimitive)]
#[repr(u8)]
enum TlsAlertLevel {
    Warning = 1,
    Fatal = 2,
    #[num_enum(catch_all)]
    Other(u8),
}

#[derive(Debug, PartialEq, Clone, Copy, num_enum::FromPrimitive)]
#[repr(u8)]
enum TlsAlertDescription {
    CloseNotify = 0,
    #[num_enum(catch_all)]
    Other(u8),
}

impl<IO> AsyncRead for KtlsStream<IO>
where
    IO: AsRawFd + AsyncRead + AsyncReadReady,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<()>> {

        if self.read_closed {
            return task::Poll::Ready(Ok(()));
        }

        if buf.remaining() == 0 {
            return task::Poll::Ready(Ok(()));
        }

        let mut this = self.project();

        if let Some((drain_index, drained)) = this.drained.as_mut() {
            let drained = &drained[*drain_index..];
            let len = std::cmp::min(buf.remaining(), drained.len());

            buf.put_slice(&drained[..len]);

            *drain_index += len;
            if *drain_index >= drained.len() {
                *this.drained = None;
            }
            cx.waker().wake_by_ref();

            return task::Poll::Ready(Ok(()));
        }

        let read_res = this.inner.as_mut().poll_read(cx, buf);
        if let task::Poll::Ready(Err(e)) = &read_res {
            // 5 is a generic "input/output error", it happens when
            // using poll_read on a kTLS socket that just received
            // a control message
            if let Some(5) = e.raw_os_error() {
                // could be a control message, let's check
                let fd = this.inner.as_raw_fd();

                // XXX: recvmsg wants a `&mut Vec<u8>` so it's able to resize it
                // I guess? Or so there's a clear separation between uninitialized
                // and initialized? We could probably get read of that heap alloc, idk.

                // let mut cmsgspace =
                //     [0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<u8>() as _) as _ }];
                let mut cmsgspace = Vec::with_capacity(unsafe {
                    libc::CMSG_SPACE(std::mem::size_of::<u8>() as _) as _
                });

                let mut iov = [IoSliceMut::new(buf.initialize_unfilled())];
                let flags = MsgFlags::empty();

                let r = recvmsg::<SockaddrIn>(fd, &mut iov, Some(&mut cmsgspace), flags);
                let r = match r {
                    Ok(r) => r,
                    Err(Errno::EAGAIN) => {
                        // vless-ktls: was unreachable!(); just retry the read path.
                        cx.waker().wake_by_ref();
                        return task::Poll::Pending;
                    }
                    Err(e) => {
                        // ok I guess it really failed then
                        return Err(e.into()).into();
                    }
                };
                // vless-ktls: no cmsg + 0 bytes is a plain TCP EOF; anything
                // else unexpected is an error instead of a panic.
                let Some(cmsg) = r.cmsgs()?.next() else {
                    if r.bytes == 0 {
                        *this.read_closed = true;
                        return task::Poll::Ready(Ok(()));
                    }
                    return Err(bad("kTLS: record without TLS_GET_RECORD_TYPE cmsg")).into();
                };

                let record_type = match cmsg {
                    ControlMessageOwned::TlsGetRecordType(t) => t,
                    _ => return Err(bad("kTLS: unexpected cmsg type")).into(),
                };

                match record_type {
                    TlsGetRecordType::ChangeCipherSpec => {
                        return Err(bad("kTLS: unexpected change_cipher_spec record")).into();
                    }
                    TlsGetRecordType::Alert => {
                        // the alert level and description are in iovs
                        let Some(iov) = r.iovs().next() else {
                            return Err(bad("kTLS: alert record without data")).into();
                        };

                        let (level, description) = match iov {
                            [] => {
                                return Err(bad("kTLS: empty alert record")).into();
                            }
                            &[level] => {
                                // https://github.com/facebookincubator/fizz/blob/fff6d9d49d3c554ab66b58822d1e1fe93e8d80f2/fizz/experimental/ktls/AsyncKTLSSocket.cpp#L144
                                //
                                // Since all alerts (even warning-level alerts)
                                // signal the abort of a TLS session, we do not
                                // need to worry about additional application
                                // data.
                                //
                                // If we only have half the alert (because the
                                // user passed a buffer of size 1), just assume
                                // it's a close_notify
                                (
                                    TlsAlertLevel::from_primitive(level),
                                    TlsAlertDescription::CloseNotify,
                                )
                            }
                            &[level, description] => (
                                TlsAlertLevel::from_primitive(level),
                                TlsAlertDescription::from_primitive(description),
                            ),
                            _ => {
                                return Err(bad("kTLS: alert record longer than 2 bytes")).into();
                            }
                        };

                        match (level, description) {
                            // vless-ktls: close_notify ends only the peer's
                            // direction (TLS 1.3 half-close); keep writing.
                            (_, TlsAlertDescription::CloseNotify) => {
                                *this.read_closed = true;
                                return task::Poll::Ready(Ok(()));
                            }
                            (TlsAlertLevel::Fatal, _) => {
                                *this.read_closed = true;
                                *this.write_closed = true;
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionAborted,
                                    "peer sent a fatal TLS alert",
                                ))
                                .into();
                            }
                            _ => {
                                // we got something we probably can't handle
                            }
                        }
                        return task::Poll::Ready(Ok(()));
                    }
                    TlsGetRecordType::Handshake => {
                        // TODO: this is where we receive TLS 1.3 resumption tickets,
                        // should those be stored anywhere? I'm not even sure what
                        // format they have at this point
                    }
                    TlsGetRecordType::ApplicationData => {
                        return Err(bad("kTLS: application data on the control-record path"))
                            .into();
                    }
                    TlsGetRecordType::Unknown(_) => {
                        // just ignore the record?
                    }
                    _ => {
                    }
                };

                // FIXME: this is hacky, but can we do better?
                // after we handled (..ignored) the control message, we don't
                // know whether the socket is still ready to be read or not.
                //
                // we could try looping (tricky code structure), but we can't,
                // for example, just call `poll_read`, which might fail not
                // not with EAGAIN/EWOULDBLOCK, but because _another_ control
                // message is available.
                cx.waker().wake_by_ref();
                return task::Poll::Pending;
            }
        }

        read_res
    }
}

impl<IO> AsyncWrite for KtlsStream<IO>
where
    IO: AsRawFd + AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> task::Poll<io::Result<usize>> {
        if self.write_closed {
            return task::Poll::Ready(Ok(0));
        }

        self.project().inner.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> task::Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>> {
        let this = self.project();

        if !*this.write_closed {
            // they didn't hang up on us, we're nicely being asked to shut down,
            // let's send a close_notify (and not wait for them to send it back)
            *this.write_closed = true;
            if let Err(e) = super::ffi::send_close_notify(this.inner.as_raw_fd()) {
                return Err(e).into();
            }
        }

        // this ends up closing the inner file descriptor no matter what
        this.inner.poll_shutdown(cx)
    }
}

impl<IO> AsRawFd for KtlsStream<IO>
where
    IO: AsRawFd,
{
    fn as_raw_fd(&self) -> std::os::unix::prelude::RawFd {
        self.inner.as_raw_fd()
    }
}
