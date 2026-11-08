//! The client-facing stream after the TLS handshake: either kernel TLS or a
//! userspace rustls stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ktls::CorkStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

use crate::vendor_ktls::KtlsStream;

pub enum ServerStream {
    /// Records are encrypted/decrypted by the kernel.
    Ktls(KtlsStream<TcpStream>),
    /// Userspace rustls (kTLS disabled or unavailable).
    Rustls(TlsStream<TcpStream>),
    /// Userspace rustls on a socket that was prepared for kTLS but could not be
    /// switched over (e.g. unsupported cipher suite).
    RustlsCorked(TlsStream<CorkStream<TcpStream>>),
}

impl ServerStream {
    pub fn mode(&self) -> &'static str {
        match self {
            ServerStream::Ktls(_) => "ktls",
            ServerStream::Rustls(_) => "rustls",
            ServerStream::RustlsCorked(_) => "rustls-fallback",
        }
    }
}

macro_rules! dispatch {
    ($self:expr, $s:ident => $e:expr) => {
        match $self.get_mut() {
            ServerStream::Ktls($s) => $e,
            ServerStream::Rustls($s) => $e,
            ServerStream::RustlsCorked($s) => $e,
        }
    };
}

impl AsyncRead for ServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        dispatch!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        dispatch!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}
