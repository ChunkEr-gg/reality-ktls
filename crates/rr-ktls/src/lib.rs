//! Kernel TLS for the `ktls` listener.
//!
//! This crate holds every `unsafe` block the ktls listener needs (kTLS
//! `setsockopt`, control-record `recvmsg`, `splice(2)` and `shutdown(2)`), so
//! the protocol crate keeps `#![deny(unsafe_code)]`. It was ported from
//! vless-ktls. `vendor_ktls` is adapted from the `ktls` crate v6.0.2
//! (<https://github.com/rustls/ktls>, MIT OR Apache-2.0).
//!
//! A server session runs a normal rustls TLS 1.3 handshake, then moves the
//! record layer into the kernel when the kernel supports the negotiated
//! suite. It stays in userspace rustls otherwise.

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "ported module; errors are io::Error"
)]

pub mod relay;
pub mod splice;
pub mod stream;
pub mod tls;
pub mod udp;
mod vendor_ktls;

pub use tokio_rustls::TlsAcceptor;
pub use vendor_ktls::{KtlsStream, Support, probe};

use ktls::CorkStream;
use tokio::net::TcpStream;

use crate::stream::ServerStream;
use crate::vendor_ktls::Upgrade;

/// How the record layer of an accepted session ended up.
#[derive(Debug, Clone)]
pub struct Established {
    /// `ktls`, `rustls`, or `rustls-fallback`.
    pub mode: &'static str,
    /// The negotiated cipher suite.
    pub suite: &'static str,
    /// The negotiated ALPN protocol, or `none`.
    pub alpn: String,
    /// Why kTLS was not used, for `rustls-fallback`.
    pub fallback_reason: Option<String>,
}

/// Runs the TLS handshake, then tries to move the session into the kernel.
///
/// With `support.any() == false` the session stays in userspace rustls.
pub async fn accept(
    acceptor: &TlsAcceptor,
    support: &Support,
    tcp: TcpStream,
) -> std::io::Result<(ServerStream, Established)> {
    if !support.any() {
        let tls = acceptor.accept(tcp).await?;
        let info = Established {
            mode: "rustls",
            suite: suite_name(tls.get_ref().1.negotiated_cipher_suite()),
            alpn: alpn_name(tls.get_ref().1.alpn_protocol()),
            fallback_reason: None,
        };
        return Ok((ServerStream::Rustls(tls), info));
    }

    // CorkStream must wrap the socket before the handshake so rustls can be
    // drained at a record boundary afterwards.
    let tls = acceptor.accept(CorkStream::new(tcp)).await?;
    let negotiated = tls.get_ref().1.negotiated_cipher_suite();
    let suite = suite_name(negotiated);
    let alpn = alpn_name(tls.get_ref().1.alpn_protocol());
    if !negotiated.is_some_and(|s| support.supports(s)) {
        let info = Established {
            mode: "rustls-fallback",
            suite,
            alpn,
            fallback_reason: Some("cipher suite not supported by kTLS".into()),
        };
        return Ok((ServerStream::RustlsCorked(tls), info));
    }
    match vendor_ktls::config_ktls_server(tls)
        .await
        .map_err(std::io::Error::other)?
    {
        Upgrade::Ktls(s) => Ok((
            ServerStream::Ktls(s),
            Established {
                mode: "ktls",
                suite,
                alpn,
                fallback_reason: None,
            },
        )),
        Upgrade::Declined(tls, e) => Ok((
            ServerStream::RustlsCorked(tls),
            Established {
                mode: "rustls-fallback",
                suite,
                alpn,
                fallback_reason: Some(format!("kTLS setup failed: {e}")),
            },
        )),
    }
}

fn alpn_name(p: Option<&[u8]>) -> String {
    p.map_or_else(|| "none".into(), |p| String::from_utf8_lossy(p).into_owned())
}

fn suite_name(s: Option<rustls::SupportedCipherSuite>) -> &'static str {
    s.map_or("none", |s| s.suite().as_str().unwrap_or("unknown"))
}
