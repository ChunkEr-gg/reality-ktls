//! kTLS setup, adapted from the `ktls` crate v6.0.2 (https://github.com/rustls/ktls,
//! MIT OR Apache-2.0). `CorkStream` and `CryptoInfo` are used from the crate
//! directly; `drain` and `config_ktls_server` are copied from its lib.rs with
//! the changes noted inline ("vless-ktls:").

mod ffi;
mod ktls_stream;

pub use ffi::send_close_notify;
pub use ktls_stream::KtlsStream;

use std::io;
use std::os::unix::prelude::AsRawFd;

use ktls::{CorkStream, CryptoInfo};
use ktls_sys::bindings as sys;
use rustls::crypto::ring::cipher_suite;
use rustls::{Connection, SupportedCipherSuite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

#[derive(Debug, thiserror::Error)]
pub enum UpgradeError {
    #[error("draining rustls stream: {0}")]
    Drain(io::Error),
    #[error("exporting secrets: {0}")]
    ExportSecrets(rustls::Error),
    #[error("{0}")]
    Compatibility(#[from] ktls::Error),
    #[error("setting TLS_{0} crypto info: {1}")]
    CryptoInfo(&'static str, io::Error),
}

#[expect(clippy::large_enum_variant, reason = "returned once per handshake and immediately destructured")]
pub enum Upgrade {
    Ktls(KtlsStream<TcpStream>),
    /// kTLS could not be enabled but the rustls session is intact.
    Declined(TlsStream<CorkStream<TcpStream>>, io::Error),
}

/// Hand an established rustls session to the kernel.
///
/// vless-ktls: upstream `config_ktls_server` extracts the secrets first and sets
/// TCP_ULP afterwards, so a kernel without TLS support leaves the connection
/// unusable. Here TCP_ULP is set first: if it fails, the socket is untouched
/// and the rustls stream is returned so the caller can fall back. A socket with
/// the "tls" ULP but no crypto info configured behaves like plain TCP, so the
/// rustls drain below still works. Failures after the secrets are extracted
/// cannot be recovered (the rustls session is consumed); the startup probe
/// checks TX and RX for every suite, so those should not happen in practice.
pub async fn config_ktls_server(
    mut stream: TlsStream<CorkStream<TcpStream>>,
) -> Result<Upgrade, UpgradeError> {
    if let Err(e) = ffi::setup_ulp(stream.get_ref().0.io.as_raw_fd()) {
        return Ok(Upgrade::Declined(stream, e));
    }

    // vless-ktls: make sure nothing rustls encrypted (e.g. session tickets) is
    // still sitting in its send buffer, or the kernel's sequence numbers would
    // run ahead of what the peer has received.
    stream.flush().await.map_err(UpgradeError::Drain)?;

    stream.get_mut().0.corked = true;
    let drained = drain(&mut stream).await.map_err(UpgradeError::Drain)?;
    let (io, conn) = stream.into_inner();
    let io = io.io;

    setup_inner(io.as_raw_fd(), Connection::Server(conn))?;
    Ok(Upgrade::Ktls(KtlsStream::new(io, drained)))
}

/// Read all the bytes we can read without blocking. This is used to drain the
/// already-decrypted buffer from a tokio-rustls I/O type.
///
/// vless-ktls: upstream used a fixed 128 KiB buffer and stopped silently when
/// it was full; this grows the buffer instead.
async fn drain(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut drained = Vec::new();
    loop {
        // vless-ktls: no up-front 16 KiB reservation; usually nothing is
        // buffered, and read_buf grows the Vec when something is.
        let n = match stream.read_buf(&mut drained).await {
            Ok(n) => n,
            // CorkStream's empty read at a record boundary looks like EOF to
            // rustls; that is expected here.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
    }
    Ok(if drained.is_empty() {
        None
    } else {
        Some(drained)
    })
}

fn setup_inner(fd: std::os::unix::prelude::RawFd, conn: Connection) -> Result<(), UpgradeError> {
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .ok_or(ktls::Error::NoNegotiatedCipherSuite)?;
    let secrets = conn
        .dangerous_extract_secrets()
        .map_err(UpgradeError::ExportSecrets)?;

    let tx = CryptoInfo::from_rustls(cipher_suite, secrets.tx).map_err(ktls::Error::from)?;
    ffi::setup_tls_info(fd, ffi::Direction::Tx, &tx)
        .map_err(|e| UpgradeError::CryptoInfo("TX", e))?;

    let rx = CryptoInfo::from_rustls(cipher_suite, secrets.rx).map_err(ktls::Error::from)?;
    ffi::setup_tls_info(fd, ffi::Direction::Rx, &rx)
        .map_err(|e| UpgradeError::CryptoInfo("RX", e))?;
    Ok(())
}

/// Which TLS 1.3 suites the running kernel accepts for both TX and RX.
#[derive(Debug, Default, Clone)]
pub struct Support {
    pub aes_128_gcm: bool,
    pub aes_256_gcm: bool,
    pub chacha20_poly1305: bool,
    /// Why kTLS is unavailable altogether, if it is.
    pub error: Option<String>,
}

impl Support {
    pub fn any(&self) -> bool {
        self.aes_128_gcm || self.aes_256_gcm || self.chacha20_poly1305
    }

    pub fn supports(&self, suite: SupportedCipherSuite) -> bool {
        if suite == cipher_suite::TLS13_AES_128_GCM_SHA256 {
            self.aes_128_gcm
        } else if suite == cipher_suite::TLS13_AES_256_GCM_SHA384 {
            self.aes_256_gcm
        } else if suite == cipher_suite::TLS13_CHACHA20_POLY1305_SHA256 {
            self.chacha20_poly1305
        } else {
            false
        }
    }
}

/// Probe kTLS support on loopback sockets with dummy keys, the same way
/// `ktls::CompatibleCiphers` does (its `sample_cipher_setup`), except that RX is
/// tested as well as TX.
pub fn probe() -> Support {
    let mut s = Support::default();
    #[expect(clippy::type_complexity, reason = "a local table of three probe candidates")]
    let candidates: [(&mut bool, fn() -> CryptoInfo); 3] = [
        (&mut s.aes_128_gcm, || {
            CryptoInfo::AesGcm128(sys::tls12_crypto_info_aes_gcm_128 {
                info: sys::tls_crypto_info {
                    version: ffi::TLS_1_3_VERSION_NUMBER,
                    cipher_type: sys::TLS_CIPHER_AES_GCM_128 as _,
                },
                iv: Default::default(),
                key: Default::default(),
                salt: Default::default(),
                rec_seq: Default::default(),
            })
        }),
        (&mut s.aes_256_gcm, || {
            CryptoInfo::AesGcm256(sys::tls12_crypto_info_aes_gcm_256 {
                info: sys::tls_crypto_info {
                    version: ffi::TLS_1_3_VERSION_NUMBER,
                    cipher_type: sys::TLS_CIPHER_AES_GCM_256 as _,
                },
                iv: Default::default(),
                key: Default::default(),
                salt: Default::default(),
                rec_seq: Default::default(),
            })
        }),
        (&mut s.chacha20_poly1305, || {
            CryptoInfo::Chacha20Poly1305(sys::tls12_crypto_info_chacha20_poly1305 {
                info: sys::tls_crypto_info {
                    version: ffi::TLS_1_3_VERSION_NUMBER,
                    cipher_type: sys::TLS_CIPHER_CHACHA20_POLY1305 as _,
                },
                iv: Default::default(),
                key: Default::default(),
                salt: sys::__IncompleteArrayField::new(),
                rec_seq: Default::default(),
            })
        }),
    ];

    let mut first_err = None;
    for (flag, make) in candidates {
        match probe_one(make) {
            Ok(()) => *flag = true,
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    if !(s.aes_128_gcm || s.aes_256_gcm || s.chacha20_poly1305) {
        s.error = first_err.map(|e| e.to_string());
    }
    s
}

fn probe_one(make: fn() -> CryptoInfo) -> io::Result<()> {
    let ln = std::net::TcpListener::bind("127.0.0.1:0")?;
    let client = std::net::TcpStream::connect(ln.local_addr()?)?;
    let (_server, _) = ln.accept()?;
    let fd = client.as_raw_fd();
    ffi::setup_ulp(fd).map_err(|e| annotate(e, "TCP_ULP \"tls\""))?;
    ffi::setup_tls_info(fd, ffi::Direction::Tx, &make()).map_err(|e| annotate(e, "TLS_TX"))?;
    ffi::setup_tls_info(fd, ffi::Direction::Rx, &make()).map_err(|e| annotate(e, "TLS_RX"))?;
    Ok(())
}

fn annotate(e: io::Error, what: &str) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}
