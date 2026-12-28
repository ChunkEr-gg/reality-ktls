//! What our server, our client and the prober of covers have in common when
//! they have rustls do a handshake over a socket.

use std::fmt;
use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ConnectionCommon, DigitallySignedStruct, ExtractedSecrets, ProtocolVersion, SignatureScheme};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::record::{DirectionKeys, Version};

pub fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Writes everything rustls has queued using a reusable buffer.
pub async fn flush<D>(conn: &mut ConnectionCommon<D>, sock: &mut TcpStream, out: &mut Vec<u8>) -> io::Result<()> {
    out.clear();
    while conn.wants_write() {
        conn.write_tls(out)?;
    }
    if !out.is_empty() {
        sock.write_all(out).await?;
    }
    Ok(())
}

/// Feeds `data` (whole records) to rustls and processes it. On a protocol
/// error the alert rustls queued is sent (best effort) before returning.
pub async fn feed<D>(
    conn: &mut ConnectionCommon<D>,
    sock: &mut TcpStream,
    mut data: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    while !data.is_empty() {
        let n = conn.read_tls(&mut data)?;
        if let Err(e) = conn.process_new_packets() {
            let _ = flush(conn, sock, out).await;
            return Err(invalid(format!("tls: {e}")));
        }
        if n == 0 {
            return Err(invalid("tls: input not consumed"));
        }
    }
    Ok(())
}

/// The keys of a finished handshake for reading and for writing.
pub fn traffic_keys(
    version: Option<ProtocolVersion>,
    secrets: Result<ExtractedSecrets, rustls::Error>,
) -> io::Result<(DirectionKeys, DirectionKeys)> {
    let version = match version {
        Some(ProtocolVersion::TLSv1_3) => Version::Tls13,
        Some(ProtocolVersion::TLSv1_2) => Version::Tls12,
        _ => return Err(invalid("tls: unexpected protocol version")),
    };
    let secrets = secrets.map_err(|e| invalid(format!("tls: extract: {e}")))?;
    let keys =
        |secrets| DirectionKeys::from_rustls(version, secrets).ok_or_else(|| invalid("tls: unsupported cipher suite"));
    Ok((keys(secrets.rx)?, keys(secrets.tx)?))
}

/// A verifier that has `judge` decide about a server's certificate chain, and
/// checks by itself that the server holds the certificate's key.
pub fn verifier<F>(algorithms: WebPkiSupportedAlgorithms, judge: F) -> Arc<dyn ServerCertVerifier>
where
    F: Judge + 'static,
{
    Arc::new(Verifier { algorithms, judge })
}

/// Takes the leaf, the intermediates, the server's name, its OCSP response and the time.
pub trait Judge:
    Fn(&CertificateDer<'_>, &[CertificateDer<'_>], &ServerName<'_>, &[u8], UnixTime) -> Result<(), rustls::Error>
    + Send
    + Sync
{
}

impl<F> Judge for F where
    F: Fn(&CertificateDer<'_>, &[CertificateDer<'_>], &ServerName<'_>, &[u8], UnixTime) -> Result<(), rustls::Error>
        + Send
        + Sync
{
}

struct Verifier<F> {
    algorithms: WebPkiSupportedAlgorithms,
    judge: F,
}

impl<F> fmt::Debug for Verifier<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Verifier")
    }
}

impl<F: Judge> ServerCertVerifier for Verifier<F> {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        (self.judge)(leaf, intermediates, name, ocsp, now).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, sig, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, sig, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
