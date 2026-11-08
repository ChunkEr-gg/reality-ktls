//! The rustls server configuration of the ktls listener.

use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::ring::{cipher_suite, default_provider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Why a certificate/key pair could not become a server configuration.
#[derive(Debug, thiserror::Error)]
pub enum TlsConfigError {
    /// The certificate file could not be read or parsed.
    #[error("certificate {path}: {source}")]
    Certificate {
        /// The file.
        path: String,
        /// The PEM error.
        source: rustls::pki_types::pem::Error,
    },
    /// The certificate file holds no certificate.
    #[error("no certificates found in {0}")]
    NoCertificate(String),
    /// The private key file could not be read or parsed.
    #[error("private key {path}: {source}")]
    Key {
        /// The file.
        path: String,
        /// The PEM error.
        source: rustls::pki_types::pem::Error,
    },
    /// rustls refused the pair (mismatch or unsupported key type).
    #[error("certificate/key mismatch or unsupported key type: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Builds a TLS 1.3-only rustls server config restricted to the cipher suites
/// the Linux kernel TLS implementation supports, AES-GCM preferred, offering
/// the given ALPN protocols in server preference order.
///
/// # Errors
///
/// Returns [`TlsConfigError`] when the files cannot be read or do not form a
/// usable pair.
pub fn server_config(
    cert: &Path,
    key: &Path,
    alpn: &[String],
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let certs = CertificateDer::pem_file_iter(cert)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|source| TlsConfigError::Certificate {
            path: cert.display().to_string(),
            source,
        })?;
    if certs.is_empty() {
        return Err(TlsConfigError::NoCertificate(cert.display().to_string()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|source| TlsConfigError::Key {
        path: key.display().to_string(),
        source,
    })?;

    let mut provider = default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];

    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    // Needed so the session keys can be handed to the kernel after the handshake.
    cfg.enable_secret_extraction = true;
    // Use our suite order (AES-GCM first) rather than the client's.
    cfg.ignore_client_order = true;
    // Look like an ordinary HTTPS server. A client that offers ALPN with no
    // overlap gets a no_application_protocol alert.
    cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(Arc::new(cfg))
}
