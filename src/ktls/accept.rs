//! rustls (aws-lc-rs, X25519MLKEM768 first, TLS 1.3 + 1.2) handshake.
//! Uses single-record reads when kTLS RX may take over on TLS 1.3, and
//! buffered `RecReader` reads otherwise.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::config;
use crate::host::HostAddrs;
use crate::reality::cover::{ReadErr, RecReader};
use crate::tls::conn::{self, invalid};
use crate::tls::hello::ClientHello;
use crate::tls::record::{DirectionKeys, HEADER_LEN, record_len};

/// Certificate + rustls config, rebuilt on reload.
pub struct KtlsState {
    pub server_config: Arc<rustls::ServerConfig>,
    /// The web servers behind, by the protocol that was agreed on.
    pub http1: Option<HostAddrs>,
    pub h2c: Option<HostAddrs>,
}

impl KtlsState {
    pub fn new(cfg: &config::Ktls) -> Result<Self, String> {
        let mut server_config = load_server_pair(cfg)?;
        server_config.alpn_protocols = cfg.alpn.clone();
        server_config.enable_secret_extraction = true;
        server_config.send_tls13_tickets = 2;
        server_config.session_storage = rustls::server::ServerSessionMemoryCache::new(1024);
        server_config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().map_err(|e| format!("ticketer: {e}"))?;
        let host = |addr: &Option<String>| {
            let (host, port) = config::split_host_port(addr.as_ref()?)?;
            Some(HostAddrs::new(host, port))
        };
        Ok(KtlsState {
            server_config: Arc::new(server_config),
            http1: host(&cfg.fallback.http1),
            h2c: host(&cfg.fallback.h2c),
        })
    }
}

/// Validate server credentials without starting a ticket service or session cache.
pub fn load_server_pair(cfg: &config::Ktls) -> Result<rustls::ServerConfig, String> {
    let certs = load_chain(&cfg.cert, &cfg.domains)?;
    // Not refused: a restart that refuses it would take REALITY down too,
    // and a renewal plus reload fixes it. Said loudly instead.
    if let Err(e) = still_valid(&certs[0], unix_now()) {
        crate::log!(
            0,
            "ktls_certificate_expired",
            path = cfg.cert.display(),
            note = format!("{e}; verifying clients fail until it is renewed and reloaded")
        );
    }
    with_key(cfg, certs)
}

/// A server config for `certs` and the key at `cfg.key`, which must load and
/// belong to the leaf.
fn with_key(cfg: &config::Ktls, certs: Vec<CertificateDer<'static>>) -> Result<rustls::ServerConfig, String> {
    let key = PrivateKeyDer::from_pem_slice(&config::credential_bytes(&cfg.key)?)
        .map_err(|e| format!("{}: {e}", cfg.key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("certificate/key: {e}"))
}

/// Whether the leaf certificate is valid for every configured domain; a
/// wildcard entry is tried with a name under it. Serving a certificate for
/// some other site (a renewal hook copying the wrong lineage, a typo) would
/// make every client fail, so it is refused at load, where a reload keeps the
/// pair that works.
fn covers_domains(leaf: &CertificateDer<'_>, domains: &[String]) -> Result<(), String> {
    let parsed = rustls::server::ParsedCertificate::try_from(leaf).map_err(|e| e.to_string())?;
    // A wildcard domain is checked with two random labels: only a wildcard
    // SAN covers both (no certificate names a label it cannot know).
    let probe = |parent: &str| format!("x{}.{parent}", crate::util::hex(&crate::util::random_bytes::<8>()));
    let names = domains.iter().flat_map(|d| match d.strip_prefix("*.") {
        Some(parent) => vec![(d, probe(parent)), (d, probe(parent))],
        None => vec![(d, d.clone())],
    });
    for (d, name) in names {
        let name =
            rustls::pki_types::ServerName::try_from(name.as_str()).map_err(|_| format!("`{d}` is not a DNS name"))?;
        rustls::client::verify_server_name(&parsed, &name)
            .map_err(|_| format!("the certificate is not valid for `{d}`"))?;
    }
    Ok(())
}

/// The chain at `path`, its leaf checked against `domains`.
fn load_chain(path: &std::path::Path, domains: &[String]) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_slice_iter(&config::credential_bytes(path)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificates", path.display()));
    }
    covers_domains(&certs[0], domains).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(certs)
}

/// Whether the certificate chain at `path` loads, covers every domain and
/// has not expired.
#[cfg(test)]
pub fn cert_covers(path: &std::path::Path, domains: &[String]) -> Result<(), String> {
    check_cert(path, domains).map_err(|e| match e {
        CertIssue::Unusable(e) | CertIssue::Expired(e) => e,
    })
}

/// Why a certificate chain cannot be served: renewal fixes `Expired`, not
/// `Unusable` (missing, unreadable, or not valid for every domain).
pub enum CertIssue {
    Unusable(String),
    Expired(String),
}

#[cfg(test)]
pub fn check_cert(path: &std::path::Path, domains: &[String]) -> Result<(), CertIssue> {
    let certs = load_chain(path, domains).map_err(CertIssue::Unusable)?;
    still_valid(&certs[0], unix_now()).map_err(|e| CertIssue::Expired(format!("{}: {e}", path.display())))
}

/// Whether the configured pair can be served as it is: `check_cert`, plus a
/// key that loads and belongs to the certificate (a chain renewed without
/// its key, or the other way round, passes `check_cert` alone).
pub fn check_pair(cfg: &config::Ktls) -> Result<(), CertIssue> {
    let certs = load_chain(&cfg.cert, &cfg.domains).map_err(CertIssue::Unusable)?;
    let leaf = certs[0].clone();
    with_key(cfg, certs).map_err(CertIssue::Unusable)?;
    still_valid(&leaf, unix_now()).map_err(|e| CertIssue::Expired(format!("{}: {e}", cfg.cert.display())))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Whether the leaf's notAfter is still ahead of `now`. An unreadable date
/// is not held against it; rustls already parsed the certificate.
fn still_valid(leaf: &CertificateDer<'_>, now: i64) -> Result<(), String> {
    match crate::check_cover::not_after(leaf) {
        Some(t) if t <= now => Err("the certificate has expired".into()),
        _ => Ok(()),
    }
}

pub struct KtlsEstablished {
    pub rx: DirectionKeys,
    pub tx: DirectionKeys,
    /// Negotiated ALPN protocol, if any.
    pub alpn: Option<Vec<u8>>,
    /// Any application bytes read past the client's Finished record when using
    /// buffered handshake reads (when kTLS RX is unavailable or TLS 1.2).
    pub leftover: Vec<u8>,
}

/// Completes the handshake. `hello.wire` holds the ClientHello records
/// already read from `client`. When `exact_boundary` is true (kTLS RX active
/// on TLS 1.3), reads one record at a time so the socket's receive queue ends
/// on a record boundary; otherwise uses buffered reads to cut syscalls and
/// returns any trailing bytes in `KtlsEstablished::leftover`.
pub async fn handshake(
    state: &KtlsState,
    client: &mut TcpStream,
    hello: &ClientHello,
    timeout: Duration,
    exact_boundary: bool,
) -> io::Result<KtlsEstablished> {
    let deadline = Instant::now() + timeout;
    let done = handshake_inner(state, client, hello, deadline, exact_boundary);
    tokio::time::timeout_at(deadline, done)
        .await
        .unwrap_or_else(|_| Err(timed_out()))
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out")
}

/// Reads one record and nothing after it: its header, then its body.
async fn read_exact_record<'a>(client: &mut TcpStream, record: &'a mut Vec<u8>) -> io::Result<&'a [u8]> {
    record.clear();
    record.resize(HEADER_LEN, 0);
    client.read_exact(record).await?;
    let Ok(Some(total)) = record_len(record) else {
        return Err(invalid("tls: bad record header"));
    };
    record.resize(total, 0);
    client.read_exact(&mut record[HEADER_LEN..]).await?;
    Ok(record)
}

async fn handshake_inner(
    state: &KtlsState,
    client: &mut TcpStream,
    hello: &ClientHello,
    deadline: Instant,
    exact_boundary: bool,
) -> io::Result<KtlsEstablished> {
    let mut conn =
        rustls::ServerConnection::new(state.server_config.clone()).map_err(|e| invalid(format!("tls: {e}")))?;
    let mut out = Vec::with_capacity(4096);
    conn::feed(&mut conn, client, &hello.wire, &mut out).await?;
    let use_exact = exact_boundary && conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
    let (mut record, mut rd) = (Vec::new(), RecReader::default());
    loop {
        conn::flush(&mut conn, client, &mut out).await?;
        if !conn.is_handshaking() {
            break;
        }
        let rec = if use_exact {
            read_exact_record(client, &mut record).await?
        } else {
            rd.next_slice(client, deadline).await.map_err(|e| match e {
                ReadErr::Timeout => timed_out(),
                ReadErr::Eof => io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed during tls handshake"),
                ReadErr::Io => io::Error::other("tls handshake read error"),
                ReadErr::Bad => invalid("tls: bad record header"),
            })?
        };
        conn::feed(&mut conn, client, rec, &mut out).await?;
    }
    let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
    let (rx, tx) = conn::traffic_keys(conn.protocol_version(), conn.dangerous_extract_secrets())?;
    Ok(KtlsEstablished {
        rx,
        tx,
        alpn,
        leftover: rd.into_remaining(),
    })
}

#[cfg(test)]
pub(crate) mod fixture {
    pub(crate) fn write_pair() -> tempfile::TempDir {
        let dir = crate::test_dir();
        std::fs::write(dir.path().join("cert.pem"), CERT).unwrap();
        std::fs::write(dir.path().join("key.pem"), KEY).unwrap();
        dir
    }

    pub(crate) const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBljCCATygAwIBAgIUAgviEJu1C7RWYWzuP6g5CPjHb9MwCgYIKoZIzj0EAwIw\nFTETMBEGA1UEAwwKdGVzdC5sb2NhbDAeFw0yNjExMjEwMDUxMTNaFw0zNjExMTgw\nMDUxMTNaMBUxEzARBgNVBAMMCnRlc3QubG9jYWwwWTATBgcqhkjOPQIBBggqhkjO\nPQMBBwNCAASmelznfL0J8P8n/8HZ+lZ9ImONOgffSZy7iv+boXQNuCuZ8nry0A1s\nT9xo7O9D6U1WqPO5ToIJALgOyiv4TdkDo2owaDAdBgNVHQ4EFgQU40965MFTbHTy\nTyyARZ/zLca+eI8wHwYDVR0jBBgwFoAU40965MFTbHTyTyyARZ/zLca+eI8wDwYD\nVR0TAQH/BAUwAwEB/zAVBgNVHREEDjAMggp0ZXN0LmxvY2FsMAoGCCqGSM49BAMC\nA0gAMEUCIQCVhdZyzJI8FDhMP9hNLs3AahxiSl0kZxPz97XI/FPUYgIgKp/+rKgo\nbRaHmScut1npCvkGhhvyhdqmwVHzQti25L0=\n-----END CERTIFICATE-----\n";
    pub(crate) const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoZy/7RDo0eE8PZWa\nMfTV7JZeZ1BV3lusvjzX6ucu94yhRANCAASmelznfL0J8P8n/8HZ+lZ9ImONOgff\nSZy7iv+boXQNuCuZ8nry0A1sT9xo7O9D6U1WqPO5ToIJALgOyiv4TdkD\n-----END PRIVATE KEY-----\n";
}

#[cfg(test)]
mod tests;
