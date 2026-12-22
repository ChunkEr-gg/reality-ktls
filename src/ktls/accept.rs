//! rustls (aws-lc-rs, X25519MLKEM768 first, TLS 1.3 +
//! 1.2) handshake driven one TLS record at a time.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::config;
use crate::reality::cover::{ReadErr, RecReader};
use crate::tls::hello::ClientHello;
use crate::tls::record::{DirectionKeys, Version, record_len};

/// Certificate + rustls config, rebuilt on reload.
pub struct KtlsState {
    pub server_config: Arc<rustls::ServerConfig>,
}

impl KtlsState {
    pub fn new(cfg: &config::Ktls) -> Result<Self, String> {
        let mut server_config = load_server_pair(cfg)?;
        server_config.alpn_protocols = cfg.alpn.clone();
        server_config.enable_secret_extraction = true;
        server_config.send_tls13_tickets = 2;
        server_config.session_storage = rustls::server::ServerSessionMemoryCache::new(1024);
        server_config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().map_err(|e| format!("ticketer: {e}"))?;
        Ok(KtlsState {
            server_config: Arc::new(server_config),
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
    let file = config::open_file(&cfg.key).map_err(|e| format!("{}: {e}", cfg.key.display()))?;
    let key = PrivateKeyDer::from_pem_reader(file).map_err(|e| format!("{}: {e}", cfg.key.display()))?;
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
    let file = config::open_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let certs = CertificateDer::pem_reader_iter(file)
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

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Writes everything rustls has queued using a reusable buffer.
async fn flush(conn: &mut rustls::ServerConnection, client: &mut TcpStream, out: &mut Vec<u8>) -> io::Result<()> {
    out.clear();
    while conn.wants_write() {
        conn.write_tls(out)?;
    }
    if !out.is_empty() {
        client.write_all(out).await?;
    }
    Ok(())
}

/// Feeds `data` (whole records) to rustls and processes it. On a protocol
/// error the alert rustls queued is sent (best effort) before returning.
async fn feed(
    conn: &mut rustls::ServerConnection,
    client: &mut TcpStream,
    mut data: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    while !data.is_empty() {
        let n = conn.read_tls(&mut data)?;
        if let Err(e) = conn.process_new_packets() {
            let _ = flush(conn, client, out).await;
            return Err(invalid(format!("tls: {e}")));
        }
        if n == 0 {
            return Err(invalid("tls: input not consumed"));
        }
    }
    Ok(())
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
    match tokio::time::timeout_at(
        deadline,
        handshake_inner(state, client, hello, deadline, exact_boundary),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out")),
    }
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
    feed(&mut conn, client, &hello.wire, &mut out).await?;
    let use_exact = exact_boundary && conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
    let mut leftover = Vec::new();
    if use_exact {
        let mut record = Vec::with_capacity(512);
        loop {
            flush(&mut conn, client, &mut out).await?;
            if !conn.is_handshaking() {
                break;
            }
            // Exactly one record: header, then body.
            record.clear();
            record.resize(5, 0);
            client.read_exact(&mut record).await?;
            let total = match record_len(&record) {
                Ok(Some(t)) => t,
                _ => return Err(invalid("tls: bad record header")),
            };
            record.resize(total, 0);
            client.read_exact(&mut record[5..]).await?;
            feed(&mut conn, client, &record, &mut out).await?;
        }
    } else {
        let mut rd = RecReader::default();
        loop {
            flush(&mut conn, client, &mut out).await?;
            if !conn.is_handshaking() {
                break;
            }
            let rec = rd.next_slice(client, deadline).await.map_err(|e| match e {
                ReadErr::Timeout => io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out"),
                ReadErr::Eof => io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed during tls handshake"),
                ReadErr::Io => io::Error::other("tls handshake read error"),
                ReadErr::Bad => invalid("tls: bad record header"),
            })?;
            feed(&mut conn, client, rec, &mut out).await?;
        }
        leftover = rd.into_remaining();
    }
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => Version::Tls13,
        Some(rustls::ProtocolVersion::TLSv1_2) => Version::Tls12,
        _ => return Err(invalid("tls: unexpected protocol version")),
    };
    let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
    let secrets = conn
        .dangerous_extract_secrets()
        .map_err(|e| invalid(format!("tls: extract: {e}")))?;
    let tx = DirectionKeys::from_rustls(version, secrets.tx).ok_or_else(|| invalid("tls: unsupported cipher suite"))?;
    let rx = DirectionKeys::from_rustls(version, secrets.rx).ok_or_else(|| invalid("tls: unsupported cipher suite"))?;
    Ok(KtlsEstablished { rx, tx, alpn, leftover })
}

#[cfg(test)]
pub(crate) mod fixture {
    pub(crate) const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBljCCATygAwIBAgIUAgviEJu1C7RWYWzuP6g5CPjHb9MwCgYIKoZIzj0EAwIw\nFTETMBEGA1UEAwwKdGVzdC5sb2NhbDAeFw0yNjExMjEwMDUxMTNaFw0zNjExMTgw\nMDUxMTNaMBUxEzARBgNVBAMMCnRlc3QubG9jYWwwWTATBgcqhkjOPQIBBggqhkjO\nPQMBBwNCAASmelznfL0J8P8n/8HZ+lZ9ImONOgffSZy7iv+boXQNuCuZ8nry0A1s\nT9xo7O9D6U1WqPO5ToIJALgOyiv4TdkDo2owaDAdBgNVHQ4EFgQU40965MFTbHTy\nTyyARZ/zLca+eI8wHwYDVR0jBBgwFoAU40965MFTbHTyTyyARZ/zLca+eI8wDwYD\nVR0TAQH/BAUwAwEB/zAVBgNVHREEDjAMggp0ZXN0LmxvY2FsMAoGCCqGSM49BAMC\nA0gAMEUCIQCVhdZyzJI8FDhMP9hNLs3AahxiSl0kZxPz97XI/FPUYgIgKp/+rKgo\nbRaHmScut1npCvkGhhvyhdqmwVHzQti25L0=\n-----END CERTIFICATE-----\n";
    pub(crate) const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoZy/7RDo0eE8PZWa\nMfTV7JZeZ1BV3lusvjzX6ucu94yhRANCAASmelznfL0J8P8n/8HZ+lZ9ImONOgff\nSZy7iv+boXQNuCuZ8nry0A1sT9xo7O9D6U1WqPO5ToIJALgOyiv4TdkD\n-----END PRIVATE KEY-----\n";
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::hello::{ReadHello, read_client_hello};
    use crate::tls::record::{CT_APPLICATION_DATA, Opener, Sealer};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, NamedGroup, SignatureScheme};
    use std::io::{Read, Write};
    use tokio::net::TcpListener;

    use super::fixture::{CERT, KEY};

    #[derive(Debug)]
    struct NoVerify;
    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn client_config(
        versions: &[&'static rustls::SupportedProtocolVersion],
        groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    ) -> Arc<rustls::ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if let Some(g) = groups {
            provider.kx_groups = g;
        }
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(cfg)
    }

    fn state(tag: &str) -> KtlsState {
        let dir = std::env::temp_dir().join(format!("ktls-test-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("c.pem"), CERT).unwrap();
        std::fs::write(dir.join("k.pem"), KEY).unwrap();
        let s = KtlsState::new(&state_config(&dir)).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        s
    }

    fn state_config(dir: &std::path::Path) -> config::Ktls {
        config::Ktls {
            domains: vec!["test.local".into()],
            cert: dir.join("c.pem"),
            key: dir.join("k.pem"),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            kernel: false,
            fallback: config::Fallback {
                http1: None,
                h2c: None,
                proxy_protocol: false,
            },
        }
    }

    /// Runs a rustls client: handshake, send `ping`, wait for `pong`.
    async fn run_client(
        cfg: Arc<rustls::ClientConfig>,
        addr: std::net::SocketAddr,
    ) -> (NamedGroup, rustls::ProtocolVersion, Option<Vec<u8>>) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut conn = rustls::ClientConnection::new(cfg, ServerName::try_from("test.local").unwrap()).unwrap();
        let mut sent = false;
        let mut buf = vec![0_u8; 20000];
        loop {
            let mut out = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut out).unwrap();
            }
            if !out.is_empty() {
                s.write_all(&out).await.unwrap();
            }
            if !conn.is_handshaking() && !sent {
                conn.writer().write_all(b"ping").unwrap();
                sent = true;
                continue;
            }
            let mut plain = [0_u8; 16];
            match conn.reader().read(&mut plain) {
                Ok(n) if n > 0 => {
                    assert_eq!(&plain[..n], b"pong");
                    let g = conn.negotiated_key_exchange_group().unwrap().name();
                    return (
                        g,
                        conn.protocol_version().unwrap(),
                        conn.alpn_protocol().map(<[u8]>::to_vec),
                    );
                }
                _ => {}
            }
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0, "server closed");
            let mut data = &buf[..n];
            while !data.is_empty() {
                conn.read_tls(&mut data).unwrap();
                conn.process_new_packets().unwrap();
            }
        }
    }

    async fn run_case(
        tag: &str,
        cfg: Arc<rustls::ClientConfig>,
    ) -> (NamedGroup, rustls::ProtocolVersion, Option<Vec<u8>>, Version) {
        let st = state(tag);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(run_client(cfg, addr));
        let (mut sock, _) = listener.accept().await.unwrap();
        let hello = match read_client_hello(&mut sock, Duration::from_secs(5)).await.unwrap() {
            ReadHello::Hello(h) => h,
            ReadHello::NotHello(_) | ReadHello::Closed => panic!("not a hello"),
        };
        assert_eq!(hello.server_name.as_deref(), Some("test.local"));
        let est = handshake(&st, &mut sock, &hello, Duration::from_secs(5), true)
            .await
            .unwrap();
        assert_eq!(est.alpn.as_deref(), Some(&b"h2"[..]));
        let version = est.rx.version;

        // Read one record (the client's "ping") from leftover or the socket and open it.
        let mut rec = if !est.leftover.is_empty() {
            est.leftover
        } else {
            let mut hdr = [0_u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            let mut r = hdr.to_vec();
            r.resize(record_len(&hdr).unwrap().unwrap(), 0);
            sock.read_exact(&mut r[5..]).await.unwrap();
            r
        };
        let mut opener = Opener::new(est.rx).unwrap();
        let (ct, range) = opener.open(&mut rec).unwrap();
        assert_eq!(ct, CT_APPLICATION_DATA);
        assert_eq!(&rec[range], b"ping");

        let mut sealer = Sealer::new(est.tx).unwrap();
        let mut out = Vec::new();
        sealer.seal(CT_APPLICATION_DATA, b"pong", 0, &mut out).unwrap();
        sock.write_all(&out).await.unwrap();
        let (g, v, alpn) = client.await.unwrap();
        (g, v, alpn, version)
    }

    #[tokio::test]
    async fn tls13_handshake_keys_and_mlkem() {
        let cfg = client_config(&[&rustls::version::TLS13], None);
        let (g, v, alpn, ver) = run_case("t13", cfg).await;
        assert_eq!(g, NamedGroup::X25519MLKEM768);
        assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(ver, Version::Tls13);
        assert_eq!(alpn.as_deref(), Some(&b"h2"[..]));
    }

    #[tokio::test]
    async fn tls12_handshake_keys() {
        let cfg = client_config(&[&rustls::version::TLS12], None);
        let (_, v, _, ver) = run_case("t12", cfg).await;
        assert_eq!(v, rustls::ProtocolVersion::TLSv1_2);
        assert_eq!(ver, Version::Tls12);
    }

    #[tokio::test]
    async fn classical_group_still_works() {
        let cfg = client_config(
            &[&rustls::version::TLS13],
            Some(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]),
        );
        let (g, ..) = run_case("x25519", cfg).await;
        assert_eq!(g, NamedGroup::X25519);
    }

    #[tokio::test]
    async fn garbage_after_hello_is_invalid_data() {
        let st = state("garbage");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mut conn = rustls::ClientConnection::new(
                client_config(&[&rustls::version::TLS13], None),
                ServerName::try_from("test.local").unwrap(),
            )
            .unwrap();
            let mut out = Vec::new();
            conn.write_tls(&mut out).unwrap();
            s.write_all(&out).await.unwrap();
            // Wait for the server flight, then answer with junk handshake-typed record.
            let mut b = vec![0_u8; 20000];
            let _ = s.read(&mut b).await.unwrap();
            s.write_all(&[22, 3, 3, 0, 4, 1, 2, 3, 4]).await.unwrap();
            let _ = s.read(&mut b).await;
        });
        let (mut sock, _) = listener.accept().await.unwrap();
        let ReadHello::Hello(hello) = read_client_hello(&mut sock, Duration::from_secs(5)).await.unwrap() else {
            panic!()
        };
        let err = handshake(&st, &mut sock, &hello, Duration::from_secs(5), true)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(sock);
        client.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_times_out() {
        let st = state("timeout");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mut conn = rustls::ClientConnection::new(
                client_config(&[&rustls::version::TLS13], None),
                ServerName::try_from("test.local").unwrap(),
            )
            .unwrap();
            let mut out = Vec::new();
            conn.write_tls(&mut out).unwrap();
            s.write_all(&out).await.unwrap();
            tokio::time::sleep(Duration::from_millis(600)).await;
        });
        let (mut sock, _) = listener.accept().await.unwrap();
        let ReadHello::Hello(hello) = read_client_hello(&mut sock, Duration::from_secs(5)).await.unwrap() else {
            panic!()
        };
        let err = handshake(&st, &mut sock, &hello, Duration::from_millis(200), true)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        client.await.unwrap();
    }

    #[test]
    fn a_certificate_for_another_name_is_refused() {
        let leaf = CertificateDer::pem_slice_iter(CERT.as_bytes()).next().unwrap().unwrap();
        assert!(covers_domains(&leaf, &["test.local".into()]).is_ok());
        let err = covers_domains(&leaf, &["test.local".into(), "vpn.example.org".into()]).unwrap_err();
        assert!(err.contains("vpn.example.org"), "{err}");
        assert!(covers_domains(&leaf, &["*.local".into()]).is_err());

        // A wildcard domain needs a wildcard SAN; an exact name under it is
        // not enough.
        let leaf = CertificateDer::pem_slice_iter(WILD_CERT.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        assert!(covers_domains(&leaf, &["*.wild.test".into(), "a.wild.test".into()]).is_ok());
        assert!(covers_domains(&leaf, &["only.exact.test".into()]).is_ok());
        let err = covers_domains(&leaf, &["*.exact.test".into()]).unwrap_err();
        assert!(err.contains("*.exact.test"), "{err}");
        assert!(covers_domains(&leaf, &["a.b.wild.test".into()]).is_err(), "one label");
    }

    /// A key that is not the certificate's makes the pair unusable, even
    /// though the chain alone checks.
    #[test]
    fn a_key_for_another_certificate_is_refused() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
        let dir = std::env::temp_dir().join(format!("ktls-test-{}-pair", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("c.pem"), CERT).unwrap();
        std::fs::write(dir.join("k.pem"), KEY).unwrap();
        let mut cfg = state_config(&dir);
        assert!(check_pair(&cfg).is_ok());
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let other = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let mut b64: String = crate::util::base64url_encode(other.as_ref())
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                c => c,
            })
            .collect();
        while !b64.len().is_multiple_of(4) {
            b64.push('=');
        }
        std::fs::write(
            dir.join("other.pem"),
            format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        cfg.key = dir.join("other.pem");
        assert!(cert_covers(&cfg.cert, &cfg.domains).is_ok());
        match check_pair(&cfg) {
            Err(CertIssue::Unusable(e)) => assert!(e.contains("certificate/key"), "{e}"),
            _ => panic!("a mismatched key passed"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_expired_certificate_is_reported() {
        let leaf = CertificateDer::pem_slice_iter(CERT.as_bytes()).next().unwrap().unwrap();
        let end = crate::check_cover::not_after(&leaf).expect("readable notAfter");
        assert!(still_valid(&leaf, end - 1).is_ok());
        let e = still_valid(&leaf, end).unwrap_err();
        assert!(e.contains("expired"), "{e}");
    }

    /// SANs `*.wild.test` and `only.exact.test`.
    const WILD_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBnjCCAUSgAwIBAgIUCySBmNDmhyTPm/xD45zJpemHK5wwCgYIKoZIzj0EAwIw
DzENMAsGA1UEAwwEd2lsZDAgFw0yNjExMjQwMDMyMTRaGA8yMTI2MTAzMTAwMzIx
NFowDzENMAsGA1UEAwwEd2lsZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCVU
z2mCfdM1McVW8fe46WdRKfQKWTHYzmz5H8CYbaQ46vr3EQJWmpsJdTxRdiOKayEv
lsqgbV4VCf4seMgd48CjfDB6MB0GA1UdDgQWBBR1u91DSp8avfnaOJkHKzlvo4Bh
vjAfBgNVHSMEGDAWgBR1u91DSp8avfnaOJkHKzlvo4BhvjAPBgNVHRMBAf8EBTAD
AQH/MCcGA1UdEQQgMB6CCyoud2lsZC50ZXN0gg9vbmx5LmV4YWN0LnRlc3QwCgYI
KoZIzj0EAwIDSAAwRQIgNtpzqcHupvoVrLBJLJgHE3UEf07mr7zr6mLyEE3oGg0C
IQDJjSV3r4P81Srig6BjYDQjDZGoRXNuURnMD3TdlBR0Nw==
-----END CERTIFICATE-----
";
}
