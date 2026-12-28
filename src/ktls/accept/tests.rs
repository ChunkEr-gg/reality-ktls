use super::*;
use crate::tls::hello::{ReadHello, read_client_hello};
use crate::tls::record::{CT_APPLICATION_DATA, Opener, Sealer, Version};
use rustls::NamedGroup;
use rustls::pki_types::ServerName;
use std::io::{Read, Write};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use super::fixture::{CERT, write_pair};

fn client_config(
    versions: &[&'static rustls::SupportedProtocolVersion],
    groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
) -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(g) = groups {
        provider.kx_groups = g;
    }
    let verifier = crate::reality::cover::no_verify(&provider);
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

fn state() -> KtlsState {
    let dir = write_pair();
    KtlsState::new(&state_config(dir.path())).unwrap()
}

fn state_config(dir: &std::path::Path) -> config::Ktls {
    config::Ktls {
        domains: vec!["test.local".into()],
        cert: dir.join("cert.pem"),
        key: dir.join("key.pem"),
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

async fn run_case(cfg: Arc<rustls::ClientConfig>) -> (NamedGroup, rustls::ProtocolVersion, Option<Vec<u8>>, Version) {
    let st = state();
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
    let (g, v, alpn, ver) = run_case(cfg).await;
    assert_eq!(g, NamedGroup::X25519MLKEM768);
    assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(ver, Version::Tls13);
    assert_eq!(alpn.as_deref(), Some(&b"h2"[..]));
}

#[tokio::test]
async fn tls12_handshake_keys() {
    let cfg = client_config(&[&rustls::version::TLS12], None);
    let (_, v, _, ver) = run_case(cfg).await;
    assert_eq!(v, rustls::ProtocolVersion::TLSv1_2);
    assert_eq!(ver, Version::Tls12);
}

#[tokio::test]
async fn classical_group_still_works() {
    let cfg = client_config(
        &[&rustls::version::TLS13],
        Some(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]),
    );
    let (g, ..) = run_case(cfg).await;
    assert_eq!(g, NamedGroup::X25519);
}

#[tokio::test]
async fn garbage_after_hello_is_invalid_data() {
    let st = state();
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
    let st = state();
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
    let dir = write_pair();
    let mut cfg = state_config(dir.path());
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
        dir.path().join("other.pem"),
        format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n"),
    )
    .unwrap();
    cfg.key = dir.path().join("other.pem");
    assert!(cert_covers(&cfg.cert, &cfg.domains).is_ok());
    match check_pair(&cfg) {
        Err(CertIssue::Unusable(e)) => assert!(e.contains("certificate/key"), "{e}"),
        _ => panic!("a mismatched key passed"),
    }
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
