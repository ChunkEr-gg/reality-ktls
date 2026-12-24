//! `check-cover`: probes a REALITY cover site and says whether it is a good
//! one. A badly chosen cover is the most common deployment mistake, and every
//! problem here is visible to a prober comparing this server with the site.
//!
//! Plain blocking I/O: this runs once, from the command line.

use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore};

use crate::net::LocalAddrs;
use crate::reality::cover::NoVerify;

const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// A whole handshake, not each read: a cover that trickles a byte every few
/// seconds must not hold the check (or setup's vetting) for hours. The
/// runtime prober has the same 10 s bound.
#[cfg(not(test))]
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
#[cfg(test)]
const HANDSHAKE_DEADLINE: Duration = Duration::from_millis(1500);
const FAR: Duration = Duration::from_millis(150);

pub struct Target {
    /// `host:port` to connect to (IPv6 as `[::1]:443`).
    pub addr: String,
    /// The SNI to send; also the name the certificate must be valid for.
    pub sni: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug)]
pub struct Line {
    pub verdict: Verdict,
    pub text: String,
}

fn line(verdict: Verdict, text: impl Into<String>) -> Line {
    Line {
        verdict,
        text: text.into(),
    }
}

/// This server's own listening sockets: a cover that is one of them would
/// relay unauthenticated clients back to this server, forever.
pub struct Own<'a> {
    pub addrs: &'a LocalAddrs,
    pub listen: &'a [SocketAddr],
}

impl Own<'_> {
    fn is_self(&self, a: SocketAddr) -> bool {
        let a_ip = a.ip().to_canonical();
        let target_is_local = match a_ip {
            // Connecting to 0.0.0.0 / [::] on Linux targets loopback of that family.
            std::net::IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback() || self.addrs.contains(a_ip),
            std::net::IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback() || self.addrs.contains(a_ip),
        };
        self.listen.iter().any(|l| {
            if l.port() != a.port() {
                return false;
            }
            let l_ip = l.ip().to_canonical();
            if l_ip == a_ip {
                return true;
            }
            match l_ip {
                // Dual-stack `[::]` covers both IPv4 and IPv6 local addresses.
                std::net::IpAddr::V6(v6) if v6.is_unspecified() => target_is_local,
                // `0.0.0.0` covers IPv4 local addresses only.
                std::net::IpAddr::V4(v4) if v4.is_unspecified() => a_ip.is_ipv4() && target_is_local,
                std::net::IpAddr::V4(v4) if v4.is_loopback() => {
                    matches!(a_ip, std::net::IpAddr::V4(t) if t.is_unspecified())
                }
                std::net::IpAddr::V6(v6) if v6.is_loopback() => {
                    matches!(a_ip, std::net::IpAddr::V6(t) if t.is_unspecified())
                }
                _ => false,
            }
        })
    }
}

/// Every configured cover with every SNI a client may send to it (`sni`
/// overrides the names).
pub fn targets_from_config(r: &crate::config::Reality, sni: Option<&str>) -> Vec<Target> {
    let names: Vec<String> = match sni {
        Some(s) => vec![s.to_owned()],
        None => r
            .server_names
            .iter()
            .filter(|n| !n.starts_with("*."))
            .cloned()
            .collect(),
    };
    let mut targets = Vec::new();
    for cover in &r.covers {
        if names.is_empty() {
            // Only wildcards: use the cover's own DNS name, or synthesize a
            // concrete subdomain from the first wildcard when the cover is an IP.
            let host = crate::config::split_host_port(cover)
                .map(|(h, _)| h)
                .unwrap_or_default();
            let fallback_sni = if host.parse::<std::net::IpAddr>().is_ok() {
                r.server_names
                    .iter()
                    .find_map(|n| n.strip_prefix("*."))
                    .map(|suffix| format!("www.{suffix}"))
                    .unwrap_or_else(|| host.to_owned())
            } else {
                host.to_owned()
            };
            targets.push(Target {
                addr: cover.clone(),
                sni: fallback_sni,
            });
        }
        for n in &names {
            targets.push(Target {
                addr: cover.clone(),
                sni: n.clone(),
            });
        }
    }
    targets
}

/// Probes every target and reports failed checks or output errors.
pub fn run(targets: &[Target], own: &Own) -> Result<(), String> {
    use crate::cli::print_line;

    let (trusted, reports) = check(targets, own);
    if !trusted {
        print_line("WARN  no system CA bundle found; certificates are not checked for trust")?;
    }
    let mut failed = 0;
    for (t, lines) in targets.iter().zip(&reports) {
        print_line(format_args!("{} (sni {})", t.addr, t.sni))?;
        for l in lines {
            let tag = match l.verdict {
                Verdict::Ok => "OK  ",
                Verdict::Warn => "WARN",
                Verdict::Fail => "FAIL",
            };
            print_line(format_args!("  {tag}  {}", l.text))?;
        }
        if lines.iter().any(|l| l.verdict == Verdict::Fail) {
            failed += 1;
        }
    }
    print_line(format_args!("{} target(s): {failed} with failures", targets.len()))?;
    if failed == 0 {
        Ok(())
    } else {
        Err("check-cover: some checks failed".into())
    }
}

/// Probes every target; also returns whether a CA bundle was found (without
/// one, certificates are not checked for trust).
pub fn check(targets: &[Target], own: &Own) -> (bool, Vec<Vec<Line>>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier: Option<Arc<dyn ServerCertVerifier>> = load_roots().and_then(|roots| {
        WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
            .build()
            .ok()
            .map(|v| v as Arc<dyn ServerCertVerifier>)
    });
    let reports = targets
        .iter()
        .map(|t| probe(t, own, verifier.as_ref(), &provider))
        .collect();
    (verifier.is_some(), reports)
}

fn load_roots() -> Option<Arc<RootCertStore>> {
    let mut store = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = store.add(cert);
    }
    (!store.is_empty()).then(|| Arc::new(store))
}

fn probe(
    t: &Target,
    own: &Own,
    verifier: Option<&Arc<dyn ServerCertVerifier>>,
    provider: &Arc<CryptoProvider>,
) -> Vec<Line> {
    let mut out = Vec::new();
    // The server's cover dial spends one budget on the lookup and the
    // connects together; so does this check.
    let deadline = Instant::now() + crate::reality::cover::CONNECT_TIMEOUT;
    let addrs: Vec<SocketAddr> = match t.addr.to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(e) => {
            out.push(line(Verdict::Fail, format!("does not resolve: {e}")));
            return out;
        }
    };
    if addrs.is_empty() {
        out.push(line(Verdict::Fail, "resolves to no address"));
        return out;
    }
    let list = addrs.iter().map(|a| a.ip().to_string()).collect::<Vec<_>>().join(", ");
    if addrs.iter().any(|a| own.is_self(*a)) {
        out.push(line(
            Verdict::Fail,
            format!("is this server's own listening address ({list}); the cover would loop back here"),
        ));
        return out;
    }
    out.push(line(Verdict::Ok, format!("resolves to {list}")));

    // The server tries the addresses in order too, so one that fails only
    // costs time; it is worth a warning, not a failure.
    let Some((first, sock, rtt)) = connect_any(&addrs, deadline, &mut out) else {
        return out;
    };
    let ms = rtt.as_millis();
    out.push(if rtt > FAR {
        line(
            Verdict::Warn,
            format!(
                "connect {ms} ms: far from this server; the extra round trip of a relayed handshake is \
                 easier to notice"
            ),
        )
    } else {
        line(Verdict::Ok, format!("connect {ms} ms"))
    });

    let no_verify: Arc<dyn ServerCertVerifier> = Arc::new(NoVerify(Arc::clone(provider)));
    let conn = match verifier {
        Some(verifier) => match handshake(sock, &t.sni, Arc::clone(verifier), provider) {
            Ok(c) => {
                out.push(line(
                    Verdict::Ok,
                    format!("certificate is trusted and valid for {}", t.sni),
                ));
                c
            }
            Err(e) => {
                let is_cert_err = e
                    .get_ref()
                    .and_then(|r| r.downcast_ref::<rustls::Error>())
                    .is_some_and(|re| matches!(re, rustls::Error::InvalidCertificate(_)));
                if !is_cert_err {
                    out.push(line(Verdict::Fail, format!("TLS handshake: {e}")));
                    return out;
                }
                out.push(line(Verdict::Fail, format!("certificate: {e}")));
                // Run the remaining checks anyway, without trust.
                match connect(first, IO_TIMEOUT).and_then(|s| handshake(s, &t.sni, no_verify, provider)) {
                    Ok(c) => c,
                    Err(e) => {
                        out.push(line(Verdict::Fail, format!("TLS handshake: {e}")));
                        return out;
                    }
                }
            }
        },
        None => match handshake(sock, &t.sni, no_verify, provider) {
            Ok(c) => c,
            Err(e) => {
                out.push(line(Verdict::Fail, format!("TLS handshake: {e}")));
                return out;
            }
        },
    };

    out.push(match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => line(Verdict::Ok, "TLS 1.3"),
        v => line(
            Verdict::Fail,
            format!(
                "{}: REALITY needs a TLS 1.3 cover",
                v.map_or("no TLS version".into(), |v| format!("{v:?}"))
            ),
        ),
    });
    let group = conn.negotiated_key_exchange_group().map(|g| g.name());
    out.push(match group {
        Some(NamedGroup::X25519MLKEM768) => line(Verdict::Ok, "key exchange X25519MLKEM768"),
        Some(NamedGroup::X25519) => line(
            Verdict::Warn,
            "key exchange X25519: browsers offer X25519MLKEM768; this cover answers with plain X25519",
        ),
        Some(g) => line(
            Verdict::Warn,
            format!("key exchange {g:?}: an unusual choice for a web site"),
        ),
        None => line(Verdict::Warn, "key exchange unknown"),
    });
    out.push(match conn.alpn_protocol() {
        Some(b"h2") => line(Verdict::Ok, "ALPN h2"),
        Some(p) => line(
            Verdict::Warn,
            format!(
                "ALPN {}: browsers expect h2 from a site like this",
                String::from_utf8_lossy(p)
            ),
        ),
        None => line(Verdict::Warn, "no ALPN: browsers expect h2 from a site like this"),
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let leaf = conn.peer_certificates().and_then(|c| c.first());
    out.push(match leaf.and_then(|c| not_after(c)) {
        None => line(Verdict::Warn, "could not read the certificate's expiry"),
        Some(t) if t <= now => line(Verdict::Fail, "certificate has expired"),
        Some(t) => {
            let days = (t - now) / 86_400;
            if days < 14 {
                line(Verdict::Warn, format!("certificate expires in {days} days"))
            } else {
                line(Verdict::Ok, format!("certificate expires in {days} days"))
            }
        }
    });
    out
}

/// Connects to the first address that answers, with the time that took,
/// trying them in order until `deadline` as the server's cover dial does.
/// Addresses that fail before it are warned about; if all fail, or the
/// deadline passes first (a slow lookup, or an address that drops SYNs),
/// that is the verdict.
fn connect_any(
    addrs: &[SocketAddr],
    deadline: Instant,
    out: &mut Vec<Line>,
) -> Option<(SocketAddr, TcpStream, Duration)> {
    let mut failed = Vec::new();
    for &addr in addrs {
        let started = Instant::now();
        let left = deadline.saturating_duration_since(started);
        if left.is_zero() {
            let spent = if failed.is_empty() {
                "the lookup".to_owned()
            } else {
                format!("the lookup and {}", failed.join(", "))
            };
            out.push(line(
                Verdict::Fail,
                format!(
                    "connect: the server gives a cover {} s to resolve and connect, and {spent} used it up",
                    crate::reality::cover::CONNECT_TIMEOUT.as_secs()
                ),
            ));
            return None;
        }
        match connect(addr, left.min(IO_TIMEOUT)) {
            Ok(s) => {
                let rtt = started.elapsed();
                if !failed.is_empty() {
                    out.push(line(
                        Verdict::Warn,
                        format!(
                            "connect to {} failed; each connection waits for that before using {addr}",
                            failed.join(", ")
                        ),
                    ));
                }
                return Some((addr, s, rtt));
            }
            Err(e) => failed.push(format!("{addr} ({e})")),
        }
    }
    out.push(line(Verdict::Fail, format!("connect failed: {}", failed.join(", "))));
    None
}

fn connect(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(s)
}

/// A TLS 1.3 or 1.2 handshake (1.2 is offered so that a 1.2-only site is
/// reported as such rather than as a failure), offering h2 and http/1.1.
fn handshake(
    mut sock: TcpStream,
    sni: &str,
    verifier: Arc<dyn ServerCertVerifier>,
    provider: &Arc<CryptoProvider>,
) -> io::Result<ClientConnection> {
    let mut config = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = ServerName::try_from(sni.to_owned()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    // Every socket operation gets what is left of the deadline (at most
    // IO_TIMEOUT), re-armed before each one, so no step can run past it.
    let arm = |sock: &TcpStream| -> io::Result<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("not finished within {} s", HANDSHAKE_DEADLINE.as_secs()),
            ));
        }
        let t = left.min(IO_TIMEOUT);
        sock.set_read_timeout(Some(t))?;
        sock.set_write_timeout(Some(t))?;
        Ok(t)
    };
    // A socket timeout reads as EAGAIN; say what it is.
    let timed_out = |t: Duration| {
        move |e: io::Error| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no progress within {} s", t.as_secs_f32()),
            ),
            _ => e,
        }
    };
    let flush = |conn: &mut ClientConnection, sock: &mut TcpStream| -> io::Result<()> {
        while conn.wants_write() {
            let t = arm(sock)?;
            match conn.write_tls(sock) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(timed_out(t)(e)),
            }
        }
        Ok(())
    };
    // One step at a time: `complete_io` loops on its own until the handshake
    // moves, which a trickle never lets it do.
    while conn.is_handshaking() {
        flush(&mut conn, &mut sock)?;
        if conn.is_handshaking() && conn.wants_read() {
            let n = loop {
                let t = arm(&sock)?;
                match conn.read_tls(&mut sock) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(timed_out(t)(e)),
                }
            };
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            conn.process_new_packets().map_err(|e| {
                // Send the alert rustls queued, as complete_io would, within
                // what is left of the deadline (none left: no alert).
                if arm(&sock).is_ok() {
                    let _ = conn.write_tls(&mut sock);
                }
                io::Error::new(io::ErrorKind::InvalidData, e)
            })?;
        }
    }
    flush(&mut conn, &mut sock)?;
    Ok(conn)
}

// ------------------------------------------------------------------ DER

/// One DER element: (tag, contents, what follows).
fn der_next(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let first = *buf.get(1)?;
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in buf.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + n)
    };
    let body = buf.get(head..head.checked_add(len)?)?;
    Some((tag, body, &buf[head + len..]))
}

/// The leaf certificate's notAfter, in Unix seconds.
pub(crate) fn not_after(cert: &[u8]) -> Option<i64> {
    let (0x30, cert, _) = der_next(cert)? else { return None };
    let (0x30, tbs, _) = der_next(cert)? else { return None };
    let mut rest = tbs;
    // Optional explicit [0] version.
    if let Some((0xa0, _, r)) = der_next(rest) {
        rest = r;
    }
    for expect in [0x02, 0x30, 0x30] {
        // serialNumber, signature, issuer
        let (tag, _, r) = der_next(rest)?;
        if tag != expect {
            return None;
        }
        rest = r;
    }
    let (0x30, validity, _) = der_next(rest)? else {
        return None;
    };
    let (_, _, after) = der_next(validity)?;
    let (tag, time, _) = der_next(after)?;
    parse_time(tag, time)
}

/// UTCTime (`YYMMDDHHMMSSZ`, YY < 50 is 20YY) or GeneralizedTime
/// (`YYYYMMDDHHMMSSZ`) to Unix seconds.
fn parse_time(tag: u8, s: &[u8]) -> Option<i64> {
    let digits = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = std::str::from_utf8(s.get(r)?).ok()?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let (year, at) = match (tag, s.len()) {
        (0x17, 13) => {
            let yy = digits(0..2)?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
        }
        (0x18, 15) => (digits(0..4)?, 4),
        _ => return None,
    };
    if s.last() != Some(&b'Z') {
        return None;
    }
    let month = digits(at..at + 2)?;
    let day = digits(at + 2..at + 4)?;
    let (h, m, sec) = (
        digits(at + 4..at + 6)?,
        digits(at + 6..at + 8)?,
        digits(at + 8..at + 10)?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    let days = crate::util::days_from_civil(year, month as u32, day as u32);
    Some(days * 86_400 + h * 3600 + m * 60 + sec)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    pub(crate) const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBlzCCAT2gAwIBAgIULcPH2X1ojVKMm9QY1NCKewitj6UwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKY292ZXIudGVzdDAeFw0yNjExMjExNzMyNDFaFw0zNjExMTgx
NzMyNDFaMBUxEzARBgNVBAMMCmNvdmVyLnRlc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAARsvn9JzS5Fz0UADuuO9Q1Ku8EvB++8sveHTqOPy4B1bbBQ6rrcnAtA
znaAYfdH7/OCG76qRWs02OR6/xzxmGTeo2swaTAMBgNVHRMBAf8EAjAAMBUGA1Ud
EQQOMAyCCmNvdmVyLnRlc3QwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsG
AQUFBwMBMB0GA1UdDgQWBBStxCnCGMsNRU/bn2aqih0x3EuaYDAKBggqhkjOPQQD
AgNIADBFAiB1nYc51PuLFKiPTjSz6tLhAJaQM/kCYkkjjFQG2ZPrCgIhAN3Yz6b9
HsMBnRb9CrrzQRZ4Xy17XAbLHnNO8RNOEW3w
-----END CERTIFICATE-----
";
    pub(crate) const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTFKwVGit+1I3LEa9
SAB591yWrO3XWqiqa+JDSt17x9GhRANCAARsvn9JzS5Fz0UADuuO9Q1Ku8EvB++8
sveHTqOPy4B1bbBQ6rrcnAtAznaAYfdH7/OCG76qRWs02OR6/xzxmGTe
-----END PRIVATE KEY-----
";
    /// `openssl x509 -enddate`: notAfter=Nov 18 17:32:41 2036 GMT.
    const NOT_AFTER: i64 = 2_110_642_361;

    fn cert() -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap()
    }

    #[test]
    fn the_expiry_is_read_from_the_certificate() {
        assert_eq!(not_after(&cert()), Some(NOT_AFTER));
        // Truncations never panic and never invent a date.
        let der = cert();
        for cut in 0..der.len() {
            assert_eq!(not_after(&der[..cut]), None);
        }
    }

    #[test]
    fn both_asn1_time_forms_decode() {
        assert_eq!(parse_time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(parse_time(0x17, b"380119031407Z"), Some(2_147_483_647));
        assert_eq!(parse_time(0x18, b"20000301000000Z"), Some(951_868_800));
        assert_eq!(parse_time(0x17, b"991231235959Z"), Some(946_684_799));
        assert_eq!(parse_time(0x17, b"701301000000Z"), None, "month 13");
        assert_eq!(parse_time(0x18, b"700101000000Z"), None, "wrong length for the tag");
        assert_eq!(parse_time(0x17, b"7001010000+0Z"), None);
    }

    /// A TLS 1.3 server with the test certificate, ALPN h2, one connection per
    /// probe handshake.
    fn server() -> SocketAddr {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert()], key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let config = Arc::new(config);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let config = Arc::clone(&config);
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut conn = rustls::ServerConnection::new(config).unwrap();
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut s).is_err() {
                            return;
                        }
                    }
                    let _ = conn.complete_io(&mut s);
                });
            }
        });
        addr
    }

    /// A cover that trickles its reply never trips the per-read timeout; the
    /// whole handshake is still bounded.
    #[test]
    fn a_trickling_cover_hits_the_handshake_deadline() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut hello = [0u8; 4096];
            let _ = std::io::Read::read(&mut s, &mut hello);
            // A handshake record header promising 16 KiB, then one byte at a time.
            let _ = std::io::Write::write_all(&mut s, &[0x16, 0x03, 0x03, 0x40, 0x00]);
            for _ in 0..100 {
                std::thread::sleep(Duration::from_millis(200));
                if std::io::Write::write_all(&mut s, &[0]).is_err() {
                    return;
                }
            }
        });
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(NoVerify(Arc::clone(&provider)));
        let started = Instant::now();
        let e = handshake(connect(addr, IO_TIMEOUT).unwrap(), "cover.test", verifier, &provider).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(started.elapsed() < HANDSHAKE_DEADLINE + Duration::from_secs(1));
    }

    fn verdict(lines: &[Line], needle: &str) -> Option<Verdict> {
        lines.iter().find(|l| l.text.contains(needle)).map(|l| l.verdict)
    }

    #[test]
    fn a_local_cover_is_probed_end_to_end() {
        let addr = server();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let target = Target {
            addr: addr.to_string(),
            sni: "cover.test".into(),
        };
        let nobody = LocalAddrs::with_addrs(vec![]);
        let none = Own {
            addrs: &nobody,
            listen: &[],
        };

        // Trusting the certificate itself: it passes for its name.
        let mut roots = RootCertStore::empty();
        roots.add(cert()).unwrap();
        let verifier: Arc<dyn ServerCertVerifier> =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .unwrap();
        let lines = probe(&target, &none, Some(&verifier), &provider);
        assert_eq!(verdict(&lines, "trusted and valid"), Some(Verdict::Ok), "{lines:?}");
        assert!(!lines.iter().any(|l| l.verdict == Verdict::Fail), "{lines:?}");

        // Any other name fails the certificate, and every other check still runs.
        let other = Target {
            addr: addr.to_string(),
            sni: "other.test".into(),
        };
        let lines = probe(&other, &none, Some(&verifier), &provider);
        assert_eq!(verdict(&lines, "certificate:"), Some(Verdict::Fail), "{lines:?}");
        assert_eq!(verdict(&lines, "TLS 1.3"), Some(Verdict::Ok), "{lines:?}");
        assert_eq!(verdict(&lines, "ALPN h2"), Some(Verdict::Ok), "{lines:?}");
        assert_eq!(verdict(&lines, "expires in"), Some(Verdict::Ok), "{lines:?}");
        assert!(verdict(&lines, "key exchange").is_some(), "{lines:?}");

        // A cover that is this server's own listener loops; a local site on
        // another port is a legitimate cover.
        let loopback = LocalAddrs::with_addrs(vec!["127.0.0.1".parse().unwrap()]);
        let any: SocketAddr = format!("0.0.0.0:{}", addr.port()).parse().unwrap();
        let own = Own {
            addrs: &loopback,
            listen: &[any],
        };
        let lines = probe(&target, &own, None, &provider);
        assert_eq!(verdict(&lines, "loop"), Some(Verdict::Fail), "{lines:?}");
        assert_eq!(lines.len(), 1, "nothing is dialled: {lines:?}");
        let elsewhere: SocketAddr = "0.0.0.0:1".parse().unwrap();
        let own = Own {
            addrs: &loopback,
            listen: &[elsewhere],
        };
        assert_eq!(verdict(&probe(&target, &own, None, &provider), "loop"), None);

        // Family and unspecified checks in Own::is_self.
        let v4_any: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let v6_any: SocketAddr = "[::]:443".parse().unwrap();
        let own_v4 = Own {
            addrs: &nobody,
            listen: &[v4_any],
        };
        assert!(own_v4.is_self("127.0.0.2:443".parse().unwrap()));
        assert!(own_v4.is_self("0.0.0.0:443".parse().unwrap()));
        assert!(!own_v4.is_self("[::1]:443".parse().unwrap()));
        let own_v6 = Own {
            addrs: &nobody,
            listen: &[v6_any],
        };
        assert!(own_v6.is_self("127.0.0.1:443".parse().unwrap()));
        assert!(own_v6.is_self("[::1]:443".parse().unwrap()));
    }

    #[test]
    fn a_dead_first_address_is_a_warning_when_a_later_one_answers() {
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let mut out = Vec::new();
        let (used, _, _) = connect_any(
            &[dead_addr, live.local_addr().unwrap()],
            Instant::now() + IO_TIMEOUT,
            &mut out,
        )
        .expect("second answers");
        assert_eq!(used, live.local_addr().unwrap());
        assert!(matches!(out.as_slice(), [l] if l.verdict == Verdict::Warn && l.text.contains(&dead_addr.to_string())));

        let mut out = Vec::new();
        assert!(connect_any(&[dead_addr], Instant::now() + IO_TIMEOUT, &mut out).is_none());
        assert!(matches!(out.as_slice(), [l] if l.verdict == Verdict::Fail));
    }

    /// An address that drops SYNs uses up the budget the server gives a
    /// cover, so a later address that would answer does not save the check.
    /// Relies on Linux `listen(0)` dropping SYNs once the 1-slot queue fills.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_silent_first_address_uses_up_the_budget() {
        // A full accept queue drops further SYNs: the connect just hangs.
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let silent = sock.listen(0).unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let fillers: Vec<_> = (0..4)
            .filter_map(|_| TcpStream::connect_timeout(&silent_addr, Duration::from_millis(200)).ok())
            .collect();
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut out = Vec::new();
        let started = Instant::now();
        let got = connect_any(
            &[silent_addr, live.local_addr().unwrap()],
            Instant::now() + Duration::from_millis(300),
            &mut out,
        );
        assert!(got.is_none(), "the live address comes too late");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            matches!(out.as_slice(), [l] if l.verdict == Verdict::Fail && l.text.contains("used it up")),
            "{:?}",
            out.iter().map(|l| &l.text).collect::<Vec<_>>()
        );
        drop(fillers);
    }

    /// Time already spent (on the lookup) comes out of the same budget.
    #[test]
    fn a_spent_budget_fails_before_connecting() {
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut out = Vec::new();
        assert!(connect_any(&[live.local_addr().unwrap()], Instant::now(), &mut out).is_none());
        assert!(
            matches!(out.as_slice(), [l] if l.verdict == Verdict::Fail && l.text.contains("the lookup used it up"))
        );
    }
}
