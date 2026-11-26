//! Cover management: health/failover, the bounded reader that learns the
//! cover's ServerHello and record shape, and the background prober that learns
//! its post-Finished NewSessionTicket profile.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

use super::handshake::ServerHelloTemplate;
use crate::config::split_host_port;
use crate::tls::hello::ClientHello;
use crate::tls::record::{CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, HEADER_LEN, MAX_CIPHERTEXT};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// What `fill_now` buffers at most: a handful of full records, far more than
/// a handshake's pre-Finished tickets.
const FILL_NOW_MAX: usize = 8 * (HEADER_LEN + MAX_CIPHERTEXT);
pub const FLIGHT_BUDGET: Duration = Duration::from_secs(3);
const COALESCED_THRESHOLD: usize = 512;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Encrypted-handshake record layout of the cover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Shape {
    #[default]
    None,
    Coalesced {
        wire_len: usize,
    },
    Positional {
        wire_lens: [usize; 4],
        pre_cfin_nst: Option<usize>,
    },
}

/// What was learned from the cover's reply.
#[derive(Clone, Debug, Default)]
pub struct CoverFlight {
    pub template: Option<ServerHelloTemplate>,
    pub emit_ccs: bool,
    pub shape: Shape,
}

/// Wire lengths of the NewSessionTicket records to send after the client's
/// Finished. A length of 0 means "natural size".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketProfile {
    pub wire_lens: Vec<usize>,
}

impl Default for TicketProfile {
    fn default() -> Self {
        TicketProfile { wire_lens: vec![0, 0] }
    }
}

#[derive(Debug)]
pub enum ReadErr {
    Eof,
    Timeout,
    Io,
    Bad,
}

/// Splits a byte stream into whole TLS records, remembering what it over-read.
#[derive(Default)]
pub struct RecReader {
    pub buf: Vec<u8>,
}

impl RecReader {
    pub fn take(&mut self) -> Result<Option<Vec<u8>>, ReadErr> {
        if self.buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let len = usize::from(u16::from_be_bytes([self.buf[3], self.buf[4]]));
        if self.buf[1] != 3 || len == 0 || len > MAX_CIPHERTEXT {
            return Err(ReadErr::Bad);
        }
        if self.buf.len() < HEADER_LEN + len {
            return Ok(None);
        }
        let rest = self.buf.split_off(HEADER_LEN + len);
        Ok(Some(std::mem::replace(&mut self.buf, rest)))
    }

    pub async fn next(&mut self, sock: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, ReadErr> {
        let mut tmp = [0_u8; 8192];
        loop {
            if let Some(r) = self.take()? {
                return Ok(r);
            }
            match timeout_at(deadline, sock.read(&mut tmp)).await {
                Err(_) => return Err(ReadErr::Timeout),
                Ok(Err(_)) => return Err(ReadErr::Io),
                Ok(Ok(0)) => return Err(ReadErr::Eof),
                Ok(Ok(n)) => self.buf.extend_from_slice(&tmp[..n]),
            }
        }
    }

    /// Pulls what is already in the socket buffer without waiting, up to
    /// `FILL_NOW_MAX` buffered: with large receive buffers a cover that
    /// streams would otherwise be read for as long as it outruns the loop.
    pub fn fill_now(&mut self, sock: &TcpStream) {
        let mut tmp = [0_u8; 16 * 1024];
        while self.buf.len() < FILL_NOW_MAX {
            match sock.try_read(&mut tmp) {
                Ok(n @ 1..) => self.buf.extend_from_slice(&tmp[..n]),
                _ => break,
            }
        }
    }
}

/// Reads the cover's reply to the forwarded ClientHello. Never fails: whatever
/// could not be learned degrades to defaults (no template and/or no shaping).
pub async fn read_flight(sock: &mut TcpStream, hello: &ClientHello, budget: Duration) -> CoverFlight {
    let deadline = Instant::now() + budget;
    let mut rd = RecReader::default();
    let mut out = CoverFlight::default();
    let Ok(rec) = rd.next(sock, deadline).await else {
        return out;
    };
    if rec[0] != CT_HANDSHAKE {
        return out;
    }
    let Some(template) = ServerHelloTemplate::parse(&rec[HEADER_LEN..], hello) else {
        return out;
    };
    out.template = Some(template);
    // Most servers send the compatibility CCS; assume so if we run out of time.
    out.emit_ccs = true;

    let Ok(mut rec) = rd.next(sock, deadline).await else {
        return out;
    };
    if rec[0] == CT_CHANGE_CIPHER_SPEC {
        if rec[HEADER_LEN..] != [1] {
            return out;
        }
        out.emit_ccs = true;
        let Ok(next) = rd.next(sock, deadline).await else {
            return out;
        };
        rec = next;
    } else {
        out.emit_ccs = false;
    }
    if rec[0] != CT_APPLICATION_DATA {
        return out;
    }
    if rec.len() >= COALESCED_THRESHOLD {
        out.shape = Shape::Coalesced { wire_len: rec.len() };
        return out;
    }
    let mut wire_lens = [rec.len(), 0, 0, 0];
    for slot in wire_lens.iter_mut().skip(1) {
        match rd.next(sock, deadline).await {
            Ok(r) if r[0] == CT_APPLICATION_DATA => *slot = r.len(),
            _ => return out,
        }
    }
    rd.fill_now(sock);
    let pre_cfin_nst = (rd.buf.len() >= HEADER_LEN && rd.buf[0] == CT_APPLICATION_DATA && rd.buf[1] == 3)
        .then(|| usize::from(u16::from_be_bytes([rd.buf[3], rd.buf[4]])))
        .filter(|l| (1..=MAX_CIPHERTEXT).contains(l))
        .map(|l| HEADER_LEN + l);
    out.shape = Shape::Positional {
        wire_lens,
        pre_cfin_nst,
    };
    out
}

#[derive(Clone)]
pub struct Covers {
    inner: Arc<Inner>,
    /// Handle of the background prober. Kept outside `Inner` so a reload can
    /// abort it: leaving it there would make the spawned task own a handle to
    /// itself and the loop would never stop dialling the retired cover list.
    prober: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

struct Inner {
    list: Vec<String>,
    snis: Vec<String>,
    current: AtomicUsize,
    healthy: Vec<AtomicBool>,
    profiles: Mutex<Vec<Option<TicketProfile>>>,
    started: AtomicBool,
}

impl Covers {
    pub fn new(covers: &[String], server_names: &[String]) -> Self {
        let fallback_sni = server_names
            .iter()
            .find(|n| !n.starts_with("*."))
            .cloned()
            .unwrap_or_default();
        let snis = covers
            .iter()
            .map(|c| match split_host_port(c) {
                Some((h, _)) if h.parse::<std::net::IpAddr>().is_err() => h.to_owned(),
                _ => fallback_sni.clone(),
            })
            .collect();
        Covers {
            inner: Arc::new(Inner {
                list: covers.to_vec(),
                snis,
                current: AtomicUsize::new(0),
                healthy: covers.iter().map(|_| AtomicBool::new(true)).collect(),
                profiles: Mutex::new(vec![None; covers.len()]),
                started: AtomicBool::new(false),
            }),
            prober: Arc::new(Mutex::new(None)),
        }
    }

    /// `host:port` of the cover currently believed healthy. Test-only: the
    /// accept path goes through `connect()`, which applies failover.
    #[cfg(test)]
    pub fn current(&self) -> String {
        let i = self.inner.current.load(Ordering::Relaxed);
        self.inner
            .list
            .get(i)
            .or(self.inner.list.first())
            .cloned()
            .unwrap_or_default()
    }

    pub fn ticket_profile(&self) -> TicketProfile {
        let i = self.inner.current.load(Ordering::Relaxed);
        self.inner
            .profiles
            .lock()
            .ok()
            .and_then(|p| p.get(i).cloned().flatten())
            .unwrap_or_default()
    }

    fn pick_current(&self) {
        let first = self
            .inner
            .healthy
            .iter()
            .position(|h| h.load(Ordering::Relaxed))
            .unwrap_or(0);
        self.inner.current.store(first, Ordering::Relaxed);
    }

    /// Connects to the current cover, then to the others in order.
    pub async fn connect(&self) -> Option<TcpStream> {
        let n = self.inner.list.len();
        let start = self.inner.current.load(Ordering::Relaxed);
        for k in 0..n {
            let i = (start + k) % n;
            if let Some(s) = connect_to(&self.inner.list[i]).await {
                if k > 0 {
                    self.inner.healthy[i].store(true, Ordering::Relaxed);
                    self.inner.current.store(i, Ordering::Relaxed);
                }
                return Some(s);
            }
            self.inner.healthy[i].store(false, Ordering::Relaxed);
            self.pick_current();
            crate::log!(1, "cover_connect_failed", index = i);
        }
        None
    }

    /// Starts the background prober once. A no-op outside a tokio runtime.
    pub fn start_prober(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.inner.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = self.clone();
        let task = handle.spawn(async move {
            loop {
                let mut all_ok = true;
                for i in 0..this.inner.list.len() {
                    let result = probe(&this.inner.list[i], &this.inner.snis[i]).await;
                    this.inner.healthy[i].store(result.is_some(), Ordering::Relaxed);
                    match result {
                        Some(p) => {
                            if let Ok(mut profiles) = this.inner.profiles.lock() {
                                profiles[i] = Some(p);
                            }
                        }
                        None => all_ok = false,
                    }
                }
                this.pick_current();
                tokio::time::sleep(Duration::from_secs(if all_ok { 600 } else { 30 })).await;
            }
        });
        if let Ok(mut slot) = self.prober.lock() {
            *slot = Some(task);
        }
    }

    /// Stops the background prober, if one is running. Called when a reload
    /// retires this generation, so the old cover list stops being dialled.
    pub fn stop_prober(&self) {
        if let Ok(mut slot) = self.prober.lock() {
            if let Some(task) = slot.take() {
                task.abort();
            }
        }
        self.inner.started.store(false, Ordering::SeqCst);
    }
}

async fn connect_to(addr: &str) -> Option<TcpStream> {
    let (host, port) = split_host_port(addr)?;
    let s = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    crate::net::tune_stream(&s);
    Some(s)
}

#[derive(Debug)]
pub(crate) struct NoVerify(pub(crate) Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Completes a TLS 1.3 handshake with the cover and records the wire lengths
/// of the encrypted records that follow our Finished. `None` = unusable cover.
async fn probe(addr: &str, sni: &str) -> Option<TicketProfile> {
    timeout(PROBE_TIMEOUT, probe_inner(addr, sni)).await.ok().flatten()
}

async fn probe_inner(addr: &str, sni: &str) -> Option<TicketProfile> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).ok()?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).ok()?;

    let started = Instant::now();
    let mut sock = connect_to(addr).await?;
    let rtt = started.elapsed();
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut rd = RecReader::default();

    let flush = |conn: &mut rustls::ClientConnection| {
        let mut out = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut out).ok()?;
        }
        Some(out)
    };
    while conn.is_handshaking() {
        let out = flush(&mut conn)?;
        if !out.is_empty() {
            sock.write_all(&out).await.ok()?;
        }
        let rec = rd.next(&mut sock, deadline).await.ok()?;
        feed(&mut conn, &rec)?;
    }
    // Records already here were sent before the server saw our Finished.
    rd.fill_now(&sock);
    while rd.take().ok()?.is_some() {}
    let out = flush(&mut conn)?;
    sock.write_all(&out).await.ok()?;

    let window = (rtt * 3).max(Duration::from_millis(300)).min(Duration::from_secs(2));
    let end = Instant::now() + window;
    let mut wire_lens = Vec::new();
    while wire_lens.len() < 8 {
        match rd.next(&mut sock, end).await {
            Ok(rec) if rec[0] == CT_APPLICATION_DATA => wire_lens.push(rec.len()),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Some(TicketProfile { wire_lens })
}

fn feed(conn: &mut rustls::ClientConnection, mut rec: &[u8]) -> Option<()> {
    while !rec.is_empty() {
        conn.read_tls(&mut rec).ok()?;
        conn.process_new_packets().ok()?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reality::handshake::tests::{client_hello, server_hello_msg};
    use tokio::net::TcpListener;

    fn rec(ct: u8, len: usize) -> Vec<u8> {
        let mut v = vec![ct, 3, 3, (len >> 8) as u8, len as u8];
        v.extend(std::iter::repeat_n(0xab, len));
        v
    }

    async fn run(canned: Vec<u8>, hello: ClientHello) -> CoverFlight {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(&canned).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        read_flight(&mut c, &hello, Duration::from_millis(600)).await
    }

    fn hs_record(msg: &[u8]) -> Vec<u8> {
        let mut v = vec![22, 3, 3, (msg.len() >> 8) as u8, msg.len() as u8];
        v.extend_from_slice(msg);
        v
    }

    #[tokio::test]
    async fn coalesced_cover() {
        let hello = client_hello();
        let mut wire = hs_record(&server_hello_msg(&hello, 0x1301));
        wire.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        wire.extend(rec(23, 2500));
        let f = run(wire, hello).await;
        assert!(f.template.is_some());
        assert!(f.emit_ccs);
        assert_eq!(f.shape, Shape::Coalesced { wire_len: 2505 });
    }

    #[tokio::test]
    async fn positional_cover_without_ccs_and_with_fifth_record() {
        let hello = client_hello();
        let mut wire = hs_record(&server_hello_msg(&hello, 0x1301));
        for l in [30, 400, 90, 58] {
            wire.extend(rec(23, l));
        }
        wire.extend(rec(23, 250));
        let f = run(wire, hello).await;
        assert!(!f.emit_ccs);
        assert_eq!(
            f.shape,
            Shape::Positional {
                wire_lens: [35, 405, 95, 63],
                pre_cfin_nst: Some(255)
            }
        );
    }

    #[tokio::test]
    async fn positional_cover_without_fifth_record() {
        let hello = client_hello();
        let mut wire = hs_record(&server_hello_msg(&hello, 0x1301));
        wire.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        for l in [30, 400, 90, 58] {
            wire.extend(rec(23, l));
        }
        let f = run(wire, hello).await;
        assert_eq!(
            f.shape,
            Shape::Positional {
                wire_lens: [35, 405, 95, 63],
                pre_cfin_nst: None
            }
        );
    }

    #[tokio::test]
    async fn unusable_replies_degrade_to_defaults() {
        let hello = client_hello();
        // Not a handshake record.
        let f = run(rec(23, 100), hello.clone()).await;
        assert!(f.template.is_none() && f.shape == Shape::None);
        // Truncated flight: template kept, no shaping.
        let mut wire = hs_record(&server_hello_msg(&hello, 0x1301));
        wire.extend(rec(23, 30));
        wire.extend(rec(23, 30));
        let f = run(wire, hello.clone()).await;
        assert!(f.template.is_some());
        assert_eq!(f.shape, Shape::None);
        // Suite the client did not offer.
        let wire = hs_record(&server_hello_msg(&hello, 0x1302));
        assert!(run(wire, hello).await.template.is_none());
    }

    /// The prober against a real rustls TLS 1.3 server that sends tickets.
    #[tokio::test]
    async fn prober_learns_ticket_profile() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let der = crate::reality::cert::build_der(&public, 1_800_000_000, [5; 16]);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()).into())
            .unwrap();
        let certified = rustls::sign::CertifiedKey::new(vec![rustls::pki_types::CertificateDer::from(der)], key);
        let mut sc = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        sc.send_tls13_tickets = 2;
        let acceptor = Arc::new(sc);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut conn = rustls::ServerConnection::new(acceptor).unwrap();
            let mut rd = RecReader::default();
            let deadline = Instant::now() + Duration::from_secs(5);
            while conn.is_handshaking() {
                let rec = rd.next(&mut s, deadline).await.unwrap();
                let mut r = &rec[..];
                while !r.is_empty() {
                    conn.read_tls(&mut r).unwrap();
                    conn.process_new_packets().unwrap();
                }
                let mut out = Vec::new();
                while conn.wants_write() {
                    conn.write_tls(&mut out).unwrap();
                }
                s.write_all(&out).await.unwrap();
            }
            let mut out = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut out).unwrap();
            }
            s.write_all(&out).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let profile = probe(&addr.to_string(), "localhost").await.expect("probe");
        // rustls without a ticketer sends a single placeholder ticket.
        assert!(!profile.wire_lens.is_empty(), "{profile:?}");
        assert!(profile.wire_lens.iter().all(|l| *l > 40));
    }

    #[test]
    fn rec_reader_splits_and_rejects() {
        let mut r = RecReader {
            buf: [rec(23, 3), rec(22, 2)].concat(),
        };
        r.buf.extend_from_slice(&[23, 3]);
        assert_eq!(r.take().unwrap().unwrap().len(), 8);
        assert_eq!(r.take().unwrap().unwrap().len(), 7);
        assert!(r.take().unwrap().is_none());
        r.buf = vec![23, 4, 3, 0, 5];
        assert!(r.take().is_err());
    }

    #[test]
    fn covers_pick_and_sni() {
        let c = Covers::new(
            &["1.2.3.4:443".into(), "cover.test:443".into()],
            &["*.w.test".into(), "real.test".into()],
        );
        assert_eq!(c.current(), "1.2.3.4:443");
        assert_eq!(c.inner.snis, vec!["real.test", "cover.test"]);
        c.inner.healthy[0].store(false, Ordering::Relaxed);
        c.pick_current();
        assert_eq!(c.current(), "cover.test:443");
        assert_eq!(c.ticket_profile(), TicketProfile::default());
    }
}
