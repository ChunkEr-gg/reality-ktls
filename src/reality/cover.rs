//! Cover management: health/failover, the bounded reader that learns the
//! cover's ServerHello and record shape, and the background prober that learns
//! its post-Finished NewSessionTicket profile.

use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

use super::handshake::ServerHelloTemplate;
use crate::config::split_host_port;
use crate::host::HostAddrs;
use crate::session::stream::write_all_counted;
use crate::tls::conn;
use crate::tls::hello::ClientHello;
#[cfg(feature = "client")]
use crate::tls::record::record_len;
use crate::tls::record::{CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, HEADER_LEN, MAX_CIPHERTEXT};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// What `fill_now` buffers at most: a handful of full records, far more than
/// a handshake's pre-Finished tickets.
const FILL_NOW_MAX: usize = 8 * (HEADER_LEN + MAX_CIPHERTEXT);
pub const FLIGHT_BUDGET: Duration = Duration::from_secs(3);
/// After receiving a >= 512 B encrypted record (cert/finished), bound waiting
/// for further positional records so 2- or 3-record covers don't stall 3s.
const INTER_RECORD_BUDGET: Duration = Duration::from_millis(100);
const COALESCED_THRESHOLD: usize = 512;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Wait before starting the next cover in parallel when several are configured.
const COVER_FAILOVER_DELAY: Duration = Duration::from_millis(1500);
const REC_BUF_INIT: usize = 4096;

static DEFAULT_TICKET_PROFILE: LazyLock<Arc<TicketProfile>> = LazyLock::new(|| Arc::new(TicketProfile::default()));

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

/// Splits a byte stream into whole TLS records using a cursor buffer, reading
/// directly into `buf` without per-record allocations or stack bounce buffers.
#[derive(Default)]
pub struct RecReader {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
}

impl RecReader {
    #[cfg(test)]
    fn from_bytes(bytes: Vec<u8>) -> Self {
        let filled = bytes.len();
        Self {
            buf: bytes,
            pos: 0,
            filled,
        }
    }

    pub fn remaining(&self) -> &[u8] {
        &self.buf[self.pos..self.filled]
    }

    /// Whether the next record can be had without reading.
    #[cfg(feature = "client")]
    pub fn has_record(&self) -> bool {
        matches!(record_len(self.remaining()), Ok(Some(len)) if len <= self.remaining().len())
    }

    pub fn into_remaining(mut self) -> Vec<u8> {
        if self.pos == self.filled {
            return Vec::new();
        }
        self.compact();
        self.buf.truncate(self.filled);
        self.buf
    }

    /// Moves what is not consumed yet to the front of `buf`.
    fn compact(&mut self) {
        self.buf.copy_within(self.pos..self.filled, 0);
        self.filled -= self.pos;
        self.pos = 0;
    }

    /// The length of its body that the next record's header gives.
    fn body_len(&self) -> Option<usize> {
        let &[_, _, _, hi, lo] = self.remaining().first_chunk()?;
        Some(u16::from_be_bytes([hi, lo]).into())
    }

    /// Consumes the next complete TLS record and returns its range inside `buf`.
    pub fn take_range(&mut self) -> Result<Option<Range<usize>>, ReadErr> {
        let Some(len) = self.body_len() else {
            return Ok(None);
        };
        if self.buf[self.pos + 1] != 3 || len == 0 || len > MAX_CIPHERTEXT {
            return Err(ReadErr::Bad);
        }
        let record = self.pos..self.pos + HEADER_LEN + len;
        if record.end > self.filled {
            return Ok(None);
        }
        self.pos = record.end;
        Ok(Some(record))
    }

    fn ensure_read_space(&mut self) {
        if self.pos == self.filled || self.filled == self.buf.len() {
            self.compact();
        }
        let need = self
            .body_len()
            .map_or(REC_BUF_INIT, |len| HEADER_LEN + len.min(MAX_CIPHERTEXT));
        let target = (self.pos + need).max(self.filled + REC_BUF_INIT);
        if self.buf.len() < self.pos + need || self.filled == self.buf.len() {
            let new_len = target.min(FILL_NOW_MAX).max(self.pos + need);
            if new_len > self.buf.len() {
                self.buf.resize(new_len, 0);
            }
        }
    }

    async fn next_range(&mut self, sock: &mut TcpStream, deadline: Instant) -> Result<Range<usize>, ReadErr> {
        loop {
            if let Some(r) = self.take_range()? {
                return Ok(r);
            }
            self.ensure_read_space();
            match timeout_at(deadline, sock.read(&mut self.buf[self.filled..])).await {
                Err(_) => return Err(ReadErr::Timeout),
                Ok(Err(_)) => return Err(ReadErr::Io),
                Ok(Ok(0)) => return Err(ReadErr::Eof),
                Ok(Ok(n)) => self.filled += n,
            }
        }
    }

    pub async fn next_slice(&mut self, sock: &mut TcpStream, deadline: Instant) -> Result<&[u8], ReadErr> {
        let range = self.next_range(sock, deadline).await?;
        Ok(&self.buf[range])
    }

    pub async fn next_mut(&mut self, sock: &mut TcpStream, deadline: Instant) -> Result<&mut [u8], ReadErr> {
        let range = self.next_range(sock, deadline).await?;
        Ok(&mut self.buf[range])
    }

    /// Pulls what is already in the socket buffer without waiting, up to
    /// `FILL_NOW_MAX` buffered: with large receive buffers a cover that
    /// streams would otherwise be read for as long as it outruns the loop.
    pub fn fill_now(&mut self, sock: &TcpStream) {
        self.compact();
        while self.filled < FILL_NOW_MAX {
            if self.filled == self.buf.len() {
                let next = (self.buf.len().max(REC_BUF_INIT) * 2).min(FILL_NOW_MAX);
                self.buf.resize(next, 0);
            }
            match sock.try_read(&mut self.buf[self.filled..]) {
                Ok(n @ 1..) => self.filled += n,
                _ => break,
            }
        }
    }
}

/// Reads the cover's reply to the forwarded ClientHello. Never fails: whatever
/// could not be learned degrades to defaults (no template and/or no shaping).
pub async fn read_flight(sock: &mut TcpStream, hello: &ClientHello, budget: Duration) -> CoverFlight {
    let mut out = CoverFlight::default();
    let _ = learn_flight(sock, hello, Instant::now() + budget, &mut out).await;
    out
}

/// Puts what it learns into `out`. `None` if it stopped before the end.
async fn learn_flight(
    sock: &mut TcpStream,
    hello: &ClientHello,
    deadline: Instant,
    out: &mut CoverFlight,
) -> Option<()> {
    let mut rd = RecReader::default();
    let rec = rd.next_slice(sock, deadline).await.ok()?;
    if rec[0] != CT_HANDSHAKE {
        return None;
    }
    out.template = Some(ServerHelloTemplate::parse(&rec[HEADER_LEN..], hello)?);
    // Most servers send the compatibility CCS; assume so if we run out of time.
    out.emit_ccs = true;

    let mut first = rd.next_slice(sock, deadline).await.ok()?;
    out.emit_ccs = first[0] == CT_CHANGE_CIPHER_SPEC;
    if out.emit_ccs {
        if first[HEADER_LEN..] != [1] {
            return None;
        }
        first = rd.next_slice(sock, deadline).await.ok()?;
    }
    if first[0] != CT_APPLICATION_DATA {
        return None;
    }
    let first_len = first.len();
    if first_len >= COALESCED_THRESHOLD {
        out.shape = Shape::Coalesced { wire_len: first_len };
        return Some(());
    }
    let mut wire_lens = [first_len, 0, 0, 0];
    let mut total_enc = first_len;
    for slot in wire_lens.iter_mut().skip(1) {
        // Once we have received >= COALESCED_THRESHOLD bytes of encrypted
        // handshake data (the certificate), bound waiting for any remaining
        // slots so 2- or 3-record covers degrade promptly instead of stalling
        // for the full FLIGHT_BUDGET.
        let step_deadline = if total_enc >= COALESCED_THRESHOLD {
            deadline.min(Instant::now() + INTER_RECORD_BUDGET)
        } else {
            deadline
        };
        let rec = rd.next_slice(sock, step_deadline).await.ok()?;
        if rec[0] != CT_APPLICATION_DATA {
            return None;
        }
        *slot = rec.len();
        total_enc += rec.len();
    }
    rd.fill_now(sock);
    let pre_cfin_nst = rd
        .body_len()
        .filter(|l| rd.remaining().starts_with(&[CT_APPLICATION_DATA, 3]) && (1..=MAX_CIPHERTEXT).contains(l))
        .map(|l| HEADER_LEN + l);
    out.shape = Shape::Positional {
        wire_lens,
        pre_cfin_nst,
    };
    Some(())
}

/// A connection to the cover that is told what the client sends, perhaps
/// before anybody knows whether the client is one of ours.
pub struct Listening {
    pub sock: TcpStream,
    told: usize,
}

impl Listening {
    pub fn new(sock: TcpStream) -> Self {
        Self { sock, told: 0 }
    }

    /// Passes on what is new in `wire`, which is all that the client has sent.
    /// If the future is dropped, the next call goes on from there.
    pub async fn tell(&mut self, wire: &[u8]) -> io::Result<()> {
        write_all_counted(&self.sock, &wire[self.told..], |n| self.told += n as usize).await
    }
}

#[derive(Clone)]
pub struct Covers {
    inner: Arc<Inner>,
}

struct Inner {
    list: Vec<String>,
    snis: Vec<String>,
    /// `None` for a cover without a valid port, which is never dialed.
    addrs: Vec<Option<HostAddrs>>,
    current: AtomicUsize,
    healthy: Vec<AtomicBool>,
    profiles: RwLock<Vec<Option<Arc<TicketProfile>>>>,
}

impl Covers {
    pub fn new(covers: &[String], server_names: &[String]) -> Self {
        let fallback_sni = server_names
            .iter()
            .find(|n| !n.starts_with("*."))
            .cloned()
            .or_else(|| {
                server_names
                    .iter()
                    .find_map(|n| n.strip_prefix("*."))
                    .map(|suffix| format!("www.{suffix}"))
            })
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
                addrs: covers
                    .iter()
                    .map(|c| split_host_port(c).map(|(host, port)| HostAddrs::new(host, port)))
                    .collect(),
                current: AtomicUsize::new(0),
                healthy: covers.iter().map(|_| AtomicBool::new(true)).collect(),
                profiles: RwLock::new(vec![None; covers.len()]),
            }),
        }
    }

    /// Carries learned ticket profiles for unchanged covers across SIGHUP reloads.
    pub fn inherit_profiles(&self, previous: &Covers) {
        let Ok(prev) = previous.inner.profiles.read() else {
            return;
        };
        let Ok(mut cur) = self.inner.profiles.write() else {
            return;
        };
        for (i, addr) in self.inner.list.iter().enumerate() {
            if let Some(j) = previous.inner.list.iter().position(|p| p == addr)
                && let Some(profile) = prev.get(j).and_then(|p| p.as_ref())
            {
                cur[i] = Some(Arc::clone(profile));
            }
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

    pub fn ticket_profile(&self) -> Arc<TicketProfile> {
        let i = self.inner.current.load(Ordering::Relaxed);
        self.inner
            .profiles
            .read()
            .ok()
            .and_then(|p| p.get(i).and_then(|v| v.as_ref()).map(Arc::clone))
            .unwrap_or_else(|| Arc::clone(&DEFAULT_TICKET_PROFILE))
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

    /// Connects to the current cover, racing fallbacks under one `CONNECT_TIMEOUT`
    /// budget so a blackholed primary cannot stall failover for 5 s per host.
    pub async fn connect(&self) -> Option<TcpStream> {
        let n = self.inner.list.len();
        if n == 0 {
            return None;
        }
        let start = self.inner.current.load(Ordering::Relaxed) % n;
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        if n == 1 {
            if let Some(s) = self.connect_index_by(start, deadline).await {
                return Some(s);
            }
            self.inner.healthy[start].store(false, Ordering::Relaxed);
            self.pick_current();
            crate::log!(1, "cover_connect_failed", index = start);
            return None;
        }
        let mut order = (0..n).map(|k| (start + k) % n);
        let mut pending = tokio::task::JoinSet::new();
        let mut next_launch = Instant::now();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            if now >= next_launch
                && let Some(i) = order.next()
            {
                let covers = self.clone();
                pending.spawn(async move { (i, covers.connect_index_by(i, deadline).await) });
                next_launch = now + COVER_FAILOVER_DELAY;
            }
            if pending.is_empty() {
                return None;
            }
            let wait_next = if order.len() > 0 {
                next_launch.min(deadline)
            } else {
                deadline
            };
            tokio::select! {
                biased;
                res = pending.join_next() => match res {
                    Some(Ok((i, Some(s)))) => {
                        if i != start {
                            self.inner.healthy[i].store(true, Ordering::Relaxed);
                            self.inner.current.store(i, Ordering::Relaxed);
                        }
                        return Some(s);
                    }
                    Some(Ok((i, None))) => {
                        self.inner.healthy[i].store(false, Ordering::Relaxed);
                        self.pick_current();
                        crate::log!(1, "cover_connect_failed", index = i);
                        next_launch = Instant::now();
                    }
                    Some(Err(_)) | None => {}
                },
                () = tokio::time::sleep_until(wait_next) => {}
            }
        }
    }

    /// Most covers only answer one ClientHello, whose end must not wait for an
    /// acknowledgement. `splice_cover` turns on keepalive for the others.
    async fn connect_index(&self, i: usize) -> Option<TcpStream> {
        self.connect_index_by(i, Instant::now() + CONNECT_TIMEOUT).await
    }

    async fn connect_index_by(&self, i: usize, deadline: Instant) -> Option<TcpStream> {
        let host = self.inner.addrs[i].as_ref()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let cover = host.dial(remaining).await.ok()?;
        let _ = cover.set_nodelay(true);
        Some(cover)
    }

    /// The server owns this task and cancels it whenever it retires
    /// the generation, even if old sessions still need their covers.
    pub async fn probe_loop(self) {
        loop {
            let mut all_ok = true;
            for i in 0..self.inner.list.len() {
                let result = probe_cover(&self, i).await;
                self.inner.healthy[i].store(result.is_some(), Ordering::Relaxed);
                match result {
                    Some(p) => {
                        if let Ok(mut profiles) = self.inner.profiles.write() {
                            profiles[i] = Some(Arc::new(p));
                        }
                    }
                    None => all_ok = false,
                }
            }
            self.pick_current();
            tokio::time::sleep(Duration::from_secs(if all_ok { 600 } else { 30 })).await;
        }
    }
}

#[cfg(test)]
async fn connect_to(addr: &str) -> Option<TcpStream> {
    let (host, port) = split_host_port(addr)?;
    let s = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    crate::net::tune_stream(&s);
    Some(s)
}

/// Accepts whatever certificate a cover has.
pub(crate) fn no_verify(provider: &rustls::crypto::CryptoProvider) -> Arc<dyn ServerCertVerifier> {
    conn::verifier(provider.signature_verification_algorithms, |_, _, _, _, _| Ok(()))
}

/// Completes a TLS 1.3 handshake with cover `i` using Happy Eyeballs and
/// records the wire lengths of post-Finished tickets. `None` = unusable cover.
async fn probe_cover(covers: &Covers, i: usize) -> Option<TicketProfile> {
    timeout(PROBE_TIMEOUT, async {
        let started = Instant::now();
        let sock = covers.connect_index(i).await?;
        let rtt = started.elapsed();
        probe_stream(sock, &covers.inner.snis[i], rtt).await
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
async fn probe(addr: &str, sni: &str) -> Option<TicketProfile> {
    timeout(PROBE_TIMEOUT, async {
        let started = Instant::now();
        let sock = connect_to(addr).await?;
        let rtt = started.elapsed();
        probe_stream(sock, sni, rtt).await
    })
    .await
    .ok()
    .flatten()
}

async fn probe_stream(mut sock: TcpStream, sni: &str, rtt: Duration) -> Option<TicketProfile> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(no_verify(&provider))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).ok()?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).ok()?;

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut rd = RecReader::default();

    let mut out = Vec::new();
    while conn.is_handshaking() {
        conn::flush(&mut conn, &mut sock, &mut out).await.ok()?;
        let mut rec = rd.next_slice(&mut sock, deadline).await.ok()?;
        while !rec.is_empty() {
            conn.read_tls(&mut rec).ok()?;
            conn.process_new_packets().ok()?;
        }
    }
    // Records already here were sent before the server saw our Finished.
    rd.fill_now(&sock);
    while rd.take_range().ok()?.is_some() {}
    conn::flush(&mut conn, &mut sock, &mut out).await.ok()?;

    let window = (rtt * 3).max(Duration::from_millis(300)).min(Duration::from_secs(2));
    let end = Instant::now() + window;
    let mut wire_lens = Vec::new();
    while wire_lens.len() < 8 {
        match rd.next_slice(&mut sock, end).await {
            Ok(rec) if rec[0] == CT_APPLICATION_DATA => wire_lens.push(rec.len()),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Some(TicketProfile { wire_lens })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reality::handshake::tests::{client_hello, server_hello_msg};
    use tokio::io::AsyncWriteExt;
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
    async fn a_cover_that_cannot_be_reached_is_looked_up_again() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let covers = Covers::new(&[format!("localhost:{port}"), "no-port".into()], &["a.example".into()]);
        let host = covers.inner.addrs[0].as_ref().unwrap();
        let cached = async || host.get(Instant::now() + CONNECT_TIMEOUT).await.unwrap().1;
        let cover = covers.connect_index(0).await.unwrap();
        assert!(
            cover.nodelay().unwrap(),
            "a long ClientHello would wait for an acknowledgement"
        );
        assert!(cached().await);
        drop(l);
        assert!(covers.connect_index(0).await.is_none());
        assert!(!cached().await);
        assert!(covers.connect_index(1).await.is_none());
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
                let rec = rd.next_slice(&mut s, deadline).await.unwrap();
                let mut r = rec;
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
        let mut raw = [rec(23, 3), rec(22, 2)].concat();
        raw.extend_from_slice(&[23, 3]);
        let mut r = RecReader::from_bytes(raw);
        assert_eq!(r.take_range().unwrap().unwrap().len(), 8);
        assert_eq!(r.take_range().unwrap().unwrap().len(), 7);
        assert!(r.take_range().unwrap().is_none());
        assert_eq!(r.into_remaining(), vec![23, 3]);
        let mut r = RecReader::from_bytes(vec![23, 4, 3, 0, 5]);
        assert!(r.take_range().is_err());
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
        assert_eq!(*c.ticket_profile(), TicketProfile::default());
        // Wildcard-only server_names synthesize a valid SNI for IP covers.
        let wild = Covers::new(&["1.2.3.4:443".into()], &["*.w.test".into()]);
        assert_eq!(wild.inner.snis, vec!["www.w.test"]);
    }

    #[tokio::test]
    async fn two_record_cover_degrades_promptly_instead_of_stalling_full_budget() {
        let hello = client_hello();
        let mut wire = hs_record(&server_hello_msg(&hello, 0x1301));
        wire.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        wire.extend(rec(23, 35)); // small EE
        wire.extend(rec(23, 1800)); // coalesced Cert+CV+Fin
        let started = std::time::Instant::now();
        let f = run(wire, hello).await;
        assert!(f.template.is_some());
        assert_eq!(f.shape, Shape::None);
        assert!(
            started.elapsed() < Duration::from_millis(450),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn multi_cover_failover_is_bounded_and_updates_current() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = l.local_addr().unwrap();
        // Port 1 refuses immediately; connect() must fail over to the healthy second cover.
        let c = Covers::new(&["127.0.0.1:1".into(), good.to_string()], &["example.com".into()]);
        let _stream = c.connect().await.expect("failed over to second cover");
        assert_eq!(c.current(), good.to_string());
    }
}
