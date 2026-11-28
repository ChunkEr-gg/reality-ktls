//! The server side of the TLS 1.3 handshake for an authenticated REALITY
//! client: ServerHello templating, key schedule, flight construction and
//! shaping, and the client Finished check.

use std::ops::Range;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use super::auth::Authed;
use super::cert::CertTemplate;
use super::cover::{CoverFlight, Covers, RecReader, Shape, TicketProfile};
use super::{Established, Outcome};
use crate::crypto::{self, Hash};
use crate::tls::hello::ClientHello;
use crate::tls::record::{Aead, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, DirectionKeys, HEADER_LEN, Opener, Sealer};
use crate::util::random_bytes;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];
const CCS_RECORD: [u8; 6] = [CT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];
const TLS13_OVERHEAD: usize = HEADER_LEN + 16 + 1;
const NST_FIXED: usize = 25;
const NST_DEFAULT_TICKET: usize = 192;

pub(crate) fn suite_hash(suite: u16) -> Option<(Aead, Hash)> {
    let aead = Aead::from_tls13_suite(suite)?;
    Some((aead, if suite == 0x1302 { Hash::Sha384 } else { Hash::Sha256 }))
}

// ---------------------------------------------------------------- ServerHello

/// A cover's ServerHello message with the byte ranges we replace.
#[derive(Clone, Debug)]
pub struct ServerHelloTemplate {
    msg: Vec<u8>,
    pub suite: u16,
    pub group: u16,
    sid: Range<usize>,
    key: Range<usize>,
}

impl ServerHelloTemplate {
    /// Validates a cover ServerHello message (handshake header included)
    /// against the client's offer.
    pub fn parse(msg: &[u8], hello: &ClientHello) -> Option<Self> {
        if msg.len() < 4 + 2 + 32 + 1 || msg[0] != 2 {
            return None;
        }
        let declared = usize::from(msg[1]) << 16 | usize::from(msg[2]) << 8 | usize::from(msg[3]);
        if declared != msg.len() - 4 || msg[4..6] != [3, 3] || msg[6..38] == HRR_RANDOM {
            return None;
        }
        let sid_len = usize::from(msg[38]);
        let sid = 39..39 + sid_len;
        if sid_len > 32 || msg.get(sid.clone())? != hello.session_id.as_slice() {
            return None;
        }
        let p = sid.end;
        let suite = u16::from_be_bytes(msg.get(p..p + 2)?.try_into().ok()?);
        if !matches!(suite, 0x1301..=0x1303) || !hello.cipher_suites.contains(&suite) || *msg.get(p + 2)? != 0 {
            return None;
        }
        let ext_len = usize::from(u16::from_be_bytes(msg.get(p + 3..p + 5)?.try_into().ok()?));
        if p + 5 + ext_len != msg.len() {
            return None;
        }
        let (mut at, end) = (p + 5, msg.len());
        let (mut seen, mut tls13, mut key) = (Vec::new(), false, None);
        let mut group = 0;
        while at < end {
            let t = u16::from_be_bytes(msg.get(at..at + 2)?.try_into().ok()?);
            let l = usize::from(u16::from_be_bytes(msg.get(at + 2..at + 4)?.try_into().ok()?));
            let body = at + 4..at + 4 + l;
            let b = msg.get(body.clone())?;
            if seen.contains(&t) {
                return None;
            }
            seen.push(t);
            match t {
                0x002b => tls13 = b == [3, 4],
                0x0033 => {
                    group = u16::from_be_bytes(b.get(..2)?.try_into().ok()?);
                    let kl = usize::from(u16::from_be_bytes(b.get(2..4)?.try_into().ok()?));
                    if kl + 4 != b.len() || crypto::server_share_len(group)? != kl || hello.key_share(group).is_none() {
                        return None;
                    }
                    key = Some(body.start + 4..body.end);
                }
                0x0029 => return None,
                _ => {}
            }
            at = body.end;
        }
        tls13.then_some(())?;
        Some(ServerHelloTemplate {
            msg: msg.to_vec(),
            suite,
            group,
            sid,
            key: key?,
        })
    }

    /// The template with our session id echo and key share substituted.
    pub fn patch(&self, session_id: &[u8], key_exchange: &[u8]) -> Option<Vec<u8>> {
        if session_id.len() != self.sid.len() || key_exchange.len() != self.key.len() {
            return None;
        }
        let mut out = self.msg.clone();
        out[self.sid.clone()].copy_from_slice(session_id);
        out[self.key.clone()].copy_from_slice(key_exchange);
        Some(out)
    }

    #[cfg(feature = "client")]
    pub fn key_share(&self) -> &[u8] {
        &self.msg[self.key.clone()]
    }
}

/// Our own ServerHello when the cover gave no usable template.
pub fn build_server_hello(session_id: &[u8], suite: u16, group: u16, share: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&random_bytes::<32>());
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0);
    let mut ext = vec![0x00, 0x33];
    ext.extend_from_slice(&((share.len() + 4) as u16).to_be_bytes());
    ext.extend_from_slice(&group.to_be_bytes());
    ext.extend_from_slice(&(share.len() as u16).to_be_bytes());
    ext.extend_from_slice(share);
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    handshake_msg(2, &body)
}

pub(crate) fn handshake_msg(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![ty, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    m.extend_from_slice(body);
    m
}

// -------------------------------------------------------------- key schedule

/// RFC 8446 section 7.1 schedule for a (EC)DHE-only handshake.
pub struct Schedule {
    hash: Hash,
    master: Vec<u8>,
    pub client_hs: Vec<u8>,
    pub server_hs: Vec<u8>,
}

fn derive_secret(hash: Hash, secret: &[u8], label: &[u8], th: &[u8]) -> Vec<u8> {
    crypto::hkdf_expand_label(hash, secret, label, th, hash.len())
}

impl Schedule {
    /// `th` = Hash(ClientHello .. ServerHello).
    pub fn new(hash: Hash, shared: &[u8], th: &[u8]) -> Self {
        let zeros = vec![0_u8; hash.len()];
        let empty = crypto::digest(hash, &[]);
        let early = crypto::hkdf_extract(hash, &zeros, &zeros);
        let derived = derive_secret(hash, &early, b"derived", &empty);
        let hs = crypto::hkdf_extract(hash, &derived, shared);
        let client_hs = derive_secret(hash, &hs, b"c hs traffic", th);
        let server_hs = derive_secret(hash, &hs, b"s hs traffic", th);
        let derived = derive_secret(hash, &hs, b"derived", &empty);
        let master = crypto::hkdf_extract(hash, &derived, &zeros);
        Schedule {
            hash,
            master,
            client_hs,
            server_hs,
        }
    }

    /// Finished verify_data for `base` (a handshake traffic secret).
    pub fn finished(hash: Hash, base: &[u8], th: &[u8]) -> Vec<u8> {
        let key = crypto::hkdf_expand_label(hash, base, b"finished", &[], hash.len());
        crypto::hmac(hash, &key, &[th])
    }

    /// (client, server) application traffic secrets; `th` runs through the server Finished.
    pub fn app_secrets(&self, th: &[u8]) -> (Vec<u8>, Vec<u8>) {
        (
            derive_secret(self.hash, &self.master, b"c ap traffic", th),
            derive_secret(self.hash, &self.master, b"s ap traffic", th),
        )
    }
}

// ------------------------------------------------------------------- flight

pub struct ServerFlight {
    /// Everything to send in one write.
    pub wire: Vec<u8>,
    /// Kept for tests that decrypt the flight.
    #[cfg_attr(not(test), allow(dead_code))]
    pub server_hs: DirectionKeys,
    pub client_hs: DirectionKeys,
    /// Full Finished handshake message the client must send.
    pub expected_client_finished: Vec<u8>,
    pub rx: DirectionKeys,
    /// Seq already counts a pre-Finished NewSessionTicket, if one was sent.
    pub tx: DirectionKeys,
}

fn encrypted_extensions(alpn: Option<&[u8]>) -> Vec<u8> {
    match alpn {
        None => handshake_msg(8, &[0, 0]),
        Some(p) => {
            let mut ext = vec![0x00, 0x10];
            ext.extend_from_slice(&((p.len() + 3) as u16).to_be_bytes());
            ext.extend_from_slice(&((p.len() + 1) as u16).to_be_bytes());
            ext.push(p.len() as u8);
            ext.extend_from_slice(p);
            let mut body = (ext.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(&ext);
            handshake_msg(8, &body)
        }
    }
}

fn certificate_msg(der: &[u8]) -> Vec<u8> {
    let entry_len = 3 + der.len() + 2;
    let mut body = vec![0, (entry_len >> 16) as u8, (entry_len >> 8) as u8, entry_len as u8];
    body.extend_from_slice(&[(der.len() >> 16) as u8, (der.len() >> 8) as u8, der.len() as u8]);
    body.extend_from_slice(der);
    body.extend_from_slice(&[0, 0]);
    handshake_msg(11, &body)
}

pub(crate) fn plain_record(ct: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![ct, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
    v.extend_from_slice(body);
    v
}

/// A NewSessionTicket handshake message. `wire_len` (0 = natural) is the
/// exact record length to hit with no padding.
fn new_session_ticket(wire_len: usize) -> (Vec<u8>, usize) {
    let ticket_len = if wire_len > TLS13_OVERHEAD + NST_FIXED {
        wire_len - TLS13_OVERHEAD - NST_FIXED
    } else {
        NST_DEFAULT_TICKET
    };
    let mut body = 7200_u32.to_be_bytes().to_vec();
    body.extend_from_slice(&random_bytes::<4>());
    body.push(8);
    body.extend_from_slice(&random_bytes::<8>());
    body.extend_from_slice(&(ticket_len as u16).to_be_bytes());
    let mut ticket = vec![0_u8; ticket_len];
    for chunk in ticket.chunks_mut(32) {
        let r = random_bytes::<32>();
        chunk.copy_from_slice(&r[..chunk.len()]);
    }
    body.extend_from_slice(&ticket);
    body.extend_from_slice(&[0, 0]);
    let msg = handshake_msg(4, &body);
    let pad = wire_len.saturating_sub(msg.len() + TLS13_OVERHEAD);
    (msg, pad)
}

/// How many padding bytes each record gets, or None when the messages don't fit.
fn plan_records(lens: [usize; 4], shape: Shape) -> Option<Vec<(Range<usize>, usize)>> {
    // (message index range, padding)
    match shape {
        Shape::Coalesced { wire_len } => {
            let total: usize = lens.iter().sum();
            (total + TLS13_OVERHEAD <= wire_len).then(|| vec![(0..4, wire_len - TLS13_OVERHEAD - total)])
        }
        Shape::Positional { wire_lens, .. } => {
            let mut out = Vec::new();
            for i in 0..4 {
                if lens[i] + TLS13_OVERHEAD > wire_lens[i] {
                    return None;
                }
                out.push((i..i + 1, wire_lens[i] - TLS13_OVERHEAD - lens[i]));
            }
            Some(out)
        }
        Shape::None => None,
    }
}

fn pick_defaults(hello: &ClientHello) -> Option<(u16, u16, Vec<u8>, Vec<u8>)> {
    let suite = hello
        .cipher_suites
        .iter()
        .copied()
        .find(|s| matches!(s, 0x1301..=0x1303))?;
    for group in [crypto::X25519MLKEM768, crypto::X25519, crypto::SECP256R1] {
        if let Some(share) = hello.key_share(group)
            && let Some((server, secret)) = crypto::key_exchange(group, share)
        {
            return Some((suite, group, server, secret));
        }
    }
    None
}

pub fn build_flight(
    cert: &CertTemplate,
    hello: &ClientHello,
    authed: &Authed,
    cover: &CoverFlight,
) -> Option<ServerFlight> {
    // Template negotiation, or our own defaults with no shaping.
    let template = cover.template.as_ref().filter(|t| hello.key_share(t.group).is_some());
    let (suite, sh, secret, shape, emit_ccs) = match template {
        Some(t) => {
            let (server_share, secret) = crypto::key_exchange(t.group, hello.key_share(t.group)?)?;
            (
                t.suite,
                t.patch(&hello.session_id, &server_share)?,
                secret,
                cover.shape,
                cover.emit_ccs,
            )
        }
        None => {
            let (suite, group, server_share, secret) = pick_defaults(hello)?;
            (
                suite,
                build_server_hello(&hello.session_id, suite, group, &server_share),
                secret,
                Shape::None,
                true,
            )
        }
    };
    let (aead, hash) = suite_hash(suite)?;

    let mut transcript = hello.raw().to_vec();
    transcript.extend_from_slice(&sh);
    let sched = Schedule::new(hash, &secret, &crypto::digest(hash, &transcript));
    let server_hs = DirectionKeys::tls13(aead, hash, &sched.server_hs);
    let client_hs = DirectionKeys::tls13(aead, hash, &sched.client_hs);

    // ALPN: under Positional the first client protocol whose EE fits slot 0.
    let alpn = match shape {
        Shape::Positional { wire_lens, .. } => hello.alpn.iter().find(|p| {
            !p.is_empty() && p.len() < 256 && encrypted_extensions(Some(p)).len() + TLS13_OVERHEAD <= wire_lens[0]
        }),
        _ => hello.alpn.first().filter(|p| !p.is_empty() && p.len() < 256),
    };
    let ee = encrypted_extensions(alpn.map(Vec::as_slice));
    let cert_msg = certificate_msg(&cert.der_for(&authed.auth_key));
    transcript.extend_from_slice(&ee);
    transcript.extend_from_slice(&cert_msg);
    let cv = handshake_msg(15, &cert.certificate_verify_body(&crypto::digest(hash, &transcript)));
    transcript.extend_from_slice(&cv);
    let fin = handshake_msg(
        20,
        &Schedule::finished(hash, &sched.server_hs, &crypto::digest(hash, &transcript)),
    );
    transcript.extend_from_slice(&fin);
    let th_fin = crypto::digest(hash, &transcript);
    let expected_client_finished = handshake_msg(20, &Schedule::finished(hash, &sched.client_hs, &th_fin));
    let (c_ap, s_ap) = sched.app_secrets(&th_fin);

    let msgs = [ee, cert_msg, cv, fin];
    let lens = [msgs[0].len(), msgs[1].len(), msgs[2].len(), msgs[3].len()];
    let plan = plan_records(lens, shape).unwrap_or_else(|| vec![(0..4, 0)]);
    let shaped = plan_records(lens, shape).is_some();

    let mut wire = plain_record(CT_HANDSHAKE, &sh);
    if emit_ccs {
        wire.extend_from_slice(&CCS_RECORD);
    }
    let mut hs_sealer = Sealer::new(server_hs.clone())?;
    for (range, pad) in plan {
        let plaintext: Vec<u8> = msgs[range].concat();
        hs_sealer.seal(CT_HANDSHAKE, &plaintext, pad, &mut wire).ok()?;
    }

    let mut tx_sealer = Sealer::new(DirectionKeys::tls13(aead, hash, &s_ap))?;
    if shaped
        && let Shape::Positional {
            pre_cfin_nst: Some(len),
            ..
        } = shape
    {
        let (nst, pad) = new_session_ticket(len);
        tx_sealer.seal(CT_HANDSHAKE, &nst, pad, &mut wire).ok()?;
    }
    Some(ServerFlight {
        wire,
        server_hs,
        client_hs,
        expected_client_finished,
        rx: DirectionKeys::tls13(aead, hash, &c_ap),
        tx: tx_sealer.keys().clone(),
    })
}

/// Seals the post-ClientFinished tickets, advancing `tx`.
pub fn post_tickets(tx: &mut DirectionKeys, profile: &TicketProfile) -> Option<Vec<u8>> {
    let mut sealer = Sealer::new(tx.clone())?;
    let mut out = Vec::new();
    for &len in &profile.wire_lens {
        let (nst, pad) = new_session_ticket(len);
        sealer.seal(CT_HANDSHAKE, &nst, pad, &mut out).ok()?;
    }
    *tx = sealer.keys().clone();
    Some(out)
}

// ---------------------------------------------------------------------- run

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Reads the client's (optional CCS and) Finished. Returns the bytes read past it.
async fn read_client_finished(client: &mut TcpStream, flight: &ServerFlight, deadline: Instant) -> Option<Vec<u8>> {
    let mut rd = RecReader::default();
    let mut rec = rd.next(client, deadline).await.ok()?;
    if rec[0] == CT_CHANGE_CIPHER_SPEC {
        if rec[HEADER_LEN..] != [1] {
            return None;
        }
        rec = rd.next(client, deadline).await.ok()?;
    }
    let mut opener = Opener::new(flight.client_hs.clone())?;
    let (ct, range) = opener.open(&mut rec).ok()?;
    (ct == CT_HANDSHAKE && ct_eq(&rec[range], &flight.expected_client_finished)).then_some(())?;
    Some(rd.buf)
}

pub async fn run(
    cert: &CertTemplate,
    covers: &Covers,
    client: &mut TcpStream,
    hello: &ClientHello,
    authed: &Authed,
    cover: &CoverFlight,
    deadline: Instant,
) -> Outcome {
    let Some(mut flight) = build_flight(cert, hello, authed, cover) else {
        return Outcome::Closed;
    };
    match timeout_at(deadline, client.write_all(&flight.wire)).await {
        Ok(Ok(())) => {}
        _ => return Outcome::Closed,
    }
    let Some(leftover) = read_client_finished(client, &flight, deadline).await else {
        crate::log!(1, "reality_client_finished_failed");
        return Outcome::Closed;
    };
    let Some(tickets) = post_tickets(&mut flight.tx, &covers.ticket_profile()) else {
        return Outcome::Closed;
    };
    if !tickets.is_empty() && !matches!(timeout_at(deadline, client.write_all(&tickets)).await, Ok(Ok(()))) {
        return Outcome::Closed;
    }
    Outcome::Established(Established {
        user: authed.user,
        rx: flight.rx,
        tx: flight.tx,
        leftover,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::reality::auth::tests as at;
    use crate::tls::record::Opener;
    use crate::util::unhex;

    pub fn client_hello() -> ClientHello {
        let (mut h, _) = at::transcript(&at::Spec::default());
        h.alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        h
    }

    /// A syntactically valid cover ServerHello for `hello` using X25519.
    pub fn server_hello_msg(hello: &ClientHello, suite: u16) -> Vec<u8> {
        build_server_hello(&hello.session_id, suite, crypto::X25519, &[0x42; 32])
    }

    fn h(s: &str) -> Vec<u8> {
        unhex(s).unwrap()
    }

    fn rfc8448() -> Schedule {
        Schedule::new(
            Hash::Sha256,
            &h("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"),
            &h("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"),
        )
    }

    #[test]
    fn rfc8448_simple_1rtt_key_schedule() {
        let s = rfc8448();
        assert_eq!(
            s.client_hs,
            h("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
        );
        assert_eq!(
            s.server_hs,
            h("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
        );
        assert_eq!(
            s.master,
            h("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")
        );
        let sk = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &s.server_hs);
        assert_eq!(sk.key, h("3fce516009c21727d0f2e4e86ee403bc"));
        assert_eq!(sk.iv.to_vec(), h("5d313eb2671276ee13000b30"));
        let ck = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &s.client_hs);
        assert_eq!(ck.key, h("dbfaa693d1762c5b666af5d950258d01"));
        assert_eq!(ck.iv.to_vec(), h("5bd3c71b836e0b76bb73265f"));

        let th = h("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
        assert_eq!(
            Schedule::finished(Hash::Sha256, &s.client_hs, &th),
            h("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61")
        );
        let (c, srv) = s.app_secrets(&th);
        assert_eq!(c, h("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"));
        assert_eq!(
            srv,
            h("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
        );
        let sk = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &srv);
        assert_eq!(sk.key, h("9f02283b6c9c07efc26bb9f2ac92e356"));
        assert_eq!(sk.iv.to_vec(), h("cf782b88dd83549aadf1e984"));
    }

    #[test]
    fn template_parses_and_patches() {
        let hello = client_hello();
        let msg = server_hello_msg(&hello, 0x1301);
        let t = ServerHelloTemplate::parse(&msg, &hello).unwrap();
        assert_eq!((t.suite, t.group), (0x1301, crypto::X25519));
        let patched = t.patch(&hello.session_id, &[0x99; 32]).unwrap();
        assert_eq!(patched.len(), msg.len());
        assert_eq!(&patched[..msg.len() - 32 - 6], &msg[..msg.len() - 32 - 6]);
        assert!(patched.windows(32).any(|w| w == [0x99; 32]));
        assert!(t.patch(&hello.session_id, &[0; 31]).is_none());
        // HRR random, wrong session id, unoffered suite, group without client share.
        let mut hrr = msg.clone();
        hrr[6..38].copy_from_slice(&HRR_RANDOM);
        assert!(ServerHelloTemplate::parse(&hrr, &hello).is_none());
        let mut bad = msg.clone();
        bad[39] ^= 1;
        assert!(ServerHelloTemplate::parse(&bad, &hello).is_none());
        assert!(ServerHelloTemplate::parse(&server_hello_msg(&hello, 0x1302), &hello).is_none());
        let p256 = build_server_hello(&hello.session_id, 0x1301, crypto::SECP256R1, &[4; 65]);
        assert!(ServerHelloTemplate::parse(&p256, &hello).is_none());
        for cut in 0..msg.len() {
            assert!(ServerHelloTemplate::parse(&msg[..cut], &hello).is_none());
        }
    }

    fn flight_with(shape: Shape, emit_ccs: bool) -> (ServerFlight, ClientHello, CertTemplate) {
        let hello = client_hello();
        let template = ServerHelloTemplate::parse(&server_hello_msg(&hello, 0x1301), &hello).unwrap();
        let cover = CoverFlight {
            template: Some(template),
            emit_ccs,
            shape,
        };
        let cert = CertTemplate::new().unwrap();
        let authed = Authed {
            user: 1,
            auth_key: [0x5a; 32],
        };
        (build_flight(&cert, &hello, &authed, &cover).unwrap(), hello, cert)
    }

    fn records(mut wire: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while !wire.is_empty() {
            let n = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
            out.push(wire[..n].to_vec());
            wire = &wire[n..];
        }
        out
    }

    /// Decrypts the handshake records and returns the message types in order.
    fn message_types(f: &ServerFlight, recs: &[Vec<u8>]) -> Vec<u8> {
        let mut opener = Opener::new(f.server_hs.clone()).unwrap();
        let mut types = Vec::new();
        for r in recs {
            let mut r = r.clone();
            let (ct, range) = opener.open(&mut r).unwrap();
            assert_eq!(ct, CT_HANDSHAKE);
            let mut p = &r[range];
            while !p.is_empty() {
                types.push(p[0]);
                let l = usize::from(p[1]) << 16 | usize::from(p[2]) << 8 | usize::from(p[3]);
                p = &p[4 + l..];
            }
        }
        types
    }

    #[test]
    fn coalesced_flight_has_exact_wire_length() {
        let (f, _, _) = flight_with(Shape::Coalesced { wire_len: 2400 }, true);
        let recs = records(&f.wire);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0][0], CT_HANDSHAKE);
        assert_eq!(recs[1], CCS_RECORD);
        assert_eq!(recs[2].len(), 2400);
        assert_eq!(message_types(&f, &recs[2..]), vec![8, 11, 15, 20]);
        assert_eq!(f.tx.seq, 0);
    }

    #[test]
    fn positional_flight_has_exact_wire_lengths_and_nst() {
        let lens = [60, 400, 150, 80];
        let (f, hello, _) = flight_with(
            Shape::Positional {
                wire_lens: lens,
                pre_cfin_nst: Some(260),
            },
            false,
        );
        let recs = records(&f.wire);
        // ServerHello, no CCS, four records, NST.
        assert_eq!(recs.len(), 6);
        for (i, l) in lens.iter().enumerate() {
            assert_eq!(recs[1 + i].len(), *l);
        }
        assert_eq!(recs[5].len(), 260);
        assert_eq!(message_types(&f, &recs[1..5]), vec![8, 11, 15, 20]);
        assert_eq!(f.tx.seq, 1);
        // The ticket opens under the server application key at seq 0.
        let mut tx0 = f.tx.clone();
        tx0.seq = 0;
        let mut nst = recs[5].clone();
        let (ct, range) = Opener::new(tx0).unwrap().open(&mut nst).unwrap();
        assert_eq!((ct, nst[range.start]), (CT_HANDSHAKE, 4));
        // ALPN "h2" fits slot 0 (60 >= 22 + 6 + 7).
        let mut o = Opener::new(f.server_hs.clone()).unwrap();
        let mut ee = recs[1].clone();
        let (_, r) = o.open(&mut ee).unwrap();
        assert!(ee[r].windows(2).any(|w| w == b"h2"));
        let _ = hello;
    }

    #[test]
    fn positional_alpn_dropped_when_it_does_not_fit() {
        let (f, _, _) = flight_with(
            Shape::Positional {
                wire_lens: [30, 400, 150, 80],
                pre_cfin_nst: None,
            },
            true,
        );
        let recs = records(&f.wire);
        let mut o = Opener::new(f.server_hs.clone()).unwrap();
        let mut ee = recs[2].clone();
        let (_, r) = o.open(&mut ee).unwrap();
        assert_eq!(ee[r].len(), 6);
    }

    #[test]
    fn flight_falls_back_to_unshaped_when_too_small() {
        for shape in [
            Shape::Coalesced { wire_len: 300 },
            Shape::Positional {
                wire_lens: [60, 100, 150, 80],
                pre_cfin_nst: Some(100),
            },
            Shape::None,
        ] {
            let (f, _, _) = flight_with(shape, true);
            let recs = records(&f.wire);
            assert_eq!(recs.len(), 3, "{shape:?}");
            assert_eq!(message_types(&f, &recs[2..]), vec![8, 11, 15, 20]);
            assert_eq!(f.tx.seq, 0);
        }
    }

    #[test]
    fn flight_is_self_consistent_for_a_client() {
        let (f, hello, cert) = flight_with(Shape::None, true);
        let recs = records(&f.wire);
        // Client side: ServerHello key share -> shared secret -> same keys.
        let sh = &recs[0][5..];
        let share = &sh[sh.len() - 32 - 6..sh.len() - 6];
        let client = crypto::StaticX25519::new(&[0x22; 32]).unwrap();
        let shared = client.agree(share.try_into().unwrap()).unwrap();
        let mut transcript = hello.raw().to_vec();
        transcript.extend_from_slice(sh);
        let s = Schedule::new(Hash::Sha256, &shared, &crypto::digest(Hash::Sha256, &transcript));
        let mut o = Opener::new(DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &s.server_hs)).unwrap();
        let mut r = recs[2].clone();
        let (_, range) = o.open(&mut r).unwrap();
        let p = &r[range];
        // EE(6) then Certificate: cert DER carries the REALITY HMAC.
        let cert_start = 6 + 4 + 1 + 3 + 3;
        let der = &p[cert_start..];
        let mac = crypto::hmac_sha512(&[0x5a; 32], cert.public_key());
        assert!(der.windows(64).any(|w| w == mac));
        // The client's Finished verifies against our expectation.
        let th = {
            let mut t = transcript.clone();
            t.extend_from_slice(&p[..p.len()]);
            crypto::digest(Hash::Sha256, &t)
        };
        let expected = handshake_msg(20, &Schedule::finished(Hash::Sha256, &s.client_hs, &th));
        assert_eq!(expected, f.expected_client_finished);
    }

    #[test]
    fn post_tickets_advance_sequence_and_match_profile() {
        let (mut f, _, _) = flight_with(Shape::None, true);
        let profile = TicketProfile {
            wire_lens: vec![230, 0, 312],
        };
        let wire = post_tickets(&mut f.tx, &profile).unwrap();
        let recs = records(&wire);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].len(), 230);
        assert_eq!(recs[2].len(), 312);
        assert_eq!(recs[1].len(), 5 + NST_FIXED + NST_DEFAULT_TICKET + 17);
        assert_eq!(f.tx.seq, 3);
    }

    #[test]
    fn defaults_without_template_choose_client_group_and_suite() {
        let mut hello = client_hello();
        hello.cipher_suites = vec![0x1303, 0x1301];
        let cert = CertTemplate::new().unwrap();
        let authed = Authed {
            user: 0,
            auth_key: [1; 32],
        };
        let f = build_flight(&cert, &hello, &authed, &CoverFlight::default()).unwrap();
        let recs = records(&f.wire);
        assert_eq!(recs[1], CCS_RECORD);
        assert_eq!(&recs[0][5 + 4 + 2 + 32 + 1 + 32..][..2], &[0x13, 0x03]);
        assert_eq!(f.tx.aead, Aead::Chacha20Poly1305);
    }
}
