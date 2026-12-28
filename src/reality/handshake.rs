//! The server side of the TLS 1.3 handshake for an authenticated REALITY
//! client: ServerHello templating, key schedule, flight construction and
//! shaping, and the client Finished check.

use std::ops::Range;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use super::Established;
use super::auth::Authed;
use super::cert::CertTemplate;
use super::cover::{CoverFlight, Covers, RecReader, Shape, TicketProfile};
use crate::crypto::{self, Hash, SecretBuf, TranscriptHash};
use crate::tls::hello::ClientHello;
use crate::tls::read::Reader;
use crate::tls::record::{
    Aead, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, DirectionKeys, HEADER_LEN, MAX_CIPHERTEXT, MAX_PLAINTEXT, Opener,
    Sealer, TLS13_OVERHEAD,
};
use crate::util::random_bytes;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];
const CCS_RECORD: [u8; 6] = [CT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];
const NST_FIXED: usize = 25;
const NST_DEFAULT_TICKET: usize = 192;

pub(crate) fn suite_hash(suite: u16) -> Option<(Aead, Hash)> {
    let aead = Aead::from_tls13_suite(suite)?;
    Some((aead, if suite == 0x1302 { Hash::Sha384 } else { Hash::Sha256 }))
}

// ---------------------------------------------------------------- ServerHello

/// What a TLS 1.3 ServerHello chose, and where in the message its session ID
/// and key share are.
pub(crate) struct ServerHello {
    pub suite: u16,
    pub group: u16,
    sid: Range<usize>,
    pub key: Range<usize>,
}

impl ServerHello {
    /// Validates a ServerHello message (handshake header included) that has
    /// to echo `session_id`.
    pub fn parse(msg: &[u8], session_id: &[u8]) -> Option<Self> {
        let mut r = Reader(msg);
        if r.u8()? != 2 || r.u24()? != r.left() || r.u16()? != 0x0303 || r.take(32)? == HRR_RANDOM {
            return None;
        }
        let echo = r.vec8()?;
        let sid = msg.len() - r.left() - echo.len()..msg.len() - r.left();
        let suite = r.u16()?;
        if echo.len() > 32 || echo != session_id || !matches!(suite, 0x1301..=0x1303) || r.u8()? != 0 {
            return None;
        }
        let mut exts = Reader(r.only_vec16()?);
        let (mut version, mut share) = (false, None);
        while !exts.is_empty() {
            let (ty, body) = (exts.u16()?, exts.vec16()?);
            match ty {
                0x002b if !version && body == [3, 4] => version = true,
                0x0033 if share.is_none() => {
                    let mut body = Reader(body);
                    let group = body.u16()?;
                    let key = body.only_vec16()?;
                    let end = msg.len() - exts.left();
                    share = Some((group, end - key.len()..end));
                }
                // Reject pre_shared_key (0x0029) and any unknown extensions so we
                // never echo cover-specific state into our ServerHello.
                _ => return None,
            }
        }
        let (group, key) = share.filter(|_| version)?;
        Some(ServerHello { suite, group, sid, key })
    }
}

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
        let ServerHello { suite, group, sid, key } = ServerHello::parse(msg, &hello.session_id)?;
        if !hello.cipher_suites.contains(&suite)
            || crypto::server_share_len(group)? != key.len()
            || hello.key_share(group).is_none()
        {
            return None;
        }
        Some(ServerHelloTemplate {
            msg: msg.to_vec(),
            suite,
            group,
            sid,
            key,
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
}

/// Our own ServerHello when the cover gave no usable template.
pub fn build_server_hello(session_id: &[u8], suite: u16, group: u16, share: &[u8]) -> Vec<u8> {
    let key_share = [&group.to_be_bytes()[..], &(share.len() as u16).to_be_bytes(), share].concat();
    let exts = [extension(0x0033, &key_share), extension(0x002b, &[3, 4])].concat();
    let body = [
        &[3, 3][..],
        &random_bytes::<32>(),
        &[session_id.len() as u8],
        session_id,
        &suite.to_be_bytes(),
        &[0],
        &(exts.len() as u16).to_be_bytes(),
        &exts,
    ]
    .concat();
    handshake_msg(2, &body)
}

fn extension(ty: u16, body: &[u8]) -> Vec<u8> {
    [&ty.to_be_bytes()[..], &(body.len() as u16).to_be_bytes(), body].concat()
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
    master: SecretBuf,
    pub client_hs: SecretBuf,
    pub server_hs: SecretBuf,
}

impl Schedule {
    /// `th` = Hash(ClientHello .. ServerHello).
    pub fn new(hash: Hash, shared: &[u8], th: &[u8]) -> Self {
        let len = hash.len();
        let zeros = [0_u8; 48];
        let hs = crypto::hkdf_extract_buf(hash, hash.derived_early_secret(), shared);
        let hs_key = aws_lc_rs::hmac::Key::new(hash.hmac(), &hs);
        let client_hs = crypto::hkdf_expand_label_with_key_buf(&hs_key, b"c hs traffic", th, len);
        let server_hs = crypto::hkdf_expand_label_with_key_buf(&hs_key, b"s hs traffic", th, len);
        let derived = crypto::hkdf_expand_label_with_key_buf(&hs_key, b"derived", hash.empty_hash(), len);
        let master = crypto::hkdf_extract_buf(hash, &derived, &zeros[..len]);
        Schedule {
            hash,
            master,
            client_hs,
            server_hs,
        }
    }

    /// Finished verify_data for `base` (a handshake traffic secret).
    pub fn finished(hash: Hash, base: &[u8], th: &[u8]) -> SecretBuf {
        let key = crypto::hkdf_expand_label_buf(hash, base, b"finished", &[], hash.len());
        crypto::hmac_buf(hash, &key, &[th])
    }

    /// (client, server) application traffic secrets; `th` runs through the server Finished.
    pub fn app_secrets(&self, th: &[u8]) -> (SecretBuf, SecretBuf) {
        let len = self.hash.len();
        let master_key = aws_lc_rs::hmac::Key::new(self.hash.hmac(), &self.master);
        (
            crypto::hkdf_expand_label_with_key_buf(&master_key, b"c ap traffic", th, len),
            crypto::hkdf_expand_label_with_key_buf(&master_key, b"s ap traffic", th, len),
        )
    }
}

// ------------------------------------------------------------------- flight

pub struct ServerFlight {
    /// Everything to send in one write.
    pub wire: Vec<u8>,
    /// Kept for tests that decrypt the flight.
    #[cfg(test)]
    pub server_hs: DirectionKeys,
    pub client_hs: DirectionKeys,
    /// Full Finished handshake message the client must send.
    pub expected_client_finished: Vec<u8>,
    pub rx: DirectionKeys,
    /// Seq already counts a pre-Finished NewSessionTicket, if one was sent.
    pub tx: DirectionKeys,
    /// Reusable Sealer if a pre-Finished ticket already expanded `tx`'s AEAD key.
    tx_sealer: Option<Sealer>,
}

fn encrypted_extensions(alpn: Option<&[u8]>) -> Vec<u8> {
    let ext = alpn.map_or_else(Vec::new, |p| {
        let list_len = (p.len() + 1) as u16;
        extension(0x0010, &[&list_len.to_be_bytes()[..], &[p.len() as u8], p].concat())
    });
    handshake_msg(8, &[&(ext.len() as u16).to_be_bytes()[..], &ext].concat())
}

pub(crate) fn plain_record(ct: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEADER_LEN + body.len());
    v.extend_from_slice(&[ct, 3, 3, (body.len() >> 8) as u8, body.len() as u8]);
    v.extend_from_slice(body);
    v
}

/// A NewSessionTicket handshake message. `wire_len` (0 = natural) is the
/// exact record length to hit with no padding (or inner zero padding if
/// `wire_len` exceeds `MAX_PLAINTEXT + TLS13_OVERHEAD`).
fn new_session_ticket(wire_len: usize) -> (Vec<u8>, usize) {
    let wire_len = wire_len.min(HEADER_LEN + MAX_CIPHERTEXT);
    let max_ticket = MAX_PLAINTEXT - NST_FIXED;
    let ticket_len = if wire_len > TLS13_OVERHEAD + NST_FIXED {
        (wire_len - TLS13_OVERHEAD - NST_FIXED).min(max_ticket)
    } else {
        NST_DEFAULT_TICKET
    };
    // Every fill is a system call, so one covers all that is random: the age
    // offset, the nonce and the ticket.
    let mut body = vec![0; NST_FIXED - 4 + ticket_len];
    let ticket_start = 19;
    let end = ticket_start + ticket_len;
    aws_lc_rs::rand::fill(&mut body[4..end]).expect("system randomness");
    body[..4].copy_from_slice(&7200_u32.to_be_bytes());
    body[8] = 8;
    body[17..ticket_start].copy_from_slice(&(ticket_len as u16).to_be_bytes());
    let msg = handshake_msg(4, &body);
    let pad = wire_len.saturating_sub(msg.len() + TLS13_OVERHEAD);
    (msg, pad)
}

/// How many padding bytes each record gets, or None when the messages don't fit.
fn plan_records(lens: [usize; 4], shape: Shape) -> Option<Vec<(Range<usize>, usize)>> {
    let pad = |wire_len: usize, len: usize| wire_len.checked_sub(TLS13_OVERHEAD + len);
    // (message index range, padding)
    match shape {
        Shape::Coalesced { wire_len } => Some(vec![(0..4, pad(wire_len, lens.iter().sum())?)]),
        Shape::Positional { wire_lens, .. } => (0..4).map(|i| Some((i..i + 1, pad(wire_lens[i], lens[i])?))).collect(),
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

    let mut transcript = TranscriptHash::new(hash);
    transcript.update(hello.raw());
    transcript.update(&sh);
    let sched = Schedule::new(hash, &secret, &transcript.current());
    let server_hs = DirectionKeys::tls13(aead, hash, &sched.server_hs);
    let client_hs = DirectionKeys::tls13(aead, hash, &sched.client_hs);

    // ALPN: under Positional the first client protocol whose EE fits slot 0.
    // An EncryptedExtensions with one ALPN protocol of length `n` is 13 + n bytes.
    let alpn = match shape {
        Shape::Positional { wire_lens, .. } => hello
            .alpn
            .iter()
            .find(|p| !p.is_empty() && p.len() < 256 && 13 + p.len() + TLS13_OVERHEAD <= wire_lens[0]),
        _ => hello.alpn.first().filter(|p| !p.is_empty() && p.len() < 256),
    };
    let ee = encrypted_extensions(alpn.map(Vec::as_slice));
    let cert_msg = cert.cert_msg_for(&authed.auth_key);
    transcript.update(&ee);
    transcript.update(&cert_msg);
    let cv = cert.certificate_verify_msg(&transcript.current());
    transcript.update(&cv);
    let fin = handshake_msg(20, &Schedule::finished(hash, &sched.server_hs, &transcript.current()));
    transcript.update(&fin);
    let th_fin = transcript.current();
    let expected_client_finished = handshake_msg(20, &Schedule::finished(hash, &sched.client_hs, &th_fin));
    let (c_ap, s_ap) = sched.app_secrets(&th_fin);

    let msgs: [&[u8]; 4] = [&ee, &cert_msg, &cv, &fin];
    let plan_opt = plan_records(msgs.map(<[u8]>::len), shape);
    let shaped = plan_opt.is_some();
    let plan = plan_opt.unwrap_or_else(|| vec![(0..4, 0)]);

    let mut wire = plain_record(CT_HANDSHAKE, &sh);
    if emit_ccs {
        wire.extend_from_slice(&CCS_RECORD);
    }
    let mut hs_sealer = Sealer::new(server_hs)?;
    for (range, pad) in plan {
        hs_sealer.seal_slices(CT_HANDSHAKE, &msgs[range], pad, &mut wire).ok()?;
    }

    let mut tx = DirectionKeys::tls13(aead, hash, &s_ap);
    let mut tx_sealer = None;
    if shaped
        && let Shape::Positional {
            pre_cfin_nst: Some(len),
            ..
        } = shape
    {
        let mut sealer = Sealer::new(tx)?;
        let (nst, pad) = new_session_ticket(len);
        sealer.seal(CT_HANDSHAKE, &nst, pad, &mut wire).ok()?;
        tx = *sealer.keys();
        tx_sealer = Some(sealer);
    }
    Some(ServerFlight {
        wire,
        #[cfg(test)]
        server_hs,
        client_hs,
        expected_client_finished,
        rx: DirectionKeys::tls13(aead, hash, &c_ap),
        tx,
        tx_sealer,
    })
}

/// Seals the post-ClientFinished tickets, advancing `tx`. Reuses `sealer` if
/// already constructed during `build_flight`.
fn post_tickets_with(tx: &mut DirectionKeys, sealer: &mut Option<Sealer>, profile: &TicketProfile) -> Option<Vec<u8>> {
    if profile.wire_lens.is_empty() {
        return Some(Vec::new());
    }
    let s = match sealer {
        Some(s) => s,
        None => sealer.insert(Sealer::new(*tx)?),
    };
    let mut out = Vec::new();
    for &len in &profile.wire_lens {
        let (nst, pad) = new_session_ticket(len);
        s.seal(CT_HANDSHAKE, &nst, pad, &mut out).ok()?;
    }
    *tx = *s.keys();
    Some(out)
}

/// Seals the post-ClientFinished tickets, advancing `tx`.
#[cfg(test)]
pub fn post_tickets(tx: &mut DirectionKeys, profile: &TicketProfile) -> Option<Vec<u8>> {
    let mut sealer = None;
    post_tickets_with(tx, &mut sealer, profile)
}

// ---------------------------------------------------------------------- run

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Reads the client's (optional CCS and) Finished. Returns the bytes read past it.
async fn read_client_finished(client: &mut TcpStream, flight: &ServerFlight, deadline: Instant) -> Option<Vec<u8>> {
    let mut rd = RecReader::default();
    let mut opener = Opener::new(flight.client_hs)?;
    let mut rec = rd.next_mut(client, deadline).await.ok()?;
    if rec[0] == CT_CHANGE_CIPHER_SPEC {
        if rec[HEADER_LEN..] != [1] {
            return None;
        }
        rec = rd.next_mut(client, deadline).await.ok()?;
    }
    let (ct, range) = opener.open(rec).ok()?;
    (ct == CT_HANDSHAKE && ct_eq(&rec[range], &flight.expected_client_finished)).then_some(())?;
    Some(rd.into_remaining())
}

pub async fn run(
    cert: &CertTemplate,
    covers: &Covers,
    client: &mut TcpStream,
    hello: &ClientHello,
    authed: &Authed,
    cover: &CoverFlight,
    deadline: Instant,
) -> Option<Established> {
    let mut flight = build_flight(cert, hello, authed, cover)?;
    timeout_at(deadline, client.write_all(&flight.wire)).await.ok()?.ok()?;
    let Some(leftover) = read_client_finished(client, &flight, deadline).await else {
        crate::log!(1, "reality_client_finished_failed");
        return None;
    };
    let profile = covers.ticket_profile();
    let tickets = post_tickets_with(&mut flight.tx, &mut flight.tx_sealer, &profile)?;
    if !tickets.is_empty() {
        timeout_at(deadline, client.write_all(&tickets)).await.ok()?.ok()?;
    }
    Some(Established {
        user: authed.user,
        rx: flight.rx,
        tx: flight.tx,
        leftover,
    })
}

#[cfg(test)]
pub(crate) mod tests;
