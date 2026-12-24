//! Client-side REALITY authentication and TLS 1.3 handshake.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{hmac, signature};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::hello::{self, Browser, RANDOM_AT, SESSION_ID_AT};
use crate::crypto::{self, Hash, StaticX25519, TranscriptHash};
use crate::reality::cert::certificate_verify_input;
use crate::reality::cover::{ReadErr, RecReader};
use crate::reality::handshake::{Schedule, handshake_msg, plain_record, suite_hash};
use crate::tls::record::{CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, DirectionKeys, HEADER_LEN, Opener, Sealer};

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub struct Keys {
    pub rx: DirectionKeys,
    pub tx: DirectionKeys,
    pub buffered: Vec<u8>,
}

pub async fn connect(
    sock: &mut TcpStream,
    browser: Browser,
    sni: &str,
    public_key: &[u8; 32],
    short_id: &[u8; 8],
    deadline: Instant,
) -> io::Result<Keys> {
    let (mut ch_wire, offer) = hello::client_hello(browser, sni)?;
    let (session_id, auth_key) = authenticate(&mut ch_wire, &offer.x25519, public_key, short_id)?;
    sock.write_all(&ch_wire).await?;

    let mut reader = RecReader::default();
    let (aead, hash, mut transcript, schedule) = {
        let sh_record = next_record_slice(&mut reader, sock, deadline).await?;
        let (suite, group, server_share) = (sh_record[0] == CT_HANDSHAKE)
            .then(|| parse_server_hello(&sh_record[HEADER_LEN..], &session_id))
            .flatten()
            .ok_or_else(|| invalid("incompatible REALITY ServerHello"))?;
        let shared = offer
            .agree(group, server_share)
            .ok_or_else(|| invalid("REALITY TLS key agreement failed"))?;
        let (aead, hash) = suite_hash(suite).ok_or_else(|| invalid("invalid REALITY cipher suite"))?;
        let mut transcript = TranscriptHash::new(hash);
        transcript.update(&ch_wire[HEADER_LEN..]);
        transcript.update(&sh_record[HEADER_LEN..]);
        let schedule = Schedule::new(hash, &shared, &transcript.current());
        (aead, hash, transcript, schedule)
    };
    drop(ch_wire);

    let mut opener = Opener::new(DirectionKeys::tls13(aead, hash, &schedule.server_hs))
        .ok_or_else(|| io::Error::other("invalid REALITY handshake keys"))?;
    let mut public = None;
    let mut pending = Vec::with_capacity(1024);
    let mut cursor = 0_usize;
    let mut expected = [8, 11, 15, 20].into_iter().peekable();
    let mut allow_ccs = true;

    while let Some(&kind) = expected.peek() {
        let record = next_record_mut(&mut reader, sock, deadline).await?;
        if allow_ccs && record[0] == CT_CHANGE_CIPHER_SPEC && record[HEADER_LEN..] == [1] {
            allow_ccs = false;
            continue;
        }
        allow_ccs = false;
        let (ct, plain) = opener
            .open(record)
            .map_err(|_| invalid("invalid REALITY handshake record"))?;
        if ct != CT_HANDSHAKE {
            return Err(invalid("expected a REALITY TLS handshake message"));
        }
        if plain.is_empty() {
            return Err(invalid("empty REALITY handshake record"));
        }
        if cursor == pending.len() {
            pending.clear();
            cursor = 0;
        }
        pending.extend_from_slice(&record[plain]);
        let mut current = kind;
        while let Some(message) = handshake_message(&pending[cursor..], current)? {
            let body = &message[4..];
            match current {
                8 => check_extensions(body)?,
                11 => public = Some(verify_certificate(body, &auth_key)?),
                15 => {
                    let public = public.as_ref().ok_or_else(|| invalid("missing REALITY certificate"))?;
                    let signature = body
                        .strip_prefix(&[8, 7, 0, 64])
                        .filter(|sig| sig.len() == 64)
                        .ok_or_else(|| invalid("invalid REALITY CertificateVerify"))?;
                    let input = certificate_verify_input(&transcript.current());
                    signature::UnparsedPublicKey::new(&signature::ED25519, public)
                        .verify(&input, signature)
                        .map_err(|_| invalid("REALITY CertificateVerify did not authenticate"))?;
                }
                20 => {
                    let expected = Schedule::finished(hash, &schedule.server_hs, &transcript.current());
                    aws_lc_rs::constant_time::verify_slices_are_equal(body, &expected)
                        .map_err(|_| invalid("REALITY Finished did not authenticate"))?;
                }
                _ => unreachable!(),
            }
            transcript.update(message);
            cursor += message.len();
            expected.next();
            let Some(&next) = expected.peek() else {
                if cursor != pending.len() {
                    return Err(invalid("trailing REALITY handshake bytes"));
                }
                break;
            };
            current = next;
        }
    }

    let th = transcript.current();
    let finished = handshake_msg(20, &Schedule::finished(hash, &schedule.client_hs, &th));
    let mut sealer = Sealer::new(DirectionKeys::tls13(aead, hash, &schedule.client_hs))
        .ok_or_else(|| io::Error::other("invalid REALITY handshake keys"))?;
    let mut wire = plain_record(CT_CHANGE_CIPHER_SPEC, &[1]);
    sealer
        .seal(CT_HANDSHAKE, &finished, 0, &mut wire)
        .map_err(|_| io::Error::other("could not seal REALITY Finished"))?;
    sock.write_all(&wire).await?;
    let (c_app, s_app) = schedule.app_secrets(&th);
    Ok(Keys {
        rx: DirectionKeys::tls13(aead, hash, &s_app),
        tx: DirectionKeys::tls13(aead, hash, &c_app),
        buffered: reader.into_remaining(),
    })
}

/// Proves in the session ID of the ClientHello that we know the server.
/// Returns the session ID, and the key that the server's certificate must be bound to.
fn authenticate(
    wire: &mut [u8],
    private: &StaticX25519,
    public_key: &[u8; 32],
    short_id: &[u8; 8],
) -> io::Result<([u8; 32], [u8; 32])> {
    let shared = private
        .agree(public_key)
        .ok_or_else(|| invalid("invalid REALITY public key"))?;
    let random: [u8; 32] = wire[RANDOM_AT..RANDOM_AT + 32].try_into().expect("32 bytes");
    let prk = crypto::hkdf_extract(Hash::Sha256, &random[..20], &shared);
    let mut auth_key = [0u8; 32];
    crypto::hkdf_expand_with_key_into(&hmac::Key::new(hmac::HMAC_SHA256, &prk), b"REALITY", &mut auth_key);

    let mut session = [0_u8; 16];
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u32::try_from(time.as_secs()).ok())
        .ok_or_else(|| io::Error::other("system clock outside the REALITY timestamp range"))?;
    session[..3].copy_from_slice(&[2, 0, 0]);
    session[4..8].copy_from_slice(&timestamp.to_be_bytes());
    session[8..].copy_from_slice(short_id);

    let nonce = random[20..].try_into().expect("12-byte nonce");
    let sealed = crypto::aes_256_gcm_seal(&auth_key, &nonce, &wire[HEADER_LEN..], &session);
    wire[SESSION_ID_AT..SESSION_ID_AT + 32].copy_from_slice(&sealed);
    Ok((sealed, auth_key))
}

/// Validates a TLS 1.3 ServerHello, borrowing the server's key share directly from `msg` with zero allocations.
fn parse_server_hello<'a>(msg: &'a [u8], expected_session_id: &[u8; 32]) -> Option<(u16, u16, &'a [u8])> {
    if msg.len() < 4 || msg[0] != 2 {
        return None;
    }
    let body_len = u24(&msg[1..4])?;
    let body = msg.get(4..)?;
    if body.len() != body_len || body.len() < 2 + 32 + 1 + 32 + 2 + 1 + 2 {
        return None;
    }
    if &body[..2] != b"\x03\x03" || body[2..34] == HRR_RANDOM {
        return None;
    }
    if body[34] != 32 || &body[35..67] != expected_session_id {
        return None;
    }
    let suite = u16::from_be_bytes([body[67], body[68]]);
    if !matches!(suite, 0x1301..=0x1303) || body[69] != 0 {
        return None;
    }
    let ext_len = usize::from(u16::from_be_bytes([body[70], body[71]]));
    let mut exts = body.get(72..)?;
    if exts.len() != ext_len {
        return None;
    }
    let mut got_version = false;
    let mut key_share: Option<(u16, &'a [u8])> = None;
    while !exts.is_empty() {
        let (kind, data) = extension(&mut exts)?;
        match kind {
            0x002b => {
                if got_version || data != [3, 4] {
                    return None;
                }
                got_version = true;
            }
            0x0033 => {
                if key_share.is_some() || data.len() < 4 {
                    return None;
                }
                let group = u16::from_be_bytes([data[0], data[1]]);
                let klen = usize::from(u16::from_be_bytes([data[2], data[3]]));
                if data.len() != 4 + klen {
                    return None;
                }
                key_share = Some((group, &data[4..]));
            }
            _ => return None,
        }
    }
    let (group, share) = key_share?;
    got_version.then_some((suite, group, share))
}

fn map_read_err(e: ReadErr) -> io::Error {
    match e {
        ReadErr::Timeout => io::Error::new(io::ErrorKind::TimedOut, "REALITY handshake timed out"),
        ReadErr::Eof => io::Error::new(io::ErrorKind::UnexpectedEof, "REALITY peer closed during handshake"),
        ReadErr::Io => io::Error::other("could not receive REALITY handshake record"),
        ReadErr::Bad => invalid("invalid REALITY TLS record"),
    }
}

async fn next_record_slice<'a>(
    reader: &'a mut RecReader,
    sock: &mut TcpStream,
    deadline: Instant,
) -> io::Result<&'a [u8]> {
    reader.next_slice(sock, deadline).await.map_err(map_read_err)
}

async fn next_record_mut<'a>(
    reader: &'a mut RecReader,
    sock: &mut TcpStream,
    deadline: Instant,
) -> io::Result<&'a mut [u8]> {
    reader.next_mut(sock, deadline).await.map_err(map_read_err)
}

fn u24(bytes: &[u8]) -> Option<usize> {
    let [hi, mid, lo] = *bytes.first_chunk()?;
    Some(u32::from_be_bytes([0, hi, mid, lo]) as usize)
}

fn handshake_message(buf: &[u8], kind: u8) -> io::Result<Option<&[u8]>> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] != kind {
        // Websites may compress their certificate or ask for one.
        return Err(match kind {
            8 | 11 => unauthenticated(),
            _ => invalid("unexpected REALITY handshake message"),
        });
    }
    let Some(len) = u24(&buf[1..]) else {
        return Ok(None);
    };
    if len > 64 * 1024 {
        return Err(invalid("oversized REALITY handshake message"));
    }
    Ok(buf.get(..4 + len))
}

fn extension<'a>(input: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let (&[k0, k1, l0, l1], rest) = input.split_first_chunk()?;
    let (data, rest) = rest.split_at_checked(u16::from_be_bytes([l0, l1]).into())?;
    *input = rest;
    Some((u16::from_be_bytes([k0, k1]), data))
}

fn check_extensions(body: &[u8]) -> io::Result<()> {
    let harmless = || {
        let (len, mut exts) = body.split_first_chunk()?;
        if usize::from(u16::from_be_bytes(*len)) != exts.len() {
            return None;
        }
        while !exts.is_empty() {
            match extension(&mut exts)? {
                // The name was used, the groups that the server prefers, one ALPN.
                (0x0000, b"") | (0x000a, _) | (0x0010, b"\x00\x03\x02h2" | b"\x00\x09\x08http/1.1") => {}
                _ => return None,
            }
        }
        Some(())
    };
    harmless().ok_or_else(unauthenticated)
}

fn verify_certificate(body: &[u8], auth_key: &[u8; 32]) -> io::Result<[u8; 32]> {
    let (key, binding) = certificate_fields(body).ok_or_else(unauthenticated)?;
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA512, auth_key), &key, binding).map_err(|_| unauthenticated())?;
    Ok(key)
}

fn certificate_fields(body: &[u8]) -> Option<([u8; 32], &[u8])> {
    // TLS 1.3: empty request context, then one DER certificate with empty extensions.
    let list = body.strip_prefix(&[0])?;
    let list_len = u24(list)?;
    let entry = list.get(3..)?;
    let cert_len = u24(entry)?;
    let (mut encoded, extensions) = entry.get(3..)?.split_at_checked(cert_len)?;
    if list_len != entry.len() || extensions != [0, 0] {
        return None;
    }
    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    let mut cert = der(&mut encoded, 0x30)?;
    if !encoded.is_empty() {
        return None;
    }
    let mut tbs = der(&mut cert, 0x30)?;
    if der(&mut cert, 0x30)? != ED25519_OID {
        return None;
    }
    let binding = der(&mut cert, 0x03)?.strip_prefix(&[0])?;
    if binding.len() != 64 || !cert.is_empty() {
        return None;
    }
    for tag in [0xa0, 0x02, 0x30, 0x30, 0x30, 0x30] {
        der(&mut tbs, tag)?;
    }
    let mut spki = der(&mut tbs, 0x30)?;
    if der(&mut spki, 0x30)? != ED25519_OID {
        return None;
    }
    let key = der(&mut spki, 0x03)?.strip_prefix(&[0])?.try_into().ok()?;
    spki.is_empty().then_some((key, binding))
}

fn der<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let rest = input.strip_prefix(&[tag])?;
    let (&len, rest) = rest.split_first()?;
    let (len, bytes) = match len {
        0..=0x7f => (usize::from(len), rest),
        0x81 => (usize::from(*rest.first()?), rest.get(1..)?),
        0x82 => (usize::from(u16::from_be_bytes(*rest.first_chunk()?)), rest.get(2..)?),
        _ => return None,
    };
    let (body, remaining) = bytes.split_at_checked(len)?;
    *input = remaining;
    Some(body)
}

/// The server did not know us, and let its website answer.
fn unauthenticated() -> io::Error {
    invalid("REALITY server did not authenticate (check the public key, short ID and clock)")
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SECP256R1, X25519, X25519MLKEM768, key_exchange};
    use crate::reality::auth::tests::{SERVER_SECRET, SHORT_ID, config};
    use crate::reality::handshake::build_server_hello;
    use crate::reality::{Outcome, RealityState, accept};
    use crate::tls::hello::{ReadHello, read_client_hello};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    const TIME: Duration = Duration::from_secs(5);
    const ALL: [Browser; 3] = [Browser::Chrome, Browser::Firefox, Browser::Safari];

    async fn listen() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    async fn hello_from(sock: &mut TcpStream) -> crate::tls::hello::ClientHello {
        match read_client_hello(sock, TIME).await.unwrap() {
            ReadHello::Hello(hello) => hello,
            _ => panic!("not a ClientHello"),
        }
    }

    /// Connects to our server, which has this website behind it.
    async fn handshake(browser: Browser, key: &[u8; 32], website: SocketAddr) -> (io::Result<Keys>, Outcome) {
        let (mut reality, users) = config(90_000);
        reality.covers = vec![website.to_string()];
        let state = Arc::new(RealityState::build(&reality, &users).unwrap());
        let (server, addr) = listen().await;
        let connect = async {
            let mut sock = TcpStream::connect(addr).await.unwrap();
            connect(
                &mut sock,
                browser,
                "www.example.com",
                key,
                &SHORT_ID,
                Instant::now() + TIME,
            )
            .await
        };
        let serve = async {
            let (mut sock, _) = server.accept().await.unwrap();
            let hello = hello_from(&mut sock).await;
            let outcome = accept(&state, &mut sock, &hello, TIME).await;
            if let Outcome::Fallback(mut website) = outcome {
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut website).await;
                return Outcome::Closed;
            }
            outcome
        };
        tokio::join!(connect, serve)
    }

    /// A website that chooses this suite and group. The task ends once it has answered.
    async fn website(suite: u16, group: u16) -> (SocketAddr, JoinHandle<TcpStream>) {
        let (listener, addr) = listen().await;
        let answered = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hello = hello_from(&mut sock).await;
            let (share, _) = key_exchange(group, hello.key_share(group).unwrap()).unwrap();
            let reply = build_server_hello(&hello.session_id, suite, group, &share);
            let mut wire = plain_record(CT_HANDSHAKE, &reply);
            wire.extend(plain_record(CT_CHANGE_CIPHER_SPEC, &[1]));
            wire.extend(plain_record(23, &[0; 1024]));
            sock.write_all(&wire).await.unwrap();
            sock
        });
        (addr, answered)
    }

    #[tokio::test]
    async fn every_browser_can_use_every_group_it_has_a_key_for() {
        let key = StaticX25519::new(&SERVER_SECRET).unwrap().public_key();
        for (browser, group, suite) in [
            (Browser::Chrome, X25519MLKEM768, 0x1301),
            (Browser::Chrome, X25519, 0x1303),
            (Browser::Safari, X25519MLKEM768, 0x1302),
            (Browser::Safari, X25519, 0x1301),
            (Browser::Firefox, X25519MLKEM768, 0x1301),
            (Browser::Firefox, X25519, 0x1302),
            (Browser::Firefox, SECP256R1, 0x1303),
        ] {
            let (website, answered) = website(suite, group).await;
            let (keys, outcome) = handshake(browser, &key, website).await;
            // Without an answer the server would choose for itself.
            answered.await.unwrap();
            let keys = keys.unwrap_or_else(|e| panic!("{browser:?} {group:04x}: {e}"));
            let Outcome::Established(server) = outcome else {
                panic!("{browser:?} {group:04x}: the server gave up")
            };
            assert_eq!(server.user, 1);
            assert_eq!(server.rx.key_bytes(), keys.tx.key_bytes());
            assert_eq!(server.tx.key_bytes(), keys.rx.key_bytes());
        }
    }

    #[tokio::test]
    async fn an_answer_of_the_website_points_at_the_link() {
        let website = crate::update::https::tests::serve(|_| Vec::new());
        for browser in ALL {
            let (keys, _) = handshake(browser, &[9; 32], website).await;
            let error = keys.err().unwrap().to_string();
            assert!(error.contains("check the public key"), "{browser:?}: {error}");
        }
        for (message, expected) in [(&[25, 0, 0, 1, 0], 11), (&[13, 0, 0, 1, 0], 11), (&[11, 0, 0, 1, 0], 8)] {
            let error = handshake_message(message, expected).unwrap_err().to_string();
            assert!(error.contains("check the public key"), "{message:?}: {error}");
        }
    }

    #[test]
    fn only_extensions_that_ask_nothing_of_us_are_accepted() {
        for good in [
            &b"\x00\x00"[..],
            b"\x00\x09\x00\x10\x00\x05\x00\x03\x02h2",
            b"\x00\x0f\x00\x10\x00\x0b\x00\x09\x08http/1.1",
            // Xray says that it used the name.
            b"\x00\x04\x00\x00\x00\x00",
            b"\x00\x0d\x00\x00\x00\x00\x00\x10\x00\x05\x00\x03\x02h2",
            // The groups that the server would rather have.
            b"\x00\x08\x00\x0a\x00\x04\x00\x02\x00\x1d",
        ] {
            assert!(check_extensions(good).is_ok(), "{good:02x?}");
        }
        for bad in [
            &b""[..],
            b"\x00\x01\x00",
            b"\x00\x04\x00\x00\x00\x01",
            b"\x00\x09\x00\x10\x00\x05\x00\x03\x02h3",
            // A limit on the size of our records, and settings that we would have to answer.
            b"\x00\x06\x00\x1c\x00\x02\x40\x01",
            b"\x00\x04\x44\xcd\x00\x00",
        ] {
            let error = check_extensions(bad).unwrap_err().to_string();
            assert!(error.contains("check the public key"), "{bad:02x?}: {error}");
        }
    }
}
