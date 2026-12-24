//! Client-side REALITY authentication and TLS 1.3 handshake.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{hmac, kem, signature};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::crypto::{self, Hash, StaticX25519, TranscriptHash, X25519, X25519MLKEM768};
use crate::reality::cert::certificate_verify_input;
use crate::reality::cover::{ReadErr, RecReader};
use crate::reality::handshake::{Schedule, handshake_msg, plain_record, suite_hash};
use crate::tls::record::{CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, DirectionKeys, HEADER_LEN, Opener, Sealer};
use crate::util::random_bytes;

const ALPN: &[u8] = b"\x00\x0c\x02h2\x08http/1.1";
const SESSION_ID_AT: usize = 4 + 2 + 32 + 1;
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
    sni: &str,
    public_key: &[u8; 32],
    short_id: &[u8; 8],
    deadline: Instant,
) -> io::Result<Keys> {
    let private = StaticX25519::new(&random_bytes()).ok_or_else(|| io::Error::other("X25519 key generation failed"))?;
    let mlkem = kem::DecapsulationKey::generate(&kem::ML_KEM_768)
        .map_err(|_| io::Error::other("ML-KEM key generation failed"))?;
    let (ch_wire, session_id, auth_key) = client_hello_record(sni, &private, &mlkem, public_key, short_id)?;
    sock.write_all(&ch_wire).await?;

    let mut reader = RecReader::default();
    let (aead, hash, mut transcript, schedule) = {
        let sh_record = next_record_slice(&mut reader, sock, deadline).await?;
        let (suite, group, server_share) = (sh_record[0] == CT_HANDSHAKE)
            .then(|| parse_server_hello(&sh_record[HEADER_LEN..], &session_id))
            .flatten()
            .ok_or_else(|| invalid("incompatible REALITY ServerHello"))?;
        let shared = shared_secret(&private, &mlkem, group, server_share)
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

/// Builds the full TLS ClientHello record (`[0x16, 0x03, 0x01, len..]` + handshake
/// message) directly into a single allocation, returning `(wire_record, session_id, auth_key)`.
fn client_hello_record(
    sni: &str,
    private: &StaticX25519,
    mlkem: &kem::DecapsulationKey,
    public_key: &[u8; 32],
    short_id: &[u8; 8],
) -> io::Result<(Vec<u8>, [u8; 32], [u8; 32])> {
    let shared = private
        .agree(public_key)
        .ok_or_else(|| invalid("invalid REALITY public key"))?;
    let public = private.public_key();
    let encapsulation = mlkem
        .encapsulation_key()
        .and_then(|key| key.key_bytes())
        .map_err(|_| io::Error::other("ML-KEM public key generation failed"))?;
    let encap_bytes = encapsulation.as_ref();
    let random = random_bytes::<32>();

    let sni_bytes = sni.as_bytes();
    let sni_list_len = 3 + sni_bytes.len();
    let hybrid_len = encap_bytes.len() + 32;
    let shares_len = (2 + 2 + hybrid_len) + (2 + 2 + 32);
    let share_ext_len = 2 + shares_len;

    const SUPPORTED_GROUPS: &[u8] = &[0, 4, 0x11, 0xec, 0, 0x1d];
    const SIG_ALGS: &[u8] = &[0, 16, 4, 3, 8, 4, 8, 7, 5, 3, 8, 5, 8, 6, 4, 1, 5, 1];
    const SUPPORTED_VERSIONS: &[u8] = &[2, 3, 4];

    let ext_total = (4 + 2 + sni_list_len)
        + (4 + SUPPORTED_GROUPS.len())
        + (4 + SIG_ALGS.len())
        + (4 + ALPN.len())
        + (4 + SUPPORTED_VERSIONS.len())
        + (4 + share_ext_len);
    let body_len = 2 + 32 + 1 + 32 + 10 + 2 + ext_total;
    let msg_len = 4 + body_len;
    if msg_len > u16::MAX as usize {
        return Err(invalid("REALITY ClientHello too large"));
    }

    let mut wire = Vec::with_capacity(HEADER_LEN + msg_len);
    // TLS record header (TLS 1.0 compatibility version on initial record only).
    wire.extend_from_slice(&[CT_HANDSHAKE, 3, 1]);
    wire.extend_from_slice(&(msg_len as u16).to_be_bytes());
    // Handshake message header (ClientHello = 1).
    let bl = body_len as u32;
    wire.extend_from_slice(&[1, (bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    // ClientHello body with zeroed 32-byte session_id for REALITY AAD.
    wire.extend_from_slice(&[3, 3]);
    wire.extend_from_slice(&random);
    wire.push(32);
    wire.extend_from_slice(&[0; 32]);
    wire.extend_from_slice(&[0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0]);
    wire.extend_from_slice(&(ext_total as u16).to_be_bytes());

    // Extension 0x0000: SNI
    wire.extend_from_slice(&0_u16.to_be_bytes());
    wire.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    wire.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    wire.push(0);
    wire.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    wire.extend_from_slice(sni_bytes);

    // Fixed extensions
    for (id, data) in [
        (0x000a_u16, SUPPORTED_GROUPS),
        (0x000d_u16, SIG_ALGS),
        (0x0010_u16, ALPN),
        (0x002b_u16, SUPPORTED_VERSIONS),
    ] {
        wire.extend_from_slice(&id.to_be_bytes());
        wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
        wire.extend_from_slice(data);
    }

    // Extension 0x0033: key_share (X25519MLKEM768 + X25519)
    wire.extend_from_slice(&0x0033_u16.to_be_bytes());
    wire.extend_from_slice(&(share_ext_len as u16).to_be_bytes());
    wire.extend_from_slice(&(shares_len as u16).to_be_bytes());
    wire.extend_from_slice(&X25519MLKEM768.to_be_bytes());
    wire.extend_from_slice(&(hybrid_len as u16).to_be_bytes());
    wire.extend_from_slice(encap_bytes);
    wire.extend_from_slice(&public);
    wire.extend_from_slice(&X25519.to_be_bytes());
    wire.extend_from_slice(&32_u16.to_be_bytes());
    wire.extend_from_slice(&public);
    debug_assert_eq!(wire.len(), HEADER_LEN + msg_len);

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
    wire[HEADER_LEN + SESSION_ID_AT..HEADER_LEN + SESSION_ID_AT + 32].copy_from_slice(&sealed);
    Ok((wire, sealed, auth_key))
}

/// Validates a TLS 1.3 ServerHello against our fixed ClientHello offers,
/// borrowing the server's key share directly from `msg` with zero allocations.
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
                if !matches!(group, X25519 | X25519MLKEM768) || klen == 0 || data.len() != 4 + klen {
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

fn shared_secret(private: &StaticX25519, mlkem: &kem::DecapsulationKey, group: u16, share: &[u8]) -> Option<Vec<u8>> {
    match group {
        X25519 => Some(private.agree(share.try_into().ok()?)?.to_vec()),
        X25519MLKEM768 => {
            let (ciphertext, public) = share.split_at(share.len().checked_sub(32)?);
            let secret = mlkem.decapsulate(kem::Ciphertext::from(ciphertext)).ok()?;
            let mut shared = Vec::with_capacity(secret.as_ref().len() + 32);
            shared.extend_from_slice(secret.as_ref());
            shared.extend_from_slice(&private.agree(public.try_into().ok()?)?);
            Some(shared)
        }
        _ => None,
    }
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
    use crate::reality::handshake::build_server_hello;
    use crate::tls::hello::parse_client_hello;

    #[test]
    fn both_client_key_shares_agree_with_the_backend() {
        let server = StaticX25519::new(&[9; 32]).unwrap();
        let client = StaticX25519::new(&[8; 32]).unwrap();
        let mlkem = kem::DecapsulationKey::generate(&kem::ML_KEM_768).unwrap();
        let (wire, sid, _) = client_hello_record("cover.test", &client, &mlkem, &server.public_key(), &[1; 8]).unwrap();
        let hello = parse_client_hello(&wire[HEADER_LEN..]).unwrap();
        assert_eq!(hello.session_id.as_slice(), &sid);
        for group in [X25519MLKEM768, X25519] {
            let (share, expected) = crypto::key_exchange(group, hello.key_share(group).unwrap()).unwrap();
            let reply = build_server_hello(&hello.session_id, 0x1301, group, &share);
            let (suite, parsed_group, parsed_share) = parse_server_hello(&reply, &sid).unwrap();
            assert_eq!(suite, 0x1301);
            assert_eq!(parsed_group, group);
            assert_eq!(
                shared_secret(&client, &mlkem, parsed_group, parsed_share).unwrap(),
                expected
            );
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
