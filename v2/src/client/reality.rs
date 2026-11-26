//! Client-side REALITY authentication and TLS 1.3 handshake.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{hmac, kem, signature};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::crypto::{self, Hash, StaticX25519, X25519, X25519MLKEM768};
use crate::reality::cert::certificate_verify_input;
use crate::reality::cover::{ReadErr, RecReader};
use crate::reality::handshake::{Schedule, ServerHelloTemplate, handshake_msg, plain_record, suite_hash};
use crate::tls::hello::{ClientHello, parse_client_hello};
use crate::tls::record::{CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, DirectionKeys, HEADER_LEN, Opener, Sealer};
use crate::util::random_bytes;

const ALPN: &[u8] = b"\x00\x0c\x02h2\x08http/1.1";
const SESSION_ID_AT: usize = 4 + 2 + 32 + 1;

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
    let (hello, auth_key) = client_hello(sni, &private, &mlkem, public_key, short_id)?;
    let mut record = plain_record(CT_HANDSHAKE, &hello.raw());
    record[2] = 1; // TLS 1.0 compatibility version on the initial record only.
    sock.write_all(&record).await?;

    let mut reader = RecReader::default();
    record = next_record(&mut reader, sock, deadline).await?;
    let server = (record[0] == CT_HANDSHAKE)
        .then(|| ServerHelloTemplate::parse(&record[HEADER_LEN..], &hello))
        .flatten()
        .ok_or_else(|| invalid("incompatible REALITY ServerHello"))?;
    let shared = shared_secret(&private, &mlkem, &server).ok_or_else(|| invalid("REALITY TLS key agreement failed"))?;
    let (aead, hash) = suite_hash(server.suite).ok_or_else(|| invalid("invalid REALITY cipher suite"))?;
    let mut transcript = hello.raw().to_vec();
    transcript.extend_from_slice(&record[HEADER_LEN..]);
    let schedule = Schedule::new(hash, &shared, &crypto::digest(hash, &transcript));
    let mut opener = Opener::new(DirectionKeys::tls13(aead, hash, &schedule.server_hs))
        .ok_or_else(|| io::Error::other("invalid REALITY handshake keys"))?;
    let mut public = None;
    let mut pending = Vec::new();
    let mut expected = [8, 11, 15, 20].into_iter().peekable();
    let mut allow_ccs = true;

    while let Some(&kind) = expected.peek() {
        record = next_record(&mut reader, sock, deadline).await?;
        if allow_ccs && record[0] == CT_CHANGE_CIPHER_SPEC && record[HEADER_LEN..] == [1] {
            allow_ccs = false;
            continue;
        }
        allow_ccs = false;
        let (ct, plain) = opener
            .open(&mut record)
            .map_err(|_| invalid("invalid REALITY handshake record"))?;
        if ct != CT_HANDSHAKE {
            return Err(invalid("expected a REALITY TLS handshake message"));
        }
        pending.extend_from_slice(&record[plain]);
        let mut current = kind;
        while let Some(message) = handshake_message(&pending, current)? {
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
                    let input = certificate_verify_input(&crypto::digest(hash, &transcript));
                    signature::UnparsedPublicKey::new(&signature::ED25519, public)
                        .verify(&input, signature)
                        .map_err(|_| invalid("REALITY CertificateVerify did not authenticate"))?;
                }
                20 => {
                    let expected = Schedule::finished(hash, &schedule.server_hs, &crypto::digest(hash, &transcript));
                    aws_lc_rs::constant_time::verify_slices_are_equal(body, &expected)
                        .map_err(|_| invalid("REALITY Finished did not authenticate"))?;
                }
                _ => unreachable!(),
            }
            transcript.extend_from_slice(message);
            let consumed = message.len();
            pending.drain(..consumed);
            expected.next();
            let Some(&next) = expected.peek() else {
                if !pending.is_empty() {
                    return Err(invalid("trailing REALITY handshake bytes"));
                }
                break;
            };
            current = next;
        }
    }

    let th = crypto::digest(hash, &transcript);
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
        buffered: reader.buf,
    })
}

fn client_hello(
    sni: &str,
    private: &StaticX25519,
    mlkem: &kem::DecapsulationKey,
    public_key: &[u8; 32],
    short_id: &[u8; 8],
) -> io::Result<(ClientHello, [u8; 32])> {
    let shared = private
        .agree(public_key)
        .ok_or_else(|| invalid("invalid REALITY public key"))?;
    let public = private.public_key();
    let encapsulation = mlkem
        .encapsulation_key()
        .and_then(|key| key.key_bytes())
        .map_err(|_| io::Error::other("ML-KEM public key generation failed"))?;
    let random = random_bytes::<32>();
    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0]);

    let mut sni_entry = vec![0];
    vector(&mut sni_entry, sni.as_bytes());
    let mut sni_list = Vec::new();
    vector(&mut sni_list, &sni_entry);

    let mut shares = X25519MLKEM768.to_be_bytes().to_vec();
    let mut hybrid = encapsulation.as_ref().to_vec();
    hybrid.extend_from_slice(&public);
    vector(&mut shares, &hybrid);
    shares.extend_from_slice(&X25519.to_be_bytes());
    vector(&mut shares, &public);
    let mut share_list = Vec::new();
    vector(&mut share_list, &shares);

    let mut extensions = Vec::new();
    for (id, data) in [
        (0_u16, sni_list.as_slice()),
        (0x000a, &[0, 4, 0x11, 0xec, 0, 0x1d]),
        (0x000d, &[0, 16, 4, 3, 8, 4, 8, 7, 5, 3, 8, 5, 8, 6, 4, 1, 5, 1]),
        (0x0010, ALPN),
        (0x002b, &[2, 3, 4]),
        (0x0033, share_list.as_slice()),
    ] {
        extensions.extend_from_slice(&id.to_be_bytes());
        vector(&mut extensions, data);
    }
    vector(&mut body, &extensions);
    let mut message = handshake_msg(1, &body);

    let auth_key: [u8; 32] = crypto::hkdf_expand(
        Hash::Sha256,
        &crypto::hkdf_extract(Hash::Sha256, &random[..20], &shared),
        b"REALITY",
        32,
    )
    .try_into()
    .expect("32 bytes requested");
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
    let sealed = crypto::aes_256_gcm_seal(&auth_key, &nonce, &message, &session);
    message[SESSION_ID_AT..SESSION_ID_AT + 32].copy_from_slice(&sealed);
    let hello = parse_client_hello(&message).ok_or_else(|| invalid("could not build REALITY ClientHello"))?;
    Ok((hello, auth_key))
}

fn shared_secret(
    private: &StaticX25519,
    mlkem: &kem::DecapsulationKey,
    server: &ServerHelloTemplate,
) -> Option<Vec<u8>> {
    let share = server.key_share();
    match server.group {
        X25519 => Some(private.agree(share.try_into().ok()?)?.to_vec()),
        X25519MLKEM768 => {
            let (ciphertext, public) = share.split_at(share.len().checked_sub(32)?);
            let secret = mlkem.decapsulate(kem::Ciphertext::from(ciphertext)).ok()?;
            let mut shared = secret.as_ref().to_vec();
            shared.extend_from_slice(&private.agree(public.try_into().ok()?)?);
            Some(shared)
        }
        _ => None,
    }
}

fn vector(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

async fn next_record(reader: &mut RecReader, sock: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    reader.next(sock, deadline).await.map_err(|e| match e {
        ReadErr::Timeout => io::Error::new(io::ErrorKind::TimedOut, "REALITY handshake timed out"),
        ReadErr::Eof => io::Error::new(io::ErrorKind::UnexpectedEof, "REALITY peer closed during handshake"),
        ReadErr::Io => io::Error::other("could not receive REALITY handshake record"),
        ReadErr::Bad => invalid("invalid REALITY TLS record"),
    })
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
        return Err(invalid("unexpected REALITY handshake message"));
    }
    let Some(len) = u24(&buf[1..]) else {
        return Ok(None);
    };
    if len > 64 * 1024 {
        return Err(invalid("oversized REALITY handshake message"));
    }
    Ok(buf.get(..4 + len))
}

fn check_extensions(body: &[u8]) -> io::Result<()> {
    // This backend sends either no extensions or one selected ALPN.
    match body {
        b"\x00\x00" | b"\x00\x09\x00\x10\x00\x05\x00\x03\x02h2" | b"\x00\x0f\x00\x10\x00\x0b\x00\x09\x08http/1.1" => {
            Ok(())
        }
        _ => Err(invalid("invalid REALITY EncryptedExtensions")),
    }
}

fn verify_certificate(body: &[u8], auth_key: &[u8; 32]) -> io::Result<[u8; 32]> {
    let error = || invalid("REALITY certificate did not authenticate (check the public key, short ID and clock)");
    let (key, binding) = certificate_fields(body).ok_or_else(error)?;
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA512, auth_key), &key, binding).map_err(|_| error())?;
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

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reality::handshake::build_server_hello;

    #[test]
    fn both_client_key_shares_agree_with_the_backend() {
        let server = StaticX25519::new(&[9; 32]).unwrap();
        let client = StaticX25519::new(&[8; 32]).unwrap();
        let mlkem = kem::DecapsulationKey::generate(&kem::ML_KEM_768).unwrap();
        let (hello, _) = client_hello("cover.test", &client, &mlkem, &server.public_key(), &[1; 8]).unwrap();
        for group in [X25519MLKEM768, X25519] {
            let (share, expected) = crypto::key_exchange(group, hello.key_share(group).unwrap()).unwrap();
            let reply = build_server_hello(&hello.session_id, 0x1301, group, &share);
            let reply = ServerHelloTemplate::parse(&reply, &hello).unwrap();
            assert_eq!(shared_secret(&client, &mlkem, &reply).unwrap(), expected);
        }
    }
}
