//! The REALITY server certificate: a hand-built Ed25519 X.509 v3 template whose
//! signature slot is replaced per connection by
//! `HMAC-SHA512(auth_key, ed25519_public_key)`, which is what the Xray client
//! verifies, plus the TLS 1.3 CertificateVerify signer.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

use crate::crypto;
use crate::util::random_bytes;

const OID_ED25519: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
const SIG_LEN: usize = 64;

pub struct CertTemplate {
    key: Ed25519KeyPair,
    public: [u8; 32],
    #[cfg(test)]
    der: Vec<u8>,
    /// Pre-framed TLS 1.3 Certificate handshake message (`11 || len || 0 || ... || der || 0 0`).
    cert_msg: Vec<u8>,
    /// Byte offset of the 64-byte signature slot inside `cert_msg`.
    sig_offset: usize,
}

impl CertTemplate {
    pub fn new() -> Result<Self, String> {
        let seed = random_bytes::<32>();
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| "ed25519 key generation failed")?;
        let public: [u8; 32] = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| "unexpected ed25519 public key length")?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock before 1970")?
            .as_secs();
        let der = build_der(&public, now, random_bytes::<16>());
        let entry_len = 3 + der.len() + 2;
        let body_len = 4 + entry_len;
        let mut cert_msg = Vec::with_capacity(4 + body_len);
        cert_msg.extend_from_slice(&[11, (body_len >> 16) as u8, (body_len >> 8) as u8, body_len as u8]);
        cert_msg.extend_from_slice(&[0, (entry_len >> 16) as u8, (entry_len >> 8) as u8, entry_len as u8]);
        cert_msg.extend_from_slice(&[(der.len() >> 16) as u8, (der.len() >> 8) as u8, der.len() as u8]);
        let der_start = cert_msg.len();
        cert_msg.extend_from_slice(&der);
        cert_msg.extend_from_slice(&[0, 0]);
        let sig_offset = der_start + der.len() - SIG_LEN;
        Ok(CertTemplate {
            key,
            public,
            #[cfg(test)]
            der,
            cert_msg,
            sig_offset,
        })
    }

    #[cfg(test)]
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// The certificate DER with the REALITY HMAC in the signature slot.
    #[cfg(test)]
    pub fn der_for(&self, auth_key: &[u8; 32]) -> Vec<u8> {
        let mut der = self.der.clone();
        let mac = crypto::hmac_sha512(auth_key, &self.public);
        let at = der.len() - SIG_LEN;
        der[at..].copy_from_slice(&mac);
        der
    }

    /// Complete TLS 1.3 Certificate handshake message with the REALITY HMAC in
    /// the signature slot (single allocation/copy per connection).
    pub fn cert_msg_for(&self, auth_key: &[u8; 32]) -> Vec<u8> {
        let mut msg = self.cert_msg.clone();
        let mac = crypto::hmac_sha512(auth_key, &self.public);
        msg[self.sig_offset..self.sig_offset + SIG_LEN].copy_from_slice(&mac);
        msg
    }

    /// Complete TLS 1.3 CertificateVerify handshake message on the stack:
    /// 4-byte handshake header + scheme 0x0807 + length 64 + 64-byte Ed25519 signature.
    pub fn certificate_verify_msg(&self, transcript_hash: &[u8]) -> [u8; 72] {
        let sig = self.key.sign(&certificate_verify_input(transcript_hash));
        let mut msg = [0_u8; 72];
        msg[..8].copy_from_slice(&[15, 0, 0, 68, 0x08, 0x07, 0x00, SIG_LEN as u8]);
        msg[8..].copy_from_slice(sig.as_ref());
        msg
    }

    /// CertificateVerify body: scheme 0x0807 and an Ed25519 signature over the
    /// RFC 8446 section 4.4.3 content for `transcript_hash`.
    #[cfg(test)]
    pub fn certificate_verify_body(&self, transcript_hash: &[u8]) -> Vec<u8> {
        self.certificate_verify_msg(transcript_hash)[4..].to_vec()
    }
}

/// Stack buffer for the RFC 8446 section 4.4.3 CertificateVerify input:
/// 64 spaces + 33-byte context string + 0x00 + 32- or 48-byte transcript hash.
pub struct VerifyInput {
    buf: [u8; 64 + 33 + 1 + 48],
    len: usize,
}

impl std::ops::Deref for VerifyInput {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

pub fn certificate_verify_input(transcript_hash: &[u8]) -> VerifyInput {
    const LABEL: &[u8] = b"TLS 1.3, server CertificateVerify";
    let mut buf = [0x20_u8; 64 + 33 + 1 + 48];
    buf[64..64 + LABEL.len()].copy_from_slice(LABEL);
    buf[64 + LABEL.len()] = 0;
    let start = 64 + LABEL.len() + 1;
    let hash_len = transcript_hash.len().min(48);
    buf[start..start + hash_len].copy_from_slice(&transcript_hash[..hash_len]);
    VerifyInput {
        buf,
        len: start + hash_len,
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// RFC 5280 Time: UTCTime `YYMMDDHHMMSSZ` through 2049, GeneralizedTime
/// `YYYYMMDDHHMMSSZ` from 2050 onward.
fn x509_time(secs: i64) -> Vec<u8> {
    let (y, m, d) = crate::util::civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    if y >= 2050 {
        let s = format!(
            "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
            rem / 3600,
            rem % 3600 / 60,
            rem % 60
        );
        tlv(0x18, s.as_bytes())
    } else {
        let s = format!(
            "{:02}{m:02}{d:02}{:02}{:02}{:02}Z",
            y.rem_euclid(100),
            rem / 3600,
            rem % 3600 / 60,
            rem % 60
        );
        tlv(0x17, s.as_bytes())
    }
}

pub(crate) fn build_der(public: &[u8; 32], now: u64, mut serial: [u8; 16]) -> Vec<u8> {
    // Positive, minimally encoded INTEGER.
    serial[0] = (serial[0] & 0x7f).max(1);
    let now = i64::try_from(now).unwrap_or(0);
    let sig_alg = tlv(0x30, &OID_ED25519);
    let mut validity = x509_time(now - 86_400);
    validity.extend_from_slice(&x509_time(now + 10 * 365 * 86_400));
    let mut spki_bits = vec![0_u8];
    spki_bits.extend_from_slice(public);
    let mut spki = tlv(0x30, &OID_ED25519);
    spki.extend_from_slice(&tlv(0x03, &spki_bits));

    let mut tbs = tlv(0xa0, &tlv(0x02, &[2]));
    tbs.extend_from_slice(&tlv(0x02, &serial));
    tbs.extend_from_slice(&sig_alg);
    tbs.extend_from_slice(&tlv(0x30, &[])); // issuer
    tbs.extend_from_slice(&tlv(0x30, &validity));
    tbs.extend_from_slice(&tlv(0x30, &[])); // subject
    tbs.extend_from_slice(&tlv(0x30, &spki));

    let mut sig_bits = vec![0_u8];
    sig_bits.extend_from_slice(&[0; SIG_LEN]);
    let mut cert = tlv(0x30, &tbs);
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&tlv(0x03, &sig_bits));
    tlv(0x30, &cert)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal DER reader: (tag, content, rest).
    fn read(buf: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = buf[0];
        let (len, hdr) = match buf[1] {
            n if n < 0x80 => (usize::from(n), 2),
            0x81 => (usize::from(buf[2]), 3),
            0x82 => (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
            _ => panic!("long form"),
        };
        (tag, &buf[hdr..hdr + len], &buf[hdr + len..])
    }

    #[test]
    fn x509_time_uses_generalized_time_from_2050() {
        let t2049 = x509_time(2_524_521_600); // 2049-12-31
        assert_eq!(t2049[0], 0x17);
        assert_eq!(&t2049[2..], b"491231000000Z");
        let t2050 = x509_time(2_524_608_000); // 2050-01-01
        assert_eq!(t2050[0], 0x18);
        assert_eq!(&t2050[2..], b"20500101000000Z");
    }

    #[test]
    fn der_structure_and_signature_slot() {
        let cert = CertTemplate::new().unwrap();
        let auth_key = [0x5a; 32];
        let der = cert.der_for(&auth_key);
        let (tag, body, rest) = read(&der);
        assert_eq!((tag, rest.len()), (0x30, 0));
        let (tag, tbs, rest) = read(body);
        assert_eq!(tag, 0x30);
        let (tag, alg, rest) = read(rest);
        assert_eq!((tag, alg), (0x30, &OID_ED25519[..]));
        let (tag, sig, rest) = read(rest);
        assert_eq!((tag, rest.len(), sig.len()), (0x03, 0, 65));
        assert_eq!(sig[0], 0);
        assert_eq!(&sig[1..], &crypto::hmac_sha512(&auth_key, cert.public_key())[..]);

        // TBS: version, serial, alg, issuer, validity, subject, SPKI.
        let (t, ver, tbs) = read(tbs);
        assert_eq!((t, ver), (0xa0, &[0x02, 0x01, 0x02][..]));
        let (t, serial, tbs) = read(tbs);
        assert_eq!((t, serial.len()), (0x02, 16));
        assert!(serial[0] != 0 && serial[0] < 0x80);
        let (t, a, tbs) = read(tbs);
        assert_eq!((t, a), (0x30, &OID_ED25519[..]));
        let (t, issuer, tbs) = read(tbs);
        assert_eq!((t, issuer.len()), (0x30, 0));
        let (t, validity, tbs) = read(tbs);
        assert_eq!(t, 0x30);
        let (t, nb, v2) = read(validity);
        let (t2, na, _) = read(v2);
        assert_eq!((t, t2, nb.len(), na.len()), (0x17, 0x17, 13, 13));
        assert!(nb.ends_with(b"Z") && na.ends_with(b"Z"));
        let (t, subject, tbs) = read(tbs);
        assert_eq!((t, subject.len()), (0x30, 0));
        let (t, spki, tbs) = read(tbs);
        assert_eq!((t, tbs.len()), (0x30, 0));
        let (_, _, spki) = read(spki);
        let (t, bits, _) = read(spki);
        assert_eq!(t, 0x03);
        assert_eq!(bits[0], 0);
        assert_eq!(&bits[1..], cert.public_key());
    }

    #[test]
    fn certificate_verify_is_a_valid_ed25519_signature() {
        use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
        let cert = CertTemplate::new().unwrap();
        let th = [7_u8; 32];
        let body = cert.certificate_verify_body(&th);
        assert_eq!(&body[..4], &[8, 7, 0, 64]);
        let mut signed = vec![0x20_u8; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend_from_slice(&th);
        UnparsedPublicKey::new(&ED25519, cert.public_key())
            .verify(&signed, &body[4..])
            .unwrap();
    }
}
