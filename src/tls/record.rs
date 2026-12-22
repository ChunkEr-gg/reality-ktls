//! Userspace TLS record protection for the data phase (TLS 1.3, and TLS 1.2
//! AEAD suites for scanners that land on the fallback), with the exact key
//! material retained so a direction can move into the kernel mid-stream.

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

pub const HEADER_LEN: usize = 5;
pub const MAX_PLAINTEXT: usize = 16 * 1024;
/// TLS 1.3 allows 256 bytes of expansion; TLS 1.2 AEAD needs 8 + 16.
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const TAG_LEN: usize = 16;
/// Header, inner content type and AEAD tag of an unpadded TLS 1.3 record.
pub const TLS13_OVERHEAD: usize = HEADER_LEN + 1 + TAG_LEN;
/// Most a record without padding adds to its plaintext (TLS 1.2 AES-GCM).
pub const MAX_OVERHEAD: usize = HEADER_LEN + 8 + TAG_LEN;

pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPLICATION_DATA: u8 = 23;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Tls12,
    Tls13,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aead {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Aead {
    pub fn from_tls13_suite(suite: u16) -> Option<Self> {
        match suite {
            0x1301 => Some(Aead::Aes128Gcm),
            0x1302 => Some(Aead::Aes256Gcm),
            0x1303 => Some(Aead::Chacha20Poly1305),
            _ => None,
        }
    }
    pub fn key_len(self) -> usize {
        match self {
            Aead::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn algorithm(self) -> &'static Algorithm {
        match self {
            Aead::Aes128Gcm => &AES_128_GCM,
            Aead::Aes256Gcm => &AES_256_GCM,
            Aead::Chacha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
    fn explicit_nonce(self, version: Version) -> usize {
        if version == Version::Tls12 && self != Aead::Chacha20Poly1305 {
            8
        } else {
            0
        }
    }
}

/// Key material for one direction: what both userspace and the kernel need.
/// Stored inline so key handoffs require no heap allocations.
#[derive(Clone, Copy)]
pub struct DirectionKeys {
    pub version: Version,
    pub aead: Aead,
    key: [u8; 32],
    pub iv: [u8; 12],
    /// Sequence number of the next record.
    pub seq: u64,
}

impl std::fmt::Debug for DirectionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DirectionKeys({:?}, {:?}, seq={})",
            self.version, self.aead, self.seq
        )
    }
}

impl DirectionKeys {
    pub fn from_bytes(version: Version, aead: Aead, key_bytes: &[u8], iv: [u8; 12], seq: u64) -> Option<Self> {
        if key_bytes.len() != aead.key_len() {
            return None;
        }
        let mut key = [0_u8; 32];
        key[..key_bytes.len()].copy_from_slice(key_bytes);
        Some(DirectionKeys {
            version,
            aead,
            key,
            iv,
            seq,
        })
    }

    pub fn key_bytes(&self) -> &[u8] {
        &self.key[..self.aead.key_len()]
    }

    /// RFC 8446 section 7.3 traffic keys from a traffic secret.
    pub fn tls13(aead: Aead, hash: crate::crypto::Hash, secret: &[u8]) -> Self {
        let prk = aws_lc_rs::hmac::Key::new(hash.hmac(), secret);
        let mut key = [0_u8; 32];
        crate::crypto::hkdf_expand_label_with_key_into(&prk, b"key", &[], &mut key[..aead.key_len()]);
        let mut iv = [0_u8; 12];
        crate::crypto::hkdf_expand_label_with_key_into(&prk, b"iv", &[], &mut iv);
        DirectionKeys {
            version: Version::Tls13,
            aead,
            key,
            iv,
            seq: 0,
        }
    }

    pub fn from_rustls(version: Version, secrets: (u64, rustls::ConnectionTrafficSecrets)) -> Option<Self> {
        use rustls::ConnectionTrafficSecrets as S;
        let (seq, s) = secrets;
        let (aead, key, iv) = match s {
            S::Aes128Gcm { key, iv } => (Aead::Aes128Gcm, key, iv),
            S::Aes256Gcm { key, iv } => (Aead::Aes256Gcm, key, iv),
            S::Chacha20Poly1305 { key, iv } => (Aead::Chacha20Poly1305, key, iv),
            _ => return None,
        };
        DirectionKeys::from_bytes(version, aead, key.as_ref(), iv.as_ref().try_into().ok()?, seq)
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        nonce
    }

    fn key(&self) -> Option<LessSafeKey> {
        Some(LessSafeKey::new(
            UnboundKey::new(self.aead.algorithm(), self.key_bytes()).ok()?,
        ))
    }
}

#[derive(Debug)]
pub enum RecordError {
    Decrypt,
    Malformed,
    SeqExhausted,
}

pub struct Sealer {
    keys: DirectionKeys,
    key: LessSafeKey,
}

impl Sealer {
    pub fn new(keys: DirectionKeys) -> Option<Self> {
        let key = keys.key()?;
        Some(Sealer { keys, key })
    }

    pub fn keys(&self) -> &DirectionKeys {
        &self.keys
    }

    /// Bytes of a record in front of its plaintext.
    pub fn lead(&self) -> usize {
        HEADER_LEN + self.keys.aead.explicit_nonce(self.keys.version)
    }

    /// Wire length of a record carrying `plaintext_len` bytes with no padding.
    pub fn overhead(&self) -> usize {
        self.lead() + usize::from(self.keys.version == Version::Tls13) + TAG_LEN
    }

    /// Appends one protected record. `pad` (TLS 1.3 only) adds zero bytes
    /// after the inner content type.
    pub fn seal(
        &mut self,
        content_type: u8,
        plaintext: &[u8],
        pad: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), RecordError> {
        self.seal_slices(content_type, &[plaintext], pad, out)
    }

    /// Appends one protected record carrying `prefix || plaintext`, avoiding an
    /// intermediate join allocation (used to prepend the VLESS response header).
    pub fn seal_prefixed(
        &mut self,
        content_type: u8,
        prefix: &[u8],
        plaintext: &[u8],
        pad: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), RecordError> {
        self.seal_slices(content_type, &[prefix, plaintext], pad, out)
    }

    /// Appends one protected record carrying the concatenation of `slices`,
    /// enforcing RFC 8446 / RFC 5246 plaintext and ciphertext bounds.
    pub fn seal_slices(
        &mut self,
        content_type: u8,
        slices: &[&[u8]],
        pad: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), RecordError> {
        let mut total_plain = 0_usize;
        for s in slices {
            total_plain = total_plain.checked_add(s.len()).ok_or(RecordError::Malformed)?;
        }
        if total_plain > MAX_PLAINTEXT {
            return Err(RecordError::Malformed);
        }
        let tls13 = self.keys.version == Version::Tls13;
        let wire_len = self
            .overhead()
            .checked_add(total_plain.checked_add(pad).ok_or(RecordError::Malformed)?)
            .ok_or(RecordError::Malformed)?;
        if wire_len - HEADER_LEN > MAX_CIPHERTEXT || (pad != 0 && !tls13) {
            return Err(RecordError::Malformed);
        }
        let start = out.len();
        out.reserve(wire_len);
        out.resize(start + self.lead(), 0);
        for s in slices {
            out.extend_from_slice(s);
        }
        if tls13 {
            out.push(content_type);
        }
        out.resize(start + wire_len, 0);
        let sealed = self.protect(content_type, &mut out[start..]);
        if sealed.is_err() {
            out.truncate(start);
        }
        sealed
    }

    /// Protects the `len` bytes of plaintext that lie at `lead()` in `slot`,
    /// without moving them. Returns the length of the record, which starts at
    /// the front of `slot`.
    pub fn seal_in_place(&mut self, content_type: u8, slot: &mut [u8], len: usize) -> Result<usize, RecordError> {
        if len > MAX_PLAINTEXT {
            return Err(RecordError::Malformed);
        }
        let wire_len = self.overhead() + len;
        let end = self.lead() + len;
        let record = slot.get_mut(..wire_len).ok_or(RecordError::Malformed)?;
        if self.keys.version == Version::Tls13 {
            record[end] = content_type;
        }
        self.protect(content_type, record)?;
        Ok(wire_len)
    }

    /// Completes a record that has everything but its header, explicit nonce
    /// and tag.
    fn protect(&mut self, content_type: u8, record: &mut [u8]) -> Result<(), RecordError> {
        if self.keys.seq == u64::MAX {
            return Err(RecordError::SeqExhausted);
        }
        let nonce = self.keys.nonce();
        let [hi, lo] = ((record.len() - HEADER_LEN) as u16).to_be_bytes();
        let (lead, body) = record.split_at_mut(self.lead());
        let (body, tag) = body.split_at_mut(body.len() - TAG_LEN);
        let (header, explicit) = lead.split_at_mut(HEADER_LEN);
        explicit.copy_from_slice(&nonce[12 - explicit.len()..]);
        let nonce = Nonce::assume_unique_for_key(nonce);
        let sealed = match self.keys.version {
            Version::Tls13 => {
                header.copy_from_slice(&[CT_APPLICATION_DATA, 3, 3, hi, lo]);
                self.key.seal_in_place_separate_tag(nonce, Aad::from(&*header), body)
            }
            Version::Tls12 => {
                header.copy_from_slice(&[content_type, 3, 3, hi, lo]);
                let aad = tls12_aad(self.keys.seq, content_type, body.len());
                self.key.seal_in_place_separate_tag(nonce, Aad::from(aad), body)
            }
        };
        tag.copy_from_slice(sealed.map_err(|_| RecordError::Decrypt)?.as_ref());
        self.keys.seq += 1;
        Ok(())
    }
}

fn tls12_aad(seq: u64, content_type: u8, len: usize) -> [u8; 13] {
    let mut aad = [0_u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = content_type;
    aad[9] = 3;
    aad[10] = 3;
    aad[11..].copy_from_slice(&(len as u16).to_be_bytes());
    aad
}

pub struct Opener {
    keys: DirectionKeys,
    key: LessSafeKey,
}

impl Opener {
    pub fn new(keys: DirectionKeys) -> Option<Self> {
        let key = keys.key()?;
        Some(Opener { keys, key })
    }

    pub fn keys(&self) -> &DirectionKeys {
        &self.keys
    }

    /// Decrypts one whole record (header included) in place. Returns the
    /// inner content type and the plaintext range within `record`.
    pub fn open(&mut self, record: &mut [u8]) -> Result<(u8, std::ops::Range<usize>), RecordError> {
        if self.keys.seq == u64::MAX {
            return Err(RecordError::SeqExhausted);
        }
        if record.len() < HEADER_LEN + TAG_LEN {
            return Err(RecordError::Malformed);
        }
        let mut nonce = self.keys.nonce();
        let (header, body) = record.split_at_mut(HEADER_LEN);
        if usize::from(u16::from_be_bytes([header[3], header[4]])) != body.len() {
            return Err(RecordError::Malformed);
        }
        let result = match self.keys.version {
            Version::Tls13 => {
                if header[0] != CT_APPLICATION_DATA || body.len() > MAX_CIPHERTEXT {
                    return Err(RecordError::Malformed);
                }
                let header: [u8; 5] = header[..5].try_into().map_err(|_| RecordError::Malformed)?;
                let plain_len = self
                    .key
                    .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(header), body)
                    .map_err(|_| RecordError::Decrypt)?
                    .len();
                // Strip zero padding, then the inner content type.
                let inner = &body[..plain_len];
                let type_at = inner.iter().rposition(|b| *b != 0).ok_or(RecordError::Malformed)?;
                if type_at > MAX_PLAINTEXT {
                    return Err(RecordError::Malformed);
                }
                (inner[type_at], HEADER_LEN..HEADER_LEN + type_at)
            }
            Version::Tls12 => {
                let explicit = self.keys.aead.explicit_nonce(Version::Tls12);
                if body.len() < explicit + TAG_LEN {
                    return Err(RecordError::Malformed);
                }
                if explicit > 0 {
                    nonce[4..].copy_from_slice(&body[..8]);
                }
                let plain_len = body.len() - explicit - TAG_LEN;
                if plain_len > MAX_PLAINTEXT {
                    return Err(RecordError::Malformed);
                }
                let aad = tls12_aad(self.keys.seq, header[0], plain_len);
                let plain = self
                    .key
                    .open_in_place(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut body[explicit..],
                    )
                    .map_err(|_| RecordError::Decrypt)?;
                debug_assert_eq!(plain.len(), plain_len);
                let start = HEADER_LEN + explicit;
                (header[0], start..start + plain_len)
            }
        };
        self.keys.seq += 1;
        Ok(result)
    }
}

/// Length of the complete record at the front of `buf`, if its header is
/// there. Rejects lengths no peer may send.
pub fn record_len(buf: &[u8]) -> Result<Option<usize>, RecordError> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if len == 0 || len > MAX_PLAINTEXT + 2048 || buf[1] != 3 {
        return Err(RecordError::Malformed);
    }
    Ok(Some(HEADER_LEN + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(version: Version, aead: Aead) -> (Sealer, Opener) {
        let key_bytes = vec![7; aead.key_len()];
        let keys = DirectionKeys::from_bytes(version, aead, &key_bytes, [9; 12], 3).unwrap();
        (Sealer::new(keys).unwrap(), Opener::new(keys).unwrap())
    }

    #[test]
    fn round_trips_every_suite_and_version() {
        for version in [Version::Tls12, Version::Tls13] {
            for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::Chacha20Poly1305] {
                let (mut s, mut o) = pair(version, aead);
                for (i, len) in [0_usize, 1, 100, MAX_PLAINTEXT].into_iter().enumerate() {
                    let data: Vec<u8> = (0..len).map(|x| x as u8).collect();
                    let mut wire = Vec::new();
                    let pad = if version == Version::Tls13 { i * 7 } else { 0 };
                    s.seal(CT_APPLICATION_DATA, &data, pad, &mut wire).unwrap();
                    assert_eq!(wire.len(), s.overhead() + len + pad);
                    assert_eq!(record_len(&wire).unwrap(), Some(wire.len()));
                    let (ct, range) = o.open(&mut wire).unwrap();
                    assert_eq!(ct, CT_APPLICATION_DATA);
                    assert_eq!(&wire[range], &data[..]);
                }
            }
        }
    }

    #[test]
    fn tampering_is_detected() {
        let (mut s, mut o) = pair(Version::Tls13, Aead::Aes128Gcm);
        let mut wire = Vec::new();
        s.seal(CT_APPLICATION_DATA, b"hello", 0, &mut wire).unwrap();
        wire[7] ^= 1;
        assert!(matches!(o.open(&mut wire), Err(RecordError::Decrypt)));
    }

    #[test]
    fn seal_prefixed_matches_joined_seal() {
        for version in [Version::Tls12, Version::Tls13] {
            for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::Chacha20Poly1305] {
                let (mut s, mut o) = pair(version, aead);
                let prefix = [0_u8, 0];
                let body = b"vless payload after response header";
                let mut wire = Vec::new();
                s.seal_prefixed(CT_APPLICATION_DATA, &prefix, body, 0, &mut wire)
                    .unwrap();
                let (ct, range) = o.open(&mut wire).unwrap();
                assert_eq!(ct, CT_APPLICATION_DATA);
                assert_eq!(&wire[range.start..range.start + 2], &prefix);
                assert_eq!(&wire[range.start + 2..range.end], body);
            }
        }
    }

    #[test]
    fn a_record_sealed_in_place_is_the_same() {
        for version in [Version::Tls12, Version::Tls13] {
            for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::Chacha20Poly1305] {
                let (mut copied, _) = pair(version, aead);
                let (mut placed, _) = pair(version, aead);
                for len in [0, 1, 100, MAX_PLAINTEXT] {
                    let data: Vec<u8> = (0..len).map(|x| x as u8).collect();
                    let mut wire = Vec::new();
                    copied.seal(CT_APPLICATION_DATA, &data, 0, &mut wire).unwrap();
                    // What an earlier record left behind must not show.
                    let mut slot = vec![0xee; placed.overhead() + MAX_PLAINTEXT];
                    let lead = placed.lead();
                    slot[lead..lead + len].copy_from_slice(&data);
                    let sealed = placed.seal_in_place(CT_APPLICATION_DATA, &mut slot, len).unwrap();
                    assert!(slot[..sealed] == wire[..], "{version:?} {aead:?} {len}");
                }
                let mut slot = vec![0; placed.overhead() + MAX_PLAINTEXT + 1];
                assert!(matches!(
                    placed.seal_in_place(CT_APPLICATION_DATA, &mut slot, MAX_PLAINTEXT + 1),
                    Err(RecordError::Malformed)
                ));
                placed.keys.seq = u64::MAX;
                assert!(matches!(
                    placed.seal_in_place(CT_APPLICATION_DATA, &mut slot, 1),
                    Err(RecordError::SeqExhausted)
                ));
            }
        }
    }

    #[test]
    fn enforces_record_bounds_and_seq_exhaustion() {
        assert!(DirectionKeys::from_bytes(Version::Tls13, Aead::Aes256Gcm, &[0; 16], [0; 12], 0).is_none());
        let (mut s, _) = pair(Version::Tls13, Aead::Aes128Gcm);
        let mut wire = Vec::new();
        assert!(matches!(
            s.seal(CT_APPLICATION_DATA, &vec![0; MAX_PLAINTEXT + 1], 0, &mut wire),
            Err(RecordError::Malformed)
        ));
        assert!(matches!(
            s.seal(CT_APPLICATION_DATA, &vec![0; MAX_PLAINTEXT], 240, &mut wire),
            Err(RecordError::Malformed)
        ));
        assert!(wire.is_empty());

        let (mut s12, _) = pair(Version::Tls12, Aead::Aes128Gcm);
        assert!(matches!(
            s12.seal(CT_APPLICATION_DATA, b"hi", 1, &mut wire),
            Err(RecordError::Malformed)
        ));

        let keys = DirectionKeys::from_bytes(Version::Tls13, Aead::Aes128Gcm, &[7; 16], [9; 12], u64::MAX).unwrap();
        let mut opener = Opener::new(keys).unwrap();
        let mut dummy = vec![CT_APPLICATION_DATA, 3, 3, 0, 20];
        dummy.extend_from_slice(&[0; 20]);
        assert!(matches!(opener.open(&mut dummy), Err(RecordError::SeqExhausted)));
        assert!(matches!(
            record_len(&[CT_APPLICATION_DATA, 3, 3, 0, 0]),
            Err(RecordError::Malformed)
        ));
    }
}
