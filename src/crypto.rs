//! Every cryptographic primitive the server uses, all from aws-lc-rs.

use aws_lc_rs::{agreement, digest, hmac, kem};

pub const X25519: u16 = 0x001d;
pub const SECP256R1: u16 = 0x0017;
pub const X25519MLKEM768: u16 = 0x11ec;
const MLKEM768_ENCAP_LEN: usize = 1184;

const SHA256_EMPTY_HASH: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41,
    0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];
const SHA384_EMPTY_HASH: [u8; 48] = [
    0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1, 0xe3, 0x6a, 0x21, 0xfd, 0xb7,
    0x11, 0x14, 0xbe, 0x07, 0x43, 0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda, 0x27, 0x4e, 0xde, 0xbf, 0xe7, 0x6f,
    0x65, 0xfb, 0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b,
];
const SHA256_DERIVED_EARLY: [u8; 32] = [
    0x6f, 0x26, 0x15, 0xa1, 0x08, 0xc7, 0x02, 0xc5, 0x67, 0x8f, 0x54, 0xfc, 0x9d, 0xba, 0xb6, 0x97, 0x16, 0xc0, 0x76,
    0x18, 0x9c, 0x48, 0x25, 0x0c, 0xeb, 0xea, 0xc3, 0x57, 0x6c, 0x36, 0x11, 0xba,
];
const SHA384_DERIVED_EARLY: [u8; 48] = [
    0x15, 0x91, 0xda, 0xc5, 0xcb, 0xbf, 0x03, 0x30, 0xa4, 0xa8, 0x4d, 0xe9, 0xc7, 0x53, 0x33, 0x0e, 0x92, 0xd0, 0x1f,
    0x0a, 0x88, 0x21, 0x4b, 0x44, 0x64, 0x97, 0x2f, 0xd6, 0x68, 0x04, 0x9e, 0x93, 0xe5, 0x2f, 0x2b, 0x16, 0xfa, 0xd9,
    0x22, 0xfd, 0xc0, 0x58, 0x44, 0x78, 0x42, 0x8f, 0x28, 0x2b,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }
    pub(crate) fn hmac(self) -> hmac::Algorithm {
        match self {
            Hash::Sha256 => hmac::HMAC_SHA256,
            Hash::Sha384 => hmac::HMAC_SHA384,
        }
    }
    pub fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Hash::Sha256 => &digest::SHA256,
            Hash::Sha384 => &digest::SHA384,
        }
    }
    pub fn empty_hash(self) -> &'static [u8] {
        match self {
            Hash::Sha256 => &SHA256_EMPTY_HASH,
            Hash::Sha384 => &SHA384_EMPTY_HASH,
        }
    }
    /// RFC 8446 §7.1 `Derive-Secret(HKDF-Extract(0, 0), "derived", "")`.
    pub fn derived_early_secret(self) -> &'static [u8] {
        match self {
            Hash::Sha256 => &SHA256_DERIVED_EARLY,
            Hash::Sha384 => &SHA384_DERIVED_EARLY,
        }
    }
}

/// Stack-backed buffer holding a 32-byte (SHA-256) or 48-byte (SHA-384) digest/secret.
#[derive(Clone, Copy)]
pub struct SecretBuf {
    buf: [u8; 48],
    len: u8,
}

impl SecretBuf {
    pub fn from_slice(src: &[u8]) -> Self {
        debug_assert!(src.len() <= 48);
        let len = src.len().min(48);
        let mut buf = [0_u8; 48];
        buf[..len].copy_from_slice(&src[..len]);
        Self { buf, len: len as u8 }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

impl std::ops::Deref for SecretBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for SecretBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq<Vec<u8>> for SecretBuf {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<[u8]> for SecretBuf {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

/// Where `wanted` is among `items`, by the secret that `key` takes from each.
/// Compares with every one and never stops early: the time taken tells nothing.
pub fn find_secret<T>(items: &[T], wanted: &[u8], key: impl Fn(&T) -> &[u8]) -> Option<usize> {
    let mut found = usize::MAX;
    for (i, item) in items.iter().enumerate() {
        let hit = aws_lc_rs::constant_time::verify_slices_are_equal(key(item), wanted).is_ok();
        let mask = usize::from(std::hint::black_box(hit)).wrapping_neg();
        found = (found & !mask) | (i & mask);
    }
    (found != usize::MAX).then_some(found)
}

/// Incremental TLS 1.3 transcript hash that avoids copying and re-hashing
/// earlier messages at each handshake checkpoint.
#[derive(Clone)]
pub struct TranscriptHash(digest::Context);

impl TranscriptHash {
    pub fn new(hash: Hash) -> Self {
        Self(digest::Context::new(hash.digest_alg()))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn current(&self) -> SecretBuf {
        SecretBuf::from_slice(self.0.clone().finish().as_ref())
    }
}

pub fn hmac_buf(hash: Hash, key: &[u8], parts: &[&[u8]]) -> SecretBuf {
    let key = hmac::Key::new(hash.hmac(), key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    SecretBuf::from_slice(ctx.sign().as_ref())
}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().unwrap_or([0; 32])
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let key = hmac::Key::new(hmac::HMAC_SHA512, key);
    hmac::sign(&key, data).as_ref().try_into().unwrap_or([0; 64])
}

pub fn hkdf_extract_buf(hash: Hash, salt: &[u8], ikm: &[u8]) -> SecretBuf {
    let zeros = [0_u8; 48];
    let salt = if salt.is_empty() { &zeros[..hash.len()] } else { salt };
    hmac_buf(hash, salt, &[ikm])
}

#[cfg(any(feature = "client", test))]
pub fn hkdf_extract(hash: Hash, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hkdf_extract_buf(hash, salt, ikm).as_slice().to_vec()
}

pub fn hkdf_expand_with_key_into(key: &hmac::Key, info: &[u8], out: &mut [u8]) {
    let mut filled = 0_usize;
    let mut prev = [0_u8; 48];
    let mut prev_len = 0_usize;
    let mut counter = 1_u8;
    while filled < out.len() {
        let mut ctx = hmac::Context::with_key(key);
        if prev_len > 0 {
            ctx.update(&prev[..prev_len]);
        }
        ctx.update(info);
        ctx.update(&[counter]);
        let tag = ctx.sign();
        let bytes = tag.as_ref();
        prev_len = bytes.len();
        prev[..prev_len].copy_from_slice(bytes);
        let take = (out.len() - filled).min(prev_len);
        out[filled..filled + take].copy_from_slice(&bytes[..take]);
        filled += take;
        if filled == out.len() {
            break;
        }
        counter = counter
            .checked_add(1)
            .expect("HKDF output length exceeds 255 * HashLen");
    }
}

#[cfg(any(feature = "client", test))]
#[cfg(test)]
pub fn hkdf_expand(hash: Hash, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    assert!(len <= 255 * hash.len(), "HKDF output length exceeds 255 * HashLen");
    let key = hmac::Key::new(hash.hmac(), prk);
    let mut out = vec![0_u8; len];
    hkdf_expand_with_key_into(&key, info, &mut out);
    out
}

/// RFC 8446 section 7.1 HKDF-Expand-Label into a caller-supplied buffer,
/// reusing a pre-built `hmac::Key`.
pub fn hkdf_expand_label_with_key_into(key: &hmac::Key, label: &[u8], context: &[u8], out: &mut [u8]) {
    let total = 4 + 6 + label.len() + context.len();
    if total <= 256 {
        let mut info = [0_u8; 256];
        info[..2].copy_from_slice(&(out.len() as u16).to_be_bytes());
        info[2] = (6 + label.len()) as u8;
        info[3..9].copy_from_slice(b"tls13 ");
        let label_end = 9 + label.len();
        info[9..label_end].copy_from_slice(label);
        info[label_end] = context.len() as u8;
        info[label_end + 1..total].copy_from_slice(context);
        hkdf_expand_with_key_into(key, &info[..total], out);
        return;
    }
    let mut info = Vec::with_capacity(total);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand_with_key_into(key, &info, out);
}

/// RFC 8446 section 7.1 HKDF-Expand-Label producing a stack-backed `SecretBuf`.
pub fn hkdf_expand_label_with_key_buf(key: &hmac::Key, label: &[u8], context: &[u8], len: usize) -> SecretBuf {
    debug_assert!(len <= 48);
    let mut buf = [0_u8; 48];
    hkdf_expand_label_with_key_into(key, label, context, &mut buf[..len]);
    SecretBuf { buf, len: len as u8 }
}

/// RFC 8446 section 7.1 HKDF-Expand-Label into a stack-backed `SecretBuf`.
pub fn hkdf_expand_label_buf(hash: Hash, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> SecretBuf {
    let key = hmac::Key::new(hash.hmac(), secret);
    hkdf_expand_label_with_key_buf(&key, label, context, len)
}

#[cfg(test)]
pub fn hkdf_expand_label(hash: Hash, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let key = hmac::Key::new(hash.hmac(), secret);
    let mut out = vec![0_u8; len];
    hkdf_expand_label_with_key_into(&key, label, context, &mut out);
    out
}

#[cfg(test)]
pub fn digest(hash: Hash, data: &[u8]) -> Vec<u8> {
    digest::digest(hash.digest_alg(), data).as_ref().to_vec()
}

/// The server's long-term REALITY X25519 key.
pub struct StaticX25519 {
    key: agreement::PrivateKey,
}

impl StaticX25519 {
    pub fn new(private: &[u8; 32]) -> Option<Self> {
        agreement::PrivateKey::from_private_key(&agreement::X25519, private)
            .ok()
            .map(|key| Self { key })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key
            .compute_public_key()
            .ok()
            .and_then(|p| p.as_ref().try_into().ok())
            .unwrap_or([0; 32])
    }

    /// Fails on a low-order peer point (all-zero shared secret).
    pub fn agree(&self, peer: &[u8; 32]) -> Option<[u8; 32]> {
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
        let shared: [u8; 32] = agreement::agree(&self.key, peer, (), |k| k.try_into().map_err(|_| ())).ok()?;
        (shared != [0; 32]).then_some(shared)
    }
}

pub fn generate_x25519() -> ([u8; 32], [u8; 32]) {
    let private = crate::util::random_bytes::<32>();
    let public = StaticX25519::new(&private).map(|k| k.public_key()).unwrap_or([0; 32]);
    (private, public)
}

/// Server side of a TLS 1.3 key exchange for one of the three groups clients
/// actually send. Returns `(server_key_share, shared_secret)`.
pub fn key_exchange(group: u16, client_share: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let ecdh_x25519 = |peer: &[u8]| -> Option<([u8; 32], [u8; 32])> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let private = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).ok()?;
        let public: [u8; 32] = private.compute_public_key().ok()?.as_ref().try_into().ok()?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
        let shared: [u8; 32] = agreement::agree_ephemeral(private, peer, (), |k| k.try_into().map_err(|_| ())).ok()?;
        (shared != [0; 32]).then_some((public, shared))
    };
    let ecdh = |alg: &'static agreement::Algorithm, peer: &[u8]| -> Option<(Vec<u8>, Vec<u8>)> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let private = agreement::EphemeralPrivateKey::generate(alg, &rng).ok()?;
        let public = private.compute_public_key().ok()?.as_ref().to_vec();
        let peer = agreement::UnparsedPublicKey::new(alg, peer);
        let shared = agreement::agree_ephemeral(private, peer, (), |k| Ok(k.to_vec())).ok()?;
        (shared.iter().any(|b| *b != 0)).then_some((public, shared))
    };
    match group {
        X25519 if client_share.len() == 32 => {
            let (public, shared) = ecdh_x25519(client_share)?;
            Some((public.to_vec(), shared.to_vec()))
        }
        SECP256R1 if client_share.len() == 65 => ecdh(&agreement::ECDH_P256, client_share),
        X25519MLKEM768 if client_share.len() == MLKEM768_ENCAP_LEN + 32 => {
            let (encap, x) = client_share.split_at(MLKEM768_ENCAP_LEN);
            let key = kem::EncapsulationKey::new(&kem::ML_KEM_768, encap).ok()?;
            let (ciphertext, mlkem_secret) = key.encapsulate().ok()?;
            let (x_public, x_secret) = ecdh_x25519(x)?;
            let mut share = Vec::with_capacity(ciphertext.as_ref().len() + x_public.len());
            share.extend_from_slice(ciphertext.as_ref());
            share.extend_from_slice(&x_public);
            let mut secret = Vec::with_capacity(mlkem_secret.as_ref().len() + x_secret.len());
            secret.extend_from_slice(mlkem_secret.as_ref());
            secret.extend_from_slice(&x_secret);
            Some((share, secret))
        }
        _ => None,
    }
}

/// Length of the server's key share for a group, used to patch a cover's
/// ServerHello in place.
pub fn server_share_len(group: u16) -> Option<usize> {
    match group {
        X25519 => Some(32),
        SECP256R1 => Some(65),
        X25519MLKEM768 => Some(1088 + 32),
        _ => None,
    }
}

pub fn aes_256_gcm_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8; 32]) -> Option<[u8; 16]> {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), data)
        .ok()?;
    plain.try_into().ok()
}

#[cfg(any(feature = "client", test))]
pub fn aes_256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8; 16]) -> [u8; 32] {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).unwrap());
    let mut out = [0_u8; 32];
    out[..16].copy_from_slice(plain);
    let tag = key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut out[..16])
        .unwrap();
    out[16..].copy_from_slice(tag.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..13).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let prk = hkdf_extract(Hash::Sha256, &salt, &ikm);
        assert_eq!(
            crate::util::hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_expand(Hash::Sha256, &prk, &info, 42);
        assert_eq!(
            crate::util::hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn x25519_static_agrees_with_ephemeral() {
        let (a_priv, a_pub) = generate_x25519();
        let (b_priv, b_pub) = generate_x25519();
        let a = StaticX25519::new(&a_priv).unwrap();
        let b = StaticX25519::new(&b_priv).unwrap();
        assert_eq!(a.agree(&b_pub), b.agree(&a_pub));
        assert!(a.agree(&[0; 32]).is_none());
    }

    #[test]
    fn hybrid_key_exchange_shapes() {
        let encap = kem::DecapsulationKey::generate(&kem::ML_KEM_768).unwrap();
        let mut share = encap
            .encapsulation_key()
            .unwrap()
            .key_bytes()
            .unwrap()
            .as_ref()
            .to_vec();
        let (x_priv, x_pub) = generate_x25519();
        share.extend_from_slice(&x_pub);
        let (server_share, secret) = key_exchange(X25519MLKEM768, &share).unwrap();
        assert_eq!(server_share.len(), server_share_len(X25519MLKEM768).unwrap());
        assert_eq!(secret.len(), 64);

        // Lengths alone would pass for any 64-byte value, including swapped
        // halves or a constant ML-KEM half, and the TLS 1.3 key schedule would
        // then diverge from the client's only after our flight — invisible to
        // every other test. Check the actual agreement.
        let split = server_share.len() - 32;
        let ct = kem::Ciphertext::from(&server_share[..split]);
        let mlkem = encap.decapsulate(ct).unwrap();
        assert_eq!(&secret[..32], mlkem.as_ref(), "first half is the ML-KEM secret");
        let server_x: [u8; 32] = server_share[split..].try_into().unwrap();
        let mine = StaticX25519::new(&x_priv).unwrap();
        assert_eq!(
            &secret[32..],
            &mine.agree(&server_x).unwrap()[..],
            "second half is the X25519 agreement"
        );
        assert_ne!(server_x, x_pub, "the server must not echo the client's share");
    }

    #[test]
    fn rfc8446_precomputed_constants_and_max_hkdf_expand() {
        for hash in [Hash::Sha256, Hash::Sha384] {
            let zeros = vec![0_u8; hash.len()];
            let empty = digest(hash, &[]);
            assert_eq!(hash.empty_hash(), empty.as_slice());
            let early = hkdf_extract(hash, &zeros, &zeros);
            let derived = hkdf_expand_label(hash, &early, b"derived", &empty, hash.len());
            assert_eq!(hash.derived_early_secret(), derived.as_slice());
        }
        // RFC 5869 maximum length: 255 * HashLen must not overflow counter: u8.
        let prk = [0x42_u8; 32];
        let max_okm = hkdf_expand(Hash::Sha256, &prk, b"info", 255 * 32);
        assert_eq!(max_okm.len(), 255 * 32);
    }
}
