//! Every cryptographic primitive the server uses, all from aws-lc-rs.

use aws_lc_rs::{agreement, digest, hmac, kem};

pub const X25519: u16 = 0x001d;
pub const SECP256R1: u16 = 0x0017;
pub const X25519MLKEM768: u16 = 0x11ec;
const MLKEM768_ENCAP_LEN: usize = 1184;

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
    fn hmac(self) -> hmac::Algorithm {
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
}

pub fn hmac(hash: Hash, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let key = hmac::Key::new(hash.hmac(), key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    ctx.sign().as_ref().to_vec()
}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    hmac(Hash::Sha256, key, parts).try_into().unwrap_or([0; 32])
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let key = hmac::Key::new(hmac::HMAC_SHA512, key);
    hmac::sign(&key, data).as_ref().try_into().unwrap_or([0; 64])
}

pub fn hkdf_extract(hash: Hash, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let zeros = [0_u8; 48];
    let salt = if salt.is_empty() { &zeros[..hash.len()] } else { salt };
    hmac(hash, salt, &[ikm])
}

pub fn hkdf_expand(hash: Hash, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + hash.len());
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1_u8;
    while out.len() < len {
        t = hmac(hash, prk, &[&t, info, &[counter]]);
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}

/// RFC 8446 section 7.1 HKDF-Expand-Label.
pub fn hkdf_expand_label(hash: Hash, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, len)
}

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
    let ecdh = |alg: &'static agreement::Algorithm, peer: &[u8]| -> Option<(Vec<u8>, Vec<u8>)> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let private = agreement::EphemeralPrivateKey::generate(alg, &rng).ok()?;
        let public = private.compute_public_key().ok()?.as_ref().to_vec();
        let peer = agreement::UnparsedPublicKey::new(alg, peer);
        let shared = agreement::agree_ephemeral(private, peer, (), |k| Ok(k.to_vec())).ok()?;
        (shared.iter().any(|b| *b != 0)).then_some((public, shared))
    };
    match group {
        X25519 if client_share.len() == 32 => ecdh(&agreement::X25519, client_share),
        SECP256R1 if client_share.len() == 65 => ecdh(&agreement::ECDH_P256, client_share),
        X25519MLKEM768 if client_share.len() == MLKEM768_ENCAP_LEN + 32 => {
            let (encap, x) = client_share.split_at(MLKEM768_ENCAP_LEN);
            let key = kem::EncapsulationKey::new(&kem::ML_KEM_768, encap).ok()?;
            let (ciphertext, mlkem_secret) = key.encapsulate().ok()?;
            let (x_public, x_secret) = ecdh(&agreement::X25519, x)?;
            let mut share = ciphertext.as_ref().to_vec();
            share.extend_from_slice(&x_public);
            let mut secret = mlkem_secret.as_ref().to_vec();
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
    let mut buf = data.to_vec();
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
        .ok()?;
    plain.try_into().ok()
}

#[cfg(any(feature = "client", test))]
pub fn aes_256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8; 16]) -> [u8; 32] {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).unwrap());
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
        .unwrap();
    buf.try_into().unwrap()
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
}
