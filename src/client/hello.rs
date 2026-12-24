//! ClientHellos as browsers send them, so that a connection to the server
//! looks like one of a browser to the website it hides behind.

use std::io;

use aws_lc_rs::{agreement, kem};

use crate::crypto::{SECP256R1, StaticX25519, X25519, X25519MLKEM768};
use crate::tls::record::{CT_HANDSHAKE, HEADER_LEN};
use crate::util::random_bytes;

/// Where the random of a ClientHello record starts.
pub const RANDOM_AT: usize = HEADER_LEN + 4 + 2;
/// Where its session ID starts, which has 32 bytes.
pub const SESSION_ID_AT: usize = RANDOM_AT + 32 + 1;

/// In the tables below, stands for a value nobody defined, which Chrome and
/// Safari choose at random so that servers learn to ignore them (RFC 8701).
const GREASE: u16 = 0x0a0a;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Browser {
    Chrome,
    Firefox,
    Safari,
}

impl Browser {
    /// The one for the `fp` of a link, or none if it leaves the choice open.
    /// Most browsers are built on Chrome, and most links ask for it.
    pub fn named(fp: &str) -> Option<Self> {
        match fp.to_ascii_lowercase().as_str() {
            "random" | "randomized" => None,
            "firefox" => Some(Self::Firefox),
            "safari" | "ios" => Some(Self::Safari),
            _ => Some(Self::Chrome),
        }
    }

    pub fn any() -> Self {
        let [byte] = random_bytes();
        [Self::Chrome, Self::Firefox, Self::Safari][usize::from(byte) % 3]
    }

    fn suites(self) -> &'static [u16] {
        match self {
            Self::Chrome => &[
                GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
                0x009d, 0x002f, 0x0035,
            ],
            Self::Firefox => &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c, 0x009d,
                0x002f, 0x0035,
            ],
            Self::Safari => &[
                GREASE, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
                0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
            ],
        }
    }

    /// The numbers and contents of the extensions, in their order.
    fn extensions(self) -> &'static [(u16, Body)] {
        match self {
            Self::Chrome => &[
                (GREASE, Bytes(&[])),
                (SERVER_NAME, Name),
                EXTENDED_MASTER_SECRET,
                RENEGOTIATION_INFO,
                (GROUPS, List(2, &[GREASE, X25519MLKEM768, X25519, SECP256R1, 0x18])),
                POINT_FORMATS,
                SESSION_TICKET,
                ALPN,
                STATUS_REQUEST,
                (
                    SIGNATURE_ALGORITHMS,
                    List(
                        2,
                        &[
                            GREASE, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                            0x0601,
                        ],
                    ),
                ),
                CERTIFICATE_TIMESTAMP,
                (KEY_SHARE, Shares(&[GREASE, X25519MLKEM768, X25519])),
                PSK_MODES,
                (VERSIONS, List(1, &[GREASE, 0x0304, 0x0303])),
                // Brotli
                (COMPRESS_CERTIFICATE, Bytes(&[2, 0, 2])),
                (APPLICATION_SETTINGS, Bytes(b"\x00\x03\x02h2")),
                (TRUST_ANCHORS, Bytes(CHROME_TRUST_ANCHORS)),
                (ENCRYPTED_CLIENT_HELLO, UnusedEch),
                (GREASE, Bytes(&[0])),
            ],
            Self::Firefox => &[
                (SERVER_NAME, Name),
                EXTENDED_MASTER_SECRET,
                RENEGOTIATION_INFO,
                (GROUPS, List(2, &[X25519MLKEM768, X25519, SECP256R1, 0x18, 0x19])),
                POINT_FORMATS,
                SESSION_TICKET,
                ALPN,
                STATUS_REQUEST,
                (DELEGATED_CREDENTIALS, List(2, &[0x0403, 0x0503, 0x0603, 0x0203])),
                CERTIFICATE_TIMESTAMP,
                (KEY_SHARE, Shares(&[X25519MLKEM768, X25519, SECP256R1])),
                (VERSIONS, List(1, &[0x0304, 0x0303])),
                (
                    SIGNATURE_ALGORITHMS,
                    List(
                        2,
                        &[
                            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
                        ],
                    ),
                ),
                PSK_MODES,
                (RECORD_SIZE_LIMIT, Bytes(&[0x40, 0x01])),
                // zlib, Brotli, zstd
                (COMPRESS_CERTIFICATE, Bytes(&[6, 0, 1, 0, 2, 0, 3])),
                (ENCRYPTED_CLIENT_HELLO, UnusedEch),
            ],
            Self::Safari => &[
                (GREASE, Bytes(&[])),
                (SERVER_NAME, Name),
                EXTENDED_MASTER_SECRET,
                RENEGOTIATION_INFO,
                (
                    GROUPS,
                    List(2, &[GREASE, X25519MLKEM768, X25519, SECP256R1, 0x18, 0x19]),
                ),
                POINT_FORMATS,
                ALPN,
                STATUS_REQUEST,
                (
                    SIGNATURE_ALGORITHMS,
                    // One is there twice, as in Safari.
                    List(
                        2,
                        &[
                            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
                        ],
                    ),
                ),
                CERTIFICATE_TIMESTAMP,
                (KEY_SHARE, Shares(&[GREASE, X25519MLKEM768, X25519])),
                PSK_MODES,
                (VERSIONS, List(1, &[GREASE, 0x0304, 0x0303])),
                // zlib
                (COMPRESS_CERTIFICATE, Bytes(&[2, 0, 1])),
                (GREASE, Bytes(&[0])),
            ],
        }
    }

    /// The length of the encrypted ClientHello that would be in the extension
    /// if the website had a key for it.
    fn ech_payload(self, name: &str) -> usize {
        const TAG: usize = 16;
        let [byte] = random_bytes();
        match self {
            Self::Firefox => (117 + name.len().max(100)).next_multiple_of(32) + TAG,
            _ => 128 + 32 * usize::from(byte % 4) + TAG,
        }
    }
}

/// What an extension contains.
enum Body {
    Bytes(&'static [u8]),
    /// Numbers after their length, which takes this many bytes.
    List(usize, &'static [u16]),
    Name,
    /// Keys for these groups.
    Shares(&'static [u16]),
    UnusedEch,
}
use Body::{Bytes, List, Name, Shares, UnusedEch};

const SERVER_NAME: u16 = 0x0000;
const GROUPS: u16 = 0x000a;
const SIGNATURE_ALGORITHMS: u16 = 0x000d;
const COMPRESS_CERTIFICATE: u16 = 0x001b;
const RECORD_SIZE_LIMIT: u16 = 0x001c;
const DELEGATED_CREDENTIALS: u16 = 0x0022;
const VERSIONS: u16 = 0x002b;
const KEY_SHARE: u16 = 0x0033;
const APPLICATION_SETTINGS: u16 = 0x44cd;
const TRUST_ANCHORS: u16 = 0xca34;
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

// The same in every browser that sends them.
const STATUS_REQUEST: (u16, Body) = (0x0005, Bytes(&[1, 0, 0, 0, 0]));
const POINT_FORMATS: (u16, Body) = (0x000b, Bytes(&[1, 0]));
const ALPN: (u16, Body) = (0x0010, Bytes(b"\x00\x0c\x02h2\x08http/1.1"));
const CERTIFICATE_TIMESTAMP: (u16, Body) = (0x0012, Bytes(&[]));
const EXTENDED_MASTER_SECRET: (u16, Body) = (0x0017, Bytes(&[]));
const SESSION_TICKET: (u16, Body) = (0x0023, Bytes(&[]));
const PSK_MODES: (u16, Body) = (0x002d, Bytes(&[1, 1]));
const RENEGOTIATION_INFO: (u16, Body) = (0xff01, Bytes(&[0]));

/// The roots Chrome trusts beyond those every server knows.
const CHROME_TRUST_ANCHORS: &[u8] = &[
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82, 0xdf, 0x13, 0x02,
    0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x12,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d,
    0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x09, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13, 0x04, 0xd6,
    0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79, 0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04,
    0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09, 0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b,
    0x04, 0xd6, 0x79, 0x09, 0x0c, 0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

/// The private keys for the shares in a ClientHello.
pub struct Keys {
    /// For the X25519 share, which REALITY authenticates with.
    pub x25519: StaticX25519,
    /// For X25519 in the hybrid share, unless that uses the same key.
    hybrid: Option<StaticX25519>,
    mlkem: kem::DecapsulationKey,
    p256: Option<agreement::PrivateKey>,
}

impl Keys {
    fn new(browser: Browser) -> io::Result<Self> {
        let x25519 =
            || StaticX25519::new(&random_bytes()).ok_or_else(|| io::Error::other("X25519 key generation failed"));
        let firefox = browser == Browser::Firefox;
        Ok(Self {
            x25519: x25519()?,
            hybrid: (!firefox).then(x25519).transpose()?,
            mlkem: kem::DecapsulationKey::generate(&kem::ML_KEM_768)
                .map_err(|_| io::Error::other("ML-KEM key generation failed"))?,
            p256: firefox
                .then(|| agreement::PrivateKey::generate(&agreement::ECDH_P256))
                .transpose()
                .map_err(|_| io::Error::other("P-256 key generation failed"))?,
        })
    }

    fn hybrid(&self) -> &StaticX25519 {
        self.hybrid.as_ref().unwrap_or(&self.x25519)
    }

    /// The shares for the groups, each after the group and its length.
    fn write_shares(&self, groups: &[u16], grease: u16, out: &mut Vec<u8>) -> io::Result<()> {
        let failed = |_| io::Error::other("could not compute a public key");
        for &group in groups {
            put(out, if group == GREASE { grease } else { group });
            let at = begin(out, 2);
            match (group, &self.p256) {
                (X25519, _) => out.extend_from_slice(&self.x25519.public_key()),
                (X25519MLKEM768, _) => {
                    let key = self.mlkem.encapsulation_key().map_err(failed)?;
                    out.extend_from_slice(key.key_bytes().map_err(failed)?.as_ref());
                    out.extend_from_slice(&self.hybrid().public_key());
                }
                (SECP256R1, Some(key)) => out.extend_from_slice(key.compute_public_key().map_err(failed)?.as_ref()),
                _ => out.push(0),
            }
            end(out, at, 2);
        }
        Ok(())
    }

    /// The secret shared with the server that answered with this share.
    pub fn agree(&self, group: u16, share: &[u8]) -> Option<Vec<u8>> {
        match group {
            X25519 => Some(self.x25519.agree(share.try_into().ok()?)?.to_vec()),
            SECP256R1 => {
                let share = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, share);
                agreement::agree(self.p256.as_ref()?, share, (), |secret| Ok(secret.to_vec())).ok()
            }
            X25519MLKEM768 => {
                let (ciphertext, public) = share.split_at(share.len().checked_sub(32)?);
                let secret = self.mlkem.decapsulate(kem::Ciphertext::from(ciphertext)).ok()?;
                let mut shared = Vec::with_capacity(secret.as_ref().len() + 32);
                shared.extend_from_slice(secret.as_ref());
                shared.extend_from_slice(&self.hybrid().agree(public.try_into().ok()?)?);
                Some(shared)
            }
            _ => None,
        }
    }
}

fn put(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Leaves room for a length of `width` bytes. Returns where its value starts.
fn begin(out: &mut Vec<u8>, width: usize) -> usize {
    out.resize(out.len() + width, 0);
    out.len()
}

/// Fills in the length of the value that started at `at`.
fn end(out: &mut [u8], at: usize, width: usize) {
    let len = (out.len() - at).to_be_bytes();
    out[at - width..at].copy_from_slice(&len[len.len() - width..]);
}

/// The GREASE values of a connection.
struct Grease {
    suite: u16,
    group: u16,
    version: u16,
    signature: u16,
    /// Before and after the other extensions.
    extensions: [u16; 2],
}

impl Grease {
    fn new() -> Self {
        let [suite, group, version, signature, first, last] =
            random_bytes().map(|byte: u8| u16::from_be_bytes([byte & 0xf0 | 0x0a; 2]));
        // An extension may come only once.
        let last = if last == first { last ^ 0x1010 } else { last };
        Self {
            suite,
            group,
            version,
            signature,
            extensions: [first, last],
        }
    }
}

/// Builds the record with the ClientHello for a website. Its session ID is
/// still zero, as REALITY seals it over the rest.
pub fn client_hello(browser: Browser, name: &str) -> io::Result<(Vec<u8>, Keys)> {
    let keys = Keys::new(browser)?;
    let grease = Grease::new();
    let mut out = Vec::with_capacity(2560);
    out.extend_from_slice(&[CT_HANDSHAKE, 3, 1]);
    let record = begin(&mut out, 2);
    out.push(1);
    let message = begin(&mut out, 3);
    out.extend_from_slice(&[3, 3]);
    out.extend_from_slice(&random_bytes::<32>());
    out.push(32);
    out.extend_from_slice(&[0; 32]);
    let suites = begin(&mut out, 2);
    for &suite in browser.suites() {
        put(&mut out, if suite == GREASE { grease.suite } else { suite });
    }
    end(&mut out, suites, 2);
    // No compression.
    out.extend_from_slice(&[1, 0]);

    let table = browser.extensions();
    let mut order: Vec<usize> = (0..table.len()).collect();
    if browser == Browser::Chrome {
        // All but GREASE at both ends.
        shuffle(&mut order[1..table.len() - 1]);
    }
    let extensions = begin(&mut out, 2);
    for i in order {
        let (kind, body) = &table[i];
        put(
            &mut out,
            match kind {
                &GREASE => grease.extensions[usize::from(i > 0)],
                kind => *kind,
            },
        );
        let at = begin(&mut out, 2);
        match body {
            Bytes(bytes) => out.extend_from_slice(bytes),
            List(width, values) => {
                let grease = match *kind {
                    GROUPS => grease.group,
                    VERSIONS => grease.version,
                    _ => grease.signature,
                };
                let list = begin(&mut out, *width);
                for &value in *values {
                    put(&mut out, if value == GREASE { grease } else { value });
                }
                end(&mut out, list, *width);
            }
            Name => {
                let list = begin(&mut out, 2);
                out.push(0);
                let host = begin(&mut out, 2);
                out.extend(name.bytes().map(|byte| byte.to_ascii_lowercase()));
                end(&mut out, host, 2);
                end(&mut out, list, 2);
            }
            Shares(groups) => {
                let list = begin(&mut out, 2);
                keys.write_shares(groups, grease.group, &mut out)?;
                end(&mut out, list, 2);
            }
            UnusedEch => write_unused_ech(browser, name, &mut out)?,
        }
        end(&mut out, at, 2);
    }
    end(&mut out, extensions, 2);
    end(&mut out, message, 3);
    end(&mut out, record, 2);
    Ok((out, keys))
}

/// What a browser sends to websites without a key for Encrypted ClientHello,
/// so that those with one do not stand out.
fn write_unused_ech(browser: Browser, name: &str, out: &mut Vec<u8>) -> io::Result<()> {
    let [id, coin] = random_bytes();
    let (cipher, key) = match browser {
        // AES-128-GCM or ChaCha20-Poly1305, and bytes that need not be a key.
        Browser::Firefox => (if coin & 1 == 0 { 1 } else { 3 }, random_bytes()),
        _ => {
            let key =
                StaticX25519::new(&random_bytes()).ok_or_else(|| io::Error::other("X25519 key generation failed"))?;
            (1, key.public_key())
        }
    };
    // The outer hello, HKDF-SHA256.
    out.extend_from_slice(&[0, 0, 1, 0, cipher, id, 0, 32]);
    out.extend_from_slice(&key);
    let payload = begin(out, 2);
    out.resize(payload + browser.ech_payload(name), 0);
    aws_lc_rs::rand::fill(&mut out[payload..]).map_err(|_| io::Error::other("no system randomness"))?;
    end(out, payload, 2);
    Ok(())
}

/// For up to 16 items: 16! orders need 45 of the 64 random bits.
fn shuffle(items: &mut [usize]) {
    let mut random = u64::from_ne_bytes(random_bytes());
    for i in (1..items.len()).rev() {
        let choices = i as u64 + 1;
        items.swap(i, (random % choices) as usize);
        random /= choices;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::key_exchange;
    use crate::tls::hello::parse_client_hello;
    use std::collections::HashSet;

    const NAME: &str = "cover.test";
    const ALL: [Browser; 3] = [Browser::Chrome, Browser::Firefox, Browser::Safari];

    /// What the browsers sent when they opened https://cover.test/: Chrome 160
    /// (without field trials) and Firefox 162 on Linux. The one of Safari 26.3
    /// comes from Xray 26.11.9, whose uTLS took it from the browser.
    fn captured(browser: Browser) -> &'static [u8] {
        match browser {
            Browser::Chrome => include_bytes!("../../tests/hello/chrome-160.bin"),
            Browser::Firefox => include_bytes!("../../tests/hello/firefox-162.bin"),
            Browser::Safari => include_bytes!("../../tests/hello/safari-26.3.bin"),
        }
    }

    fn message(browser: Browser, name: &str) -> (Vec<u8>, Keys) {
        let (record, keys) = client_hello(browser, name).unwrap();
        assert_eq!(record[..3], [22, 3, 1]);
        assert_eq!(usize::from(number(&record[3..])), record.len() - 5);
        (record[5..].to_vec(), keys)
    }

    fn number(bytes: &[u8]) -> u16 {
        u16::from_be_bytes([bytes[0], bytes[1]])
    }

    fn is_grease(value: u16) -> bool {
        value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
    }

    fn take<'a>(rest: &mut &'a [u8], len: usize) -> &'a [u8] {
        let (taken, left) = rest.split_at(len);
        *rest = left;
        taken
    }

    fn take_list<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
        let len = number(take(rest, 2)).into();
        take(rest, len)
    }

    /// Everything before the extensions, and the extensions.
    fn split(message: &[u8]) -> (&[u8], Vec<(u16, &[u8])>) {
        let suites = 39 + usize::from(message[38]);
        let compression = suites + 2 + usize::from(number(&message[suites..]));
        let (head, mut rest) = message.split_at(compression + 1 + usize::from(message[compression]));
        let mut rest = {
            let all = take_list(&mut rest);
            assert!(rest.is_empty());
            all
        };
        let mut extensions = Vec::new();
        while !rest.is_empty() {
            let kind = number(take(&mut rest, 2));
            extensions.push((kind, take_list(&mut rest)));
        }
        (head, extensions)
    }

    fn body(message: &[u8], kind: u16) -> &[u8] {
        let (_, extensions) = split(message);
        extensions.into_iter().find(|(k, _)| *k == kind).unwrap().1
    }

    /// The key shares, with GREASE as the group 0x0a0a.
    fn shares(message: &[u8]) -> Vec<(u16, &[u8])> {
        let mut rest = body(message, 0x33);
        let mut rest = take_list(&mut rest);
        let mut shares = Vec::new();
        while !rest.is_empty() {
            let group = number(take(&mut rest, 2));
            shares.push((if is_grease(group) { GREASE } else { group }, take_list(&mut rest)));
        }
        shares
    }

    fn without_grease(list: &[u8]) -> Vec<u8> {
        let values = list.as_chunks::<2>().0.iter().map(|pair| u16::from_be_bytes(*pair));
        values
            .flat_map(|v| if is_grease(v) { GREASE } else { v }.to_be_bytes())
            .collect()
    }

    /// The message without anything that differs from one connection of the
    /// same browser to the next. The order of the extensions stays.
    fn constant(message: &[u8]) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
        let (head, extensions) = split(message);
        let mut fixed = head.to_vec();
        fixed[1..4].fill(0);
        fixed[6..38].fill(0);
        fixed[39..71].fill(0);
        let end = fixed.len() - 2;
        let suites = without_grease(&fixed[73..end]);
        fixed[73..end].copy_from_slice(&suites);
        let extensions = extensions.into_iter().map(|(kind, body)| {
            let body = match kind {
                0x0a | 0x0d => [&body[..2], &without_grease(&body[2..])].concat(),
                0x2b => [&body[..1], &without_grease(&body[1..])].concat(),
                0x33 => shares(message)
                    .into_iter()
                    .flat_map(|(group, key)| [group.to_be_bytes(), (key.len() as u16).to_be_bytes()].concat())
                    .collect(),
                // The kind of hello, the KDF and the length of the key.
                0xfe0d => [&body[..3], &body[6..8]].concat(),
                _ => body.to_vec(),
            };
            (if is_grease(kind) { GREASE } else { kind }, body)
        });
        (fixed, extensions.collect())
    }

    #[test]
    fn it_is_what_the_browser_sent() {
        for browser in ALL {
            let (ours, _) = message(browser, NAME);
            let (head, mut extensions) = constant(&ours);
            let (their_head, mut their_extensions) = constant(captured(browser));
            assert_eq!(head, their_head, "{browser:?}");
            if browser == Browser::Chrome {
                for list in [&mut extensions, &mut their_extensions] {
                    let end = list.len() - 1;
                    assert_eq!((list[0].0, list[end].0), (GREASE, GREASE));
                    list[1..end].sort();
                }
            }
            assert_eq!(extensions, their_extensions, "{browser:?}");
        }
    }

    #[test]
    fn only_chrome_changes_the_order() {
        for browser in ALL {
            let orders: HashSet<Vec<u16>> = (0..50)
                .map(|_| {
                    constant(&message(browser, NAME).0)
                        .1
                        .iter()
                        .map(|(kind, _)| *kind)
                        .collect()
                })
                .collect();
            if browser == Browser::Chrome {
                assert!(orders.len() > 45);
                // Each place can get each extension.
                let second: HashSet<u16> = orders.iter().map(|order| order[1]).collect();
                let last: HashSet<u16> = orders.iter().map(|order| order[order.len() - 2]).collect();
                assert!(second.len() > 8 && last.len() > 8);
            } else {
                assert_eq!(orders.len(), 1, "{browser:?}");
            }
        }
    }

    #[test]
    fn grease_is_random_and_consistent() {
        for browser in [Browser::Chrome, Browser::Safari] {
            let mut seen = HashSet::new();
            for _ in 0..200 {
                let (hello, _) = message(browser, NAME);
                let (head, extensions) = split(&hello);
                let suite = number(&head[73..]);
                let group = number(&body(&hello, 0x0a)[2..]);
                let share = number(&body(&hello, 0x33)[2..]);
                let version = number(&body(&hello, 0x2b)[1..]);
                let [first, last] = [extensions[0].0, extensions.last().unwrap().0];
                assert_eq!(group, share);
                assert_ne!(first, last, "an extension may come only once");
                for (place, value) in [suite, group, version, first, last].into_iter().enumerate() {
                    assert!(is_grease(value), "{value:04x}");
                    seen.insert((place, value));
                }
            }
            // Now and then one of the 16 values does not come up in some place.
            assert!(seen.len() > 5 * 16 - 8, "{browser:?}: {}", seen.len());
        }
        assert!(
            !split(captured(Browser::Firefox))
                .1
                .iter()
                .any(|(kind, _)| is_grease(*kind))
        );
    }

    #[test]
    fn keys_are_reused_as_the_browser_does() {
        for browser in ALL {
            let ours = message(browser, NAME).0;
            for hello in [&ours[..], captured(browser)] {
                let shares = shares(hello);
                let key = |group| shares.iter().find(|(g, _)| *g == group).unwrap().1;
                let same = key(X25519MLKEM768)[1184..] == *key(X25519);
                assert_eq!(same, browser == Browser::Firefox, "{browser:?}");
            }
        }
    }

    #[test]
    fn the_unused_ech_looks_like_the_browsers() {
        let payload = |hello: &[u8]| body(hello, 0xfe0d).len() - 42;
        let hellos = |browser| (0..200).map(move |_| message(browser, NAME).0);
        let [mut lengths, mut aeads, mut ids] = [(); 3].map(|()| HashSet::new());
        for hello in hellos(Browser::Chrome) {
            lengths.insert(payload(&hello));
            let ech = body(&hello, 0xfe0d);
            ids.insert(ech[5].into());
            aeads.insert(number(&ech[3..]).into());
            assert_eq!(usize::from(number(&ech[40..])), payload(&hello));
            // A real X25519 key never has this bit.
            assert_eq!(ech[39] & 0x80, 0);
        }
        assert_eq!(lengths, HashSet::from([144, 176, 208, 240]));
        assert_eq!(aeads, HashSet::from([1]));
        assert!(ids.len() > 50);

        // Firefox puts random bytes there, not a key.
        let echs: Vec<_> = hellos(Browser::Firefox)
            .map(|hello| body(&hello, 0xfe0d).to_vec())
            .collect();
        assert!(echs.iter().any(|ech| ech[39] & 0x80 != 0));
        let aeads: HashSet<_> = echs.iter().map(|ech| number(&ech[3..])).collect();
        assert_eq!(aeads, HashSet::from([1, 3]));
        // Measured with Firefox 162.
        for (name, length) in [
            (4, 240),
            (62, 240),
            (107, 240),
            (108, 272),
            (124, 272),
            (160, 304),
            (200, 336),
        ] {
            let hello = message(Browser::Firefox, &"a".repeat(name)).0;
            assert_eq!(payload(&hello), length, "{name}");
        }
    }

    #[test]
    fn every_share_can_be_agreed_on() {
        for browser in ALL {
            let (hello, keys) = message(browser, "Cover.Test");
            let hello = parse_client_hello(&hello).unwrap();
            assert_eq!(hello.server_name.as_deref(), Some(NAME));
            assert_eq!(hello.reality_x25519(), Some(keys.x25519.public_key()));
            for (group, share) in &hello.key_shares {
                if is_grease(*group) {
                    continue;
                }
                let (theirs, secret) = key_exchange(*group, share).unwrap();
                assert_eq!(keys.agree(*group, &theirs), Some(secret), "{browser:?} {group:04x}");
                assert_eq!(keys.agree(*group, &theirs[1..]), None);
            }
            let offers_p256 = hello.key_share(SECP256R1).is_some();
            assert_eq!(offers_p256, browser == Browser::Firefox);
            let (theirs, _) = key_exchange(SECP256R1, shares(captured(Browser::Firefox))[2].1).unwrap();
            assert_eq!(keys.agree(SECP256R1, &theirs).is_some(), offers_p256);
        }
    }

    #[test]
    fn the_name_is_as_a_browser_writes_it() {
        let (hello, _) = message(Browser::Chrome, "Cover.TEST");
        assert!(body(&hello, 0).ends_with(b"cover.test"));
    }

    #[test]
    fn links_name_a_browser() {
        for (fp, browser) in [
            ("chrome", Some(Browser::Chrome)),
            ("Firefox", Some(Browser::Firefox)),
            ("safari", Some(Browser::Safari)),
            ("ios", Some(Browser::Safari)),
            ("", Some(Browser::Chrome)),
            ("edge", Some(Browser::Chrome)),
            ("something new", Some(Browser::Chrome)),
            ("random", None),
            ("randomized", None),
        ] {
            assert_eq!(Browser::named(fp), browser, "{fp}");
        }
        let any: HashSet<_> = (0..100).map(|_| Browser::any()).collect();
        assert_eq!(any.len(), 3);
    }
}
