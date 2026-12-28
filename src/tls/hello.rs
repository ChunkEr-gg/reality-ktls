//! Reads one TLS ClientHello from a socket without
//! over-reading, and parses it.

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use super::read::Reader;
use crate::crypto::{X25519, X25519MLKEM768};

pub const MAX_HELLO_BYTES: usize = 64 * 1024;

/// Largest legal plaintext TLS ClientHello record body (RFC 8446 §5.1).
const MAX_RECORD_BODY: usize = 16384;
/// Bound fragmented ClientHello records to prevent tiny-record syscall amplification.
const MAX_HELLO_RECORDS: usize = 512;

const MLKEM768_X25519_SHARE_LEN: usize = 1216;

#[derive(Clone, Debug, Default)]
pub struct ClientHello {
    /// Every byte read from the socket (all TLS records, headers included),
    /// in order. Forwarded verbatim to a cover or fed to rustls.
    pub wire: Vec<u8>,
    /// Reassembled handshake message if it spanned multiple TLS records.
    /// For a single record the transcript is borrowed from `wire`.
    pub reassembled: Option<Vec<u8>>,
    #[cfg(test)]
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    /// Offset of the first session-id byte within `raw`.
    pub session_id_offset: usize,
    pub cipher_suites: Vec<u16>,
    /// Lower-cased host_name from server_name, if present and valid UTF-8.
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub supported_versions: Vec<u16>,
    #[cfg(test)]
    pub supported_groups: Vec<u16>,
    #[cfg(test)]
    pub signature_algorithms: Vec<u16>,
    /// (group, key_exchange) in the client's order.
    pub key_shares: Vec<(u16, Vec<u8>)>,
    /// Extension types in wire order (for fingerprint-free diagnostics only).
    #[cfg(test)]
    pub extension_types: Vec<u16>,
}

impl ClientHello {
    /// The record bytes as received, without the rest of the parse.
    pub fn into_wire(self) -> Vec<u8> {
        self.wire
    }

    /// The handshake header and body, without TLS record headers.
    pub fn raw(&self) -> &[u8] {
        self.reassembled
            .as_deref()
            .unwrap_or_else(|| self.wire.get(5..).unwrap_or_default())
    }

    pub fn offers_tls13(&self) -> bool {
        self.supported_versions.contains(&0x0304)
    }
    pub fn key_share(&self, group: u16) -> Option<&[u8]> {
        self.key_shares
            .iter()
            .find(|(g, _)| *g == group)
            .map(|(_, k)| k.as_slice())
    }
    /// The X25519 public key REALITY authenticates with: the X25519 share, or
    /// else the last 32 bytes of a 1216-byte X25519MLKEM768 share.
    pub fn reality_x25519(&self) -> Option<[u8; 32]> {
        if let Some(k) = self.key_share(X25519)
            && let Ok(a) = <[u8; 32]>::try_from(k)
        {
            return Some(a);
        }
        let k = self.key_share(X25519MLKEM768)?;
        if k.len() != MLKEM768_X25519_SHARE_LEN {
            return None;
        }
        <[u8; 32]>::try_from(&k[k.len() - 32..]).ok()
    }
    /// `raw` with the 32 session-id bytes zeroed (REALITY AEAD AAD). None
    /// unless the session id is exactly 32 bytes.
    #[cfg(test)]
    pub fn reality_aad(&self) -> Option<Vec<u8>> {
        let mut aad = vec![0; self.raw().len()];
        self.write_reality_aad(&mut aad)?;
        Some(aad)
    }

    /// Writes the REALITY AEAD AAD (`raw` with the 32 session-id bytes zeroed)
    /// to the front of `dst`. Returns `None` if it does not fit, or unless the
    /// session id is exactly 32 bytes.
    pub fn write_reality_aad<'a>(&self, dst: &'a mut [u8]) -> Option<&'a [u8]> {
        if self.session_id.len() != 32 {
            return None;
        }
        let raw = self.raw();
        let out = dst.get_mut(..raw.len())?;
        out.copy_from_slice(raw);
        let end = self.session_id_offset.checked_add(32)?;
        out.get_mut(self.session_id_offset..end)?.fill(0);
        Some(out)
    }
}

/// Why there will be no hello.
#[derive(Debug)]
pub enum Stop {
    /// Not a TLS ClientHello, malformed, too big, or cut off.
    Not,
    /// The client left before any byte arrived.
    Closed,
}

/// A ClientHello on its way in. Reads record by record (5-byte header, then
/// exactly the body) so that nothing after it is consumed from the kernel.
pub struct Incoming {
    /// Every byte so far, for a cover to get all of them.
    wire: Vec<u8>,
    /// Whole records, and where in `wire` the next one begins.
    records: usize,
    start: usize,
    /// The message so far, if it takes more than one record.
    message: Vec<u8>,
}

impl Incoming {
    pub fn new() -> Self {
        Self {
            // Modern X25519MLKEM768 ClientHellos are ~1.5-1.8 KiB.
            wire: Vec::with_capacity(2048),
            records: 0,
            start: 0,
            message: Vec::new(),
        }
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn into_wire(self) -> Vec<u8> {
        self.wire
    }

    /// Reads until the hello is whole. If the future is dropped, what came
    /// stays, and the next call goes on from there.
    pub async fn read(&mut self, sock: &mut TcpStream) -> Result<ClientHello, Stop> {
        loop {
            if let Some(hello) = self.step(sock).await? {
                return Ok(hello);
            }
        }
    }

    /// The same, but returns after each read.
    pub async fn step(&mut self, sock: &mut TcpStream) -> Result<Option<ClientHello>, Stop> {
        let body = self.start + 5;
        if self.wire.len() < body {
            if self.records >= MAX_HELLO_RECORDS || body > MAX_HELLO_BYTES {
                return Err(Stop::Not);
            }
            self.fill(sock, body).await?;
            let Some(&[ty, major, _, high, low]) = self.wire.get(self.start..body) else {
                return Ok(None);
            };
            let len = usize::from(u16::from_be_bytes([high, low]));
            if ty != 0x16 || major != 3 || len == 0 || len > MAX_RECORD_BODY || body + len > MAX_HELLO_BYTES {
                return Err(Stop::Not);
            }
            return Ok(None);
        }
        let len = u16::from_be_bytes([self.wire[body - 2], self.wire[body - 1]]);
        let end = body + usize::from(len);
        self.fill(sock, end).await?;
        if self.wire.len() < end {
            return Ok(None);
        }
        let record = &self.wire[body..end];
        // Most hellos fit in one record. Parse that record directly and
        // allocate a reassembly buffer only if more records are needed.
        let message = if self.start == 0 {
            record
        } else {
            self.message.extend_from_slice(record);
            &self.message
        };
        if message[0] != 1 {
            return Err(Stop::Not);
        }
        if let Some(len) = Reader(&message[1..]).u24() {
            let total = 4 + len;
            // Extra handshake bytes after the hello are not something we
            // handle (and reading further would be over-reading anyway).
            if total > MAX_HELLO_BYTES || message.len() > total {
                return Err(Stop::Not);
            }
            if message.len() == total {
                let mut hello = parse_hello_fields(message).ok_or(Stop::Not)?;
                if self.start != 0 {
                    hello.reassembled = Some(std::mem::take(&mut self.message));
                }
                hello.wire = std::mem::take(&mut self.wire);
                return Ok(Some(hello));
            }
        }
        if self.start == 0 {
            self.message.extend_from_slice(record);
        }
        self.records += 1;
        self.start = end;
        Ok(None)
    }

    /// One read towards `target` bytes in `wire`, never past it.
    async fn fill(&mut self, sock: &mut TcpStream, target: usize) -> Result<(), Stop> {
        let missing = target - self.wire.len();
        self.wire.reserve_exact(missing);
        match sock.take(missing as u64).read_buf(&mut self.wire).await {
            Ok(1..) => Ok(()),
            // The end, or a reset, which is the peer going away as well.
            _ if self.wire.is_empty() => Err(Stop::Closed),
            _ => Err(Stop::Not),
        }
    }
}

fn u16_list(b: &[u8]) -> Option<Vec<u16>> {
    if !b.len().is_multiple_of(2) {
        return None;
    }
    Some(b.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect())
}

/// The numbers that came up so far. An ordinary ClientHello has 10-20
/// extensions and few key shares, which need no 8 KiB of memory. One that is
/// packed with thousands of them must not take long either.
#[derive(Default)]
struct Seen {
    few: [u16; 32],
    len: usize,
    many: Option<Box<[u64; 1024]>>,
}

impl Seen {
    fn is_new(&mut self, number: u16) -> bool {
        let place = |number: u16| (usize::from(number >> 6), 1_u64 << (number & 63));
        if self.many.is_none() {
            if self.few[..self.len].contains(&number) {
                return false;
            }
            if let Some(free) = self.few.get_mut(self.len) {
                *free = number;
                self.len += 1;
                return true;
            }
        }
        let many = self.many.get_or_insert_with(|| {
            let mut bits = Box::new([0; 1024]);
            for (word, bit) in self.few.map(place) {
                bits[word] |= bit;
            }
            bits
        });
        let (word, bit) = place(number);
        let is_new = many[word] & bit == 0;
        many[word] |= bit;
        is_new
    }
}

/// Parses a handshake message (header included). Fills every field but `wire`.
#[cfg(test)]
pub fn parse_client_hello(raw: &[u8]) -> Option<ClientHello> {
    let mut hello = parse_hello_fields(raw)?;
    hello.reassembled = Some(raw.to_vec());
    Some(hello)
}

/// Parses the fields without copying the transcript.
fn parse_hello_fields(raw: &[u8]) -> Option<ClientHello> {
    let mut r = Reader(raw);
    if r.u8()? != 1 || r.u24()? != r.left() {
        return None;
    }
    let _legacy_version = r.u16()?;
    let mut h = ClientHello {
        #[cfg(test)]
        legacy_version: _legacy_version,
        ..Default::default()
    };
    h.random.copy_from_slice(r.take(32)?);
    let session_id = r.vec8()?;
    if session_id.len() > 32 {
        return None;
    }
    h.session_id_offset = raw.len() - r.left() - session_id.len();
    h.session_id = session_id.to_vec();
    let cs = r.vec16()?;
    if cs.is_empty() {
        return None;
    }
    h.cipher_suites = u16_list(cs)?;
    if r.vec8()?.is_empty() {
        return None;
    }
    if r.is_empty() {
        // No extensions block at all (legal for old clients).
        return Some(h);
    }
    let mut e = Reader(r.only_vec16()?);
    let mut seen = Seen::default();
    while !e.is_empty() {
        let ty = e.u16()?;
        let mut body = Reader(e.vec16()?);
        if !seen.is_new(ty) {
            return None;
        }
        #[cfg(test)]
        h.extension_types.push(ty);
        match ty {
            0 => parse_sni(body, &mut h)?,
            // supported_groups and signature_algorithms.
            10 | 13 => {
                let l = body.only_vec16()?;
                if !l.len().is_multiple_of(2) {
                    return None;
                }
                #[cfg(test)]
                if ty == 10 {
                    h.supported_groups = u16_list(l)?;
                } else {
                    h.signature_algorithms = u16_list(l)?;
                }
            }
            16 => {
                let mut l = Reader(body.only_vec16()?);
                while !l.is_empty() {
                    let p = l.vec8()?;
                    if p.is_empty() {
                        return None;
                    }
                    h.alpn.push(p.to_vec());
                }
            }
            43 => {
                let l = body.vec8()?;
                if !body.is_empty() || l.is_empty() {
                    return None;
                }
                h.supported_versions = u16_list(l)?;
            }
            51 => {
                let mut l = Reader(body.only_vec16()?);
                let mut groups = Seen::default();
                while !l.is_empty() {
                    let g = l.u16()?;
                    let k = l.vec16()?;
                    if k.is_empty() || !groups.is_new(g) {
                        return None;
                    }
                    h.key_shares.push((g, k.to_vec()));
                }
            }
            _ => {}
        }
    }
    Some(h)
}

fn parse_sni(body: Reader<'_>, h: &mut ClientHello) -> Option<()> {
    let mut l = Reader(body.only_vec16()?);
    if l.is_empty() {
        return None;
    }
    let mut saw_host_name = false;
    while !l.is_empty() {
        let nt = l.u8()?;
        let name = l.vec16()?;
        if nt == 0 {
            if name.is_empty() || saw_host_name {
                return None;
            }
            saw_host_name = true;
            if let Ok(s) = std::str::from_utf8(name) {
                let mut s = s.to_ascii_lowercase();
                if s.ends_with('.') {
                    s.pop();
                }
                h.server_name = Some(s);
            }
        }
    }
    Some(())
}

#[cfg(test)]
pub(crate) mod tests;
