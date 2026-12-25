//! Reads one TLS ClientHello from a socket without
//! over-reading, and parses it.

use std::io;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

pub const MAX_HELLO_BYTES: usize = 64 * 1024;

/// Largest legal plaintext TLS ClientHello record body (RFC 8446 §5.1).
const MAX_RECORD_BODY: usize = 16384;
/// Bound fragmented ClientHello records to prevent tiny-record syscall amplification.
const MAX_HELLO_RECORDS: usize = 512;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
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
        if let Some(k) = self.key_share(GROUP_X25519)
            && let Ok(a) = <[u8; 32]>::try_from(k)
        {
            return Some(a);
        }
        let k = self.key_share(GROUP_X25519_MLKEM768)?;
        if k.len() != MLKEM768_X25519_SHARE_LEN {
            return None;
        }
        <[u8; 32]>::try_from(&k[k.len() - 32..]).ok()
    }
    /// `raw` with the 32 session-id bytes zeroed (REALITY AEAD AAD). None
    /// unless the session id is exactly 32 bytes.
    #[cfg(test)]
    pub fn reality_aad(&self) -> Option<Vec<u8>> {
        let mut aad = Vec::new();
        self.write_reality_aad(&mut aad)?;
        Some(aad)
    }

    /// Writes the REALITY AEAD AAD (`raw` with the 32 session-id bytes zeroed)
    /// into `dst`. Returns `None` unless the session id is exactly 32 bytes.
    pub fn write_reality_aad(&self, dst: &mut Vec<u8>) -> Option<()> {
        if self.session_id.len() != 32 {
            return None;
        }
        let end = self.session_id_offset.checked_add(32)?;
        let raw = self.raw();
        if end > raw.len() {
            return None;
        }
        dst.clear();
        dst.extend_from_slice(raw);
        dst[self.session_id_offset..end].fill(0);
        Some(())
    }

    /// Writes the REALITY AEAD AAD into a stack slice when it fits.
    pub fn write_reality_aad_slice<'a>(&self, dst: &'a mut [u8]) -> Option<&'a [u8]> {
        if self.session_id.len() != 32 {
            return None;
        }
        let end = self.session_id_offset.checked_add(32)?;
        let raw = self.raw();
        if end > raw.len() || raw.len() > dst.len() {
            return None;
        }
        let out = &mut dst[..raw.len()];
        out.copy_from_slice(raw);
        out[self.session_id_offset..end].fill(0);
        Some(out)
    }
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // public contract; one value per connection
pub enum ReadHello {
    Hello(ClientHello),
    /// Not a TLS ClientHello, malformed, too big, or the timeout hit. Holds
    /// every byte read so far so a fallback can replay it.
    NotHello(Vec<u8>),
    /// Peer closed or reset the socket before sending a single byte.
    Closed,
}

/// Why the incremental reader stopped without a hello.
enum Stop {
    /// Protocol violation or timeout (or partial bytes before close).
    Not,
    /// Clean EOF or connection reset before any byte arrived.
    Closed,
    Io(io::Error),
}

/// Grows `wire` until it holds `target` bytes, reading directly into `wire`
/// without a stack bounce buffer and never reading past `target`.
async fn fill(sock: &mut TcpStream, wire: &mut Vec<u8>, target: usize, deadline: Instant) -> Result<(), Stop> {
    let mut filled = wire.len();
    if target <= filled {
        return Ok(());
    }
    wire.resize(target, 0);
    while filled < target {
        match tokio::time::timeout_at(deadline, sock.read(&mut wire[filled..target])).await {
            Err(_) => {
                wire.truncate(filled);
                return Err(Stop::Not);
            }
            Ok(Err(e)) => {
                wire.truncate(filled);
                // A reset mid-hello is the peer going away, not our failure.
                return match e.kind() {
                    io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof => {
                        if filled == 0 {
                            Err(Stop::Closed)
                        } else {
                            Err(Stop::Not)
                        }
                    }
                    _ => Err(Stop::Io(e)),
                };
            }
            Ok(Ok(0)) => {
                wire.truncate(filled);
                return if filled == 0 { Err(Stop::Closed) } else { Err(Stop::Not) };
            }
            Ok(Ok(n)) => filled += n,
        }
    }
    Ok(())
}

async fn read_inner(sock: &mut TcpStream, wire: &mut Vec<u8>, deadline: Instant) -> Result<ClientHello, Stop> {
    let mut hs: Vec<u8> = Vec::new();
    let mut records = 0_usize;
    loop {
        let pos = wire.len();
        if records >= MAX_HELLO_RECORDS || pos + 5 > MAX_HELLO_BYTES {
            return Err(Stop::Not);
        }
        records += 1;
        fill(sock, wire, pos + 5, deadline).await?;
        let (ty, major, len) = (
            wire[pos],
            wire[pos + 1],
            ((wire[pos + 3] as usize) << 8) | wire[pos + 4] as usize,
        );
        if ty != 0x16 || major != 3 || len == 0 || len > MAX_RECORD_BODY {
            return Err(Stop::Not);
        }
        if wire.len() + len > MAX_HELLO_BYTES {
            return Err(Stop::Not);
        }
        fill(sock, wire, pos + 5 + len, deadline).await?;
        let record = &wire[pos + 5..pos + 5 + len];
        // Most hellos fit in one record. Parse that record directly and
        // allocate a reassembly buffer only if more records are needed.
        let message = if pos == 0 {
            record
        } else {
            hs.extend_from_slice(record);
            &hs
        };
        if message[0] != 1 {
            return Err(Stop::Not);
        }
        if message.len() >= 4 {
            let total = 4 + (((message[1] as usize) << 16) | ((message[2] as usize) << 8) | message[3] as usize);
            if total > MAX_HELLO_BYTES {
                return Err(Stop::Not);
            }
            if message.len() == total {
                let mut hello = parse_hello_fields(message).ok_or(Stop::Not)?;
                if pos != 0 {
                    hello.reassembled = Some(hs);
                }
                hello.wire = std::mem::take(wire);
                return Ok(hello);
            }
            if message.len() > total {
                // Extra handshake bytes after the hello: not something we
                // handle (and reading further would be over-reading anyway).
                return Err(Stop::Not);
            }
        }
        if pos == 0 {
            hs.extend_from_slice(record);
        }
    }
}

/// Reads record by record (5-byte header, then exactly the body) so that
/// nothing after the ClientHello is consumed from the kernel. Timeouts and
/// partial/malformed bytes yield `NotHello`; 0-byte EOF or reset yields `Closed`.
pub async fn read_client_hello(sock: &mut TcpStream, timeout: Duration) -> io::Result<ReadHello> {
    let deadline = Instant::now() + timeout;
    // Modern X25519MLKEM768 ClientHellos are ~1.5-1.8 KiB.
    let mut wire = Vec::with_capacity(2048);
    match read_inner(sock, &mut wire, deadline).await {
        Ok(h) => Ok(ReadHello::Hello(h)),
        Err(Stop::Not) => Ok(ReadHello::NotHello(wire)),
        Err(Stop::Closed) => Ok(ReadHello::Closed),
        Err(Stop::Io(e)) => Err(e),
    }
}

/// Bounds-checked big-endian cursor.
struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Rd { b, pos: 0 }
    }
    fn left(&self) -> usize {
        self.b.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.left() {
            return None;
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|s| ((s[0] as usize) << 16) | ((s[1] as usize) << 8) | s[2] as usize)
    }
    /// Reads a u8-length-prefixed vector.
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    /// Reads a u16-length-prefixed vector.
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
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
#[cfg(any(feature = "client", test))]
#[cfg(test)]
pub fn parse_client_hello(raw: &[u8]) -> Option<ClientHello> {
    let mut hello = parse_hello_fields(raw)?;
    hello.reassembled = Some(raw.to_vec());
    Some(hello)
}

/// Parses the fields without copying the transcript.
fn parse_hello_fields(raw: &[u8]) -> Option<ClientHello> {
    let mut r = Rd::new(raw);
    if r.u8()? != 1 {
        return None;
    }
    let body_len = r.u24()?;
    if body_len != r.left() {
        return None;
    }
    let _legacy_version = r.u16()?;
    let mut h = ClientHello {
        #[cfg(test)]
        legacy_version: _legacy_version,
        ..Default::default()
    };
    h.random.copy_from_slice(r.take(32)?);
    let sid_len = r.u8()? as usize;
    if sid_len > 32 {
        return None;
    }
    h.session_id_offset = r.pos;
    h.session_id = r.take(sid_len)?.to_vec();
    let cs = r.vec16()?;
    if cs.is_empty() {
        return None;
    }
    h.cipher_suites = u16_list(cs)?;
    if r.vec8()?.is_empty() {
        return None;
    }
    if r.left() == 0 {
        // No extensions block at all (legal for old clients).
        return Some(h);
    }
    let ext_block = r.vec16()?;
    if r.left() != 0 {
        return None;
    }
    let mut e = Rd::new(ext_block);
    let mut seen = Seen::default();
    while e.left() > 0 {
        let ty = e.u16()?;
        let body = e.vec16()?;
        if !seen.is_new(ty) {
            return None;
        }
        #[cfg(test)]
        h.extension_types.push(ty);
        match ty {
            0 => parse_sni(body, &mut h)?,
            10 => {
                let mut b = Rd::new(body);
                let l = b.vec16()?;
                if b.left() != 0 || !l.len().is_multiple_of(2) {
                    return None;
                }
                #[cfg(test)]
                {
                    h.supported_groups = u16_list(l)?;
                }
            }
            13 => {
                let mut b = Rd::new(body);
                let l = b.vec16()?;
                if b.left() != 0 || !l.len().is_multiple_of(2) {
                    return None;
                }
                #[cfg(test)]
                {
                    h.signature_algorithms = u16_list(l)?;
                }
            }
            16 => {
                let mut b = Rd::new(body);
                let mut l = Rd::new(b.vec16()?);
                if b.left() != 0 {
                    return None;
                }
                while l.left() > 0 {
                    let p = l.vec8()?;
                    if p.is_empty() {
                        return None;
                    }
                    h.alpn.push(p.to_vec());
                }
            }
            43 => {
                let mut b = Rd::new(body);
                let l = b.vec8()?;
                if b.left() != 0 || l.is_empty() {
                    return None;
                }
                h.supported_versions = u16_list(l)?;
            }
            51 => {
                let mut b = Rd::new(body);
                let mut l = Rd::new(b.vec16()?);
                if b.left() != 0 {
                    return None;
                }
                let mut groups = Seen::default();
                while l.left() > 0 {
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

fn parse_sni(body: &[u8], h: &mut ClientHello) -> Option<()> {
    let mut b = Rd::new(body);
    let list = b.vec16()?;
    if b.left() != 0 || list.is_empty() {
        return None;
    }
    let mut l = Rd::new(list);
    let mut saw_host_name = false;
    while l.left() > 0 {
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
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const REAL_HELLO_HEX: &str = concat!(
        "1603010200010001fc0303c2be76f9cbd2e16d1fffbd837e478f633406a83cb7db08f8a693fa847b30c55c204e234c09",
        "61cba696cdbe50e7b26895ef7b31260f6354fd5230f9fd3d29ba0a1f003e130213031301c02cc030009fcca9cca8ccaa",
        "c02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f00ff01000175",
        "00000011000f00000c4578616d706c652e54657374000b000403000102000a00160014001d0017001e00190018010001",
        "01010201030104002300000010000e000c02683208687474702f312e310016000000170000000d002a00280403050306",
        "03080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d0002",
        "0101003300260024001d00200482c549d7990d075a1d430a9c58977f4c4f4a99da025420cd5d0569f76f826f001500b5",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000000000000000000000",
    );

    fn ext(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ty.to_be_bytes().to_vec();
        v.extend((body.len() as u16).to_be_bytes());
        v.extend(body);
        v
    }

    fn sni_ext(name: &str) -> Vec<u8> {
        let mut l = vec![0u8];
        l.extend((name.len() as u16).to_be_bytes());
        l.extend(name.as_bytes());
        let mut b = (l.len() as u16).to_be_bytes().to_vec();
        b.extend(l);
        ext(0, &b)
    }

    fn lst16(vals: &[u16]) -> Vec<u8> {
        let mut b = ((vals.len() * 2) as u16).to_be_bytes().to_vec();
        for v in vals {
            b.extend(v.to_be_bytes());
        }
        b
    }

    fn standard_exts(sni: &str, share: &[u8]) -> Vec<u8> {
        let mut e = sni_ext(sni);
        e.extend(ext(10, &lst16(&[0x0a0a, 0x001d, 0x0017])));
        e.extend(ext(13, &lst16(&[0x0804, 0x0403])));
        let mut alpn = vec![2u8, b'h', b'2', 8];
        alpn.extend(b"http/1.1");
        let mut a = (alpn.len() as u16).to_be_bytes().to_vec();
        a.extend(alpn);
        e.extend(ext(16, &a));
        let mut sv = vec![6u8];
        for v in [0x0a0au16, 0x0304, 0x0303] {
            sv.extend(v.to_be_bytes());
        }
        e.extend(ext(43, &sv));
        let mut ks = vec![];
        ks.extend(0x001du16.to_be_bytes());
        ks.extend((share.len() as u16).to_be_bytes());
        ks.extend(share);
        let mut k = (ks.len() as u16).to_be_bytes().to_vec();
        k.extend(ks);
        e.extend(ext(51, &k));
        e
    }

    fn build(sid: &[u8], exts: Option<&[u8]>) -> Vec<u8> {
        let mut b = vec![0x03, 0x03];
        b.extend((0..32u8).collect::<Vec<_>>());
        b.push(sid.len() as u8);
        b.extend(sid);
        b.extend(lst16(&[0x0a0a, 0x1301, 0x1302]));
        b.extend([1, 0]);
        if let Some(e) = exts {
            b.extend((e.len() as u16).to_be_bytes());
            b.extend(e);
        }
        let mut m = vec![1, (b.len() >> 16) as u8, (b.len() >> 8) as u8, b.len() as u8];
        m.extend(b);
        m
    }

    fn std_hello() -> Vec<u8> {
        build(&[7u8; 32], Some(&standard_exts("Example.COM.", &[9u8; 32])))
    }

    fn records(hs: &[u8], sizes: &[usize]) -> Vec<u8> {
        let mut out = vec![];
        let mut rest = hs;
        let mut i = 0;
        while !rest.is_empty() {
            let n = sizes[i.min(sizes.len() - 1)].min(rest.len());
            i += 1;
            out.extend([0x16, 3, 1, (n >> 8) as u8, n as u8]);
            out.extend(&rest[..n]);
            rest = &rest[n..];
        }
        out
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(a), l.accept());
        (c.unwrap(), s.unwrap().0)
    }

    async fn read_bytes(data: &[u8], close: bool, timeout: Duration) -> ReadHello {
        let (mut c, mut s) = pair().await;
        c.write_all(data).await.unwrap();
        if close {
            drop(c);
            read_client_hello(&mut s, timeout).await.unwrap()
        } else {
            let r = read_client_hello(&mut s, timeout).await.unwrap();
            drop(c);
            r
        }
    }

    #[test]
    fn parses_hand_built() {
        let raw = std_hello();
        let h = parse_client_hello(&raw).unwrap();
        assert_eq!(h.legacy_version, 0x0303);
        assert_eq!(h.random[5], 5);
        assert_eq!(h.session_id, vec![7u8; 32]);
        assert_eq!(&raw[h.session_id_offset..h.session_id_offset + 32], &[7u8; 32]);
        assert_eq!(h.cipher_suites, vec![0x0a0a, 0x1301, 0x1302]);
        assert_eq!(h.server_name.as_deref(), Some("example.com"));
        assert_eq!(h.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(h.supported_versions, vec![0x0a0a, 0x0304, 0x0303]);
        assert_eq!(h.supported_groups, vec![0x0a0a, 0x001d, 0x0017]);
        assert_eq!(h.signature_algorithms, vec![0x0804, 0x0403]);
        assert_eq!(h.key_shares, vec![(0x001d, vec![9u8; 32])]);
        assert_eq!(h.extension_types, vec![0, 10, 13, 16, 43, 51]);
        assert!(h.offers_tls13());
        assert_eq!(h.key_share(0x001d), Some(&[9u8; 32][..]));
        assert_eq!(h.key_share(0x0017), None);
        assert_eq!(h.reality_x25519(), Some([9u8; 32]));
        let aad = h.reality_aad().unwrap();
        assert_eq!(aad.len(), raw.len());
        assert!(
            aad[h.session_id_offset..h.session_id_offset + 32]
                .iter()
                .all(|&b| b == 0)
        );
        assert_eq!(&aad[..h.session_id_offset], &raw[..h.session_id_offset]);
        assert_eq!(&aad[h.session_id_offset + 32..], &raw[h.session_id_offset + 32..]);
    }

    #[test]
    fn no_extensions_and_short_session_id() {
        let h = parse_client_hello(&build(&[], None)).unwrap();
        assert!(h.session_id.is_empty());
        assert!(h.server_name.is_none());
        assert!(!h.offers_tls13());
        assert!(h.reality_aad().is_none());
        assert!(h.reality_x25519().is_none());
    }

    #[test]
    fn mlkem_share_gives_trailing_x25519() {
        let mut share = vec![1u8; 1184];
        share.extend([5u8; 32]);
        let mut ks = vec![];
        ks.extend(0x11ecu16.to_be_bytes());
        ks.extend((share.len() as u16).to_be_bytes());
        ks.extend(&share);
        let mut k = (ks.len() as u16).to_be_bytes().to_vec();
        k.extend(ks);
        let e = ext(51, &k);
        let h = parse_client_hello(&build(&[0; 32], Some(&e))).unwrap();
        assert_eq!(h.reality_x25519(), Some([5u8; 32]));
        // Wrong-size mlkem share is rejected.
        let mut h2 = h.clone();
        h2.key_shares[0].1.pop();
        assert_eq!(h2.reality_x25519(), None);
    }

    #[test]
    fn sni_normalisation_and_non_host_name() {
        let h = parse_client_hello(&build(&[], Some(&sni_ext("A.B.Example.")))).unwrap();
        assert_eq!(h.server_name.as_deref(), Some("a.b.example"));
        // name type 1 is ignored
        let mut l = vec![1u8, 0, 3];
        l.extend(b"abc");
        let mut b = (l.len() as u16).to_be_bytes().to_vec();
        b.extend(l);
        let h = parse_client_hello(&build(&[], Some(&ext(0, &b)))).unwrap();
        assert!(h.server_name.is_none());
        // invalid UTF-8 -> no SNI, hello still parses
        let mut l = vec![0u8, 0, 2, 0xff, 0xfe];
        let mut b = (l.len() as u16).to_be_bytes().to_vec();
        b.append(&mut l);
        let h = parse_client_hello(&build(&[], Some(&ext(0, &b)))).unwrap();
        assert!(h.server_name.is_none());
    }

    #[test]
    fn strictness() {
        let ok = std_hello();
        assert!(parse_client_hello(&ok).is_some());
        // trailing byte / wrong handshake length / wrong type
        let mut t = ok.clone();
        t.push(0);
        assert!(parse_client_hello(&t).is_none());
        let mut t = ok.clone();
        t[0] = 2;
        assert!(parse_client_hello(&t).is_none());
        // duplicate extension
        let mut e = sni_ext("a.com");
        e.extend(sni_ext("b.com"));
        assert!(parse_client_hello(&build(&[], Some(&e))).is_none());
        // odd cipher suite length
        let mut b = build(&[], Some(&sni_ext("a.com")));
        // cipher suite length lives at 4+2+32+1
        b[39 + 1] = 5;
        assert!(parse_client_hello(&b).is_none());
        // session id > 32
        assert!(parse_client_hello(&build(&[1u8; 33], None)).is_none());
        // extension length not exactly consumed (extra byte inside block)
        let mut e = sni_ext("a.com");
        e.push(0);
        assert!(parse_client_hello(&build(&[], Some(&e))).is_none());
        // trailing bytes after extension block
        let mut b = build(&[], Some(&sni_ext("a.com")));
        b.push(0);
        let n = b.len() - 4;
        b[3] = n as u8;
        b[2] = (n >> 8) as u8;
        assert!(parse_client_hello(&b).is_none());
        // truncated list inside an extension
        assert!(parse_client_hello(&build(&[], Some(&ext(10, &[0, 4, 0, 1])))).is_none());
        // empty ALPN protocol name
        assert!(parse_client_hello(&build(&[], Some(&ext(16, &[0, 1, 0])))).is_none());
    }

    #[test]
    fn truncation_at_every_byte_never_panics() {
        for raw in [std_hello(), hex(REAL_HELLO_HEX)[5..].to_vec()] {
            for n in 0..raw.len() {
                assert!(parse_client_hello(&raw[..n]).is_none(), "prefix {n}");
            }
            assert!(parse_client_hello(&raw).is_some());
            // Also truncate with a consistent handshake length so the inner
            // structures are the ones hitting the bounds checks.
            for n in 4..raw.len() {
                let mut t = raw[..n].to_vec();
                let l = n - 4;
                t[1] = (l >> 16) as u8;
                t[2] = (l >> 8) as u8;
                t[3] = l as u8;
                let _ = parse_client_hello(&t);
            }
        }
    }

    #[test]
    fn byte_flips_never_panic() {
        let raw = std_hello();
        for i in 0..raw.len() {
            for v in [0x00u8, 0xff, 0x80] {
                let mut t = raw.clone();
                t[i] = v;
                let _ = parse_client_hello(&t);
            }
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn real_python_openssl_hello() {
        let wire = hex(REAL_HELLO_HEX);
        let h = parse_client_hello(&wire[5..]).unwrap();
        assert_eq!(h.server_name.as_deref(), Some("example.test"));
        assert_eq!(h.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(h.offers_tls13());
        assert_eq!(h.session_id.len(), 32);
        assert!(h.reality_x25519().is_some());
        assert!(h.reality_aad().is_some());
        assert!(h.cipher_suites.contains(&0x1301));
        assert!(!h.signature_algorithms.is_empty());
        assert!(!h.supported_groups.is_empty());
    }

    #[tokio::test]
    async fn reads_real_hello_from_socket_without_overread() {
        let wire = hex(REAL_HELLO_HEX);
        let mut data = wire.clone();
        data.extend(b"TRAILING-APPDATA");
        let (mut c, mut s) = pair().await;
        c.write_all(&data).await.unwrap();
        let r = read_client_hello(&mut s, Duration::from_secs(5)).await.unwrap();
        let ReadHello::Hello(h) = r else { panic!("not hello") };
        assert_eq!(h.wire, wire);
        assert_eq!(h.raw(), &wire[5..]);
        assert!(h.reassembled.is_none());
        let mut rest = [0u8; 16];
        s.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"TRAILING-APPDATA");
    }

    #[tokio::test]
    async fn fragmented_across_records() {
        let hs = std_hello();
        for sizes in [vec![1usize], vec![2], vec![3, 5, 7], vec![hs.len() / 2], vec![4, 1000]] {
            let wire = records(&hs, &sizes);
            let r = read_bytes(&wire, false, Duration::from_secs(5)).await;
            let ReadHello::Hello(h) = r else {
                panic!("not hello for {sizes:?}")
            };
            assert_eq!(h.wire, wire);
            assert_eq!(h.raw(), hs);
            assert!(h.reassembled.is_some());
            assert_eq!(h.server_name.as_deref(), Some("example.com"));
        }
    }

    #[tokio::test]
    async fn fragmented_over_slow_tcp_writes() {
        let hs = std_hello();
        let wire = records(&hs, &[10]);
        let (mut c, mut s) = pair().await;
        let w = tokio::spawn(async move {
            for ch in wire.chunks(3) {
                c.write_all(ch).await.unwrap();
                c.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            c
        });
        let r = read_client_hello(&mut s, Duration::from_secs(10)).await.unwrap();
        assert!(matches!(r, ReadHello::Hello(_)));
        let _ = w.await;
    }

    #[tokio::test]
    async fn truncated_socket_input_is_not_hello_with_bytes() {
        let wire = records(&std_hello(), &[20]);
        for n in (0..wire.len()).step_by(7).chain([wire.len() - 1]) {
            let r = read_bytes(&wire[..n], true, Duration::from_secs(5)).await;
            match r {
                ReadHello::Closed if n == 0 => {}
                ReadHello::NotHello(b) if n > 0 => assert_eq!(b, wire[..n], "n={n}"),
                other => panic!("unexpected result for truncated {n}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn timeout_yields_not_hello_with_bytes() {
        let wire = records(&std_hello(), &[1000]);
        let part = &wire[..40];
        let t = Instant::now();
        let r = read_bytes(part, false, Duration::from_millis(150)).await;
        assert!(t.elapsed() < Duration::from_secs(3));
        match r {
            ReadHello::NotHello(b) => assert_eq!(b, part),
            ReadHello::Hello(_) | ReadHello::Closed => panic!(),
        }
        // Silent peer: empty bytes.
        let r = read_bytes(&[], false, Duration::from_millis(50)).await;
        assert!(matches!(r, ReadHello::NotHello(b) if b.is_empty()));
    }

    #[tokio::test]
    async fn rejects_non_tls_and_violations() {
        let hs = std_hello();
        let good = records(&hs, &[1000]);
        let cases: Vec<Vec<u8>> = vec![
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            {
                let mut w = good.clone();
                w[0] = 0x17;
                w
            }, // app data
            {
                let mut w = good.clone();
                w[1] = 2;
                w
            }, // major version
            {
                let mut w = good.clone();
                w[5] = 2;
                w
            }, // ServerHello type
            {
                let mut w = good.clone();
                w[3] = 0x50;
                w[4] = 0;
                w.extend(vec![0; 40000]);
                w
            }, // oversized record
            vec![0x16, 3, 1, 0, 0, 1, 2, 3], // zero-length record
        ];
        for c in cases {
            let r = read_bytes(&c, true, Duration::from_secs(2)).await;
            let ReadHello::NotHello(b) = r else {
                panic!("accepted {c:?}")
            };
            assert!(!b.is_empty() && c.starts_with(&b));
        }
        // Second record of wrong type mid-hello.
        let mut w = records(&hs, &[10]);
        w[5 + 10] = 0x17;
        let r = read_bytes(&w, true, Duration::from_secs(2)).await;
        assert!(matches!(r, ReadHello::NotHello(_)));
        // Extra handshake bytes after the hello in the same record.
        let mut hs2 = hs.clone();
        hs2.extend([0, 0, 0, 0]);
        let r = read_bytes(&records(&hs2, &[4096]), true, Duration::from_secs(2)).await;
        assert!(matches!(r, ReadHello::NotHello(_)));
    }

    /// A hello packed with thousands of distinct filler extensions is parsed
    /// in linear time, and a duplicate among them is still caught.
    #[test]
    fn many_extensions_parse_in_linear_time() {
        let mut e = Vec::new();
        for ty in 1000..17_000u16 {
            e.extend(ty.to_be_bytes());
            e.extend([0, 0]);
        }
        let started = std::time::Instant::now();
        let h = parse_client_hello(&build(&[], Some(&e))).expect("distinct types parse");
        assert_eq!(h.extension_types.len(), 16_000);
        e.extend(16_999u16.to_be_bytes());
        e.extend([0, 0]);
        assert!(parse_client_hello(&build(&[], Some(&e))).is_none(), "duplicate");
        // Quadratic was ~10^8 comparisons; linear is well under this even in debug.
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
    }

    /// So is one packed with key shares.
    #[test]
    fn many_key_shares_parse_in_linear_time() {
        let hello = |last: u16| {
            let mut shares = Vec::new();
            for group in (0..13_000u16).chain([last]) {
                shares.extend(group.to_be_bytes());
                shares.extend([0, 1, 7]);
            }
            let mut body = (shares.len() as u16).to_be_bytes().to_vec();
            body.extend(shares);
            build(&[], Some(&ext(51, &body)))
        };
        let (distinct, repeated) = (hello(13_000), hello(12_999));
        let started = std::time::Instant::now();
        assert_eq!(parse_client_hello(&distinct).unwrap().key_shares.len(), 13_001);
        assert!(parse_client_hello(&repeated).is_none(), "duplicate");
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn total_over_max_hello_bytes_is_not_hello() {
        // Handshake header claims a ~100 KiB hello; we must bail out early.
        let mut hs = vec![1, 0x01, 0x86, 0xa0];
        hs.extend(vec![0u8; 20000]);
        let wire = records(&hs, &[16000]);
        let r = read_bytes(&wire, true, Duration::from_secs(2)).await;
        let ReadHello::NotHello(b) = r else { panic!() };
        assert!(b.len() <= MAX_HELLO_BYTES && wire.starts_with(&b));
        // Records that keep going past the cap.
        let mut hs = vec![1, 0x00, 0xff, 0xf0];
        hs.extend(vec![0u8; 100]);
        let mut wire = records(&hs, &[100]);
        for _ in 0..8 {
            wire.extend([0x16, 3, 3, 0x40, 0]);
            wire.extend(vec![0u8; 0x4000]);
        }
        let r = read_bytes(&wire, true, Duration::from_secs(2)).await;
        let ReadHello::NotHello(b) = r else { panic!() };
        assert!(b.len() <= MAX_HELLO_BYTES);
    }
}
