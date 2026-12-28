//! VLESS request/response codec.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const RESPONSE_HEADER: [u8; 2] = [0, 0];
/// Longest possible request header: 1+16+1+255+1+2+1+1+255.
pub const MAX_REQUEST_LEN: usize = 533;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Tcp,
    Udp,
    Mux,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    None,
    /// "xtls-rprx-vision" (also accepts "xtls-rprx-vision-udp443").
    Vision,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Domain(String),
}

impl Address {
    /// Host string suitable for `Outbound::dial_tcp` (no brackets).
    pub fn host(&self) -> String {
        match self {
            Address::V4(a) => a.to_string(),
            Address::V6(a) => a.to_string(),
            Address::Domain(d) => d.clone(),
        }
    }

    /// The address, unless it is a name.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Address::V4(ip) => Some((*ip).into()),
            Address::V6(ip) => Some((*ip).into()),
            Address::Domain(_) => None,
        }
    }
}

impl From<IpAddr> for Address {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Address::V4(ip),
            IpAddr::V6(ip) => Address::V6(ip),
        }
    }
}

/// Where a request or a datagram goes, or where an answer came from.
pub type Destination = (Address, u16);

pub fn destination(at: SocketAddr) -> Destination {
    (at.ip().into(), at.port())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub uuid: [u8; 16],
    pub flow: Flow,
    pub command: Command,
    /// None for Mux (VLESS sends no address for command 3).
    pub dest: Option<Destination>,
    /// Header length in bytes; payload starts here.
    pub len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Valid so far but more bytes are needed.
    Incomplete,
    /// Not a VLESS request we accept (version != 0, unknown command/address
    /// type/flow, bad addons, empty domain...).
    Invalid,
}

const VISION_FLOW: &[u8] = b"xtls-rprx-vision";
const VISION_UDP443_FLOW: &[u8] = b"xtls-rprx-vision-udp443";

pub fn decode_request(buf: &[u8]) -> Result<Request, DecodeError> {
    let version = *buf.first().ok_or(DecodeError::Incomplete)?;
    if version != 0 {
        return Err(DecodeError::Invalid);
    }
    let uuid: [u8; 16] = buf
        .get(1..17)
        .ok_or(DecodeError::Incomplete)?
        .try_into()
        .map_err(|_| DecodeError::Invalid)?;
    let addons_len = usize::from(*buf.get(17).ok_or(DecodeError::Incomplete)?);
    let addons = buf.get(18..18 + addons_len).ok_or(DecodeError::Incomplete)?;
    let flow = parse_addons(addons)?;
    let mut pos = 18 + addons_len;
    let command = match *buf.get(pos).ok_or(DecodeError::Incomplete)? {
        1 => Command::Tcp,
        2 => Command::Udp,
        3 => Command::Mux,
        _ => return Err(DecodeError::Invalid),
    };
    pos += 1;
    let dest = if command == Command::Mux {
        None
    } else {
        let (dest, used) = read_port_addr(&buf[pos..])?;
        pos += used;
        Some(dest)
    };
    Ok(Request {
        uuid,
        flow,
        command,
        dest,
        len: pos,
    })
}

/// Protobuf Addons: field 1 = flow string, field 2 = seed; unknown fields
/// are skipped; groups, field 0 and overlong varints are rejected.
fn parse_addons(input: &[u8]) -> Result<Flow, DecodeError> {
    let mut cur = 0usize;
    let mut flow: Option<&[u8]> = None;
    while cur < input.len() {
        let key = read_varint(input, &mut cur)?;
        let field = key >> 3;
        if field == 0 {
            return Err(DecodeError::Invalid);
        }
        match (field, (key & 7) as u8) {
            (1, 2) => flow = Some(read_len_delimited(input, &mut cur)?),
            (_, 0) => {
                read_varint(input, &mut cur)?;
            }
            (_, 1) => skip(input, &mut cur, 8)?,
            (_, 2) => {
                read_len_delimited(input, &mut cur)?;
            }
            (_, 5) => skip(input, &mut cur, 4)?,
            _ => return Err(DecodeError::Invalid),
        }
    }
    match flow {
        None | Some(b"") => Ok(Flow::None),
        Some(f) => {
            if std::str::from_utf8(f).is_err() {
                return Err(DecodeError::Invalid);
            }
            if f == VISION_FLOW || f == VISION_UDP443_FLOW {
                Ok(Flow::Vision)
            } else {
                Err(DecodeError::Invalid)
            }
        }
    }
}

// The addons slice is already complete, so running out of bytes inside it is
// malformed input, never `Incomplete`.
fn read_varint(input: &[u8], cur: &mut usize) -> Result<u64, DecodeError> {
    let mut value = 0u64;
    for shift in (0..=63).step_by(7) {
        let byte = *input.get(*cur).ok_or(DecodeError::Invalid)?;
        *cur += 1;
        if shift == 63 && byte > 1 {
            return Err(DecodeError::Invalid);
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(DecodeError::Invalid)
}

fn read_len_delimited<'a>(input: &'a [u8], cur: &mut usize) -> Result<&'a [u8], DecodeError> {
    let len = usize::try_from(read_varint(input, cur)?).map_err(|_| DecodeError::Invalid)?;
    let end = cur.checked_add(len).ok_or(DecodeError::Invalid)?;
    let v = input.get(*cur..end).ok_or(DecodeError::Invalid)?;
    *cur = end;
    Ok(v)
}

fn skip(input: &[u8], cur: &mut usize, n: usize) -> Result<(), DecodeError> {
    let end = cur.checked_add(n).ok_or(DecodeError::Invalid)?;
    if end > input.len() {
        return Err(DecodeError::Invalid);
    }
    *cur = end;
    Ok(())
}

/// Port (u16 BE) then address (1 = IPv4, 2 = domain with u8 length,
/// 3 = IPv6) — the layout VLESS and Mux.Cool share. Returns the parsed
/// destination and bytes consumed.
pub fn read_port_addr(buf: &[u8]) -> Result<(Destination, usize), DecodeError> {
    let port_bytes = buf.get(..2).ok_or(DecodeError::Incomplete)?;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    let atype = *buf.get(2).ok_or(DecodeError::Incomplete)?;
    match atype {
        1 => {
            let b: [u8; 4] = buf
                .get(3..7)
                .ok_or(DecodeError::Incomplete)?
                .try_into()
                .map_err(|_| DecodeError::Invalid)?;
            Ok(((Address::V4(Ipv4Addr::from(b)), port), 7))
        }
        2 => {
            let len = usize::from(*buf.get(3).ok_or(DecodeError::Incomplete)?);
            if len == 0 {
                return Err(DecodeError::Invalid);
            }
            let b = buf.get(4..4 + len).ok_or(DecodeError::Incomplete)?;
            let s = std::str::from_utf8(b).map_err(|_| DecodeError::Invalid)?;
            Ok(((Address::Domain(s.to_owned()), port), 4 + len))
        }
        3 => {
            let b: [u8; 16] = buf
                .get(3..19)
                .ok_or(DecodeError::Incomplete)?
                .try_into()
                .map_err(|_| DecodeError::Invalid)?;
            Ok(((Address::V6(Ipv6Addr::from(b)), port), 19))
        }
        _ => Err(DecodeError::Invalid),
    }
}

pub fn write_port_addr(out: &mut Vec<u8>, addr: &Address, port: u16) {
    out.extend_from_slice(&port.to_be_bytes());
    match addr {
        Address::V4(a) => {
            out.push(1);
            out.extend_from_slice(&a.octets());
        }
        Address::Domain(d) => {
            out.push(2);
            let b = d.as_bytes();
            let n = b.len().min(255);
            out.push(n as u8);
            out.extend_from_slice(&b[..n]);
        }
        Address::V6(a) => {
            out.push(3);
            out.extend_from_slice(&a.octets());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: [u8; 16] = [7; 16];

    fn header(addons: &[u8], cmd: u8) -> Vec<u8> {
        let mut v = vec![0];
        v.extend_from_slice(&UUID);
        v.push(addons.len() as u8);
        v.extend_from_slice(addons);
        v.push(cmd);
        v
    }

    fn vision_addons() -> Vec<u8> {
        let mut a = vec![0x0a, 16];
        a.extend_from_slice(b"xtls-rprx-vision");
        a
    }

    fn req(addons: &[u8], cmd: u8, dest: &[u8]) -> Vec<u8> {
        let mut v = header(addons, cmd);
        v.extend_from_slice(dest);
        v
    }

    fn assert_prefixes_incomplete(full: &[u8]) {
        assert!(decode_request(full).is_ok());
        for n in 0..full.len() {
            assert_eq!(decode_request(&full[..n]), Err(DecodeError::Incomplete), "prefix {n}");
        }
    }

    #[test]
    fn ipv4_no_flow() {
        let full = req(&[], 1, &[0x01, 0xbb, 1, 1, 1, 1, 1]);
        let r = decode_request(&full).unwrap();
        assert_eq!(r.uuid, UUID);
        assert_eq!(r.flow, Flow::None);
        assert_eq!(r.command, Command::Tcp);
        assert_eq!(r.dest, Some((Address::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)));
        assert_eq!(r.len, full.len());
        assert_prefixes_incomplete(&full);
    }

    #[test]
    fn domain_vision_with_payload() {
        let mut full = req(&vision_addons(), 1, &[0x01, 0xbb, 2, 11]);
        full.extend_from_slice(b"example.com");
        let hdr_len = full.len();
        assert_prefixes_incomplete(&full);
        full.extend_from_slice(b"payload");
        let r = decode_request(&full).unwrap();
        assert_eq!(r.flow, Flow::Vision);
        assert_eq!(r.len, hdr_len);
        assert_eq!(r.dest, Some((Address::Domain("example.com".into()), 443)));
        assert_eq!(&full[r.len..], b"payload");
    }

    #[test]
    fn ipv6_udp() {
        let a: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut d = vec![0x14, 0xe9, 3];
        d.extend_from_slice(&a.octets());
        let full = req(&[], 2, &d);
        let r = decode_request(&full).unwrap();
        assert_eq!(r.command, Command::Udp);
        assert_eq!(r.dest, Some((Address::V6(a), 5353)));
        assert_eq!(r.dest.unwrap().0.host(), "2001:db8::1");
        assert_prefixes_incomplete(&full);
    }

    #[test]
    fn mux_has_no_destination() {
        let full = req(&vision_addons(), 3, &[]);
        let r = decode_request(&full).unwrap();
        assert_eq!(r.command, Command::Mux);
        assert_eq!(r.dest, None);
        assert_eq!(r.len, full.len());
        assert_prefixes_incomplete(&full);
    }

    #[test]
    fn udp443_flow_is_vision() {
        let mut a = vec![0x0a, 23];
        a.extend_from_slice(b"xtls-rprx-vision-udp443");
        let r = decode_request(&req(&a, 3, &[])).unwrap();
        assert_eq!(r.flow, Flow::Vision);
    }

    #[test]
    fn empty_flow_and_seed_and_unknown_fields() {
        // flow "", seed, varint field 3, fixed64 field 4, fixed32 field 6
        let mut a = vec![0x0a, 0, 0x12, 2, 9, 9, 0x18, 0x96, 0x01];
        a.extend_from_slice(&[0x21, 0, 0, 0, 0, 0, 0, 0, 0, 0x35, 0, 0, 0, 0]);
        let r = decode_request(&req(&a, 3, &[])).unwrap();
        assert_eq!(r.flow, Flow::None);
    }

    #[test]
    fn bad_flow_is_invalid() {
        let mut a = vec![0x0a, 4];
        a.extend_from_slice(b"nope");
        assert_eq!(decode_request(&req(&a, 3, &[])), Err(DecodeError::Invalid));
        let a = vec![0x0a, 2, 0xff, 0xfe];
        assert_eq!(decode_request(&req(&a, 3, &[])), Err(DecodeError::Invalid));
    }

    #[test]
    fn malformed_addons_are_invalid() {
        for a in [
            vec![0x0a, 0x10, b'x'], // truncated flow
            vec![0x80],             // truncated varint
            vec![0xff; 11],         // overlong varint
            vec![0x00, 0x00],       // field 0
            vec![0x0b],             // start-group
            vec![0x0f],             // wire type 7
            vec![0x21, 0, 0],       // truncated fixed64
            vec![0x35, 0],          // truncated fixed32
            vec![0x2a, 5, 1],       // truncated len-delimited
            vec![0x18],             // missing varint value
        ] {
            assert_eq!(decode_request(&req(&a, 3, &[])), Err(DecodeError::Invalid), "{a:?}");
        }
    }

    #[test]
    fn garbage_is_invalid() {
        assert_eq!(decode_request(&[1]), Err(DecodeError::Invalid));
        assert_eq!(decode_request(b"GET / HTTP/1.1\r\n\r\n"), Err(DecodeError::Invalid));
        assert_eq!(
            decode_request(&req(&[], 9, &[0, 80, 1, 1, 1, 1, 1])),
            Err(DecodeError::Invalid)
        );
        assert_eq!(decode_request(&req(&[], 0, &[])), Err(DecodeError::Invalid));
        assert_eq!(
            decode_request(&req(&[], 1, &[0, 80, 9, 1, 1, 1, 1])),
            Err(DecodeError::Invalid)
        );
        assert_eq!(decode_request(&req(&[], 1, &[0, 80, 2, 0])), Err(DecodeError::Invalid));
        assert_eq!(
            decode_request(&req(&[], 1, &[0, 80, 2, 2, 0xff, 0xfe])),
            Err(DecodeError::Invalid)
        );
    }

    #[test]
    fn maximum_header_decodes() {
        let mut d = vec![0x01, 0xbb, 2, 255];
        d.extend_from_slice(&[b'a'; 255]);
        let full = req(&[], 1, &d);
        assert!(full.len() <= MAX_REQUEST_LEN);
        assert_eq!(decode_request(&full).unwrap().len, full.len());
    }

    #[test]
    fn port_addr_round_trip() {
        for (a, p) in [
            (Address::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
            (Address::V6(Ipv6Addr::LOCALHOST), 65535),
            (Address::Domain("a.example".into()), 1),
        ] {
            let mut out = Vec::new();
            write_port_addr(&mut out, &a, p);
            let ((a2, p2), n) = read_port_addr(&out).unwrap();
            assert_eq!((a2.clone(), p2, n), (a.clone(), p, out.len()));
            for k in 0..out.len() {
                assert_eq!(read_port_addr(&out[..k]), Err(DecodeError::Incomplete));
            }
        }
    }

    #[test]
    fn host_has_no_brackets() {
        assert_eq!(Address::V6(Ipv6Addr::LOCALHOST).host(), "::1");
        assert_eq!(Address::V4(Ipv4Addr::new(1, 2, 3, 4)).host(), "1.2.3.4");
        assert_eq!(Address::Domain("x.y".into()).host(), "x.y");
    }
}
