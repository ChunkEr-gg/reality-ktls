//! Mux.Cool framing shared by the native client and the server.
use std::io;

use crate::session::vless::{Address, Destination, read_port_addr, write_port_addr};

pub(super) const STATUS_NEW: u8 = 1;
pub(super) const STATUS_KEEP: u8 = 2;
pub(crate) const STATUS_END: u8 = 3;
pub(crate) const STATUS_KEEPALIVE: u8 = 4;
pub(crate) const OPT_DATA: u8 = 1;
pub(super) const OPT_ERROR: u8 = 2;
pub(super) const NET_TCP: u8 = 1;
pub(super) const NET_UDP: u8 = 2;

const MAX_META: usize = 512;
/// Largest UDP payload one Mux frame may carry: Xray's `buf.Size`. Its client
/// fails a larger packet frame with "packet size too large", and that error ends
/// its whole Mux connection, every sub-session with it. The writer's chunk size
/// is not the limit: `downlink` splits frames across chunks.
pub(crate) const MAX_UDP_PAYLOAD: usize = 8192;

#[derive(Debug)]
pub(crate) struct Frame<D = Vec<u8>> {
    pub(super) id: u16,
    pub(crate) status: u8,
    pub(crate) option: u8,
    pub(super) network: u8,
    pub(crate) dest: Option<Destination>,
    pub(super) global_id: Option<[u8; 8]>,
    pub(crate) data: D,
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    Request,
    #[cfg(feature = "client")]
    Reply,
}

/// A complete frame and the number of input bytes it consumed.
type Decoded<D> = io::Result<Option<(Frame<D>, usize)>>;

/// The dispatcher copies only payloads it actually queues.
pub(super) fn parse_request(buf: &[u8]) -> Decoded<&[u8]> {
    decode(buf, Direction::Request)
}

/// A hint for reserving a run of datagrams. The decoder still validates
/// the whole frame before the caller consumes any input.
pub(super) fn starts_keep(buf: &[u8], id: u16) -> bool {
    matches!(buf, &[_, _, hi, lo, STATUS_KEEP, _, ..] if u16::from_be_bytes([hi, lo]) == id)
}

/// Test readers keep frames after consuming their input.
#[cfg(test)]
pub(super) fn parse_frame(buf: &[u8]) -> Decoded<Vec<u8>> {
    decode(buf, Direction::Request)
}

/// Client replies are consumed before the input buffer is reused.
#[cfg(feature = "client")]
pub(crate) fn parse_reply(buf: &[u8]) -> Decoded<&[u8]> {
    decode(buf, Direction::Reply)
}

/// Parse a single frame. Incomplete input never consumes a partial frame.
fn decode<'a, D: From<&'a [u8]>>(buf: &'a [u8], direction: Direction) -> Decoded<D> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let mlen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if !(4..=MAX_META).contains(&mlen) {
        return Err(bad("mux: bad metadata length"));
    }
    if buf.len() < 2 + mlen {
        return Ok(None);
    }
    let meta = &buf[2..2 + mlen];
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let mut network = 0;
    let mut dest = None;
    let mut global_id = None;
    match status {
        // A new upstream session requires a network and destination.
        // On replies the peer may omit the UDP source even on NEW.
        STATUS_NEW if direction == Direction::Request => {
            if mlen < 5 {
                return Err(bad("mux: New without network"));
            }
            network = meta[4];
            if network != NET_TCP && network != NET_UDP {
                return Err(bad("mux: unknown network"));
            }
            let (d, n) = read_port_addr(&meta[5..]).map_err(|_| bad("mux: bad address"))?;
            dest = Some(d);
            let rest = &meta[5 + n..];
            if network == NET_UDP && rest.len() >= 8 {
                let mut g = [0u8; 8];
                g.copy_from_slice(&rest[..8]);
                // Xray treats an all-zero GlobalID as "no GlobalID" (fresh socket).
                if g != [0u8; 8] {
                    global_id = Some(g);
                }
            }
        }
        STATUS_NEW | STATUS_KEEP if mlen > 4 => {
            network = meta[4];
            if network == NET_UDP && mlen > 5 {
                let (d, _) = read_port_addr(&meta[5..]).map_err(|_| bad("mux: bad address"))?;
                dest = Some(d);
            }
        }
        STATUS_NEW | STATUS_KEEP | STATUS_END | STATUS_KEEPALIVE => {}
        _ => return Err(bad("mux: unknown status")),
    }
    let mut total = 2 + mlen;
    let mut data: &[u8] = &[];
    if option & OPT_DATA != 0 {
        if buf.len() < total + 2 {
            return Ok(None);
        }
        let dlen = u16::from_be_bytes([buf[total], buf[total + 1]]) as usize;
        total += 2;
        if buf.len() < total + dlen {
            return Ok(None);
        }
        if status != STATUS_KEEPALIVE {
            data = &buf[total..total + dlen];
        }
        total += dlen;
    }
    Ok(Some((
        Frame {
            id,
            status,
            option,
            network,
            dest,
            global_id,
            data: D::from(data),
        },
        total,
    )))
}

fn header(out: &mut Vec<u8>, id: u16, status: u8, option: u8) {
    let [hi, lo] = id.to_be_bytes();
    out.extend_from_slice(&[0, 4, hi, lo, status, option]);
}

fn payload(out: &mut Vec<u8>, data: &[u8]) {
    // Callers cap UDP datagrams at 8192 and TCP reads at one TLS chunk.
    debug_assert!(data.len() <= u16::MAX as usize);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

pub(crate) fn encode_end(out: &mut Vec<u8>, id: u16, option: u8) {
    header(out, id, STATUS_END, option);
}

#[cfg(test)]
pub(super) fn encode_tcp(out: &mut Vec<u8>, id: u16, data: &[u8]) {
    header(out, id, STATUS_KEEP, OPT_DATA);
    payload(out, data);
}

pub(super) fn write_tcp_header(dst: &mut [u8; 8], id: u16, len: usize) {
    debug_assert!(len <= u16::MAX as usize);
    let [hi, lo] = id.to_be_bytes();
    let [lhi, llo] = (len as u16).to_be_bytes();
    *dst = [0, 4, hi, lo, STATUS_KEEP, OPT_DATA, lhi, llo];
}

/// NEW carries a GlobalID. Subsequent requests and all replies use KEEP.
pub(crate) fn encode_udp(
    out: &mut Vec<u8>,
    id: u16,
    addr: &Address,
    port: u16,
    global_id: Option<&[u8; 8]>,
    data: &[u8],
) {
    let start = out.len();
    header(
        out,
        id,
        if global_id.is_some() { STATUS_NEW } else { STATUS_KEEP },
        OPT_DATA,
    );
    out.push(NET_UDP);
    write_port_addr(out, addr, port);
    if let Some(global_id) = global_id {
        out.extend_from_slice(global_id);
    }
    let mlen = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&mlen.to_be_bytes());
    payload(out, data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_xudp_open_has_a_global_id_and_keep_does_not() {
        let mut buf = Vec::new();
        let addr = Address::V4([192, 0, 2, 7].into());
        encode_udp(&mut buf, 0x1234, &addr, 443, Some(&[7; 8]), b"ab");
        assert_eq!(
            &buf,
            &[
                0, 20, 0x12, 0x34, 1, 1, 2, 1, 187, 1, 192, 0, 2, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0, 2, 97, 98
            ]
        );
        let first = buf.len();
        encode_udp(&mut buf, 0x1234, &addr, 53, None, b"");
        encode_end(&mut buf, 0x1234, 0);
        assert_eq!(
            &buf[first..],
            &[
                0, 12, 0x12, 0x34, 2, 1, 2, 0, 53, 1, 192, 0, 2, 7, 0, 0, 0, 4, 0x12, 0x34, 3, 0
            ]
        );
        for n in 0..first {
            #[cfg(feature = "client")]
            assert!(parse_reply(&buf[..n]).unwrap().is_none());
            assert!(parse_frame(&buf[..n]).unwrap().is_none());
        }
        let (req, consumed) = parse_frame(&buf).unwrap().unwrap();
        assert_eq!(consumed, first);
        assert_eq!(req.global_id, Some([7; 8]));
        #[cfg(feature = "client")]
        {
            let (reply, consumed) = parse_reply(&buf).unwrap().unwrap();
            assert_eq!(consumed, first);
            assert_eq!(reply.dest, Some((addr, 443)));
            assert_eq!(reply.data, b"ab");
            assert_eq!(reply.data.as_ptr(), buf[first - 2..].as_ptr());
            let (keep, consumed) = parse_reply(&buf[first..]).unwrap().unwrap();
            assert!(keep.data.is_empty());
            assert_eq!(keep.option, OPT_DATA);
            let (end, len) = parse_reply(&buf[first + consumed..]).unwrap().unwrap();
            assert_eq!(end.status, STATUS_END);
            assert_eq!(first + consumed + len, buf.len());
        }
    }

    #[test]
    fn write_tcp_header_matches_encode_tcp() {
        let mut encoded = Vec::new();
        encode_tcp(&mut encoded, 0x1234, b"hello");
        let mut in_place = vec![0u8; 8 + 5];
        in_place[8..].copy_from_slice(b"hello");
        write_tcp_header(in_place.first_chunk_mut::<8>().unwrap(), 0x1234, 5);
        assert_eq!(in_place, encoded);
    }

    #[test]
    fn bad_frames_are_rejected() {
        for bad in [&[0, 3][..], &[2, 1], &[0, 4, 0, 1, 5, 1], &[0, 6, 0, 1, 1, 1, 2, 0]] {
            assert!(parse_frame(bad).is_err());
        }
        assert!(parse_frame(&[0, 4, 0, 1, STATUS_NEW, 1, 0, 1, 42]).is_err());
    }

    #[cfg(feature = "client")]
    #[test]
    fn downlink_allows_an_omitted_udp_source_and_consumes_keepalive_data() {
        for status in [STATUS_NEW, STATUS_KEEP] {
            let bytes = [0, 4, 0, 1, status, 1, 0, 1, 42];
            let (frame, consumed) = parse_reply(&bytes).unwrap().unwrap();
            assert_eq!(frame.dest, None);
            assert_eq!(consumed, 9);
            assert_eq!(frame.data, &[42]);
            if status == STATUS_NEW {
                assert!(parse_frame(&bytes).is_err());
            }
        }
        let (keepalive, n) = parse_reply(&[0, 4, 0, 1, 4, 1, 0, 1, 42]).unwrap().unwrap();
        assert_eq!((keepalive.status, n), (STATUS_KEEPALIVE, 9));
        assert!(keepalive.data.is_empty());
        let (control, n) = parse_reply(&[0, 4, 0, 1, 2, 0]).unwrap().unwrap();
        assert_eq!((control.option, n), (0, 6));
        for bad in [&[0, 3][..], &[2, 1], &[0, 4, 0, 1, 5, 1], &[0, 6, 0, 1, 1, 1, 2, 0]] {
            assert!(parse_reply(bad).is_err());
        }
    }
}
