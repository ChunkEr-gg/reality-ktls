//! The packets of the TUN device: IP with TCP or UDP in it, nothing else.

use std::net::{IpAddr, SocketAddr};

const TCP: u8 = 6;
const UDP: u8 = 17;
const UDP_HEADER: usize = 8;

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// With its flags.
    Tcp(u8),
    Udp,
}

/// Where a packet comes from and goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub kind: Kind,
    /// Where the header of TCP or UDP starts.
    start: usize,
    /// Where its data starts and ends.
    data: (usize, usize),
}

impl Head {
    /// Nothing for what is neither TCP nor UDP, damaged, or a fragment: the
    /// device takes whole datagrams of any size that the server does.
    pub fn read(packet: &[u8]) -> Option<Self> {
        let (from, to, protocol, start, end): (IpAddr, IpAddr, _, _, _) = match packet.first()? >> 4 {
            4 => {
                let head = packet.first_chunk::<20>()?;
                let fragment = u16_at(packet, 6)? & 0x3fff;
                if fragment != 0 {
                    return None;
                }
                let start = usize::from(head[0] & 15) * 4;
                if start < 20 {
                    return None;
                }
                let end = usize::from(u16_at(packet, 2)?);
                (addr::<4>(packet, 12)?, addr::<4>(packet, 16)?, head[9], start, end)
            }
            6 => {
                let end = 40 + usize::from(u16_at(packet, 4)?);
                (
                    addr::<16>(packet, 8)?,
                    addr::<16>(packet, 24)?,
                    *packet.get(6)?,
                    40,
                    end,
                )
            }
            _ => return None,
        };
        let inner = packet.get(start..end)?;
        let whole = end;
        let (kind, header, end) = match protocol {
            TCP => {
                let flags = inner.first_chunk::<20>()?[13];
                (Kind::Tcp(flags), usize::from(inner[12] >> 4) * 4, end)
            }
            UDP => (Kind::Udp, UDP_HEADER, start + usize::from(u16_at(inner, 4)?)),
            _ => return None,
        };
        let least = if protocol == TCP { 20 } else { UDP_HEADER };
        // What comes after the packet belongs to nobody.
        if header < least || start + header > end || end > whole {
            return None;
        }
        Some(Head {
            from: SocketAddr::new(from, u16_at(inner, 0)?),
            to: SocketAddr::new(to, u16_at(inner, 2)?),
            kind,
            start,
            data: (start + header, end),
        })
    }

    pub fn data<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.data.0..self.data.1]
    }

    /// Whether it asks for a new connection.
    pub fn opens(&self) -> bool {
        matches!(self.kind, Kind::Tcp(flags) if flags & (SYN | ACK | RST) == SYN)
    }

    /// Gives a TCP packet other addresses of the same family.
    pub fn readdress(&self, packet: &mut [u8], from: SocketAddr, to: SocketAddr) {
        let mut change = Change::default();
        let v4 = self.from.is_ipv4();
        let at = if v4 { 12 } else { 8 };
        match (from.ip(), to.ip()) {
            (IpAddr::V4(from), IpAddr::V4(to)) if v4 => {
                change.put(packet, at, &from.octets());
                change.put(packet, at + 4, &to.octets());
                change.apply(packet, 10);
            }
            (IpAddr::V6(from), IpAddr::V6(to)) if !v4 => {
                change.put(packet, at, &from.octets());
                change.put(packet, at + 16, &to.octets());
            }
            _ => unreachable!("addresses of another family"),
        }
        change.put(packet, self.start, &from.port().to_be_bytes());
        change.put(packet, self.start + 2, &to.port().to_be_bytes());
        change.apply(packet, self.start + 16);
    }

    /// Tells the sender of a TCP packet that there is no such connection.
    pub fn reset(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let Kind::Tcp(flags) = self.kind else { return None };
        if flags & RST != 0 {
            return None;
        }
        let number = |at: usize| Some(u32::from_be_bytes(*packet.get(self.start + at..)?.first_chunk()?));
        let (sequence, acknowledged, flags) = if flags & ACK != 0 {
            (number(8)?, 0, RST)
        } else {
            let length = self.data(packet).len() as u32 + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
            (0, number(4)?.wrapping_add(length), RST | ACK)
        };
        let mut tcp = [0; 20];
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        tcp[8..12].copy_from_slice(&acknowledged.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        let mut answer = Vec::new();
        write(&mut answer, TCP, self.to, self.from, &tcp, &[]);
        Some(answer)
    }
}

/// Appends a datagram as a whole packet. False if it is too long for one, or
/// the addresses do not go together.
pub fn write_udp(out: &mut Vec<u8>, from: SocketAddr, to: SocketAddr, data: &[u8]) -> bool {
    let Ok(length) = u16::try_from(UDP_HEADER + data.len()) else {
        return false;
    };
    if from.is_ipv4() != to.is_ipv4() || (from.is_ipv4() && length > u16::MAX - 20) {
        return false;
    }
    let mut udp = [0; UDP_HEADER];
    udp[4..6].copy_from_slice(&length.to_be_bytes());
    write(out, UDP, from, to, &udp, data);
    true
}

/// The ports and the checksum of `header` are still missing.
fn write(out: &mut Vec<u8>, protocol: u8, from: SocketAddr, to: SocketAddr, header: &[u8], data: &[u8]) {
    let length = (header.len() + data.len()) as u16;
    let ip = out.len();
    let mut sum = u32::from(protocol) + u32::from(length);
    match (from.ip(), to.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            // Not to be fragmented, which is also why it needs no number.
            out.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0]);
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
            out[ip + 2..ip + 4].copy_from_slice(&(20 + length).to_be_bytes());
            let check = !fold(add(0, &out[ip..]));
            out[ip + 10..ip + 12].copy_from_slice(&check.to_be_bytes());
            sum = add(sum, &out[ip + 12..]);
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            out.extend_from_slice(&[0x60, 0, 0, 0, 0, 0, protocol, 64]);
            out[ip + 4..ip + 6].copy_from_slice(&length.to_be_bytes());
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
            sum = add(sum, &out[ip + 8..]);
        }
        _ => unreachable!("addresses of two families"),
    }
    let start = out.len();
    out.extend_from_slice(header);
    out[start..start + 2].copy_from_slice(&from.port().to_be_bytes());
    out[start + 2..start + 4].copy_from_slice(&to.port().to_be_bytes());
    out.extend_from_slice(data);
    // For UDP, zero would mean that there is none.
    let check = match !fold(add(sum, &out[start..])) {
        0 if protocol == UDP => 0xffff,
        check => check,
    };
    let at = start + if protocol == TCP { 16 } else { 6 };
    out[at..at + 2].copy_from_slice(&check.to_be_bytes());
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn addr<const N: usize>(packet: &[u8], at: usize) -> Option<IpAddr>
where
    IpAddr: From<[u8; N]>,
{
    Some(IpAddr::from(*packet.get(at..)?.first_chunk::<N>()?))
}

/// Adds to the sum of RFC 1071. Packets are far too short for an overflow.
fn add(sum: u32, bytes: &[u8]) -> u32 {
    let (pairs, last) = bytes.as_chunks::<2>();
    let sum = pairs
        .iter()
        .fold(sum, |sum, &pair| sum + u32::from(u16::from_be_bytes(pair)));
    last.first().map_or(sum, |&byte| sum + (u32::from(byte) << 8))
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// What some bytes that changed do to a checksum over them (RFC 1624), so
/// that nobody has to read all of a packet again.
#[derive(Default)]
struct Change(u32);

impl Change {
    /// Everything here has an even length and place.
    fn put(&mut self, packet: &mut [u8], at: usize, new: &[u8]) {
        let old = &mut packet[at..at + new.len()];
        for pair in old.as_chunks::<2>().0 {
            self.0 += u32::from(!u16::from_be_bytes(*pair));
        }
        self.0 = add(self.0, new);
        old.copy_from_slice(new);
    }

    fn apply(&self, packet: &mut [u8], at: usize) {
        let old = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let new = !fold(u32::from(!old) + self.0);
        packet[at..at + 2].copy_from_slice(&new.to_be_bytes());
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// A TCP packet with a sequence number of 1000 that acknowledges 2000.
    pub fn tcp(from: SocketAddr, to: SocketAddr, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut header = [0; 20];
        header[4..8].copy_from_slice(&1000_u32.to_be_bytes());
        header[8..12].copy_from_slice(&2000_u32.to_be_bytes());
        header[12] = 5 << 4;
        header[13] = flags;
        let mut packet = Vec::new();
        write(&mut packet, TCP, from, to, &header, data);
        packet
    }

    pub const SYNCHRONIZE: u8 = SYN;
    pub const ACKNOWLEDGE: u8 = ACK;

    /// Whether whoever gets it finds all checksums right.
    pub fn is_intact(packet: &[u8]) -> bool {
        let head = Head::read(packet).unwrap();
        let v4 = head.from.is_ipv4();
        let protocol = if head.kind == Kind::Udp { UDP } else { TCP };
        let inner = &packet[head.start..head.data.1];
        let addresses = if v4 { &packet[12..20] } else { &packet[8..40] };
        let sum = add(add(u32::from(protocol) + inner.len() as u32, addresses), inner);
        fold(sum) == 0xffff && (!v4 || fold(add(0, &packet[..20])) == 0xffff)
    }

    const V4: [&str; 2] = ["198.18.0.1:50000", "203.0.113.7:443"];
    const V6: [&str; 2] = ["[fd00::1]:50000", "[2001:db8::7]:443"];

    #[test]
    fn a_datagram_can_be_read_again() {
        for [from, to] in [V4, V6] {
            let (from, to) = (at(from), at(to));
            for data in [&b""[..], b"odd", b"even", &[0xff; 8192]] {
                let mut packet = b"before".to_vec();
                assert!(write_udp(&mut packet, from, to, data));
                let packet = &packet[6..];
                assert!(is_intact(packet));
                let head = Head::read(packet).unwrap();
                assert_eq!((head.from, head.to, head.kind), (from, to, Kind::Udp));
                assert_eq!(head.data(packet), data);
                assert!(!head.opens() && head.reset(packet).is_none());
                // Padding after it does not count.
                let padded = [packet, b"padding"].concat();
                assert_eq!(Head::read(&padded).unwrap().data(&padded), data);
            }
        }
    }

    #[test]
    fn a_known_packet_has_the_known_checksums() {
        // The example of RFC 1071, and a packet whose checksums come from
        // another program.
        assert_eq!(fold(add(0, &[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7])), 0xddf2);
        let mut packet = Vec::new();
        assert!(write_udp(&mut packet, at("10.0.0.1:1000"), at("10.0.0.2:53"), b"abc"));
        assert_eq!(packet[10..12], [0x26, 0xcc]);
        assert_eq!(packet[26..28], [0x23, 0x56]);
    }

    #[test]
    fn a_datagram_too_long_or_of_two_families_is_refused() {
        let mut out = Vec::new();
        for (from, to, most) in [(V4[0], V4[1], 65_507), (V6[0], V6[1], 65_527)] {
            assert!(!write_udp(&mut out, at(from), at(to), &vec![0; most + 1]));
            assert!(out.is_empty());
            assert!(write_udp(&mut out, at(from), at(to), &vec![0; most]));
            assert!(is_intact(&out));
            out.clear();
        }
        assert!(!write_udp(&mut out, at(V4[0]), at(V6[1]), b"x"));
        assert!(out.is_empty());
    }

    #[test]
    fn new_addresses_keep_the_checksums_right() {
        for ([from, to], [new_from, new_to]) in [
            (V4, ["198.18.0.2:1025", "198.18.0.1:41000"]),
            (V4, ["255.255.255.255:65535", "0.0.0.0:0"]),
            (V6, ["[fd00::2]:1025", "[fd00::1]:41000"]),
            (V6, ["[ffff::ffff]:65535", "[::]:0"]),
        ] {
            for data in [&b""[..], b"odd", &[0; 1400], &[0xff; 65_000]] {
                let original = tcp(at(from), at(to), ACK, data);
                assert!(is_intact(&original));
                let mut packet = original.clone();
                let head = Head::read(&packet).unwrap();
                head.readdress(&mut packet, at(new_from), at(new_to));
                assert!(is_intact(&packet), "{new_from} {}", data.len());
                let new = Head::read(&packet).unwrap();
                assert_eq!((new.from, new.to), (at(new_from), at(new_to)));
                assert_eq!(new.data(&packet), data);
                new.readdress(&mut packet, at(from), at(to));
                assert_eq!(packet, original);
            }
        }
    }

    #[test]
    fn a_reset_fits_the_packet_it_answers() {
        for [from, to] in [V4, V6] {
            let (from, to) = (at(from), at(to));
            for (flags, data, expected) in [
                (SYN, &b""[..], (0, 1001, RST | ACK)),
                (SYN | FIN, b"abc", (0, 1005, RST | ACK)),
                (ACK, b"abc", (2000, 0, RST)),
                (ACK | FIN, b"", (2000, 0, RST)),
            ] {
                let packet = tcp(from, to, flags, data);
                let answer = Head::read(&packet).unwrap().reset(&packet).unwrap();
                assert!(is_intact(&answer));
                let head = Head::read(&answer).unwrap();
                assert_eq!((head.from, head.to, head.kind), (to, from, Kind::Tcp(expected.2)));
                let number = |at: usize| u32::from_be_bytes(*answer[head.start + at..].first_chunk().unwrap());
                assert_eq!((number(4), number(8)), (expected.0, expected.1));
                // Two of them would never stop.
                assert!(head.reset(&answer).is_none());
            }
        }
    }

    #[test]
    fn only_the_first_packet_of_a_connection_opens_it() {
        for (flags, opens) in [
            (SYN, true),
            // With congestion notification.
            (SYN | 0xc0, true),
            (SYN | ACK, false),
            (SYN | RST, false),
            (ACK, false),
            (FIN | ACK, false),
        ] {
            let packet = tcp(at(V4[0]), at(V4[1]), flags, b"");
            assert_eq!(Head::read(&packet).unwrap().opens(), opens, "{flags}");
        }
    }

    #[test]
    fn what_is_not_whole_is_refused() {
        for [from, to] in [V4, V6] {
            let mut udp = Vec::new();
            write_udp(&mut udp, at(from), at(to), b"data");
            for packet in [udp, tcp(at(from), at(to), SYN, b"data")] {
                assert!(Head::read(&packet).is_some());
                for end in 0..packet.len() {
                    assert_eq!(Head::read(&packet[..end]), None, "{end}");
                }
            }
        }
        let udp = {
            let mut udp = Vec::new();
            write_udp(&mut udp, at(V4[0]), at(V4[1]), b"data");
            udp
        };
        let changed = |at: usize, to: u8| {
            let mut packet = udp.clone();
            packet[at] = to;
            Head::read(&packet)
        };
        assert_eq!(changed(6, 0x20), None, "the first fragment");
        assert_eq!(changed(7, 1), None, "another fragment");
        assert!(changed(6, 0).is_some(), "it may be fragmented, but was not");
        assert_eq!(changed(9, 1), None, "ping");
        assert_eq!(changed(0, 0x44), None, "a header too short");
        assert_eq!(changed(0, 0x4f), None, "a header longer than the packet");
        assert_eq!(changed(0, 0x55), None, "neither IPv4 nor IPv6");
        assert_eq!(changed(25, 7), None, "a datagram shorter than its header");
        assert_eq!(changed(25, 13), None, "a datagram longer than the packet");
        for udp in [V4, V6].map(|[from, to]| {
            let mut udp = Vec::new();
            write_udp(&mut udp, at(from), at(to), b"data");
            udp
        }) {
            // The low byte of the length of a datagram of 12 bytes.
            let length = udp.len() - 12 + 5;
            let mut packet = [&udp[..], b"padding"].concat();
            assert_eq!(Head::read(&packet).unwrap().data(&packet), b"data");
            packet[length] += 1;
            assert_eq!(Head::read(&packet), None, "a datagram that goes on in the padding");
        }
        let mut packet = tcp(at(V4[0]), at(V4[1]), SYN, b"");
        packet[32] = 4 << 4;
        assert_eq!(Head::read(&packet), None, "a TCP header too short");
        packet[32] = 6 << 4;
        assert_eq!(Head::read(&packet), None, "a TCP header longer than the packet");
    }
}
