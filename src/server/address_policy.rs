//! The private-destination filter (`network.blockPrivate`).
//!
//! A public proxy must not become a way into the host's own loopback, the
//! provider's metadata service, or the LAN behind it. With `blockPrivate` on
//! (the default), every client-requested destination of both listeners is
//! checked after resolution: blocked addresses are dropped, and a destination
//! left with none is refused. Operator-configured targets (the REALITY cover,
//! the ktls fallback) are not filtered. Ported from vless-ktls.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns true for addresses a public proxy must not reach: loopback,
/// RFC 1918, link-local, CGNAT, multicast, reserved, unique-local IPv6, and
/// IPv6 forms that embed such an IPv4 address.
#[must_use]
pub fn is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    let s = ip.segments();
    // ::/96 (IPv4-compatible) and 64:ff9b::/96 (NAT64) embed an IPv4 address.
    if s[..6] == [0; 6] || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        if is_blocked_v4(v4) {
            return true;
        }
    }
    // 2002::/16 (6to4) embeds an IPv4 address in bits 16..48.
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        if is_blocked_v4(v4) {
            return true;
        }
    }
    // reality-ktls: ::ffff:0:a.b.c.d (IPv4-translated) and Teredo
    // (2001::/32, client IPv4 stored inverted in the last 32 bits).
    let embedded = match s {
        [0, 0, 0, 0, 0xffff, 0, ..] => Some([s[6], s[7]]),
        [0x2001, 0, ..] => Some([!s[6], !s[7]]),
        _ => None,
    };
    if let Some([hi, lo]) = embedded
        && is_blocked_v4(Ipv4Addr::new(
            (hi >> 8) as u8,
            hi as u8,
            (lo >> 8) as u8,
            lo as u8,
        ))
    {
        return true;
    }
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0], s[1], s[2]) == (0x64, 0xff9b, 1) // 64:ff9b:1::/48 local-use NAT64
        || (s[0], s[1], s[2]) == (0x2001, 2, 0) // 2001:2::/48 benchmarking
        || (s[0], s[1]) == (0x2001, 0xdb8) // 2001:db8::/32 documentation
        || (s[0] == 0x3fff && s[1] < 0x1000) // 3fff::/20 documentation
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
}

#[cfg(test)]
mod tests {
    use super::is_blocked;

    fn b(s: &str) -> bool {
        is_blocked(s.parse().unwrap())
    }

    #[test]
    fn blocks_private_ranges() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "240.0.0.1",
            "198.18.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::a00:1",
            "2002:c0a8:101::1",
            "::ffff:0:7f00:1",
            "2001:0:4136:e378:8000:63bf:f5ff:fffe", // Teredo, client 10.0.0.1
            "64:ff9b:1::1",
            "2001:2::1",
            "2001:db8::1",
            "3fff::1",
        ] {
            assert!(b(s), "{s} should be blocked");
        }
    }

    #[test]
    fn allows_public_addresses() {
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(!b(s), "{s} should be allowed");
        }
    }
}
