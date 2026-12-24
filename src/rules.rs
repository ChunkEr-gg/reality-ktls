//! Lists of destinations: names, networks and ports. The server refuses or
//! proxies by them, the client also decides what to send around the server.

use std::collections::HashSet;
use std::net::IpAddr;

use crate::net;

/// A list of destination rules: domains (each also matches its subdomains),
/// IP addresses and CIDR ranges, ports and port ranges, and the `bittorrent`
/// protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    domains: HashSet<String>,
    /// Pre-masked `(network & mask, mask)` pairs for fast IP matching.
    nets_v4: Vec<(u32, u32)>,
    nets_v6: Vec<(u128, u128)>,
    ports: Vec<(u16, u16)>,
    pub bittorrent: bool,
}

impl Rules {
    /// `what` names the setting in error messages.
    pub fn parse(list: &[String], what: &str, allow_bittorrent: bool) -> Result<Self, String> {
        let mut r = Rules::default();
        for item in list {
            let bad = |why: &str| format!("{what}: `{item}` {why}");
            let s = item.trim().to_ascii_lowercase();
            if s == "bittorrent" {
                if !allow_bittorrent {
                    return Err(bad("is not supported here"));
                }
                r.bittorrent = true;
            } else if let Some(p) = s.strip_prefix("port:") {
                let range = match p.split_once('-') {
                    Some((a, b)) => a.parse().ok().zip(b.parse().ok()),
                    None => p.parse().ok().map(|a| (a, a)),
                };
                match range {
                    Some((a, b)) if a <= b && a > 0 => r.ports.push((a, b)),
                    _ => return Err(bad("is not port:N or port:N-M")),
                }
            } else if let Some((ip, len)) = s.split_once('/') {
                let ip: IpAddr = ip.parse().map_err(|_| bad("is not an IP range"))?;
                let len: u8 = len.parse().map_err(|_| bad("has a bad prefix length"))?;
                let max = if ip.is_ipv4() { 32 } else { 128 };
                if len > max {
                    return Err(bad("has a bad prefix length"));
                }
                r.push_net(as_ipv4_net(ip, len));
            } else if let Ok(ip) = s.parse::<IpAddr>() {
                r.push_net(as_ipv4_net(ip, if ip.is_ipv4() { 32 } else { 128 }));
            } else {
                let d = s.strip_prefix("*.").unwrap_or(&s).trim_end_matches('.');
                let ok = !d.is_empty()
                    && d.split('.').all(|l| {
                        !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    });
                if !ok {
                    return Err(bad("is not a domain, IP, CIDR range, port:N or bittorrent"));
                }
                r.domains.insert(d.to_owned());
            }
        }
        Ok(r)
    }

    fn push_net(&mut self, (ip, len): (IpAddr, u8)) {
        match ip {
            IpAddr::V4(n) => {
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
                self.nets_v4.push((u32::from(n) & mask, mask));
            }
            IpAddr::V6(n) => {
                let mask = if len == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(len))
                };
                self.nets_v6.push((u128::from(n) & mask, mask));
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.nets_v4.is_empty()
            && self.nets_v6.is_empty()
            && self.ports.is_empty()
            && !self.bittorrent
    }

    pub fn domain_hit(&self, host: &str) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        let host = host.trim_end_matches('.');
        let lower: std::borrow::Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(host.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(host)
        };
        let mut suffix = lower.as_ref();
        loop {
            if self.domains.contains(suffix) {
                return true;
            }
            // '.' is ASCII 0x2e, so splitting at it is always on a UTF-8 char boundary.
            match suffix.split_once('.') {
                Some((_, rest)) => suffix = rest,
                None => return false,
            }
        }
    }

    fn ip_hit_v4(&self, a: std::net::Ipv4Addr) -> bool {
        let bits = u32::from(a);
        self.nets_v4.iter().any(|&(net, mask)| bits & mask == net)
    }

    pub fn ip_hit(&self, ip: IpAddr) -> bool {
        // An IPv4-mapped IPv6 address is the IPv4 address. Also check IPv4
        // addresses embedded in NAT64 / 6to4 / SIIT / ISATAP / IPv4-compatible
        // transition addresses so they cannot bypass IPv4 block/proxy rules.
        match ip.to_canonical() {
            IpAddr::V4(a) => self.ip_hit_v4(a),
            IpAddr::V6(a) => {
                let bits = u128::from(a);
                self.nets_v6.iter().any(|&(net, mask)| bits & mask == net)
                    || (!self.nets_v4.is_empty()
                        && net::embedded_v4s(a).as_slice().iter().any(|&v4| self.ip_hit_v4(v4)))
            }
        }
    }

    pub fn port_hit(&self, port: u16) -> bool {
        self.ports.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }
}

/// A rule written within ::ffff:0:0/96 is the equivalent IPv4 rule; any other
/// rule is kept as written.
fn as_ipv4_net(ip: IpAddr, len: u8) -> (IpAddr, u8) {
    match ip {
        IpAddr::V6(v6) if len >= 96 => match v6.to_ipv4_mapped() {
            Some(v4) => (IpAddr::V4(v4), len - 96),
            None => (ip, len),
        },
        _ => (ip, len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(list: &[&str]) -> Rules {
        Rules::parse(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>(), "block", true).unwrap()
    }

    #[test]
    fn rules_parse_and_match() {
        let r = rules(&[
            "example.com",
            "*.ads.test",
            "10.1.0.0/16",
            "2001:db8::/32",
            "203.0.113.9",
            "port:25",
            "port:6881-6889",
            "BitTorrent",
        ]);
        assert!(r.domain_hit("example.com") && r.domain_hit("a.b.EXAMPLE.com.") && !r.domain_hit("notexample.com"));
        assert!(r.domain_hit("ads.test") && r.domain_hit("x.ads.test"));
        assert!(r.ip_hit("10.1.200.3".parse().unwrap()) && !r.ip_hit("10.2.0.1".parse().unwrap()));
        assert!(
            r.ip_hit("::ffff:10.1.0.1".parse().unwrap()),
            "mapped IPv4 matches the IPv4 range"
        );
        assert!(
            r.ip_hit("64:ff9b::10.1.0.1".parse().unwrap()),
            "NAT64 IPv4 matches the IPv4 range"
        );
        assert!(
            r.ip_hit("2002:0a01:0001::1".parse().unwrap()),
            "6to4 IPv4 matches the IPv4 range"
        );
        assert!(r.ip_hit("2001:db8:1::5".parse().unwrap()) && r.ip_hit("203.0.113.9".parse().unwrap()));
        assert!(r.port_hit(25) && r.port_hit(6885) && !r.port_hit(443));
        assert!(r.bittorrent);
        assert!(rules(&["0.0.0.0/0"]).ip_hit("8.8.8.8".parse().unwrap()));
        for bad in ["port:0", "port:9-1", "1.2.3.0/33", "a..b", "exa mple.com", "port:x"] {
            assert!(Rules::parse(&[bad.to_string()], "block", true).is_err(), "{bad}");
        }
        assert!(Rules::parse(&["bittorrent".to_string()], "via_proxy", false).is_err());
    }

    /// A destination name is the client's: multi-byte characters must not
    /// make suffix matching slice a character in half.
    #[test]
    fn unicode_names_never_panic_the_matcher() {
        let r = rules(&["example.com", "a.b"]);
        for host in [
            "ééééééééééé.com",
            "xé.b",
            "é",
            "日本語.example.com",
            "日本語example.com",
        ] {
            let _ = r.domain_hit(host);
        }
        assert!(r.domain_hit("日本語.example.com"));
        assert!(!r.domain_hit("日本語example.com"));
    }

    /// A rule in IPv4-mapped form catches the plain IPv4 destination, and a
    /// plain IPv4 rule the mapped one.
    #[test]
    fn mapped_and_plain_ipv4_rules_match_both_forms() {
        let mapped = rules(&["::ffff:198.51.100.0/120"]);
        assert!(mapped.ip_hit("198.51.100.7".parse().unwrap()));
        assert!(mapped.ip_hit("::ffff:198.51.100.7".parse().unwrap()));
        let plain = rules(&["198.51.100.7"]);
        assert!(plain.ip_hit("::ffff:198.51.100.7".parse().unwrap()));
        assert!(!plain.ip_hit("198.51.100.8".parse().unwrap()));
        assert!(!mapped.ip_hit("2001:db8::1".parse().unwrap()));
        // Ordinary IPv6 rules stay IPv6: a catch-all does not take IPv4.
        let any6 = rules(&["::/0"]);
        assert!(any6.ip_hit("2001:db8::1".parse().unwrap()));
        assert!(!any6.ip_hit("1.1.1.1".parse().unwrap()));
        assert!(!any6.ip_hit("::ffff:1.1.1.1".parse().unwrap()));
        let all_mapped = rules(&["::ffff:0:0/96"]);
        assert!(all_mapped.ip_hit("1.1.1.1".parse().unwrap()));
        assert!(!all_mapped.ip_hit("2001:db8::1".parse().unwrap()));
    }
}
