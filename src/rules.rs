//! Lists of destinations: names, networks and ports. The server refuses or
//! proxies by them, the client also decides what to send around the server.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::net;

/// A list of destination rules: domains (each also matches its subdomains),
/// single names, parts of names, IP addresses and CIDR ranges, ports and port
/// ranges, and the `bittorrent` protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    domains: HashSet<String>,
    /// Without their subdomains.
    names: HashSet<String>,
    keywords: Vec<String>,
    nets_v4: Nets<u32>,
    nets_v6: Nets<u128>,
    ports: Vec<(u16, u16)>,
    pub bittorrent: bool,
}

/// The first and last address of each network. Of two CIDR ranges that
/// overlap, one contains the other, so only the wider one is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Nets<T>(BTreeMap<T, T>);

impl<T: Copy + Ord> Nets<T> {
    fn insert(&mut self, first: T, last: T) {
        // One that has both ends has all between them, but two may not.
        if self.find(first).is_some_and(|(_, end)| last <= end) {
            return;
        }
        while let Some((&inside, _)) = self.0.range(first..=last).next() {
            self.0.remove(&inside);
        }
        self.0.insert(first, last);
    }

    fn find(&self, ip: T) -> Option<(T, T)> {
        let (&first, &last) = self.0.range(..=ip).next_back()?;
        (ip <= last).then_some((first, last))
    }
}

/// The rule that is about a destination. Shows as it could be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit<'a> {
    Domain(&'a str),
    Name(&'a str),
    Keyword(&'a str),
    Net(IpAddr, u32),
    Ports(u16, u16),
}

impl fmt::Display for Hit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Hit::Domain(name) => write!(f, "{name}"),
            Hit::Name(name) => write!(f, "full:{name}"),
            Hit::Keyword(word) => write!(f, "keyword:{word}"),
            Hit::Net(ip, 32) if ip.is_ipv4() => write!(f, "{ip}"),
            Hit::Net(ip, 128) => write!(f, "{ip}"),
            Hit::Net(ip, len) => write!(f, "{ip}/{len}"),
            Hit::Ports(a, b) if a == b => write!(f, "port:{a}"),
            Hit::Ports(a, b) => write!(f, "port:{a}-{b}"),
        }
    }
}

fn is_bittorrent(rule: &str) -> bool {
    rule.trim().eq_ignore_ascii_case("bittorrent")
}

fn is_name(name: &str) -> bool {
    let label = |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    name.split('.').all(label)
}

impl Rules {
    /// `what` names the setting in error messages.
    pub fn parse(list: &[String], what: &str, allow_bittorrent: bool) -> Result<Self, String> {
        let mut rules = Rules::default();
        for item in list {
            if allow_bittorrent && is_bittorrent(item) {
                rules.bittorrent = true;
            } else {
                rules.add(item).map_err(|why| format!("{what}: `{item}` {why}"))?;
            }
        }
        Ok(rules)
    }

    /// Adds any rule but `bittorrent`. The error is what is wrong with it.
    pub fn add(&mut self, item: &str) -> Result<(), &'static str> {
        let s = item.trim().to_ascii_lowercase();
        if is_bittorrent(&s) {
            return Err("is not supported here");
        }
        if let Some(p) = s.strip_prefix("port:") {
            let range = match p.split_once('-') {
                Some((a, b)) => a.parse().ok().zip(b.parse().ok()),
                None => p.parse().ok().map(|a| (a, a)),
            };
            match range {
                Some((a, b)) if a <= b && a > 0 => self.ports.push((a, b)),
                _ => return Err("is not port:N or port:N-M"),
            }
        } else if let Some(name) = s.strip_prefix("full:") {
            let name = name.trim_end_matches('.');
            if !is_name(name) {
                return Err("is not full: and a name");
            }
            self.names.insert(name.to_owned());
        } else if let Some(word) = s.strip_prefix("keyword:") {
            if word.is_empty() || !is_name(word.trim_matches('.')) {
                return Err("is not keyword: and a part of a name");
            }
            self.keywords.push(word.to_owned());
        } else if let Some((ip, len)) = s.split_once('/') {
            let ip: IpAddr = ip.parse().map_err(|_| "is not an IP range")?;
            let len: u8 = len.parse().map_err(|_| "has a bad prefix length")?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if len > max {
                return Err("has a bad prefix length");
            }
            self.push_net(as_ipv4_net(ip, len));
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            self.push_net(as_ipv4_net(ip, if ip.is_ipv4() { 32 } else { 128 }));
        } else {
            let d = s.strip_prefix("domain:").unwrap_or(&s);
            let d = d.strip_prefix("*.").unwrap_or(d).trim_end_matches('.');
            if !is_name(d) {
                return Err("is not a domain, full:NAME, keyword:PART, IP, CIDR range or port:N");
            }
            self.domains.insert(d.to_owned());
        }
        Ok(())
    }

    fn push_net(&mut self, (ip, len): (IpAddr, u8)) {
        let len = u32::from(len);
        match ip {
            IpAddr::V4(n) => {
                let hosts = u32::MAX.checked_shr(len).unwrap_or(0);
                self.nets_v4.insert(u32::from(n) & !hosts, u32::from(n) | hosts);
            }
            IpAddr::V6(n) => {
                let hosts = u128::MAX.checked_shr(len).unwrap_or(0);
                self.nets_v6.insert(u128::from(n) & !hosts, u128::from(n) | hosts);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn domain_hit(&self, host: &str) -> bool {
        self.domain(host).is_some()
    }

    pub fn domain(&self, host: &str) -> Option<Hit<'_>> {
        if self.domains.is_empty() && self.names.is_empty() && self.keywords.is_empty() {
            return None;
        }
        let host = host.trim_end_matches('.');
        let lower: std::borrow::Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(host.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(host)
        };
        let mut suffix = lower.as_ref();
        if let Some(name) = self.names.get(suffix) {
            return Some(Hit::Name(name));
        }
        if let Some(word) = self.keywords.iter().find(|word| suffix.contains(*word)) {
            return Some(Hit::Keyword(word));
        }
        loop {
            if let Some(name) = self.domains.get(suffix) {
                return Some(Hit::Domain(name));
            }
            // '.' is ASCII 0x2e, so splitting at it is always on a UTF-8 char boundary.
            suffix = suffix.split_once('.')?.1;
        }
    }

    fn ip_v4(&self, a: Ipv4Addr) -> Option<Hit<'_>> {
        let (first, last) = self.nets_v4.find(a.into())?;
        Some(Hit::Net(Ipv4Addr::from(first).into(), (first ^ last).leading_zeros()))
    }

    pub fn ip_hit(&self, ip: IpAddr) -> bool {
        self.ip(ip).is_some()
    }

    pub fn ip(&self, ip: IpAddr) -> Option<Hit<'_>> {
        // An IPv4-mapped IPv6 address is the IPv4 address. Also check IPv4
        // addresses embedded in NAT64 / 6to4 / SIIT / ISATAP / IPv4-compatible
        // transition addresses so they cannot bypass IPv4 block/proxy rules.
        match ip.to_canonical() {
            IpAddr::V4(a) => self.ip_v4(a),
            IpAddr::V6(a) => {
                if let Some((first, last)) = self.nets_v6.find(a.into()) {
                    return Some(Hit::Net(Ipv6Addr::from(first).into(), (first ^ last).leading_zeros()));
                }
                if self.nets_v4 == Nets::default() {
                    return None;
                }
                let embedded = net::embedded_v4s(a);
                embedded.as_slice().iter().find_map(|&v4| self.ip_v4(v4))
            }
        }
    }

    pub fn port_hit(&self, port: u16) -> bool {
        self.port(port).is_some()
    }

    pub fn port(&self, port: u16) -> Option<Hit<'_>> {
        let hit = |&&(a, b): &&(u16, u16)| (a..=b).contains(&port);
        self.ports.iter().find(hit).map(|&(a, b)| Hit::Ports(a, b))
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
    fn a_hit_shows_the_rule() {
        let r = rules(&[
            "*.Example.com",
            "full:www.test",
            "keyword:track",
            "10.1.2.3/8",
            "192.0.2.7",
            "2001:db8::/32",
            "::1",
            "0.0.0.0/0",
            "port:25",
            "port:6881-6889",
        ]);
        let shown = |hit: Option<Hit>| hit.map(|hit| hit.to_string()).unwrap_or_default();
        for (host, rule) in [
            ("a.b.example.com", "example.com"),
            ("WWW.test.", "full:www.test"),
            ("x.tracker.org", "keyword:track"),
            ("example.org", ""),
        ] {
            assert_eq!(shown(r.domain(host)), rule);
        }
        for (port, rule) in [(25, "port:25"), (6885, "port:6881-6889"), (443, "")] {
            assert_eq!(shown(r.port(port)), rule);
        }
        let ip = |r: &Rules, ip: &str| shown(r.ip(ip.parse().unwrap()));
        // The wider one is all that is kept.
        assert_eq!(ip(&r, "10.9.9.9"), "0.0.0.0/0");
        assert_eq!(ip(&r, "2001:db8::5"), "2001:db8::/32");
        assert_eq!(ip(&r, "::1"), "::1");
        assert_eq!(ip(&r, "2001:db9::5"), "");
        let r = rules(&["10.1.2.3/8", "192.0.2.7", "::/0"]);
        assert_eq!(ip(&r, "10.9.9.9"), "10.0.0.0/8");
        assert_eq!(ip(&r, "::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(ip(&r, "192.0.2.8"), "");
        assert_eq!(ip(&r, "2001:db9::5"), "::/0");
        let r = rules(&["192.0.2.7"]);
        assert_eq!(ip(&r, "64:ff9b::192.0.2.7"), "192.0.2.7");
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

    #[test]
    fn exact_names_and_parts_of_names() {
        let r = rules(&[
            "full:www.example.com",
            "domain:example.net",
            "keyword:Tracker",
            "keyword:ads.",
        ]);
        assert!(r.domain_hit("www.example.com") && r.domain_hit("WWW.Example.com."));
        assert!(!r.domain_hit("a.www.example.com") && !r.domain_hit("example.com"));
        assert!(r.domain_hit("example.net") && r.domain_hit("a.example.net") && !r.domain_hit("anexample.net"));
        assert!(r.domain_hit("mytracker7.test") && r.domain_hit("a.TRACKER") && r.domain_hit("ads.test"));
        assert!(!r.domain_hit("track.er") && !r.domain_hit("ads"));
        for name in [
            "full:",
            "full:*.a.test",
            "keyword:",
            "keyword:a b",
            "domain:",
            "regexp:a.*",
            "full:1.2.3.4/8",
        ] {
            assert!(Rules::parse(&[name.to_string()], "block", true).is_err(), "{name}");
        }
        assert!(!r.is_empty() && !rules(&["full:a.test"]).is_empty() && !rules(&["keyword:a"]).is_empty());
    }

    /// Ranges inside of others change nothing, in whichever order they come.
    #[test]
    fn networks_match_like_each_of_them_alone() {
        let list = [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.3",
            "192.0.2.128/25",
            "192.0.2.0/24",
            "0.0.0.0/32",
            "255.255.255.255",
        ];
        let one_by_one: Vec<Rules> = list.iter().map(|rule| rules(&[rule])).collect();
        let mut reversed = list;
        reversed.reverse();
        assert_eq!(rules(&list), rules(&reversed));
        for ip in [
            "0.0.0.0",
            "0.0.0.1",
            "9.255.255.255",
            "10.0.0.0",
            "10.1.2.3",
            "10.1.2.4",
            "10.255.255.255",
            "11.0.0.0",
            "192.0.1.255",
            "192.0.2.0",
            "192.0.2.127",
            "192.0.2.255",
            "192.0.3.0",
            "255.255.255.254",
            "255.255.255.255",
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(
                rules(&list).ip_hit(ip),
                one_by_one.iter().any(|rule| rule.ip_hit(ip)),
                "{ip}"
            );
        }
        let v6 = rules(&["2001:db8:1::/48", "2001:db8::/32", "::1", "ffff::/16"]);
        for (ip, hit) in [
            ("2001:db8:ffff::1", true),
            ("2001:db9::", false),
            ("::1", true),
            ("::2", false),
            ("ffff::1", true),
        ] {
            assert_eq!(v6.ip_hit(ip.parse().unwrap()), hit, "{ip}");
        }
    }

    #[test]
    fn a_network_counts_even_if_smaller_ones_hold_both_its_ends() {
        let r = rules(&["10.0.0.0/24", "10.0.255.0/24", "10.0.0.0/16"]);
        assert!(r.ip_hit("10.0.7.7".parse().unwrap()));
        let r = rules(&["::/8", "ff00::/8", "::/0"]);
        assert!(r.ip_hit("2001:db8::1".parse().unwrap()));
    }

    /// Lists of all networks of a country or of advertisers are that long.
    #[test]
    fn long_lists_are_quick() {
        let list: Vec<String> = (0..50_000_u32)
            .flat_map(|i| {
                [
                    format!("{}/24", std::net::Ipv4Addr::from(i << 9)),
                    format!("host{i}.test"),
                ]
            })
            .collect();
        let r = Rules::parse(&list, "block", true).unwrap();
        let started = std::time::Instant::now();
        for i in 0..50_000_u32 {
            assert!(r.ip_hit(std::net::Ipv4Addr::from((i << 9) + 7).into()));
            assert!(!r.ip_hit(std::net::Ipv4Addr::from((i << 9) + 256).into()));
            assert!(r.domain_hit(&format!("www.host{i}.test")) && !r.domain_hit(&format!("host{i}")));
        }
        let each = started.elapsed() / 200_000;
        assert!(each < std::time::Duration::from_micros(20), "{each:?} for each");
    }
}
