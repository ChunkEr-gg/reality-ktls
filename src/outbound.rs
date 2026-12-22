//! Where an authenticated user's destination goes: refused, direct, or through
//! the configured SOCKS5 proxy, and the address family it is reached over.
//!
//! Every destination dial and UDP resolution goes through [`Outbound`], so the
//! address policy (`allow_private_destinations`, the server's own addresses),
//! the block list and the proxy rules cannot be bypassed by one call site.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::dns::{Family, Resolver};
use crate::net::{self, LocalAddrs};
use crate::session::vless::Address;

const HE_DELAY: Duration = Duration::from_millis(250);

/// Which address families destinations are reached over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpPolicy {
    /// The resolver's order, raced Happy-Eyeballs style.
    Auto,
    PreferV4,
    PreferV6,
    V4Only,
    V6Only,
}

impl IpPolicy {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "auto" => IpPolicy::Auto,
            "prefer_ipv4" => IpPolicy::PreferV4,
            "prefer_ipv6" => IpPolicy::PreferV6,
            "ipv4_only" => IpPolicy::V4Only,
            "ipv6_only" => IpPolicy::V6Only,
            _ => return None,
        })
    }

    /// Filters and orders `addrs`; the relative order within a family is kept.
    pub fn apply(self, mut addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        match self {
            IpPolicy::Auto => {}
            IpPolicy::V4Only | IpPolicy::V6Only => addrs.retain(|addr| self.allows_family(addr.ip())),
            IpPolicy::PreferV4 => addrs.sort_by_key(|a| a.ip().to_canonical().is_ipv6()),
            IpPolicy::PreferV6 => addrs.sort_by_key(|a| a.ip().to_canonical().is_ipv4()),
        }
        addrs
    }

    /// The one family whose addresses are of use, if it is one.
    fn only(self) -> Option<Family> {
        match self {
            IpPolicy::V4Only => Some(Family::V4),
            IpPolicy::V6Only => Some(Family::V6),
            _ => None,
        }
    }

    fn allows_family(self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match self {
            IpPolicy::V4Only => ip.is_ipv4(),
            IpPolicy::V6Only => ip.is_ipv6(),
            _ => true,
        }
    }
}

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

    fn domain_hit(&self, host: &str) -> bool {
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

    fn ip_hit(&self, ip: IpAddr) -> bool {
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

    fn port_hit(&self, port: u16) -> bool {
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

/// An upstream SOCKS5 proxy (RFC 1928), optionally with username/password
/// authentication (RFC 1929). It carries TCP only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    /// `host:port`. Operator-chosen, so it may be a loopback address.
    pub addr: String,
    pub auth: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundConfig {
    pub ip: IpPolicy,
    pub connect_timeout: Duration,
    pub allow_private: bool,
    pub monitor: Option<SocketAddr>,
    pub block: Rules,
    pub proxy: Option<Proxy>,
    /// Empty with a proxy set: everything goes through it.
    pub via_proxy: Rules,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        OutboundConfig {
            ip: IpPolicy::Auto,
            connect_timeout: Duration::from_secs(10),
            allow_private: false,
            monitor: None,
            block: Rules::default(),
            proxy: None,
            via_proxy: Rules::default(),
        }
    }
}

fn blocked(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

enum Plan {
    Direct(Vec<SocketAddr>),
    /// The permitted addresses the proxy may be asked for, in order.
    Proxy(Vec<SocketAddr>),
}

pub struct Outbound {
    cfg: OutboundConfig,
    resolver: Arc<Resolver>,
}

impl Outbound {
    pub fn new(cfg: OutboundConfig, resolver: Arc<Resolver>) -> Self {
        Outbound { cfg, resolver }
    }

    pub fn resolver(&self) -> &Arc<Resolver> {
        &self.resolver
    }

    /// Whether BitTorrent traffic is to be recognised and refused.
    pub fn block_bittorrent(&self) -> bool {
        self.cfg.block.bittorrent
    }

    /// Permitted addresses for `host:port`, in the order to try them. Domain
    /// and port rules are checked before any DNS query is sent.
    async fn resolve(
        &self,
        host: &str,
        port: u16,
        local: &LocalAddrs,
        monitor: Option<SocketAddr>,
    ) -> io::Result<Vec<SocketAddr>> {
        let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        let literal = bare.parse::<IpAddr>().ok();
        if self.cfg.block.port_hit(port) || (literal.is_none() && self.cfg.block.domain_hit(bare)) {
            return Err(blocked("blocked by rule"));
        }
        let all: Vec<SocketAddr> = match literal {
            Some(ip) => vec![SocketAddr::new(ip.to_canonical(), port)],
            None => self
                .resolver
                .lookup(bare, self.cfg.ip.only())
                .await?
                .iter()
                .map(|ip| SocketAddr::new(ip.to_canonical(), port))
                .collect(),
        };
        let mut ruled_out = false;
        let ok: Vec<SocketAddr> = all
            .into_iter()
            .filter(|a| {
                let hit =
                    self.cfg.block.ip_hit(a.ip()) || monitor.is_some_and(|monitor| net::targets_monitor(*a, monitor));
                ruled_out |= hit;
                !hit && !net::is_blocked(a.ip(), self.cfg.allow_private, local)
            })
            .collect();
        let ok = self.cfg.ip.apply(ok);
        if ok.is_empty() {
            return Err(if ruled_out {
                blocked("blocked by rule")
            } else {
                blocked("destination not permitted")
            });
        }
        Ok(ok)
    }

    fn route_resolved(&self, host: &str, port: u16, mut addrs: Vec<SocketAddr>) -> Plan {
        // The proxy is handed the address resolved and vetted here, never the
        // name: a proxy on this host resolving a name to 127.0.0.1 would
        // otherwise reach the server's own services.
        if self.cfg.proxy.is_none() {
            return Plan::Direct(addrs);
        }
        let rules = &self.cfg.via_proxy;
        if rules.is_empty() || rules.domain_hit(host) || rules.port_hit(port) {
            return Plan::Proxy(addrs);
        }
        if addrs.iter().any(|a| rules.ip_hit(a.ip())) {
            addrs.retain(|a| rules.ip_hit(a.ip()));
            return Plan::Proxy(addrs);
        }
        Plan::Direct(addrs)
    }

    /// Connects to `host:port` directly or through the proxy, as the rules say.
    /// A refused destination is `PermissionDenied`. Sets TCP_NODELAY.
    pub async fn dial_tcp(&self, host: &str, port: u16, local: &LocalAddrs) -> io::Result<TcpStream> {
        let addrs = self.resolve(host, port, local, self.cfg.monitor).await?;
        match self.route_resolved(host, port, addrs) {
            Plan::Direct(addrs) => net::race_connect(addrs, HE_DELAY, self.cfg.connect_timeout).await,
            Plan::Proxy(targets) => {
                let Some(proxy) = &self.cfg.proxy else {
                    return Err(io::Error::other("no proxy"));
                };
                let deadline = Instant::now() + self.cfg.connect_timeout;
                let proxy_addrs = resolve_proxy_addrs(proxy, Some(&self.resolver), deadline).await?;
                socks5_connect_resolved(Arc::new(proxy.clone()), proxy_addrs, &targets, deadline).await
            }
        }
    }

    /// One permitted address for a UDP destination, preferring the family of
    /// `prefer` when given. A destination the rules send through the proxy is
    /// refused: the proxy carries no UDP, and sending it direct would leak the
    /// server's own address to a destination meant to see the proxy's.
    pub async fn resolve_udp(
        &self,
        address: &Address,
        port: u16,
        local: &LocalAddrs,
        prefer: Option<SocketAddr>,
    ) -> io::Result<SocketAddr> {
        let ip = match address {
            Address::V4(ip) => Some(IpAddr::V4(*ip)),
            Address::V6(ip) => Some(IpAddr::V6(*ip).to_canonical()),
            Address::Domain(_) => None,
        };
        if let Some(ip) = ip {
            if self.cfg.block.port_hit(port) || self.cfg.block.ip_hit(ip) {
                return Err(blocked("blocked by rule"));
            }
            if !self.cfg.ip.allows_family(ip) || net::is_blocked(ip, self.cfg.allow_private, local) {
                return Err(blocked("destination not permitted"));
            }
            if self.cfg.proxy.is_some() {
                let rules = &self.cfg.via_proxy;
                if rules.is_empty() || rules.port_hit(port) || rules.ip_hit(ip) {
                    return Err(blocked("udp is not carried by the proxy"));
                }
            }
            return Ok(SocketAddr::new(ip, port));
        }
        let Address::Domain(host) = address else {
            unreachable!();
        };
        let addrs = self.resolve(host, port, local, None).await?;
        let addrs = match self.route_resolved(host, port, addrs) {
            Plan::Direct(addrs) => addrs,
            Plan::Proxy(_) => return Err(blocked("udp is not carried by the proxy")),
        };
        if let Some(p) = prefer
            && let Some(a) = addrs.iter().find(|a| a.is_ipv6() == p.is_ipv6())
        {
            return Ok(*a);
        }
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses"))
    }
}

async fn resolve_proxy_addrs(
    proxy: &Proxy,
    resolver: Option<&Arc<Resolver>>,
    deadline: Instant,
) -> io::Result<Vec<SocketAddr>> {
    let (host, port) = crate::config::split_host_port(&proxy.addr)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad proxy address"))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
    }
    if let Some(resolver) = resolver {
        // `IpPolicy` is about destinations. The proxy may be on the other family.
        let ips = tokio::time::timeout_at(deadline, resolver.lookup(host, None))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        return Ok(ips.iter().map(|ip| SocketAddr::new(ip.to_canonical(), port)).collect());
    }
    let resolved: Vec<SocketAddr> = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??
        .collect();
    if resolved.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "proxy has no addresses"));
    }
    Ok(resolved)
}

/// Race permitted targets through the proxy within the same budget as direct dials.
#[cfg(test)]
async fn socks5_connect_any(proxy: &Proxy, targets: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let proxy_addrs = resolve_proxy_addrs(proxy, None, deadline).await?;
    socks5_connect_resolved(Arc::new(proxy.clone()), proxy_addrs, targets, deadline).await
}

async fn socks5_connect_resolved(
    proxy: Arc<Proxy>,
    proxy_addrs: Vec<SocketAddr>,
    targets: &[SocketAddr],
    deadline: Instant,
) -> io::Result<TcpStream> {
    race_proxy(proxy, proxy_addrs, targets, deadline, TcpStream::connect).await
}

async fn race_proxy<F, C>(
    proxy: Arc<Proxy>,
    proxy_addrs: Vec<SocketAddr>,
    targets: &[SocketAddr],
    deadline: Instant,
    connect: C,
) -> io::Result<TcpStream>
where
    C: Fn(SocketAddr) -> F + Clone + Send + 'static,
    F: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let addrs: Arc<[SocketAddr]> = net::interleave(proxy_addrs).into();
    // Each target races the proxy's addresses. A separate per-target budget
    // would multiply the number of pending sockets by the number of targets.
    let slots = Arc::new(tokio::sync::Semaphore::new(net::MAX_PARALLEL_DIALS));
    net::race_addresses(targets, deadline, Duration::MAX, |target| {
        let proxy = Arc::clone(&proxy);
        let addrs = Arc::clone(&addrs);
        let connect = connect.clone();
        let slots = Arc::clone(&slots);
        async move {
            // The winning socket still occupies its slot during the SOCKS5
            // exchange. Dropped and cancelled attempts release theirs.
            let (stream, _slot) = net::race_addresses(&addrs, deadline, HE_DELAY, move |addr| {
                let slots = Arc::clone(&slots);
                let connect = connect.clone();
                async move {
                    let slot = slots.acquire_owned().await.map_err(io::Error::other)?;
                    let stream = connect(addr).await?;
                    Ok((stream, slot))
                }
            })
            .await?;
            net::tune_stream(&stream);
            net::enable_keepalive(&stream);
            socks5_connect(&proxy, stream, target).await
        }
    })
    .await
}

/// SOCKS5 CONNECT to a vetted target on an already connected proxy socket.
async fn socks5_connect(proxy: &Proxy, mut s: TcpStream, target: SocketAddr) -> io::Result<TcpStream> {
    let methods: &[u8] = if proxy.auth.is_some() {
        // Never offer NO AUTH (0x00) when credentials are configured, so a
        // proxy cannot silently downgrade authentication.
        &[5, 1, 2]
    } else {
        &[5, 1, 0]
    };
    s.write_all(methods).await?;
    let mut choice = [0u8; 2];
    s.read_exact(&mut choice).await?;
    let fail = |why: &str| io::Error::other(format!("proxy: {why}"));
    if choice[0] != 5 {
        return Err(fail("not a SOCKS5 server"));
    }
    match (choice[1], &proxy.auth) {
        (0, None) => {}
        (2, Some((user, pass))) => {
            let mut m = [0_u8; 513];
            let u = user.as_bytes();
            let p = pass.as_bytes();
            m[0] = 1;
            m[1] = u.len() as u8;
            let mut at = 2;
            m[at..at + u.len()].copy_from_slice(u);
            at += u.len();
            m[at] = p.len() as u8;
            at += 1;
            m[at..at + p.len()].copy_from_slice(p);
            at += p.len();
            s.write_all(&m[..at]).await?;
            let mut status = [0u8; 2];
            s.read_exact(&mut status).await?;
            if status[0] != 1 || status[1] != 0 {
                return Err(fail("authentication failed"));
            }
        }
        _ => return Err(fail("no acceptable authentication method")),
    }
    let mut req = [0_u8; 22];
    req[..3].copy_from_slice(&[5, 1, 0]);
    let at = match target.ip().to_canonical() {
        IpAddr::V4(a) => {
            req[3] = 1;
            req[4..8].copy_from_slice(&a.octets());
            8
        }
        IpAddr::V6(a) => {
            req[3] = 4;
            req[4..20].copy_from_slice(&a.octets());
            20
        }
    };
    req[at..at + 2].copy_from_slice(&target.port().to_be_bytes());
    s.write_all(&req[..at + 2]).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(fail("bad reply"));
    }
    if head[1] != 0 {
        let why = match head[1] {
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            _ => "request failed",
        };
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("proxy: {why}"),
        ));
    }
    // Skip the bound address so the stream starts at the destination's bytes.
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            usize::from(n[0]) + 2
        }
        _ => return Err(fail("bad address type")),
    };
    let mut skip = [0u8; 257];
    s.read_exact(&mut skip[..rest]).await?;
    Ok(s)
}

// ------------------------------------------------------------- BitTorrent

const BT_HANDSHAKE: &[u8; 20] = b"\x13BitTorrent protocol";

/// A BitTorrent peer-wire handshake: `\x13BitTorrent protocol`.
#[cfg(test)]
pub fn bittorrent_tcp(first: &[u8]) -> bool {
    first.starts_with(BT_HANDSHAKE)
}

/// Watches the start of a TCP stream for a BitTorrent handshake, which a
/// client may split across as many writes as it likes.
pub struct BtTcpSniff {
    /// Bytes of `BT_HANDSHAKE` matched so far (0..=20).
    matched: u8,
    /// Still deciding.
    on: bool,
}

impl BtTcpSniff {
    pub fn new(on: bool) -> Self {
        BtTcpSniff { matched: 0, on }
    }

    /// True while the initial 20-byte BitTorrent handshake check is still pending.
    pub fn active(&self) -> bool {
        self.on
    }

    /// Feeds the next chunk of the stream; true once it has proved to be a
    /// BitTorrent handshake. Bytes of a split one may already have been
    /// forwarded by then, but never the whole handshake.
    pub fn blocks(&mut self, chunk: &[u8]) -> bool {
        if !self.on || chunk.is_empty() {
            return false;
        }
        let pos = usize::from(self.matched);
        let take = chunk.len().min(BT_HANDSHAKE.len() - pos);
        if chunk[..take] != BT_HANDSHAKE[pos..pos + take] {
            self.on = false;
            return false;
        }
        self.matched = (pos + take) as u8;
        usize::from(self.matched) == BT_HANDSHAKE.len()
    }
}

/// A BitTorrent datagram. `first` is whether it is the first one to this peer:
/// a uTP SYN is only recognised there, because later QUIC short-header packets
/// can look like one by chance, while the first packet of a QUIC connection is
/// always a long header.
pub fn bittorrent_udp(pkt: &[u8], first: bool) -> bool {
    // DHT (BEP 5): a bencoded dictionary with a one-letter `y` message type.
    let dht = (pkt.starts_with(b"d1:") || pkt.starts_with(b"d2:ip")) && pkt.windows(5).any(|w| w == b"1:y1:");
    // UDP tracker (BEP 15) connect request: the protocol magic, action 0.
    let tracker = pkt.len() >= 16 && pkt[..12] == [0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0];
    // uTP (BEP 29) ST_SYN, version 1, with zero timestamp_difference_microseconds
    // and zero ack_nr (reduces false positives on random DNS IDs from ~1/21,845 to ~3/2^64).
    let utp_syn =
        first && pkt.len() >= 20 && pkt[0] == 0x41 && pkt[1] <= 2 && pkt[8..12] == [0; 4] && pkt[18..20] == [0; 2];
    dht || tracker || utp_syn
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsConfig;
    use tokio::net::TcpListener;

    fn rules(list: &[&str]) -> Rules {
        Rules::parse(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>(), "block", true).unwrap()
    }

    fn outbound(cfg: OutboundConfig) -> Outbound {
        Outbound::new(cfg, Arc::new(Resolver::new(DnsConfig::default())))
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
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

    #[test]
    fn ip_policy_filters_and_orders() {
        let mixed = vec![
            sa("[2001:db8::1]:1"),
            sa("192.0.2.1:1"),
            sa("[2001:db8::2]:1"),
            sa("192.0.2.2:1"),
        ];
        assert_eq!(IpPolicy::Auto.apply(mixed.clone()), mixed);
        assert_eq!(
            IpPolicy::V4Only.apply(mixed.clone()),
            vec![sa("192.0.2.1:1"), sa("192.0.2.2:1")]
        );
        assert_eq!(IpPolicy::V6Only.apply(mixed.clone()).len(), 2);
        assert_eq!(
            IpPolicy::PreferV4.apply(mixed.clone()),
            vec![
                sa("192.0.2.1:1"),
                sa("192.0.2.2:1"),
                sa("[2001:db8::1]:1"),
                sa("[2001:db8::2]:1")
            ]
        );
        assert_eq!(IpPolicy::PreferV6.apply(mixed)[0], sa("[2001:db8::1]:1"));
    }

    #[tokio::test]
    async fn blocked_destinations_are_refused_before_any_connection() {
        let local = LocalAddrs::with_addrs(vec![]);
        let o = outbound(OutboundConfig {
            allow_private: true,
            block: rules(&["blocked.test", "127.0.0.2", "port:25"]),
            ..OutboundConfig::default()
        });
        // A domain rule needs no DNS: blocked.test does not resolve anywhere.
        for (host, port) in [
            ("blocked.test", 443),
            ("x.blocked.test", 80),
            ("127.0.0.2", 80),
            ("127.0.0.1", 25),
        ] {
            let e = o.dial_tcp(host, port, &local).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{host}:{port}");
            assert!(e.to_string().contains("rule"), "{host}:{port}: {e}");
        }
        let o = outbound(OutboundConfig {
            ip: IpPolicy::V6Only,
            allow_private: true,
            ..OutboundConfig::default()
        });
        let e = o.dial_tcp("127.0.0.1", 80, &local).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "the only family is disabled");
    }

    /// A one-shot SOCKS5 server: checks the greeting (and credentials when
    /// `auth`), records the CONNECT target, then echoes.
    async fn socks5_server(
        auth: Option<(&'static str, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<SocketAddr>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            if let Some((user, pass)) = auth {
                assert!(methods.contains(&2));
                s.write_all(&[5, 2]).await.unwrap();
                let mut v = [0u8; 2];
                s.read_exact(&mut v).await.unwrap();
                let mut u = vec![0u8; v[1] as usize];
                s.read_exact(&mut u).await.unwrap();
                let mut pl = [0u8; 1];
                s.read_exact(&mut pl).await.unwrap();
                let mut p = vec![0u8; pl[0] as usize];
                s.read_exact(&mut p).await.unwrap();
                assert_eq!((&u[..], &p[..]), (user.as_bytes(), pass.as_bytes()));
                s.write_all(&[1, 0]).await.unwrap();
            } else {
                s.write_all(&[5, 0]).await.unwrap();
            }
            let mut h = [0u8; 4];
            s.read_exact(&mut h).await.unwrap();
            assert_eq!(h[..3], [5, 1, 0]);
            assert_eq!(h[3], 1, "the proxy is given an address, never a name");
            let mut a = [0u8; 6];
            s.read_exact(&mut a).await.unwrap();
            let target = SocketAddr::from(([a[0], a[1], a[2], a[3]], u16::from_be_bytes([a[4], a[5]])));
            // A domain-typed bound address, to exercise the variable skip.
            s.write_all(&[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80]).await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            target
        });
        (addr, task)
    }

    #[test]
    fn proxy_routing_reuses_the_address_list() {
        let outbound = outbound(OutboundConfig {
            proxy: Some(Proxy {
                addr: "127.0.0.1:1080".into(),
                auth: None,
            }),
            via_proxy: rules(&["192.0.2.0/24", "port:443"]),
            ..OutboundConfig::default()
        });
        let direct = sa("198.51.100.1:443");
        let first = sa("192.0.2.2:443");
        let second = sa("192.0.2.1:443");
        for (port, input, expected) in [
            (443, vec![direct, first], vec![direct, first]),
            (80, vec![direct, first, second], vec![first, second]),
        ] {
            let storage = input.as_ptr();
            let Plan::Proxy(targets) = outbound.route_resolved("example.test", port, input) else {
                panic!("expected proxy route");
            };
            assert_eq!(targets, expected);
            assert_eq!(targets.as_ptr(), storage);
        }
        let Plan::Direct(targets) = outbound.route_resolved("example.test", 80, vec![direct]) else {
            panic!("expected direct route");
        };
        assert_eq!(targets, [direct]);
    }

    /// Whatever the proxy's own address looks like, IPv4 answers do not cut
    /// the wait for the IPv6 ones short where only those are of use.
    #[tokio::test(start_paused = true)]
    async fn a_late_answer_of_the_only_family_allowed_is_waited_for() {
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let servers = vec![sock.local_addr().unwrap()];
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let qtype = crate::dns::tests::qtype_of(&buf[..n]);
                let (ip, delay) = if qtype == 1 {
                    (vec![192, 0, 2, 7], 0)
                } else {
                    (vec![0x20; 16], 100)
                };
                let answer = crate::dns::tests::reply(&buf[..n], 0, false, &[(qtype, 300, ip)]);
                let sock = Arc::clone(&sock);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    let _ = sock.send_to(&answer, from).await;
                });
            }
        });
        let cfg = OutboundConfig {
            ip: IpPolicy::V6Only,
            proxy: Some(Proxy {
                addr: "proxy.example:1080".into(),
                auth: None,
            }),
            ..OutboundConfig::default()
        };
        let dns = DnsConfig {
            servers,
            ..DnsConfig::default()
        };
        let out = Outbound::new(cfg, Arc::new(Resolver::new(dns)));
        let addrs = out.resolve("a.example", 443, &LocalAddrs::new(), None).await.unwrap();
        assert_eq!(
            addrs,
            ["[2020:2020:2020:2020:2020:2020:2020:2020]:443".parse().unwrap()]
        );
    }

    #[tokio::test]
    async fn matching_destinations_go_through_the_proxy() {
        let local = LocalAddrs::with_addrs(vec![]);
        for auth in [None, Some(("u", "secret"))] {
            let (addr, server) = socks5_server(auth).await;
            let o = outbound(OutboundConfig {
                allow_private: true,
                proxy: Some(Proxy {
                    addr,
                    auth: auth.map(|(u, p)| (u.to_string(), p.to_string())),
                }),
                via_proxy: rules(&["192.0.2.0/24"]),
                ..OutboundConfig::default()
            });
            let mut s = o.dial_tcp("192.0.2.44", 8443, &local).await.unwrap();
            s.write_all(b"hello").await.unwrap();
            let mut back = [0u8; 5];
            s.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"hello");
            assert_eq!(server.await.unwrap(), sa("192.0.2.44:8443"));
            let literal = Address::V4("192.0.2.44".parse().unwrap());
            let e = o.resolve_udp(&literal, 53, &local, None).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "no UDP through the proxy");
            assert!(
                o.resolve_udp(&Address::V4("198.51.100.1".parse().unwrap()), 53, &local, None)
                    .await
                    .is_ok(),
                "unmatched: direct"
            );
        }
    }

    /// A proxy that cannot reach the first address is asked for the next.
    #[tokio::test]
    async fn the_proxy_is_asked_for_each_address_in_turn() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = Proxy {
            addr: l.local_addr().unwrap().to_string(),
            auth: None,
        };
        let server = tokio::spawn(async move {
            let mut asked = Vec::new();
            for _ in 0..2 {
                let (mut s, _) = l.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                s.write_all(&[5, 0]).await.unwrap();
                let mut h = [0u8; 4];
                s.read_exact(&mut h).await.unwrap();
                let mut a = vec![0u8; if h[3] == 4 { 16 } else { 4 } + 2];
                s.read_exact(&mut a).await.unwrap();
                asked.push(h[3]);
                // IPv4-only egress: "network unreachable" for IPv6.
                let code = if h[3] == 4 { 3 } else { 0 };
                s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                if code == 0 {
                    s.write_all(b"ok").await.unwrap();
                }
            }
            asked
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut s = socks5_connect_any(&proxy, &[sa("[2001:db8::1]:443"), sa("192.0.2.1:443")], deadline)
            .await
            .unwrap();
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ok");
        assert_eq!(server.await.unwrap(), [4, 1], "IPv6 refused, then IPv4");
    }

    /// A proxy that answers every CONNECT, slowly: the first attempt runs on
    /// past its share and still wins.
    #[tokio::test]
    async fn a_slow_proxy_attempt_is_not_cut_off() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = Proxy {
            addr: l.local_addr().unwrap().to_string(),
            auth: None,
        };
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    s.read_exact(&mut g).await?;
                    s.write_all(&[5, 0]).await?;
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await?;
                    let mut a = vec![0u8; if h[3] == 4 { 16 } else { 4 } + 2];
                    s.read_exact(&mut a).await?;
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    s.write_all(&[h[3]]).await?;
                    std::future::pending::<()>().await;
                    io::Result::Ok(())
                });
            }
        });
        let deadline = Instant::now() + Duration::from_millis(1000);
        let mut s = socks5_connect_any(&proxy, &[sa("[2001:db8::1]:443"), sa("192.0.2.1:443")], deadline)
            .await
            .unwrap();
        let mut atyp = [0u8; 1];
        s.read_exact(&mut atyp).await.unwrap();
        assert_eq!(atyp, [4], "the first (IPv6) attempt, at 700 ms of a 1 s budget");
    }

    /// Silent first address, refused second: the third starts on the
    /// refusal, not at the end of the second's share, and fits the budget.
    #[tokio::test]
    async fn a_refusal_starts_the_next_address_at_once() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = Proxy {
            addr: l.local_addr().unwrap().to_string(),
            auth: None,
        };
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    s.read_exact(&mut g).await?;
                    s.write_all(&[5, 0]).await?;
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await?;
                    let mut a = [0u8; 6];
                    s.read_exact(&mut a).await?;
                    match a[3] {
                        1 => std::future::pending::<()>().await,                  // silent
                        2 => s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?, // refused
                        _ => {
                            tokio::time::sleep(Duration::from_millis(600)).await;
                            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                            s.write_all(&[a[3]]).await?;
                            std::future::pending::<()>().await;
                        }
                    }
                    io::Result::Ok(())
                });
            }
        });
        // Shares: 500 ms, then 500 ms. Started on the refusal (~500 ms), the
        // third answers at ~1100 ms; waiting out the second's share would
        // start it at 1000 ms, too late for its 600 ms.
        let deadline = Instant::now() + Duration::from_millis(1500);
        let targets = [sa("192.0.2.1:443"), sa("192.0.2.2:443"), sa("192.0.2.3:443")];
        let mut s = socks5_connect_any(&proxy, &targets, deadline).await.unwrap();
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [3]);
    }

    #[tokio::test(start_paused = true)]
    async fn proxy_and_target_address_races_share_one_dial_budget() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[derive(Default)]
        struct Counts {
            live: AtomicUsize,
            peak: AtomicUsize,
        }
        struct Attempt(Arc<Counts>);
        impl Drop for Attempt {
            fn drop(&mut self) {
                self.0.live.fetch_sub(1, Ordering::Relaxed);
            }
        }

        // Repeat with the first TCP connection already established while
        // the proxy withholds its greeting. That socket still costs a slot.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (socket, _peer) =
            tokio::try_join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept()).unwrap();
        for (first, occupied) in [(None, 0), (Some(socket), 1)] {
            let counts = Arc::new(Counts::default());
            let first_socket = Arc::new(std::sync::Mutex::new(first));
            let dial = {
                let counts = counts.clone();
                move |_| {
                    let counts = counts.clone();
                    let connected = first_socket.lock().unwrap().take();
                    async move {
                        if let Some(socket) = connected {
                            return Ok(socket);
                        }
                        let _attempt = Attempt(counts.clone());
                        let live = counts.live.fetch_add(1, Ordering::Relaxed) + 1;
                        counts.peak.fetch_max(live, Ordering::Relaxed);
                        std::future::pending().await
                    }
                }
            };
            let proxy = Arc::new(Proxy {
                addr: "proxy.test:1080".into(),
                auth: None,
            });
            let proxies = (1..=4).map(|n| SocketAddr::from(([192, 0, 2, n], 1080))).collect();
            let targets: Vec<_> = (1..=4).map(|n| SocketAddr::from(([192, 0, 2, n], 443))).collect();
            let deadline = Instant::now() + Duration::from_secs(8);
            let result = race_proxy(proxy, proxies, &targets, deadline, dial).await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            tokio::task::yield_now().await;
            assert_eq!(counts.peak.load(Ordering::Relaxed), net::MAX_PARALLEL_DIALS - occupied);
            assert_eq!(counts.live.load(Ordering::Relaxed), 0);
        }
    }

    /// A CONNECT the proxy never answers takes only its share of the time.
    #[tokio::test]
    async fn four_unanswered_proxy_attempts_leave_time_for_the_fifth() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = Proxy {
            addr: l.local_addr().unwrap().to_string(),
            auth: None,
        };
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                s.write_all(&[5, 0]).await.unwrap();
                let mut h = [0u8; 4];
                s.read_exact(&mut h).await.unwrap();
                let mut a = vec![0u8; if h[3] == 4 { 16 } else { 4 } + 2];
                s.read_exact(&mut a).await.unwrap();
                if h[3] == 4 {
                    held.push(s); // IPv6: silence
                } else {
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    s.write_all(b"ok").await.unwrap();
                    held.push(s);
                }
            }
        });
        let start = Instant::now();
        let deadline = start + Duration::from_millis(1200);
        let mut s = socks5_connect_any(
            &proxy,
            &[
                sa("[2001:db8::1]:443"),
                sa("[2001:db8::2]:443"),
                sa("[2001:db8::3]:443"),
                sa("[2001:db8::4]:443"),
                sa("192.0.2.1:443"),
            ],
            deadline,
        )
        .await
        .unwrap();
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ok");
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(550) && took < Duration::from_millis(1200),
            "{took:?}"
        );
    }

    fn allow_private(allow: bool) -> Outbound {
        outbound(OutboundConfig {
            allow_private: allow,
            ..OutboundConfig::default()
        })
    }

    #[tokio::test]
    async fn active_monitor_is_reserved_even_with_private_egress() {
        let o = outbound(OutboundConfig {
            allow_private: true,
            monitor: Some(sa("127.0.0.1:9108")),
            ..Default::default()
        });
        let local = LocalAddrs::new();
        for host in ["127.0.0.1", "::ffff:127.0.0.1", "0.0.0.0", "localhost"] {
            // localhost may also resolve to ::1, which is a different endpoint.
            if let Ok(addrs) = o.resolve(host, 9108, &local, o.cfg.monitor).await {
                assert!(addrs.iter().all(|a| a.ip() == std::net::Ipv6Addr::LOCALHOST));
            }
        }
        assert!(o.resolve("127.0.0.1", 9109, &local, o.cfg.monitor).await.is_ok());
    }

    #[tokio::test]
    async fn udp_service_can_share_tcp_monitor_port() {
        let monitor = sa("127.0.0.1:9108");
        let o = outbound(OutboundConfig {
            ip: IpPolicy::V4Only,
            monitor: Some(monitor),
            allow_private: true,
            ..Default::default()
        });
        let result = o
            .resolve_udp(&Address::Domain("localhost".into()), 9108, &LocalAddrs::new(), None)
            .await
            .unwrap();
        assert_eq!(result, monitor);
    }

    #[tokio::test]
    async fn dial_loopback_allowed() {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = lis.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { lis.accept().await.map(|_| ()) });
        let s = allow_private(true)
            .dial_tcp("127.0.0.1", port, &LocalAddrs::new())
            .await
            .unwrap();
        assert!(s.nodelay().unwrap());
        accept.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dial_loopback_refused_without_allow_private() {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = lis.local_addr().unwrap().port();
        let o = allow_private(false);
        for host in ["127.0.0.1", "::ffff:127.0.0.1", "[::1]"] {
            let e = o.dial_tcp(host, port, &LocalAddrs::new()).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{host}");
        }
    }

    #[tokio::test]
    async fn dial_own_address_refused_even_if_private_allowed() {
        let local = LocalAddrs::with_addrs(vec!["10.0.0.5".parse().unwrap()]);
        let e = allow_private(true).dial_tcp("10.0.0.5", 80, &local).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn resolve_udp_prefers_family() {
        let l = LocalAddrs::with_addrs(vec![]);
        let o = allow_private(false);
        let a = o
            .resolve_udp(&Address::V4("1.1.1.1".parse().unwrap()), 53, &l, Some(sa("[::1]:1")))
            .await
            .unwrap();
        assert_eq!(a, sa("1.1.1.1:53"));
        let e = o
            .resolve_udp(&Address::V4("10.0.0.1".parse().unwrap()), 53, &l, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn udp_literals_match_the_full_outbound_planner() {
        let local = LocalAddrs::with_addrs(vec!["192.0.2.20".parse().unwrap()]);
        let addresses = [
            Address::V4("192.0.2.10".parse().unwrap()),
            Address::V4("192.0.2.20".parse().unwrap()),
            Address::V4("192.0.2.30".parse().unwrap()),
            Address::V4("127.0.0.1".parse().unwrap()),
            Address::V6("2001:db8::10".parse().unwrap()),
            Address::V6("::ffff:192.0.2.30".parse().unwrap()),
        ];
        for ip in [IpPolicy::Auto, IpPolicy::V4Only, IpPolicy::V6Only] {
            for allow_private in [false, true] {
                let o = outbound(OutboundConfig {
                    allow_private,
                    ip,
                    block: rules(&["192.0.2.30", "port:123"]),
                    ..OutboundConfig::default()
                });
                for address in &addresses {
                    for port in [53, 123] {
                        let actual = o.resolve_udp(address, port, &local, None).await;
                        let textual = Address::Domain(address.host());
                        let expected = o.resolve_udp(&textual, port, &local, None).await;
                        let result = |r: io::Result<_>| r.map_err(|e| (e.kind(), e.to_string()));
                        assert_eq!(result(actual), result(expected), "{address:?} port {port}");
                    }
                }
            }
        }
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

    /// A handshake split across writes is caught when its last byte arrives;
    /// a stream that diverges is let go at once and never re-examined.
    #[test]
    fn a_split_bittorrent_handshake_is_caught() {
        let mut hs = vec![19u8];
        hs.extend_from_slice(b"BitTorrent protocol");
        hs.extend_from_slice(&[0; 8]);
        let mut s = BtTcpSniff::new(true);
        for b in &hs[..19] {
            assert!(!s.blocks(std::slice::from_ref(b)));
        }
        assert!(s.blocks(&hs[19..]), "the twentieth byte completes it");
        let mut s = BtTcpSniff::new(true);
        assert!(!s.blocks(&[19, b'B', b'X']));
        assert!(!s.blocks(&hs), "a stream that diverged is not re-examined");
        assert!(!BtTcpSniff::new(false).blocks(&hs), "off");
        assert!(BtTcpSniff::new(true).blocks(&hs), "whole, in one chunk");
    }

    #[test]
    fn bittorrent_is_recognised() {
        let mut hs = vec![19u8];
        hs.extend_from_slice(b"BitTorrent protocol");
        hs.extend_from_slice(&[0; 8]);
        assert!(bittorrent_tcp(&hs));
        assert!(!bittorrent_tcp(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(bittorrent_udp(
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe",
            false
        ));
        let mut tracker = vec![0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0];
        tracker.extend_from_slice(&[1, 2, 3, 4]);
        assert!(bittorrent_udp(&tracker, false));
        let mut syn = vec![0x41, 0];
        syn.extend_from_slice(&[0; 18]);
        assert!(bittorrent_udp(&syn, true));
        assert!(
            !bittorrent_udp(&syn, false),
            "a uTP-looking packet mid-flow may be QUIC"
        );
        let mut quic_initial = vec![0xc3, 0, 0, 0, 1];
        quic_initial.extend_from_slice(&[0; 1200]);
        assert!(!bittorrent_udp(&quic_initial, true));
        assert!(!bittorrent_udp(b"\x12\x34\x01\x00\x00\x01", true), "a DNS query");
    }
}
