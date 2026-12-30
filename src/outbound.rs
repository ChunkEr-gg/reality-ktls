//! Where an authenticated user's destination goes: refused, direct, or through
//! the configured SOCKS5 proxy, and the address family it is reached over.
//!
//! Every destination dial and UDP resolution goes through [`Outbound`], so the
//! address policy (`allow_private_destinations`, the server's own addresses),
//! the block list and the proxy rules cannot be bypassed by one call site.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::dns::{Family, Resolver};
use crate::net::{self, LocalAddrs};
use crate::rules::Rules;
use crate::session::vless::Address;
use crate::shares::Holder;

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

/// `::1` for `[::1]`.
fn without_brackets(host: &str) -> &str {
    host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host)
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
        user: Holder,
        host: &str,
        port: u16,
        local: &LocalAddrs,
        monitor: Option<SocketAddr>,
    ) -> io::Result<Vec<SocketAddr>> {
        let bare = without_brackets(host);
        let literal = bare.parse::<IpAddr>().ok();
        if self.cfg.block.port_hit(port) || (literal.is_none() && self.cfg.block.domain_hit(bare)) {
            return Err(blocked("blocked by rule"));
        }
        let all: Vec<SocketAddr> = match literal {
            Some(ip) => vec![SocketAddr::new(ip.to_canonical(), port)],
            None => self
                .resolver
                .lookup_for(user, bare, self.cfg.ip.only())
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
        let bare = without_brackets(host);
        let is_name = || bare.parse::<IpAddr>().is_err();
        if rules.is_empty() || rules.port_hit(port) || (rules.domain_hit(bare) && is_name()) {
            return Plan::Proxy(addrs);
        }
        if addrs.iter().any(|a| rules.ip_hit(a.ip())) {
            addrs.retain(|a| rules.ip_hit(a.ip()));
            return Plan::Proxy(addrs);
        }
        Plan::Direct(addrs)
    }

    /// Connects to `host:port` for `user`, directly or through the proxy, as the
    /// rules say.
    /// A refused destination is `PermissionDenied`. Sets TCP_NODELAY.
    pub async fn dial_tcp(&self, user: Holder, host: &str, port: u16, local: &LocalAddrs) -> io::Result<TcpStream> {
        let addrs = self.resolve(user, host, port, local, self.cfg.monitor).await?;
        match self.route_resolved(host, port, addrs) {
            Plan::Direct(addrs) => net::race_connect(addrs, HE_DELAY, self.cfg.connect_timeout).await,
            Plan::Proxy(targets) => {
                let Some(proxy) = &self.cfg.proxy else {
                    return Err(io::Error::other("no proxy"));
                };
                let deadline = Instant::now() + self.cfg.connect_timeout;
                let proxy_addrs = resolve_proxy_addrs(proxy, &self.resolver, deadline).await?;
                race_proxy(
                    Arc::new(proxy.clone()),
                    proxy_addrs,
                    &targets,
                    deadline,
                    TcpStream::connect,
                )
                .await
            }
        }
    }

    /// One permitted address for a UDP destination, preferring the family of
    /// `prefer` when given. A destination the rules send through the proxy is
    /// refused: the proxy carries no UDP, and sending it direct would leak the
    /// server's own address to a destination meant to see the proxy's.
    pub async fn resolve_udp(
        &self,
        user: Holder,
        address: &Address,
        port: u16,
        local: &LocalAddrs,
        prefer: Option<SocketAddr>,
    ) -> io::Result<SocketAddr> {
        if let Some(ip) = address.ip() {
            let ip = ip.to_canonical();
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
        let host = address.host();
        let addrs = self.resolve(user, &host, port, local, None).await?;
        let addrs = match self.route_resolved(&host, port, addrs) {
            Plan::Direct(addrs) => addrs,
            Plan::Proxy(_) => return Err(blocked("udp is not carried by the proxy")),
        };
        let preferred = prefer.and_then(|p| addrs.iter().find(|a| a.is_ipv6() == p.is_ipv6()));
        preferred
            .or(addrs.first())
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses"))
    }
}

async fn resolve_proxy_addrs(
    proxy: &Proxy,
    resolver: &Arc<Resolver>,
    deadline: Instant,
) -> io::Result<Vec<SocketAddr>> {
    let (host, port) = crate::config::split_host_port(&proxy.addr)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad proxy address"))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
    }
    // `IpPolicy` is about destinations. The proxy may be on the other family.
    let ips = tokio::time::timeout_at(deadline, resolver.lookup(host, None))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    Ok(ips.iter().map(|ip| SocketAddr::new(ip.to_canonical(), port)).collect())
}

/// Race permitted targets through the proxy within the same budget as direct dials.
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
            let (user, pass) = (user.as_bytes(), pass.as_bytes());
            let login = [&[1, user.len() as u8], user, &[pass.len() as u8], pass].concat();
            s.write_all(&login).await?;
            let mut status = [0u8; 2];
            s.read_exact(&mut status).await?;
            if status[0] != 1 || status[1] != 0 {
                return Err(fail("authentication failed"));
            }
        }
        _ => return Err(fail("no acceptable authentication method")),
    }
    let port = target.port().to_be_bytes();
    let request = match target.ip().to_canonical() {
        IpAddr::V4(ip) => [&[5, 1, 0, 1], &ip.octets()[..], &port].concat(),
        IpAddr::V6(ip) => [&[5, 1, 0, 4], &ip.octets()[..], &port].concat(),
    };
    s.write_all(&request).await?;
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

/// How a BitTorrent peer-wire handshake starts.
const BT_HANDSHAKE: &[u8; 20] = b"\x13BitTorrent protocol";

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
mod tests;
