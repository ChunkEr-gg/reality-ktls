//! The way around the client's own TUN device.
//!
//! That device gets what any program sends to the rest of the world, and all
//! questions about names. The client itself still has to reach its server and
//! whatever goes there directly, or it would talk to itself forever.

use std::ffi::{CStr, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tokio::net::{TcpSocket, TcpStream};

use super::tun::{self, is_placeholder};
use crate::dns::{DnsConfig, Resolver};

/// For a network whose own resolver cannot be asked: it is on this machine and
/// asks through the device itself, or the system does not allow it. A Mac lets
/// only some programs use the local network, and the others may ask a resolver
/// there only as long as it is the one of the system.
pub const PUBLIC: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

/// The network as it is without the device.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    /// The interfaces with the way to everywhere, for IPv4 and IPv6.
    pub devices: [Option<CString>; 2],
    /// Its resolvers.
    pub servers: Vec<SocketAddr>,
    /// What its own names end in.
    pub domains: Vec<String>,
}

pub type Look = Box<dyn Fn() -> Network + Send + Sync>;

/// The network with somebody who can ask its resolvers.
pub struct Outside {
    pub network: Network,
    resolver: Arc<Resolver>,
}

pub struct Around {
    /// The addresses of the TUN device.
    own: [IpAddr; 2],
    /// A Mac has to run some programs for that, so no task may wait for it.
    look: Look,
    latest: Mutex<Latest>,
    /// Held by whoever has the network looked at because of a failure.
    looking: tokio::sync::Mutex<()>,
    /// Asks [`PUBLIC`].
    public: Arc<Resolver>,
}

/// What the network was when it was last looked at.
struct Latest {
    /// When that look began.
    at: Instant,
    /// When something failed last, maybe because it is another one by now.
    doubted: Option<Instant>,
    outside: Arc<Outside>,
}

static ON: AtomicBool = AtomicBool::new(false);
static AROUND: RwLock<Option<Arc<Around>>> = RwLock::new(None);

/// While this exists, the sockets of the client go around the device.
pub struct Guard(());

impl Guard {
    pub fn new(around: Around) -> Self {
        *AROUND.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(around));
        ON.store(true, Ordering::Release);
        Guard(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        ON.store(false, Ordering::Release);
        *AROUND.write().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

pub fn current() -> Option<Arc<Around>> {
    if !ON.load(Ordering::Acquire) {
        return None;
    }
    AROUND.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// The addresses of a name, given what the system found.
pub async fn real(host: &str, port: u16, found: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    match current() {
        Some(around) => around.resolve(host, port, found).await,
        None => Ok(found),
    }
}

impl Around {
    /// Looks at the network, as [`Self::refresh`] does.
    pub fn new(own: [IpAddr; 2], look: Look) -> Self {
        let at = Instant::now();
        let outside = Arc::new(Outside::new(look()));
        Around {
            own,
            look,
            latest: Mutex::new(Latest {
                at,
                doubted: None,
                outside,
            }),
            looking: tokio::sync::Mutex::default(),
            public: resolver(vec![PUBLIC]),
        }
    }

    fn latest(&self) -> MutexGuard<'_, Latest> {
        self.latest.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The network as it was when it was last looked at.
    pub fn outside(&self) -> Arc<Outside> {
        Arc::clone(&self.latest().outside)
    }

    /// Looks at the network. That can take a moment, so it is not for tasks.
    pub fn refresh(&self) {
        let at = Instant::now();
        let outside = Outside::new((self.look)());
        let mut latest = self.latest();
        // Another look can have begun later and still be done already.
        if latest.at <= at {
            latest.at = at;
            // The same one stays, with what its resolvers have said so far.
            if latest.outside.network != outside.network {
                latest.outside = Arc::new(outside);
            }
        }
    }

    /// Whether to look at the network again, if that is done `every` so often.
    pub fn is_due(&self, every: Duration) -> bool {
        let latest = self.latest();
        latest.doubted.is_some_and(|doubted| latest.at <= doubted) || latest.at.elapsed() >= every
    }

    /// Something failed, maybe because the network is another one by now.
    /// Whoever keeps an eye on it will look.
    pub fn forget(&self) {
        self.latest().doubted = Some(Instant::now());
    }

    /// Waits for a look at the network that begins after this was called.
    async fn look_again(self: &Arc<Self>) {
        let failed = Instant::now();
        let _turn = self.looking.lock().await;
        if self.latest().at <= failed {
            let around = Arc::clone(self);
            let _ = tokio::task::spawn_blocking(move || around.refresh()).await;
        }
    }

    /// Whether the device would get what goes to this address.
    pub fn is_taken(&self, to: SocketAddr) -> bool {
        // Connecting a UDP socket sends nothing, but the system picks an
        // address for it, which is that of the device or not.
        let from = || {
            let any: IpAddr = match to {
                SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
            };
            let probe = UdpSocket::bind((any, 0))?;
            probe.connect(to)?;
            probe.local_addr()
        };
        from().is_ok_and(|from| self.own.contains(&from.ip()))
    }

    /// Ties a new socket to the network outside if the device would get what
    /// it sends.
    pub async fn tie(self: &Arc<Self>, socket: impl AsFd, to: SocketAddr) -> io::Result<()> {
        if !self.is_taken(to) {
            return Ok(());
        }
        let bind = || match self.device(to) {
            Some(device) => bind_to_device(&socket, &device, to.is_ipv6()),
            None => Err(io::ErrorKind::NetworkUnreachable.into()),
        };
        if bind().is_ok() {
            return Ok(());
        }
        self.look_again().await;
        bind()
    }

    pub async fn connect(self: &Arc<Self>, to: SocketAddr) -> io::Result<TcpStream> {
        let socket = match to {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }?;
        self.tie(&socket, to).await?;
        socket.connect(to).await.inspect_err(|e| {
            // Otherwise it was the other side that said no.
            if !matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
            ) {
                self.forget();
            }
        })
    }

    /// Where the client is: its address on each way out, for IPv4 and IPv6.
    /// It changes with the network, even if the interface is the same.
    pub fn place(&self) -> [Option<IpAddr>; 2] {
        // Nothing is sent there.
        const FAR: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)), 53);
        [PUBLIC, FAR].map(|to| {
            let any: IpAddr = match to {
                SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
            };
            let probe = UdpSocket::bind((any, 0)).ok()?;
            bind_to_device(&probe, &self.device(to)?, to.is_ipv6()).ok()?;
            probe.connect(to).ok()?;
            Some(probe.local_addr().ok()?.ip())
        })
    }

    /// The interface that leads to an address the device would get.
    pub fn device(&self, to: SocketAddr) -> Option<CString> {
        self.outside().network.devices[usize::from(to.is_ipv6())].clone()
    }

    async fn resolve(&self, host: &str, port: u16, found: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
        // The hosts file has real ones, and so has the network for its names.
        let is_real = |addr: &SocketAddr| !matches!(addr.ip(), IpAddr::V4(ip) if is_placeholder(ip));
        if found.iter().all(is_real) {
            return Ok(found);
        }
        let ips = match self.outside().resolver.lookup(host, None).await {
            // The question could not be sent. Names that only the network
            // knows have no placeholders, so this is not one of them.
            Err(e) if e.kind() == io::ErrorKind::HostUnreachable => self.public.lookup(host, None).await,
            answer => answer,
        }
        .inspect_err(|_| self.forget())?;
        Ok(ips.iter().map(|&ip| (ip, port).into()).collect())
    }
}

impl Outside {
    fn new(mut network: Network) -> Self {
        if network.servers.is_empty() {
            network.servers.push(PUBLIC);
        }
        Outside {
            resolver: resolver(network.servers.clone()),
            network,
        }
    }
}

fn resolver(servers: Vec<SocketAddr>) -> Arc<Resolver> {
    Arc::new(Resolver::new(DnsConfig {
        servers,
        ..DnsConfig::default()
    }))
}

/// Has a socket use this interface, whatever the routes say.
pub fn bind_to_device(socket: impl AsFd, device: &CStr, v6: bool) -> io::Result<()> {
    let fd = socket.as_fd().as_raw_fd();
    #[cfg(target_os = "linux")]
    let result = {
        let _ = v6;
        let name = device.to_bytes();
        // SAFETY: the option takes a name and its length for the duration of
        // the call.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.len() as libc::socklen_t,
            )
        }
    };
    #[cfg(not(target_os = "linux"))]
    let result = {
        const IP_BOUND_IF: libc::c_int = 25;
        const IPV6_BOUND_IF: libc::c_int = 125;
        // SAFETY: a valid C string.
        let index = unsafe { libc::if_nametoindex(device.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let (level, option) = if v6 {
            (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
        } else {
            (libc::IPPROTO_IP, IP_BOUND_IF)
        };
        // SAFETY: the option takes an unsigned integer for the duration of
        // the call.
        unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                (&raw const index).cast(),
                size_of_val(&index) as libc::socklen_t,
            )
        }
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reads `resolv.conf`. Questions to this machine or the device itself would
/// come back here.
pub fn read_resolv_conf(text: &str) -> Network {
    let mut network = Network::default();
    for line in text.lines() {
        let mut words = line.split(['#', ';']).next().unwrap_or_default().split_whitespace();
        match words.next() {
            Some("nameserver") => {
                let server = words.next().and_then(|word| word.parse::<IpAddr>().ok());
                network.servers.extend(
                    server
                        .filter(|ip| !ip.is_loopback() && !tun::is_own(*ip))
                        .map(|ip| SocketAddr::new(ip, 53)),
                );
            }
            // The last one counts.
            Some("domain" | "search") => {
                let domains = words.map(|word| word.trim_end_matches('.'));
                network.domains = domains.filter(|word| !word.is_empty()).map(String::from).collect();
            }
            _ => {}
        }
    }
    network
}

const ROUTE_UP: u32 = 1;
const ROUTE_REJECTS: u32 = 0x200;

/// The interface with the lowest metric among default routes.
fn best(routes: impl Iterator<Item = Option<(u32, u32, CString)>>) -> Option<CString> {
    routes
        .flatten()
        .filter(|(flags, ..)| flags & (ROUTE_UP | ROUTE_REJECTS) == ROUTE_UP)
        .min_by_key(|(_, metric, _)| *metric)
        .map(|(.., device)| device)
}

/// The default route in `/proc/net/route`.
pub fn default_v4(routes: &str) -> Option<CString> {
    best(routes.lines().skip(1).map(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        let &[device, "00000000", _, flags, _, _, metric, "00000000", ..] = &words[..] else {
            return None;
        };
        let flags = u32::from_str_radix(flags, 16).ok()?;
        Some((flags, metric.parse().ok()?, CString::new(device).ok()?))
    }))
}

/// The default route in `/proc/net/ipv6_route`.
pub fn default_v6(routes: &str) -> Option<CString> {
    best(routes.lines().map(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        let &[to, "00", _, _, _, metric, _, _, flags, device] = &words[..] else {
            return None;
        };
        if to.bytes().any(|digit| digit != b'0') {
            return None;
        }
        let number = |text| u32::from_str_radix(text, 16).ok();
        Some((number(flags)?, number(metric)?, CString::new(device).ok()?))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;
    use std::sync::atomic::AtomicUsize;

    const LOOPBACK: &CStr = if cfg!(target_os = "macos") { c"lo0" } else { c"lo" };

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn own(ip: &str) -> [IpAddr; 2] {
        [ip.parse().unwrap(), "fd00::1".parse().unwrap()]
    }

    #[tokio::test]
    async fn only_what_the_device_would_get_goes_around_it() {
        // Loopback plays the device: its address is what the system would use.
        let around = Arc::new(Around::new(own("127.0.0.1"), Box::new(Network::default)));
        assert!(around.is_taken(at("127.0.0.1:9")));
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let error = around.tie(&socket, at("127.0.0.1:9")).await.unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::NetworkUnreachable,
            "there is no other network"
        );
        let around = Arc::new(Around::new(own("198.18.0.1"), Box::new(Network::default)));
        assert!(!around.is_taken(at("127.0.0.1:9")));
        around.tie(&socket, at("127.0.0.1:9")).await.unwrap();
    }

    #[tokio::test]
    async fn a_tied_socket_uses_the_other_network() {
        let network = || Network {
            devices: [Some(LOOPBACK.into()), None],
            ..Network::default()
        };
        let around = Arc::new(Around::new(own("127.0.0.1"), Box::new(network)));
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        around.tie(&socket, at("127.0.0.1:9")).await.unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(b"hello", echo.local_addr().unwrap()).unwrap();
        let mut buf = [0; 9];
        assert_eq!(echo.recv(&mut buf).unwrap(), 5);
        #[cfg(target_os = "linux")]
        {
            let mut name = [0_u8; 16];
            let mut length = name.len() as libc::socklen_t;
            // SAFETY: a buffer and its length for the duration of the call.
            let result = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    name.as_mut_ptr().cast(),
                    &raw mut length,
                )
            };
            assert_eq!((result, &name[..3]), (0, &b"lo\0"[..]));
        }
    }

    #[tokio::test]
    async fn connections_go_around_the_device() {
        let network = || Network {
            devices: [Some(LOOPBACK.into()), None],
            ..Network::default()
        };
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = site.local_addr().unwrap();
        let around = Arc::new(Around::new(own("127.0.0.1"), Box::new(network)));
        let (stream, accepted) = tokio::join!(around.connect(to), site.accept());
        assert_eq!(stream.unwrap().local_addr().unwrap(), accepted.unwrap().1);
        let nowhere = Arc::new(Around::new(own("127.0.0.1"), Box::new(Network::default)));
        let error = nowhere.connect(to).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NetworkUnreachable);
        let other = Arc::new(Around::new(own("198.18.0.1"), Box::new(Network::default)));
        other.connect(to).await.unwrap();
    }

    #[tokio::test]
    async fn nobody_waits_for_a_look_at_the_network() {
        const SLOW: Duration = Duration::from_millis(300);
        let looks = AtomicUsize::new(0);
        let network = move || {
            let first = looks.fetch_add(1, Ordering::Relaxed) == 0;
            if !first {
                std::thread::sleep(SLOW);
            }
            Network {
                devices: [Some(if first { c"gone0" } else { LOOPBACK }.into()), None],
                ..Network::default()
            }
        };
        let around = Arc::new(Around::new(own("127.0.0.1"), Box::new(network)));
        around.forget();
        let started = Instant::now();
        around.outside();
        assert!(started.elapsed() < SLOW, "it has an answer already");
        // Who needs a new one does not keep the others on its thread.
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let started = Instant::now();
        let others = async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            started.elapsed()
        };
        let (tied, others) = tokio::join!(around.tie(&socket, at("127.0.0.1:9")), others);
        tied.unwrap();
        assert!(others < SLOW);
        assert!(started.elapsed() >= SLOW);
    }

    #[tokio::test]
    async fn an_interface_that_is_gone_has_the_network_looked_at_again() {
        let looks = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&looks);
        let network = move || Network {
            devices: [
                Some(match count.fetch_add(1, Ordering::Relaxed) {
                    0 => c"gone0".into(),
                    _ => LOOPBACK.into(),
                }),
                None,
            ],
            ..Network::default()
        };
        let around = Arc::new(Around::new(own("127.0.0.1"), Box::new(network)));
        let tie = async || {
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            around.tie(&socket, at("127.0.0.1:9")).await.unwrap();
        };
        // They all fail before anybody looks.
        let turn = around.looking.lock().await;
        tokio::join!(tie(), tie(), tie(), async { drop(turn) });
        tie().await;
        assert_eq!(looks.load(Ordering::Relaxed), 2, "one look is enough for all");
    }

    #[test]
    fn a_look_is_due_after_a_while_or_a_failure() {
        const LONG: Duration = Duration::from_secs(1000);
        let around = Around::new(own("198.18.0.1"), Box::new(Network::default));
        assert!(around.is_due(Duration::ZERO));
        assert!(!around.is_due(LONG));
        around.forget();
        assert!(around.is_due(LONG));
        around.refresh();
        assert!(!around.is_due(LONG));
    }

    #[test]
    fn what_was_seen_later_counts() {
        static AROUND: OnceLock<Around> = OnceLock::new();
        static LOOKS: AtomicUsize = AtomicUsize::new(0);
        let look = || {
            let look = LOOKS.fetch_add(1, Ordering::Relaxed);
            if look == 1 {
                // While this one takes its time, something fails, and another
                // look begins and ends.
                let around = AROUND.get().unwrap();
                around.forget();
                around.refresh();
            }
            if look == 3 {
                AROUND.get().unwrap().forget();
            }
            Network {
                domains: vec![look.to_string()],
                ..Network::default()
            }
        };
        let around = AROUND.get_or_init(|| Around::new(own("198.18.0.1"), Box::new(look)));
        around.refresh();
        assert_eq!(around.outside().network.domains, ["2"]);
        assert!(!around.is_due(Duration::from_secs(1000)));
        around.refresh();
        assert_eq!(around.outside().network.domains, ["3"]);
        assert!(
            around.is_due(Duration::from_secs(1000)),
            "it failed after that look began"
        );
    }

    #[test]
    fn the_same_network_keeps_its_answers() {
        let around = Around::new(own("198.18.0.1"), Box::new(Network::default));
        let first = around.outside();
        around.refresh();
        assert!(Arc::ptr_eq(&first, &around.outside()));
    }

    #[tokio::test]
    async fn placeholders_are_looked_up_outside() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let servers = vec![server.local_addr().unwrap()];
        let network = move || Network {
            servers: servers.clone(),
            ..Network::default()
        };
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                let records = match crate::dns::tests::qtype_of(&buf[..n]) {
                    1 => &[(1, 60, vec![9, 9, 9, 9])][..],
                    _ => &[],
                };
                let reply = crate::dns::tests::reply(&buf[..n], 0, false, records);
                server.send_to(&reply, from).await.unwrap();
            }
        });
        let around = Around::new(own("198.18.0.1"), Box::new(network));
        let found = vec![at("10.1.2.3:443")];
        assert_eq!(around.resolve("nas.lan", 443, found.clone()).await.unwrap(), found);
        let found = vec![at("198.18.7.7:443")];
        assert_eq!(
            around.resolve("example.com", 443, found).await.unwrap(),
            [at("9.9.9.9:443")]
        );
    }

    #[tokio::test]
    async fn a_public_resolver_is_asked_only_if_the_one_nearby_cannot_be() {
        let public = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let broken = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let [public_at, broken_at] = [&public, &broken].map(|server| server.local_addr().unwrap());
        for (server, code) in [(public, 0), (broken, 2)] {
            tokio::spawn(async move {
                let mut buf = [0; 512];
                loop {
                    let (n, from) = server.recv_from(&mut buf).await.unwrap();
                    let reply = crate::dns::tests::reply(&buf[..n], code, false, &[(1, 60, vec![9, 9, 9, 9])]);
                    server.send_to(&reply, from).await.unwrap();
                }
            });
        }
        let resolve = async |server| {
            let network = move || Network {
                servers: vec![server],
                ..Network::default()
            };
            let around = Around {
                public: resolver(vec![public_at]),
                ..Around::new(own("198.18.0.1"), Box::new(network))
            };
            around.resolve("example.com", 443, vec![at("198.18.7.7:443")]).await
        };
        // No socket may send there unless it says so before.
        let forbidden = at("255.255.255.255:53");
        assert_eq!(resolve(forbidden).await.unwrap(), [at("9.9.9.9:443")]);
        assert!(
            resolve(broken_at).await.is_err(),
            "it was asked, and that is its answer"
        );
    }

    #[test]
    fn resolv_conf_names_servers_and_domains() {
        let text = "# comment\nnameserver 192.168.1.1\n nameserver\t2001:db8::1 ; more\nnameserver 127.0.0.53\n\
                    nameserver 198.18.0.2\nnameserver fe80::1%eth0\nnameserver nonsense\noptions edns0\n\
                    search lan Office.example. . \n";
        assert_eq!(
            read_resolv_conf(text),
            Network {
                servers: vec![at("192.168.1.1:53"), at("[2001:db8::1]:53")],
                domains: vec!["lan".into(), "Office.example".into()],
                ..Network::default()
            }
        );
        assert_eq!(
            read_resolv_conf("domain lan\nsearch corp.example").domains,
            ["corp.example"]
        );
        assert_eq!(read_resolv_conf(""), Network::default());
        assert_eq!(PUBLIC.ip(), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn the_default_route_with_the_lowest_metric_counts() {
        let v4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            northstar0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            down0\t00000000\t0101A8C0\t0002\t0\t0\t1\t00000000\t0\t0\t0\n\
            *\t00000000\t00000000\t0201\t0\t0\t2\t00000000\t0\t0\t0\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(default_v4(v4).as_deref(), Some(c"eth0"));
        assert_eq!(default_v4(v4.lines().next().unwrap()), None);
        let zero = "00000000000000000000000000000000";
        let gateway = "fe800000000000000000000000000001";
        let v6 = format!(
            "20010db8000000000000000000000000 40 {zero} 00 {zero} 00000100 00000001 00000000 00000001     eth1\n\
             {zero} 01 {zero} 00 {zero} 00000001 00000001 00000000 00000001 northstar0\n\
             {zero} 00 {zero} 00 {gateway} 00000400 00000001 00000000 00000003    wlan0\n\
             {zero} 00 {zero} 00 {gateway} 00000064 00000001 00000000 00000003     eth0\n\
             {zero} 00 {zero} 00 {zero} ffffffff 00000001 00000000 00200200       lo\n"
        );
        assert_eq!(default_v6(&v6).as_deref(), Some(c"eth0"));
        assert_eq!(default_v6(&v6[v6.len() - 150..]), None, "nothing is behind that");
    }
}
