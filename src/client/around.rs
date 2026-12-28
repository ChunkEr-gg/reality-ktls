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
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;

use super::tun::{self, is_placeholder};
use crate::dns::{DnsConfig, Resolver};
use crate::net;
use crate::util::{lock, read, write};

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

/// The addresses of the client on the ways out, for IPv4 and IPv6.
pub type Place = [Option<IpAddr>; 2];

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
    /// Where the client went last, once it has moved.
    place: watch::Sender<Place>,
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
        *write(&AROUND) = Some(Arc::new(around));
        ON.store(true, Ordering::Release);
        Guard(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        ON.store(false, Ordering::Release);
        *write(&AROUND) = None;
    }
}

pub fn current() -> Option<Arc<Around>> {
    if !ON.load(Ordering::Acquire) {
        return None;
    }
    read(&AROUND).clone()
}

/// The addresses of a name, given what the system found.
pub async fn real(host: &str, port: u16, found: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    match current() {
        Some(around) => around.resolve(host, port, found).await,
        None => Ok(found),
    }
}

/// Waits until the client has moved to another network and `socket` can only
/// hang, which the system would let it do for up to two minutes.
pub async fn left_behind(socket: &TcpStream) {
    match (current(), socket.local_addr()) {
        (Some(around), Ok(own)) => around.lost(own.ip().to_canonical()).await,
        _ => std::future::pending().await,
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
            place: watch::Sender::default(),
            public: resolver(vec![PUBLIC]),
        }
    }

    fn latest(&self) -> MutexGuard<'_, Latest> {
        lock(&self.latest)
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
        source(to, |_| Ok(())).is_ok_and(|from| self.own.contains(&from))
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

    /// The client is in another place now.
    pub fn moved(&self, place: Place) {
        self.forget();
        self.place.send_replace(place);
    }

    /// Waits until this address has gone from the machine and another one is
    /// there instead. Without another one the same network may still come back,
    /// and its connections go on as if nothing had happened.
    async fn lost(&self, own: IpAddr) {
        let is_lost = |place: &Place| {
            let now = place[usize::from(own.is_ipv6())];
            now.is_some_and(|now| now != own)
                && UdpSocket::bind((own, 0)).is_err_and(|e| e.kind() == io::ErrorKind::AddrNotAvailable)
        };
        let _ = self.place.subscribe().wait_for(is_lost).await;
    }

    /// Where the client is. That changes with the network, even if the
    /// interface is the same.
    pub fn place(&self) -> Place {
        // Nothing is sent there.
        const FAR: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)), 53);
        [PUBLIC, FAR].map(|to| {
            let device = self.device(to)?;
            source(to, |probe| bind_to_device(probe, &device, to.is_ipv6())).ok()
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

/// The address that the system would send from to reach `to`. Connecting a UDP
/// socket sends nothing, but the system picks an address for it.
fn source(to: SocketAddr, prepare: impl FnOnce(&UdpSocket) -> io::Result<()>) -> io::Result<IpAddr> {
    let probe = UdpSocket::bind(net::any_port(to))?;
    prepare(&probe)?;
    probe.connect(to)?;
    Ok(probe.local_addr()?.ip())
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
    {
        let _ = v6;
        net::set_option(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, device.to_bytes())
    }
    #[cfg(not(target_os = "linux"))]
    {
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
        net::set_option(fd, level, option, &index)
    }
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
mod tests;
