//! Outbound dialing with destination policy, PROXY
//! protocol v2, socket options, and systemd integration.

use std::cell::RefCell;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::sync::RwLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use crate::util::{checked, read, turn, write};

/// Addresses the server itself owns (all interfaces), refreshed periodically,
/// so authenticated users cannot hairpin into local services.
pub struct LocalAddrs {
    addrs: RwLock<Vec<IpAddr>>,
}

impl Default for LocalAddrs {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalAddrs {
    pub fn new() -> Self {
        let me = Self::with_addrs(Vec::new());
        me.refresh();
        me
    }

    /// A fixed address list (no interface lookup); used by tests and tools.
    pub fn with_addrs(addrs: Vec<IpAddr>) -> Self {
        Self {
            addrs: RwLock::new(addrs),
        }
    }

    /// Re-reads interface addresses (getifaddrs). On failure the previous
    /// list is kept.
    pub fn refresh(&self) {
        if let Some(list) = read_interface_addrs() {
            *write(&self.addrs) = list;
        }
    }

    /// The current list.
    pub fn addrs(&self) -> Vec<IpAddr> {
        read(&self.addrs).clone()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        read(&self.addrs).contains(&ip)
    }
}

fn read_interface_addrs() -> Option<Vec<IpAddr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer; on success the list is freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list returned by getifaddrs, valid until freeifaddrs.
        let ifa = unsafe { &*cur };
        // SAFETY: null, or an address of the kind its family says.
        out.extend(unsafe { read_sockaddr(ifa.ifa_addr) }.map(|addr| addr.ip()));
        cur = ifa.ifa_next;
    }
    // SAFETY: `head` came from a successful getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    Some(out)
}

// ---------------------------------------------------------------------------
// Address policy
// ---------------------------------------------------------------------------

/// The IPv4 addresses in an IPv6 address, by any known transition scheme.
pub fn embedded_v4s(ip: Ipv6Addr) -> impl Iterator<Item = Ipv4Addr> {
    let s = ip.segments();
    let v4 = |high: u16, low: u16| Ipv4Addr::from(u32::from(high) << 16 | u32::from(low));
    let at_the_end = matches!(
        s,
        [0, 0, 0, 0, 0, 0xffff, ..] // ::ffff:0:0/96 IPv4-mapped
            | [0, 0, 0, 0, 0, 0, ..] // ::/96 IPv4-compatible
            | [0, 0, 0, 0, 0xffff, 0, ..] // ::ffff:0:a.b.c.d IPv4-translated (SIIT)
            | [0x64, 0xff9b, 0, 0, 0, 0, ..] // 64:ff9b::/96 NAT64
            | [.., 0 | 0x0200, 0x5efe, _, _] // ISATAP: interface identifier 0000:5efe or 0200:5efe
    );
    // 2002::/16
    let is_6to4 = s[0] == 0x2002;
    // 2001::/32: the server is in bits 32..64, the client is the bitwise NOT
    // of the last 32.
    let is_teredo = s[0] == 0x2001 && s[1] == 0;
    [
        is_6to4.then(|| v4(s[1], s[2])),
        is_teredo.then(|| v4(!s[6], !s[7])),
        is_teredo.then(|| v4(s[2], s[3])),
        at_the_end.then(|| v4(s[6], s[7])),
    ]
    .into_iter()
    .flatten()
}

/// The address itself and every IPv4 address in it.
fn forms(ip: IpAddr) -> impl Iterator<Item = IpAddr> {
    let embedded = match ip {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => Some(embedded_v4s(v6)),
    };
    std::iter::once(ip).chain(embedded.into_iter().flatten().map(IpAddr::V4))
}

fn range_blocked_v4(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [0 | 10 | 127, ..]
            | [100, 64..=127, ..] // CGNAT
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 0, _] // 192.0.0.0/24 IETF
            | [192, 0, 2, _] // TEST-NET-1
            | [192, 88, 99, _] // 6to4 relay anycast
            | [198, 18 | 19, ..] // benchmarking
            | [198, 51, 100, _] // TEST-NET-2
            | [203, 0, 113, _] // TEST-NET-3
            | [224..=255, ..] // multicast, reserved, broadcast
    )
}

fn range_blocked_v6(ip: Ipv6Addr) -> bool {
    embedded_v4s(ip).any(range_blocked_v4)
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || matches!(
            ip.segments(),
            [0x64, 0xff9b, 1, ..] // 64:ff9b:1::/48
                | [0x100, 0, 0, 0, ..] // 100::/64 discard-only
                | [0x2001, 0..=0x1ff, ..] // 2001::/23 IETF protocol assignments
                | [0x2001, 0xdb8, ..] // documentation
                | [0x3fff, 0..=0xfff, ..] // 3fff::/20 documentation
                | [0x5f00, ..] // 5f00::/16 SRv6 SIDs
                | [0xfc00..=0xfdff, ..] // ULA
                | [0xfe80..=0xfebf, ..] // link-local
                | [0xfec0..=0xfeff, ..] // site-local
        )
}

fn range_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => range_blocked_v4(ip),
        IpAddr::V6(ip) => range_blocked_v6(ip),
    }
}

/// Whether an address is no destination on the internet. A server that keeps
/// its users out of private networks refuses all of these.
#[cfg(feature = "client")]
pub fn is_private(ip: IpAddr) -> bool {
    range_blocked(ip.to_canonical())
}

/// Linux also routes unspecified addresses to loopback on connect. Check
/// transition addresses against the same IPv4 destination policy.
pub fn targets_monitor(target: SocketAddr, monitor: SocketAddr) -> bool {
    target.port() == monitor.port() && forms(target.ip()).any(|ip| ip == monitor.ip() || ip.is_unspecified())
}

/// Whether a destination is refused: unless `allow_private`, every
/// non-global address (loopback, RFC1918, CGNAT, link-local, multicast,
/// broadcast, documentation, benchmarking, reserved, unspecified, IPv6 ULA,
/// site-local, NAT64-mapped private, IPv4-mapped/compatible forms of all of
/// these, 6to4/Teredo embedding private IPv4, discard-only 100::/64) and
/// always the server's own addresses.
pub fn is_blocked(ip: IpAddr, allow_private: bool, local: &LocalAddrs) -> bool {
    // Link-local service endpoints, carrier NAT and cloud control planes must
    // stay unreachable even on deployments which opt into LAN access.
    let infrastructure = |addr| match addr {
        IpAddr::V4(v4) => matches!(v4.octets(), [169, 254, ..] | [100, 64..=127, ..] | [168, 63, 129, 16]),
        IpAddr::V6(v6) => matches!(
            v6.segments(),
            [0xfe80..=0xfebf, ..]
                | [0xfd00, 0x0ec2, ..]
                | [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x254]
                // RFC 8215 Local-Use NAT64 can embed IPv4 at multiple
                // prefix lengths (/32../96), so block unconditionally.
                | [0x0064, 0xff9b, 1, ..]
        ),
    };
    let own = read(&local.addrs);
    // Loopback is "own" only when private destinations are refused anyway.
    let own = |addr: IpAddr| !(allow_private && addr.is_loopback()) && own.contains(&addr);
    forms(ip).any(|addr| own(addr) || infrastructure(addr)) || (!allow_private && range_blocked(ip))
}

// ---------------------------------------------------------------------------
// Dialing
// ---------------------------------------------------------------------------

/// Interleaves address families, starting with the family of the first address.
pub(crate) fn interleave(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.len() <= 1 {
        return addrs;
    }
    let is_v6 = |a: &SocketAddr| a.ip().to_canonical().is_ipv6();
    let first_v6 = addrs.first().is_some_and(is_v6);
    let (mut a, mut b): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|x| is_v6(x) == first_v6);
    if b.is_empty() {
        return a;
    }
    a.reverse();
    b.reverse();
    let mut out = Vec::with_capacity(a.len() + b.len());
    loop {
        match (a.pop(), b.pop()) {
            (None, None) => break,
            (x, y) => {
                out.extend(x);
                out.extend(y);
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
use libc::TCP_NOTSENT_LOWAT;
/// From <netinet/tcp.h>. Missing in `libc`.
#[cfg(target_os = "macos")]
const TCP_NOTSENT_LOWAT: libc::c_int = 0x201;

/// Unsent bytes a relayed socket may hold before it stops being writable.
/// Data waits in the sender (the pipe or the peer's socket) instead of
/// piling up in this socket's queue: less memory per connection and less
/// buffering delay, at full throughput (in-flight data is not limited).
pub const NOTSENT_LOWAT: i32 = 128 * 1024;

/// Initial socket options for every relayed TCP connection, client or destination:
/// TCP_NODELAY and TCP_NOTSENT_LOWAT. Best effort.
pub fn tune_stream(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let _ = setsockopt_int(s.as_raw_fd(), libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT, NOTSENT_LOWAT);
}

/// Enables TCP keepalive and bounded retransmit timeout (`TCP_USER_TIMEOUT`)
/// on authenticated client sockets and outbound destination sockets so silent
/// NAT/network drops don't pin file descriptors and connection slots.
pub fn enable_keepalive(s: &TcpStream) {
    let fd = s.as_raw_fd();
    let _ = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    #[cfg(target_os = "linux")]
    let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60);
    #[cfg(target_os = "macos")]
    let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPALIVE, 60);
    let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15);
    let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4);
    #[cfg(target_os = "linux")]
    let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 30_000);
}

/// Clear the per-socket override and use the kernel's tcp_notsent_lowat setting.
pub fn restore_default_notsent_lowat(s: &TcpStream) {
    let _ = setsockopt_int(s.as_raw_fd(), libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT, 0);
}

/// The kernel reports `s` as readable once it holds so many bytes, or ended.
pub fn set_receive_lowat(s: &TcpStream, bytes: i32) -> io::Result<()> {
    setsockopt_int(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVLOWAT, bytes)
}

/// Bytes that wait in `s` to be read, without the end of the stream.
pub fn queued(s: &TcpStream) -> usize {
    let mut n = 0_i32;
    // SAFETY: `FIONREAD` writes one int.
    let r = unsafe { libc::ioctl(s.as_raw_fd(), libc::FIONREAD, &raw mut n) };
    if r < 0 { 0 } else { n.max(0) as usize }
}

/// `try_write_vectored` that leaves what does not fill a packet to the next
/// write. Without one, that goes out with the next acknowledgement, or 200 ms
/// later.
pub fn try_write_more(s: &TcpStream, parts: &[io::IoSlice<'_>]) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        s.try_io(Interest::WRITABLE, || {
            // SAFETY: all-zero is a valid msghdr. `IoSlice` has the layout of `iovec`, and `parts` outlives the call.
            let n = unsafe {
                let mut msg: libc::msghdr = mem::zeroed();
                msg.msg_iov = parts.as_ptr().cast_mut().cast();
                msg.msg_iovlen = parts.len() as _;
                libc::sendmsg(s.as_raw_fd(), &raw const msg, libc::MSG_MORE | libc::MSG_NOSIGNAL)
            };
            checked(n).map(|n| n as usize)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        s.try_write_vectored(parts)
    }
}

pub const MAX_PARALLEL_DIALS: usize = 4;

/// Happy-Eyeballs connect over already-vetted addresses, for a stream that is
/// going to be relayed.
pub async fn race_connect(addrs: Vec<SocketAddr>, he_delay: Duration, overall: Duration) -> io::Result<TcpStream> {
    let stream = race_dial(addrs, he_delay, overall).await?;
    tune_stream(&stream);
    enable_keepalive(&stream);
    Ok(stream)
}

/// `race_connect` without the options of a relayed stream.
pub async fn race_dial(addrs: Vec<SocketAddr>, he_delay: Duration, overall: Duration) -> io::Result<TcpStream> {
    race_addresses(&interleave(addrs), Instant::now() + overall, he_delay, connect).await
}

/// `TcpStream::connect`, but around the client's own TUN device.
pub async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    #[cfg(feature = "client")]
    if let Some(around) = crate::client::around::current() {
        return around.connect(addr).await;
    }
    TcpStream::connect(addr).await
}

/// Stagger launches under one deadline. Only retire an attempt when all slots
/// are occupied and another address is still waiting for one.
pub async fn race_addresses<T, F>(
    addresses: &[SocketAddr],
    deadline: Instant,
    max_stagger: Duration,
    mut dial: impl FnMut(SocketAddr) -> F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: Future<Output = io::Result<T>> + Send + 'static,
{
    if let [only] = addresses {
        return tokio::time::timeout_at(deadline, dial(*only))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
    }
    let mut remaining = addresses.iter().copied();
    let mut pending = JoinSet::new();
    let mut order = std::collections::VecDeque::<(tokio::task::AbortHandle, Instant)>::new();
    let mut last = io::Error::new(io::ErrorKind::NotConnected, "no addresses");
    let mut next_launch = Instant::now();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if pending.len() < MAX_PARALLEL_DIALS
            && now >= next_launch
            && let Some(addr) = remaining.next()
        {
            // Give a dial up to four candidate shares measured at launch.
            // Becoming eligible for replacement only matters under contention.
            let candidates = remaining.len() + pending.len() + 1;
            let budget = (deadline - now) / u32::try_from(candidates).unwrap_or(u32::MAX)
                * MAX_PARALLEL_DIALS.min(candidates) as u32;
            order.push_back((pending.spawn(dial(addr)), now + budget));
            let share = (deadline - now) / u32::try_from(remaining.len() + 1).unwrap_or(u32::MAX);
            next_launch = if pending.len() == MAX_PARALLEL_DIALS {
                order[0].1
            } else {
                now + max_stagger.min(share)
            };
        }
        if pending.is_empty() {
            return Err(last);
        }
        tokio::select! {
            biased;
            result = pending.join_next_with_id() => {
                let id = match result.expect("a dial is pending") {
                    Ok((_, Ok(value))) => return Ok(value),
                    Ok((id, Err(error))) => { last = error; id }
                    Err(error) => {
                        let id = error.id();
                        if !error.is_cancelled() { last = io::Error::other(error); }
                        id
                    }
                };
                order.retain(|(task, _)| task.id() != id);
                next_launch = Instant::now();
            }
            _ = sleep_until(next_launch), if remaining.len() > 0 => {
                if pending.len() == MAX_PARALLEL_DIALS {
                    // Wait for its cancellation before reusing the slot.
                    order[0].0.abort();
                    next_launch = deadline;
                }
            }
            _ = sleep_until(deadline) => return Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

/// A port for a socket of both families, or 0 if the system finds a good one
/// itself. A Mac looks only whether IPv6 has it (`in6_pcblookup_local`). If
/// an IPv4 socket has it too, that one gets what comes by IPv4. For IPv4, it
/// looks at the sockets of both families.
fn free_udp_port() -> io::Result<u16> {
    if cfg!(target_os = "linux") {
        return Ok(0);
    }
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    Ok(sock.local_addr()?.port())
}

/// An unconnected dual-stack UDP socket on a free port of [::] (falls back to
/// 0.0.0.0:0 when IPv6 is unavailable). Sends to IPv4 destinations use
/// v4-mapped addresses transparently; `recv_batch` gives sources un-mapped.
pub struct DualUdp {
    pub sock: UdpSocket,
    pub v6: bool,
    /// Datagrams of this size and up are sent one by one.
    gso_limit: AtomicUsize,
}

/// Everything one recvmmsg slot points at besides the packet bytes.
#[cfg(target_os = "linux")]
struct UdpSlot {
    iov: libc::iovec,
    name: libc::sockaddr_in6,
    gro: GroControl,
}

/// A Linux UDP_GRO control message carries the segment length as an int.
/// C layout leaves room for the trailing alignment padding on 64-bit hosts.
#[cfg(target_os = "linux")]
#[repr(C)]
struct GroControl {
    header: libc::cmsghdr,
    segment: libc::c_int,
}

#[cfg(target_os = "linux")]
impl GroControl {
    /// Reject truncated payloads and aggregates with missing boundaries.
    #[allow(clippy::unnecessary_cast, reason = "socklen_t on musl")]
    fn segment_size(&self, msg: &libc::msghdr, bytes: usize) -> Option<usize> {
        if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
            return None;
        }
        if msg.msg_controllen == 0 {
            return Some(bytes);
        }
        let len = mem::size_of::<libc::cmsghdr>() + mem::size_of::<libc::c_int>();
        if self.header.cmsg_level != libc::SOL_UDP
            || self.header.cmsg_type != libc::UDP_GRO
            || self.header.cmsg_len as usize != len
            || (msg.msg_controllen as usize) < len
        {
            return None;
        }
        let size = usize::try_from(self.segment).ok()?;
        // Bound the expansion even for tiny segments. Linux 6.8 accepts
        // up to 128 on transmit, twice the size of our own send batches.
        (size != 0 && size <= bytes && bytes.div_ceil(size) <= 128).then_some(size)
    }
}

/// Most receive slots in one recvmmsg. A slot may contain a GRO aggregate.
const RECV_BATCH: usize = 32;
/// Most datagrams one GSO send may carry (`UDP_MAX_SEGMENTS`).
pub const GSO_MAX: usize = 64;
/// Most payload one GSO send may carry: the IPv4 limit for the whole packet.
pub const GSO_BYTES: usize = 65_507;

/// How many datagrams from the front one GSO send can carry: equal sizes, of
/// which the last may be shorter.
fn gso_run(mut lengths: impl Iterator<Item = usize>) -> usize {
    let Some(segment) = lengths.next() else {
        return 0;
    };
    let mut run = 1;
    let mut last = segment;
    for next in lengths.take(GSO_MAX - 1) {
        if last != segment || next > segment || next == 0 || run * segment + next > GSO_BYTES {
            break;
        }
        last = next;
        run += 1;
    }
    run
}

/// Whether the kernel knows UDP GSO (Linux 4.18). An older one would ignore
/// the request and send a run as a single datagram.
fn gso_known(sock: &UdpSocket) -> bool {
    #[cfg(target_os = "linux")]
    {
        static KNOWN: OnceLock<bool> = OnceLock::new();
        *KNOWN.get_or_init(|| getsockopt_i32(sock.as_raw_fd(), libc::SOL_UDP, libc::UDP_SEGMENT).is_ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock;
        false
    }
}

impl DualUdp {
    pub fn bind() -> io::Result<Self> {
        // A host can create AF_INET6 sockets yet refuse to bind them (IPv6
        // disabled by sysctl): any failure on the dual-stack path falls back
        // to IPv4 rather than failing the association.
        let dual = || -> io::Result<std::net::UdpSocket> {
            let fd = new_socket(libc::AF_INET6, libc::SOCK_DGRAM)?;
            setsockopt_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
            // Somebody else can be faster.
            let mut tries = 5;
            while let Err(e) = bind_fd(&fd, SocketAddr::from((Ipv6Addr::UNSPECIFIED, free_udp_port()?))) {
                tries -= 1;
                if tries == 0 || e.kind() != io::ErrorKind::AddrInUse {
                    return Err(e);
                }
            }
            Ok(std::net::UdpSocket::from(fd))
        };
        let (std_sock, v6) = match dual() {
            Ok(sock) => (sock, true),
            Err(_) => {
                let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
                sock.set_nonblocking(true)?;
                (sock, false)
            }
        };
        Self::from_std(std_sock, v6)
    }

    /// A socket on one address of this host, on any free port.
    #[cfg(feature = "client")]
    pub fn on(ip: IpAddr) -> io::Result<Self> {
        let sock = std::net::UdpSocket::bind((ip, 0))?;
        sock.set_nonblocking(true)?;
        Self::from_std(sock, ip.is_ipv6())
    }

    /// Has the kernel hold more datagrams while the worker is busy: its
    /// default is full after about 90, which is 1 ms at 1 Gbit/s. Only for a
    /// socket whose reader waits for nothing else. Where it waits for a slow
    /// client, a deep queue is a long delay. The system's `rmem_max` applies.
    pub fn expect_bursts(&self) {
        // Linux doubles what is set, to cover its own bookkeeping. Elsewhere
        // the default can be deeper than this already (macOS: 768 KiB).
        const DEEP: i32 = 512 * 1024;
        const REPORTED: i32 = if cfg!(target_os = "linux") { 2 * DEEP } else { DEEP };
        if self.receive_buffer() < REPORTED {
            let _ = setsockopt_int(self.sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, DEEP);
        }
    }

    /// A private VLESS socket may pause for a slow tunnel. For a busy
    /// responder allow one more default queue of scheduling slack, capped
    /// at 512 KiB after Linux doubles the requested size.
    pub fn allow_reply_burst(&self) {
        let current = self.receive_buffer();
        let request = current.min(256 * 1024);
        if current > 0 && current < request * 2 {
            let _ = setsockopt_int(self.sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, request);
        }
    }

    pub fn receive_buffer(&self) -> i32 {
        getsockopt_i32(self.sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap_or(0)
    }

    fn from_std(sock: std::net::UdpSocket, v6: bool) -> io::Result<Self> {
        // Both the SOCKS listener and outbound sockets read via recv_batch,
        // which splits GRO before parsing any application headers. Older
        // kernels simply continue to deliver one datagram per message.
        #[cfg(target_os = "linux")]
        let _ = setsockopt_int(sock.as_raw_fd(), libc::SOL_UDP, libc::UDP_GRO, 1);
        let sock = UdpSocket::from_std(sock)?;
        let gso_limit = AtomicUsize::new(if gso_known(&sock) { usize::MAX } else { 0 });
        Ok(Self { sock, v6, gso_limit })
    }

    /// `to` in the socket's own address family.
    fn native(&self, to: SocketAddr) -> io::Result<SocketAddr> {
        Ok(match (self.v6, to) {
            (true, SocketAddr::V4(a)) => SocketAddr::new(IpAddr::V6(a.ip().to_ipv6_mapped()), a.port()),
            (false, SocketAddr::V6(a)) => match a.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
                None => return Err(io::Error::new(io::ErrorKind::InvalidInput, "ipv6 unavailable")),
            },
            (_, other) => other,
        })
    }

    pub async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        self.sock.send_to(data, self.native(to)?).await
    }

    /// Sends datagrams to one peer, in order. A run of equal sizes goes out in
    /// one system call that the kernel cuts up again (UDP GSO). As with any
    /// UDP, a datagram that cannot be sent is dropped.
    pub async fn send_all<T: AsRef<[u8]> + Sync>(&self, datagrams: &[T], to: SocketAddr) {
        let mut rest = datagrams;
        while let Some(first) = rest.first() {
            let segment = first.as_ref().len();
            let gso = segment < self.gso_limit.load(Ordering::Relaxed);
            let (run, after) = rest.split_at(if gso {
                gso_run(rest.iter().map(|d| d.as_ref().len()))
            } else {
                1
            });
            rest = after;
            if run.len() > 1 && self.send_gso(run, segment, to).await {
                continue;
            }
            for datagram in run {
                let _ = self.send_to(datagram.as_ref(), to).await;
            }
        }
    }

    /// Up to `GSO_MAX` equal-sized packets in contiguous runs. Each run
    /// starts on a packet boundary, including on the non-GSO path.
    pub async fn send_equal(&self, runs: &[&[u8]], segment: usize, to: SocketAddr) {
        let bytes: usize = runs.iter().map(|r| r.len()).sum();
        debug_assert!(runs.iter().all(|r| !r.is_empty() && r.len().is_multiple_of(segment)));
        if segment < self.gso_limit.load(Ordering::Relaxed)
            && bytes <= GSO_BYTES
            && bytes <= segment * GSO_MAX
            && self.send_gso(runs, segment, to).await
        {
            return;
        }
        for run in runs {
            for packet in run.chunks_exact(segment) {
                let _ = self.send_to(packet, to).await;
            }
        }
    }

    /// Like send_all for consecutive datagrams in one buffer. Give the
    /// kernel one slice per GSO run instead of building a list of slices
    /// and then having both userspace and the kernel walk an iovec array.
    #[cfg(feature = "client")]
    pub async fn send_packed(&self, bytes: &[u8], mut ends: &[usize], to: SocketAddr) {
        let mut start = 0;
        while let Some(&first) = ends.first() {
            let segment = first - start;
            let n = if segment < self.gso_limit.load(Ordering::Relaxed) {
                let mut at = start;
                gso_run(ends.iter().map(|&end| end - mem::replace(&mut at, end)))
            } else {
                1
            };
            let end = ends[n - 1];
            let run = &bytes[start..end];
            if n == 1 {
                let _ = self.send_to(run, to).await;
            } else if !self.send_gso(&[run], segment, to).await {
                // A multi-packet run never includes an empty datagram.
                for packet in run.chunks(segment) {
                    let _ = self.send_to(packet, to).await;
                }
            }
            start = end;
            ends = &ends[n..];
        }
    }

    /// False only if the datagrams should be retried individually.
    async fn send_gso<T: AsRef<[u8]> + Sync>(&self, run: &[T], segment: usize, to: SocketAddr) -> bool {
        #[cfg(target_os = "linux")]
        {
            match self.send_run(run, segment, to).await {
                // Too long for the path, or no GSO on the way out.
                Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EMSGSIZE | libc::EIO)) => {
                    self.gso_limit.fetch_min(segment, Ordering::Relaxed);
                    false
                }
                _ => true,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (run, segment, to);
            false
        }
    }

    #[cfg(target_os = "linux")]
    async fn send_run<T: AsRef<[u8]> + Sync>(&self, run: &[T], segment: usize, to: SocketAddr) -> io::Result<()> {
        let to = self.native(to)?;
        let segment = u16::try_from(segment).map_err(|_| io::ErrorKind::InvalidInput)?;
        let fd = self.sock.as_raw_fd();
        let send = || {
            let mut iov = [NO_IOVEC; GSO_MAX];
            for (v, d) in iov.iter_mut().zip(run) {
                let d = d.as_ref();
                *v = libc::iovec {
                    iov_base: d.as_ptr().cast_mut().cast(),
                    iov_len: d.len(),
                };
            }
            let (mut name, name_len) = to_sockaddr(to);
            // `u64` for the alignment of `cmsghdr`.
            let mut control = [0_u64; 4];
            // SAFETY: all-zero is a valid msghdr. Every pointer in it is to a
            // local or to `run`, which outlive the call; `control` has room
            // for the one u16 message; sendmsg does not write to any of them.
            let sent = unsafe {
                let mut msg: libc::msghdr = mem::zeroed();
                msg.msg_name = (&raw mut name).cast();
                msg.msg_namelen = name_len;
                msg.msg_iov = iov.as_mut_ptr();
                msg.msg_iovlen = run.len().min(GSO_MAX) as _;
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = libc::CMSG_SPACE(mem::size_of::<u16>() as u32) as _;
                let head = libc::CMSG_FIRSTHDR(&raw const msg);
                (*head).cmsg_level = libc::SOL_UDP;
                (*head).cmsg_type = libc::UDP_SEGMENT;
                (*head).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
                libc::CMSG_DATA(head).cast::<u16>().write_unaligned(segment);
                libc::sendmsg(fd, &raw const msg, 0)
            };
            checked(sent).map(drop)
        };
        self.sock.async_io(Interest::WRITABLE, send).await
    }

    /// Waits for datagrams and gives `take` one batch in socket order.
    /// The buffer belongs to the thread, so an idle socket costs
    /// no memory, and its slots take any datagram: what small ones leave
    /// untouched is never allocated. `take` must not call this again.
    pub async fn recv_batch<T>(&self, mut take: impl FnMut(&[(&[u8], SocketAddr)]) -> T) -> io::Result<T> {
        const SLOT: usize = 64 * 1024;
        thread_local! {
            static SLOTS: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        let fd = self.sock.as_raw_fd();
        loop {
            turn::next().await;
            self.sock.readable().await?;
            let received = self.sock.try_io(Interest::READABLE, || {
                SLOTS.with_borrow_mut(|slots| {
                    if slots.is_empty() {
                        *slots = vec![0; RECV_BATCH * SLOT];
                    }
                    let mut batch = [(&[][..], SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))); RECV_BATCH];
                    let mut len = 0;
                    #[cfg(target_os = "linux")]
                    {
                        // SAFETY: the C headers, address, iovec and segment size
                        // contain only integers and raw pointers. All may be zero.
                        let (mut parts, mut msgs): ([UdpSlot; RECV_BATCH], [libc::mmsghdr; RECV_BATCH]) =
                            unsafe { mem::zeroed() };
                        for ((msg, part), slot) in msgs.iter_mut().zip(&mut parts).zip(slots.as_chunks_mut::<SLOT>().0)
                        {
                            part.iov = libc::iovec {
                                iov_base: slot.as_mut_ptr().cast(),
                                iov_len: SLOT,
                            };
                            msg.msg_hdr.msg_control = (&raw mut part.gro).cast();
                            msg.msg_hdr.msg_controllen = mem::size_of::<GroControl>() as _;
                            msg.msg_hdr.msg_name = (&raw mut part.name).cast();
                            msg.msg_hdr.msg_namelen = mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                            msg.msg_hdr.msg_iov = &raw mut part.iov;
                            msg.msg_hdr.msg_iovlen = 1;
                        }
                        // SAFETY: each header points at its own name, iovec,
                        // control message and slot. All outlive this call.
                        let n = unsafe {
                            libc::recvmmsg(
                                fd,
                                msgs.as_mut_ptr(),
                                RECV_BATCH as _,
                                libc::MSG_DONTWAIT as _,
                                std::ptr::null_mut(),
                            )
                        };
                        let n = checked(n)? as usize;
                        let mut expanded = Vec::new();
                        for (i, msg) in msgs[..n].iter().enumerate() {
                            let data = &slots[i * SLOT..][..(msg.msg_len as usize).min(SLOT)];
                            let Some(size) = parts[i].gro.segment_size(&msg.msg_hdr, data.len()) else {
                                continue;
                            };
                            let src = from_sockaddr(&parts[i].name);
                            // Only an actual aggregate needs more than the inline
                            // batch. Keep ordinary datagrams, including empty ones,
                            // in order on either side of it.
                            if size == data.len() {
                                if expanded.is_empty() {
                                    batch[len] = (data, src);
                                    len += 1;
                                } else {
                                    expanded.push((data, src));
                                }
                            } else {
                                if expanded.is_empty() {
                                    expanded.extend_from_slice(&batch[..len]);
                                }
                                expanded.extend(data.chunks(size).map(|part| (part, src)));
                            }
                        }
                        let packets = if expanded.is_empty() { &batch[..len] } else { &expanded };
                        turn::spend(packets.len().max(n));
                        Ok(take(packets))
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        for slot in slots.as_chunks_mut::<SLOT>().0 {
                            // SAFETY: sockaddr_in6 is plain C data; all-zero is valid.
                            let mut name: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                            let mut name_len = mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                            // SAFETY: `slot` and `name` are valid writable buffers for this call.
                            let n = unsafe {
                                libc::recvfrom(
                                    fd,
                                    slot.as_mut_ptr().cast(),
                                    SLOT,
                                    libc::MSG_DONTWAIT,
                                    (&raw mut name).cast(),
                                    &raw mut name_len,
                                )
                            };
                            match checked(n) {
                                Ok(n) => batch[len] = (&slot[..(n as usize).min(SLOT)], from_sockaddr(&name)),
                                Err(e) if len == 0 => return Err(e),
                                Err(_) => break,
                            }
                            len += 1;
                        }
                        turn::spend(len);
                        Ok(take(&batch[..len]))
                    }
                })
            });
            match received {
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                done => return done,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PROXY protocol v2
// ---------------------------------------------------------------------------

/// The address an IPv4-mapped IPv6 one stands for; any other as it is.
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// Any address of the family of `to`, with a port that the system picks.
pub fn any_port(to: SocketAddr) -> SocketAddr {
    let any: IpAddr = if to.is_ipv6() {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    SocketAddr::new(any, 0)
}

/// PROXY protocol v2 header (PROXY command, TCP over v4/v6).
/// Canonicalizes IPv4-mapped IPv6 addresses (from dual-stack `[::]` listeners)
/// so IPv4 clients emit a 28-byte TCP4 header instead of TCP6 `::ffff:x.x.x.x`.
pub fn proxy_v2_header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let (src, dst) = (canonical(src), canonical(dst));
    let (family, ips) = match (src.ip(), dst.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => (0x11, [src.octets(), dst.octets()].concat()),
        (src, dst) => {
            let v6 = |ip| match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
                IpAddr::V6(v6) => v6.octets(),
            };
            (0x21, [v6(src), v6(dst)].concat())
        }
    };
    let mut h = Vec::with_capacity(16 + ips.len() + 4);
    h.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    h.extend_from_slice(&[0x21, family]); // version 2, PROXY
    h.extend_from_slice(&(ips.len() as u16 + 4).to_be_bytes());
    h.extend_from_slice(&ips);
    h.extend_from_slice(&src.port().to_be_bytes());
    h.extend_from_slice(&dst.port().to_be_bytes());
    h
}

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

/// SO_LINGER {on, 0}: the next close sends RST instead of FIN.
pub fn set_linger_zero(sock: &TcpStream) {
    let on = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let _ = set_option(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, &on);
}

fn new_socket(domain: i32, ty: i32) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    let ty = ty | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: plain socket(2) call; the result is checked.
    let fd = checked(unsafe { libc::socket(domain, ty, 0) })?;
    // SAFETY: `fd` is a fresh, valid descriptor we exclusively own.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    #[cfg(not(target_os = "linux"))]
    {
        close_on_exec(&socket)?;
        // SAFETY: fcntl F_GETFL on a descriptor we own.
        let flags = checked(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
        // SAFETY: fcntl F_SETFL on a descriptor we own.
        checked(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
        #[cfg(target_os = "macos")]
        let _ = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1);
    }
    Ok(socket)
}

pub fn close_on_exec(fd: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: fcntl F_SETFD on a descriptor that is open for the borrow.
    checked(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) }).map(drop)
}

/// `value` is what the C type of the option has: a number, a struct or bytes.
pub fn set_option<T: ?Sized>(fd: RawFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    let len = mem::size_of_val(value) as libc::socklen_t;
    // SAFETY: the kernel reads `len` bytes of `value`, which outlives the call.
    checked(unsafe { libc::setsockopt(fd, level, name, (&raw const *value).cast(), len) }).map(drop)
}

pub fn setsockopt_int(fd: RawFd, level: i32, name: i32, val: i32) -> io::Result<()> {
    set_option(fd, level, name, &val)
}

#[cfg(target_os = "linux")]
const NO_IOVEC: libc::iovec = libc::iovec {
    iov_base: std::ptr::null_mut(),
    iov_len: 0,
};

/// `addr` as the kernel takes it. An IPv4 one fills the front of the struct,
/// which its length says.
fn to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_in6, libc::socklen_t) {
    // SAFETY: all-zero is a valid sockaddr_in6.
    let mut out: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_in is smaller than sockaddr_in6, needs no
            // stricter alignment, and any bytes are valid for it.
            let sa = unsafe { &mut *(&raw mut out).cast::<libc::sockaddr_in>() };
            #[cfg(not(target_os = "linux"))]
            {
                sa.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
            }
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = a.port().to_be();
            sa.sin_addr.s_addr = u32::from(*a.ip()).to_be();
            mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            #[cfg(not(target_os = "linux"))]
            {
                out.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            out.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            out.sin6_port = a.port().to_be();
            out.sin6_addr.s6_addr = a.ip().octets();
            out.sin6_flowinfo = a.flowinfo();
            out.sin6_scope_id = a.scope_id();
            mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (out, len as libc::socklen_t)
}

/// The address at `sa`, if it is an IP one.
///
/// # Safety
/// `sa` is null, or points to an address of the kind that its family says.
pub unsafe fn read_sockaddr(sa: *const libc::sockaddr) -> Option<SocketAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: every kind of address begins like this one.
    match i32::from(unsafe { (*sa).sa_family }) {
        libc::AF_INET => {
            // SAFETY: the family says it is one.
            let sa: libc::sockaddr_in = unsafe { sa.cast::<libc::sockaddr_in>().read_unaligned() };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            Some(SocketAddr::new(ip.into(), u16::from_be(sa.sin_port)))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says it is one.
            let sa: libc::sockaddr_in6 = unsafe { sa.cast::<libc::sockaddr_in6>().read_unaligned() };
            let (ip, port) = (sa.sin6_addr.s6_addr.into(), u16::from_be(sa.sin6_port));
            Some(SocketAddrV6::new(ip, port, sa.sin6_flowinfo, sa.sin6_scope_id).into())
        }
        _ => None,
    }
}

/// The address the kernel wrote for a datagram's source, IPv4 un-mapped.
fn from_sockaddr(sa: &libc::sockaddr_in6) -> SocketAddr {
    // SAFETY: there is room for either kind.
    match unsafe { read_sockaddr((&raw const *sa).cast()) } {
        Some(SocketAddr::V6(addr)) if addr.ip().to_ipv4_mapped().is_some() => canonical(addr.into()),
        Some(addr) => addr,
        None => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    }
}

fn bind_fd(fd: &OwnedFd, addr: SocketAddr) -> io::Result<()> {
    let (sa, len) = to_sockaddr(addr);
    // SAFETY: `sa` is a valid socket address of the given length.
    checked(unsafe { libc::bind(fd.as_raw_fd(), (&raw const sa).cast(), len) }).map(drop)
}

fn bind_listener(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    // Canonicalize IPv4-mapped IPv6 addresses (e.g. [::ffff:127.0.0.1]:443) so
    // IPV6_V6ONLY=1 doesn't fail bind(2) with EINVAL.
    let addr = canonical(addr);
    let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let fd = new_socket(domain, libc::SOCK_STREAM)?;
    setsockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if addr.is_ipv6() {
        // Dual-stack only for the wildcard; a specific v6 address stays v6-only.
        let off = i32::from(!addr.ip().is_unspecified());
        setsockopt_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, off)?;
    }
    bind_fd(&fd, addr)?;
    // SAFETY: listen(2) on a bound socket we own.
    checked(unsafe { libc::listen(fd.as_raw_fd(), 4096) })?;
    Ok(std::net::TcpListener::from(fd))
}

fn getsockopt_i32(fd: RawFd, level: i32, name: i32) -> io::Result<i32> {
    let mut v: i32 = 0;
    let mut len = mem::size_of::<i32>() as libc::socklen_t;
    // SAFETY: `v` and `len` are valid for the call.
    checked(unsafe { libc::getsockopt(fd, level, name, (&raw mut v).cast(), &raw mut len) })?;
    Ok(v)
}

/// Ignore activation intended for another process. Once the PID matches,
/// an invalid count must not silently fall back to binding configured ports.
fn parse_listen_fds(pid: Option<&str>, fds: Option<&str>, my_pid: u32) -> io::Result<Option<usize>> {
    if pid.and_then(|s| s.trim().parse().ok()) != Some(my_pid) {
        return Ok(None);
    }
    let Some(fds) = fds else { return Ok(None) };
    match fds.trim().parse::<usize>() {
        Ok(0) => Ok(None),
        Ok(n @ 1..=1024) => Ok(Some(n)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LISTEN_FDS must be in 0..=1024",
        )),
    }
}

/// Called once at startup before creating the runtime or opening other sockets.
fn inherit_listeners(n: usize) -> io::Result<Vec<std::net::TcpListener>> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let fd = 3 + i as RawFd;
        // LISTEN_FDS is a claim, not proof that the descriptor is open.
        // Taking ownership of a closed fd violates OwnedFd's safety contract.
        let unusable = |e: io::Error| io::Error::new(e.kind(), format!("inherited fd {fd}: {e}"));
        let option = |name| getsockopt_i32(fd, libc::SOL_SOCKET, name).map_err(unusable);
        #[cfg(target_os = "linux")]
        let domain = option(libc::SO_DOMAIN)?;
        #[cfg(not(target_os = "linux"))]
        let domain = {
            // SAFETY: sockaddr_storage is plain C data; all-zero is valid.
            let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
            let mut len = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: getsockname writes into storage bounded by len.
            checked(unsafe { libc::getsockname(fd, (&raw mut storage).cast(), &raw mut len) }).map_err(unusable)?;
            i32::from(storage.ss_family)
        };
        if !matches!(domain, libc::AF_INET | libc::AF_INET6)
            || option(libc::SO_TYPE)? != libc::SOCK_STREAM
            // macOS cannot be asked this. Its launchd does not set LISTEN_FDS.
            || (cfg!(target_os = "linux") && option(libc::SO_ACCEPTCONN)? == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("inherited fd {fd} is not a listening TCP socket"),
            ));
        }
        // SAFETY: the service manager handed us this open listener. Startup
        // takes each descriptor once, before another thread could close it.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        close_on_exec(&owned)?;
        // O_NONBLOCK is shared with the service manager. Only register_listener
        // may set it, after a successful check and only when actually serving.
        out.push(std::net::TcpListener::from(owned));
    }
    Ok(out)
}

pub fn activated_listeners() -> io::Result<Option<Vec<std::net::TcpListener>>> {
    let pid = std::env::var("LISTEN_PID").ok();
    let fds = std::env::var_os("LISTEN_FDS");
    let count = fds.as_deref().map(|v| v.to_str().unwrap_or_default());
    parse_listen_fds(pid.as_deref(), count, std::process::id())?
        .map(inherit_listeners)
        .transpose()
}

/// Binds configured sockets if the service manager did not pass open listeners.
pub fn bind_listeners(addrs: &[SocketAddr]) -> io::Result<Vec<std::net::TcpListener>> {
    addrs.iter().map(|a| bind_listener(*a)).collect()
}

pub fn configure_listeners(listeners: &[std::net::TcpListener]) {
    // No TCP_DEFER_ACCEPT: it would hold a silent connection back from
    // `accept`, so it would reach the cover later than the cover's own
    // timing, a difference a prober can measure. Cleared, not just left
    // unset: a socket inherited from systemd may still carry it from an
    // earlier version.
    for l in listeners {
        clear_defer_accept(l);
    }
}

fn clear_defer_accept(l: &std::net::TcpListener) {
    #[cfg(target_os = "linux")]
    let _ = setsockopt_int(l.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, 0);
    #[cfg(not(target_os = "linux"))]
    let _ = l;
}

// ---------------------------------------------------------------------------
// systemd
// ---------------------------------------------------------------------------

/// Service status contains no paths, usernames or raw error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reload {
    Ready,
    Applied,
    Rejected,
    LogFileFailed,
}

impl Reload {
    pub fn message(self, sequence: u64) -> String {
        let outcome = match self {
            Self::Ready => "ready",
            Self::Applied => "applied",
            Self::Rejected => "rejected",
            Self::LogFileFailed => "log-file-failed",
        };
        format!("READY=1\nSTATUS=Config reload {sequence} {outcome}")
    }

    pub fn parse(text: &str) -> Option<(u64, Self)> {
        let (sequence, outcome) = text.strip_prefix("Config reload ")?.split_once(' ')?;
        let sequence = sequence.parse().ok()?;
        let result = match outcome {
            "ready" if sequence == 0 => Self::Ready,
            "applied" => Self::Applied,
            "rejected" => Self::Rejected,
            "log-file-failed" => Self::LogFileFailed,
            _ => return None,
        };
        Some((sequence, result))
    }
}

fn sd_notify_to(target: &std::ffi::OsStr, state: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram};
    let addr = match target.as_bytes() {
        #[cfg(target_os = "linux")]
        [b'@', name @ ..] if !name.is_empty() => UnixAddr::from_abstract_name(name)?,
        [b'/', ..] => UnixAddr::from_pathname(target)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NOTIFY_SOCKET must be an absolute path or a nonempty abstract name",
            ));
        }
    };
    let sock = UnixDatagram::unbound()?;
    sock.set_nonblocking(true)?;
    sock.send_to_addr(state.as_bytes(), &addr)?;
    Ok(())
}

/// sd_notify(3) over $NOTIFY_SOCKET (datagram, abstract namespace aware).
/// No-op when unset.
pub fn sd_notify(state: &str) {
    if let Some(target) = std::env::var_os("NOTIFY_SOCKET")
        && !target.is_empty()
    {
        let _ = sd_notify_to(&target, state);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn getsockopt_int(fd: RawFd, level: i32, name: i32) -> i32 {
        getsockopt_i32(fd, level, name).unwrap()
    }

    /// The field at `offset` of `struct tcp_info`: 136 is `tcpi_segs_out`,
    /// 156 `tcpi_data_segs_out`.
    #[cfg(target_os = "linux")]
    pub(crate) fn tcp_info(sock: &TcpStream, offset: usize) -> u32 {
        let mut info = [0_u8; 256];
        let mut len = info.len() as libc::socklen_t;
        // SAFETY: `info` and `len` are valid for the call.
        let r = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        assert!(r == 0 && len as usize >= offset + 4);
        u32::from_ne_bytes(info[offset..offset + 4].try_into().unwrap())
    }

    /// Listeners accept on connect (no TCP_DEFER_ACCEPT); relayed streams
    /// get TCP_NODELAY and TCP_NOTSENT_LOWAT.
    #[tokio::test]
    async fn sockets_are_tuned() {
        let ls = bind_listeners(&["127.0.0.1:0".parse().unwrap()]).unwrap();
        #[cfg(target_os = "linux")]
        {
            let fd = ls[0].as_raw_fd();
            assert_eq!(getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT), 0);
            // One inherited with it set (an earlier version's socket) is cleared.
            let old = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            setsockopt_int(old.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, 10).unwrap();
            assert!(getsockopt_int(old.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT) > 0);
            clear_defer_accept(&old);
            assert_eq!(
                getsockopt_int(old.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT),
                0
            );
        }
        let addr = ls[0].local_addr().unwrap();
        let s = TcpStream::connect(addr).await.unwrap();
        tune_stream(&s);
        assert_eq!(
            getsockopt_int(s.as_raw_fd(), libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT),
            NOTSENT_LOWAT
        );
        assert!(s.nodelay().unwrap());
        restore_default_notsent_lowat(&s);
        assert_eq!(getsockopt_int(s.as_raw_fd(), libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT), 0);
        assert!(s.nodelay().unwrap());
    }
    use std::os::unix::net::UnixDatagram;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn none() -> LocalAddrs {
        LocalAddrs::with_addrs(Vec::new())
    }

    #[test]
    fn blocked_table() {
        let l = none();
        for s in [
            "0.0.0.0",
            "0.1.2.3",
            "10.1.2.3",
            "127.0.0.1",
            "127.9.9.9",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "2001:2::1",
            "2001:db8::1",
            "3fff::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.0.2.1",
            "::127.0.0.1",
            "::ffff:0:7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2002:c0a8:101::1",
            "2002:7f00:1::1",
            "2002:c000:201::1",
            "2001:0:4136:e378:8000:63bf:f5ff:fffe", // Teredo client 10.0.0.1
            "2001:0:808:808:0:0:f5ff:fffe",         // Teredo with public client, still 2001::/23
            "2600::5efe:10.0.0.1",                  // ISATAP private
            "2600::200:5efe:192.168.0.1",
            "2600::5efe:7f00:1",
        ] {
            assert!(is_blocked(ip(s), false, &l), "{s} should be blocked");
        }
    }

    #[test]
    fn allowed_table() {
        let l = none();
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.32.0.1",
            "172.15.255.255",
            "100.128.0.1",
            "100.63.255.255",
            "198.20.0.1",
            "192.0.1.1",
            "192.169.0.1",
            "203.0.114.1",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:200::1",
            "::ffff:1.1.1.1",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2600::5efe:8.8.8.8",
            "100:0:0:1::1",
        ] {
            assert!(!is_blocked(ip(s), false, &l), "{s} should be allowed");
        }
    }

    #[test]
    fn private_access_preserves_infrastructure_blocks() {
        let local = LocalAddrs::with_addrs(vec![]);
        for addr in [
            "169.254.169.254",
            "100.100.100.200",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            "fe80::1",
            "168.63.129.16",
        ] {
            for allow in [false, true] {
                assert!(is_blocked(ip(addr), allow, &local), "{addr}");
            }
        }
    }

    #[test]
    fn allow_private_exempts_ranges_not_own_addresses() {
        let l = LocalAddrs::with_addrs(vec![
            ip("127.0.0.1"),
            ip("::1"),
            ip("10.0.0.5"),
            ip("203.0.113.50"),
            ip("2001:4860::7"),
        ]);
        // Private and loopback are fine when allowed.
        assert!(!is_blocked(ip("10.9.9.9"), true, &l));
        assert!(!is_blocked(ip("192.168.1.1"), true, &l));
        assert!(!is_blocked(ip("127.0.0.1"), true, &l));
        assert!(!is_blocked(ip("::1"), true, &l));
        assert!(!is_blocked(ip("fd00::1"), true, &l));
        // Own non-loopback addresses are always blocked, in every embedded form.
        assert!(is_blocked(ip("10.0.0.5"), true, &l));
        assert!(is_blocked(ip("::ffff:10.0.0.5"), true, &l));
        assert!(is_blocked(ip("64:ff9b::a00:5"), true, &l));
        assert!(is_blocked(ip("2002:a00:5::1"), true, &l));
        assert!(is_blocked(ip("203.0.113.50"), true, &l));
        assert!(is_blocked(ip("2001:4860::7"), true, &l));
        // Loopback is blocked when private is disallowed.
        assert!(is_blocked(ip("127.0.0.1"), false, &l));
        // Public own address, public other address.
        let l2 = LocalAddrs::with_addrs(vec![ip("8.8.4.4")]);
        assert!(is_blocked(ip("8.8.4.4"), false, &l2));
        assert!(is_blocked(ip("::ffff:8.8.4.4"), true, &l2));
        assert!(!is_blocked(ip("8.8.8.8"), false, &l2));
    }

    #[test]
    fn local_addrs_reads_interfaces() {
        let l = LocalAddrs::new();
        assert!(l.contains(ip("127.0.0.1")) || l.contains(ip("::1")));
    }

    #[test]
    fn proxy_v2_v4_bytes() {
        let h = proxy_v2_header("1.2.3.4:5678".parse().unwrap(), "5.6.7.8:443".parse().unwrap());
        let mut want = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
        want.extend_from_slice(&[0x21, 0x11, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 0x16, 0x2e, 0x01, 0xbb]);
        assert_eq!(h, want);
    }

    #[test]
    fn proxy_v2_v6_bytes() {
        let s: SocketAddr = "[2001:db8::1]:1000".parse().unwrap();
        let d: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let h = proxy_v2_header(s, d);
        assert_eq!(h.len(), 16 + 36);
        assert_eq!(&h[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&h[12..16], &[0x21, 0x21, 0, 36]);
        assert_eq!(
            &h[16..32],
            &ip("2001:db8::1").to_string().parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&h[32..48], &"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(&h[48..], &[0x03, 0xe8, 0x01, 0xbb]);
        // Mixed families go out as v6 with a mapped v4.
        let m = proxy_v2_header("1.2.3.4:1".parse().unwrap(), d);
        assert_eq!(m[13], 0x21);
        assert_eq!(&m[16..32], &Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped().octets());
    }

    #[test]
    fn interleave_alternates_families() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let out = interleave(vec![
            a("[::1]:1"),
            a("[::2]:1"),
            a("1.1.1.1:1"),
            a("2.2.2.2:1"),
            a("[::3]:1"),
        ]);
        let want = vec![a("[::1]:1"), a("1.1.1.1:1"), a("[::2]:1"), a("2.2.2.2:1"), a("[::3]:1")];
        assert_eq!(out, want);
        let out = interleave(vec![a("1.1.1.1:1"), a("[::1]:1")]);
        assert_eq!(out, vec![a("1.1.1.1:1"), a("[::1]:1")]);
    }

    #[tokio::test(start_paused = true)]
    async fn four_stalls_leave_a_slot_for_the_fifth_address() {
        let targets: Vec<_> = (1..=5).map(|n| SocketAddr::from(([127, 0, 0, 1], n))).collect();
        let deadline = Instant::now() + Duration::from_secs(10);
        let winner = race_addresses(&targets, deadline, Duration::from_millis(250), |addr| async move {
            if addr.port() < 5 {
                std::future::pending::<()>().await;
            }
            Ok(addr)
        })
        .await
        .unwrap();
        assert_eq!(winner, targets[4]);
        assert!(Instant::now() < deadline);
    }

    #[tokio::test(start_paused = true)]
    async fn last_viable_pending_dial_keeps_the_remaining_budget() {
        let targets: Vec<_> = (1..=5).map(|n| SocketAddr::from(([127, 0, 0, 1], n))).collect();
        let result = race_addresses(
            &targets,
            Instant::now() + Duration::from_secs(10),
            Duration::from_millis(250),
            |addr| async move {
                if addr.port() != 1 {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                tokio::time::sleep(Duration::from_secs(9)).await;
                Ok(addr)
            },
        )
        .await
        .unwrap();
        assert_eq!(result, targets[0]);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_first_address_gets_its_launch_budget_under_contention() {
        let targets: Vec<_> = (1..=5).map(|n| SocketAddr::from(([127, 0, 0, 1], n))).collect();
        let result = race_addresses(
            &targets,
            Instant::now() + Duration::from_secs(10),
            Duration::from_millis(250),
            |addr| async move {
                match addr.port() {
                    1 => tokio::time::sleep(Duration::from_secs(7)).await,
                    5 => return Err(io::ErrorKind::ConnectionRefused.into()),
                    _ => std::future::pending::<()>().await,
                }
                Ok(addr)
            },
        )
        .await
        .unwrap();
        assert_eq!(result, targets[0]);
    }

    #[tokio::test]
    async fn happy_eyeballs_skips_blackholed_first() {
        let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = lis.local_addr().unwrap();
        let bad: SocketAddr = "10.255.255.1:81".parse().unwrap();
        let t = std::time::Instant::now();
        let s = race_connect(vec![bad, good], Duration::from_millis(100), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(s.peer_addr().unwrap(), good);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn happy_eyeballs_skips_refused_first() {
        let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = lis.local_addr().unwrap();
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let s = race_connect(vec![closed, good], Duration::from_secs(5), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(s.peer_addr().unwrap(), good);
    }

    #[tokio::test]
    async fn happy_eyeballs_all_fail() {
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let e = race_connect(vec![closed], Duration::from_millis(50), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// On a Mac that takes more than asking for any port.
    #[tokio::test]
    async fn a_dual_stack_socket_shares_its_port_with_nobody() {
        let port = |sock: &std::net::UdpSocket| sock.local_addr().unwrap().port();
        let others: Vec<_> = (0..50)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let taken: Vec<_> = others.iter().map(port).collect();
        // There are 16,000 ports to choose from, so chance would hit about 6.
        for _ in 0..2000 {
            let own = DualUdp::bind().unwrap().sock.local_addr().unwrap().port();
            assert!(!taken.contains(&own));
        }
    }

    #[tokio::test]
    async fn dual_udp_roundtrip_unmaps() {
        let a = DualUdp::bind().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        a.send_to(b"ping", peer_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        peer.send_to(b"pong", from).await.unwrap();
        let take = |batch: &[(&[u8], SocketAddr)]| {
            assert_eq!(batch, [(&b"pong"[..], peer_addr)]);
            assert!(batch[0].1.is_ipv4());
        };
        a.recv_batch(take).await.unwrap();
    }

    #[test]
    fn a_gso_run_is_equal_sizes_with_a_shorter_end() {
        let run = |lens: &[usize]| gso_run(lens.iter().copied());
        assert_eq!(run(&[5]), 1);
        assert_eq!(run(&[5, 5, 5]), 3);
        assert_eq!(run(&[5, 5, 3, 3]), 3, "the shorter one ends the run");
        assert_eq!(run(&[5, 7, 7]), 1);
        assert_eq!(run(&[5, 0]), 1, "an empty datagram cannot be cut from a run");
        assert_eq!(run(&[0, 0]), 1);
        assert_eq!(run(&[5; 100]), 64);
        assert_eq!(run(&[8192; 10]), 7, "all of it has to fit one IP packet");
    }

    /// Sizes that start, end, join and skip GSO runs.
    fn mixed_datagrams() -> Vec<Vec<u8>> {
        let mut sizes = vec![1200; 70];
        sizes.extend([300, 0, 1200, 8192, 8192, 1, 1, 1200, 1200, 1199]);
        let fill = |(i, n)| vec![i as u8; n];
        sizes.into_iter().enumerate().map(fill).collect()
    }

    async fn assert_receives(peer: &UdpSocket, expected: &[Vec<u8>]) {
        let mut buf = [0; 65_535];
        for (i, want) in expected.iter().enumerate() {
            let recv = tokio::time::timeout(Duration::from_secs(5), peer.recv(&mut buf));
            let n = recv
                .await
                .unwrap_or_else(|_| panic!("datagram {i} is missing"))
                .unwrap();
            assert!(buf[..n] == want[..], "datagram {i}: {n} bytes, wanted {}", want.len());
        }
        assert!(peer.try_recv(&mut buf).is_err(), "more datagrams than were sent");
    }

    #[tokio::test]
    async fn send_all_keeps_order_and_boundaries() {
        let sent = mixed_datagrams();
        for peer in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(peer) = UdpSocket::bind(peer).await else {
                continue;
            };
            let sock = DualUdp::bind().unwrap();
            let ((), ()) = tokio::join!(
                sock.send_all(&sent, peer.local_addr().unwrap()),
                assert_receives(&peer, &sent)
            );
            let limit = if gso_known(&sock.sock) { usize::MAX } else { 0 };
            assert_eq!(sock.gso_limit.load(Ordering::Relaxed), limit, "GSO was refused");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn equal_runs_survive_gso_refusal_and_fallback() {
        let sent: Vec<_> = (0..GSO_MAX).map(|i| vec![i as u8; 64]).collect();
        let bytes = sent.concat();
        let runs = [&bytes[..64], &bytes[64..64 * 17], &bytes[64 * 17..]];
        for reject in [false, true] {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sock = DualUdp::bind().unwrap();
            if reject {
                setsockopt_int(sock.sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
            }
            // A refusal on the first attempt disables GSO for the next.
            for _ in 0..2 {
                let ((), ()) = tokio::join!(
                    sock.send_equal(&runs, 64, peer.local_addr().unwrap()),
                    assert_receives(&peer, &sent)
                );
                if reject {
                    assert!(sock.gso_limit.load(Ordering::Relaxed) <= 64);
                }
            }
        }
    }

    #[cfg(all(feature = "client", target_os = "linux"))]
    #[tokio::test]
    async fn packed_runs_keep_short_and_empty_datagrams_even_on_gso_refusal() {
        let sent = mixed_datagrams();
        let mut bytes = Vec::new();
        let mut ends = Vec::new();
        for datagram in &sent {
            bytes.extend_from_slice(datagram);
            ends.push(bytes.len());
        }
        for reject in [false, true] {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sock = DualUdp::bind().unwrap();
            if reject {
                setsockopt_int(sock.sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
            }
            let ((), ()) = tokio::join!(
                sock.send_packed(&bytes, &ends, peer.local_addr().unwrap()),
                assert_receives(&peer, &sent)
            );
            if reject {
                assert!(sock.gso_limit.load(Ordering::Relaxed) <= 1);
            }
        }
    }

    /// The kernel turns GSO down for reasons only the send reveals (path MTU,
    /// a device without checksum offload). Each datagram then goes by itself.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_gso_send_is_repeated_one_by_one() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = DualUdp::bind().unwrap();
        // Without UDP checksums there is no GSO: the kernel answers EIO.
        setsockopt_int(sock.sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
        let sent = mixed_datagrams();
        let ((), ()) = tokio::join!(
            sock.send_all(&sent, peer.local_addr().unwrap()),
            assert_receives(&peer, &sent)
        );
        let limit = usize::from(gso_known(&sock.sock));
        assert_eq!(
            sock.gso_limit.load(Ordering::Relaxed),
            limit,
            "the refused sizes are not tried again"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gro_requires_complete_control_and_an_int_segment_length() {
        // SAFETY: zero is a valid initial value for the msghdr and the
        // cmsghdr and integer inside GroControl. No pointers are used.
        let (mut msg, mut c): (libc::msghdr, GroControl) = unsafe { mem::zeroed() };
        assert_eq!(c.segment_size(&msg, 0), Some(0), "empty UDP packet");
        assert_eq!(c.segment_size(&msg, 6), Some(6), "ordinary UDP packet");
        msg.msg_flags = libc::MSG_CTRUNC;
        assert_eq!(c.segment_size(&msg, 12), None);
        msg.msg_flags = libc::MSG_TRUNC;
        assert_eq!(c.segment_size(&msg, 12), None);
        msg.msg_flags = 0;
        msg.msg_controllen = mem::size_of::<GroControl>() as _;
        c.header.cmsg_level = libc::SOL_UDP;
        c.header.cmsg_len = (mem::size_of::<libc::cmsghdr>() + 4) as _;
        c.segment = 5;
        assert_eq!(c.segment_size(&msg, 12), None, "unknown message");
        c.header.cmsg_type = libc::UDP_GRO;
        assert_eq!(c.segment_size(&msg, 12), Some(5), "short final datagram");
        assert_eq!(c.segment_size(&msg, 4), None, "segment exceeds payload");
        msg.msg_controllen = 1;
        assert_eq!(c.segment_size(&msg, 12), None, "short control buffer");
        msg.msg_controllen = mem::size_of::<GroControl>() as _;
        c.segment = -1;
        assert_eq!(c.segment_size(&msg, 12), None);
        c.segment = 0;
        assert_eq!(c.segment_size(&msg, 12), None);
        c.segment = 1;
        assert_eq!(c.segment_size(&msg, 128), Some(1));
        assert_eq!(c.segment_size(&msg, 129), None);
        c.header.cmsg_len -= 1;
        assert_eq!(c.segment_size(&msg, 12), None, "short control");
    }

    #[tokio::test]
    async fn batched_replies_keep_peer_order_and_boundaries_with_or_without_gro() {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            for gro in [false, true] {
                let sock = DualUdp::bind().unwrap();
                let sender = DualUdp::bind().unwrap();
                if ip.is_ipv6() && !(sock.v6 && sender.v6) {
                    continue;
                }
                #[cfg(target_os = "linux")]
                if !gro {
                    let _ = setsockopt_int(sock.sock.as_raw_fd(), libc::SOL_UDP, libc::UDP_GRO, 0);
                }
                #[cfg(not(target_os = "linux"))]
                if gro {
                    continue;
                }
                sock.expect_bursts();
                let target = SocketAddr::new(ip, sock.sock.local_addr().unwrap().port());
                let Ok(other) = UdpSocket::bind(SocketAddr::new(ip, 0)).await else {
                    assert!(ip.is_ipv6());
                    continue;
                };
                let from = SocketAddr::new(ip, sender.sock.local_addr().unwrap().port());
                let peer = other.local_addr().unwrap();
                let mut sent: Vec<_> = (0..64_u8).map(|i| vec![i; 64]).collect();
                sent.last_mut().unwrap().truncate(5);
                other.send_to(b"first", target).await.unwrap();
                sender.send_all(&sent, target).await;
                other.send_to(b"", target).await.unwrap();
                other.send_to(b"last", target).await.unwrap();
                let mut expected = vec![(b"first".to_vec(), peer)];
                expected.extend(sent.into_iter().map(|d| (d, from)));
                expected.extend([(Vec::new(), peer), (b"last".to_vec(), peer)]);
                let mut got = Vec::new();
                while got.len() < expected.len() {
                    let read = sock.recv_batch(|batch| got.extend(batch.iter().map(|&(d, src)| (d.to_vec(), src))));
                    tokio::time::timeout(Duration::from_secs(2), read)
                        .await
                        .unwrap()
                        .unwrap();
                }
                assert_eq!(got, expected);
                assert!(sock.sock.try_recv(&mut [0; 1]).is_err());
            }
        }
    }

    /// More than fits in the default buffer, less than the default limit
    /// (`rmem_max`) allows.
    #[tokio::test]
    async fn a_burst_waits_for_a_busy_worker() {
        const BURST: usize = 150;
        let sock = DualUdp::bind().unwrap();
        sock.expect_bursts();
        let deep = sock.receive_buffer();
        if deep < 2 * 212_992 {
            eprintln!("skipped: this system allows {deep} bytes");
            return;
        }
        let to = SocketAddr::from(([127, 0, 0, 1], sock.sock.local_addr().unwrap().port()));
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..BURST {
            peer.send_to(&[7; 1200], to).unwrap();
        }
        let mut got = 0;
        while got < BURST {
            let more = tokio::time::timeout(Duration::from_secs(2), sock.recv_batch(|batch| batch.len()));
            got += more.await.unwrap_or_else(|_| panic!("only {got} arrived")).unwrap();
        }
    }

    #[tokio::test]
    async fn a_flooded_udp_socket_lets_others_run() {
        let sock = DualUdp::bind().unwrap();
        let to = SocketAddr::from(([127, 0, 0, 1], sock.sock.local_addr().unwrap().port()));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(b"data", to).await.unwrap();
        sock.sock.readable().await.unwrap();
        assert!(crate::util::fairness::ends_with_the_budget(sock.recv_batch(|_| {})).await);
    }

    #[tokio::test]
    async fn recv_batch_takes_all_that_is_waiting() {
        let sock = DualUdp::bind().unwrap();
        let to = SocketAddr::from(([127, 0, 0, 1], sock.sock.local_addr().unwrap().port()));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let from = peer.local_addr().unwrap();
        const BIG: usize = if cfg!(target_os = "linux") { 65_507 } else { 8_192 };
        for i in 0..40_u8 {
            let len = if i == 3 { BIG } else { usize::from(i) };
            peer.send_to(&vec![i; len], to).await.unwrap();
        }
        let mut batches = Vec::new();
        let mut next = 0_u8;
        while next < 40 {
            let batch = sock.recv_batch(|batch| {
                for &(data, src) in batch {
                    let len = if next == 3 { BIG } else { usize::from(next) };
                    assert!(data == vec![next; len], "datagram {next}: {} bytes", data.len());
                    assert_eq!(src, from);
                    next += 1;
                }
                batch.len()
            });
            batches.push(
                tokio::time::timeout(Duration::from_secs(5), batch)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        // Elsewhere loopback delivers from another thread, so a read may be early.
        if cfg!(target_os = "linux") {
            assert_eq!(batches, [32, 8]);
        }
        // A short batch may also end at an error, which only the next call
        // reports, so the socket stays marked readable until a call says no.
        let marked = sock.sock.try_io(Interest::READABLE, || Ok(()));
        assert!(marked.is_ok(), "a short batch cleared the readiness");
        let (n, _) = tokio::join!(sock.recv_batch(|b| b.len()), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            peer.send_to(b"more", to).await
        });
        assert_eq!(n.unwrap(), 1);
    }

    #[tokio::test]
    async fn linger_zero_sends_rst() {
        let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(lis.local_addr().unwrap()).await.unwrap();
        let (mut s, _) = lis.accept().await.unwrap();
        set_linger_zero(&c);
        drop(c);
        use tokio::io::AsyncReadExt;
        let mut b = [0u8; 1];
        let e = s.read(&mut b).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn listen_fds_parsing() {
        let parse = |pid, count| parse_listen_fds(pid, count, 42);
        assert_eq!(parse(Some("42"), Some("2")).unwrap(), Some(2));
        assert_eq!(parse(Some(" 42 "), Some("1\n")).unwrap(), Some(1));
        assert_eq!(parse(Some("42"), Some("1024")).unwrap(), Some(1024));
        for pid in [None, Some("41"), Some("x")] {
            assert_eq!(parse(pid, Some("2")).unwrap(), None);
            assert_eq!(parse(pid, Some("bogus")).unwrap(), None);
        }
        assert_eq!(parse(Some("42"), None).unwrap(), None);
        assert_eq!(parse(Some("42"), Some("0")).unwrap(), None);
        for count in ["", "-1", "abc", "1025", "18446744073709551616"] {
            assert!(parse(Some("42"), Some(count)).is_err());
        }
    }

    #[test]
    fn bind_listeners_binds() {
        let ls = bind_listeners(&["127.0.0.1:0".parse().unwrap(), "[::1]:0".parse().unwrap()]);
        let ls = match ls {
            Ok(l) => l,
            Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => return,
            Err(e) => panic!("{e}"),
        };
        let port = ls[0].local_addr().unwrap().port();
        std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        // Same port again must fail without SO_REUSEPORT (listening socket holds it).
        assert!(bind_listener(SocketAddr::from(([127, 0, 0, 1], port))).is_err());
    }

    #[test]
    fn dual_stack_wildcard_accepts_v4() {
        let l = match bind_listener("[::]:0".parse().unwrap()) {
            Ok(l) => l,
            // Only a host without IPv6 may skip; any other error is a failure.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) => return,
            Err(e) => panic!("binding [::]:0 failed: {e}"),
        };
        let port = l.local_addr().unwrap().port();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
    }

    #[test]
    fn sd_notify_path_and_abstract() {
        let dir = crate::test_dir();
        #[cfg(target_os = "linux")]
        let (_handle, path) = {
            // Keep the socket address short even with a long or non-UTF-8 TMPDIR.
            let handle = std::fs::File::open(dir.path()).unwrap();
            let path = format!("/proc/self/fd/{}/notify", handle.as_raw_fd());
            (handle, path)
        };
        #[cfg(not(target_os = "linux"))]
        let path = dir.path().join("n");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        sd_notify_to(path.as_ref(), "READY=1").unwrap();
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");

        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let name = format!("rk-net-abstract-{}", std::process::id());
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
            let rx = UnixDatagram::bind_addr(&addr).unwrap();
            rx.set_nonblocking(true).unwrap();
            sd_notify_to(format!("@{name}").as_ref(), "STATUS=hi").unwrap();
            let n = rx.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"STATUS=hi");
        }
    }

    #[test]
    fn sd_notify_rejects_unusable_addresses() {
        for bad in ["", "@", "relative/name", "/nonexistent/dir/sock"] {
            assert!(sd_notify_to(bad.as_ref(), "X=1").is_err());
        }
    }
}
