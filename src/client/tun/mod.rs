//! The whole system through the client: a TUN device gets what apps send.
//!
//! The system's own TCP brings connections to a listener here, see [`nat`].
//! Datagrams go the same ways as those of the SOCKS5 proxy, and questions
//! about names are answered here, see [`names`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::around::{self, Around, Guard, Look, PUBLIC};
use super::flows;
use super::pool::Dialer;
use super::route::{Route, Routes};
use super::socks::{self, App, Destination, Sink, Source};
use super::tunnel::{self, TcpReply};
use super::{Accepted, LocalProxy, Protocol, Threads, Work};
use crate::session::ctx::Activity;
use crate::session::vless::Address;
use device::Device;
use names::{Names, Reply};
use nat::{Ends, Nat};
use packet::{Head, Kind};
use resolver::{DNS, MAX_QUESTIONS, PATIENCE, ask_network, by_datagram, is_resolver, public};

mod device;
pub mod helper;
mod names;
mod nat;
mod network;
mod packet;
mod resolver;
mod services;
mod takeover;

pub use names::is_placeholder;

/// The addresses of the device, and the ones next to them that the client
/// answers for: name lookups go there, and connections seem to come from there.
/// IPv4 is from a range that nobody uses (RFC 2544), as the placeholders are.
pub const OWN: [IpAddr; 2] = [IpAddr::V4(V4), IpAddr::V6(V6)];
pub const PEERS: [IpAddr; 2] = [IpAddr::V4(PEER_V4), IpAddr::V6(PEER_V6)];
const V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const PEER_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const V6: Ipv6Addr = Ipv6Addr::new(0xfd6e, 0x6f72, 0x7468, 0, 0, 0, 0, 1);
const PEER_V6: Ipv6Addr = Ipv6Addr::new(0xfd6e, 0x6f72, 0x7468, 0, 0, 0, 0, 2);

/// Only the client itself connects here, to see that this works.
const CHECK: u16 = 1;
const CHECK_TIME: Duration = Duration::from_secs(5);
/// How many packets to take before others get their turn.
const TURN: usize = 64;
const FEW_APPS: usize = 64;
/// How often to look whether the client is still in the same place, and how
/// often at all of the network, if nothing fails. A Mac has to run some
/// programs for that.
const GLANCE: Duration = Duration::from_secs(1);
const LOOK: Duration = Duration::from_secs(if cfg!(target_os = "macos") { 15 } else { 1 });

/// Whether an address belongs to the device or stands for a name.
pub fn is_own(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 198 && ip.octets()[1] & !1 == 18,
        IpAddr::V6(ip) => ip.segments()[..4] == V6.segments()[..4],
    }
}

/// A device to serve.
pub struct Setup {
    pub device: OwnedFd,
    pub name: String,
    /// Tells what the network is without the device.
    pub look: Look,
    /// Has the system send everything there. Called once that can be served.
    pub ready: Box<dyn FnOnce() -> Result<(), String> + Send>,
}

/// What the threads of the client share about the device.
pub struct Shared {
    device: Device,
    /// For IPv4 and IPv6. The port of a connection says nothing about its
    /// family, and a late packet may come for one that is long over.
    nats: [Mutex<Nat>; 2],
    names: Mutex<Names>,
}

impl Shared {
    fn new(device: OwnedFd) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Shared {
            device: Device::new(device)?,
            nats: Default::default(),
            names: Mutex::new(Names::new(u32::from_le_bytes(crate::util::random_bytes()))),
        }))
    }

    /// The one for the family of `peer`, with which connections come back.
    fn nat(&self, peer: SocketAddr) -> MutexGuard<'_, Nat> {
        let nat = &self.nats[usize::from(peer.is_ipv6())];
        nat.lock().expect("a panic ends the whole program")
    }

    fn names(&self) -> MutexGuard<'_, Names> {
        self.names.lock().expect("a panic ends the whole program")
    }

    /// What an address stands for. Nothing if that is nowhere.
    fn destination(&self, site: SocketAddr) -> Option<Destination> {
        let address = match site.ip() {
            IpAddr::V4(ip) if is_placeholder(ip) => Address::Domain(self.names().name(ip)?.to_owned()),
            ip if is_own(ip) => return None,
            ip => ip.into(),
        };
        Some((address, site.port()))
    }
}

/// The device with everything that serves it.
pub struct Tun {
    pub shared: Arc<Shared>,
    name: String,
    listeners: Vec<TcpListener>,
    ready: Box<dyn FnOnce() -> Result<(), String> + Send>,
    _guard: Guard,
}

impl Tun {
    /// From here on the client goes around the device.
    pub async fn open(setup: Setup) -> io::Result<Self> {
        let shared = Shared::new(setup.device)?;
        let mut listeners = vec![TcpListener::bind((V4, 0)).await?];
        // There may be no IPv6.
        listeners.extend(TcpListener::bind((V6, 0)).await);
        let around = tokio::task::spawn_blocking(|| Around::new(OWN, setup.look));
        Ok(Tun {
            shared,
            name: setup.name,
            listeners,
            ready: setup.ready,
            _guard: Guard::new(around.await.map_err(io::Error::other)?),
        })
    }

    /// Tells when everything comes here.
    pub async fn serve(self, proxy: &LocalProxy, threads: &Threads, tell: impl FnOnce()) -> io::Result<()> {
        let mut addresses = [None; 2];
        for (address, listener) in addresses.iter_mut().zip(&self.listeners) {
            *address = Some(listener.local_addr()?);
        }
        let mut listeners = self.listeners.into_iter().map(Some);
        let accept = async |listener: Option<Option<TcpListener>>| match listener.flatten() {
            Some(listener) => proxy.serve(listener, Protocol::Tun, threads).await,
            None => Ok(()),
        };
        let mut stack = Stack::new(self.shared, addresses, proxy, threads);
        let (v4, v6) = (accept(listeners.next()), accept(listeners.next()));
        let switch_on = async {
            // Later the system asks the device, and the client can only ask the
            // resolvers it knows of. They may not answer it.
            proxy.dialer.find_server().await;
            let done = tokio::task::spawn_blocking(self.ready).await;
            done.map_err(io::Error::other)?.map_err(io::Error::other)?;
            check(&self.name).await?;
            tell();
            Ok(())
        };
        tokio::try_join!(v4, v6, stack.run(), follow_network(&proxy.dialer), switch_on).map(drop)
    }
}

/// Tries whether what apps send arrives here.
async fn check(name: &str) -> io::Result<()> {
    if !around::current().is_some_and(|around| around.is_taken(PUBLIC)) {
        return Err(io::Error::other(
            "The system does not send its traffic to the TUN device. Is another VPN on?",
        ));
    }
    let connect = TcpStream::connect((PEER_V4, CHECK));
    match tokio::time::timeout(CHECK_TIME, connect).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(io::Error::other(format!(
            "A firewall on this computer drops what the TUN device brings. Have it allow the interface {name}."
        ))),
    }
}

/// Keeps what is known about the network fresh, without anybody waiting.
async fn follow_network(dialer: &Arc<Dialer>) -> io::Result<()> {
    let mut last = None;
    while let Some(around) = around::current() {
        let looking = Arc::clone(&around);
        let look = move || {
            if looking.is_due(LOOK) {
                looking.refresh();
            }
            looking.place()
        };
        let place = tokio::task::spawn_blocking(look).await.map_err(io::Error::other)?;
        if last.replace(place).is_some_and(|last| last != place) {
            dialer.start_over();
            around.moved(place);
        }
        tokio::time::sleep(GLANCE).await;
    }
    Ok(())
}

type AppKey = (SocketAddr, Option<SocketAddr>);
type UdpPacket = (Destination, Vec<u8>);

/// Takes the packets of apps and knows what becomes of them.
struct Stack<'a> {
    shared: Arc<Shared>,
    /// Where TCP connections go, for IPv4 and IPv6.
    listeners: [Option<SocketAddr>; 2],
    proxy: &'a LocalProxy,
    threads: &'a Threads,
    /// By the app and whom it asks, if it does not know who answers.
    apps: HashMap<AppKey, mpsc::Sender<UdpPacket>>,
    /// When to forget those that are gone.
    sweep_at: usize,
    questions: Arc<Semaphore>,
}

impl<'a> Stack<'a> {
    fn new(
        shared: Arc<Shared>,
        listeners: [Option<SocketAddr>; 2],
        proxy: &'a LocalProxy,
        threads: &'a Threads,
    ) -> Self {
        Stack {
            shared,
            listeners,
            proxy,
            threads,
            apps: HashMap::new(),
            sweep_at: FEW_APPS,
            questions: Arc::new(Semaphore::new(MAX_QUESTIONS)),
        }
    }

    async fn run(&mut self) -> io::Result<()> {
        let shared = Arc::clone(&self.shared);
        // SAFETY: `shared` keeps the descriptor open for longer than this.
        let device = unsafe { AsyncFd::register_with_interest(shared.device.as_fd(), Interest::READABLE) }?;
        let mut packet = vec![0; 1 << 16];
        loop {
            let mut ready = device.readable().await?;
            for _ in 0..TURN {
                match shared.device.read(&mut packet) {
                    Ok(n) => self.take(&mut packet[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        ready.clear_ready();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(io::Error::new(e.kind(), format!("the TUN device failed: {e}"))),
                }
            }
            tokio::task::yield_now().await;
        }
    }

    fn take(&mut self, packet: &mut [u8]) {
        let Some(head) = Head::read(packet) else { return };
        // What is for everybody nearby concerns nobody far away.
        let to = head.to.ip();
        if to.is_multicast() || to == IpAddr::V4(Ipv4Addr::BROADCAST) || head.to.port() == 0 {
            return;
        }
        match head.kind {
            Kind::Tcp(_) => self.take_tcp(&head, packet),
            Kind::Udp => self.take_udp(&head, head.data(packet)),
        }
    }

    fn take_tcp(&self, head: &Head, packet: &mut [u8]) {
        let family = usize::from(head.to.is_ipv6());
        let device = &self.shared.device;
        let refuse = |packet: &[u8]| {
            if let Some(reset) = head.reset(packet) {
                device.write(&reset);
            }
        };
        let Some(listener) = self.listeners[family] else {
            return refuse(packet);
        };
        if head.from == listener && head.to.ip() == PEERS[family] {
            let ends = self.shared.nat(head.to).ends(head.to.port());
            if let Some(ends) = ends {
                head.readdress(packet, ends.site, ends.app);
                device.write(packet);
            }
            return;
        }
        if head.opens() && !self.may_open(head) {
            return refuse(packet);
        }
        let ends = Ends {
            app: head.from,
            site: head.to,
        };
        let port = self.shared.nat(head.to).port(ends, head.opens(), Instant::now());
        let Some(port) = port else {
            return refuse(packet);
        };
        head.readdress(packet, SocketAddr::new(PEERS[family], port), listener);
        device.write(packet);
    }

    /// Whether there is anything to connect to, and the rules allow it.
    fn may_open(&self, head: &Head) -> bool {
        if is_resolver(head.to) || head.to == SocketAddr::new(PEERS[0], CHECK) {
            return true;
        }
        let Some(dest) = self.shared.destination(head.to) else {
            return false;
        };
        let route = self.proxy.routes.of(&dest);
        if route != Route::Block {
            return true;
        }
        let stats = &self.proxy.dialer.stats;
        stats.blocked.fetch_add(1, Ordering::Relaxed);
        drop(flows::Open::new(
            stats,
            head.from,
            TcpReply::Tun.protocol(),
            dest,
            route,
        ));
        false
    }

    fn take_udp(&mut self, head: &Head, data: &[u8]) {
        let (app, site) = (head.from, head.to);
        if site.port() == DNS {
            return self.take_question(app, site, data);
        }
        let Some(dest) = self.shared.destination(site) else {
            return;
        };
        // Whoever has a real address answers from there, and others may, too.
        let asked = matches!(dest.0, Address::Domain(_)).then_some(site);
        self.pass_on(app, asked, (dest, data.to_vec()), None);
    }

    fn take_question(&mut self, app: SocketAddr, site: SocketAddr, question: &[u8]) {
        match resolver::reply(question, &self.shared, &self.proxy.routes) {
            Some(Reply::Message(answer)) => answer_app(&self.shared.device, app, site, &answer),
            Some(reply @ (Reply::Network | Reply::Direct)) => {
                let Ok(permit) = Arc::clone(&self.questions).try_acquire_owned() else {
                    return;
                };
                let (shared, question) = (Arc::clone(&self.shared), question.to_vec());
                tokio::task::spawn_local(async move {
                    let _permit: OwnedSemaphorePermit = permit;
                    if let Ok(answer) = ask_network(question, reply == Reply::Direct, by_datagram).await {
                        answer_app(&shared.device, app, site, &answer);
                    }
                });
            }
            Some(Reply::Public) => {
                self.pass_on(app, Some(site), (public(), question.to_vec()), Some(Arc::default()));
            }
            None => {}
        }
    }

    /// Gives a datagram to whoever serves its app. It gets lost if that one is
    /// behind, or there is no room for another one.
    fn pass_on(
        &mut self,
        app: SocketAddr,
        asked: Option<SocketAddr>,
        datagram: (Destination, Vec<u8>),
        routes: Option<Arc<Routes>>,
    ) {
        let datagram = match self.apps.get(&(app, asked)).map(|send| send.try_reserve()) {
            Some(Ok(room)) => return room.send(datagram),
            Some(Err(TrySendError::Full(()))) => return,
            Some(Err(TrySendError::Closed(()))) | None => datagram,
        };
        let Ok(permit) = Arc::clone(&self.proxy.limit).try_acquire_owned() else {
            return;
        };
        if self.apps.len() >= self.sweep_at {
            self.apps.retain(|_, send| !send.is_closed());
            self.sweep_at = FEW_APPS.max(2 * self.apps.len());
        }
        let (send, datagrams) = mpsc::channel(socks::TUN_UDP_QUEUE);
        let _ = send.try_send(datagram);
        self.apps.insert((app, asked), send);
        let work = Work::Datagrams(Datagrams {
            app,
            asked,
            routes,
            datagrams,
        });
        self.threads.carry(self.proxy, |load| Accepted {
            work,
            _permit: permit,
            _load: load,
        });
    }
}

fn answer_app(device: &Device, app: SocketAddr, from: SocketAddr, data: &[u8]) {
    let mut packet = Vec::with_capacity(48 + data.len());
    if packet::write_udp(&mut packet, from, app, data) {
        device.write(&packet);
    }
}

/// The port of a connection, for as long as it has a session.
struct Port<'a>(&'a Shared, SocketAddr);

impl Drop for Port<'_> {
    fn drop(&mut self) {
        self.0.nat(self.1).close(self.1.port(), Instant::now());
    }
}

/// Serves a connection that the system brought here.
pub async fn session(sock: TcpStream, peer: SocketAddr, proxy: &LocalProxy) -> io::Result<()> {
    let ends = |shared: &Shared| {
        // Others nearby may find the listener as well.
        let known = PEERS.contains(&peer.ip());
        known.then(|| shared.nat(peer).accept(peer.port())).flatten()
    };
    let Some((shared, ends)) = proxy.tun.as_ref().and_then(|shared| Some((shared, ends(shared)?))) else {
        crate::net::set_linger_zero(&sock);
        return Ok(());
    };
    let _port = Port(shared, peer);
    if is_resolver(ends.site) {
        return resolver::serve(sock, ends.app, shared, proxy).await;
    }
    let Some(dest) = shared.destination(ends.site) else {
        crate::net::set_linger_zero(&sock);
        return Ok(());
    };
    proxy.connect(sock, ends.app, Vec::new(), TcpReply::Tun, dest).await
}

/// What one socket of an app sends, on its way to the thread that serves it.
pub struct Datagrams {
    app: SocketAddr,
    asked: Option<SocketAddr>,
    /// Instead of the rules of the user.
    routes: Option<Arc<Routes>>,
    datagrams: mpsc::Receiver<(Destination, Vec<u8>)>,
}

/// The way back for the answers to an app.
pub struct Back {
    shared: Arc<Shared>,
    pub app: SocketAddr,
    /// Whom the app asked, if it does not know who answers.
    pub asked: Option<SocketAddr>,
    pub activity: Activity,
}

impl Back {
    pub fn send<'a>(&self, answers: impl Iterator<Item = (Destination, &'a [u8])>) {
        self.activity.touch();
        for ((address, port), data) in answers {
            let answers = || Some(SocketAddr::new(address.ip()?.to_canonical(), port));
            if let Some(from) = self.asked.or_else(answers) {
                answer_app(&self.shared.device, self.app, from, data);
            }
        }
    }
}

/// Serves one socket of an app until nothing happens there any more.
pub async fn associate(new: Datagrams, proxy: &LocalProxy) -> io::Result<()> {
    let Some(shared) = &proxy.tun else { return Ok(()) };
    let Datagrams {
        app,
        asked,
        routes,
        datagrams,
    } = new;
    let idle = match asked {
        Some(asked) if asked.port() == DNS => 2 * PATIENCE,
        _ => tunnel::UDP_IDLE,
    };
    let back = Rc::new(Back {
        shared: Arc::clone(shared),
        app,
        asked,
        activity: Activity::new(),
    });
    let routes = routes.as_ref().unwrap_or(&proxy.routes);
    let stats = &proxy.dialer.stats;
    let state = App::new(app.ip(), app.port(), routes, stats);
    let from = Source::Tun {
        back: Rc::clone(&back),
        datagrams,
        list: Vec::new(),
    };
    let sink = Sink::Tun(Rc::clone(&back));
    tokio::select! {
        ended = socks::carry(state, from, &sink, proxy) => ended,
        () = back.activity.idle_expired(idle) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::packet::tests::{ACKNOWLEDGE, SYNCHRONIZE, is_intact, tcp};
    use super::*;
    use crate::client::flows::List;
    use crate::client::profile::{ClientOptions, Profile};
    use crate::client::route::Routing;
    use crate::client::tests::{loopback_profile, with_test_server};

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    const APP: &str = "198.18.0.1:50000";
    const LISTENER: [&str; 2] = ["198.18.0.1:41000", "[fd6e:6f72:7468::1]:41001"];

    fn rules(block: &[&str], direct: &[&str]) -> Arc<Routes> {
        let list = |list: &[&str]| list.iter().map(|rule| String::from(*rule)).collect();
        let routing = Routing {
            block: list(block),
            direct: list(direct),
            ..Routing::default()
        };
        Arc::new(Routes::new(&routing, "/".as_ref()).unwrap())
    }

    /// The system's end of a device.
    struct System(AsyncFd<OwnedFd>, Device);

    impl System {
        fn send(&self, packet: &[u8]) {
            self.1.write(packet);
        }

        fn send_udp(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
            let mut packet = Vec::new();
            assert!(packet::write_udp(&mut packet, from, to, data));
            self.send(&packet);
        }

        fn next(&self) -> Option<Vec<u8>> {
            let mut packet = vec![0; 1 << 16];
            let n = self.1.read(&mut packet).ok()?;
            packet.truncate(n);
            assert!(is_intact(&packet));
            Some(packet)
        }

        async fn receive(&self) -> (Head, Vec<u8>) {
            loop {
                if let Some(packet) = self.next() {
                    return (Head::read(&packet).unwrap(), packet);
                }
                let mut ready = self.0.readable().await.unwrap();
                ready.clear_ready();
            }
        }
    }

    fn device() -> (System, Arc<Shared>) {
        use std::os::fd::AsRawFd;
        let (system, client) = UnixDatagram::pair().unwrap();
        // macOS defaults AF_UNIX SOCK_DGRAM buffers to 4 KiB (`net.local.dgram.recvspace`),
        // which drops bursts of 64 test packets before the TUN reader runs.
        for fd in [system.as_raw_fd(), client.as_raw_fd()] {
            let _ = crate::net::setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 256 * 1024);
            let _ = crate::net::setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, 256 * 1024);
        }
        let system: OwnedFd = system.into();
        let device = Device::new(system.try_clone().unwrap()).unwrap();
        // SAFETY: the `AsyncFd` owns the descriptor.
        let ready = unsafe { AsyncFd::register(system) }.unwrap();
        (System(ready, device), Shared::new(client.into()).unwrap())
    }

    fn proxy(profile: Profile, opts: ClientOptions, routes: Arc<Routes>, shared: &Arc<Shared>) -> LocalProxy {
        LocalProxy {
            routes,
            tun: Some(Arc::clone(shared)),
            ..LocalProxy::for_test(profile, opts)
        }
    }

    /// Gives the system's end to `test` while the other one is served.
    async fn during(proxy: &LocalProxy, system: System, test: impl AsyncFnOnce(System)) {
        let threads = Threads::default();
        let shared = Arc::clone(proxy.tun.as_ref().unwrap());
        let mut stack = Stack::new(shared, LISTENER.map(|text| Some(at(text))), proxy, &threads);
        let serve = async {
            tokio::select! {
                ended = stack.run() => panic!("{ended:?}"),
                done = tokio::time::timeout(Duration::from_secs(20), test(system)) => done.unwrap(),
            }
        };
        tokio::task::LocalSet::new().run_until(serve).await;
    }

    #[tokio::test]
    async fn connections_reach_the_listener_and_answers_seem_to_come_from_the_site() {
        let (system, shared) = device();
        let proxy = proxy(loopback_profile(), ClientOptions::default(), Arc::default(), &shared);
        let name = shared.names().address("example.com");
        during(&proxy, system, async |system| {
            let named = SocketAddr::new(name.into(), 443);
            let v6 = ["[fd6e:6f72:7468::1]:50000", "[2001:4860::8]:443"].map(at);
            for (app, site) in [(at(APP), at("8.8.8.8:443")), (at(APP), named), (v6[0], v6[1])] {
                let family = usize::from(site.is_ipv6());
                let listener = at(LISTENER[family]);
                system.send(&tcp(app, site, SYNCHRONIZE, b""));
                let (head, _) = system.receive().await;
                assert_eq!((head.from.ip(), head.to), (PEERS[family], listener));
                assert!(head.opens());
                system.send(&tcp(listener, head.from, SYNCHRONIZE | ACKNOWLEDGE, b""));
                let (back, _) = system.receive().await;
                assert_eq!((back.from, back.to), (site, app));
                system.send(&tcp(app, site, ACKNOWLEDGE, b"data"));
                let (more, packet) = system.receive().await;
                assert_eq!((more.from, more.to), (head.from, listener));
                assert_eq!(more.data(&packet), b"data");
                let ends = shared.nat(head.from).accept(head.from.port()).unwrap();
                assert_eq!((ends.app, ends.site), (app, site));
            }
        })
        .await;
        let example = Address::Domain("example.com".into());
        assert_eq!(shared.destination((name, 443).into()), Some((example, 443)));
    }

    #[tokio::test]
    async fn connections_to_nowhere_are_refused() {
        let (system, shared) = device();
        let routes = rules(&["bad.test", "9.9.9.9"], &[]);
        let proxy = proxy(loopback_profile(), ClientOptions::default(), routes, &shared);
        let stats = Arc::clone(&proxy.dialer.stats);
        let bad = shared.names().address("ads.bad.test");
        during(&proxy, system, async |system| {
            let list = List::open(&stats);
            // Blocked twice, a placeholder that stands for nothing, and the
            // device itself.
            for site in ["9.9.9.9:443", &format!("{bad}:80"), "198.19.200.1:80", "198.18.0.2:80"] {
                system.send(&tcp(at(APP), at(site), SYNCHRONIZE, b""));
                let (head, packet) = system.receive().await;
                assert_eq!((head.from, head.to), (at(site), at(APP)));
                assert!(head.reset(&packet).is_none(), "it is a reset");
            }
            assert_eq!(stats.blocked.load(Ordering::Relaxed), 2);
            let shown: Vec<_> = list.flows().iter().map(|f| (f.protocol, f.route, f.dest.1)).collect();
            assert_eq!(shown, [("TUN", Route::Block, 80), ("TUN", Route::Block, 443)]);
            // A connection from before the device was there.
            system.send(&tcp(at(APP), at("8.8.8.8:22"), ACKNOWLEDGE, b"x"));
            let (head, packet) = system.receive().await;
            assert!(head.reset(&packet).is_none());
            // The way to a resolver is always open.
            system.send(&tcp(at(APP), at("198.18.0.2:53"), SYNCHRONIZE, b""));
            assert_eq!(system.receive().await.0.to, at(LISTENER[0]));
        })
        .await;
    }

    #[tokio::test]
    async fn only_connections_of_apps_get_a_session() {
        let (_system, shared) = device();
        let proxy = proxy(loopback_profile(), ClientOptions::default(), Arc::default(), &shared);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for peer in ["198.18.0.2:1024", "192.168.1.7:1024"] {
            let connect = TcpStream::connect(listener.local_addr().unwrap());
            let (app, accepted) = tokio::join!(connect, listener.accept());
            session(accepted.unwrap().0, at(peer), &proxy).await.unwrap();
            let error = tokio::io::AsyncReadExt::read_u8(&mut app.unwrap()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
    }

    #[tokio::test]
    async fn connections_of_the_two_families_do_not_mix() {
        let (system, shared) = device();
        let proxy = proxy(loopback_profile(), ClientOptions::default(), Arc::default(), &shared);
        let v6 = ["[fd6e:6f72:7468::1]:50000", "[2001:4860::8]:443"].map(at);
        let mut last = 0;
        during(&proxy, system, async |system| {
            system.send(&tcp(v6[0], v6[1], SYNCHRONIZE, b""));
            system.receive().await;
            for site in ["8.8.8.8:443", "8.8.4.4:443"] {
                system.send(&tcp(at(APP), at(site), SYNCHRONIZE, b""));
                last = system.receive().await.0.from.port();
            }
            // Something late about a connection that is long over, whose port
            // is one of the other family now.
            let late = SocketAddr::new(PEERS[1], last);
            system.send(&tcp(at(LISTENER[1]), late, ACKNOWLEDGE, b""));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(system.next().is_none());
        })
        .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect = TcpStream::connect(listener.local_addr().unwrap());
        let (_app, accepted) = tokio::join!(connect, listener.accept());
        let stranger = SocketAddr::new(PEERS[1], last);
        session(accepted.unwrap().0, stranger, &proxy).await.unwrap();
        let own = SocketAddr::new(PEERS[0], last);
        assert!(shared.nat(own).accept(last).is_some(), "nobody else took it");
    }

    #[tokio::test]
    async fn names_get_placeholders_from_whomever_the_app_asks() {
        let (system, shared) = device();
        let proxy = proxy(loopback_profile(), ClientOptions::default(), Arc::default(), &shared);
        during(&proxy, system, async |system| {
            for resolver in ["198.18.0.2:53", "8.8.8.8:53"] {
                system.send_udp(at(APP), at(resolver), &names::tests::question("Example.com", 1));
                let (head, packet) = system.receive().await;
                assert_eq!((head.from, head.to), (at(resolver), at(APP)));
                let answer = head.data(&packet);
                // Before the 11 bytes of the OPT record.
                let ip = *answer[..answer.len() - 11].last_chunk::<4>().unwrap();
                assert_eq!(shared.names().name(ip.into()), Some("example.com"));
            }
        })
        .await;
    }

    #[tokio::test]
    async fn who_asks_over_a_connection_gets_the_same_answers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_system, shared) = device();
        let routes = rules(&["blocked.test"], &[]);
        let proxy = proxy(loopback_profile(), ClientOptions::default(), routes, &shared);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect = TcpStream::connect(listener.local_addr().unwrap());
        let (app, accepted) = tokio::join!(connect, listener.accept());
        let mut app = app.unwrap();
        let ends = Ends {
            app: at(APP),
            site: at("198.18.0.2:53"),
        };
        let port = shared
            .nat(SocketAddr::new(PEERS[0], 0))
            .port(ends, true, Instant::now())
            .unwrap();
        let ask = async {
            let mut questions = Vec::new();
            for (name, kind) in [("Example.com", 1), ("blocked.test", 16)] {
                let question = names::tests::question(name, kind);
                questions.extend_from_slice(&(question.len() as u16).to_be_bytes());
                questions.extend_from_slice(&question);
            }
            // As they come, not one by one.
            let (first, rest) = questions.split_at(1);
            app.write_all(first).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            app.write_all(rest).await.unwrap();
            app.shutdown().await.unwrap();
            let mut answers = Vec::new();
            for _ in 0..2 {
                let mut answer = vec![0; app.read_u16().await.unwrap().into()];
                app.read_exact(&mut answer).await.unwrap();
                answers.push(answer);
            }
            assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
            answers
        };
        let session = session(accepted.unwrap().0, SocketAddr::new(PEERS[0], port), &proxy);
        let (ended, answers) = tokio::join!(session, ask);
        ended.unwrap();
        // Before the 11 bytes of the OPT record.
        let ip = *answers[0][..answers[0].len() - 11].last_chunk::<4>().unwrap();
        assert_eq!(shared.names().name(ip.into()), Some("example.com"));
        assert_eq!(answers[1][3] & 15, 3, "no such name");
    }

    #[tokio::test]
    async fn datagrams_go_where_the_rules_say() {
        with_test_server(async |_, link, pin| {
            for direct in [false, true] {
                let (system, shared) = device();
                let profile = Profile::parse(&link, Some(&pin)).unwrap();
                let routes = rules(&["port:9"], if direct { &["127.0.0.1", "localhost"] } else { &[] });
                let mut proxy = proxy(profile, ClientOptions::default(), routes, &shared);
                if !direct {
                    // Without a word about the local network.
                    proxy.routes = Arc::default();
                }
                let stats = Arc::clone(&proxy.dialer.stats);
                // The name can be about either family.
                let echo = crate::net::DualUdp::bind().unwrap().sock;
                let site = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), echo.local_addr().unwrap().port());
                let named = SocketAddr::new(shared.names().address("localhost").into(), site.port());
                tokio::spawn(async move {
                    let mut buf = [0; 2048];
                    loop {
                        let (n, from) = echo.recv_from(&mut buf).await.unwrap();
                        echo.send_to(&buf[..n], from).await.unwrap();
                    }
                });
                during(&proxy, system, async |system| {
                    let list = List::open(&stats);
                    // The app gets answers from the address it used.
                    for site in [site, named, site] {
                        system.send_udp(at(APP), site, b"hello");
                        let (head, packet) = system.receive().await;
                        assert_eq!((head.from, head.to), (site, at(APP)), "{direct}");
                        assert_eq!(head.data(&packet), b"hello");
                    }
                    // Neither for the neighbours nor for port 0.
                    for nowhere in ["224.0.0.251:5353", "255.255.255.255:67", "8.8.8.8:0", "198.19.99.9:7"] {
                        system.send_udp(at(APP), at(nowhere), b"x");
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    assert!(system.next().is_none());
                    let flows = list.flows();
                    assert_eq!(flows.len(), 2);
                    let route = if direct { Route::Direct } else { Route::Proxy };
                    assert!(flows.iter().all(|flow| flow.route == route));
                })
                .await;
            }
        })
        .await;
    }

    /// An app cannot tell who answers for a name, as it only knows a placeholder.
    #[tokio::test]
    async fn nobody_else_answers_for_a_name() {
        let (system, shared) = device();
        let routes = rules(&[], &["127.0.0.1", "localhost"]);
        let proxy = proxy(loopback_profile(), ClientOptions::default(), routes, &shared);
        let [site, other] = [(); 2].map(|()| crate::net::DualUdp::bind().unwrap().sock);
        let [at_site, at_other] =
            [&site, &other].map(|sock| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), sock.local_addr().unwrap().port()));
        let named = SocketAddr::new(shared.names().address("localhost").into(), at_site.port());
        during(&proxy, system, async |system| {
            for (asked, answers) in [
                (at_site, vec![(at_other, b"other"), (at_site, b"site!")]),
                (named, vec![(named, b"site!")]),
            ] {
                system.send_udp(at(APP), asked, b"hello");
                let (_, from) = site.recv_from(&mut [0; 9]).await.unwrap();
                other.send_to(b"other", from).await.unwrap();
                site.send_to(b"site!", from).await.unwrap();
                for (from, data) in answers {
                    let (head, packet) = system.receive().await;
                    assert_eq!((head.from, head.data(&packet)), (from, &data[..]), "asked {asked}");
                }
            }
        })
        .await;
    }

    #[tokio::test]
    async fn the_connection_limit_counts_apps_with_datagrams() {
        let (system, shared) = device();
        let opts = ClientOptions {
            max_connections: 2,
            ..ClientOptions::default()
        };
        let proxy = proxy(loopback_profile(), opts, rules(&["port:9"], &[]), &shared);
        let stats = Arc::clone(&proxy.dialer.stats);
        during(&proxy, system, async |system| {
            for port in 1..=4 {
                let app = SocketAddr::new(OWN[0], port);
                system.send_udp(app, at("8.8.8.8:9"), b"x");
                system.send_udp(app, at("8.8.4.4:9"), b"x");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(stats.active_connections.load(Ordering::Relaxed), 2);
            assert_eq!(stats.blocked.load(Ordering::Relaxed), 2);
        })
        .await;
    }

    #[tokio::test]
    async fn a_full_turn_udp_burst_does_not_drop_datagrams() {
        use std::os::fd::AsRawFd;
        let (system, shared) = device();
        let routes = rules(&[], &["127.0.0.1"]);
        let proxy = proxy(loopback_profile(), ClientOptions::default(), routes, &shared);
        let echo = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let _ = crate::net::setsockopt_int(echo.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, 256 * 1024);
        let site = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            loop {
                let (n, from) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], from).await.unwrap();
            }
        });
        during(&proxy, system, async |system| {
            // Queue a full `TURN` (64) datagrams before the worker runs.
            for i in 0..TURN {
                system.send_udp(at(APP), site, &(i as u32).to_be_bytes());
            }
            let mut seen = [false; TURN];
            for _ in 0..TURN {
                let (head, packet) = system.receive().await;
                assert_eq!((head.from, head.to), (site, at(APP)));
                let idx = u32::from_be_bytes(head.data(&packet).try_into().unwrap()) as usize;
                seen[idx] = true;
            }
            assert!(seen.iter().all(|&ok| ok), "all {TURN} burst datagrams must arrive");
        })
        .await;
    }
}
