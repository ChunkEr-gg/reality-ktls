//! Connections that go straight to their destination, as if there were no
//! client. So they have none of its timeouts while both sides are there.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

use super::around::{self, Around};
use super::flows::Open;
use super::profile::ClientOptions;
use super::socks::{self, AnswerBatch, Destination};
use super::tunnel::{self, HE_DELAY, Status, TcpReply};
use crate::arrivals::Arrivals;
use crate::ktls::sol;
use crate::net::DualUdp;
use crate::session::ctx::Activity;
use crate::session::stream::{shutdown_write, write_all};
use crate::session::vless::Address;

pub(super) async fn run(
    mut local: TcpStream,
    initial: Vec<u8>,
    reply: TcpReply,
    flow: &Open,
    opts: &ClientOptions,
) -> io::Result<()> {
    let remote = match connect(&flow.dest, opts.connect_timeout).await {
        Ok(remote) => remote,
        Err(e) => {
            flow.fail(&e);
            let status = why(&e);
            reply.refuse(&mut local, status).await;
            return if status == Status::Failed { Err(e) } else { Ok(()) };
        }
    };
    let carried = async {
        reply.grant(&mut local).await?;
        write_all(&remote, &initial).await?;
        flow.sent(initial.len());
        drop(initial);
        relay(&local, &remote, flow, opts.idle_timeout).await
    };
    let Err(e) = carried.await else {
        return Ok(());
    };
    // Each side sees what the other one did.
    crate::net::set_linger_zero(&local);
    crate::net::set_linger_zero(&remote);
    if tunnel::hung_up(&e) {
        return Ok(());
    }
    flow.fail(&e);
    if why(&e) != Status::Failed { Ok(()) } else { Err(e) }
}

/// What an app gets to know. `Failed` is all that is not about the
/// destination or the way to it, but a problem of this machine.
fn why(e: &io::Error) -> Status {
    use io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => Status::Refused,
        // Without an address in the same family there is no way either.
        NetworkUnreachable | NetworkDown | AddrNotAvailable => Status::NoNetwork,
        HostUnreachable | TimedOut | ConnectionReset | ConnectionAborted => Status::Unreachable,
        // Broadcast addresses, and link-local ones that name no interface.
        PermissionDenied | InvalidInput => Status::Unreachable,
        // What macOS says when nothing on the local network has the address.
        _ if e.raw_os_error() == Some(libc::EHOSTDOWN) => Status::Unreachable,
        _ => Status::Failed,
    }
}

async fn connect((address, port): &Destination, limit: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + limit;
    let addrs = match address {
        Address::V4(ip) => vec![(*ip, *port).into()],
        Address::V6(ip) => vec![(*ip, *port).into()],
        Address::Domain(name) => timeout_at(deadline, lookup(name, *port))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??,
    };
    let left = deadline.saturating_duration_since(Instant::now());
    crate::net::race_connect(addrs, HE_DELAY, left).await
}

/// Asks the system the way any program does: the hosts file, the names of the
/// local network and the search domains count too.
async fn lookup(name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let found = tokio::net::lookup_host((name, port)).await;
    let unknown = |e| io::Error::new(io::ErrorKind::HostUnreachable, e);
    let found = found.map_err(unknown)?.collect();
    let addrs = around::real(name, port, found).await.map_err(unknown)?;
    if addrs.is_empty() {
        return Err(io::ErrorKind::HostUnreachable.into());
    }
    Ok(addrs)
}

/// Lasts until both sides are done, or one of them is and nothing comes from
/// the other one for `idle`.
async fn relay(local: &TcpStream, remote: &TcpStream, flow: &Open, idle: Duration) -> io::Result<()> {
    let activity = Activity::new();
    let half_closed = Notify::new();
    let one_way = async |from: &TcpStream, to: &TcpStream, count: &dyn Fn(usize)| {
        crate::net::restore_default_notsent_lowat(to);
        sol::splice_counted(from, to, &activity, count, &mut Arrivals::prompt()).await?;
        shutdown_write(to);
        half_closed.notify_one();
        io::Result::Ok(())
    };
    let (sent, received) = (&|n| flow.sent(n), &|n| flow.received(n));
    let too_late = async {
        half_closed.notified().await;
        activity.touch();
        activity.idle_expired(idle).await;
    };
    tokio::select! {
        r = async { tokio::try_join!(one_way(local, remote, sent), one_way(remote, local, received)) } => r.map(drop),
        () = too_late => Ok(()),
    }
}

/// How many names one association can send to at a time.
const MAX_NAMES: usize = 64;
const LOOKUP: Duration = Duration::from_secs(10);

/// The datagrams of one association that the server does not get.
pub(super) struct Datagrams {
    sockets: Rc<Sockets>,
    /// What goes to names, which have to be looked up first.
    names: HashMap<Destination, mpsc::Sender<socks::Datagrams>>,
}

impl Datagrams {
    pub(super) fn bind() -> io::Result<Self> {
        Ok(Datagrams {
            sockets: Rc::new(Sockets::new(around::current())?),
            names: HashMap::new(),
        })
    }

    /// `tasks` has to outlive this.
    pub(super) async fn send(&mut self, dest: Destination, data: socks::Datagrams, tasks: &mut JoinSet<()>) {
        let ip = match &dest.0 {
            Address::V4(ip) => (*ip).into(),
            Address::V6(ip) => (*ip).into(),
            Address::Domain(_) => return self.send_to_name(dest, data, tasks).await,
        };
        self.sockets.send(&data, SocketAddr::new(ip, dest.1)).await;
    }

    async fn send_to_name(&mut self, dest: Destination, data: socks::Datagrams, tasks: &mut JoinSet<()>) {
        let data = match self.names.get(&dest) {
            Some(tx) => match socks::offer(tx, data).await {
                Ok(()) => return,
                Err(data) => data,
            },
            None => data,
        };
        self.names.retain(|_, tx| !tx.is_closed());
        if self.names.len() >= MAX_NAMES {
            return;
        }
        let (tx, mut rx) = mpsc::channel(socks::UDP_QUEUE);
        let _ = tx.try_send(data);
        self.names.insert(dest.clone(), tx);
        let sockets = Rc::clone(&self.sockets);
        tasks.spawn_local(async move {
            let (Address::Domain(name), port) = &dest else { return };
            let Ok(Ok(addrs)) = timeout(LOOKUP, lookup(name, *port)).await else {
                return;
            };
            while let Ok(Some(data)) = timeout(tunnel::UDP_IDLE, rx.recv()).await {
                sockets.send(&data, addrs[0]).await;
            }
        });
    }

    /// Waits for answers, whoever sends them.
    pub(super) async fn receive(&self) -> io::Result<AnswerBatch> {
        let pack = |batch: &[(&[u8], SocketAddr)]| {
            let mut answers = AnswerBatch::take();
            for &(data, from) in batch {
                let address = match from.ip() {
                    IpAddr::V4(ip) => Address::V4(ip),
                    IpAddr::V6(ip) => Address::V6(ip),
                };
                answers.add(&(address, from.port()), data);
            }
            answers
        };
        self.sockets.receive(pack).await
    }
}

/// A socket with the interface it is tied to.
type Tied = (CString, Rc<DualUdp>);

/// One socket for all destinations, so that each sees the app at the same
/// port. Those that the TUN device would get have another one around it.
struct Sockets {
    socket: DualUdp,
    around: Option<Arc<Around>>,
    /// For IPv4 and IPv6.
    tied: RefCell<[Option<Tied>; 2]>,
    /// Another one is there to wait for.
    changed: Notify,
    /// Which addresses the device would get.
    taken: RefCell<HashMap<IpAddr, bool>>,
}

impl Sockets {
    fn new(around: Option<Arc<Around>>) -> io::Result<Self> {
        let socket = DualUdp::bind()?;
        socket.expect_bursts();
        Ok(Sockets {
            socket,
            around,
            tied: RefCell::default(),
            changed: Notify::new(),
            taken: RefCell::default(),
        })
    }

    async fn send(&self, data: &socks::Datagrams, to: SocketAddr) {
        let tied = match &self.around {
            Some(around) if self.is_taken(around, to) => match self.tied(around, to) {
                Ok(socket) => Some(socket),
                // Lost, as anywhere else without a network.
                Err(_) => return around.forget(),
            },
            _ => None,
        };
        let packets: Vec<_> = data.packets().collect();
        let socket = tied.as_deref().unwrap_or(&self.socket);
        socket.send_all(&packets, to).await;
    }

    fn is_taken(&self, around: &Around, to: SocketAddr) -> bool {
        const MOST: usize = 1024;
        let mut taken = self.taken.borrow_mut();
        if taken.len() >= MOST {
            taken.clear();
        }
        *taken.entry(to.ip()).or_insert_with(|| around.is_taken(to))
    }

    fn tied(&self, around: &Around, to: SocketAddr) -> io::Result<Rc<DualUdp>> {
        let device = around.device(to).ok_or(io::ErrorKind::NetworkUnreachable)?;
        let tied = &mut self.tied.borrow_mut()[usize::from(to.is_ipv6())];
        if let Some((now, socket)) = tied
            && *now == device
        {
            return Ok(Rc::clone(socket));
        }
        let socket = DualUdp::bind()?;
        socket.expect_bursts();
        around::bind_to_device(&socket.sock, &device, socket.v6)?;
        let socket = Rc::new(socket);
        *tied = Some((device, Rc::clone(&socket)));
        self.changed.notify_one();
        Ok(socket)
    }

    async fn receive<T>(&self, take: impl Fn(&[(&[u8], SocketAddr)]) -> T) -> io::Result<T> {
        if self.around.is_none() {
            return self.socket.recv_batch(take).await;
        }
        let of = async |i: usize| {
            let socket = self.tied.borrow()[i].as_ref().map(|(_, socket)| Rc::clone(socket));
            match socket {
                Some(socket) => socket.recv_batch(&take).await,
                None => std::future::pending().await,
            }
        };
        loop {
            let (i, answers) = tokio::select! {
                answers = self.socket.recv_batch(&take) => return answers,
                () = self.changed.notified() => continue,
                answers = of(0) => (0, answers),
                answers = of(1) => (1, answers),
            };
            if answers.is_ok() {
                return answers;
            }
            // Its interface is gone, perhaps. The next datagram gets another.
            self.tied.borrow_mut()[i] = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::mpsc;

    use crate::client::around::{Around, Network};
    use crate::client::flows::List;
    use crate::client::profile::ClientOptions;
    use crate::client::route::{Route, Routes, Routing};
    use crate::client::tests::{bytes, loopback_profile, next_datagram, socks_datagram, udp_associate, until};
    use crate::client::{Event, LocalProxy};

    use super::{Status, why};

    /// A client whose server does not exist. It tells what it reports.
    fn proxy(routing: Routing, idle_timeout: Duration) -> (LocalProxy, mpsc::UnboundedReceiver<Event>) {
        let opts = ClientOptions {
            idle_timeout,
            spare_tunnels: 0,
            ..ClientOptions::default()
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let proxy = LocalProxy {
            routes: Arc::new(Routes::new(&routing, Path::new("/")).unwrap()),
            report: Arc::new(move |event| drop(tx.send(event))),
            ..LocalProxy::for_test(loopback_profile(), opts)
        };
        (proxy, rx)
    }

    const LONG: Duration = Duration::from_secs(300);

    #[test]
    fn only_problems_of_this_machine_are_failures_of_the_client() {
        for (error, status) in [
            (libc::ECONNREFUSED, Status::Refused),
            (libc::ENETUNREACH, Status::NoNetwork),
            (libc::EADDRNOTAVAIL, Status::NoNetwork),
            (libc::EHOSTUNREACH, Status::Unreachable),
            (libc::EHOSTDOWN, Status::Unreachable),
            (libc::ETIMEDOUT, Status::Unreachable),
            (libc::EINVAL, Status::Unreachable),
            (libc::EACCES, Status::Unreachable),
            (libc::EMFILE, Status::Failed),
        ] {
            let error = std::io::Error::from_raw_os_error(error);
            assert!(why(&error) == status, "{error}");
        }
    }

    /// Asks for `host` in each of the ways that apps have, until the answer.
    #[derive(Clone, Copy, Debug)]
    enum Ask {
        Socks,
        Connect,
        Forward,
    }

    const ALL: [Ask; 3] = [Ask::Socks, Ask::Connect, Ask::Forward];

    impl Ask {
        /// The connection, and the status of SOCKS5 or HTTP. Granted is 0 in
        /// both. A forwarded request has no answer of its own.
        async fn dial(self, socks: SocketAddr, http: SocketAddr, host: &str, port: u16) -> (TcpStream, u16) {
            if let Ask::Socks = self {
                let mut app = TcpStream::connect(socks).await.unwrap();
                let mut request = vec![5, 1, 0, 5, 1, 0, 3, host.len() as u8];
                request.extend_from_slice(host.as_bytes());
                request.extend_from_slice(&port.to_be_bytes());
                app.write_all(&request).await.unwrap();
                let mut reply = [0; 12];
                app.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply[..3], [5, 0, 5]);
                return (app, reply[3].into());
            }
            let mut app = TcpStream::connect(http).await.unwrap();
            if let Ask::Forward = self {
                let request = format!("GET http://{host}:{port}/ HTTP/1.1\r\nHost: x\r\n\r\n");
                app.write_all(request.as_bytes()).await.unwrap();
                return (app, 0);
            }
            let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: x\r\n\r\n");
            app.write_all(request.as_bytes()).await.unwrap();
            let status = status(&mut app).await;
            (app, if status == 200 { 0 } else { status })
        }
    }

    /// Reads the head of an HTTP answer.
    async fn status(app: &mut TcpStream) -> u16 {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(app.read_u8().await.unwrap());
        }
        std::str::from_utf8(&head[9..12]).unwrap().parse().unwrap()
    }

    fn direct(rules: &[String]) -> Routing {
        Routing {
            direct: rules.to_vec(),
            private_direct: false,
            ..Routing::default()
        }
    }

    #[tokio::test]
    async fn it_needs_no_server() {
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = web.local_addr().unwrap().port();
        let (proxy, mut events) = proxy(direct(&[format!("port:{port}")]), LONG);
        let test = async |socks, http| {
            // By name: the system knows its address.
            for host in ["127.0.0.1", "localhost"] {
                for ask in ALL {
                    let ((mut app, granted), mut site) = tokio::join!(ask.dial(socks, http, host, port), async {
                        web.accept().await.unwrap().0
                    });
                    assert_eq!(granted, 0, "{ask:?}");
                    if let Ask::Forward = ask {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            head.push(site.read_u8().await.unwrap());
                        }
                        let expected = format!("GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
                        assert_eq!(String::from_utf8(head).unwrap(), expected);
                    }
                    let data: Vec<u8> = (0..300 * 1024_u32).map(|i| (i.wrapping_mul(31) >> 3) as u8).collect();
                    let (mut up, mut down) = (Vec::new(), Vec::new());
                    // The end of one direction leaves the other one open.
                    tokio::join!(
                        async {
                            app.write_all(&data).await.unwrap();
                            app.shutdown().await.unwrap();
                            app.read_to_end(&mut down).await.unwrap();
                        },
                        async {
                            site.read_to_end(&mut up).await.unwrap();
                            site.write_all(&up).await.unwrap();
                            drop(site);
                        }
                    );
                    assert!(up == data && down == data, "{ask:?}");
                }
            }
            // Anything else still goes to the server, which does not answer.
            for (ask, refused) in [(Ask::Socks, 1), (Ask::Connect, 502)] {
                assert_eq!(ask.dial(socks, http, "127.0.0.1", 1).await.1, refused);
                assert!(matches!(events.recv().await, Some(Event::SessionError(_))));
            }
            assert!(events.try_recv().is_err());
        };
        proxy.during(test).await;
        let stats = &proxy.dialer.stats;
        assert_eq!(stats.direct.load(Ordering::Relaxed), 6);
        assert_eq!(stats.blocked.load(Ordering::Relaxed), 0);
        assert_eq!(stats.tx_bytes.load(Ordering::Relaxed), 0, "that is for tunnels");
    }

    /// A destination that refuses or that no one knows is the app's business.
    #[tokio::test]
    async fn the_app_learns_why_there_is_no_connection() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        // No resolver has to be asked: a label is too long.
        let unknown = format!("{}.test", "a".repeat(64));
        let routing = Routing {
            block: vec!["full:ads.test".into()],
            ..direct(&["port:1-65535".into()])
        };
        let (proxy, mut events) = proxy(routing, LONG);
        let test = async |socks, http| {
            for (host, in_socks, in_http) in [("127.0.0.1", 5, 502), (&unknown, 4, 502), ("ads.test", 2, 403)] {
                for ask in ALL {
                    let (mut app, answer) = ask.dial(socks, http, host, port).await;
                    let (answer, expected) = match ask {
                        Ask::Socks => (answer, in_socks),
                        Ask::Connect => (answer, in_http),
                        Ask::Forward => (status(&mut app).await, in_http),
                    };
                    assert_eq!(answer, expected, "{ask:?} {host}");
                    assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
                }
            }
        };
        proxy.during(test).await;
        assert!(events.try_recv().is_err(), "nothing to report");
        assert_eq!(proxy.dialer.stats.blocked.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn a_list_shows_where_connections_go_and_why_they_fail() {
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site_addr = web.local_addr().unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let nobody = closed.local_addr().unwrap().port();
        drop(closed);
        let routing = Routing {
            block: vec!["full:ads.test".into()],
            ..direct(&["127.0.0.1".into()])
        };
        let (proxy, _events) = proxy(routing, LONG);
        let list = List::open(&proxy.dialer.stats);
        let test = async |socks, http| {
            let request = format!("GET / HTTP/1.1\r\nHost: {site_addr}\r\nConnection: close\r\n\r\n");
            for (ask, asks) in [(Ask::Socks, "question"), (Ask::Forward, &request)] {
                let (mut app, _) = ask.dial(socks, http, "127.0.0.1", site_addr.port()).await;
                let (mut site, _) = web.accept().await.unwrap();
                if let Ask::Socks = ask {
                    app.write_all(asks.as_bytes()).await.unwrap();
                }
                site.read_exact(&mut vec![0; asks.len()]).await.unwrap();
                site.write_all(b"answer").await.unwrap();
                app.read_exact(&mut [0; 6]).await.unwrap();

                let flow = &list.flows()[0];
                assert_eq!(flow.app, app.local_addr().unwrap());
                assert_eq!((flow.dest.1, flow.route), (site_addr.port(), Route::Direct));
                assert_eq!(flow.protocol, if let Ask::Socks = ask { "SOCKS5" } else { "HTTP" });
                until("all is counted", || bytes(flow) == [asks.len() as u64, 6]).await;
                assert!(flow.ended.get().is_none());
                drop((app, site));
                until("it is over", || flow.ended.get().is_some()).await;
                assert_eq!(flow.error.get(), None);
            }
            for (host, port, route, error) in [
                ("127.0.0.1", nobody, Route::Direct, Some("refused")),
                // There is no server.
                ("elsewhere.test", 443, Route::Proxy, Some("refused")),
                ("ads.test", 443, Route::Block, None),
            ] {
                Ask::Connect.dial(socks, http, host, port).await;
                let flow = &list.flows()[0];
                until("it is over", || flow.ended.get().is_some()).await;
                assert!((flow.dest.1, flow.route) == (port, route), "{host}");
                let said = flow.error.get().map(String::as_str);
                assert!(said.unwrap_or_default().contains(error.unwrap_or_default()), "{said:?}");
                assert_eq!(said.is_some(), error.is_some());
            }
            assert_eq!(list.flows().len(), 5);
        };
        proxy.during(test).await;
    }

    #[tokio::test]
    async fn a_reset_reaches_the_other_side() {
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = web.local_addr().unwrap().port();
        let (proxy, mut events) = proxy(direct(&["127.0.0.1".into()]), LONG);
        let test = async |socks, http| {
            for ask in [Ask::Socks, Ask::Connect] {
                for app_resets in [true, false] {
                    let (app, _) = ask.dial(socks, http, "127.0.0.1", port).await;
                    let (site, _) = web.accept().await.unwrap();
                    let (resets, mut other) = if app_resets { (app, site) } else { (site, app) };
                    crate::net::set_linger_zero(&resets);
                    drop(resets);
                    let end = other.read(&mut [0]).await;
                    assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
                }
            }
        };
        proxy.during(test).await;
        assert!(events.try_recv().is_err(), "nothing to report");
    }

    /// Without the client nothing would end it either. But when one side is
    /// done, the other one does not get to keep the connection for ever.
    #[tokio::test]
    async fn only_a_connection_that_is_half_closed_can_time_out() {
        const IDLE: Duration = Duration::from_millis(200);
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = web.local_addr().unwrap().port();
        let (proxy, _events) = proxy(direct(&["127.0.0.1".into()]), IDLE);
        let test = async |socks, http| {
            let (mut app, _) = Ask::Socks.dial(socks, http, "127.0.0.1", port).await;
            let (mut site, _) = web.accept().await.unwrap();
            tokio::time::sleep(3 * IDLE).await;
            app.write_all(b"question").await.unwrap();
            site.read_exact(&mut [0; 8]).await.unwrap();

            app.shutdown().await.unwrap();
            assert_eq!(site.read(&mut [0]).await.unwrap(), 0);
            let ended = std::time::Instant::now();
            // An answer that takes a while but does not stop is no reason.
            for _ in 0..6 {
                tokio::time::sleep(IDLE / 2).await;
                site.write_all(b"!").await.unwrap();
                assert_eq!(app.read_u8().await.unwrap(), b'!');
            }
            assert!(ended.elapsed() > 2 * IDLE);
            assert_eq!(app.read(&mut [0]).await.unwrap_or(0), 0);
            assert!(ended.elapsed() < Duration::from_secs(5));
        };
        proxy.during(test).await;
    }

    /// A request for a name, as SOCKS5 has it.
    fn to_name(name: &str, port: u16, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0, 0, 3, name.len() as u8];
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    #[tokio::test]
    async fn datagrams_follow_the_rules_too() {
        let [one, two, ads] = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        // Like any program, it takes the first address of a name.
        let first = tokio::net::lookup_host("localhost:0").await.unwrap().next().unwrap();
        let named = UdpSocket::bind(first).await.unwrap();
        let name_port = named.local_addr().unwrap().port();
        let [at_one, at_two, at_ads] = [&one, &two, &ads].map(|sock| sock.local_addr().unwrap());
        for xudp in [false, true] {
            let routing = Routing {
                block: vec![format!("port:{}", at_ads.port())],
                ..direct(&["127.0.0.0/8".into(), "localhost".into(), "port:53".into()])
            };
            let (mut proxy, mut events) = proxy(routing, LONG);
            proxy.opts.xudp = xudp;
            let list = List::open(&proxy.dialer.stats);
            let test = async |socks, _| {
                let (control, relay) = udp_associate(socks).await;
                let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut seen_as = None;
                // More than the server would take in one datagram.
                let long = vec![7; 9000];
                for data in [&b"question"[..], &long, b""] {
                    app.send_to(&socks_datagram(at_ads, data), relay).await.unwrap();
                    for (site, at) in [(&one, at_one), (&two, at_two)] {
                        app.send_to(&socks_datagram(at, data), relay).await.unwrap();
                        let mut buf = vec![0; 10_000];
                        let (n, from) = site.recv_from(&mut buf).await.unwrap();
                        assert!(buf[..n] == *data);
                        assert_eq!(*seen_as.get_or_insert(from), from, "every site sees the same port");
                        site.send_to(b"answer", from).await.unwrap();
                        assert_eq!(next_datagram(&app).await.unwrap().0, socks_datagram(at, b"answer"));
                    }
                }
                // The first of these waits for the address, and the rest for it.
                for i in 0..5 {
                    app.send_to(&to_name("localhost", name_port, &[i]), relay)
                        .await
                        .unwrap();
                }
                for i in 0..5 {
                    let (data, from) = next_datagram(&named).await.unwrap();
                    assert_eq!((data, from.port()), (vec![i], seen_as.unwrap().port()));
                }
                // Lost, like any datagram to a place that does not exist.
                app.send_to(&to_name(&"a".repeat(64), 53, b"?"), relay).await.unwrap();
                until("it was read", || list.flows().len() == 5).await;
                drop(control);
                while proxy.dialer.stats.active_connections.load(Ordering::Relaxed) > 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            proxy.during(test).await;
            assert!(ads.try_recv(&mut [0]).is_err(), "blocked");
            assert!(events.try_recv().is_err(), "nothing went to the server");
            let stats = &proxy.dialer.stats;
            assert_eq!(stats.direct.load(Ordering::Relaxed), 1, "one association");
            assert_eq!(stats.blocked.load(Ordering::Relaxed), 1);
            let flows = list.flows();
            let listed: Vec<_> = flows
                .iter()
                .map(|flow| (flow.dest.1, flow.protocol, flow.route, bytes(flow)))
                .collect();
            let expected = [
                (53, "UDP", Route::Direct, [1, 0]),
                (name_port, "UDP", Route::Direct, [5, 0]),
                (at_two.port(), "UDP", Route::Direct, [9008, 18]),
                (at_one.port(), "UDP", Route::Direct, [9008, 18]),
                (at_ads.port(), "UDP", Route::Block, [9008, 0]),
            ];
            assert_eq!(listed, expected);
            assert!(flows.iter().all(|flow| flow.ended.get().is_some()));
        }
    }

    #[tokio::test]
    async fn datagrams_go_around_the_device() {
        const LOOPBACK: &std::ffi::CStr = if cfg!(target_os = "macos") { c"lo0" } else { c"lo" };
        // Loopback plays the device, and then its own way around.
        let device = Arc::new(std::sync::Mutex::new(Some(LOOPBACK.to_owned())));
        let now = Arc::clone(&device);
        let network = move || Network {
            devices: [now.lock().unwrap().clone(), None],
            ..Network::default()
        };
        let own = |ip: &str| [ip.parse().unwrap(), "fd00::1".parse().unwrap()];
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        let data = |text: &[u8]| {
            let wire = [&(text.len() as u16).to_be_bytes()[..], text].concat();
            super::socks::Datagrams::for_test(wire)
        };
        let mut buf = [0; 9];

        let around = Arc::new(Around::new(own("127.0.0.1"), Box::new(network)));
        let sockets = super::Sockets::new(Some(Arc::clone(&around))).unwrap();
        let plain = sockets.socket.sock.local_addr().unwrap().port();
        sockets.send(&data(b"one"), to).await;
        let (_, first) = echo.recv_from(&mut buf).await.unwrap();
        assert_ne!(first.port(), plain);
        sockets.send(&data(b"two"), to).await;
        let (_, second) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(first, second, "it has one port");

        // An answer, while nothing else happens, to a socket that is new.
        *device.lock().unwrap() = None;
        around.refresh();
        sockets.send(&data(b"lost"), to).await;
        *device.lock().unwrap() = Some(LOOPBACK.to_owned());
        around.refresh();
        let answered = async {
            sockets.send(&data(b"three"), to).await;
            let (n, from) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"three");
            echo.send_to(b"answer", from).await.unwrap();
        };
        let count = |batch: &[(&[u8], SocketAddr)]| batch.iter().map(|(data, from)| (data.to_vec(), *from)).collect();
        let (answers, ()): (std::io::Result<Vec<_>>, _) = tokio::join!(sockets.receive(count), answered);
        assert_eq!(answers.unwrap(), [(b"answer".to_vec(), to)]);

        let other = Around::new(own("198.18.0.1"), Box::new(Network::default));
        let sockets = super::Sockets::new(Some(Arc::new(other))).unwrap();
        sockets.send(&data(b"near"), to).await;
        let (_, from) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(from.port(), sockets.socket.sock.local_addr().unwrap().port());
    }

    #[tokio::test]
    async fn direct_datagrams_come_in_bursts_and_by_ipv6() {
        const BURST: u8 = 100;
        let Ok(site) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let at = site.local_addr().unwrap();
        let framed = |data: &[u8]| {
            let mut out = vec![0, 0, 0, 4];
            out.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            out.extend_from_slice(&at.port().to_be_bytes());
            out.extend_from_slice(data);
            out
        };
        let (proxy, _events) = proxy(direct(&["::1".into()]), LONG);
        let test = async |socks, _| {
            let (_control, relay) = udp_associate(socks).await;
            let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for i in 0..BURST {
                app.send_to(&framed(&[i; 50]), relay).await.unwrap();
            }
            // On a busy machine the kernel swaps some.
            let mut got = Vec::new();
            let mut client = None;
            for _ in 0..BURST {
                let (data, from) = next_datagram(&site).await.unwrap();
                got.push(data);
                client = Some(from);
            }
            got.sort();
            assert_eq!(got, (0..BURST).map(|i| vec![i; 50]).collect::<Vec<_>>());
            for i in 0..BURST {
                site.send_to(&[i; 60], client.unwrap()).await.unwrap();
            }
            let mut got = Vec::new();
            for _ in 0..BURST {
                got.push(next_datagram(&app).await.unwrap().0);
            }
            got.sort();
            assert_eq!(got, (0..BURST).map(|i| framed(&[i; 60])).collect::<Vec<_>>());
        };
        proxy.during(test).await;
    }
}
