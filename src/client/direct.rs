//! Connections that go straight to their destination, as if there were no
//! client. So they have none of its timeouts while both sides are there.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};

use super::profile::ClientOptions;
use super::socks::Destination;
use super::tunnel::{self, HE_DELAY, Status, TcpReply};
use crate::ktls::sol;
use crate::session::ctx::Activity;
use crate::session::stream::{shutdown_write, write_all};
use crate::session::vless::Address;

pub(super) async fn run(
    mut local: TcpStream,
    initial: Vec<u8>,
    reply: TcpReply,
    dest: &Destination,
    opts: &ClientOptions,
) -> io::Result<()> {
    let remote = match connect(dest, opts.connect_timeout).await {
        Ok(remote) => remote,
        Err(e) => {
            let status = why(&e);
            reply.refuse(&mut local, status).await;
            return if status == Status::Failed { Err(e) } else { Ok(()) };
        }
    };
    let carried = async {
        reply.grant(&mut local).await?;
        write_all(&remote, &initial).await?;
        drop(initial);
        relay(&local, &remote, opts.idle_timeout).await
    };
    let Err(e) = carried.await else {
        return Ok(());
    };
    // Each side sees what the other one did.
    crate::net::set_linger_zero(&local);
    crate::net::set_linger_zero(&remote);
    if tunnel::hung_up(&e) || why(&e) != Status::Failed {
        Ok(())
    } else {
        Err(e)
    }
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
    let addrs: Vec<_> = found
        .map_err(|e| io::Error::new(io::ErrorKind::HostUnreachable, e))?
        .collect();
    if addrs.is_empty() {
        return Err(io::ErrorKind::HostUnreachable.into());
    }
    Ok(addrs)
}

/// Lasts until both sides are done, or one of them is and nothing comes from
/// the other one for `idle`.
async fn relay(local: &TcpStream, remote: &TcpStream, idle: Duration) -> io::Result<()> {
    let activity = Activity::new();
    let half_closed = Notify::new();
    let one_way = async |from: &TcpStream, to: &TcpStream| {
        crate::net::restore_default_notsent_lowat(to);
        sol::splice(from, to, &activity).await?;
        shutdown_write(to);
        half_closed.notify_one();
        io::Result::Ok(())
    };
    let timeout = async {
        half_closed.notified().await;
        activity.touch();
        activity.idle_expired(idle).await;
    };
    tokio::select! {
        r = async { tokio::try_join!(one_way(local, remote), one_way(remote, local)) } => r.map(drop),
        () = timeout => Ok(()),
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
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;

    use crate::client::profile::ClientOptions;
    use crate::client::route::{Routes, Routing};
    use crate::client::tests::loopback_profile;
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
}
