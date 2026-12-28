use super::*;
use crate::util::tests::is_utility;
use aws_lc_rs::digest::{SHA256, digest};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const ANY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

impl LocalProxy {
    pub(super) fn for_test(profile: Profile, opts: ClientOptions) -> Self {
        LocalProxy {
            dialer: Dialer::new(profile, &opts, Arc::default()),
            opts,
            routes: Arc::default(),
            limit: Arc::new(Semaphore::new(opts.max_connections)),
            report: Arc::new(|_| {}),
            tun: None,
        }
    }

    /// Serves on this thread while `test` runs. It gets the addresses for
    /// SOCKS5 and HTTP.
    pub(super) async fn during(&self, test: impl AsyncFnOnce(SocketAddr, SocketAddr)) {
        let socks = TcpListener::bind(ANY).await.unwrap();
        let http = TcpListener::bind(ANY).await.unwrap();
        let test = test(socks.local_addr().unwrap(), http.local_addr().unwrap());
        let threads = Threads::default();
        let serve = async {
            tokio::select! {
                r = self.serve(socks, Protocol::Socks, &threads) => r.unwrap(),
                r = self.serve(http, Protocol::Http, &threads) => r.unwrap(),
                r = tokio::time::timeout(Duration::from_secs(20), test) => r.unwrap(),
            }
        };
        tokio::task::LocalSet::new().run_until(serve).await;
    }
}

#[test]
fn cli_rejects_ambiguous_values_without_opening_a_link_or_echoing_it() {
    for (argv, hint) in [
        (&["--link-file", "one", "--link-file=two"][..], "more than once"),
        (&["--link-file", "--help"], "needs a value"),
        (&["--tls-pin", ""], "needs a value"),
        (&["--listen=127.0.0.1:0", "--listen", "127.0.0.1:1"], "more than once"),
        (&["--idle-timeout=0"], "1..=86400"),
        (&["--idle-timeout", "-1"], "1..=86400"),
        (&["vless://private-value@localhost:1234"], "--link-file"),
        (&["--link=private-value"], "unknown option"),
        (&["--routes", "/nowhere/routes.toml"], "/nowhere/routes.toml"),
        (&["tui", "vless://private-value@localhost:1234"], "no options"),
    ] {
        let args = argv.iter().copied().map(String::from).collect::<Vec<_>>();
        let error = run(&args).unwrap_err();
        assert!(
            error.contains(hint) && !error.contains("private-value"),
            "{argv:?}: {error}"
        );
    }
}

pub(super) fn loopback_profile() -> Profile {
    Profile::parse(
        "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:1?security=tls&sni=server.test",
        Some(&"ab".repeat(32)),
    )
    .unwrap()
}

#[test]
fn exported_server_addresses_round_trip_through_the_link_parser() {
    let config = crate::config::parse(
        r#"
[ktls]
domains = ["server.test"]
cert = "cert.pem"
key = "key.pem"
alpn = ["test+one", "http/1.1", "test%2Cone", "a&b=c"]
[[users]]
name = "alice"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
"#,
        std::path::Path::new("/"),
    )
    .unwrap();
    for address in [
        "localhost",
        "example.org.",
        "example.org",
        "127.0.0.1",
        "2001:db8::1",
        "[2001:db8::1]",
        "name.33",
        "a..test",
        "*.example.org",
        "vpn%2F.example.org",
        "bad-.org",
    ] {
        let opts = crate::share::Opts {
            address: Some(address),
            sni: None,
            port: Some(8443),
            format: "uri",
        };
        let export = crate::share::links(&config, "alice", &opts);
        let host = address.trim_matches(['[', ']']);
        if rustls::pki_types::ServerName::try_from(host).is_err() {
            assert!(export.is_err(), "exported an unusable address {address}");
            continue;
        }
        let exported = export.unwrap();
        let parsed = profile::ShareLink::parse(&exported.lines[0].1, None).unwrap();
        assert_eq!(parsed.host, host);
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.name.to_str(), "server.test");
        let profile::Security::Tls { alpn, .. } = parsed.security else {
            panic!("expected TLS");
        };
        assert_eq!(alpn, ["test+one", "http/1.1", "test%2Cone", "a&b=c"]);
    }
}

#[test]
fn shutdown_is_armed_before_reporting_listeners() {
    for outcome in [Ok(()), Err(io::Error::other("cannot register shutdown"))] {
        let expected = outcome.as_ref().err().map(io::Error::kind);
        let result = run_proxy(
            loopback_profile(),
            ClientOptions::default(),
            Arc::default(),
            Listen {
                socks: ANY,
                http: Some(ANY),
                tun: None,
            },
            Arc::default(),
            |_| panic!("announced listeners after shutdown was already requested or failed"),
            std::future::ready(outcome),
        );
        assert_eq!(result.err().map(|error| error.kind()), expected);
    }
}

#[test]
fn http_bind_failure_reports_no_listeners() {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let error = run_proxy(
        loopback_profile(),
        ClientOptions::default(),
        Arc::default(),
        Listen {
            socks: ANY,
            http: Some(reserved.local_addr().unwrap()),
            tun: None,
        },
        Arc::default(),
        |_| panic!("announced a partially started proxy"),
        std::future::pending(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
}

#[tokio::test]
async fn socks_and_http_share_the_same_connection_limit() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop, cancel) = tokio::sync::oneshot::channel();
    let worker = std::thread::spawn(move || {
        run_proxy(
            loopback_profile(),
            ClientOptions {
                max_connections: 1,
                ..ClientOptions::default()
            },
            Arc::default(),
            Listen {
                socks: ANY,
                http: Some(ANY),
                tun: None,
            },
            Arc::default(),
            move |event| {
                let _ = tx.send(event);
            },
            async move {
                let _ = cancel.await;
                Ok(())
            },
        )
    });
    tokio::time::timeout(Duration::from_secs(4), async {
        let Some(Event::Listening(socks)) = rx.recv().await else {
            panic!()
        };
        let Some(Event::HttpListening(http)) = rx.recv().await else {
            panic!()
        };
        let mut first = TcpStream::connect(socks).await.unwrap();
        first.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        first.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);

        let mut second = TcpStream::connect(http).await.unwrap();
        second.write_all(b"bad\r\n\r\n").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), second.readable())
                .await
                .is_err()
        );
        drop(first);
        let mut reply = Vec::new();
        second.read_to_end(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 400"));
    })
    .await
    .unwrap();
    stop.send(()).unwrap();
    worker.join().unwrap().unwrap();
}

#[tokio::test]
async fn sessions_spread_over_the_threads_and_shutdown_ends_them_all() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (listening, mut addr) = tokio::sync::mpsc::unbounded_channel();
    let (stop, cancel) = tokio::sync::oneshot::channel();
    let client = std::thread::spawn(move || {
        run_proxy(
            loopback_profile(),
            ClientOptions::default(),
            Arc::default(),
            Listen {
                socks: ANY,
                http: None,
                tun: None,
            },
            Arc::default(),
            move |event| match event {
                Event::Listening(at) => listening.send(at).unwrap(),
                // Reported by the thread that carried the session.
                _ => tx.send((std::thread::current().id(), is_utility())).unwrap(),
            },
            async move {
                // Such as the lookup of a name.
                assert!(tokio::task::spawn_blocking(is_utility).await.unwrap());
                let _ = cancel.await;
                Ok(())
            },
        )
    });
    tokio::time::timeout(Duration::from_secs(4), async {
        let socks = addr.recv().await.unwrap();
        let greet = async || {
            let mut app = TcpStream::connect(socks).await.unwrap();
            app.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0; 2];
            app.read_exact(&mut reply).await.unwrap();
            app
        };
        let n = thread_count();
        for _ in 0..3 {
            let mut apps = Vec::new();
            for _ in 0..n {
                apps.push(greet().await);
            }
            // Ends each session with an error: half a request.
            for app in &mut apps {
                app.write_all(&[5]).await.unwrap();
            }
            drop(apps);
            let mut used = std::collections::HashSet::new();
            for _ in 0..n {
                let (thread, utility) = rx.recv().await.unwrap();
                assert!(utility);
                used.insert(thread);
            }
            assert_eq!(used.len(), n, "one session on each thread");
        }
        // One at a time, they stay on the thread that accepts them.
        for _ in 0..3 {
            greet().await.write_all(&[5]).await.unwrap();
            assert_eq!(rx.recv().await.unwrap(), (client.thread().id(), true));
        }
        let mut apps = Vec::new();
        for _ in 0..n {
            apps.push(greet().await);
        }
        stop.send(()).unwrap();
        for app in &mut apps {
            assert!(matches!(app.read(&mut [0]).await, Ok(0) | Err(_)));
        }
    })
    .await
    .unwrap();
    client.join().unwrap().unwrap();
}

#[tokio::test]
async fn a_udp_association_has_one_tunnel_at_a_time_for_all_destinations() {
    // The remote listener holds each handshake open until we close that
    // tunnel. No application data or destination lookup is needed.
    let remote = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = remote.local_addr().unwrap();
    let link = format!("vless://11111111-1111-4111-8111-111111111111@{addr}?security=tls&sni=server.test");
    let opts = ClientOptions {
        max_connections: 2,
        // Every connection the server sees is a tunnel in use.
        spare_tunnels: 0,
        ..ClientOptions::default()
    };
    let profile = Profile::parse(&link, Some(&"ab".repeat(32))).unwrap();
    let proxy = LocalProxy::for_test(profile, opts);
    let test = async |socks, _| {
        let mut control = TcpStream::connect(socks).await.unwrap();
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0; 12];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..6], [5, 0, 5, 0, 0, 1]);
        let relay = (
            std::net::Ipv4Addr::LOCALHOST,
            u16::from_be_bytes([reply[10], reply[11]]),
        );
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send = async |port| {
            let sent = app.send_to(&[0, 0, 0, 1, 127, 0, 0, 1, 0, port, 42], relay).await;
            sent.unwrap();
        };
        let tunnel = async || tokio::time::timeout(Duration::from_secs(5), remote.accept()).await;
        send(41).await;
        let first = tunnel().await.unwrap().unwrap();
        send(42).await;
        let second = tokio::time::timeout(Duration::from_millis(100), remote.accept()).await;
        assert!(second.is_err(), "another destination, another tunnel");
        assert_eq!(
            proxy.limit.available_permits(),
            1,
            "the association counts, not its tunnel"
        );
        // The client may notice only after the next datagram.
        drop(first);
        let again = async {
            loop {
                send(43).await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            next = tunnel() => drop(next.expect("no new tunnel").unwrap()),
            () = again => {}
        }
        drop(control);
        let _all = proxy.limit.acquire_many(2).await.unwrap();
    };
    proxy.during(test).await;
}

/// Poll the bound server before the client, and drop both on any failure.
pub(super) async fn with_test_server(test: impl AsyncFnOnce(SocketAddr, String, String)) {
    let dir = crate::ktls::accept::fixture::write_pair();
    let leaf = CertificateDer::pem_slice_iter(crate::ktls::accept::fixture::CERT.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let pin = crate::util::hex(digest(&SHA256, leaf.as_ref()).as_ref());

    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = std_listener.local_addr().unwrap();
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let toml_text = format!(
        r#"
listen = ["{addr}"]
allow_private_destinations = true
idle_timeout_secs = 30

[ktls]
domains = ["test.local"]
cert = "cert.pem"
key = "key.pem"

[[users]]
name = "alice"
uuid = "{uuid}"
"#
    );
    let cfg = crate::config::parse(&toml_text, dir.path()).unwrap();
    let link = format!("vless://{uuid}@{addr}?encryption=none&security=tls&sni=test.local&type=tcp#alice");
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(&cfg_path, &toml_text).unwrap();
    tokio::select! {
        biased;
        result = crate::server::serve(cfg_path, cfg, true, vec![std_listener], |_| {}) => {
            panic!("test server stopped unexpectedly: {result:?}");
        }
        result = tokio::time::timeout(Duration::from_secs(30), test(addr, link, pin)) => {
            result.expect("client test timed out");
        }
    }
}

#[test]
fn spare_tunnels_option_is_bounded() {
    let run = |n: &str| run(&["--spare-tunnels".into(), n.into()]).unwrap_err();
    for bad in ["-1", "257", "many"] {
        assert_eq!(run(bad), "--spare-tunnels must be 0..=256");
    }
    // Accepted, so the next complaint is about the missing link file.
    for good in ["0", "256"] {
        assert_eq!(run(good), USAGE);
    }
}

/// Asks a SOCKS5 proxy for a UDP relay. The relay lives as long as the
/// returned control connection.
pub(super) async fn udp_associate(socks: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(socks).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    let ip: [u8; 4] = reply[4..8].try_into().unwrap();
    (control, (ip, u16::from_be_bytes([reply[8], reply[9]])).into())
}

/// A datagram as a SOCKS5 relay takes and gives it.
pub(super) fn socks_datagram(remote: SocketAddr, data: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(remote) = remote else { unreachable!() };
    let mut out = vec![0, 0, 0, 1];
    out.extend_from_slice(&remote.ip().octets());
    out.extend_from_slice(&remote.port().to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub(super) fn destination(addr: SocketAddr) -> Destination {
    let SocketAddr::V4(v4) = addr else { unreachable!() };
    (crate::session::vless::Address::V4(*v4.ip()), v4.port())
}

/// The next datagram, or `None` when it does not come.
pub(super) async fn next_datagram(sock: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buf = [0; 2048];
    let recv = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf));
    let (n, from) = recv.await.ok()?.unwrap();
    Some((buf[..n].to_vec(), from))
}

/// Everything runs on this one thread, so the burst waits in the relay's
/// socket before the client can look at it.
#[tokio::test]
async fn a_burst_from_the_app_and_its_answers_arrive_whole() {
    const BURST: u8 = 100;
    /// By their last byte, which is their number: on a busy machine the
    /// kernel swaps some even on loopback.
    async fn burst(sock: &UdpSocket) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut got = Vec::new();
        while got.len() < BURST.into()
            && let Some(next) = next_datagram(sock).await
        {
            got.push(next);
        }
        got.sort_by_key(|(data, _)| data.last().copied());
        got
    }
    with_test_server(async |_, link, pin| {
        let proxy = LocalProxy::for_test(Profile::parse(&link, Some(&pin)).unwrap(), ClientOptions::default());
        let list = flows::List::open(&proxy.dialer.stats);
        let test = async |socks, _| {
            let (_control, relay) = udp_associate(socks).await;
            let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote_addr = remote.local_addr().unwrap();
            let numbered = |i: u8| vec![i; 1 + usize::from(i % 7)];

            // The first one opens the tunnel.
            app.send_to(&socks_datagram(remote_addr, b"open"), relay).await.unwrap();
            let (opening, server) = next_datagram(&remote).await.unwrap();
            assert_eq!(opening, b"open");

            for i in 0..BURST {
                app.try_send_to(&socks_datagram(remote_addr, &numbered(i)), relay)
                    .unwrap();
            }
            let want = (0..BURST).map(|i| (numbered(i), server)).collect::<Vec<_>>();
            assert_eq!(burst(&remote).await, want, "datagrams");

            for i in 0..BURST {
                remote.try_send_to(&numbered(i), server).unwrap();
            }
            let answer = |i| (socks_datagram(remote_addr, &numbered(i)), relay);
            let want = (0..BURST).map(answer).collect::<Vec<_>>();
            assert_eq!(burst(&app).await, want, "answers");

            let flows = list.flows();
            let [flow] = &flows[..] else { panic!("{}", flows.len()) };
            assert_eq!(flow.app, app.local_addr().unwrap());
            assert_eq!(flow.protocol, "UDP");
            assert_eq!((&flow.dest, flow.route), (&destination(remote_addr), Route::Proxy));
            let sum = (0..BURST).map(|i| numbered(i).len() as u64).sum::<u64>();
            assert_eq!(bytes(flow), [4 + sum, sum]);
            assert!(flow.ended.get().is_none());
        };
        proxy.during(test).await;
    })
    .await;
}

pub(super) async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

/// What was sent and received, without any framing.
pub(super) fn bytes(flow: &flows::Flow) -> [u64; 2] {
    [&flow.up, &flow.down].map(|n| n.load(Ordering::Relaxed))
}

/// Counts a TCP connection with bytes that ride along with the request,
/// then a UDP exchange, and forgets sessions that ended.
#[tokio::test]
async fn stats_follow_the_traffic_the_sessions_and_the_spares() {
    with_test_server(async |_, link, pin| {
        const SIZE: usize = 300 * 1024;
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo.accept().await.unwrap();
            let (mut from, mut to) = sock.split();
            tokio::io::copy(&mut from, &mut to).await.unwrap();
        });
        let stats = Arc::new(ClientStats::default());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (stop, cancel) = tokio::sync::oneshot::channel::<()>();
        let shared = Arc::clone(&stats);
        let client = std::thread::spawn(move || {
            run_proxy(
                Profile::parse(&link, Some(&pin)).unwrap(),
                ClientOptions::default(),
                Arc::default(),
                Listen {
                    socks: ANY,
                    http: Some(ANY),
                    tun: None,
                },
                shared,
                move |event| drop(tx.send(event)),
                async move {
                    let _ = cancel.await;
                    Ok(())
                },
            )
        });
        let Some(Event::Listening(socks)) = rx.recv().await else {
            panic!()
        };
        let Some(Event::HttpListening(http)) = rx.recv().await else {
            panic!()
        };

        let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes();
        let head = request.len();
        request.extend((0..SIZE).map(|i| (i.wrapping_mul(31) >> 3) as u8));
        let list = flows::List::open(&stats);
        let mut app = TcpStream::connect(http).await.unwrap();
        let app_addr = app.local_addr().unwrap();
        let (mut from, mut to) = app.split();
        let mut answer = vec![0; "HTTP/1.1 200 Connection Established\r\n\r\n".len() + SIZE];
        let (sent, _) = tokio::join!(to.write_all(&request), from.read_exact(&mut answer));
        sent.unwrap();
        assert!(answer.ends_with(&request[head..]));
        let count = |bytes: &std::sync::atomic::AtomicU64| bytes.load(Ordering::Relaxed);
        assert_eq!(count(&stats.tx_bytes), SIZE as u64);
        until("all of the download is counted", || {
            count(&stats.rx_bytes) == SIZE as u64
        })
        .await;
        assert_eq!(stats.active_connections.load(Ordering::Relaxed), 1);
        let flows = list.flows();
        let [flow] = &flows[..] else { panic!("{}", flows.len()) };
        assert_eq!((flow.app, flow.protocol, flow.route), (app_addr, "HTTP", Route::Proxy));
        assert_eq!(flow.dest, destination(target));
        assert_eq!(bytes(flow), [SIZE as u64; 2]);
        assert!(flow.ended.get().is_none());
        until("a spare is ready", || stats.spare_tunnels.load(Ordering::Relaxed) > 0).await;
        drop(app);
        until("the session is over", || {
            stats.active_connections.load(Ordering::Relaxed) == 0
        })
        .await;
        assert!(flow.ended.get().is_some() && flow.error.get().is_none());

        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote.local_addr().unwrap();
        let (_control, relay) = udp_associate(socks).await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(&socks_datagram(remote_addr, &[1; 1000]), relay)
            .await
            .unwrap();
        let (_, server) = next_datagram(&remote).await.unwrap();
        remote.send_to(&[2; 900], server).await.unwrap();
        next_datagram(&udp).await.unwrap();
        // Each datagram has 16 more bytes for its address and length, and the
        // first another 8 for the ID of the session.
        assert_eq!(count(&stats.tx_bytes), SIZE as u64 + 1024);
        assert_eq!(count(&stats.rx_bytes), SIZE as u64 + 916);
        assert_eq!(stats.active_connections.load(Ordering::Relaxed), 1);

        stop.send(()).unwrap();
        client.join().unwrap().unwrap();
    })
    .await;
}

/// Apps and web servers hang up all the time, often with a reset.
#[tokio::test]
async fn only_failures_are_reported_not_hang_ups() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        /// The app, before its request is complete.
        AppAsking,
        /// The app, after the greeting of SOCKS5 and without a reset.
        AppLeaving,
        /// The app, before the destination said anything.
        AppWaiting,
        /// The destination, before it said anything, but the app was done with
        /// it already.
        AppDone,
        AppReading,
        Destination,
        /// Neither side does anything any more.
        Nobody,
        /// The destination, before it said anything.
        Unanswered,
    }
    use End::{AppAsking, AppDone, AppLeaving, AppReading, AppWaiting, Destination, Nobody, Unanswered};

    with_test_server(async |_, link, pin| {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let stats = Arc::new(ClientStats::default());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (stop, cancel) = tokio::sync::oneshot::channel::<()>();
        let shared = Arc::clone(&stats);
        let client = std::thread::spawn(move || {
            run_proxy(
                Profile::parse(&link, Some(&pin)).unwrap(),
                ClientOptions {
                    idle_timeout: Duration::from_secs(1),
                    ..ClientOptions::default()
                },
                Arc::default(),
                Listen {
                    socks: ANY,
                    http: Some(ANY),
                    tun: None,
                },
                shared,
                move |event| drop(tx.send(event)),
                async move {
                    let _ = cancel.await;
                    Ok(())
                },
            )
        });
        let Some(Event::Listening(socks)) = rx.recv().await else {
            panic!()
        };
        let Some(Event::HttpListening(http)) = rx.recv().await else {
            panic!()
        };
        let connect = format!("CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes();
        let mut port = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
        port.extend_from_slice(&target.port().to_be_bytes());
        for (proxy, request, granted) in [(socks, port, 12), (http, connect, 39)] {
            for end in [
                AppAsking,
                AppLeaving,
                AppWaiting,
                AppDone,
                AppReading,
                Destination,
                Nobody,
                Unanswered,
            ] {
                let mut app = TcpStream::connect(proxy).await.unwrap();
                if matches!(end, AppAsking | AppLeaving) {
                    let part = if end == AppAsking { request.len() - 1 } else { 3 };
                    app.write_all(&request[..part]).await.unwrap();
                    while stats.active_connections.load(Ordering::Relaxed) == 0 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    if end == AppAsking {
                        crate::net::set_linger_zero(&app);
                    } else {
                        app.shutdown().await.unwrap();
                        app.read_to_end(&mut Vec::new()).await.unwrap();
                    }
                    drop(app);
                } else {
                    app.write_all(&request).await.unwrap();
                    app.read_exact(&mut vec![0; granted]).await.unwrap();
                    app.write_all(b"question").await.unwrap();
                    let (mut there, _) = origin.accept().await.unwrap();
                    there.read_exact(&mut [0; 8]).await.unwrap();
                    if end == AppDone {
                        app.shutdown().await.unwrap();
                        assert_eq!(there.read(&mut [0]).await.unwrap(), 0);
                    }
                    if !matches!(end, AppWaiting | AppDone | Unanswered) {
                        there.write_all(b"answer").await.unwrap();
                        app.read_exact(&mut [0; 6]).await.unwrap();
                    }
                    match end {
                        AppDone | Destination | Unanswered => crate::net::set_linger_zero(&there),
                        _ => crate::net::set_linger_zero(&app),
                    }
                    match end {
                        AppDone | Destination | Unanswered => drop(there),
                        Nobody => assert!(matches!(app.read(&mut [0]).await, Ok(0) | Err(_))),
                        _ => drop(app),
                    }
                }
                while stats.active_connections.load(Ordering::Relaxed) > 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                match rx.try_recv() {
                    Ok(Event::SessionError(error)) => {
                        let named = error.contains(&format!("session: no answer from {target}: the server hung up"));
                        assert!(end == Unanswered && named, "{end:?}: {error}");
                    }
                    _ => assert_ne!(end, Unanswered),
                }
            }
        }
        stop.send(()).unwrap();
        client.join().unwrap().unwrap();
    })
    .await;
}

#[tokio::test]
async fn client_http_proxy_connect_and_forward_and_xudp_full_cone() {
    with_test_server(exercise_proxies).await;
}

async fn exercise_proxies(_: SocketAddr, link: String, pin: String) {
    // 1. Local TCP echo server (for HTTP CONNECT + large batch round-trip).
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Local plain HTTP origin server (for HTTP forward rewriting).
    let http_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_origin_addr = http_origin.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = http_origin.accept().await {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("GET /hello HTTP/1.1\r\n"), "got: {req}");
            assert!(!req.to_ascii_lowercase().contains("proxy-connection:"));
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nworld")
                .await;
        }
    });

    // 3. Two distinct UDP echo servers that reply with the sender's port as text.
    let udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp1_addr = udp1.local_addr().unwrap();
    let udp2_addr = udp2.local_addr().unwrap();
    for sock in [udp1, udp2] {
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let reply = format!("{}:{}", from.port(), String::from_utf8_lossy(&buf[..n]));
                let _ = sock.send_to(reply.as_bytes(), from).await;
            }
        });
    }

    // Start client thread with both SOCKS5 and HTTP proxy listeners.
    let profile = Profile::parse(&link, Some(&pin)).unwrap();
    let opts = ClientOptions::default();
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let client_thread = std::thread::spawn(move || {
        run_proxy(
            profile,
            opts,
            Arc::default(),
            Listen {
                socks: ANY,
                http: Some(ANY),
                tun: None,
            },
            Arc::default(),
            move |ev| match ev {
                Event::Listening(a) => {
                    let _ = addr_tx.send(("socks", a));
                }
                Event::HttpListening(a) => {
                    let _ = addr_tx.send(("http", a));
                }
                Event::SessionError(_) => {}
            },
            async move {
                let _ = stop_rx.await;
                Ok(())
            },
        )
    });
    let mut socks_addr = None;
    let mut http_addr = None;
    for _ in 0..2 {
        match addr_rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            ("socks", a) => socks_addr = Some(a),
            ("http", a) => http_addr = Some(a),
            _ => {}
        }
    }
    let socks_addr = socks_addr.unwrap();
    let http_addr = http_addr.unwrap();

    // Test A: HTTP CONNECT + 200 KiB round trip (exercises read_batch + writev + 64 KiB TX).
    let mut conn = TcpStream::connect(http_addr).await.unwrap();
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    conn.write_all(connect_req.as_bytes()).await.unwrap();
    let mut resp_head = [0u8; 64];
    let mut got_head = 0;
    while !resp_head[..got_head].windows(4).any(|w| w == b"\r\n\r\n") {
        let n = conn.read(&mut resp_head[got_head..]).await.unwrap();
        assert!(n > 0);
        got_head += n;
    }
    assert!(String::from_utf8_lossy(&resp_head[..got_head]).starts_with("HTTP/1.1 200"));
    let payload: Vec<u8> = (0..200 * 1024)
        .map(|i: usize| (i.wrapping_mul(29) >> 2) as u8)
        .collect();
    let expected = payload.clone();
    let (mut cr, mut cw) = conn.into_split();
    let writer = tokio::spawn(async move {
        cw.write_all(&payload).await.unwrap();
        cw.shutdown().await.unwrap();
    });
    let mut echoed = Vec::with_capacity(expected.len());
    cr.read_to_end(&mut echoed).await.unwrap();
    writer.await.unwrap();
    assert_eq!(echoed, expected);

    // Test B: Plain HTTP proxy forwarding.
    let mut hc = TcpStream::connect(http_addr).await.unwrap();
    let fwd_req = format!(
        "GET http://{http_origin_addr}/hello HTTP/1.1\r\nHost: {http_origin_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    hc.write_all(fwd_req.as_bytes()).await.unwrap();
    let mut fwd_resp = String::new();
    hc.read_to_string(&mut fwd_resp).await.unwrap();
    assert!(fwd_resp.ends_with("\r\n\r\nworld"), "got: {fwd_resp}");

    // Test C: XUDP full-cone multiplexing across TWO distinct UDP echo targets.
    let mut ctrl = TcpStream::connect(socks_addr).await.unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [5, 0]);
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(&rep[..4], &[5, 0, 0, 1]);
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr: SocketAddr = ([rep[4], rep[5], rep[6], rep[7]], relay_port).into();

    // Port zero lets the first valid datagram choose the app's port.
    // An oversized request from a different socket cannot claim it.
    let stray = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut oversized = vec![0, 0, 0, 1, 127, 0, 0, 1];
    oversized.extend_from_slice(&udp1_addr.port().to_be_bytes());
    oversized.resize(10 + tunnel::MAX_XUDP_PAYLOAD + 1, 42);
    stray.send_to(&oversized, relay_addr).await.unwrap();

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut observed_ports = Vec::new();
    for (target, msg) in [(udp1_addr, b"one"), (udp2_addr, b"two")] {
        let SocketAddr::V4(v4) = target else { unreachable!() };
        let mut pkt = vec![0, 0, 0, 1];
        pkt.extend_from_slice(&v4.ip().octets());
        pkt.extend_from_slice(&v4.port().to_be_bytes());
        pkt.extend_from_slice(msg);
        client_udp.send_to(&pkt, relay_addr).await.unwrap();

        let mut recv = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client_udp.recv_from(&mut recv))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&recv[..4], &[0, 0, 0, 1]);
        let src_port = u16::from_be_bytes([recv[8], recv[9]]);
        assert_eq!(src_port, target.port());
        let body = std::str::from_utf8(&recv[10..n]).unwrap();
        let (nat_port, echoed_msg) = body.split_once(':').unwrap();
        assert_eq!(echoed_msg.as_bytes(), msg);
        observed_ports.push(nat_port.to_owned());
    }
    assert_eq!(
        observed_ports[0], observed_ports[1],
        "XUDP must reuse one full-cone source port across distinct destinations"
    );

    stop_tx.send(()).unwrap();
    client_thread.join().unwrap().unwrap();
}
