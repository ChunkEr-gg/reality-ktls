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
        let e = o.dial_tcp(None, host, port, &local).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{host}:{port}");
        assert!(e.to_string().contains("rule"), "{host}:{port}: {e}");
    }
    let o = outbound(OutboundConfig {
        ip: IpPolicy::V6Only,
        allow_private: true,
        ..OutboundConfig::default()
    });
    let e = o.dial_tcp(None, "127.0.0.1", 80, &local).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "the only family is disabled");
}

/// A one-shot SOCKS5 server: checks the greeting (and credentials when
/// `auth`), records the CONNECT target, then echoes.
async fn socks5_server(auth: Option<(&'static str, &'static str)>) -> (String, tokio::task::JoinHandle<SocketAddr>) {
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

/// `keyword:1` would otherwise send half of all addresses through the proxy,
/// while `block` leaves the same ones alone.
#[test]
fn rules_about_names_do_not_look_at_addresses() {
    let outbound = outbound(OutboundConfig {
        proxy: Some(Proxy {
            addr: "127.0.0.1:1080".into(),
            auth: None,
        }),
        via_proxy: rules(&["keyword:1", "keyword:db8", "192.0.2.0/24"]),
        ..OutboundConfig::default()
    });
    for (host, addr, by_proxy) in [
        ("198.51.100.1", "198.51.100.1:80", false),
        ("2001:db8::1", "[2001:db8::1]:80", false),
        ("[2001:db8::1]", "[2001:db8::1]:80", false),
        ("192.0.2.1", "192.0.2.1:80", true),
        ("host1.example", "198.51.100.1:80", true),
    ] {
        let plan = outbound.route_resolved(host, 80, vec![sa(addr)]);
        assert_eq!(matches!(plan, Plan::Proxy(_)), by_proxy, "{host}");
    }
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
    let out = Outbound::new(cfg, crate::dns::tests::resolver(servers));
    let addrs = out
        .resolve(None, "a.example", 443, &LocalAddrs::new(), None)
        .await
        .unwrap();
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
        let mut s = o.dial_tcp(None, "192.0.2.44", 8443, &local).await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello");
        assert_eq!(server.await.unwrap(), sa("192.0.2.44:8443"));
        let literal = Address::V4("192.0.2.44".parse().unwrap());
        let e = o.resolve_udp(None, &literal, 53, &local, None).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "no UDP through the proxy");
        assert!(
            o.resolve_udp(None, &Address::V4("198.51.100.1".parse().unwrap()), 53, &local, None)
                .await
                .is_ok(),
            "unmatched: direct"
        );
    }
}

/// A proxy without authentication.
async fn proxy() -> (TcpListener, Proxy) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    (l, Proxy { addr, auth: None })
}

/// What it hears from a client: the type of an address, the address and
/// the port.
async fn request(s: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    s.read_exact(&mut [0; 3]).await?;
    s.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    s.read_exact(&mut head).await?;
    let mut address = vec![0; if head[3] == 4 { 16 } else { 4 } + 2];
    s.read_exact(&mut address).await?;
    Ok((head[3], address))
}

/// Its answer, which is a refusal if `code` is not 0.
async fn answer(s: &mut TcpStream, code: u8) -> io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn socks5_connect_any(proxy: &Proxy, targets: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let addrs = vec![sa(&proxy.addr)];
    race_proxy(Arc::new(proxy.clone()), addrs, targets, deadline, TcpStream::connect).await
}

/// A proxy that cannot reach the first address is asked for the next.
#[tokio::test]
async fn the_proxy_is_asked_for_each_address_in_turn() {
    let (l, proxy) = proxy().await;
    let server = tokio::spawn(async move {
        let mut asked = Vec::new();
        for _ in 0..2 {
            let (mut s, _) = l.accept().await.unwrap();
            let (kind, _) = request(&mut s).await.unwrap();
            asked.push(kind);
            // IPv4-only egress: "network unreachable" for IPv6.
            let code = if kind == 4 { 3 } else { 0 };
            answer(&mut s, code).await.unwrap();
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
    let (l, proxy) = proxy().await;
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (kind, _) = request(&mut s).await?;
                tokio::time::sleep(Duration::from_millis(700)).await;
                answer(&mut s, 0).await?;
                s.write_all(&[kind]).await?;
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
    let (l, proxy) = proxy().await;
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let last = request(&mut s).await?.1[3];
                match last {
                    1 => std::future::pending::<()>().await, // silent
                    2 => answer(&mut s, 5).await?,           // refused
                    _ => {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        answer(&mut s, 0).await?;
                        s.write_all(&[last]).await?;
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
    let (l, proxy) = proxy().await;
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            // IPv6: silence
            if request(&mut s).await.unwrap().0 != 4 {
                answer(&mut s, 0).await.unwrap();
                s.write_all(b"ok").await.unwrap();
            }
            held.push(s);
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
        if let Ok(addrs) = o.resolve(None, host, 9108, &local, o.cfg.monitor).await {
            assert!(addrs.iter().all(|a| a.ip() == std::net::Ipv6Addr::LOCALHOST));
        }
    }
    assert!(o.resolve(None, "127.0.0.1", 9109, &local, o.cfg.monitor).await.is_ok());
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
        .resolve_udp(
            None,
            &Address::Domain("localhost".into()),
            9108,
            &LocalAddrs::new(),
            None,
        )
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
        .dial_tcp(None, "127.0.0.1", port, &LocalAddrs::new())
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
        let e = o.dial_tcp(None, host, port, &LocalAddrs::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{host}");
    }
}

#[tokio::test]
async fn dial_own_address_refused_even_if_private_allowed() {
    let local = LocalAddrs::with_addrs(vec!["10.0.0.5".parse().unwrap()]);
    let e = allow_private(true)
        .dial_tcp(None, "10.0.0.5", 80, &local)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn resolve_udp_prefers_family() {
    let l = LocalAddrs::with_addrs(vec![]);
    let o = allow_private(false);
    let a = o
        .resolve_udp(
            None,
            &Address::V4("1.1.1.1".parse().unwrap()),
            53,
            &l,
            Some(sa("[::1]:1")),
        )
        .await
        .unwrap();
    assert_eq!(a, sa("1.1.1.1:53"));
    let e = o
        .resolve_udp(None, &Address::V4("10.0.0.1".parse().unwrap()), 53, &l, None)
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
                    let actual = o.resolve_udp(None, address, port, &local, None).await;
                    let textual = Address::Domain(address.host());
                    let expected = o.resolve_udp(None, &textual, port, &local, None).await;
                    let result = |r: io::Result<_>| r.map_err(|e| (e.kind(), e.to_string()));
                    assert_eq!(result(actual), result(expected), "{address:?} port {port}");
                }
            }
        }
    }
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
    assert!(BtTcpSniff::new(true).blocks(&hs));
    assert!(!BtTcpSniff::new(true).blocks(b"GET / HTTP/1.1\r\n\r\n"));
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

#[test]
fn via_proxy_strips_brackets_like_resolve() {
    let o = outbound(OutboundConfig {
        proxy: Some(Proxy {
            addr: "127.0.0.1:1080".into(),
            auth: None,
        }),
        via_proxy: rules(&["example.com"]),
        ..OutboundConfig::default()
    });
    let addrs = vec![sa("93.184.216.34:443")];
    assert!(matches!(o.route_resolved("[example.com]", 443, addrs), Plan::Proxy(_)));
}
