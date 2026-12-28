use super::*;
use std::pin::pin;
use std::sync::OnceLock;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Waker};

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
async fn a_connection_is_lost_once_another_network_has_replaced_its_own() {
    // From the ranges for documentation, so this machine has none of them.
    let [old, new, v6] = ["192.0.2.1", "198.51.100.1", "2001:db8::1"].map(|ip| ip.parse::<IpAddr>().unwrap());
    let around = Around::new(own("198.18.0.1"), Box::new(Network::default));
    let mut cx = Context::from_waker(Waker::noop());
    let mut lost = pin!(around.lost(old));
    let mut is_lost = || lost.as_mut().poll(&mut cx).is_ready();
    assert!(!is_lost());
    around.moved([None, None]);
    assert!(!is_lost(), "the same network may come back");
    around.moved([None, Some(v6)]);
    assert!(!is_lost(), "one half of it has come back");
    around.moved([Some(old), Some(v6)]);
    assert!(!is_lost(), "it is back");
    around.moved([Some(new), None]);
    assert!(is_lost());

    let mut cx = Context::from_waker(Waker::noop());
    let is_lost = pin!(around.lost(old)).poll(&mut cx).is_ready();
    assert!(is_lost, "it began as the network changed");
    let is_lost = pin!(around.lost("127.0.0.1".parse().unwrap())).poll(&mut cx).is_ready();
    assert!(!is_lost, "this machine still has that address");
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
