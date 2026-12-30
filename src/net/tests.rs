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
fn a_failed_look_at_the_interfaces_changes_nothing_and_is_said_once() {
    let l = LocalAddrs::with_addrs(vec![ip("8.8.4.4")]);
    let failure = || Err(io::Error::from_raw_os_error(libc::EMFILE));
    assert!(l.update(failure()), "nobody hears of it");
    assert!(!l.update(failure()), "every minute the same");
    assert!(l.contains(ip("8.8.4.4")));
    assert!(!l.update(Ok(vec![ip("8.8.8.8")])));
    assert!(l.contains(ip("8.8.8.8")) && !l.contains(ip("8.8.4.4")));
    assert!(l.update(failure()));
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
async fn what_nobody_confirms_ends_a_connection_after_half_a_minute() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    enable_keepalive(&stream);
    let limit = |name| getsockopt_int(stream.as_raw_fd(), libc::IPPROTO_TCP, name);
    #[cfg(target_os = "linux")]
    assert_eq!(limit(libc::TCP_USER_TIMEOUT), 30_000);
    #[cfg(target_os = "macos")]
    assert_eq!(limit(TCP_RXT_CONNDROPTIME), 30);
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
