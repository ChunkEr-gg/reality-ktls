use super::super::codec::NET_UDP;
use super::super::tests::{frame, run_mux, test_ctx, v4};
use super::super::{Msg, OPT_DATA, STATUS_END, STATUS_NEW, SubPermit, parse_frame};
use super::*;
use tokio::net::UdpSocket;

fn ukey(user: u8, gid: u8) -> CacheKey {
    ([user; 16], [gid; 8])
}

#[tokio::test]
async fn cache_evicts_idle_and_never_blocks_new() {
    let cache = XudpCache::new();
    let t0 = Instant::now();
    // Fill one user's quota with idle entries.
    for i in 0..XUDP_MAX_PER_USER {
        let key = ukey(0, i as u8);
        let (_, hub) = cache.acquire_at(key, t0 + Duration::from_secs(i as u64)).unwrap();
        assert!(hub.is_some());
        cache.release(key);
    }
    assert_eq!(cache.len(), XUDP_MAX_PER_USER);
    // A new key evicts an idle one instead of failing.
    let (_, hub) = cache.acquire_at(ukey(0, 200), t0 + Duration::from_secs(100)).unwrap();
    assert!(hub.is_some());
    assert_eq!(cache.len(), XUDP_MAX_PER_USER);
    // Another user is unaffected by the first user's quota.
    let (_, hub) = cache.acquire_at(ukey(1, 1), t0 + Duration::from_secs(100)).unwrap();
    assert!(hub.is_some());
    // Expired idle entries are purged on the next miss.
    let (_, hub) = cache.acquire_at(ukey(1, 2), t0 + Duration::from_secs(1000)).unwrap();
    assert!(hub.is_some());
    assert_eq!(cache.len(), 3, "only the three leased entries survive");
    // All leased: user 2 fills its quota, then the next one is not cached.
    for i in 0..XUDP_MAX_PER_USER {
        let (_, hub) = cache
            .acquire_at(ukey(2, i as u8), t0 + Duration::from_secs(1001))
            .unwrap();
        assert!(hub.is_some());
    }
    let (_, hub) = cache.acquire_at(ukey(2, 250), t0 + Duration::from_secs(1002)).unwrap();
    assert!(hub.is_none());
}

#[tokio::test]
async fn idle_associations_are_swept_without_another_acquire() {
    let cache = XudpCache::new();
    let (idle, held) = (ukey(0, 1), ukey(0, 2));
    cache.acquire(idle).unwrap();
    cache.release(idle);
    cache.acquire(held).unwrap();
    cache.sweep_at(Instant::now() + Duration::from_secs(10));
    assert_eq!(cache.len(), 2, "not yet idle long enough");
    cache.sweep_at(Instant::now() + XUDP_IDLE_TTL + Duration::from_secs(1));
    assert_eq!(cache.len(), 1, "the idle one goes, the leased one stays");
}

#[test]
fn a_queued_datagram_pays_for_its_domain() {
    let name = "test.example".to_owned();
    let q = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::channel(2);
    let (end, _) = oneshot::channel();
    let sub = UdpSub {
        dest: (Address::Domain(name.clone()), 443),
        tx,
        _end: end,
    };
    let each = mem::size_of::<Datagram>() + name.len() + 1;
    for dest in [None, Some((Address::Domain(name), 80))] {
        q.store(MAX_UDP_BACKLOG - each + 1, Ordering::Relaxed);
        sub.enqueue(&q, dest.clone(), vec![0]);
        assert!(rx.try_recv().is_err(), "admitted a datagram one byte over the limit");
        q.store(MAX_UDP_BACKLOG - each, Ordering::Relaxed);
        sub.enqueue(&q, dest, vec![0]);
        assert_eq!(q.load(Ordering::Relaxed), MAX_UDP_BACKLOG);
        drop(rx.try_recv().unwrap());
        assert_eq!(q.load(Ordering::Relaxed), MAX_UDP_BACKLOG - each);
    }
    q.store(0, Ordering::Relaxed);
    for _ in 0..3 {
        sub.enqueue(&q, None, vec![0]);
    }
    assert_eq!(q.load(Ordering::Relaxed), 2 * each, "full channel refunded the third");
    drop(rx);
    sub.enqueue(&q, None, vec![0]);
    assert_eq!(q.load(Ordering::Relaxed), 0, "closed channel holds no charge");
}

#[test]
fn udp_datagrams_are_charged_and_bounded() {
    let q = Arc::new(AtomicUsize::new(0));
    let ip = Address::V4(std::net::Ipv4Addr::LOCALHOST);
    assert!(
        UdpCharge::take(&q, &ip, &vec![0; MAX_UDP_PAYLOAD + 1]).is_none(),
        "larger than a client sends"
    );
    for mut payload in [vec![], vec![0; 60], vec![0; MAX_UDP_PAYLOAD]] {
        // Account for spare capacity separately from the wire size.
        payload.reserve_exact(8);
        let held: Vec<_> = std::iter::from_fn(|| UdpCharge::take(&q, &ip, &payload)).collect();
        let each = mem::size_of::<Datagram>() + payload.capacity();
        assert_eq!(held.len(), MAX_UDP_BACKLOG / each, "the session budget stops it");
        assert!(UdpCharge::take(&q, &ip, &payload).is_none(), "full");
        drop(held);
        assert_eq!(q.load(Ordering::Relaxed), 0, "every charge is given back");
    }
}

/// Xray's client fails a packet frame over 8192 bytes, and with it the whole
/// Mux connection, so a bigger datagram is dropped. Anything up to that
/// goes out whatever the writer's chunk size: `downlink` splits frames.
#[tokio::test]
async fn udp_replies_are_capped_at_what_the_client_accepts() {
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    let worker = Worker {
        _permit: SubPermit::take().unwrap(),
        id: 1,
        gen_id: 1,
        dl_tx,
    };
    let src: SocketAddr = "127.0.0.1:53".parse().unwrap();
    reply(&worker, src, &[7u8; MAX_UDP_PAYLOAD + 1]).await.unwrap();
    assert!(dl_rx.try_recv().is_err(), "an oversized datagram must be dropped");
    reply(&worker, src, &[7u8; MAX_UDP_PAYLOAD]).await.unwrap();
    let Ok(Msg::Frame { data: f, .. }) = dl_rx.try_recv() else {
        panic!("a datagram at the limit must be sent");
    };
    let (sent, _) = parse_frame(&f).unwrap().unwrap();
    assert_eq!(sent.data.len(), MAX_UDP_PAYLOAD);

    // Through a whole session: a 16 KiB writer used to pass 8193..16 KiB
    // datagrams straight to the client.
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = peer.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut b = [0u8; 64];
        let (_, from) = peer.recv_from(&mut b).await.unwrap();
        for n in [MAX_UDP_PAYLOAD + 1, MAX_UDP_PAYLOAD, 1] {
            peer.send_to(&vec![1u8; n], from).await.unwrap();
        }
    });
    let ctx = test_ctx();
    run_mux(&ctx, |up, mut out| async move {
        up.send(frame(
            1,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_UDP, v4(port).0, port)),
            &[],
            Some(b"go"),
        ))
        .unwrap();
        assert_eq!(out.next().await.data.len(), MAX_UDP_PAYLOAD);
        assert_eq!(out.next().await.data.len(), 1);
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
}

/// Sending again to a peer already routed to this sub-session changes
/// nothing, so the epoch stays put and the caller can skip the lock. A
/// route taken by another sub-session moves the epoch, which is how the
/// first one learns to route again.
#[tokio::test]
async fn rerouting_an_unchanged_peer_is_a_no_op() {
    let hub = UdpHub::start(Arc::new(DualUdp::bind().unwrap()));
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (a_tx, _a_rx) = mpsc::channel(1);
    let (b_tx, _b_rx) = mpsc::channel(1);
    let (_, a_seen, _) = hub.route(peer, 1, a_tx.clone());
    assert_eq!(
        hub.route(peer, 1, a_tx.clone()),
        (a_seen, a_seen, false),
        "unchanged: no bump"
    );
    let (before, after, _) = hub.route(peer, 2, b_tx);
    assert_eq!(before, a_seen);
    assert!(after > before, "another sub-session took the route");
    let (before, _, _) = hub.route(peer, 1, a_tx);
    assert_ne!(before, a_seen, "so the first one sees its cache is stale");
}

/// Making room at the cap can evict one of the caller's own routes, so it
/// is told to drop its cache even though nobody else touched the hub.
#[tokio::test]
async fn an_eviction_is_reported_to_the_caller() {
    let hub = UdpHub::start(Arc::new(DualUdp::bind().unwrap()));
    let (tx, _rx) = mpsc::channel(1);
    let peer = |i: usize| SocketAddr::from(([127, 0, (i >> 8) as u8, i as u8], 9));
    for i in 0..ROUTE_CAP {
        let (.., evicted) = hub.route(peer(i), 1, tx.clone());
        assert!(!evicted, "room left at {i}");
    }
    let (before, after, evicted) = hub.route(peer(ROUTE_CAP), 1, tx.clone());
    assert!(evicted, "a full table evicts");
    assert_eq!(after, before + 1);
    assert_eq!(hub.routes.lock().unwrap().by_peer.len(), ROUTE_CAP);
}

/// A peer whose lease already ended leaves a closed sender behind; its
/// datagrams must still reach the association's default sink.
#[tokio::test]
async fn a_closed_route_falls_back_to_the_default_sink() {
    let sock = Arc::new(DualUdp::bind().unwrap());
    let port = sock.sock.local_addr().unwrap().port();
    let hub = UdpHub::start(Arc::clone(&sock));
    let (live_tx, mut live_rx) = mpsc::channel(4);
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Register the sender's own address as the dead peer: the datagram's
    // source has to match a closed route for this to test the fallback.
    let peer = sender.local_addr().unwrap();
    let (dead_tx, dead_rx) = mpsc::channel(4);
    hub.route(peer, 1, dead_tx);
    // The lease that owned that peer ended, closing its receiver.
    drop(dead_rx);
    hub.route("127.0.0.1:10".parse().unwrap(), 2, live_tx);
    sender
        .send_to(b"after-close", SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let wire = tokio::time::timeout(Duration::from_secs(2), live_rx.recv())
        .await
        .expect("a closed route must fall back, not blackhole")
        .unwrap();
    let (frame, _) = parse_frame(&wire).unwrap().unwrap();
    assert_eq!(frame.id, 2);
    assert_eq!(frame.data, b"after-close");
}

#[tokio::test]
async fn shared_udp_socket_drops_oversized_datagrams_without_truncating_them() {
    let sock = Arc::new(DualUdp::bind().unwrap());
    let port = sock.sock.local_addr().unwrap().port();
    let hub = UdpHub::start(sock);
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tx, mut rx) = mpsc::channel(4);
    hub.route(peer.local_addr().unwrap(), 1, tx);
    let target = SocketAddr::from(([127, 0, 0, 1], port));

    peer.send_to(&vec![1; MAX_UDP_PAYLOAD + 1], target).await.unwrap();
    peer.send_to(&vec![2; 32 * 1024], target).await.unwrap();
    let valid = vec![3; MAX_UDP_PAYLOAD];
    peer.send_to(&valid, target).await.unwrap();

    let wire = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("the valid datagram must reach its route")
        .unwrap();
    let (frame, _) = parse_frame(&wire).unwrap().unwrap();
    assert_eq!(frame.id, 1);
    assert_eq!(frame.data, valid);
}

/// #12: a peer may answer from an address the association never sent to.
/// Full-cone means that datagram still reaches the client.
#[tokio::test]
async fn a_peer_answering_from_an_unregistered_address_is_delivered() {
    let sock = Arc::new(DualUdp::bind().unwrap());
    let port = sock.sock.local_addr().unwrap().port();
    let hub = UdpHub::start(Arc::clone(&sock));
    let (tx, mut rx) = mpsc::channel(4);
    // Register a different peer, so the sender below is unregistered.
    hub.route("127.0.0.1:9".parse().unwrap(), 3, tx);
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(b"hello", SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let wire = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("an unregistered peer must not be dropped")
        .unwrap();
    let (frame, _) = parse_frame(&wire).unwrap().unwrap();
    assert_eq!(frame.id, 3);
    assert_eq!(frame.data, b"hello");
    assert_eq!(frame.dest, Some(socket_address(peer.local_addr().unwrap())));
}
