use super::super::codec::NET_UDP;
use super::super::tests::{frame, run_mux, test_ctx, v4};
use super::super::{OPT_DATA, STATUS_END, STATUS_NEW, parse_frame};
use super::*;
use tokio::net::UdpSocket;

use super::super::tests::test_ctx_with;
use super::super::{DOWN_BYTES, DOWN_QUEUE, Frame};
use tokio::sync::Semaphore;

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
    let (sock, hub) = cache.acquire_at(ukey(2, 250), t0 + Duration::from_secs(1002)).unwrap();
    assert!(hub.is_none());
    // Without a hub its reader waits for the client: no deep queue.
    assert_eq!(sock.receive_buffer(), DualUdp::bind().unwrap().receive_buffer());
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
        budget: UdpBudget::new(&q),
        dest: (Address::Domain(name.clone()), 443),
        tx,
        _end: end,
    };
    let each = mem::size_of::<Datagram>() + name.len() + 1;
    for dest in [None, Some((Address::Domain(name), 80))] {
        q.store(MAX_UDP_BACKLOG - each + 1, Ordering::Relaxed);
        sub.enqueue(dest.clone(), &[0]);
        assert!(rx.try_recv().is_err(), "admitted a datagram one byte over the limit");
        q.store(MAX_UDP_BACKLOG - each, Ordering::Relaxed);
        sub.enqueue(dest, &[0]);
        assert_eq!(q.load(Ordering::Relaxed), MAX_UDP_BACKLOG);
        drop(rx.try_recv().unwrap());
        assert_eq!(q.load(Ordering::Relaxed), MAX_UDP_BACKLOG - each);
    }
    q.store(0, Ordering::Relaxed);
    sub.enqueue(None, &[0; MAX_UDP_PAYLOAD + 1]);
    assert_eq!(q.load(Ordering::Relaxed), 0);
    assert_eq!(sub.tx.capacity(), 2);
    for _ in 0..3 {
        sub.enqueue(None, &[0]);
    }
    assert_eq!(q.load(Ordering::Relaxed), 2 * each, "full channel dropped the third");
    drop(rx);
    sub.enqueue(None, &[0]);
    assert_eq!(q.load(Ordering::Relaxed), 0, "closed channel holds no charge");
}

#[test]
fn a_udp_burst_stops_at_the_first_frame_it_does_not_own() {
    let queued = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::channel(GSO_MAX);
    let (end, _) = oneshot::channel();
    let sub = UdpSub {
        dest: v4(53),
        budget: UdpBudget::new(&queued),
        tx,
        _end: end,
    };
    let keep = |id, data: &[u8]| frame(id, codec::STATUS_KEEP, OPT_DATA, None, &[], Some(data));
    let one = keep(7, b"one");
    let mut two = Vec::new();
    codec::encode_udp(&mut two, 7, &v4(54).0, 54, None, b"two");
    let mut burst = one.clone();
    burst.extend(keep(7, b""));
    burst.extend(keep(7, &[0; MAX_UDP_PAYLOAD + 1]));
    burst.extend(&two);
    let incomplete = &two[..two.len() - 1];
    let malformed = &[0, 3, 0, 7, codec::STATUS_KEEP, OPT_DATA];
    for tail in [
        &keep(8, b"other")[..],
        &frame(7, STATUS_END, OPT_DATA, None, &[], Some(b"end")),
        &frame(7, STATUS_NEW, 0, Some((NET_UDP, v4(80).0, 80)), &[], None),
        incomplete,
        malformed,
    ] {
        let input = [&burst[..], tail].concat();
        let mut rest = &input[..];
        sub.enqueue_keeps(7, &mut rest);
        assert_eq!(rest, tail);
        assert_eq!(sub.tx.capacity(), GSO_MAX - 2);
        for (expected, data) in [(53, b"one"), (54, b"two")] {
            let (addr, port, payload, _charge) = rx.try_recv().unwrap();
            assert_eq!((addr, port), v4(expected));
            assert_eq!(payload, data);
        }
        assert_eq!(queued.load(Ordering::Relaxed), 0);
    }
    assert!(codec::parse_request(incomplete).unwrap().is_none());
    assert!(codec::parse_request(malformed).is_err());

    let run = one.repeat(GSO_MAX);
    let mut rest = &run[..];
    sub.enqueue_keeps(7, &mut rest);
    assert_eq!(rest, one, "the first unreserved frame stays in the input");
    assert_eq!(sub.room(), 1);
    sub.enqueue(None, b"last");
    assert_eq!(sub.room(), 0);
    let (_, _, data, charge) = rx.try_recv().unwrap();
    assert_eq!(charge.count, GSO_MAX - 1);
    assert_eq!(data, b"one".repeat(GSO_MAX - 1));
    assert_eq!(rx.try_recv().unwrap().2, b"last");
    drop(charge);
    assert_eq!(sub.room(), GSO_MAX);
    assert_eq!(queued.load(Ordering::Relaxed), 0);

    // If there is not room for a whole burst, leave it to single admissions.
    sub.enqueue(None, b"first");
    let mut rest = &burst[..];
    sub.enqueue_keeps(7, &mut rest);
    assert_eq!(rest, burst);
    assert_eq!(rx.try_recv().unwrap().2, b"first");
    assert_eq!(queued.load(Ordering::Relaxed), 0);
}

#[test]
fn a_packed_run_respects_the_remaining_session_budget() {
    let name = String::from("example.test");
    let used = MAX_UDP_BACKLOG - mem::size_of::<Datagram>() - name.len() - 6;
    let queued = Arc::new(AtomicUsize::new(used));
    let (tx, mut rx) = mpsc::channel(GSO_MAX);
    let (end, _) = oneshot::channel();
    let sub = UdpSub {
        dest: (Address::Domain(name), 53),
        tx,
        budget: UdpBudget::new(&queued),
        _end: end,
    };
    let wire: Vec<_> = [b"one", b"two", b"tri"]
        .into_iter()
        .flat_map(|d| frame(7, codec::STATUS_KEEP, OPT_DATA, None, &[], Some(d)))
        .collect();
    let mut rest = &wire[..];
    sub.enqueue_keeps(7, &mut rest);
    assert!(rest.is_empty());
    assert_eq!(sub.room(), GSO_MAX - 2);
    assert_eq!(queued.load(Ordering::Relaxed), MAX_UDP_BACKLOG);
    let packet = rx.try_recv().unwrap();
    assert_eq!(packet.2, b"onetwo");
    assert!(rx.try_recv().is_err());
    assert_eq!(sub.room(), GSO_MAX - 2, "in-flight packets remain charged");
    drop(packet);
    assert_eq!(sub.room(), GSO_MAX);
    assert_eq!(queued.load(Ordering::Relaxed), used);

    // A worker can also go away with the run still in its channel.
    sub.enqueue_keeps(7, &mut &wire[..]);
    assert_eq!(queued.load(Ordering::Relaxed), MAX_UDP_BACKLOG);
    drop(rx);
    assert_eq!(sub.room(), GSO_MAX);
    assert_eq!(queued.load(Ordering::Relaxed), used);
}

/// The input to the dispatcher can already contain several queues' worth
/// of small packets. No socket here: any missing packets were lost in Mux.
#[tokio::test]
async fn a_long_run_of_keeps_gives_the_sender_a_turn_without_waiting_for_it() {
    const N: usize = UPLINK_QUEUE * 3;
    let ctx = test_ctx();
    let mut frames = Vec::new();
    let (addr, port) = v4(53);
    for i in 0..N {
        codec::encode_udp(&mut frames, 7, &addr, port, None, &i.to_be_bytes());
    }
    codec::encode_end(&mut frames, 7, 0);

    for stalled in [false, true] {
        let st = super::super::tests::empty_state();
        let (dl_tx, _dl_rx) = mpsc::channel(1);
        let (tx, mut rx) = mpsc::channel::<Datagram>(UPLINK_QUEUE);
        let (end, _closed) = oneshot::channel();
        let (release, start) = oneshot::channel();
        let (done, count) = oneshot::channel();
        let handle = tokio::spawn(async move {
            if stalled {
                start.await.unwrap();
            }
            let mut got = 0;
            let mut buffer = Vec::new();
            while rx.recv_many(&mut buffer, GSO_MAX).await != 0 {
                for (_, _, data, charge) in buffer.drain(..) {
                    for packet in data.chunks_exact(data.len() / charge.count) {
                        assert_eq!(packet, usize::to_be_bytes(got));
                        got += 1;
                    }
                }
            }
            done.send(got).unwrap();
        });
        st.subs.borrow_mut().insert(
            7,
            Sub {
                gen_id: 1,
                kind: SubKind::Udp(Some(UdpSub {
                    tx,
                    budget: UdpBudget::new(&st.udp_queued),
                    dest: v4(53),
                    _end: end,
                })),
                handle,
            },
        );
        let feed = async {
            let mut rest = frames.as_slice();
            while let Some((frame, n)) = codec::parse_request(rest).unwrap() {
                rest = &rest[n..];
                super::super::dispatch(&ctx, &st, &dl_tx, frame, &mut rest).await;
            }
            assert!(rest.is_empty());
        };
        let timeout = Duration::from_secs(2);
        tokio::time::timeout(timeout, feed)
            .await
            .expect("a stalled sender must not stall Mux");
        if stalled {
            release.send(()).unwrap();
        }
        let accepted = tokio::time::timeout(timeout, count).await.unwrap().unwrap();
        assert_eq!(accepted, if stalled { UPLINK_QUEUE } else { N });
        assert_eq!(st.udp_queued.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn udp_datagrams_are_charged_and_bounded() {
    let q = Arc::new(AtomicUsize::new(0));
    let ip = Address::V4(std::net::Ipv4Addr::LOCALHOST);
    let budget = UdpBudget::new(&q);
    assert!(UdpCharge::take(&budget, &ip, &vec![0; MAX_UDP_PAYLOAD + 1], 1).is_none());
    for mut payload in [vec![], vec![0; 60], vec![0; MAX_UDP_PAYLOAD]] {
        // Account for spare capacity separately from the wire size.
        payload.reserve_exact(8);
        let held: Vec<_> = std::iter::from_fn(|| UdpCharge::take(&budget, &ip, &payload, 1)).collect();
        let each = mem::size_of::<Datagram>() + payload.capacity();
        assert_eq!(held.len(), MAX_UDP_BACKLOG / each, "the session budget stops it");
        assert!(UdpCharge::take(&budget, &ip, &payload, 1).is_none(), "full");
        drop(held);
        assert_eq!(q.load(Ordering::Relaxed), 0, "every charge is given back");
    }
}

/// Xray's client fails a packet frame over 8192 bytes, and with it the whole
/// Mux connection, so a bigger datagram is dropped. Anything up to that
/// goes out whatever the writer's chunk size: `downlink` splits frames.
#[tokio::test]
async fn udp_replies_are_capped_at_what_the_client_accepts() {
    let src: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let oversized = [7u8; MAX_UDP_PAYLOAD + 1];
    assert!(
        udp_replies(1, &[(&oversized, src)]).is_empty(),
        "an oversized datagram must be dropped"
    );
    let sent = udp_replies(1, &[(&oversized[1..], src)]);
    let (sent, _) = parse_frame(&sent[0]).unwrap().unwrap();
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
    // macOS sends at most 9216 bytes (net.inet.udp.maxdgram).
    const LARGE: usize = if cfg!(target_os = "linux") { 32 * 1024 } else { 9216 };
    peer.send_to(&vec![2; LARGE], target).await.unwrap();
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

fn frames(mut wire: &[u8]) -> Vec<Frame> {
    let mut out = Vec::new();
    while let Some((f, n)) = parse_frame(wire).unwrap() {
        out.push(f);
        wire = &wire[n..];
    }
    assert!(wire.is_empty());
    out
}

/// One queue slot can hold several datagrams, but never more bytes than
/// the largest single one: the queue's limit in bytes stays what it was.
#[test]
fn replies_share_a_message_up_to_the_largest_datagram() {
    let (a, b) = (
        SocketAddr::from(([127, 0, 0, 1], 1)),
        SocketAddr::from(([127, 0, 0, 1], 2)),
    );
    let data: Vec<Vec<u8>> = (0..12).map(|i| vec![i; 1200]).collect();
    let batch: Vec<_> = data
        .iter()
        .enumerate()
        .map(|(i, d)| (&d[..], if i % 2 == 0 { a } else { b }))
        .collect();
    let messages = udp_replies(7, &batch);
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().all(|m| m.len() <= MAX_UDP_PAYLOAD));
    let got: Vec<Frame> = messages.iter().flat_map(|m| frames(m)).collect();
    assert_eq!(got.len(), batch.len());
    for (f, (d, src)) in got.iter().zip(&batch) {
        assert_eq!((f.id, &f.data[..]), (7, *d));
        assert_eq!(f.dest, Some(socket_address(*src)));
    }
}

/// A burst that mixes the peers of two sub-sessions reaches the right one,
/// in order, and a full queue costs only its own sub-session datagrams.
#[tokio::test]
async fn the_hub_batches_per_sub_session() {
    let sock = Arc::new(DualUdp::bind().unwrap());
    let to = SocketAddr::from(([127, 0, 0, 1], sock.sock.local_addr().unwrap().port()));
    let hub = UdpHub::start(sock);
    let (a, b) = (
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
    );
    let (a_tx, mut a_rx) = mpsc::channel(1);
    let (b_tx, mut b_rx) = mpsc::channel(REPLY_QUEUE);
    hub.route(a.local_addr().unwrap(), 1, a_tx.clone());
    hub.route(b.local_addr().unwrap(), 2, b_tx);
    a_tx.try_send(b"full".to_vec()).unwrap();
    // No other task runs until all of it is waiting in the socket.
    for i in 0..20_u8 {
        let peer = if i % 10 == 9 { &a } else { &b };
        peer.send_to(&[i; 100], to).unwrap();
    }
    let mut got = Vec::new();
    let mut messages = 0;
    while got.len() < 18 {
        let m = tokio::time::timeout(Duration::from_secs(5), b_rx.recv()).await;
        got.extend(frames(&m.expect("a datagram is missing").unwrap()));
        messages += 1;
    }
    assert!(got.iter().all(|f| f.id == 2 && f.data.len() == 100));
    let order: Vec<u8> = got.iter().map(|f| f.data[0]).collect();
    assert_eq!(order, (0..20).filter(|i| i % 10 != 9).collect::<Vec<u8>>());
    assert_eq!(messages, 2, "one for each run between the other peer's datagrams");
    assert_eq!(a_rx.recv().await.unwrap(), b"full");
    assert!(a_rx.try_recv().is_err());
}

#[tokio::test]
async fn the_filter_sees_each_packet_in_one_run() {
    let ctx = test_ctx_with(30, "[outbound]\nblock = [\"bittorrent\"]\n");
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (addr, port) = v4(peer.local_addr().unwrap().port());
    let mut wire = Vec::new();
    codec::encode_udp(&mut wire, 7, &addr, port, Some(&[0; 8]), b"open");
    // A standalone Keep, then three equal-length packets. A DHT packet in
    // the middle blocks itself and the following packet to the same peer.
    for data in [b"next".as_slice(), b"0123456789", b"d1:1:y1:qe", b"abcdefghij"] {
        codec::encode_udp(&mut wire, 7, &addr, port, None, data);
    }
    codec::encode_end(&mut wire, 7, 0);
    run_mux(&ctx, |up, _| async move { up.send(wire).unwrap() }).await;

    let mut buf = [0; 32];
    for expected in [b"open".as_slice(), b"next", b"0123456789"] {
        let n = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], expected);
    }
    assert_eq!(peer.try_recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[tokio::test]
async fn a_queued_burst_preserves_destinations_order_and_the_last_datagram_on_end() {
    let ctx = test_ctx();
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peers = [&a, &b];
    let mut expected = [Vec::new(), Vec::new()];
    let mut wire = Vec::new();
    for i in 0..GSO_MAX + 7 {
        let index = (i / 3) % 2;
        let (addr, port) = v4(peers[index].local_addr().unwrap().port());
        let data = (i as u16).to_be_bytes();
        let gid = (i == 0).then_some([1; 8]);
        codec::encode_udp(&mut wire, 7, &addr, port, gid.as_ref(), &data);
        expected[index].push(data);
    }
    // End the first read midway through the last payload. The decoder must
    // keep the incomplete frame, even after a full burst plus several Keeps.
    let mut tail = wire.split_off(wire.len() - 1);
    codec::encode_end(&mut tail, 7, 0);
    run_mux(&ctx, |up, _| async move {
        up.send(wire).unwrap();
        up.send(tail).unwrap();
    })
    .await;

    for (peer, packets) in peers.into_iter().zip(expected) {
        for packet in packets {
            let mut buf = [0; 3];
            let n = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buf))
                .await
                .expect("missing datagram")
                .unwrap();
            assert_eq!(buf[..n], packet);
        }
        assert_eq!(peer.try_recv(&mut [0]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }
}

/// Sent and blocked datagrams give their share of the session's budget
/// back at once, not when the sub-session next sends something.
#[tokio::test]
async fn an_idle_udp_sub_session_holds_no_budget() {
    let ctx = test_ctx_with(30, "[outbound]\nblock = [\"bittorrent\"]\n");
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (addr, port) = v4(peer.local_addr().unwrap().port());
    let queued = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel(UPLINK_QUEUE);
    let (dl_tx, _dl_rx) = mpsc::channel(DOWN_QUEUE);
    let lease = open_udp(&ctx, None).unwrap();
    let (_end, closed) = oneshot::channel();
    let worker = Worker {
        _permit: ctx.shared.subs.take(&ctx.shared.config.users, 0).unwrap(),
        id: 1,
        gen_id: 1,
        dl_tx,
        room: Arc::new(Semaphore::new(DOWN_BYTES)),
    };
    let budget = UdpBudget::new(&queued);
    let task = tokio::spawn(udp_task(worker, closed, lease, rx));
    for burst in [vec![b"hello".to_vec(); 5], vec![b"d1:1:y1:qe".to_vec(); 5]] {
        for data in burst {
            let charge = UdpCharge::take(&budget, &addr, &data, 1).unwrap();
            tx.try_send((addr.clone(), port, data, charge)).ok().unwrap();
        }
        assert!(queued.load(Ordering::Relaxed) > 0);
        for _ in 0..200 {
            if queued.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(queued.load(Ordering::Relaxed), 0);
        assert_eq!(budget.packets.load(Ordering::Relaxed), 0);
    }
    task.abort();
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

#[test]
fn only_replies_from_the_target_trigger_the_larger_receive_window() {
    let peer: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let other: SocketAddr = "127.0.0.1:54".parse().unwrap();
    let mut batch = [(&b"x"[..], peer); 33];
    assert!(!reply_burst(peer, &batch[..31]));
    assert!(reply_burst(peer, &batch[..32]));
    batch[0].1 = other;
    assert!(!reply_burst(peer, &batch[..32]));
    assert!(reply_burst(peer, &batch));
    assert!(!reply_burst(other, &batch));
    assert_eq!(plain_replies(peer, &batch), [0, 1, b'x'].repeat(32));
}
