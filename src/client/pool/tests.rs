use super::*;
use crate::client::flows::Open;
use crate::client::route::Route;
use crate::client::tests::with_test_server;
use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::LocalSet;

fn at(start: Now, ms: u64) -> Now {
    let d = Duration::from_millis(ms);
    Now {
        mono: start.mono + d,
        wall: start.wall + d,
    }
}

fn with_ready(start: Now, spares: &[(u64, u32)]) -> Spares<u32> {
    let mut s = Spares::new(16);
    s.ready = spares.iter().map(|&(ms, v)| (at(start, ms), v)).collect();
    s
}

#[test]
fn peak_is_the_busiest_recent_second() {
    let t = Now::get();
    let mut s = Spares::<u32>::new(16);
    assert_eq!(s.peak(t), 0);
    for ms in [0, 100, 900] {
        s.used(at(t, ms));
    }
    for ms in [5_000, 5_001] {
        s.used(at(t, ms));
    }
    assert_eq!(s.peak(at(t, 5_002)), 3);
    // The first second is forgotten before the later one.
    assert_eq!(s.peak(at(t, 31_500)), 2);
    assert_eq!(s.peak(at(t, 36_500)), 0);
}

#[test]
fn shortfall_counts_what_is_open_or_opening_and_stops_at_the_limit() {
    let t = Now::get();
    let mut s = with_ready(t, &[(0, 1), (0, 2)]);
    assert_eq!(s.shortfall(5, t), 3);
    s.opening = 2;
    assert_eq!(s.shortfall(5, t), 1);
    assert_eq!(s.shortfall(4, t), 0);
    assert_eq!(s.shortfall(1, t), 0);
    assert_eq!(s.shortfall(100, t), 12);
    // About to age out: replaced early, but still held against the limit.
    assert_eq!(s.shortfall(4, at(t, 2_100)), 2);
    assert_eq!(s.shortfall(100, at(t, 2_100)), 12);
    s.max = 0;
    assert_eq!(s.shortfall(5, t), 0);
}

#[test]
fn a_failed_open_pauses_new_ones() {
    let t = Now::get();
    let mut s = Spares::<u32>::new(16);
    s.retry_at = Some(t.mono + RETRY);
    assert_eq!(s.shortfall(2, t), 0);
    assert_eq!(s.shortfall(2, at(t, 5_000)), 2);
}

#[test]
fn nothing_is_left_from_another_network() {
    let t = Now::get();
    let mut s = with_ready(t, &[(0, 1), (100, 2)]);
    s.retry_at = Some(t.mono + RETRY);
    let (mut waiting, old_gen) = s.wait();
    // An extra refill was also in flight on the old network.
    s.opening += 1;
    let (old, redial, new_gen) = s.start_over();
    assert_eq!(old, [1, 2]);
    assert_eq!(redial, 1);
    assert_ne!(new_gen, old_gen);
    assert_eq!(s.take(at(t, 200), |_| true), None);
    assert_eq!(s.shortfall(2, at(t, 200)), 2);
    // In-flight opens from the old network are discarded and never stall refills.
    assert_eq!(s.settle(old_gen, at(t, 200), Ok(99)), Some(99));
    assert!(
        s.settle(old_gen, at(t, 200), Err(io::ErrorKind::ConnectionRefused.into()))
            .is_none()
    );
    assert_eq!(s.shortfall(2, at(t, 200)), 2);
    assert_eq!(s.take(at(t, 200), |_| true), None);
    // The fresh dial on the new network serves the waiting connection.
    assert!(s.settle(new_gen, at(t, 200), Ok(3)).is_none());
    assert_eq!(waiting.try_recv().unwrap().unwrap(), 3, "it is still served");
}

#[test]
fn take_prefers_the_oldest_usable_spare() {
    let t = Now::get();
    let mut s = with_ready(t, &[(0, 1), (1_000, 2), (1_500, 3), (1_600, 4)]);
    // 1 has aged out and 2 was closed by the server.
    assert_eq!(s.take(at(t, 3_100), |&v| v != 2), Some(3));
    assert_eq!(s.take(at(t, 3_100), |_| true), Some(4));
    assert_eq!(s.take(at(t, 3_100), |_| true), None);
}

#[test]
fn take_leaves_spares_that_aged_out_to_be_closed_properly() {
    let t = Now::get();
    let mut s = with_ready(t, &[(0, 1), (100, 2), (1_000, 3)]);
    assert_eq!(s.take(at(t, 3_200), |_| true), Some(3));
    assert_eq!(s.take(at(t, 3_200), |_| true), None);
    assert_eq!(s.expire(at(t, 3_200)), [1, 2]);
}

#[test]
fn spares_that_aged_out_take_no_room() {
    let t = Now::get();
    let mut s = with_ready(t, &[(0, 1), (0, 2), (2_500, 3)]);
    s.max = 3;
    assert_eq!(s.shortfall(3, at(t, 2_900)), 0);
    assert_eq!(s.shortfall(3, at(t, 3_100)), 2);
    s.opening = 1;
    assert!(s.settle(0, at(t, 3_100), Ok(4)).is_none());
    assert_eq!(s.ready.len(), 4);
}

#[test]
fn whichever_tunnel_opens_first_goes_to_the_longest_waiting_connection() {
    let t = Now::get();
    let mut s = Spares::<u32>::new(16);
    s.opening = 1; // a refill, under way before anyone waits
    let ((mut a, _), (mut b, _)) = (s.wait(), s.wait());
    assert_eq!(s.opening, 3);
    assert!(s.settle(0, t, Ok(1)).is_none());
    assert_eq!(a.try_recv().unwrap().unwrap(), 1);
    assert!(b.try_recv().is_err());
    assert!(s.settle(0, t, Ok(2)).is_none());
    assert_eq!(b.try_recv().unwrap().unwrap(), 2);
    // Nobody waits any more: the last one is a spare.
    assert!(s.settle(0, t, Ok(3)).is_none());
    assert_eq!(s.take(t, |_| true), Some(3));
    assert_eq!(s.opening, 0);
}

#[test]
fn a_connection_fails_only_when_no_tunnel_is_left_to_wait_for() {
    let t = Now::get();
    let refused = || Err(io::ErrorKind::ConnectionRefused.into());
    let mut s = Spares::<u32>::new(16);
    s.opening = 1;
    let ((mut a, _), (mut b, _)) = (s.wait(), s.wait());
    assert!(s.settle(0, t, refused()).is_none());
    assert!(a.try_recv().is_err() && b.try_recv().is_err());
    assert!(s.settle(0, t, refused()).is_none());
    let error = a.try_recv().unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(b.try_recv().is_err());
    assert!(s.settle(0, t, Ok(1)).is_none());
    assert_eq!(b.try_recv().unwrap().unwrap(), 1);
    assert_eq!(s.shortfall(1, t), 0, "a failure pauses refills");
}

#[test]
fn tunnels_that_connections_wait_for_are_not_counted_as_spares() {
    let t = Now::get();
    let mut s = Spares::<u32>::new(4);
    let _waiting: Vec<_> = (0..6).map(|_| s.wait().0).collect();
    assert_eq!(s.opening, 6);
    assert_eq!(s.shortfall(3, t), 3);
    assert_eq!(s.shortfall(100, t), 4);
    s.opening += 3;
    assert_eq!(s.shortfall(3, t), 0);
}

#[test]
fn cancellations_in_a_burst_leave_only_surplus_tunnels_in_the_pool() {
    let t = Now::get();
    let mut s = Spares::<u32>::new(16);
    let mut waiting = Vec::new();
    for i in 0..1024 {
        let (receiver, _) = s.wait();
        if i % 4 != 1 {
            waiting.push(receiver);
        }
        s.opening += s.shortfall(16, t);
    }
    assert_eq!(s.shortfall(16, t), 0);
    let total = s.opening;
    for (i, mut receiver) in waiting.into_iter().enumerate() {
        assert!(s.settle(0, t, Ok(i as u32)).is_none());
        assert_eq!(receiver.try_recv().unwrap().unwrap(), i as u32);
    }
    let mut surplus = 0;
    while s.opening > 0 {
        surplus += usize::from(s.settle(0, t, Ok(123)).is_some());
    }
    assert!(s.waiting.is_empty());
    assert_eq!(s.ready.len(), 16);
    assert_eq!(768 + 16 + surplus, total);
}

#[test]
fn a_failure_does_not_count_cancelled_waiters_behind_a_live_one() {
    let t = Now::get();
    let mut s = Spares::<u32>::new(1);
    let (mut live, _) = s.wait();
    drop(s.wait());
    assert!(s.settle(0, t, Err(io::ErrorKind::ConnectionRefused.into())).is_none());
    assert!(live.try_recv().is_err());
    assert!(s.settle(0, t, Ok(7)).is_none());
    assert_eq!(live.try_recv().unwrap().unwrap(), 7);
}

#[test]
fn a_connection_that_gave_up_leaves_its_tunnel_as_a_spare() {
    let t = Now::get();
    let mut s = with_ready(t, &[]);
    s.max = 1;
    drop(s.wait());
    assert_eq!(s.shortfall(1, t), 0);
    let (mut next, _) = s.wait();
    assert!(s.settle(0, t, Ok(1)).is_none());
    assert_eq!(next.try_recv().unwrap().unwrap(), 1);
    assert!(s.settle(0, t, Ok(2)).is_none());
    assert_eq!(s.ready.len(), 1);
    // One more than the limit is given back to be closed.
    drop(s.wait());
    assert_eq!(s.settle(0, t, Ok(3)), Some(3));
    assert_eq!(s.ready.len(), 1);
}

#[test]
fn a_spare_from_before_a_suspend_is_not_used() {
    let t = Now::get();
    let mut slept = at(t, 100);
    slept.wall += Duration::from_secs(60);
    assert_eq!(with_ready(t, &[(0, 1)]).take(slept, |_| true), None);
    let mut set_back = at(t, 100);
    set_back.wall -= Duration::from_secs(60);
    assert_eq!(with_ready(t, &[(0, 1)]).take(set_back, |_| true), None);
    assert_eq!(with_ready(t, &[(0, 1)]).take(at(t, 100), |_| true), Some(1));
}

#[test]
fn expire_returns_only_old_spares() {
    let t = Now::get();
    let mut s = with_ready(t, &[(0, 1), (500, 2), (2_000, 3)]);
    assert_eq!(s.expire(at(t, 3_600)), [1, 2]);
    assert_eq!(s.ready.len(), 1);
}

/// Passes connections on to `server` and reports how each one's client side
/// ended.
struct Relay {
    addr: SocketAddr,
    accepted: Rc<RefCell<usize>>,
    ends: Rc<RefCell<Vec<io::Result<()>>>>,
    /// Sends every client some bytes, as a server's session tickets would.
    tickets: Rc<Notify>,
    /// Closes the connections made so far.
    cut: Rc<Notify>,
    /// How many of the next connections to leave without an answer.
    stall: Rc<Cell<usize>>,
}

async fn relay(server: SocketAddr) -> Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Rc::new(RefCell::new(0));
    let ends = Rc::new(RefCell::new(Vec::new()));
    let (tickets, cut) = (Rc::new(Notify::new()), Rc::new(Notify::new()));
    let stall = Rc::new(Cell::new(0));
    let relay = Relay {
        addr,
        accepted: Rc::clone(&accepted),
        ends: Rc::clone(&ends),
        tickets: Rc::clone(&tickets),
        cut: Rc::clone(&cut),
        stall: Rc::clone(&stall),
    };
    tokio::task::spawn_local(async move {
        let mut stalled = Vec::new();
        loop {
            let (client, _) = listener.accept().await.unwrap();
            *accepted.borrow_mut() += 1;
            if stall.get() > 0 {
                stall.set(stall.get() - 1);
                stalled.push(client);
                continue;
            }
            let (log, send, cut) = (Rc::clone(&ends), Rc::clone(&tickets), Rc::clone(&cut));
            tokio::task::spawn_local(async move {
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = TcpStream::connect(server).await.unwrap().into_split();
                let up = async {
                    let end = tokio::io::copy(&mut cr, &mut sw).await.map(drop);
                    log.borrow_mut().push(end);
                    drop(sw);
                };
                let down = async {
                    tokio::select! {
                        _ = tokio::io::copy(&mut sr, &mut cw) => return,
                        _ = send.notified() => {}
                    }
                    let _ = cw.write_all(&[0; 64]).await;
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                    drop(cw);
                };
                tokio::select! {
                    _ = async { tokio::join!(up, down) } => {}
                    _ = cut.notified() => {}
                }
            });
        }
    });
    relay
}

async fn until(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting until {what}");
}

/// Runs `test` with a dialer whose server connections pass through a relay.
async fn with_dialer<F: Future<Output = ()>>(spare_tunnels: usize, test: impl FnOnce(Arc<Dialer>, Relay) -> F) {
    LocalSet::new()
        .run_until(async {
            with_test_server(async |server, link, pin| {
                let relay = relay(server).await;
                let link = link.replace(&server.to_string(), &relay.addr.to_string());
                let opts = ClientOptions {
                    spare_tunnels,
                    ..ClientOptions::default()
                };
                let dialer = Dialer::new(Profile::parse(&link, Some(&pin)).unwrap(), &opts, Arc::default());
                test(dialer, relay).await;
            })
            .await;
        })
        .await;
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn ready(d: &Dialer) -> usize {
    lock(&d.spares).ready.len()
}

/// Sends one proxied connection through `tunnel` and checks its answer.
async fn assert_carries_traffic(tunnel: Opened, dialer: &Dialer) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = origin.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        let (mut s, _) = origin.accept().await.unwrap();
        let mut buf = [0; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = TcpStream::connect(local.local_addr().unwrap()).await.unwrap();
    let (accepted, _) = local.accept().await.unwrap();
    let SocketAddr::V4(dest) = dest else { unreachable!() };
    let dest = (crate::session::vless::Address::V4(*dest.ip()), dest.port());
    let from = app.local_addr().unwrap();
    let mut job = tunnel::Job {
        local: accepted,
        initial: b"ping".to_vec(),
        reply: tunnel::TcpReply::Tun,
        flow: &Open::new(&dialer.stats, from, "HTTP", dest.clone(), Route::Proxy),
    };
    let mut got = [0; 4];
    let (opts, answered) = (ClientOptions::default(), Cell::new(false));
    let run = tunnel.run(dialer, &opts, &mut job, &dest, soon(), &answered);
    tokio::select! {
        r = run => panic!("tunnel ended early: {r:?}"),
        r = tokio::time::timeout(Duration::from_secs(5), app.read_exact(&mut got)) => { r.unwrap().unwrap(); }
    }
    assert_eq!(&got, b"ping");
}

#[tokio::test]
async fn a_spare_serves_the_next_connection_without_a_new_handshake() {
    with_dialer(4, |dialer, relay| async move {
        let first = dialer.open(true, soon()).await.unwrap();
        until("a spare is ready", || ready(&dialer) == 1).await;
        assert_eq!(*relay.accepted.borrow(), 2);
        // No await in between, so nothing can have been dialed.
        let second = tokio::time::timeout(Duration::ZERO, dialer.open(true, soon()))
            .await
            .expect("the spare is handed over at once")
            .unwrap();
        assert_carries_traffic(second, &dialer).await;
        drop(first);
    })
    .await;
}

#[tokio::test]
async fn a_spare_opened_on_another_thread_does_not_depend_on_it() {
    with_dialer(4, |dialer, _relay| async move {
        let (blocked, go_on) = std::sync::mpsc::channel::<()>();
        let (stopping, stopped) = std::sync::mpsc::channel();
        let theirs = Arc::clone(&dialer);
        let opener = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build_local(Default::default())
                .unwrap();
            runtime.block_on(async {
                let _ = theirs.open(true, soon()).await.unwrap();
                until("a spare is ready", || ready(&theirs) == 1).await;
            });
            // Its runtime still exists, but nothing drives it.
            stopping.send(()).unwrap();
            let _ = go_on.recv();
        });
        until("the other thread opened a spare", || stopped.try_recv().is_ok()).await;
        let tunnel = dialer.open(true, soon()).await.unwrap();
        assert_carries_traffic(tunnel, &dialer).await;
        drop(blocked);
        opener.join().unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_spare_the_server_closed_is_skipped() {
    with_dialer(4, |dialer, relay| async move {
        let _ = dialer.open(true, soon()).await.unwrap();
        until("a spare is ready", || ready(&dialer) == 1).await;
        relay.cut.notify_waiters();
        until("its close arrives", || !lock(&dialer.spares).ready[0].1.is_live()).await;
        let before = *relay.accepted.borrow();
        let tunnel = dialer.open(true, soon()).await.unwrap();
        assert!(*relay.accepted.borrow() > before);
        assert_carries_traffic(tunnel, &dialer).await;
    })
    .await;
}

#[tokio::test]
async fn a_connection_does_not_wait_for_a_stalled_tunnel_while_another_opens() {
    with_dialer(4, |dialer, relay| async move {
        relay.stall.set(1);
        let tunnel = dialer.open(true, soon()).await.unwrap();
        assert_carries_traffic(tunnel, &dialer).await;
        assert_eq!(relay.stall.get(), 0);
    })
    .await;
}

#[tokio::test]
async fn a_connection_that_times_out_learns_where_its_tunnel_got_stuck() {
    for spares in [0, 4] {
        with_dialer(spares, |mut dialer, relay| async move {
            relay.stall.set(usize::MAX);
            let limit = Duration::from_millis(200);
            Arc::get_mut(&mut dialer).unwrap().connect_timeout = limit;
            let start = Instant::now();
            let error = dialer.open(true, start + limit).await.err().unwrap();
            assert!(start.elapsed() < 3 * limit);
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "TLS handshake timed out", "with {spares} spares");
            // Even when a later tunnel is still being opened.
            if spares > 0 {
                lock(&dialer.spares).opening += 1;
                let start = Instant::now();
                let late = dialer.open(true, start + limit).await.err().unwrap();
                assert!(start.elapsed() < 3 * limit);
                assert_eq!(late.kind(), io::ErrorKind::TimedOut);
            }
        })
        .await;
    }
}

#[tokio::test]
async fn zero_spares_turns_the_pool_off() {
    with_dialer(0, |dialer, relay| async move {
        for _ in 0..3 {
            dialer.open(true, soon()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*relay.accepted.borrow(), 3);
    })
    .await;
}

#[tokio::test]
async fn unused_spares_are_replaced_while_warm() {
    with_dialer(4, |dialer, relay| async move {
        let _first = dialer.open(true, soon()).await.unwrap();
        until("the first spare is ready", || ready(&dialer) == 1).await;
        until("the spare is replaced", || *relay.accepted.borrow() == 3).await;
        until("the old spare is closed", || relay.ends.borrow().len() == 1).await;
        assert_eq!(ready(&dialer), 1);
    })
    .await;
}

#[tokio::test]
async fn an_unused_tunnel_closes_with_a_fin_despite_unread_tickets() {
    with_dialer(0, |dialer, relay| async move {
        let tunnel = dialer.open(true, soon()).await.unwrap();
        relay.tickets.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(tunnel.is_live(), "unread data is not a closed connection");
        tunnel.discard().await;
        until("the tunnel is closed", || relay.ends.borrow().len() == 1).await;
        assert!(relay.ends.borrow()[0].is_ok(), "{:?}", relay.ends.borrow());
    })
    .await;
}

#[tokio::test]
async fn start_over_discards_old_spares_and_ignores_stale_in_flight_dials() {
    with_dialer(4, |dialer, relay| async move {
        let _first = dialer.open(true, soon()).await.unwrap();
        until("a spare is ready", || ready(&dialer) == 1).await;
        // Start a refill that stalls mid-handshake, then switch networks.
        relay.stall.set(1);
        let before = *relay.accepted.borrow();
        dialer.start_over();
        until("old spare is discarded cleanly", || relay.ends.borrow().len() == 1).await;
        assert!(relay.ends.borrow()[0].is_ok(), "{:?}", relay.ends.borrow());
        assert_eq!(ready(&dialer), 0);
        // Simulate a stale-generation dial that finishes after start_over().
        let stale_gen = lock(&dialer.spares).generation.wrapping_sub(1);
        let fresh = dialer.open(true, soon()).await.unwrap();
        assert!(*relay.accepted.borrow() > before);
        let surplus = dialer.with(|spares, now| spares.settle(stale_gen, now, Ok(fresh)));
        assert!(surplus.is_some(), "stale-generation tunnel must not be pooled");
        surplus.unwrap().discard().await;
        assert_eq!(ready(&dialer), 1);
    })
    .await;
}
