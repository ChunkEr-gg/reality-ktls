//! Tunnels opened ahead of use.
//!
//! Every proxied connection needs its own TCP and TLS handshake to the server,
//! which costs three round trips (and two more to the cover with REALITY)
//! before the first byte moves. The pool does that work in advance: a request
//! that finds a spare tunnel sends its VLESS header at once.
//!
//! Spares follow demand. A connection tops the pool up to the busiest second
//! of the last half minute, one spare is kept warm for the same half minute,
//! and an idle client holds none.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use tokio::time::{Instant, timeout_at};

use super::profile::{ClientOptions, Profile};
use super::tunnel::{self, Opened};

/// How long a spare may wait. Servers drop a client that stays silent after
/// the handshake: this one after `client_hello_timeout_ms` (10 s by default),
/// Xray after 4 s. A request must never cross that close on the wire.
const LIFE: Duration = Duration::from_secs(3);
/// How often spares are checked.
const TICK: Duration = Duration::from_millis(500);
/// Age at which a spare no longer counts, so that its replacement is open
/// before it ages out: one tick to notice, one for the handshake.
const STALE: Duration = Duration::from_secs(2);
const _: () = assert!(STALE.as_millis() + 2 * TICK.as_millis() <= LIFE.as_millis());
/// How long past demand counts.
const MEMORY: Duration = Duration::from_secs(30);
/// Pause after a spare could not be opened.
const RETRY: Duration = Duration::from_secs(5);

/// Both clocks: the monotonic one stops while the machine is suspended, and
/// the server does not wait for that.
#[derive(Clone, Copy)]
struct Now {
    mono: Instant,
    wall: SystemTime,
}

impl Now {
    fn get() -> Self {
        Now {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// Time since `then`, by whichever clock saw more of it. A wall clock that
    /// was set back says nothing, so it counts as too old.
    fn since(&self, then: &Now) -> Duration {
        self.wall
            .duration_since(then.wall)
            .map_or(Duration::MAX, |wall| wall.max(self.mono - then.mono))
    }
}

/// The bookkeeping, free of I/O.
struct Spares<T> {
    max: usize,
    /// Oldest first.
    ready: VecDeque<(Now, T)>,
    opening: usize,
    /// Connections per second of recent use: (start of the second, count).
    demand: VecDeque<(Instant, usize)>,
    retry_at: Option<Instant>,
}

impl<T> Spares<T> {
    fn new(max: usize) -> Self {
        Spares {
            max,
            ready: VecDeque::new(),
            opening: 0,
            demand: VecDeque::new(),
            retry_at: None,
        }
    }

    /// Counts one connection.
    fn used(&mut self, now: Now) {
        match self.demand.back_mut() {
            Some((start, n)) if now.mono - *start < Duration::from_secs(1) => *n += 1,
            _ => self.demand.push_back((now.mono, 1)),
        }
    }

    /// Connections in the busiest second still remembered.
    fn peak(&mut self, now: Now) -> usize {
        while self
            .demand
            .front()
            .is_some_and(|&(start, _)| now.mono - start >= MEMORY)
        {
            self.demand.pop_front();
        }
        self.demand.iter().map(|&(_, n)| n).max().unwrap_or(0)
    }

    /// How many tunnels to open to have `want` spares that are not stale.
    fn shortfall(&self, want: usize, now: Now) -> usize {
        if self.retry_at.is_some_and(|t| now.mono < t) {
            return 0;
        }
        let lasting = self.ready.iter().filter(|(t, _)| now.since(t) < STALE).count();
        let room = self.max.saturating_sub(self.ready.len() + self.opening);
        want.saturating_sub(lasting + self.opening).min(room)
    }

    fn take(&mut self, now: Now, live: impl Fn(&T) -> bool) -> Option<T> {
        while let Some((opened, spare)) = self.ready.pop_front() {
            if now.since(&opened) < LIFE && live(&spare) {
                return Some(spare);
            }
        }
        None
    }

    /// Removes the spares that are too old to use.
    fn expire(&mut self, now: Now) -> Vec<T> {
        let old = self.ready.iter().take_while(|(t, _)| now.since(t) >= LIFE).count();
        self.ready.drain(..old).map(|(_, spare)| spare).collect()
    }
}

pub struct Dialer {
    profile: Profile,
    connect_timeout: Duration,
    spares: RefCell<Spares<Opened>>,
    /// Whether the task that ages spares out is running.
    kept: Cell<bool>,
}

impl Dialer {
    pub fn new(profile: Profile, opts: &ClientOptions) -> Rc<Self> {
        Rc::new(Dialer {
            profile,
            connect_timeout: opts.connect_timeout,
            spares: RefCell::new(Spares::new(opts.spare_tunnels)),
            kept: Cell::new(false),
        })
    }

    pub fn uuid(&self) -> &[u8; 16] {
        &self.profile.uuid
    }

    /// A tunnel ready for its request: a spare if there is one, else a new one.
    pub async fn open(self: &Rc<Self>, allow_vision: bool, deadline: Instant) -> io::Result<Opened> {
        let (spare, peak) = {
            let now = Now::get();
            let mut spares = self.spares.borrow_mut();
            spares.used(now);
            (spares.take(now, Opened::is_live), spares.peak(now))
        };
        self.fill(peak);
        match spare {
            Some(spare) => Ok(spare.restrict_vision(allow_vision)),
            None => tunnel::open(&self.profile, allow_vision, deadline).await,
        }
    }

    /// Opens tunnels in the background until there are `want` spares.
    fn fill(self: &Rc<Self>, want: usize) {
        let missing = self.spares.borrow().shortfall(want, Now::get());
        for _ in 0..missing {
            self.spares.borrow_mut().opening += 1;
            let this = Rc::clone(self);
            tokio::task::spawn_local(async move {
                let deadline = Instant::now() + this.connect_timeout;
                let opened = timeout_at(deadline, tunnel::open(&this.profile, true, deadline)).await;
                let mut spares = this.spares.borrow_mut();
                spares.opening -= 1;
                match opened {
                    Ok(Ok(spare)) => spares.ready.push_back((Now::get(), spare)),
                    // The connection that needs the server reports why.
                    _ => spares.retry_at = Some(Instant::now() + RETRY),
                }
            });
        }
        if missing > 0 && !self.kept.replace(true) {
            tokio::task::spawn_local(Rc::clone(self).keep());
        }
    }

    /// Closes spares that aged out and keeps one warm while demand is recent.
    async fn keep(self: Rc<Self>) {
        loop {
            tokio::time::sleep(TICK).await;
            let now = Now::get();
            let (old, warm, idle) = {
                let mut spares = self.spares.borrow_mut();
                let old = spares.expire(now);
                let warm = spares.peak(now).min(1);
                (old, warm, warm == 0 && spares.ready.is_empty() && spares.opening == 0)
            };
            for spare in old {
                tokio::task::spawn_local(spare.discard());
            }
            if idle {
                self.kept.set(false);
                return;
            }
            self.fill(warm);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::with_test_server;
    use std::net::SocketAddr;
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
    fn take_prefers_the_oldest_usable_spare() {
        let t = Now::get();
        let mut s = with_ready(t, &[(0, 1), (1_000, 2), (1_500, 3), (1_600, 4)]);
        // 1 has aged out and 2 was closed by the server.
        assert_eq!(s.take(at(t, 3_100), |&v| v != 2), Some(3));
        assert_eq!(s.take(at(t, 3_100), |_| true), Some(4));
        assert_eq!(s.take(at(t, 3_100), |_| true), None);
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
    /// ended. Aborting the task closes the listener and all of them.
    struct Relay {
        addr: SocketAddr,
        accepted: Rc<RefCell<usize>>,
        ends: Rc<RefCell<Vec<io::Result<()>>>>,
        /// Sends every client some bytes, as a server's session tickets would.
        tickets: Rc<Notify>,
        task: tokio::task::JoinHandle<()>,
    }

    async fn relay(listen: SocketAddr, server: SocketAddr) -> Relay {
        let listener = TcpListener::bind(listen).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Rc::new(RefCell::new(0));
        let ends = Rc::new(RefCell::new(Vec::new()));
        let tickets = Rc::new(Notify::new());
        let (count, log, send) = (Rc::clone(&accepted), Rc::clone(&ends), Rc::clone(&tickets));
        let task = tokio::task::spawn_local(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let (client, _) = listener.accept().await.unwrap();
                *count.borrow_mut() += 1;
                let (log, send) = (Rc::clone(&log), Rc::clone(&send));
                conns.spawn_local(async move {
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
                    tokio::join!(up, down);
                });
            }
        });
        Relay {
            addr,
            accepted,
            ends,
            tickets,
            task,
        }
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
    async fn with_dialer<F: Future<Output = ()>>(
        spare_tunnels: usize,
        test: impl FnOnce(Rc<Dialer>, Relay, SocketAddr) -> F,
    ) {
        LocalSet::new()
            .run_until(async {
                with_test_server(async |server, link, pin| {
                    let relay = relay("127.0.0.1:0".parse().unwrap(), server).await;
                    let link = link.replace(&server.to_string(), &relay.addr.to_string());
                    let opts = ClientOptions {
                        spare_tunnels,
                        ..ClientOptions::default()
                    };
                    let dialer = Dialer::new(Profile::parse(&link, Some(&pin)).unwrap(), &opts);
                    test(dialer, relay, server).await;
                })
                .await;
            })
            .await;
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn ready(d: &Rc<Dialer>) -> usize {
        d.spares.borrow().ready.len()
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
        let job = tunnel::Job::Tcp {
            local: accepted,
            initial: b"ping".to_vec(),
            reply: tunnel::TcpReply::HttpForward,
        };
        let SocketAddr::V4(dest) = dest else { unreachable!() };
        let dest = (crate::session::vless::Address::V4(*dest.ip()), dest.port());
        let mut got = [0; 4];
        let run = tunnel.run(dialer.uuid(), ClientOptions::default(), job, &dest, soon());
        tokio::select! {
            r = run => panic!("tunnel ended early: {r:?}"),
            r = tokio::time::timeout(Duration::from_secs(5), app.read_exact(&mut got)) => { r.unwrap().unwrap(); }
        }
        assert_eq!(&got, b"ping");
    }

    #[tokio::test]
    async fn a_spare_serves_the_next_connection_without_a_new_handshake() {
        with_dialer(4, |dialer, relay, _| async move {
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
    async fn a_spare_the_server_closed_is_skipped() {
        with_dialer(4, |dialer, first, server| async move {
            let _ = dialer.open(true, soon()).await.unwrap();
            until("a spare is ready", || ready(&dialer) == 1).await;
            first.task.abort();
            let _ = first.task.await;
            let second = relay(first.addr, server).await;
            let tunnel = dialer.open(true, soon()).await.unwrap();
            assert!(*second.accepted.borrow() >= 1);
            assert_carries_traffic(tunnel, &dialer).await;
        })
        .await;
    }

    #[tokio::test]
    async fn zero_spares_turns_the_pool_off() {
        with_dialer(0, |dialer, relay, _| async move {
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
        with_dialer(4, |dialer, relay, _| async move {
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
        with_dialer(0, |dialer, relay, _| async move {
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
}
