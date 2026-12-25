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
//!
//! A connection that finds no spare opens a tunnel and takes whichever one is
//! ready first: that may be a refill started for an earlier connection.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

use super::profile::{ClientOptions, Profile};
use super::stats::ClientStats;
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
/// Pause in opening spares after a tunnel could not be opened.
const RETRY: Duration = Duration::from_secs(5);

/// How much longer than its tunnel a connection waits, to be told where the
/// tunnel got stuck rather than only that time ran out.
const GRACE: Duration = Duration::from_millis(100);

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
    /// Connections that found no spare, first come first served.
    waiting: VecDeque<oneshot::Sender<io::Result<T>>>,
    /// Tunnels being opened: one for each connection that waits, the rest
    /// spares.
    opening: usize,
    /// Connections per second of recent use: (start of the second, count).
    demand: VecDeque<(Instant, usize)>,
    retry_at: Option<Instant>,
    /// Whether the task that ages spares out is running.
    kept: bool,
}

impl<T> Spares<T> {
    fn new(max: usize) -> Self {
        Spares {
            max,
            ready: VecDeque::new(),
            waiting: VecDeque::new(),
            opening: 0,
            demand: VecDeque::new(),
            retry_at: None,
            kept: false,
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

    /// Spares opened less than `age` ago.
    fn younger(&self, age: Duration, now: Now) -> usize {
        self.ready.iter().filter(|(t, _)| now.since(t) < age).count()
    }

    /// How many tunnels to open to have `want` spares that are not stale.
    fn shortfall(&mut self, want: usize, now: Now) -> usize {
        if self.retry_at.is_some_and(|t| now.mono < t) {
            return 0;
        }
        // Even if every waiter is still live, enough extra dials are
        // underway. Once a burst fills the pool, avoid walking the queue
        // for each subsequent connection.
        if self.opening.saturating_sub(self.waiting.len()) >= want.min(self.max) {
            return 0;
        }
        // Dials whose waiters cancelled count as spares on subsequent calls too.
        self.waiting.retain(|w| !w.is_closed());
        let opening = self.opening.saturating_sub(self.waiting.len());
        let room = self.max.saturating_sub(self.younger(LIFE, now) + opening);
        want.saturating_sub(self.younger(STALE, now) + opening).min(room)
    }

    /// The oldest spare that still works. Those that aged out stay for
    /// `expire`, whose caller closes them properly.
    fn take(&mut self, now: Now, live: impl Fn(&T) -> bool) -> Option<T> {
        let mut i = 0;
        while let Some((opened, _)) = self.ready.get(i) {
            if now.since(opened) >= LIFE {
                i += 1;
                continue;
            }
            let (_, spare) = self.ready.remove(i)?;
            if live(&spare) {
                return Some(spare);
            }
        }
        None
    }

    /// Queues a connection for the next tunnel. The caller must open one.
    fn wait(&mut self) -> oneshot::Receiver<io::Result<T>> {
        let (send, receive) = oneshot::channel();
        self.waiting.push_back(send);
        self.opening += 1;
        receive
    }

    /// Takes the outcome of opening a tunnel. Returns the tunnel if nobody
    /// waits for it and there is no room to keep it.
    fn settle(&mut self, now: Now, mut opened: io::Result<T>) -> Option<T> {
        self.opening -= 1;
        if opened.is_err() {
            self.retry_at = Some(now.mono + RETRY);
            // The others that are still opening may serve everyone who waits.
            self.waiting.retain(|w| !w.is_closed());
            if self.waiting.len() <= self.opening {
                return None;
            }
        }
        // Success needs only the first live waiter. A cancelled receiver
        // gives the tunnel back for the next one, in arrival order.
        while let Some(first) = self.waiting.pop_front() {
            match first.send(opened) {
                Ok(()) => return None,
                Err(unclaimed) => opened = unclaimed,
            }
        }
        let spare = opened.ok()?;
        if self.younger(LIFE, now) >= self.max {
            return Some(spare);
        }
        self.ready.push_back((now, spare));
        None
    }

    /// The network is another one. Nobody hears the spares from the last one,
    /// and what failed there may work here.
    fn start_over(&mut self) {
        self.ready.clear();
        self.retry_at = None;
    }

    /// Removes the spares that are too old to use.
    fn expire(&mut self, now: Now) -> Vec<T> {
        let old = self.ready.iter().take_while(|(t, _)| now.since(t) >= LIFE).count();
        self.ready.drain(..old).map(|(_, spare)| spare).collect()
    }
}

/// Shared by all threads that carry connections. Each opens tunnels for its own
/// connections and for the pool, and may be handed one opened by another.
pub struct Dialer {
    profile: Profile,
    connect_timeout: Duration,
    max: usize,
    spares: Mutex<Spares<Opened>>,
    pub stats: Arc<ClientStats>,
}

impl Dialer {
    pub fn new(profile: Profile, opts: &ClientOptions, stats: Arc<ClientStats>) -> Arc<Self> {
        Arc::new(Dialer {
            profile,
            connect_timeout: opts.connect_timeout,
            max: opts.spare_tunnels,
            spares: Mutex::new(Spares::new(opts.spare_tunnels)),
            stats,
        })
    }

    pub fn uuid(&self) -> &[u8; 16] {
        &self.profile.uuid
    }

    fn spares(&self) -> MutexGuard<'_, Spares<Opened>> {
        self.spares.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Call with every lock that adds or removes spares, before it is released.
    fn count(&self, spares: &Spares<Opened>) {
        self.stats.spare_tunnels.store(spares.ready.len(), Ordering::Relaxed);
    }

    /// A tunnel ready for its request, at the latest by `deadline`: a spare if
    /// there is one, else the first to open.
    pub async fn open(self: &Arc<Self>, allow_vision: bool, deadline: Instant) -> io::Result<Opened> {
        if self.max == 0 {
            return tunnel::open_by(&self.profile, allow_vision, deadline).await;
        }
        // Under one lock, so that no tunnel another thread opens slips in
        // between. The clock is read inside it as well: a spare must not look
        // as if it came from the future.
        let (spare, peak) = {
            let mut spares = self.spares();
            let now = Now::get();
            spares.used(now);
            let spare = spares.take(now, Opened::is_live).ok_or_else(|| spares.wait());
            self.count(&spares);
            (spare, spares.peak(now))
        };
        let opened = match spare {
            Ok(spare) => {
                self.fill(peak);
                Ok(spare)
            }
            Err(first) => {
                self.dial(deadline);
                self.fill(peak);
                match timeout_at(deadline + GRACE, first).await {
                    Ok(opened) => opened.unwrap_or_else(|_| Err(io::ErrorKind::Interrupted.into())),
                    Err(elapsed) => Err(tunnel::timed_out(elapsed)),
                }
            }
        };
        opened?.adopt(allow_vision)
    }

    /// Call this when the network is another one.
    pub fn start_over(&self) {
        let mut spares = self.spares();
        spares.start_over();
        self.count(&spares);
    }

    /// Opens tunnels in the background until there are `want` spares.
    fn fill(self: &Arc<Self>, want: usize) {
        let missing = {
            let mut spares = self.spares();
            let missing = spares.shortfall(want, Now::get());
            spares.opening += missing;
            missing
        };
        for _ in 0..missing {
            self.dial(Instant::now() + self.connect_timeout);
        }
    }

    /// Opens one tunnel in the background, already counted in `opening`.
    fn dial(self: &Arc<Self>, deadline: Instant) {
        let this = Arc::clone(self);
        tokio::task::spawn_local(async move {
            let opened = tunnel::open_by(&this.profile, true, deadline).await;
            let surplus = {
                let mut spares = this.spares();
                let surplus = spares.settle(Now::get(), opened);
                this.count(&spares);
                surplus
            };
            if let Some(tunnel) = surplus {
                tunnel.discard().await;
            }
        });
        if !std::mem::replace(&mut self.spares().kept, true) {
            tokio::task::spawn_local(Arc::clone(self).keep());
        }
    }

    /// Closes spares that aged out and keeps one warm while demand is recent.
    async fn keep(self: Arc<Self>) {
        loop {
            tokio::time::sleep(TICK).await;
            let (old, warm) = {
                let mut spares = self.spares();
                let now = Now::get();
                let old = spares.expire(now);
                self.count(&spares);
                let warm = spares.peak(now).min(1);
                // Decided under the lock: a dial on another thread starts a
                // new task from here on.
                spares.kept = warm > 0 || !spares.ready.is_empty() || spares.opening > 0;
                (old, spares.kept.then_some(warm))
            };
            for spare in old {
                tokio::task::spawn_local(spare.discard());
            }
            let Some(warm) = warm else { return };
            self.fill(warm);
        }
    }
}

#[cfg(test)]
mod tests {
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
        let mut waiting = s.wait();
        s.start_over();
        assert_eq!(s.take(at(t, 200), |_| true), None);
        assert_eq!(s.shortfall(2, at(t, 200)), 2);
        assert!(s.settle(at(t, 200), Ok(3)).is_none());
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
        assert!(s.settle(at(t, 3_100), Ok(4)).is_none());
        assert_eq!(s.ready.len(), 4);
    }

    #[test]
    fn whichever_tunnel_opens_first_goes_to_the_longest_waiting_connection() {
        let t = Now::get();
        let mut s = Spares::<u32>::new(16);
        s.opening = 1; // a refill, under way before anyone waits
        let (mut a, mut b) = (s.wait(), s.wait());
        assert_eq!(s.opening, 3);
        assert!(s.settle(t, Ok(1)).is_none());
        assert_eq!(a.try_recv().unwrap().unwrap(), 1);
        assert!(b.try_recv().is_err());
        assert!(s.settle(t, Ok(2)).is_none());
        assert_eq!(b.try_recv().unwrap().unwrap(), 2);
        // Nobody waits any more: the last one is a spare.
        assert!(s.settle(t, Ok(3)).is_none());
        assert_eq!(s.take(t, |_| true), Some(3));
        assert_eq!(s.opening, 0);
    }

    #[test]
    fn a_connection_fails_only_when_no_tunnel_is_left_to_wait_for() {
        let t = Now::get();
        let refused = || Err(io::ErrorKind::ConnectionRefused.into());
        let mut s = Spares::<u32>::new(16);
        s.opening = 1;
        let (mut a, mut b) = (s.wait(), s.wait());
        assert!(s.settle(t, refused()).is_none());
        assert!(a.try_recv().is_err() && b.try_recv().is_err());
        assert!(s.settle(t, refused()).is_none());
        let error = a.try_recv().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(b.try_recv().is_err());
        assert!(s.settle(t, Ok(1)).is_none());
        assert_eq!(b.try_recv().unwrap().unwrap(), 1);
        assert_eq!(s.shortfall(1, t), 0, "a failure pauses refills");
    }

    #[test]
    fn tunnels_that_connections_wait_for_are_not_counted_as_spares() {
        let t = Now::get();
        let mut s = Spares::<u32>::new(4);
        let _waiting: Vec<_> = (0..6).map(|_| s.wait()).collect();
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
            let receiver = s.wait();
            if i % 4 != 1 {
                waiting.push(receiver);
            }
            s.opening += s.shortfall(16, t);
        }
        assert_eq!(s.shortfall(16, t), 0);
        let total = s.opening;
        for (i, mut receiver) in waiting.into_iter().enumerate() {
            assert!(s.settle(t, Ok(i as u32)).is_none());
            assert_eq!(receiver.try_recv().unwrap().unwrap(), i as u32);
        }
        let mut surplus = 0;
        while s.opening > 0 {
            surplus += usize::from(s.settle(t, Ok(123)).is_some());
        }
        assert!(s.waiting.is_empty());
        assert_eq!(s.ready.len(), 16);
        assert_eq!(768 + 16 + surplus, total);
    }

    #[test]
    fn a_failure_does_not_count_cancelled_waiters_behind_a_live_one() {
        let t = Now::get();
        let mut s = Spares::<u32>::new(1);
        let mut live = s.wait();
        drop(s.wait());
        assert!(s.settle(t, Err(io::ErrorKind::ConnectionRefused.into())).is_none());
        assert!(live.try_recv().is_err());
        assert!(s.settle(t, Ok(7)).is_none());
        assert_eq!(live.try_recv().unwrap().unwrap(), 7);
    }

    #[test]
    fn a_connection_that_gave_up_leaves_its_tunnel_as_a_spare() {
        let t = Now::get();
        let mut s = with_ready(t, &[]);
        s.max = 1;
        drop(s.wait());
        assert_eq!(s.shortfall(1, t), 0);
        let mut next = s.wait();
        assert!(s.settle(t, Ok(1)).is_none());
        assert_eq!(next.try_recv().unwrap().unwrap(), 1);
        assert!(s.settle(t, Ok(2)).is_none());
        assert_eq!(s.ready.len(), 1);
        // One more than the limit is given back to be closed.
        drop(s.wait());
        assert_eq!(s.settle(t, Ok(3)), Some(3));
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
        d.spares().ready.len()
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
        let mut job = tunnel::Job::Tcp {
            local: accepted,
            initial: b"ping".to_vec(),
            reply: tunnel::TcpReply::HttpForward,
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
            until("its close arrives", || !dialer.spares().ready[0].1.is_live()).await;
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
                    dialer.spares().opening += 1;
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
}
