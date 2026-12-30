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
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

use super::profile::{ClientOptions, Profile};
use super::stats::ClientStats;
use super::tunnel::{self, Opened};
use crate::util::lock;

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
/// How long to wait for the address of the server before anybody needs it.
const FIND: Duration = Duration::from_secs(3);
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
    /// Tunnels being opened in the current generation: one for each connection
    /// that waits, the rest spares.
    opening: usize,
    /// Bumped on every network change so dials started before it are discarded
    /// rather than pooled or allowed to stall refills on the new network.
    generation: u64,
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
            generation: 0,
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

    /// Queues a connection for the next tunnel. The caller must open one in
    /// the returned generation.
    fn wait(&mut self) -> (oneshot::Receiver<io::Result<T>>, u64) {
        let (send, receive) = oneshot::channel();
        self.waiting.push_back(send);
        self.opening += 1;
        (receive, self.generation)
    }

    /// Takes the outcome of opening a tunnel. Returns the tunnel if it came
    /// from a previous network, or if nobody waits for it and there is no room
    /// to keep it.
    fn settle(&mut self, generation: u64, now: Now, mut opened: io::Result<T>) -> Option<T> {
        if generation != self.generation {
            return opened.ok();
        }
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

    /// The network is another one. Returns spares from the last network to
    /// discard, how many live waiters need a fresh dial, and the new
    /// generation.
    fn start_over(&mut self) -> (Vec<T>, usize, u64) {
        self.generation = self.generation.wrapping_add(1);
        let old = self.ready.drain(..).map(|(_, spare)| spare).collect();
        self.retry_at = None;
        self.waiting.retain(|w| !w.is_closed());
        let redial = self.waiting.len();
        self.opening = redial;
        (old, redial, self.generation)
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

    /// Does something with the spares under one lock, and counts them. The
    /// clock is read inside it as well: a spare must not look as if it came
    /// from the future.
    fn with<T>(&self, act: impl FnOnce(&mut Spares<Opened>, Now) -> T) -> T {
        let mut spares = lock(&self.spares);
        let done = act(&mut spares, Now::get());
        self.stats.spare_tunnels.store(spares.ready.len(), Ordering::Relaxed);
        done
    }

    /// A tunnel ready for its request, at the latest by `deadline`: a spare if
    /// there is one, else the first to open.
    pub async fn open(self: &Arc<Self>, allow_vision: bool, deadline: Instant) -> io::Result<Opened> {
        if self.max == 0 {
            return tunnel::open_by(&self.profile, allow_vision, deadline).await;
        }
        // At once, so that no tunnel another thread opens slips in between.
        let (spare, peak) = self.with(|spares, now| {
            spares.used(now);
            let spare = spares.take(now, Opened::is_live).ok_or_else(|| spares.wait());
            (spare, spares.peak(now))
        });
        let opened = match spare {
            Ok(spare) => {
                self.fill(peak);
                Ok(spare)
            }
            Err((first, generation)) => {
                self.dial(deadline, generation);
                self.fill(peak);
                match timeout_at(deadline + GRACE, first).await {
                    Ok(opened) => opened.unwrap_or_else(|_| Err(io::ErrorKind::Interrupted.into())),
                    Err(elapsed) => Err(tunnel::timed_out(elapsed)),
                }
            }
        };
        opened?.adopt(allow_vision)
    }

    /// Has the server's name looked up before a tunnel needs it. Waits only a
    /// moment: without an answer that tunnel tries again.
    pub async fn find_server(&self) {
        let _ = self.profile.addrs.get(Instant::now() + FIND).await;
    }

    /// Call this when the network is another one.
    pub fn start_over(self: &Arc<Self>) {
        let (old, redial, generation) = self.with(|spares, _| spares.start_over());
        for spare in old {
            tokio::task::spawn_local(spare.discard());
        }
        for _ in 0..redial {
            self.dial(Instant::now() + self.connect_timeout, generation);
        }
    }

    /// Opens tunnels in the background until there are `want` spares.
    fn fill(self: &Arc<Self>, want: usize) {
        let (missing, generation) = self.with(|spares, now| {
            let missing = spares.shortfall(want, now);
            spares.opening += missing;
            (missing, spares.generation)
        });
        for _ in 0..missing {
            self.dial(Instant::now() + self.connect_timeout, generation);
        }
    }

    /// Opens one tunnel in the background, already counted in `opening`.
    fn dial(self: &Arc<Self>, deadline: Instant, generation: u64) {
        let this = Arc::clone(self);
        tokio::task::spawn_local(async move {
            let opened = tunnel::open_by(&this.profile, true, deadline).await;
            let surplus = this.with(|spares, now| spares.settle(generation, now, opened));
            if let Some(tunnel) = surplus {
                tunnel.discard().await;
            }
        });
        if !std::mem::replace(&mut lock(&self.spares).kept, true) {
            tokio::task::spawn_local(Arc::clone(self).keep());
        }
    }

    /// Closes spares that aged out and keeps one warm while demand is recent.
    async fn keep(self: Arc<Self>) {
        loop {
            tokio::time::sleep(TICK).await;
            let (old, warm) = self.with(|spares, now| {
                let old = spares.expire(now);
                let warm = spares.peak(now).min(1);
                // Decided under the lock: a dial on another thread starts a
                // new task from here on.
                spares.kept = warm > 0 || !spares.ready.is_empty() || spares.opening > 0;
                (old, spares.kept.then_some(warm))
            });
            for spare in old {
                tokio::task::spawn_local(spare.discard());
            }
            let Some(warm) = warm else { return };
            self.fill(warm);
        }
    }
}

#[cfg(test)]
mod tests;
