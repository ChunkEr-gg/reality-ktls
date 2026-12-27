//! Listener, ClientHello router, shared state, reload.

mod monitor;

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::config::Config;
use crate::dns::Resolver;
use crate::ktls::accept::KtlsState;
use crate::ktls::sol::KernelCaps;
use crate::net::{self, LocalAddrs};
use crate::outbound::Outbound;
use crate::reality::{self, Outcome, RealityState};
use crate::session::ctx::Activity;
use crate::session::mux::{SubLimit, XudpCache};
use crate::session::{run, stream, tcp};
use crate::tls::hello::{self, ClientHello, ReadHello};
use crate::worker::WorkerThreads;

/// Process-wide lightweight counters exposed on `/metrics`, carried across reloads.
#[derive(Default)]
pub struct Stats {
    pub reality_ok: AtomicU64,
    pub reality_failed: AtomicU64,
    pub ktls_ok: AtomicU64,
    pub ktls_failed: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

impl Stats {
    pub fn record_session(&self, path: &str, ok: bool, up: u64, down: u64) {
        let counter = match (path, ok) {
            ("reality", true) => &self.reality_ok,
            ("reality", false) => &self.reality_failed,
            (_, true) => &self.ktls_ok,
            (_, false) => &self.ktls_failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if up > 0 {
            self.bytes_up.fetch_add(up, Ordering::Relaxed);
        }
        if down > 0 {
            self.bytes_down.fetch_add(down, Ordering::Relaxed);
        }
    }
}

pub struct Shared {
    pub config: Config,
    pub reality: Option<Arc<RealityState>>,
    pub ktls: Option<KtlsState>,
    /// Process-wide, so sessions still running on an older generation see
    /// the periodic refresh too.
    pub local: Arc<LocalAddrs>,
    /// Destination policy, DNS and the optional proxy for this generation.
    pub outbound: Outbound,
    /// Process-wide, so a reload does not split a XUDP GlobalID's mapping.
    pub xudp: Arc<XudpCache>,
    /// Process-wide, so sessions from before a reload count as well.
    pub subs: Arc<SubLimit>,
    /// Process-wide session & traffic counters for `/metrics`.
    pub stats: Arc<Stats>,
    /// Per-AEAD kernel TLS support, probed once per generation. Independent of
    /// the optional `[ktls]` section: a REALITY-only deployment is entitled to
    /// kernel offload too.
    pub kernel: KernelCaps,
}

/// Offline validation for administrative commands. Listener checks depend on
/// socket activation and stay with the caller. No workers, probes or caches.
pub fn preflight(config: &Config) -> Result<(), String> {
    if let Some(log) = &config.log_file {
        match std::fs::metadata(&log.path) {
            Ok(meta) if meta.is_dir() => return Err(format!("log_file: `{}` is a directory", log.path.display())),
            // Startup creates any missing parent directories.
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("log_file: `{}`: {e}", log.path.display()));
            }
            _ => {}
        }
    }
    if let Some(r) = &config.reality {
        reality::auth::load_key(r)?;
    }
    if let Some(k) = &config.ktls {
        crate::ktls::accept::load_server_pair(k)?;
    }
    Ok(())
}

impl Shared {
    pub fn build(config: Config, no_kernel: bool, previous: Option<&Shared>) -> Result<Self, String> {
        // `[ktls].kernel = false` is a global disable; `--no-kernel-tls` too.
        // Anything else may use the kernel, whether or not [ktls] is configured.
        let kernel = if !no_kernel && !config.ktls.as_ref().is_some_and(|k| !k.kernel) {
            crate::ktls::sol::probe()
        } else {
            KernelCaps::NONE
        };
        let reality = match &config.reality {
            Some(r) => {
                let mut state = RealityState::build(r, &config.users)?;
                if let Some(old) = previous.and_then(|p| p.reality.as_deref()) {
                    state.carry_over(old);
                }
                Some(Arc::new(state))
            }
            None => None,
        };
        let ktls = config.ktls.as_ref().map(KtlsState::new).transpose()?;
        // Keep the DNS cache across a reload that leaves `[dns]` alone.
        let resolver = previous
            .map(|p| p.outbound.resolver())
            .filter(|r| r.config() == &config.dns)
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::new(Resolver::new(config.dns.clone())));
        if config.outbound.allow_private {
            crate::log!(
                1,
                "private_destinations_enabled",
                note = "authenticated users can reach LAN and loopback services"
            );
        }
        let mut policy = config.outbound.clone();
        policy.monitor = config.metrics_listen;
        let outbound = Outbound::new(policy, resolver);
        let local = match previous {
            Some(old) => {
                old.local.refresh();
                Arc::clone(&old.local)
            }
            None => Arc::new(LocalAddrs::new()),
        };
        Ok(Shared {
            config,
            reality,
            ktls,
            local,
            outbound,
            xudp: previous
                .map(|p| Arc::clone(&p.xudp))
                .unwrap_or_else(|| Arc::new(XudpCache::new())),
            subs: previous
                .map(|p| Arc::clone(&p.subs))
                .unwrap_or_else(|| Arc::new(SubLimit::new())),
            stats: previous
                .map(|p| Arc::clone(&p.stats))
                .unwrap_or_else(|| Arc::new(Stats::default())),
            kernel,
        })
    }
}

/// Reject a literal star in the requested name. Check it only on a match
/// so a long list of unrelated patterns doesn't scan the whole SNI each time.
fn matches_pattern(pattern: &str, name: &str, single_label: bool) -> bool {
    let matched = match pattern.strip_prefix("*.") {
        Some(suffix) => name
            .strip_suffix(suffix)
            .and_then(|prefix| prefix.strip_suffix('.'))
            .is_some_and(|labels| !labels.is_empty() && (!single_label || !labels.contains('.'))),
        None => pattern == name,
    };
    matched && !name.contains('*')
}

/// `*.example.com` matches one or more labels in front of example.com.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    matches_pattern(pattern, name, false)
}

/// `*.example.com` matches exactly one label in front of example.com, the
/// way a certificate's wildcard does (RFC 6125 6.4.3). kTLS serves its own
/// certificate, so it takes only the names that certificate can be valid for.
pub fn cert_name_matches(pattern: &str, name: &str) -> bool {
    matches_pattern(pattern, name, true)
}

enum Route {
    Reality,
    Ktls,
    Cover,
}

fn route(shared: &Shared, hello: &ClientHello) -> Route {
    let Some(sni) = hello.server_name.as_deref() else {
        return Route::Cover;
    };
    if let Some(k) = &shared.config.ktls
        && k.domains.iter().any(|d| cert_name_matches(d, sni))
    {
        return Route::Ktls;
    }
    if let Some(r) = &shared.config.reality
        && r.server_names.iter().any(|d| name_matches(d, sni))
    {
        return Route::Reality;
    }
    Route::Cover
}

pub type Current = Arc<RwLock<Arc<Shared>>>;

/// The settings in force now.
pub fn latest(current: &Current) -> Arc<Shared> {
    Arc::clone(&current.read().unwrap_or_else(std::sync::PoisonError::into_inner))
}

/// Admission control: one limit for the life of the process, resized in place
/// on reload.
///
/// Replacing it instead would let connections admitted under the old one go
/// uncounted (lowering 1000 to 500 with 1000 live would admit 500 more), and
/// leave accept loops parked on the old, exhausted one. The limit and the count
/// share one lock, so a connection ending while the limit shrinks cannot let a
/// waiter in above the new limit.
struct Limiter {
    state: std::sync::Mutex<Slots>,
    freed: tokio::sync::Notify,
}

struct Slots {
    max: usize,
    used: usize,
}

impl Limiter {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Limiter {
            state: std::sync::Mutex::new(Slots { max, used: 0 }),
            freed: tokio::sync::Notify::new(),
        })
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Changes the limit; true if it changed. Connections over a lowered limit
    /// keep running; none is admitted until the count is under it.
    fn resize(&self, new: usize) -> bool {
        let old = std::mem::replace(&mut self.slots().max, new);
        if new > old {
            self.freed.notify_waiters();
        }
        new != old
    }

    /// Waits until a slot is available. Only the caller can cancel this wait.
    async fn admit(self: &Arc<Self>) -> Admission {
        if let Some(slot) = self.try_admit() {
            return slot;
        }
        self.wait_for_slot().await
    }

    async fn wait_for_slot(self: &Arc<Self>) -> Admission {
        loop {
            // Register before rechecking to avoid missing a release.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(slot) = self.try_admit() {
                return slot;
            }
            freed.await;
        }
    }

    /// A slot if one is free now, without waiting.
    fn try_admit(self: &Arc<Self>) -> Option<Admission> {
        let mut s = self.slots();
        if s.used < s.max {
            s.used += 1;
            return Some(Admission {
                limiter: Arc::clone(self),
            });
        }
        None
    }

    fn available(&self) -> usize {
        let s = self.slots();
        s.max.saturating_sub(s.used)
    }
}

/// One admitted connection's place under the limit.
struct Admission {
    limiter: Arc<Limiter>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        let wake = {
            let mut s = self.limiter.slots();
            s.used -= 1;
            s.used < s.max
        };
        if wake {
            // A woken waiter that has gone away passes this on to the next.
            self.limiter.freed.notify_one();
        }
    }
}

/// File access, parsing and building user tables may take much longer than
/// a shutdown. The worker can only return a candidate. Dropping the receiver
/// prevents publication even if a blocking read is still in progress.
async fn prepare_reload<T: Send + 'static>(
    builder: std::thread::Builder,
    build: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    // A fallible spawn lets us reject this reload if the OS is out of threads.
    builder
        .spawn(move || {
            if !tx.is_closed() {
                let _ = tx.send(build());
            }
        })
        .map_err(|e| format!("starting reload worker: {e}"))?;
    rx.await.map_err(|_| "reload worker exited unexpectedly")?
}

pub async fn serve(
    config_path: std::path::PathBuf,
    config: Config,
    no_kernel: bool,
    activated: Option<Vec<std::net::TcpListener>>,
    notify: impl Fn(&str),
) -> Result<(), String> {
    crate::util::set_log_level(config.log_level);
    crate::util::set_log_file(config.log_file.as_ref())?;
    let listeners = match activated {
        Some(listeners) => listeners,
        None => net::bind_listeners(&config.listen).map_err(|e| format!("bind {:?}: {e}", config.listen))?,
    };
    net::configure_listeners(&listeners);
    let active_addresses = listeners
        .iter()
        .map(std::net::TcpListener::local_addr)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| format!("bound listener address: {e}"))?;
    let limiter = Limiter::new(config.max_connections);
    let handshakes = Limiter::new(config.max_handshakes);
    let covers = Limiter::new(cover_slots(config.max_connections));
    let metrics_listen = config.metrics_listen;
    let shared = Arc::new(Shared::build(config, no_kernel, None)?);
    // Finish every fallible setup step before starting the accept loops.
    // A failed bind must release even inherited sockets and never report ready.
    let monitor = match metrics_listen {
        Some(addr) => Some(monitor::bind(addr).await?),
        None => None,
    };
    let registered = listeners
        .into_iter()
        .map(register_listener)
        .collect::<Result<Vec<_>, _>>()?;
    use tokio::signal::unix::{SignalKind, signal};
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let current: Current = Arc::new(RwLock::new(Arc::clone(&shared)));
    let (workers, threads) = spawn_workers(&current, &handshakes, &covers).await?;
    let workers = Arc::new(workers);

    // Dropping the server future also cancels all listener and maintenance
    // tasks. Dropping the thread owner wakes all workers independently.
    let mut tasks = JoinSet::new();
    #[cfg(target_env = "gnu")]
    {
        let active = workers.active.clone();
        tasks.spawn(crate::util::trim_after_drains(move || {
            active.iter().map(|n| n.load(Ordering::Relaxed)).sum()
        }));
    }
    let mut prober = shared
        .reality
        .as_ref()
        .map(|r| tasks.spawn(r.covers.clone().probe_loop()));
    if let Some(listener) = monitor {
        let monitor = monitor::Monitor {
            workers: Arc::clone(&workers),
            limiter: Arc::clone(&limiter),
            handshakes: Arc::clone(&handshakes),
            covers: Arc::clone(&covers),
            stats: Arc::clone(&shared.stats),
        };
        tasks.spawn(monitor.run(listener));
    }
    // Both objects are carried across reloads.
    let local = Arc::clone(&shared.local);
    let xudp = Arc::clone(&shared.xudp);
    tasks.spawn(async move {
        let period = Duration::from_secs(60);
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            local.refresh();
            xudp.sweep();
        }
    });
    log_ready(&shared, no_kernel);
    drop(shared);
    for (listener, addr) in registered.into_iter().zip(&active_addresses) {
        crate::log!(2, "listening", addr = addr);
        tasks.spawn(accept_loop(
            listener,
            Arc::clone(&current),
            Arc::clone(&limiter),
            Arc::clone(&workers),
        ));
    }
    drop(workers);
    // Poll HUP only while idle. A HUP during preparation stays pending
    // until the current generation has been applied or rejected.
    let mut reload = JoinSet::new();
    let mut reload_sequence = 0_u64;
    notify(&net::Reload::Ready.message(reload_sequence));
    let outcome = loop {
        tokio::select! {
            biased;
            _ = term.recv() => break Ok(()),
            _ = int.recv() => break Ok(()),
            end = tasks.join_next() => match end {
                // Reload cancels the previous generation's prober.
                Some(Err(e)) if e.is_cancelled() => continue,
                Some(Err(e)) => break Err(format!("background task failed: {e}")),
                _ => break Err("background task ended unexpectedly".into()),
            },
            _ = hup.recv(), if reload.is_empty() => {
                notify("RELOADING=1");
                let path = config_path.clone();
                let addresses = active_addresses.clone();
                let previous = Arc::clone(&current.read().unwrap_or_else(std::sync::PoisonError::into_inner));
                let builder = std::thread::Builder::new().name("config-reload".into());
                reload.spawn(prepare_reload(builder, move || {
                    let (_, mut config) = crate::config::snapshot(&path, Some(&addresses))?;
                    if config.metrics_listen != metrics_listen {
                        crate::log!(1, "reload_metrics_listen_ignored", note = "monitor address changes only on restart");
                        config.metrics_listen = metrics_listen;
                    }
                    Shared::build(config, no_kernel, Some(&previous))
                }));
            }
            Some(completed) = reload.join_next() => {
                let outcome = match completed.unwrap_or_else(|e| Err(format!("preparing reload: {e}"))) {
                    Ok(new) => {
                        crate::util::set_log_level(new.config.log_level);
                        // A file that cannot be opened keeps the old sink: the
                        // reload itself is still good.
                        let outcome = match crate::util::set_log_file(new.config.log_file.as_ref()) {
                            Ok(()) => net::Reload::Applied,
                            Err(e) => {
                                crate::log!(0, "log_file_failed", error = e);
                                net::Reload::LogFileFailed
                            }
                        };
                        // Retire the old generation's prober only now that the
                        // new one is built: a failed reload must leave the live
                        // generation still probing its covers.
                        if let Some(task) = prober.take() {
                            task.abort();
                        }
                        prober = new.reality.as_ref().map(|r| tasks.spawn(r.covers.clone().probe_loop()));
                        if limiter.resize(new.config.max_connections) {
                            crate::log!(2, "reload_connections", max = new.config.max_connections);
                        }
                        covers.resize(cover_slots(new.config.max_connections));
                        if handshakes.resize(new.config.max_handshakes) {
                            crate::log!(2, "reload_handshakes", max = new.config.max_handshakes);
                        }
                        // Release the lock before freeing the old generation's user tables.
                        let _retired = {
                            let mut live = current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                            std::mem::replace(&mut *live, Arc::new(new))
                        };
                        crate::log!(2, "reloaded");
                        outcome
                    }
                    Err(e) => {
                        crate::log!(0, "reload_failed", error = e);
                        net::Reload::Rejected
                    }
                };
                reload_sequence += 1;
                notify(&outcome.message(reload_sequence));
            }
        }
    };
    drop(reload);
    notify("STOPPING=1");
    crate::log!(2, "stopping");
    tasks.shutdown().await;
    outcome.and(threads.shutdown().await)
}

fn log_ready(shared: &Shared, no_kernel: bool) {
    crate::log!(
        2,
        "ready",
        reality = shared.reality.is_some(),
        ktls = shared.ktls.is_some(),
        kernel_tls = shared.kernel.any(),
        users = shared.config.users.len()
    );
    if shared.kernel.any() {
        return;
    }
    // Telling the operator to load a module they deliberately skipped is noise.
    if no_kernel {
        crate::log!(2, "kernel_tls_disabled", note = "--no-kernel-tls");
    } else if !shared.config.ktls.as_ref().is_some_and(|k| !k.kernel) {
        // REALITY sessions use kernel TLS too: a REALITY-only server must
        // hear why it is off as much as one with a [ktls] section.
        crate::log!(
            1,
            "kernel_tls_unavailable",
            note = "load the tls module (modprobe tls); using userspace TLS"
        );
    }
}

/// Connections that may be relayed to the REALITY cover at once: half of
/// `max_connections`. Anyone can open one, by sending nothing or a hello that
/// is not ours, and each holds a connection slot for as long as the cover
/// keeps it up; without a cap of their own they could take every slot and
/// lock authenticated users out.
fn cover_slots(max_connections: usize) -> usize {
    (max_connections / 2).max(1)
}

struct Job {
    sock: std::net::TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
    permit: Admission,
}

const WORKER_QUEUE_CAPACITY: usize = 64;
const QUEUE_WAIT: Duration = Duration::from_millis(50);

/// Connection tasks stay on the worker's runtime. Share these handles
/// locally instead of changing four cross-thread reference counts per job.
struct WorkerState {
    load: Arc<AtomicUsize>,
    current: Current,
    handshakes: Arc<Limiter>,
    covers: Arc<Limiter>,
}

struct ActiveGuard(Rc<WorkerState>);

impl WorkerState {
    fn start(self: &Rc<Self>) -> ActiveGuard {
        self.load.fetch_add(1, Ordering::Relaxed);
        ActiveGuard(Rc::clone(self))
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.load.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Workers {
    senders: Vec<tokio::sync::mpsc::Sender<Job>>,
    active: Vec<Arc<AtomicUsize>>,
    rejected: AtomicU64,
}

impl Workers {
    /// Picks the least-loaded worker (active sessions + queued jobs) with
    /// available queue space, breaking ties round-robin via `next`. Falls back
    /// to trying every worker so a full queue never drops a job while another
    /// worker has room.
    async fn dispatch(&self, mut job: Job, next: &mut usize) {
        let n = self.senders.len();
        if n == 0 {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Two contiguous ranges walk the ring without a division per worker.
        let round = |from| (from..n).chain(0..from);
        let start = *next % n;
        let mut first = start;
        let mut best_load = usize::MAX;
        for idx in round(start) {
            let cap = self.senders[idx].capacity();
            if cap == 0 {
                continue;
            }
            let queued = self.senders[idx].max_capacity() - cap;
            let load = self.active[idx].load(Ordering::Relaxed) + queued;
            if load < best_load {
                best_load = load;
                first = idx;
                if load == 0 {
                    break;
                }
            }
        }
        *next = if first + 1 == n { 0 } else { first + 1 };
        for idx in round(first) {
            match self.senders[idx].try_send(job) {
                Ok(()) => return,
                Err(e) => job = e.into_inner(),
            }
        }
        // Stop accepting briefly instead of resetting a burst just because
        // the workers haven't run yet. Each listener holds at most one extra
        // socket, already counted against the global connection limit.
        if let Ok(Some(slot)) = tokio::time::timeout(QUEUE_WAIT, self.wait_for_space(first)).await {
            slot.send(job);
        } else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Wait for any queue, so one stalled worker cannot block a listener.
    /// Only the saturated path allocates. Dropping the losing reservations
    /// (including on timeout or shutdown) returns any capacity they acquired.
    async fn wait_for_space(&self, first: usize) -> Option<tokio::sync::mpsc::Permit<'_, Job>> {
        use std::task::Poll;
        let mut waits: Vec<_> = self.senders[first..]
            .iter()
            .chain(&self.senders[..first])
            .map(|tx| Box::pin(tx.reserve()))
            .collect();
        std::future::poll_fn(|cx| {
            let mut i = 0;
            while let Some(wait) = waits.get_mut(i) {
                match wait.as_mut().poll(cx) {
                    Poll::Ready(Ok(slot)) => return Poll::Ready(Some(slot)),
                    Poll::Ready(Err(_)) => drop(waits.swap_remove(i)),
                    Poll::Pending => i += 1,
                }
            }
            if waits.is_empty() {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

/// Thread-per-core: every connection lives on one worker's current-thread
/// runtime for its whole life, so session state can use `Cell`/`RefCell`.
async fn spawn_workers(
    current: &Current,
    handshakes: &Arc<Limiter>,
    covers: &Arc<Limiter>,
) -> Result<(Workers, WorkerThreads), String> {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut threads = WorkerThreads::new(|| {});
    let mut senders = Vec::with_capacity(n);
    let mut active = Vec::with_capacity(n);
    for i in 0..n {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Job>(WORKER_QUEUE_CAPACITY);
        let load = Arc::new(AtomicUsize::new(0));
        let worker = WorkerState {
            load: Arc::clone(&load),
            current: Arc::clone(current),
            handshakes: Arc::clone(handshakes),
            covers: Arc::clone(covers),
        };
        threads
            .spawn(format!("worker-{i}"), move || async move {
                let worker = Rc::new(worker);
                while let Some(job) = rx.recv().await {
                    let Ok(sock) = TcpStream::from_std(job.sock) else {
                        continue;
                    };
                    let guard = worker.start();
                    tokio::task::spawn_local(async move {
                        handle(&guard.0, job.shared, sock, job.peer).await;
                        drop(job.permit);
                    });
                }
            })
            .await
            .map_err(|e| format!("starting connection worker {i}: {e}"))?;
        senders.push(tx);
        active.push(load);
    }
    let workers = Workers {
        senders,
        active,
        rejected: AtomicU64::new(0),
    };
    Ok((workers, threads))
}

/// Accepts one connection directly into a nonblocking `std::net::TcpStream`
/// without registering/unregistering it on the main runtime's epoll instance.
pub fn accept_raw(listener_fd: std::os::fd::RawFd) -> std::io::Result<(std::net::TcpStream, SocketAddr)> {
    // SAFETY: sockaddr_storage is plain data; accept4 fills it and updates `len`.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    #[cfg(target_os = "linux")]
    // SAFETY: `listener_fd` is a valid open listening socket, and `storage`/`len`
    // are valid out-parameters for `accept4`.
    let fd = unsafe {
        libc::accept4(
            listener_fd,
            (&raw mut storage).cast::<libc::sockaddr>(),
            &raw mut len,
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: `listener_fd` is a valid open listening socket, and `storage`/`len`
    // are valid out-parameters for `accept`.
    let fd = unsafe { libc::accept(listener_fd, (&raw mut storage).cast::<libc::sockaddr>(), &raw mut len) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh open socket descriptor owned exclusively by us.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: fcntl on a descriptor we own via `stream`.
        if unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        stream.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        {
            let one: libc::c_int = 1;
            // SAFETY: `one` is a valid c_int and `stream` owns the descriptor.
            unsafe {
                let _ = libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&raw const one).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    let peer = match i32::from(storage.ss_family) {
        libc::AF_INET if (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: family checked and length verified.
            let sa = unsafe { std::ptr::read_unaligned((&raw const storage).cast::<libc::sockaddr_in>()) };
            SocketAddr::from((
                std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)),
                u16::from_be(sa.sin_port),
            ))
        }
        libc::AF_INET6 if (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: family checked and length verified.
            let sa = unsafe { std::ptr::read_unaligned((&raw const storage).cast::<libc::sockaddr_in6>()) };
            SocketAddr::from((
                std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr),
                u16::from_be(sa.sin6_port),
            ))
        }
        // macOS accepts a connection its peer has already reset, without an
        // address. The accept loops skip this kind and pause for others.
        _ => stream
            .peer_addr()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::ConnectionAborted))?,
    };
    Ok((stream, peer))
}

pub fn register_listener(listener: std::net::TcpListener) -> Result<AsyncFd<std::net::TcpListener>, String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    // SAFETY: the listener owns its socket fd and stays alive inside AsyncFd.
    unsafe { AsyncFd::register_with_interest(listener, Interest::READABLE) }.map_err(|e| e.to_string())
}

async fn accept_loop(
    listener: AsyncFd<std::net::TcpListener>,
    current: Current,
    limiter: Arc<Limiter>,
    workers: Arc<Workers>,
) {
    let mut next = 0_usize;
    loop {
        // Accept first. Taking a permit while parked in accept() means every
        // idle listener permanently holds one, starving the busy listener when
        // the cap is small.
        // async_io clears stale readiness and spends Tokio's cooperative
        // budget even when a continuous backlog keeps accept4 ready.
        let accepted = listener
            .async_io(Interest::READABLE, |inner| accept_raw(inner.as_raw_fd()))
            .await;
        let (sock, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                ) {
                    // EMFILE and friends: back off instead of spinning.
                    crate::log!(1, "accept_failed", error = e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                continue;
            }
        };
        let permit = limiter.admit().await;
        let shared = latest(&current);
        workers
            .dispatch(
                Job {
                    sock,
                    peer,
                    shared,
                    permit,
                },
                &mut next,
            )
            .await;
    }
}

/// A handshake slot, waited for at most one handshake timeout. `None` when
/// every slot stayed busy: the connection is then reset, like any other
/// handshake that does not finish in time.
async fn handshake_slot(shared: &Shared, handshakes: &Arc<Limiter>) -> Option<Admission> {
    // An uncontended handshake needs neither a clock read nor a timer.
    if let Some(slot) = handshakes.try_admit() {
        return Some(slot);
    }
    match tokio::time::timeout(shared.config.handshake_timeout, handshakes.wait_for_slot()).await {
        Ok(slot) => Some(slot),
        Err(_) => {
            crate::log!(1, "handshake_slots_exhausted", max = shared.config.max_handshakes);
            None
        }
    }
}

async fn handle(worker: &WorkerState, shared: Arc<Shared>, mut sock: TcpStream, peer: SocketAddr) {
    let WorkerState {
        current,
        handshakes,
        covers,
        ..
    } = worker;
    crate::net::tune_stream(&sock);
    let hello = match hello::read_client_hello(&mut sock, shared.config.client_hello_timeout).await {
        Ok(ReadHello::Hello(h)) => h,
        Ok(ReadHello::NotHello(bytes)) => return to_cover(&shared, sock, bytes, covers).await,
        Ok(ReadHello::Closed) | Err(_) => return,
    };
    let timeout = shared.config.handshake_timeout;
    match route(&shared, &hello) {
        Route::Ktls => {
            let Some(k) = shared.ktls.as_ref() else { return };
            let Some(slot) = handshake_slot(&shared, handshakes).await else {
                return net::set_linger_zero(&sock);
            };
            let result = crate::ktls::accept::handshake(k, &mut sock, &hello, timeout, shared.kernel.any()).await;
            drop(slot);
            // The parsed hello (two copies of up to 16 KiB and more) is done
            // with; don't carry it through the session.
            drop(hello);
            match result {
                Ok(est) => {
                    let local = sock.local_addr().unwrap_or(peer);
                    run::run_ktls(shared, current, sock, est, peer, local).await;
                }
                Err(e) => crate::log!(3, "ktls_handshake_failed", error = e),
            }
        }
        Route::Reality => {
            let Some(r) = &shared.reality else { return };
            let Some(slot) = handshake_slot(&shared, handshakes).await else {
                return net::set_linger_zero(&sock);
            };
            // A client that fails authentication takes its relay slot before
            // the cover is dialled, not after.
            let mut relay = None;
            let outcome = reality::accept_with(r, &mut sock, &hello, timeout, || {
                relay = cover_slot(covers);
                relay.is_some()
            })
            .await;
            drop(slot);
            drop(hello);
            match outcome {
                Outcome::Established(est) => run::run_reality(shared, current, sock, est).await,
                Outcome::Fallback(cover) => match relay.or_else(|| cover_slot(covers)) {
                    Some(slot) => splice_cover(&shared, sock, cover, slot).await,
                    None => {
                        net::set_linger_zero(&sock);
                        net::set_linger_zero(&cover);
                    }
                },
                Outcome::Closed => net::set_linger_zero(&sock),
            }
        }
        // Only the wire bytes go on; the rest of the parse is dropped here.
        Route::Cover => to_cover(&shared, sock, hello.into_wire(), covers).await,
    }
}

/// A cover-relay slot, or `None` (the connection is reset, before any cover
/// is dialled) when they are all taken.
fn cover_slot(covers: &Arc<Limiter>) -> Option<Admission> {
    let slot = covers.try_admit();
    if slot.is_none() {
        crate::log!(3, "cover_slots_exhausted");
    }
    slot
}

/// Anything that is not ours goes to the REALITY cover byte for byte.
async fn to_cover(shared: &Shared, sock: TcpStream, already_read: Vec<u8>, covers: &Arc<Limiter>) {
    let Some(r) = shared.reality.as_ref() else { return };
    let Some(slot) = cover_slot(covers) else {
        return net::set_linger_zero(&sock);
    };
    // Use the failover path: dialling `current()` alone leaves unknown-SNI and
    // non-TLS probes failing for up to a prober round while a healthy cover
    // sits unused, which is its own detection signal.
    // No outer deadline: `Covers::connect` already bounds each attempt, and a
    // total budget lets a slow primary consume it before any backup is tried.
    let Some(cover) = r.covers.connect().await else {
        return;
    };
    // Bounded: a cover that stops reading would otherwise hold the slot
    // here, before the relay's idle timer exists.
    let wrote = tokio::time::timeout(
        crate::reality::cover::CONNECT_TIMEOUT,
        stream::write_all(&cover, &already_read),
    )
    .await;
    if !matches!(wrote, Ok(Ok(()))) {
        return;
    }
    drop(already_read);
    splice_cover(shared, sock, cover, slot).await;
}

/// `_slot`: the cover-relay slot, held until the relay ends.
async fn splice_cover(shared: &Shared, sock: TcpStream, cover: TcpStream, _slot: Admission) {
    net::enable_keepalive(&cover);
    let activity = Activity::new();
    let idle = shared.config.idle_timeout;
    let r = tokio::select! {
        r = tcp::splice_pair(&sock, &cover, &activity) => r.map(|_| ()),
        _ = activity.idle_expired(idle) => Err(std::io::ErrorKind::TimedOut.into()),
    };
    if r.is_err() {
        net::set_linger_zero(&sock);
        net::set_linger_zero(&cover);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        crate::config::parse(
            r#"
            [reality]
            private_key = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
            covers = ["127.0.0.1:1"]
            server_names = ["test.example"]
            [[users]]
            name = "test"
            uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
        "#,
            std::path::Path::new("."),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_relayed_cover_is_watched_for_a_dead_peer() {
        use crate::net::tests::getsockopt_int;
        use std::os::fd::AsRawFd;

        let shared = Shared::build(test_config(), true, None).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, _) = (
            TcpStream::connect(addr).await.unwrap(),
            listener.accept().await.unwrap(),
        );
        let seen = TcpStream::connect(addr).await.unwrap().into_std().unwrap();
        let cover = TcpStream::from_std(seen.try_clone().unwrap()).unwrap();
        let slot = Limiter::new(1).admit().await;
        let relay = splice_cover(&shared, client, cover, slot);
        let _ = tokio::time::timeout(Duration::from_millis(50), relay).await;
        let option = |level, name| getsockopt_int(seen.as_raw_fd(), level, name);
        // BSD systems return the option's flag, not 1.
        assert_ne!(option(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        #[cfg(target_os = "linux")]
        assert_eq!(option(libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT), 30_000);
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_admission_only_waits_under_pressure() {
        let shared = Shared::build(test_config(), true, None).unwrap();
        let slots = Limiter::new(1);
        let start = tokio::time::Instant::now();
        let first = handshake_slot(&shared, &slots).await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(handshake_slot(&shared, &slots).await.is_none());
        // Tokio rounds deadlines up to the next millisecond.
        let timeout = shared.config.handshake_timeout;
        assert!((timeout..=timeout + Duration::from_millis(1)).contains(&start.elapsed()));
        assert_eq!(slots.available(), 0);
        drop(first);
        let now = tokio::time::Instant::now();
        let _next = handshake_slot(&shared, &slots).await.unwrap();
        assert_eq!(now.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn a_failed_monitor_bind_releases_the_proxy_listener() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = test_config();
        config.metrics_listen = Some(occupied.local_addr().unwrap());
        let error = serve("unused".into(), config, true, Some(vec![listener]), |state| {
            panic!("failed startup notified the service manager: {state}");
        })
        .await
        .unwrap_err();
        assert!(error.contains("metrics_listen"), "{error}");
        std::net::TcpListener::bind(addr).expect("accept task still owns the proxy listener");
    }

    #[tokio::test]
    async fn cancelling_the_server_releases_its_listener_and_pending_probe() {
        use tokio::io::AsyncReadExt;
        use tokio::time::timeout;

        let cover = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = test_config();
        config.reality.as_mut().unwrap().covers = vec![cover.local_addr().unwrap().to_string()];
        let (notify, mut messages) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(serve(
            "unused".into(),
            config,
            true,
            Some(vec![listener]),
            move |state| {
                notify.send(state.to_owned()).unwrap();
            },
        ));
        let ready = timeout(Duration::from_secs(2), messages.recv()).await.unwrap().unwrap();
        assert_eq!(ready, "READY=1\nSTATUS=Config reload 0 ready");
        let (mut probe, _) = timeout(Duration::from_secs(5), cover.accept()).await.unwrap().unwrap();
        timeout(Duration::from_secs(2), probe.read_u8()).await.unwrap().unwrap();
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert_eq!(messages.recv().await, None);

        // The probe has a 10s handshake timeout. Cancelling the owning
        // server must close its socket without waiting for that deadline.
        timeout(Duration::from_secs(2), probe.read_to_end(&mut Vec::new()))
            .await
            .expect("the retired probe is still waiting for a response")
            .unwrap();
        std::net::TcpListener::bind(addr).expect("the cancelled server still accepts connections");
    }

    #[tokio::test]
    async fn a_ready_listener_yields_when_the_task_budget_runs_out() {
        use tokio::task::coop;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = register_listener(listener).unwrap();
        let _clients = [(); 4].map(|_| std::net::TcpStream::connect(addr).unwrap());
        listener.readable().await.unwrap().retain_ready();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let workers = Arc::new(Workers {
            senders: vec![tx],
            active: vec![Arc::new(AtomicUsize::new(0))],
            rejected: AtomicU64::new(0),
        });
        let shared = Shared::build(test_config(), true, None).unwrap();
        let current = Arc::new(RwLock::new(Arc::new(shared)));
        tokio::spawn(async move {
            let mut accept = Box::pin(accept_loop(listener, current, Limiter::new(4), workers));
            let mut poll_once = async || {
                std::future::poll_fn(|cx| {
                    assert!(accept.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
            };
            for _ in 0..1024 {
                if !coop::has_budget_remaining() {
                    break;
                }
                coop::consume_budget().await;
            }
            assert!(!coop::has_budget_remaining(), "test needs a budgeted task");
            poll_once().await;
            assert_eq!(rx.len(), 0, "drained the backlog after the budget ran out");
            tokio::task::yield_now().await;
            poll_once().await;
            assert_eq!(rx.len(), 4, "lost readiness across a yield");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_reload_does_not_wait_for_or_publish_a_blocked_candidate() {
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let candidate = Arc::new(());
        let weak = Arc::downgrade(&candidate);
        let mut reload = JoinSet::new();
        reload.spawn(prepare_reload(std::thread::Builder::new(), move || {
            entered.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(candidate)
        }));
        tokio::time::timeout(Duration::from_secs(2), started)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), reload.shutdown())
            .await
            .unwrap();
        assert!(weak.upgrade().is_some());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak.upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the closed receiver retained a discarded generation");
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[tokio::test]
    async fn a_reload_worker_that_cannot_start_rejects_only_that_reload() {
        let builder = std::thread::Builder::new().stack_size(1_usize << 62);
        let err = prepare_reload::<()>(builder, || unreachable!()).await.unwrap_err();
        assert!(err.contains("starting reload worker"));
        assert_eq!(
            prepare_reload(std::thread::Builder::new(), || Ok(42)).await.unwrap(),
            42
        );
    }

    #[tokio::test]
    async fn cancelling_a_local_job_before_first_poll_releases_its_load() {
        let worker = Rc::new(WorkerState {
            load: Arc::new(AtomicUsize::new(0)),
            current: Arc::new(RwLock::new(Arc::new(Shared::build(test_config(), true, None).unwrap()))),
            handshakes: Limiter::new(1),
            covers: Limiter::new(1),
        });
        let local = tokio::task::LocalSet::new();
        let active = worker.start();
        let guard = worker.start();
        let pending = local.spawn_local(async move {
            std::future::pending::<()>().await;
            drop(guard);
        });
        assert_eq!(worker.load.load(Ordering::Relaxed), 2);
        pending.abort();
        assert!(local.run_until(pending).await.unwrap_err().is_cancelled());
        assert_eq!(worker.load.load(Ordering::Relaxed), 1);
        drop(active);
        assert_eq!(worker.load.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn sub_sessions_from_before_a_reload_still_count() {
        let old = Shared::build(test_config(), true, None).unwrap();
        let new = Shared::build(test_config(), true, Some(&old)).unwrap();
        assert!(Arc::ptr_eq(&old.subs, &new.subs));
    }

    #[tokio::test]
    async fn workers_release_their_state_when_dispatch_stops() {
        let shared = Shared::build(test_config(), true, None).unwrap();
        let current: Current = Arc::new(RwLock::new(Arc::new(shared)));
        let (workers, threads) = spawn_workers(&current, &Limiter::new(1), &Limiter::new(1))
            .await
            .unwrap();
        let active: Vec<_> = workers.active.iter().map(Arc::downgrade).collect();
        assert!(!active.is_empty());
        drop(workers);
        tokio::time::timeout(Duration::from_secs(2), async {
            while active.iter().any(|load| load.strong_count() != 0) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("a worker retained its session state after the last dispatcher left");
        threads.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn stopping_workers_releases_sessions_even_if_a_dispatcher_is_still_live() {
        use tokio::io::AsyncReadExt;
        let shared = Arc::new(Shared::build(test_config(), true, None).unwrap());
        let current: Current = Arc::new(RwLock::new(Arc::clone(&shared)));
        let (workers, threads) = spawn_workers(&current, &Limiter::new(1), &Limiter::new(1))
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (sock, peer) = listener.accept().await.unwrap();
        let limiter = Limiter::new(1);
        let job = Job {
            sock: sock.into_std().unwrap(),
            peer,
            shared,
            permit: limiter.admit().await,
        };
        workers.dispatch(job, &mut 0).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while workers.active[0].load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("worker never received the connection");

        threads.shutdown().await.unwrap();
        assert!(workers.senders.iter().all(|tx| tx.is_closed()));
        assert_eq!(workers.active[0].load(Ordering::Relaxed), 0);
        assert_eq!(limiter.available(), 1);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn queue_overflow_tries_other_workers_and_releases_rejected_permits() {
        let config = test_config();
        let shared = Arc::new(Shared::build(config, true, None).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let sock = std::net::TcpStream::connect(peer).unwrap();
        let limiter = Limiter::new(3);
        let job = || Job {
            sock: sock.try_clone().unwrap(),
            peer,
            shared: Arc::clone(&shared),
            permit: limiter.try_admit().unwrap(),
        };
        let (first, mut first_rx) = tokio::sync::mpsc::channel(1);
        let (second, mut second_rx) = tokio::sync::mpsc::channel(1);
        let workers = Workers {
            senders: vec![first, second],
            active: vec![Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))],
            rejected: AtomicU64::new(0),
        };
        for _ in 0..2 {
            let mut next = 0;
            workers.dispatch(job(), &mut next).await;
        }
        // A full first queue must not block progress on the second.
        let mut next = 0;
        tokio::join!(biased; workers.dispatch(job(), &mut next), async {
            assert_eq!(limiter.available(), 0);
            drop(second_rx.try_recv().unwrap());
        });
        assert_eq!(workers.rejected.load(Ordering::Relaxed), 0);
        assert_eq!((first_rx.len(), second_rx.len()), (1, 1));
        assert_eq!(limiter.available(), 1);

        // Cancellation releases both the job and the semaphore waiters.
        assert!(
            tokio::time::timeout(QUEUE_WAIT / 2, workers.dispatch(job(), &mut 0))
                .await
                .is_err()
        );
        assert_eq!(workers.rejected.load(Ordering::Relaxed), 0);
        assert_eq!(limiter.available(), 1);

        let start = tokio::time::Instant::now();
        workers.dispatch(job(), &mut 0).await;
        assert!(start.elapsed() >= QUEUE_WAIT);
        assert_eq!(workers.rejected.load(Ordering::Relaxed), 1);
        assert_eq!(limiter.available(), 1);
        drop(first_rx.try_recv().unwrap());
        drop(second_rx.try_recv().unwrap());
        assert_eq!(limiter.available(), 3);
        assert!(workers.senders.iter().all(|tx| tx.capacity() == 1));
        drop((first_rx, second_rx));
        let start = tokio::time::Instant::now();
        workers.dispatch(job(), &mut 0).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(workers.rejected.load(Ordering::Relaxed), 2);
        assert_eq!(limiter.available(), 3);
    }

    #[tokio::test]
    async fn dispatch_rotates_equal_loads_and_wraps_past_a_closed_queue() {
        let shared = Arc::new(Shared::build(test_config(), true, None).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let sock = std::net::TcpStream::connect(peer).unwrap();
        let limiter = Limiter::new(1);
        let mut job = Job {
            sock,
            peer,
            shared,
            permit: limiter.try_admit().unwrap(),
        };
        let (senders, mut queues): (Vec<_>, Vec<_>) = (0..3).map(|_| tokio::sync::mpsc::channel(1)).unzip();
        let workers = Workers {
            senders,
            active: (0..3).map(|_| Arc::new(AtomicUsize::new(2))).collect(),
            rejected: AtomicU64::new(0),
        };
        let mut next = 2;
        for i in [2, 0, 1] {
            workers.dispatch(job, &mut next).await;
            job = queues[i].try_recv().unwrap();
        }
        queues[2].close();
        workers.dispatch(job, &mut next).await;
        assert!(queues[0].try_recv().is_ok());
        assert_eq!(workers.rejected.load(Ordering::Relaxed), 0);
        assert_eq!(limiter.available(), 1);
    }

    #[tokio::test]
    async fn dispatch_prefers_least_loaded_worker() {
        let config = test_config();
        let shared = Arc::new(Shared::build(config, true, None).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let sock = std::net::TcpStream::connect(peer).unwrap();
        let limiter = Limiter::new(4);
        let (tx0, mut rx0) = tokio::sync::mpsc::channel(4);
        let (tx1, mut rx1) = tokio::sync::mpsc::channel(4);
        let workers = Workers {
            senders: vec![tx0, tx1],
            active: vec![Arc::new(AtomicUsize::new(10)), Arc::new(AtomicUsize::new(1))],
            rejected: AtomicU64::new(0),
        };
        let mut next = 0;
        workers
            .dispatch(
                Job {
                    sock: sock.try_clone().unwrap(),
                    peer,
                    shared: Arc::clone(&shared),
                    permit: limiter.try_admit().unwrap(),
                },
                &mut next,
            )
            .await;
        assert!(rx0.try_recv().is_err(), "busy worker 0 should be skipped");
        assert!(rx1.try_recv().is_ok(), "lighter worker 1 should receive the job");
    }

    /// Cover relays get half the connection slots, never none, and a full
    /// cover limiter refuses at once instead of waiting.
    #[test]
    fn cover_relays_have_their_own_limit() {
        assert_eq!(cover_slots(16_384), 8_192);
        assert_eq!(cover_slots(1), 1);
        let covers = Limiter::new(cover_slots(4));
        let a = covers.try_admit().unwrap();
        let _b = covers.try_admit().unwrap();
        assert!(covers.try_admit().is_none(), "full: refused, not queued");
        drop(a);
        assert!(covers.try_admit().is_some(), "a slot freed is reusable");
    }

    /// Lowering the limit counts the connections already running: none is
    /// admitted until enough have ended to be under the new limit.
    #[tokio::test]
    async fn lowering_the_limit_counts_live_connections() {
        let limiter = Limiter::new(4);
        let mut live: Vec<Admission> = Vec::new();
        for _ in 0..4 {
            live.push(limiter.admit().await);
        }
        assert!(limiter.resize(2));
        assert!(!limiter.resize(2), "an unchanged limit is not a change");
        live.pop();
        live.pop();
        assert_eq!(limiter.available(), 0, "two live is the new limit");
        live.pop();
        assert_eq!(limiter.available(), 1);
        live.pop();
        assert_eq!(limiter.available(), 2);
    }

    /// Raising it wakes an accept loop already waiting, and a raise after a
    /// decrease counts from the live connections, not from the old limit.
    #[tokio::test]
    async fn raising_the_limit_admits_waiters_and_cancels_debt() {
        let limiter = Limiter::new(1);
        let first = limiter.admit().await;
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.admit().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        limiter.resize(2);
        let second = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(limiter.available(), 0);
        drop(second);
        drop(first);

        let limiter = Limiter::new(4);
        let mut live = Vec::new();
        for _ in 0..4 {
            live.push(limiter.admit().await);
        }
        limiter.resize(2);
        limiter.resize(3);
        live.clear();
        assert_eq!(limiter.available(), 3);
    }

    /// A connection ending after the limit shrinks frees no slot while the
    /// count is still over the new limit, so a waiting accept loop stays put.
    #[tokio::test]
    async fn a_release_under_a_shrunk_limit_does_not_admit() {
        let limiter = Limiter::new(8);
        let mut live = Vec::new();
        for _ in 0..8 {
            live.push(limiter.admit().await);
        }
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.admit().await }
        });
        tokio::task::yield_now().await;
        limiter.resize(4);
        live.pop();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(!waiter.is_finished(), "admitted with seven live under a limit of four");
        live.truncate(3);
        let admitted = tokio::time::timeout(Duration::from_secs(5), waiter).await;
        let _held = admitted.expect("admitted once under the limit").unwrap();
        assert_eq!(limiter.available(), 0, "three live plus the waiter is the limit");
    }

    #[test]
    fn wildcards() {
        assert!(name_matches("*.example.com", "a.example.com"));
        assert!(name_matches("*.example.com", "a.b.example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(!name_matches("*.example.com", "aexample.com"));
        assert!(name_matches("example.com", "example.com"));
        // kTLS presents its own certificate, whose wildcard covers one label.
        assert!(cert_name_matches("*.example.com", "a.example.com"));
        assert!(!cert_name_matches("*.example.com", "a.b.example.com"));
        assert!(!cert_name_matches("*.example.com", "example.com"));
        assert!(cert_name_matches("example.com", "example.com"));
        for matcher in [name_matches, cert_name_matches] {
            for name in [
                "*.example.com",
                "a*.example.com",
                ".example.com",
                "example.com",
                "aexample.com",
            ] {
                assert!(!matcher("*.example.com", name), "{name}");
            }
            assert!(!matcher("a*b.example.com", "a*b.example.com"));
            assert!(matcher("*.example.com", "a.example.com"));
        }
    }
}
