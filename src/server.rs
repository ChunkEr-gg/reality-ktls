//! Listener, ClientHello router, shared state, reload.

pub mod doubts;
pub mod limiter;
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
use crate::reality::cover::Listening;
use crate::reality::{self, Outcome, RealityState};
use crate::session::ctx::Activity;
use crate::session::mux::{XudpCache, room_for_subs};
use crate::session::{run, tcp};
use crate::shares::Shares;
use crate::tls::hello::{ClientHello, Incoming, Stop};
use crate::util::{checked, read, write};
use crate::worker::WorkerThreads;
use limiter::{Admission, Limiter, Slot};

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
    pub subs: Arc<Shares>,
    /// Process-wide session & traffic counters for `/metrics`.
    pub stats: Arc<Stats>,
    /// Per-AEAD kernel TLS support, probed once per generation. Independent of
    /// the optional `[ktls]` section: a REALITY-only deployment is entitled to
    /// kernel offload too.
    pub kernel: KernelCaps,
}

/// Offline validation for administrative commands. No workers, probes or caches.
pub fn preflight(config: &Config) -> Result<(), String> {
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
        if let Some(old) = previous {
            old.local.refresh();
        }
        Ok(Shared {
            config,
            reality,
            ktls,
            local: kept(previous, |p| &p.local, LocalAddrs::new),
            outbound,
            xudp: kept(previous, |p| &p.xudp, XudpCache::new),
            subs: kept(previous, |p| &p.subs, room_for_subs),
            stats: kept(previous, |p| &p.stats, Stats::default),
            kernel,
        })
    }
}

/// What a reload takes over from the running server, or a new one.
fn kept<T>(previous: Option<&Shared>, part: impl Fn(&Shared) -> &Arc<T>, new: impl Fn() -> T) -> Arc<T> {
    previous.map_or_else(|| Arc::new(new()), |p| Arc::clone(part(p)))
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
    Arc::clone(&read(current))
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
    listeners: Vec<std::net::TcpListener>,
    notify: impl Fn(&str),
) -> Result<(), String> {
    crate::util::set_log_level(config.log_level);
    net::configure_listeners(&listeners);
    let active_addresses = listeners
        .iter()
        .map(std::net::TcpListener::local_addr)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| format!("bound listener address: {e}"))?;
    let limiter = Limiter::new(config.max_connections, strangers_share(config.max_connections));
    let handshakes = Limiter::new(config.max_handshakes, config.max_handshakes);
    let listen = config.listen.clone();
    let metrics_listen = config.metrics_listen;
    doubts::log(&config, &config_path);
    let shared = Arc::new(Shared::build(config, no_kernel, None)?);
    // Finish every fallible setup step before starting the accept loops.
    // A failed bind must never report ready.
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
    let (workers, threads) = spawn_workers(&current, &handshakes).await?;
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
                let previous = latest(&current);
                let listen = listen.clone();
                let builder = std::thread::Builder::new().name("config-reload".into());
                reload.spawn(prepare_reload(builder, move || {
                    let (_, mut config) = crate::config::snapshot(&path)?;
                    if config.listen != listen {
                        crate::log!(1, "reload_listen_ignored", note = "listen addresses change only on restart");
                        config.listen = listen;
                    }
                    if config.metrics_listen != metrics_listen {
                        crate::log!(1, "reload_metrics_listen_ignored", note = "monitor address changes only on restart");
                        config.metrics_listen = metrics_listen;
                    }
                    doubts::log(&config, &path);
                    Shared::build(config, no_kernel, Some(&previous))
                }));
            }
            Some(completed) = reload.join_next() => {
                let outcome = match completed.unwrap_or_else(|e| Err(format!("preparing reload: {e}"))) {
                    Ok(new) => {
                        crate::util::set_log_level(new.config.log_level);
                        // Retire the old generation's prober only now that the
                        // new one is built: a failed reload must leave the live
                        // generation still probing its covers.
                        if let Some(task) = prober.take() {
                            task.abort();
                        }
                        prober = new.reality.as_ref().map(|r| tasks.spawn(r.covers.clone().probe_loop()));
                        let max = new.config.max_connections;
                        if limiter.resize(max, strangers_share(max)) {
                            crate::log!(2, "reload_connections", max = max);
                        }
                        let max = new.config.max_handshakes;
                        if handshakes.resize(max, max) {
                            crate::log!(2, "reload_handshakes", max = max);
                        }
                        // Release the lock before freeing the old generation's user tables.
                        let new = Arc::new(new);
                        let _retired = std::mem::replace(&mut *write(&current), Arc::clone(&new));
                        // After that: who logs in from now on is judged by the new settings.
                        let ended = limiter.keep_only(&new.config.users);
                        if ended > 0 {
                            crate::log!(2, "reload_users_removed", connections = ended);
                        }
                        crate::log!(2, "reloaded");
                        net::Reload::Applied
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

/// Connections that may be open at once without a login: half of
/// `max_connections`. Anybody can open one: by sending nothing, by asking for the
/// website of a kTLS domain, or with a hello that goes on to the REALITY cover,
/// for as long as the cover likes. They must not lock authenticated users out.
fn strangers_share(max_connections: usize) -> usize {
    max_connections.div_ceil(2)
}

struct Job {
    sock: std::net::TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
    admission: Admission,
}

const WORKER_QUEUE_CAPACITY: usize = 64;
const QUEUE_WAIT: Duration = Duration::from_millis(50);

/// Connection tasks stay on the worker's runtime. Share these handles
/// locally instead of changing four cross-thread reference counts per job.
struct WorkerState {
    load: Arc<AtomicUsize>,
    current: Current,
    handshakes: Arc<Limiter>,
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
async fn spawn_workers(current: &Current, handshakes: &Arc<Limiter>) -> Result<(Workers, WorkerThreads), String> {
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
        };
        threads
            .spawn(format!("worker-{i}"), move || async move {
                let worker = Rc::new(worker);
                while let Some(job) = rx.recv().await {
                    let Ok(mut sock) = TcpStream::from_std(job.sock) else {
                        continue;
                    };
                    let guard = worker.start();
                    tokio::task::spawn_local(async move {
                        let Admission { slot, asked } = job.admission;
                        tokio::select! {
                            biased;
                            () = handle(&guard.0, job.shared, &mut sock, job.peer, &slot) => {}
                            Ok(()) = asked => {
                                crate::log!(3, "stranger_made_way");
                                net::set_linger_zero(&sock);
                            }
                        }
                        // Only a closed connection gives its slot back.
                        drop(sock);
                        drop(slot);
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
    // SAFETY: sockaddr_storage is plain data.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let from: *mut libc::sockaddr = (&raw mut storage).cast();
    #[cfg(target_os = "linux")]
    // SAFETY: `from` and `len` are valid out-parameters.
    let fd = unsafe {
        libc::accept4(
            listener_fd,
            from,
            &raw mut len,
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: `from` and `len` are valid out-parameters.
    let fd = unsafe { libc::accept(listener_fd, from, &raw mut len) };
    // SAFETY: `fd` is a fresh open socket descriptor owned exclusively by us.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(checked(fd)?) };
    #[cfg(not(target_os = "linux"))]
    {
        net::close_on_exec(&stream)?;
        stream.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        let _ = net::setsockopt_int(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1);
    }
    // SAFETY: what the system wrote there, or else all-zero, which is no family.
    let peer = match unsafe { net::read_sockaddr(from) } {
        Some(peer) => SocketAddr::new(peer.ip(), peer.port()),
        // macOS accepts a connection its peer has already reset, without an
        // address. The accept loops skip this kind and pause for others.
        None => stream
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
        let admission = limiter.admit().await;
        let shared = latest(&current);
        workers
            .dispatch(
                Job {
                    sock,
                    peer,
                    shared,
                    admission,
                },
                &mut next,
            )
            .await;
    }
}

/// Rate-limit handshake exhaustion warnings to at most once per second.
fn log_handshake_exhausted(max: usize) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let now = std::time::Instant::now();
    let mut last = crate::util::lock(&LAST);
    if last.is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(1)) {
        *last = Some(now);
        drop(last);
        crate::log!(1, "handshake_slots_exhausted", max = max);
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
    match tokio::time::timeout(shared.config.handshake_timeout, handshakes.admit()).await {
        Ok(slot) => Some(slot),
        Err(_) => {
            log_handshake_exhausted(shared.config.max_handshakes);
            None
        }
    }
}

/// Runs a handshake in a slot of its own. `None`: there was no slot, or the
/// client let it stand still while others waited. Reset it then.
async fn in_handshake_slot<T>(
    shared: &Shared,
    handshakes: &Arc<Limiter>,
    handshake: impl Future<Output = T>,
) -> Option<T> {
    let Admission { slot: _slot, asked } = handshake_slot(shared, handshakes).await?;
    tokio::select! {
        biased;
        done = handshake => Some(done),
        Ok(()) = asked => {
            crate::log!(3, "handshake_made_way");
            None
        }
    }
}

/// How long a client may take for its ClientHello before the cover is asked,
/// too. Nearly all of them send it right behind the handshake of TCP.
const COVER_PATIENCE: Duration = Duration::from_millis(100);

/// `slot`: told as soon as this turns out to be one of our users.
async fn handle(worker: &WorkerState, shared: Arc<Shared>, sock: &mut TcpStream, peer: SocketAddr, slot: &Slot) {
    let WorkerState {
        current, handshakes, ..
    } = worker;
    crate::net::tune_stream(sock);
    let mut hello = Incoming::new();
    let mut early = None;
    let read = match tokio::time::timeout(COVER_PATIENCE, hello.read(sock)).await {
        Ok(read) => read,
        Err(_) => {
            let rest = shared.config.client_hello_timeout.saturating_sub(COVER_PATIENCE);
            let read = read_beside_cover(&shared, sock, &mut hello, &mut early);
            tokio::time::timeout(rest, read).await.unwrap_or(Err(Stop::Not))
        }
    };
    let hello = match read {
        Ok(hello) => hello,
        Err(Stop::Closed) if early.is_none() => return,
        Err(_) => return to_cover(&shared, sock, hello.into_wire(), early).await,
    };
    let timeout = shared.config.handshake_timeout;
    match route(&shared, &hello) {
        Route::Ktls => {
            drop(early);
            let Some(k) = shared.ktls.as_ref() else { return };
            let handshake = crate::ktls::accept::handshake(k, sock, &hello, timeout, shared.kernel.any());
            let Some(result) = in_handshake_slot(&shared, handshakes, handshake).await else {
                return net::set_linger_zero(sock);
            };
            // The parsed hello (two copies of up to 16 KiB and more) is done
            // with; don't carry it through the session.
            drop(hello);
            match result {
                Ok(est) => {
                    let local = sock.local_addr().unwrap_or(peer);
                    run::run_ktls(shared, current, sock, est, peer, local, slot).await;
                }
                Err(e) => crate::log!(3, "ktls_handshake_failed", error = e),
            }
        }
        Route::Reality => {
            let Some(r) = &shared.reality else { return };
            let handshake = reality::accept(r, sock, &hello, early, timeout);
            let Some(outcome) = in_handshake_slot(&shared, handshakes, handshake).await else {
                return net::set_linger_zero(sock);
            };
            drop(hello);
            match outcome {
                Outcome::Established(est) => run::run_reality(shared, current, sock, est, slot).await,
                Outcome::Fallback(cover) => splice_cover(&shared, sock, cover).await,
                Outcome::Closed => net::set_linger_zero(sock),
            }
        }
        // Only the wire bytes go on; the rest of the parse is dropped here.
        Route::Cover => to_cover(&shared, sock, hello.into_wire(), early).await,
    }
}

/// Reads on while the cover is told what comes. A website has a time of its
/// own for clients that say nothing or stop halfway, and it must not begin
/// later here than there: connecting, waiting and comparing is all that it
/// would take to tell the two apart. `early` is the cover's connection.
async fn read_beside_cover(
    shared: &Shared,
    sock: &mut TcpStream,
    hello: &mut Incoming,
    early: &mut Option<Listening>,
) -> Result<ClientHello, Stop> {
    let Some(r) = &shared.reality else {
        return hello.read(sock).await;
    };
    let cover = tokio::select! {
        read = hello.read(sock) => return read,
        cover = r.covers.connect() => cover,
    };
    let Some(cover) = cover else {
        return hello.read(sock).await;
    };
    let cover = early.insert(Listening::new(cover));
    let mut byte = [0];
    loop {
        if cover.tell(hello.wire()).await.is_err() {
            return Err(Stop::Not);
        }
        tokio::select! {
            step = hello.step(sock) => {
                if let Some(hello) = step? {
                    return Ok(hello);
                }
            }
            // The cover has hung up, or answers already.
            _ = cover.sock.peek(&mut byte) => return Err(Stop::Not),
        }
    }
}

/// Anything that is not ours goes to the REALITY cover byte for byte.
async fn to_cover(shared: &Shared, sock: &TcpStream, mut already_read: Vec<u8>, early: Option<Listening>) {
    let Some(r) = shared.reality.as_ref() else { return };
    // Use the failover path: dialling `current()` alone leaves unknown-SNI and
    // non-TLS probes failing for up to a prober round while a healthy cover
    // sits unused, which is its own detection signal.
    // No outer deadline: `Covers::connect` already bounds each attempt, and a
    // total budget lets a slow primary consume it before any backup is tried.
    let mut cover = if let Some(early) = early {
        early
    } else {
        let Some(cover) = r.covers.connect().await else {
            return;
        };
        Listening::new(cover)
    };
    // Drain bytes already queued in `sock` so a rejected 5-byte header (such as
    // an invalid TLS version) is forwarded to the cover in one flight instead of
    // splitting a client segment and writing the remainder into a closed cover.
    const COALESCE_MAX: usize = 64 * 1024;
    let mut buf = [0u8; 4096];
    while already_read.len() < COALESCE_MAX {
        let room = (COALESCE_MAX - already_read.len()).min(buf.len());
        match sock.try_read(&mut buf[..room]) {
            Ok(0) | Err(_) => break,
            Ok(n) => already_read.extend_from_slice(&buf[..n]),
        }
    }
    // Bounded: a cover that stops reading would otherwise hold the slot
    // here, before the relay's idle timer exists.
    let wrote = tokio::time::timeout(crate::reality::cover::CONNECT_TIMEOUT, cover.tell(&already_read)).await;
    if !matches!(wrote, Ok(Ok(()))) {
        return;
    }
    drop(already_read);
    splice_cover(shared, sock, cover.sock).await;
}

/// Which silence ends a relay to the cover. That is the cover's business, and
/// being the first to hang up would tell the two apart: of ten well-known
/// websites, six waited longer than the 300 seconds of `idle_timeout`, up to
/// 600. This is only for a cover that never hangs up.
const COVER_SILENCE: Duration = Duration::from_secs(3600);

async fn splice_cover(shared: &Shared, sock: &TcpStream, cover: TcpStream) {
    net::enable_keepalive(&cover);
    let activity = Activity::new();
    let r = tokio::select! {
        r = tcp::splice_pair(sock, &cover, &activity, shared.config.idle_timeout) => r,
        _ = activity.idle_expired(COVER_SILENCE) => Err(std::io::ErrorKind::TimedOut.into()),
    };
    if r.is_err() {
        net::set_linger_zero(sock);
        net::set_linger_zero(&cover);
    }
}

#[cfg(test)]
mod tests;
